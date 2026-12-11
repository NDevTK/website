// index.js — public entry point for jsanalyze
//
// Exposes `analyze()` and the `query` namespace. Consumers should
// depend on this file only; internal modules (ir, domain, worklist,
// transfer) are implementation details.

'use strict';

// countNewlines(src, from, to) — count '\n' characters in
// the half-open range [from, to). Used by the inline-script
// extraction to prepend matching line padding.
function countNewlines(src, from, to) {
  let n = 0;
  for (let i = from; i < to; i++) {
    if (src.charCodeAt(i) === 10) n++;
  }
  return n;
}

// remapLocation(loc, inlineOrigin) — if `loc.file` is a
// synthetic inline-script filename, replace it with the
// originating HTML filename. Line numbers stay as-is
// because the inline extractor already prepended the
// right number of newlines to the script body. Returns a
// new location object or `loc` unchanged when no remap
// applies (non-inline file, or loc is falsy).
function remapLocation(loc, inlineOrigin) {
  if (!loc || !loc.file) return loc;
  const origin = inlineOrigin[loc.file];
  if (!origin) return loc;
  return Object.assign({}, loc, { file: origin });
}

// remapFlowLocations — walk a TaintFlow record and rewrite
// every embedded location's `file` via remapLocation. The
// flow object is mutated in-place; consumers see HTML
// filenames on every location field.
function remapHandlerContext(hc, inlineOrigin) {
  if (!hc || !hc.registrationSite) return hc;
  const remapped = remapLocation(hc.registrationSite, inlineOrigin);
  if (remapped === hc.registrationSite) return hc;
  return Object.assign({}, hc, { registrationSite: remapped });
}

function remapFlowLocations(flow, inlineOrigin) {
  if (flow.sink && flow.sink.location) {
    flow.sink.location = remapLocation(flow.sink.location, inlineOrigin);
  }
  if (Array.isArray(flow.source)) {
    for (const s of flow.source) {
      if (s && s.location) {
        s.location = remapLocation(s.location, inlineOrigin);
      }
      if (s && s.handlerContext) {
        s.handlerContext = remapHandlerContext(s.handlerContext, inlineOrigin);
      }
    }
  }
}

// remapLocationField — helper for mutating an object's
// `location` property in-place when the object has one.
function remapLocationField(obj, inlineOrigin) {
  if (obj && obj.location) {
    obj.location = remapLocation(obj.location, inlineOrigin);
  }
}

// --- Jobs: an uncaught exception ends one job, not the program ------------
//
// The browser runs each classic script, each event-handler call, each
// timer callback and each promise reaction as a separate job. An
// exception nobody catches aborts THAT job; the heap it mutated before
// throwing persists, handlers it registered stay registered, and the
// next job runs normally.
//
// Script-to-script continuation inside one document is expressed in
// the IR (each script of a project is the protected region of an
// implicit handler, see `beginScriptRegion` in ir.js). What is left to
// the driver is the END of a job: `analyseFunction` reports the states
// in which the walk ended by an uncaught throw (`thrownStates`), and
// `jobEndState` folds them into what the job leaves behind — for the
// top level of a module and for every registered callback alike.

const THROW_BOOKKEEPING_REGS = ['__pendingThrown__', '__definiteThrow__', '__mayThrow__'];

function clearThrowBookkeeping(D, state) {
  let out = state;
  for (const r of THROW_BOOKKEEPING_REGS) {
    const v = D.getReg(out, r);
    if (v && v.kind !== D.V.BOTTOM) out = D.setReg(out, r, D.bottom());
  }
  return out;
}

// The state a job leaves behind: the join of every way it can end —
// normal completion and each uncaught throw. Returns null when the
// walk produced neither (recursion-guarded, nothing reached).
function jobEndState(D, result) {
  if (!result) return null;
  let acc = null;
  if (result.exitVariants && result.exitVariants.length > 0 && result.exitState) {
    acc = result.exitState;
  }
  const thrown = result.thrownStates || [];
  for (let i = 0; i < thrown.length; i++) {
    if (!thrown[i]) continue;
    const cleared = clearThrowBookkeeping(D, D.freezeState(thrown[i]));
    acc = acc ? D.joinStates(acc, cleared) : cleared;
  }
  if (!acc && result.exitState && thrown.length === 0) acc = result.exitState;
  return acc;
}


// --- Entry points -------------------------------------------------------------
//
// Code the analysed program never calls but its environment can:
// every `export`ed binding of the unit's modules, and everything the
// program stored on the global object (`window.render = r`,
// `globalThis.App = { … }`). `registerEntryPoints` (transfer.js) queues
// them for the callback fixpoint with unknown arguments.
//
// Not treated as entry points: top-level function declarations that
// are merely declared. In a classic script they are global too, but
// treating every uncalled helper as externally invoked would report
// code no caller exists for; publishing through the global object or
// `export` is the explicit signal.
const GLOBAL_OBJECT_CELL = 'dom:global:window';

//
// Only the exports of the unit's ROOT modules count — the modules no
// other analysed module imports. An inner module's exports are
// consumed by importers that are themselves analysed, with their real
// arguments; the root's exports are the unit's interface to code that
// was not provided.
function exportedEntryPoints(D, module, state, rootFiles) {
  const out = [];
  if (!module || !module._moduleExports || !state) return out;
  for (const [file, exportsMap] of module._moduleExports) {
    if (rootFiles && !rootFiles.has(file)) continue;
    for (const name in exportsMap) {
      const v = D.getReg(state, exportsMap[name]);
      if (v && v.kind !== D.V.BOTTOM) out.push({ name, value: v });
    }
  }
  return out;
}

function globalEntryPoints(D, state, module) {
  const out = [];
  // A top-level `var` that was assigned through the global object
  // (`var App = {}; window.App = App`) lives in a register, not in the
  // global cell (see global-alias.js); it is published all the same.
  const published = module && module._globalVarNames && module._globalVarNames.published;
  const finalScope = module && module.top && module.top._finalScope;
  if (published && finalScope && state) {
    for (const name of published) {
      const reg = finalScope[name];
      const v = reg ? D.getReg(state, reg) : null;
      if (v && v.kind !== D.V.BOTTOM) out.push({ name: 'window.' + name, value: v, onlyIfUncalled: true });
    }
  }
  const cell = state && state.heap ? D.overlayGet(state.heap, GLOBAL_OBJECT_CELL) : null;
  if (!cell || !cell.fields) return out;
  for (const name in cell.fields) {
    const v = cell.fields[name];
    // A published function that the analysed code itself calls has
    // visible callers; it is an entry point only while nothing does.
    if (v && v.kind !== D.V.BOTTOM) out.push({ name: 'window.' + name, value: v, onlyIfUncalled: true });
  }
  return out;
}

// --- Inline event-handler attributes ----------------------------------------
//
// `<div id="x" onclick="CODE">` behaves like
// `x.addEventListener('click', function (event) { CODE })`: the
// handler runs with `this` bound to the ELEMENT. The synthesized
// registration therefore targets the element itself — by id when it
// has one (the same identity `getElementById` yields elsewhere in
// the page), otherwise by tag name so `this` at least has the
// element's type. `<body>` / `<frameset>` handlers for window-level
// events are reflected onto `window`.
//
// Not modelled: the handler's extra scope chain (bare identifiers
// resolving to properties of the element, its form owner and the
// document).
const WINDOW_REFLECTING_BODY_EVENTS = new Set([
  'afterprint', 'beforeprint', 'beforeunload', 'blur', 'error', 'focus', 'hashchange',
  'languagechange', 'load', 'message', 'messageerror', 'offline', 'online', 'pagehide',
  'pageshow', 'popstate', 'rejectionhandled', 'resize', 'scroll', 'storage',
  'unhandledrejection', 'unload',
]);

function inlineHandlerSource(tagName, attrs, evName, code) {
  const tag = String(tagName || '').toLowerCase();
  let target;
  if ((tag === 'body' || tag === 'frameset') && WINDOW_REFLECTING_BODY_EVENTS.has(evName)) {
    target = 'window';
  } else {
    let id = null;
    if (attrs) {
      for (const a of attrs) {
        if (a && a.name && a.name.toLowerCase() === 'id' && a.value) { id = a.value; break; }
      }
    }
    if (id) {
      target = 'document.getElementById(' + JSON.stringify(id) + ')';
    } else if (/^[a-z][a-z0-9-]*$/.test(tag)) {
      target = 'document.querySelector(' + JSON.stringify(tag) + ')';
    } else {
      target = 'document';
    }
  }
  return target + '.addEventListener(' + JSON.stringify(evName) +
    ', function(event) { ' + code + '\n});';
}

const { buildModule, buildProjectModule, resolveRelativeModulePath } = require('./ir.js');
const { parseModule, createTokenStream } = require('./parse.js');
const { analyseFunction } = require('./worklist.js');
const { AssumptionTracker, REASONS, SEVERITIES, DEFAULT_ACCEPT } = require('./assumptions.js');
const D = require('./domain.js');
const { overlayEntries } = require('./domain.js');
const SMT = require('./smt.js');
const Z3 = require('./z3.js');
const HTML = require('./html.js');
const DEFAULT_TYPEDB = require('./default-typedb.js');
// Complete the default TypeDB with the ECMAScript built-in member
// catalogue (additive and idempotent; hand-written entries win).
require('./typedb-es-builtins.js').install(DEFAULT_TYPEDB);
const query = require('./query.js');
const {
  walkRegisteredCallback, hasStaleAwaitReads, promiseBoxRoots, registerEntryPoints,
} = require('./transfer.js');
const EXTERNAL = require('./external.js');
const InlineCode = require('./inline-code.js');
const { createExternalLoader } = EXTERNAL;

// analyze(input, options) → Promise<Trace>
//
// Runs the full pipeline: parse → IR → worklist → trace projection.
// Returns a Trace object conforming to docs/API.md.
//
// Options (see docs/API.md §AnalyzeOptions):
//
//   * typeDB        — custom TypeDB; falls back to the default.
//
//   * smtTimeoutMs  — per-Z3-check wall-clock cap in
//                     milliseconds. Default 5000. Plumbed
//                     through to z3.checkPathSat on every
//                     Layer 5 invocation and to the post-pass
//                     refutation. A soft cap; Z3 returns
//                     `unknown` on timeout, which raises an
//                     `unsolvable-math` assumption and leaves
//                     the branch / flow in place.
//
//   * accept        — PRESCRIPTIVE Set<AssumptionReason>.
//                     The single axis for all precision /
//                     performance / soundness trade-offs.
//                     When omitted, defaults to
//                     assumptions.DEFAULT_ACCEPT which
//                     accepts every reason EXCEPT the opt-in
//                     performance shortcut 'smt-skipped'.
//
//                     Rejecting a reason is prescriptive: the
//                     engine does NOT take the shortcut that
//                     would raise that reason. For example:
//                       * reject 'loop-widening'  → engine
//                         walks loops per-iteration (may not
//                         terminate on big loops).
//                       * reject 'summary-reused' → every
//                         call walks the callee body fresh
//                         (full context sensitivity).
//                       * reject 'smt-skipped'    → engine
//                         runs Z3 at every branch and in the
//                         post-pass refutation. This is the
//                         DEFAULT.
//                       * accept 'smt-skipped'    → engine
//                         skips Z3 entirely (fast mode).
//
//                     Rejections of theoretical-floor
//                     reasons (network, attacker-input, etc.)
//                     are advisory — the engine can't conjure
//                     bytes it doesn't have; the rejection
//                     lands in `trace.rejectedAssumptions`
//                     with `partial = true` so the consumer
//                     knows its result is untrustworthy.
//
//   * taint         — enable taint-flow emission. Default true.
//
//   * watchers      — streaming observation hooks: onCall,
//                     onFinding, onAssumption.
// pruneUnreachableHeapCells(heap, rootRegs, callbacks) — exact mark-and-
// sweep GC of callback-local dead heap allocations. Any heap cell
// reachable from `rootRegs` (module.top registers), any registered
// callback's captures/args, or any global `dom:` cell is kept verbatim;
// cells unreachable from every root cannot be observed by any future
// callback or top-level exit and are omitted so `persistedState.heap`
// stays O(live shared state) instead of accumulating dead temporary
// objects from every handler walk. Strictly iterative.
function pruneUnreachableHeapCells(heap, rootRegs, callbacks, extraRoots) {
  if (!heap) return heap;
  const reachable = new Set();
  const valStack = [];
  const pushVal = (v) => {
    if (!v || typeof v !== 'object') return;
    valStack.push(v);
  };
  if (extraRoots) {
    for (let i = 0; i < extraRoots.length; i++) pushVal(extraRoots[i]);
  }
  if (rootRegs) {
    for (const [, v] of overlayEntries(rootRegs)) pushVal(v);
  }
  if (callbacks) {
    for (let i = 0; i < callbacks.length; i++) {
      const cb = callbacks[i];
      if (!cb) continue;
      if (cb.resolvedCaptures) {
        for (let j = 0; j < cb.resolvedCaptures.length; j++) {
          pushVal(cb.resolvedCaptures[j] && cb.resolvedCaptures[j].value);
        }
      }
      if (cb.firstParamValue) pushVal(cb.firstParamValue);
      if (cb.extraArgs) {
        for (let j = 0; j < cb.extraArgs.length; j++) pushVal(cb.extraArgs[j]);
      }
      // A handler's `this`, its `.bind()` arguments and the event
      // target it is attached to are as live as its captures.
      if (cb.thisValue) pushVal(cb.thisValue);
      if (cb.eventTarget) pushVal(cb.eventTarget);
      if (cb.boundArgs) {
        for (let j = 0; j < cb.boundArgs.length; j++) pushVal(cb.boundArgs[j]);
      }
    }
  }
  let totalCount = 0;
  for (const [k, cell] of overlayEntries(heap)) {
    totalCount++;
    if (typeof k === 'string' && k.startsWith('dom:')) {
      if (!reachable.has(k)) {
        reachable.add(k);
        if (cell && cell.fields) {
          for (const f in cell.fields) pushVal(cell.fields[f]);
        }
      }
    }
  }
  const seenVals = new Set();
  while (valStack.length > 0) {
    const v = valStack.pop();
    if (!v || typeof v !== 'object' || seenVals.has(v)) continue;
    seenVals.add(v);
    if (v.kind === D.V.OBJECT && v.objId && !reachable.has(v.objId)) {
      reachable.add(v.objId);
      const cell = D.overlayGet(heap, v.objId);
      if (cell) {
        if (cell.fields) {
          for (const f in cell.fields) pushVal(cell.fields[f]);
        }
        if (typeof cell.proto === 'string' && !reachable.has(cell.proto)) {
          pushVal(D.objectRef(cell.proto, 'Object'));
        }
      }
    }
    if (v.domCell && !reachable.has(v.domCell)) {
      reachable.add(v.domCell);
      const cell = D.overlayGet(heap, v.domCell);
      if (cell && cell.fields) {
        for (const f in cell.fields) pushVal(cell.fields[f]);
      }
    }
    if (v.fnCell && !reachable.has(v.fnCell)) {
      reachable.add(v.fnCell);
      const cell = D.overlayGet(heap, v.fnCell);
      if (cell && cell.fields) {
        for (const f in cell.fields) pushVal(cell.fields[f]);
      }
      const protoKey = v.fnCell + ':proto';
      if (!reachable.has(protoKey)) {
        const pcell = D.overlayGet(heap, protoKey);
        if (pcell) pushVal(D.objectRef(protoKey, 'Object'));
      }
    }
    if (v.kind === D.V.DISJUNCT && Array.isArray(v.variants)) {
      for (let i = 0; i < v.variants.length; i++) pushVal(v.variants[i]);
    } else if (v.kind === D.V.CLOSURE && Array.isArray(v.captures)) {
      for (let i = 0; i < v.captures.length; i++) {
        const c = v.captures[i];
        if (c && c.value) pushVal(c.value);
        if (c && c.envCellId && !reachable.has(c.envCellId)) {
          reachable.add(c.envCellId);
          const ecell = D.overlayGet(heap, c.envCellId);
          if (ecell && ecell.fields) {
            for (const f in ecell.fields) pushVal(ecell.fields[f]);
          }
        }
      }
    }
    if (v.resolutionValue) pushVal(v.resolutionValue);
    if (v.rejectionValue) pushVal(v.rejectionValue);
    // A bound function keeps its target, `this` and leading arguments alive.
    if (v.boundCall) {
      pushVal(v.boundCall.target);
      pushVal(v.boundCall.thisArg);
      if (v.boundCall.args) {
        for (let i = 0; i < v.boundCall.args.length; i++) pushVal(v.boundCall.args[i]);
      }
    }
    if (v.refinedProps) {
      for (const p in v.refinedProps) pushVal(v.refinedProps[p]);
    }
  }
  if (reachable.size >= totalCount) return heap;
  const liveMap = new Map();
  for (const k of reachable) {
    const cell = D.overlayGet(heap, k);
    if (cell) liveMap.set(k, cell);
  }
  return D.overlayMergeMap(D.createState().heap, liveMap);
}

async function analyze(input, options) {
  options = options || {};
  const smtTimeoutMs = options.smtTimeoutMs != null ? options.smtTimeoutMs : 5000;
  const watchers = options.watchers || null;
  // Single axis for precision / performance / soundness
  // trade-offs: `accept`. When the consumer doesn't pass
  // one, we use the default set which accepts every reason
  // except 'smt-skipped' (Z3 runs by default).
  const accept = options.accept != null
    ? (options.accept instanceof Set
        ? new Set(options.accept)
        : new Set(Array.isArray(options.accept)
          ? options.accept
          : (typeof options.accept[Symbol.iterator] === 'function' ? options.accept : [])))
    : DEFAULT_ACCEPT;
  // Derived shortcut gates — read directly from `accept` so
  // the same Set controls every engine decision uniformly.
  const smtSkipped = accept.has(REASONS.SMT_SKIPPED);
  // A bare string is HTML when the caller says so (`inputType`) or, absent
  // that, when it starts with markup — which no JavaScript program can
  // (see HTML.sniffHtml for the one `<!--` subtlety).
  const stringIsHtml = options.inputType === 'html' ||
    (options.inputType !== 'js' && typeof input === 'string' && HTML.sniffHtml(input));
  const files = typeof input === 'string'
    ? (stringIsHtml
        ? { '<input>.html': input }
        : { '<input>.js': input })
    : Object.assign(Object.create(null), input);

  const trace = {
    schemaVersion: '2',
    files,
    calls: [],
    taintFlows: [],
    // Tainted values handed to code outside the analysis (unresolved
    // callee, external module, object of unknown origin). Not
    // findings: places where a real flow may continue unseen. Each
    // entry names the soundness assumption raised at the same site.
    taintEscapes: [],
    innerHtmlAssignments: [],
    // Every syntactic innerHTML / outerHTML write the
    // worklist actually executed, DOM-typed receiver or
    // not. Populated by applySetProp; read by source-rewrite
    // consumers to avoid rewriting walked plain-object writes.
    walkedHtmlSites: [],
    // Pre-extracted static HTML & CSS resource inventory (D11.1: engine
    // tokenizes HTML once so consumers never re-tokenize HTML files).
    htmlResources: {
      directives: [],
      cssTexts: [],
      scripts: [],
      hasInlineScript: false,
      hasInlineStyle: false,
      hasInlineHandler: false,
      hasJavascriptUrl: false,
      hasSrcdoc: false,
    },
    stringLiterals: [],
    domMutations: [],
    mayBe: Object.create(null),
    bindings: Object.create(null),
    callGraph: { nodes: [], edges: [] },
    reachability: new Map(),
    assumptions: [],
    // Assumptions the consumer explicitly rejected via
    // options.accept. Empty unless the consumer opted in to
    // strict-mode rejection. Presence sets partial = true.
    rejectedAssumptions: [],
    warnings: [],
    partial: false,
    sourceSchema: Object.create(null),
    symbolTable: Object.create(null),
    solveWitness: null,
  };
  trace.solveWitness = (formula, opts) => Z3.solveWitness(formula, trace.symbolTable, opts);

  const assumptions = new AssumptionTracker();

  if (watchers && typeof watchers.onAssumption === 'function') {
    const origRaise = assumptions.raise.bind(assumptions);
    assumptions.raise = function (...args) {
      const a = origRaise(...args);
      watchers.onAssumption(a);
      return a;
    };
  }

  const externalLoader = createExternalLoader(options);
  const moduleScanQueue = [];
  const scannedModuleFiles = new Set();

  // Extract inline <script> content from HTML files so the
  // walker sees the JS. Skip non-JS data/template scripts
  // (e.g. type="text/template", "application/ld+json", "importmap").
  // Group multiple inline scripts from the same HTML file so
  // they share global scope in document order just as in a browser.
  const extracted = Object.create(null);
  const inlineOrigin = Object.create(null);
  const htmlScriptGroups = Object.create(null);
  const htmlDomIndex = {
    byId: new Map(),
    byClass: new Map(),
    byName: new Map(),
  };
  function recordDomIndexTag(map, key, tag) {
    if (!key || !tag) return;
    let set = map.get(key);
    if (!set) { set = new Set(); map.set(key, set); }
    set.add(tag);
  }
  function indexHtmlDomTokens(toks) {
    for (let ti = 0; ti < toks.length; ti++) {
      const tok = toks[ti];
      if ((tok.type !== 'start' && tok.type !== 'self') || !tok.tagName || !tok.attrs || tok.attrs.length === 0) continue;
      const tagLower = tok.tagName.toLowerCase();
      for (const attr of tok.attrs) {
        if (!attr || !attr.name || !attr.value) continue;
        const an = attr.name.toLowerCase();
        if (an === 'id') {
          recordDomIndexTag(htmlDomIndex.byId, attr.value.trim(), tagLower);
        } else if (an === 'name') {
          recordDomIndexTag(htmlDomIndex.byName, attr.value.trim(), tagLower);
        } else if (an === 'class') {
          for (const cls of attr.value.trim().split(/\s+/)) {
            if (cls) recordDomIndexTag(htmlDomIndex.byClass, cls, tagLower);
          }
        }
      }
    }
  }
  if (Array.isArray(options.htmlSchemaSources)) {
    for (const hs of options.htmlSchemaSources) {
      if (typeof hs === 'string' && hs.length > 0) {
        indexHtmlDomTokens(HTML.tokenize(hs));
      }
    }
  }
  function collectHtmlResources(initialFile, initialTokens, htmlResources) {
    const htmlQueue = [{ file: initialFile, tokens: initialTokens }];
    // Nested srcdoc documents are walked however deep they go: each is
    // strictly smaller than the attribute that holds it, and a document
    // already queued is not queued again.
    const queuedSrcdocs = new Set();
    for (let qi = 0; qi < htmlQueue.length; qi++) {
      const hf = htmlQueue[qi];
      const tokens = hf.tokens || HTML.tokenize(hf.content, { context: '#document' });
      for (let ti = 0; ti < tokens.length; ti++) {
        const tok = tokens[ti];
        if (tok.type !== 'start' && tok.type !== 'self') continue;
        const site = { file: hf.file, pos: tok.start, endPos: tok.end, line: 0, col: 0 };
        const attrs = Object.create(null);
        for (const a of tok.attrs || []) {
          const aname = a.name ? a.name.toLowerCase() : '';
          if (!aname) continue;
          if (!(aname in attrs)) attrs[aname] = a.value;
          if (aname.length > 2 && aname.slice(0, 2) === 'on') {
            htmlResources.hasInlineHandler = true;
          } else if (aname === 'style') {
            htmlResources.hasInlineStyle = true;
            if (a.value) {
              htmlResources.cssTexts.push({ css: String(a.value), site, source: 'html-inline-style' });
            }
          } else if ((aname === 'href' || aname === 'action' || aname === 'formaction') &&
                     HTML.isJavascriptUrl(a.value)) {
            htmlResources.hasJavascriptUrl = true;
          }
        }
        const tag = tok.tagName ? tok.tagName.toLowerCase() : '';
        if (tag === 'script') {
          // An SVG <script> is loaded from (xlink:)href, not src.
          const scriptUrl = tok.ns === 'svg' ? (attrs.href || attrs['xlink:href']) : attrs.src;
          if (scriptUrl) {
            htmlResources.directives.push({ directive: 'script-src', url: scriptUrl, site, source: 'html' });
          } else if (tok.type === 'start' && isExecutableScriptAttrs(tok.attrs)) {
            let body = '';
            for (let k = ti + 1; k < tokens.length; k++) {
              if (tokens[k].type === 'end' && tokens[k].tagName && tokens[k].tagName.toLowerCase() === 'script') break;
              if (tokens[k].type === 'text') body += tokens[k].value;
            }
            if (body.trim().length > 0) htmlResources.hasInlineScript = true;
          }
        } else if (tag === 'style') {
          let body = '';
          for (let k = ti + 1; k < tokens.length; k++) {
            if (tokens[k].type === 'end' && tokens[k].tagName && tokens[k].tagName.toLowerCase() === 'style') break;
            if (tokens[k].type === 'text') body += tokens[k].value;
          }
          if (body.trim().length > 0) {
            htmlResources.hasInlineStyle = true;
            htmlResources.cssTexts.push({ css: body, site, source: 'html-style' });
          }
        } else if (tag === 'link' && attrs.href) {
          const rel = String(attrs.rel || '').toLowerCase();
          const asAttr = String(attrs.as || '').toLowerCase();
          if (asAttr === 'font') {
            htmlResources.directives.push({ directive: 'font-src', url: attrs.href, site, source: 'html' });
          } else if (rel.indexOf('stylesheet') >= 0 || asAttr === 'style') {
            htmlResources.directives.push({ directive: 'style-src', url: attrs.href, site, source: 'html' });
          } else if (rel.indexOf('icon') >= 0 || asAttr === 'image') {
            htmlResources.directives.push({ directive: 'img-src', url: attrs.href, site, source: 'html' });
          } else if (asAttr === 'script') {
            htmlResources.directives.push({ directive: 'script-src', url: attrs.href, site, source: 'html' });
          }
        } else if (tag === 'img') {
          if (attrs.src) {
            htmlResources.directives.push({ directive: 'img-src', url: attrs.src, site, source: 'html' });
          }
          if (attrs.srcset) {
            for (const cand of attrs.srcset.split(',')) {
              const urlPart = cand.trim().split(/\s+/)[0];
              if (urlPart) {
                htmlResources.directives.push({ directive: 'img-src', url: urlPart, site, source: 'html' });
              }
            }
          }
        } else if (tag === 'iframe' || tag === 'frame') {
          if (attrs.src) {
            htmlResources.directives.push({ directive: 'frame-src', url: attrs.src, site, source: 'html' });
          }
          if ('srcdoc' in attrs) {
            htmlResources.hasSrcdoc = true;
            if (attrs.srcdoc && !queuedSrcdocs.has(String(attrs.srcdoc))) {
              queuedSrcdocs.add(String(attrs.srcdoc));
              htmlQueue.push({ file: hf.file, content: String(attrs.srcdoc), tokens: null });
            }
          }
        } else if (tag === 'object' && attrs.data) {
          htmlResources.directives.push({ directive: 'object-src', url: attrs.data, site, source: 'html' });
        } else if (tag === 'embed' && attrs.src) {
          htmlResources.directives.push({ directive: 'object-src', url: attrs.src, site, source: 'html' });
        } else if (tag === 'form' && attrs.action) {
          htmlResources.directives.push({ directive: 'form-action', url: attrs.action, site, source: 'html' });
        } else if ((tag === 'button' || tag === 'input') && attrs.formaction) {
          htmlResources.directives.push({ directive: 'form-action', url: attrs.formaction, site, source: 'html' });
        } else if (tag === 'base' && attrs.href) {
          htmlResources.directives.push({ directive: 'base-uri', url: attrs.href, site, source: 'html' });
        } else if (tag === 'audio' || tag === 'video' || tag === 'source' || tag === 'track') {
          if (attrs.src) {
            htmlResources.directives.push({ directive: 'media-src', url: attrs.src, site, source: 'html' });
          }
          if (attrs.poster) {
            htmlResources.directives.push({ directive: 'img-src', url: attrs.poster, site, source: 'html' });
          }
        }
      }
    }
  }
  const NON_JS_ASSET_RE = /\.(css|scss|less|sass|svg|json|txt|md|xml|map|wasm|png|jpe?g|gif|webp|ico|woff2?|ttf|otf|eot)$/i;
  for (const filename of Object.keys(files)) {
    if (!/\.html?$/i.test(filename)) {
      if (/\.css$/i.test(filename) && typeof files[filename] === 'string') {
        trace.htmlResources.cssTexts.push({
          css: files[filename],
          site: { file: filename, pos: 0, endPos: files[filename].length, line: 1, col: 0 },
          source: 'css-file',
        });
        continue;
      }
      if (NON_JS_ASSET_RE.test(filename)) continue;
      extracted[filename] = files[filename];
      continue;
    }
    const htmlSource = files[filename];
    const toks = HTML.tokenize(htmlSource, { context: '#document' });
    indexHtmlDomTokens(toks);
    collectHtmlResources(filename, toks, trace.htmlResources);
    let idx = 0;
    let hIdx = 0;
    const base = filename.replace(/\.html?$/i, '');
    const group = [];
    const handlerSynths = [];
    // The document itself, then — depth first, at the place of its
    // `<iframe>` — every static `srcdoc` document nested in it. Each is
    // tokenized as a document, so one set of rules decides what executes
    // at every level.
    const docStack = [{ toks, at: 0, host: null, seen: null, baseHref: null }];
    while (docStack.length > 0) {
      const doc = docStack[docStack.length - 1];
      if (doc.at >= doc.toks.length) {
        docStack.pop();
        continue;
      }
      const dtoks = doc.toks;
      const i = doc.at++;
      const t = dtoks[i];
      if (t.type !== 'start' && t.type !== 'self') continue;
      // A tag the tree builder dropped creates no element, and the
      // contents of a <template> are inert: neither can run script.
      if (t.ignored || t.inert) continue;
      // Sites inside a srcdoc document are reported at its <iframe> tag.
      const siteTok = doc.host || t;
      const linesBeforeTag = countNewlines(htmlSource, 0, siteTok.start || 0);
      if (t.tagName === 'base' && !t.ns && doc.baseHref === null) {
        const hrefAttr = t.attrs.find(a => a.name === 'href');
        if (hrefAttr) doc.baseHref = String(hrefAttr.value);
      }
      if (t.tagName === 'script' && t.ns !== 'mathml') {
        // An SVG <script> names its external file with (xlink:)href;
        // `src` means nothing there.
        const srcAttr = t.ns === 'svg'
          ? (t.attrs.find(a => a.name === 'href') || t.attrs.find(a => a.name === 'xlink:href'))
          : t.attrs.find(a => a.name === 'src');
        if (srcAttr) {
          if (isExecutableScriptAttrs(t.attrs)) {
            const isMod = isModuleScriptAttrs(t.attrs);
            const integAttr = t.attrs.find(a => a.name === 'integrity');
            const corsAttr = t.attrs.find(a => a.name === 'crossorigin');
            const asyncAttr = t.attrs.find(a => a.name === 'async');
            const deferAttr = t.attrs.find(a => a.name === 'defer');
            const scriptSite = {
              file: filename,
              pos: siteTok.start || 0,
              endPos: siteTok.end || siteTok.start || 0,
              line: linesBeforeTag + 1,
              col: 0,
            };
            // Relative URLs resolve against the document's <base href>.
            const target = scriptUrlWithBase(filename, doc.baseHref, srcAttr.value);
            const resolved = target.file !== null
              ? resolveLocalScriptPath(target.file, srcAttr.value, files)
              : null;
            if (resolved) {
              trace.htmlResources.scripts.push({
                url: srcAttr.value,
                resolvedUrl: null,
                resolvedPath: resolved,
                fromFile: filename,
                kind: 'html-script',
                isModule: isMod,
                integrity: integAttr ? String(integAttr.value || '') : null,
                crossorigin: corsAttr ? String(corsAttr.value || '') : null,
                async: !!asyncAttr,
                defer: !!deferAttr,
                status: 'local',
                error: null,
                site: scriptSite,
              });
              if (!isMod && !group.includes(resolved)) {
                group.push(resolved);
              }
            } else {
              const outcome = await externalLoader.resolveAndLoad(target.url, {
                fromFile: filename,
                kind: 'html-script',
                isModule: isMod,
                integrity: integAttr ? String(integAttr.value || '') : null,
                crossorigin: corsAttr ? String(corsAttr.value || '') : null,
              });
              if (outcome.status === 'fetched' && typeof outcome.source === 'string') {
                const fetchedKey = outcome.resolvedUrl || srcAttr.value;
                extracted[fetchedKey] = outcome.source;
                if (!(fetchedKey in files)) files[fetchedKey] = outcome.source;
                trace.htmlResources.scripts.push({
                  url: srcAttr.value,
                  resolvedUrl: outcome.resolvedUrl,
                  resolvedPath: fetchedKey,
                  fromFile: filename,
                  kind: 'html-script',
                  isModule: isMod,
                  integrity: integAttr ? String(integAttr.value || '') : null,
                  crossorigin: corsAttr ? String(corsAttr.value || '') : null,
                  async: !!asyncAttr,
                  defer: !!deferAttr,
                  status: 'fetched',
                  error: null,
                  site: scriptSite,
                });
                if (!isMod) {
                  if (!group.includes(fetchedKey)) group.push(fetchedKey);
                } else {
                  moduleScanQueue.push(fetchedKey);
                }
              } else {
                trace.htmlResources.scripts.push({
                  url: srcAttr.value,
                  resolvedUrl: outcome.resolvedUrl,
                  resolvedPath: null,
                  fromFile: filename,
                  kind: 'html-script',
                  isModule: isMod,
                  integrity: integAttr ? String(integAttr.value || '') : null,
                  crossorigin: corsAttr ? String(corsAttr.value || '') : null,
                  async: !!asyncAttr,
                  defer: !!deferAttr,
                  status: outcome.status,
                  error: outcome.error || null,
                  site: scriptSite,
                });
                assumptions.raise(
                  REASONS.EXTERNAL_MODULE,
                  'external script `' + srcAttr.value + '` was not analyzed' +
                    (outcome.error ? ' (' + outcome.error + ')' : ' (pass fetchExternal: true or loadExternal to analyze)'),
                  scriptSite
                );
              }
            }
          }
          continue;
        }
        if (t.type !== 'start' || !isExecutableScriptAttrs(t.attrs)) continue;
        // Collect the script's text.
        let body = '';
        let bodyStart = -1;
        let j = i + 1;
        if (t.ns === 'svg') {
          // In foreign content the text is ordinary (entity-decoded)
          // text and CDATA sections, up to the next tag.
          for (; j < dtoks.length; j++) {
            const kind = dtoks[j].type;
            if (kind === 'text' || kind === 'cdata') {
              if (bodyStart < 0) bodyStart = dtoks[j].start;
              body += dtoks[j].value;
            } else if (kind !== 'comment' && kind !== 'ignored') {
              break;
            }
          }
          doc.at = j;
        } else {
          for (; j < dtoks.length; j++) {
            if (dtoks[j].type === 'end' && dtoks[j].tagName === 'script') break;
            if (dtoks[j].type === 'text') {
              if (bodyStart < 0) bodyStart = dtoks[j].start;
              body += dtoks[j].value;
            }
          }
          doc.at = j + 1;
        }
        if (bodyStart >= 0 && (doc.host ? body.trim().length > 0 : body.length > 0)) {
          const linesBeforeBody = doc.host ? linesBeforeTag : countNewlines(htmlSource, 0, bodyStart);
          const aligned = '\n'.repeat(linesBeforeBody) + body;
          const synth = base + (doc.host ? '.inline.srcdoc.' : '.inline.') + idx + '.js';
          idx++;
          extracted[synth] = aligned;
          inlineOrigin[synth] = filename;
          if (doc.host || !isModuleScriptAttrs(t.attrs)) {
            group.push(synth);
          }
        }
        continue;
      }
      // Extract inline `on*` event handlers and `javascript:` URLs on elements
      // so XSS in HTML attributes is traced alongside `<script>` blocks.
      let nested = null;
      for (const attr of t.attrs) {
        // `ignored`: an attribute of a repeated <html>/<body> tag that the
        // element already had.
        if (!attr || !attr.name || !attr.value || attr.ignored) continue;
        const aname = attr.name;
        if (/^on[a-z0-9_]+$/.test(aname)) {
          const code = attr.value.trim();
          if (!code) continue;
          const evName = aname.slice(2);
          const wrapped = '\n'.repeat(linesBeforeTag) +
            inlineHandlerSource(t.tagName, t.attrs, evName, code);
          const synth = base + '.inline.handler.' + hIdx + '.js';
          hIdx++;
          extracted[synth] = wrapped;
          inlineOrigin[synth] = filename;
          handlerSynths.push(synth);
        } else if (aname === 'srcdoc' && t.tagName === 'iframe' && !t.ns) {
          // A document seen before inside the same outer srcdoc is not
          // walked again.
          const seen = doc.seen || new Set();
          if (!seen.has(attr.value)) {
            seen.add(attr.value);
            nested = {
              toks: HTML.tokenize(attr.value, { context: '#document' }),
              at: 0, host: siteTok, seen, baseHref: doc.baseHref,
            };
          }
        } else {
          for (const url of scriptUrlCandidates(t, aname, attr.value)) {
            const urlBody = HTML.javascriptUrlBody(url);
            if (urlBody === null) continue;
            const code = urlBody.trim();
            if (!code) continue;
            const wrapped = '\n'.repeat(linesBeforeTag) +
              '(function() { ' + code + '\n})();';
            const synth = base + '.inline.handler.' + hIdx + '.js';
            hIdx++;
            extracted[synth] = wrapped;
            inlineOrigin[synth] = filename;
            handlerSynths.push(synth);
          }
        }
      }
      if (nested !== null) docStack.push(nested);
    }
    // Append inline handlers AFTER `<script>` tags so handlers can invoke
    // functions declared later in the same HTML document.
    for (const hs of handlerSynths) group.push(hs);
    if (group.length > 0) htmlScriptGroups[filename] = group;
  }

  for (const k of Object.keys(files)) {
    if (/\.html?$/i.test(k)) delete extracted[k];
  }
  const workingFiles = extracted;

  // Resolve static ES `import` / `export ... from` specifiers that are not in
  // `workingFiles`. When `fetchExternal` or `loadExternal` is enabled, newly
  // fetched modules are queued iteratively so transitive remote imports resolve
  // cleanly (cycles terminate via `scannedModuleFiles`). Unresolved specifiers
  // record an entry in `trace.htmlResources.scripts` and raise EXTERNAL_MODULE.
  // `file:pos` of every import statement whose module could not be
  // provided — values bound by those imports are external code.
  const externalImportSites = new Set();
  for (const fn of Object.keys(workingFiles)) {
    moduleScanQueue.push(fn);
  }
  while (moduleScanQueue.length > 0) {
    const fn = moduleScanQueue.shift();
    if (scannedModuleFiles.has(fn)) continue;
    scannedModuleFiles.add(fn);
    const src = workingFiles[fn];
    if (!src || (src.indexOf('import') < 0 && src.indexOf('export') < 0)) continue;
    const foundSpecs = scanStaticModuleSpecifiers(src, fn);
    for (let si = 0; si < foundSpecs.length; si++) {
      const { spec, pos: impPos, endPos: impEndPos, isDynamic } = foundSpecs[si];
      if (!spec || isDynamic) continue;
      if (resolveRelativeModulePath(fn, spec, workingFiles)) continue;
      const impSite = remapLocation({
        file: fn,
        pos: impPos,
        endPos: impEndPos,
        line: countNewlines(src, 0, impPos) + 1,
        col: 0,
      }, inlineOrigin);
      const outcome = await externalLoader.resolveAndLoad(spec, {
        fromFile: fn,
        kind: 'es-import',
        isModule: true,
      });
      if (outcome.status === 'fetched' && typeof outcome.source === 'string') {
        const fetchedKey = outcome.resolvedUrl || spec;
        if (!(fetchedKey in files)) files[fetchedKey] = outcome.source;
        if (!(fetchedKey in workingFiles)) {
          workingFiles[fetchedKey] = outcome.source;
          moduleScanQueue.push(fetchedKey);
        }
        trace.htmlResources.scripts.push({
          url: spec,
          resolvedUrl: outcome.resolvedUrl,
          resolvedPath: fetchedKey,
          fromFile: impSite.file,
          kind: 'es-import',
          isModule: true,
          integrity: null,
          crossorigin: null,
          async: false,
          defer: false,
          status: 'fetched',
          error: null,
          site: impSite,
        });
      } else {
        trace.htmlResources.scripts.push({
          url: spec,
          resolvedUrl: outcome.resolvedUrl,
          resolvedPath: null,
          fromFile: impSite.file,
          kind: 'es-import',
          isModule: true,
          integrity: null,
          crossorigin: null,
          async: false,
          defer: false,
          status: outcome.status,
          error: outcome.error || null,
          site: impSite,
        });
        externalImportSites.add(fn + ':' + impPos);
        assumptions.raise(
          REASONS.EXTERNAL_MODULE,
          'external ES module `' + spec + '` was not analyzed' +
            (outcome.error ? ' (' + outcome.error + ')' : ' (pass fetchExternal: true or loadExternal to analyze)'),
          impSite
        );
      }
    }
  }

  const solverCheckPathSat = smtSkipped
    ? null
    : (formula) => Z3.checkPathSat(formula, smtTimeoutMs);

  // Assemble the list of walk units. Each unit is either a single
  // file (`order: null`) or an ordered shared-scope bundle
  // (`order: string[]`) lowered via `buildProjectModule`.
  const walkUnits = [];
  if (Array.isArray(options.project)) {
    const expandedOrder = [];
    const seen = new Set();
    for (const entry of options.project) {
      if (htmlScriptGroups[entry]) {
        for (const s of htmlScriptGroups[entry]) {
          if (!seen.has(s)) { seen.add(s); expandedOrder.push(s); }
        }
      } else if (workingFiles[entry] != null) {
        if (!seen.has(entry)) { seen.add(entry); expandedOrder.push(entry); }
      }
    }
    if (expandedOrder.length > 0) {
      walkUnits.push({ name: expandedOrder[0], order: expandedOrder });
    }
  } else {
    const groupedSynths = new Set();
    for (const htmlFile of Object.keys(htmlScriptGroups)) {
      const grp = htmlScriptGroups[htmlFile];
      if (grp.length > 1) {
        for (const s of grp) groupedSynths.add(s);
        walkUnits.push({ name: grp[0], order: grp, isEsModuleGroup: false });
      }
    }

    // Group ES module files connected by relative `import` / `export ... from`
    // edges into topologically ordered module graphs (dependencies before
    // importers) so cross-file named/default/namespace/re-export bindings wire
    // up automatically without requiring callers to pass `options.project`.
    const depMap = new Map();
    const undir = new Map();
    const esNodes = new Set();
    for (const fn of Object.keys(workingFiles)) {
      if (groupedSynths.has(fn)) continue;
      const deps = extractStaticModuleDeps(fn, workingFiles[fn], workingFiles);
      if (deps.length > 0) {
        const filteredDeps = deps.filter(d => !groupedSynths.has(d));
        if (filteredDeps.length > 0) {
          depMap.set(fn, filteredDeps);
          esNodes.add(fn);
          if (!undir.has(fn)) undir.set(fn, new Set());
          for (const d of filteredDeps) {
            esNodes.add(d);
            undir.get(fn).add(d);
            if (!undir.has(d)) undir.set(d, new Set());
            undir.get(d).add(fn);
          }
        }
      }
    }
    const visitedComp = new Set();
    for (const seed of esNodes) {
      if (visitedComp.has(seed)) continue;
      // Collect connected component via BFS.
      const comp = [];
      const queue = [seed];
      visitedComp.add(seed);
      while (queue.length > 0) {
        const cur = queue.shift();
        comp.push(cur);
        const nbrs = undir.get(cur);
        if (nbrs) {
          for (const nb of nbrs) {
            if (!visitedComp.has(nb)) {
              visitedComp.add(nb);
              queue.push(nb);
            }
          }
        }
      }
      // Topological sort (post-order DFS over `depMap`, gracefully breaking cycles).
      const ordered = [];
      const perm = new Set();
      const temp = new Set();
      for (const node of comp) {
        if (perm.has(node)) continue;
        const dfsStack = [{ name: node, expanded: false }];
        while (dfsStack.length > 0) {
          const item = dfsStack.pop();
          if (item.expanded) {
            if (!perm.has(item.name)) {
              perm.add(item.name);
              temp.delete(item.name);
              ordered.push(item.name);
            }
            continue;
          }
          if (perm.has(item.name) || temp.has(item.name)) continue;
          temp.add(item.name);
          dfsStack.push({ name: item.name, expanded: true });
          const deps = depMap.get(item.name) || [];
          for (let di = deps.length - 1; di >= 0; di--) {
            if (!perm.has(deps[di]) && !temp.has(deps[di])) {
              dfsStack.push({ name: deps[di], expanded: false });
            }
          }
        }
      }
      if (ordered.length > 1) {
        for (const m of ordered) groupedSynths.add(m);
        walkUnits.push({
          name: ordered[ordered.length - 1],
          order: ordered,
          isEsModuleGroup: true,
        });
      }
    }

    for (const fn of Object.keys(workingFiles)) {
      if (groupedSynths.has(fn)) continue;
      walkUnits.push({ name: fn, order: null, isEsModuleGroup: false });
    }
  }

  let globalNextFlowId = 1;
  let globalNextSymId = 0;

  for (const unit of walkUnits) {
    const filename = unit.name;
    let module = null;
    // Code written as a string literal (`eval("…")`) is inlined while
    // the IR is built. If such a string does not parse or lower, the
    // build is repeated with inlining off: those sites stay calls
    // (the engine raises `code-from-data` there) and the rest of the
    // file is analysed as usual.
    let inlineLiterals = true;
    while (module === null) {
      InlineCode.configure(inlineLiterals);
      try {
        if (unit.order) {
          const projectFiles = Object.create(null);
          for (const p of unit.order) {
            if (workingFiles[p] != null) projectFiles[p] = workingFiles[p];
          }
          module = buildProjectModule(projectFiles, unit.order, filename, {
            isEsModuleGroup: !!unit.isEsModuleGroup,
          });
        } else {
          module = buildModule(workingFiles[filename], filename);
        }
      } catch (e) {
        if (inlineLiterals && InlineCode.sitesAttempted() > 0) {
          inlineLiterals = false;
          continue;
        }
        trace.partial = true;
        trace.warnings.push({
          severity: 'error',
          message: 'parse/IR error: ' + e.message,
          file: filename,
          stack: e.stack,
        });
        assumptions.raise(
          REASONS.UNIMPLEMENTED,
          'parse/IR error: ' + e.message,
          { file: filename, line: 0, col: 0, pos: 0 },
          { severity: SEVERITIES.SOUNDNESS }
        );
        break;
      }
    }
    InlineCode.configure(true);
    if (module === null) continue;

    if (module && module.assumptions && module.assumptions.length > 0) {
      for (const a of module.assumptions) {
        assumptions.raise(a.reason, a.details, a.loc, a.extra || undefined);
      }
    }

    if (!accept.has(REASONS.SUMMARY_REUSED)) {
      for (const fn of module.functions) {
        if (fn._summaryCache) fn._summaryCache = new Map();
      }
    }

    const ctx = {
      module,
      assumptions,
      typeDB: options.typeDB || DEFAULT_TYPEDB,
      nextObjId: 0,
      nextSymId: globalNextSymId,
      taintEnabled: options.taint !== false,
      onCall: (watchers && typeof watchers.onCall === 'function') ? watchers.onCall : null,
      onFinding: (watchers && typeof watchers.onFinding === 'function') ? watchers.onFinding : null,
      taintFlows: [],
      taintEscapes: [],
      externalImportSites,
      innerHtmlAssignments: [],
      walkedHtmlSites: [],
      calls: [],
      stringLiterals: [],
      domMutations: [],
      nextFlowId: globalNextFlowId,
      smtTimeoutMs,
      solverCheckPathSat,
      accept,
      htmlDomIndex,
    };

    // Root modules of this unit: those no other module of the unit imports.
    let unitRootFiles = null;
    if (unit.order && unit.isEsModuleGroup) {
      const imported = new Set();
      for (const f of unit.order) {
        for (const dep of extractStaticModuleDeps(f, workingFiles[f], workingFiles)) imported.add(dep);
      }
      unitRootFiles = new Set(unit.order.filter(f => !imported.has(f)));
    }

    const initialState = D.createState();
    let result;
    // Boundary: worklist / transfer function errors. Same
    // dual-visibility rule as above — warning + soundness
    // assumption.
    try {
      // The whole unit pass (top level + callback fixpoint) repeats only
      // when a top-level wait read a promise that a later callback
      // settled with more than the wait saw: an wait cannot be
      // resumed on its own, so the job containing it is walked again.
      // Promise boxes only grow, so this terminates with the lattice.
      for (;;) {
        ctx._awaitReads = null;
        // Pass 0: module top. During this walk, every callback
        // registration (addEventListener, .then, setTimeout-
        // with-function, etc.) records a CallbackRegistration on
        // ctx._registeredCallbacks — but walkCallback no longer
        // WALKS the callback here. The fixpoint loop below walks
        // every registered callback repeatedly against the
        // accumulated post-top heap until the global state stops
        // changing.
        //
        // An uncaught throw ends the top-level job, not the program:
        // what it did before throwing persists, and every callback
        // it registered still runs (see "Jobs" above).
        ctx._inTopLevelWalk = true;
        try {
          result = await analyseFunction(module, module.top, initialState, ctx);
        } finally {
          ctx._inTopLevelWalk = false;
        }
        if (result.thrownStates && result.thrownStates.length > 0) {
          const topEnd = jobEndState(D, result);
          if (topEnd) result = Object.assign({}, result, { exitState: topEnd });
        }
        // Entry points: exports and functions published on the global
        // object join the registered callbacks.
        if (result.exitState) {
          const withEntries = await registerEntryPoints(
            ctx, result.exitState,
            exportedEntryPoints(D, module, result.exitState, unitRootFiles)
              .concat(globalEntryPoints(D, result.exitState, module))
          );
          if (withEntries !== result.exitState) {
            result = Object.assign({}, result, { exitState: withEntries });
          }
        }

        // Pass 1..N: whole-program fixpoint. Every registered
        // callback re-walks with the current persistedState; its
        // exit state joins in on the first pass, then WIDENS on
        // every subsequent pass. The loop terminates when no
        // callback's walk adds new state (fixpoint reached).
        //
        // Termination is STRUCTURAL, not capped by a magic
        // iteration count:
        //
        //   * On iteration 1 we pure-join each callback's exit
        //     into persistedState — standard abstract-interpretation
        //     gathering step.
        //   * On iteration 2+ we widen instead of joining.
        //     src/domain.js's `widen` operator satisfies the
        //     widening-theorem contract: chains under widen have
        //     FINITE HEIGHT (interval bounds fold to ±∞ in one
        //     step; OneOf unions cap structurally via the domain's
        //     lattice, not a numeric cap; object shapes saturate
        //     to opaque).
        //   * Therefore the chain persisted_1 ⊑ persisted_2 ⊑ ...
        //     stabilises in a bounded number of steps bounded by
        //     the lattice height — a STRUCTURAL property of the
        //     program, not a tuned constant.
        //
        // When the fixpoint widens at all, we raise a single
        // LOOP_WIDENING assumption so consumers running with
        // exact mode (accept set without loop-widening) see that
        // precision was traded for termination. The details
        // string names the fixpoint loop so it's distinguishable
        // from in-function loop widening.
        //
        // State channels covered by this loop: addEventListener /
        // onclick / timers / rAF / MutationObserver /
        // BroadcastChannel / service worker message / Promise
        // .then/.catch/.finally / module-level globals / closure-
        // captured state / class instance state / exported
        // entry points.
        //
        // Not covered: DOM as a state channel (opaque with a
        // 'dom-state' label today) and symbolic heap values
        // (path conditions carrying preconditions across
        // handlers). Both are additive improvements.
        let persistedState = result.exitState;
        if (persistedState && module.top && module.top._finalSlotRegs) {
          const topEnvFields = Object.create(null);
          let anyTopSlot = false;
          for (const sk in module.top._finalSlotRegs) {
            const v = D.getReg(persistedState, module.top._finalSlotRegs[sk]);
            if (v && v.kind !== D.V.BOTTOM) {
              topEnvFields[sk] = v;
              anyTopSlot = true;
            }
          }
          if (anyTopSlot) {
            const topEnvCell = Object.freeze({
              kind: 'Env',
              fields: Object.freeze(topEnvFields),
              typeName: null,
              origin: null,
            });
            persistedState = D.withHeap(
              persistedState,
              D.overlaySet(persistedState.heap, 'env:' + module.top.id, topEnvCell)
            );
          }
        }
        const callbacks = ctx._registeredCallbacks || [];
        if (callbacks.length > 0 && persistedState) {
          let iter = 0;
          let fixpointWidened = false;
          while (true) {
            iter++;
            let iterChanged = false;
            const applyWiden = iter > 1;
            // Promise boxes live outside the abstract state: a callback
            // that settled one changed what other reactions will read,
            // so another pass is needed even if the heap did not move.
            const promiseEpochAtStart = ctx._promiseEpoch || 0;
            for (const cb of callbacks) {
              if (cb.opaqueFallback && cb.fn &&
                  (!cb.fn.params || cb.fn.params.length === 0) &&
                  ctx._syncInvokedZeroArgFns && ctx._syncInvokedZeroArgFns.has(cb.fn.id)) {
                continue;
              }
              if (cb.onlyIfUncalled && cb.fn && ctx._invokedFns && ctx._invokedFns.has(cb.fn.id)) {
                continue;
              }
              let cbResult = null;
              try {
                cbResult = await walkRegisteredCallback(ctx, cb, persistedState);
              } catch (cbErr) {
                trace.partial = true;
                trace.warnings.push({
                  severity: 'error',
                  message: 'callback fixpoint walk error: ' + cbErr.message,
                  file: filename,
                  stack: cbErr.stack,
                });
                assumptions.raise(
                  REASONS.UNIMPLEMENTED,
                  'callback walk failure: ' + cbErr.message,
                  cb.registrationLoc || { file: filename, line: 0, col: 0, pos: 0 },
                  { severity: SEVERITIES.SOUNDNESS }
                );
                continue;
              }
              // A handler that ends in an uncaught throw still leaves
              // behind whatever it wrote before throwing.
              const cbEnd = jobEndState(D, cbResult);
              if (!cbEnd) continue;
              // Only gather live shared heap effects into persistedState —
              // a callback's local SSA registers and unreachable temporary
              // heap allocations are private to its own frame and must not
              // pollute `persistedState`.
              const prunedHeap = pruneUnreachableHeapCells(
                cbEnd.heap, persistedState.regs, callbacks, promiseBoxRoots(ctx)
              );
              const cbHeapState = Object.freeze({
                regs: persistedState.regs,
                heap: prunedHeap,
                path: cbEnd.path,
                effects: cbEnd.effects,
                assumptionIds: cbEnd.assumptionIds,
                callStack: persistedState.callStack,
                _frozen: true,
              });
              // Gather, not plain join: heap cells the callback
              // constrained symbolically keep their formula so a
              // later handler's guard on that cell carries the
              // prerequisite into its path condition. See
              // domain.gatherStates for why that is sound here.
              const merged = applyWiden
                ? D.gatherWidenStates(persistedState, cbHeapState)
                : D.gatherStates(persistedState, cbHeapState);
              if (!D.stateLeq(merged, persistedState)) {
                persistedState = merged;
                iterChanged = true;
                if (applyWiden) fixpointWidened = true;
              }
            }
            if ((ctx._promiseEpoch || 0) !== promiseEpochAtStart) iterChanged = true;
            // A callback may publish further entry points on the global object.
            const nCallbacks = callbacks.length;
            const withEntries = await registerEntryPoints(ctx, persistedState, globalEntryPoints(D, persistedState, module));
            if (withEntries !== persistedState) {
              persistedState = D.joinStates(persistedState, withEntries);
              iterChanged = true;
            }
            if (callbacks.length !== nCallbacks) iterChanged = true;
            if (!iterChanged) break;
          }
          if (fixpointWidened) {
            assumptions.raise(
              REASONS.LOOP_WIDENING,
              'whole-program fixpoint over registered callbacks widened ' +
              'to guarantee termination; per-iteration lattice growth ' +
              'was collapsed structurally via the domain widening operator',
              { file: filename, line: 0, col: 0, pos: 0 }
            );
          }
          result = Object.assign({}, result, { exitState: persistedState });
        }
        if (!hasStaleAwaitReads(ctx)) break;
      }

      // Opt-in uncalled-function TypeDB pass (used by dom-convert so even
      // uncalled helpers receive full TypeDB resolution for DOM vs plain-object
      // discrimination without emitting reachable taint flows or assumptions).
      if (options.includeUncalledFunctions && module.functions && result && result.exitState) {
        const savedFlows = ctx.taintFlows;
        const savedCalls = ctx.calls;
        const savedCallsByKey = ctx._callsByKey;
        const savedDomMut = ctx.domMutations;
        const savedAssumptions = ctx.assumptions;
        const savedCbs = ctx._registeredCallbacks;
        const savedStrLits = ctx.stringLiterals;
        const uncalledCalls = [];
        try {
          ctx.taintFlows = [];
          ctx.domMutations = [];
          ctx.assumptions = new AssumptionTracker();
          ctx._registeredCallbacks = [];
          ctx.stringLiterals = [];
          for (const ufn of module.functions) {
            if (!ufn || ufn === module.top || !ufn.cfg) continue;
            if (ufn.cfg._lastReachability && ufn.cfg._lastReachability.get(ufn.cfg.entry) === 'reachable') {
              continue;
            }
            const prevReach = ufn.cfg._lastReachability;
            let uInit = D.createStateSharingHeap(result.exitState);
            const uLoc = ufn.loc || { file: filename, line: 0, col: 0, pos: 0 };
            if (Array.isArray(ufn.params)) {
              for (const pReg of ufn.params) {
                uInit = D.setReg(uInit, pReg, D.opaque([], null, uLoc));
              }
            }
            if (Array.isArray(ufn.captures) && result.exitState.regs) {
              for (const cap of ufn.captures) {
                if (!cap || cap.innerReg == null) continue;
                const outerV = cap.finalOuterReg != null
                  ? D.getReg(result.exitState, cap.finalOuterReg)
                  : (cap.outerReg != null ? D.getReg(result.exitState, cap.outerReg) : null);
                if (outerV && outerV.kind !== D.V.BOTTOM) {
                  uInit = D.setReg(uInit, cap.innerReg, outerV);
                }
              }
            }
            ctx.calls = [];
            ctx._callsByKey = new Map();
            try {
              await analyseFunction(module, ufn, uInit, ctx);
            } finally {
              ufn.cfg._lastReachability = prevReach;
            }
            for (const uc of ctx.calls) {
              uncalledCalls.push(Object.assign({}, uc, { reachability: 'unreachable' }));
            }
          }
        } finally {
          ctx.taintFlows = savedFlows;
          ctx.calls = savedCalls;
          ctx._callsByKey = savedCallsByKey;
          ctx.domMutations = savedDomMut;
          ctx.assumptions = savedAssumptions;
          ctx._registeredCallbacks = savedCbs;
          ctx.stringLiterals = savedStrLits;
        }
        for (const uc of uncalledCalls) {
          ctx.calls.push(uc);
        }
      }
    } catch (e) {
      trace.partial = true;
      trace.warnings.push({
        severity: 'error',
        message: 'worklist error: ' + e.message,
        file: filename,
        stack: e.stack,
      });
      assumptions.raise(
        REASONS.UNIMPLEMENTED,
        'worklist error: ' + e.message,
        { file: filename, line: 0, col: 0, pos: 0 },
        { severity: SEVERITIES.SOUNDNESS }
      );
      continue;
    }

    globalNextFlowId = ctx.nextFlowId;
    if (ctx.nextSymId > globalNextSymId) globalNextSymId = ctx.nextSymId;

    if (result.exitState && result.exitState.regs) {
      for (const [reg, value] of overlayEntries(result.exitState.regs)) {
        trace.bindings[reg] = projectValue(value);
      }
    }

    // Named variable value sets (`trace.mayBe` / `query.valueSetOf`).
    if (ctx._fnMayBe) {
      for (const name in ctx._fnMayBe) {
        const projected = projectValue(ctx._fnMayBe[name]);
        trace.mayBe[name] = trace.mayBe[name]
          ? D.join(trace.mayBe[name], projected)
          : projected;
      }
    }
    if (module.top && module.top._finalScope && result.exitState && result.exitState.regs) {
      for (const varName in module.top._finalScope) {
        const reg = module.top._finalScope[varName];
        const val = D.getReg(result.exitState, reg);
        if (!val || val.kind === D.V.BOTTOM) continue;
        const projected = projectValue(val);
        trace.mayBe[varName] = trace.mayBe[varName]
          ? D.join(trace.mayBe[varName], projected)
          : projected;
      }
    }

    // Reachability: record reachability across ALL functions in the
    // module (top-level, nested functions, and callbacks), remapping
    // inline-script filenames back to their originating HTML file.
    for (const fn of module.functions) {
      if (!fn || !fn.cfg) continue;
      for (const [blockId, block] of fn.cfg.blocks) {
        const reached = (fn === module.top && result.blockVariants.has(blockId) && result.blockVariants.get(blockId).length > 0) ||
          !!(ctx._reachedBlocks && ctx._reachedBlocks.has(fn.id + ':' + blockId));
        for (const instr of block.instructions) {
          const rawLoc = module.sourceMap.get(instr._id);
          if (rawLoc) {
            const loc = remapLocation(rawLoc, inlineOrigin);
            trace.reachability.set(loc, reached ? 'reachable' : 'unreachable');
          }
        }
      }
    }

    // Copy taint flows emitted during the walk into the trace.
    // `watchers.onFinding` is fired after Z3 post-pass refutation
    // so streaming consumers never receive refuted dead-branch flows.
    for (const flow of ctx.taintFlows) {
      remapFlowLocations(flow, inlineOrigin);
      trace.taintFlows.push(flow);
    }

    // Taint escapes: same location remapping; ids are trace-global,
    // and `expression` is the source text of the call / assignment.
    for (const esc of ctx.taintEscapes) {
      const rawSite = esc.site;
      const srcText = rawSite && rawSite.file != null ? workingFiles[rawSite.file] : null;
      esc.expression = (typeof srcText === 'string' && rawSite.pos != null && rawSite.endPos != null)
        ? srcText.slice(rawSite.pos, rawSite.endPos)
        : null;
      esc.site = remapLocation(rawSite, inlineOrigin);
      for (const s of esc.source) {
        if (s && s.location) s.location = remapLocation(s.location, inlineOrigin);
        if (s && s.handlerContext) s.handlerContext = remapHandlerContext(s.handlerContext, inlineOrigin);
      }
      esc.id = trace.taintEscapes.length + 1;
      trace.taintEscapes.push(esc);
    }

    if (ctx._symbolTable) {
      for (const name in ctx._symbolTable) {
        if (trace.symbolTable[name]) continue;
        const entry = Object.assign({}, ctx._symbolTable[name]);
        entry.location = remapLocation(entry.location, inlineOrigin);
        if (entry.handlerContext) {
          entry.handlerContext = remapHandlerContext(entry.handlerContext, inlineOrigin);
        }
        trace.symbolTable[name] = entry;
      }
    }

    if (ctx._symChildren) {
      for (const parent in ctx._symChildren) {
        if (!trace.sourceSchema[parent]) {
          trace.sourceSchema[parent] = [];
        }
        const seen = new Set(trace.sourceSchema[parent].map(c => c.name));
        for (const c of ctx._symChildren[parent]) {
          if (!seen.has(c.name)) {
            trace.sourceSchema[parent].push(c);
            seen.add(c.name);
          }
        }
      }
    }

    // Merge multi-variant B4 observations at the same `(file, pos, kind)` site
    // so an empty/static 0-iteration loop variant never masks a dynamic/tainted
    // variant or tricks dom-convert into replacing dynamic HTML with `""`.
    const mergedIhBySite = new Map();
    const mergedIhList = [];
    for (const ih of ctx.innerHtmlAssignments) {
      const siteKey = (ih.location ? ih.location.file + ':' + ih.location.pos : '?') +
        '|' + (ih.kind || ih.prop || '');
      const prev = mergedIhBySite.get(siteKey);
      if (prev) {
        if (ih.value) {
          prev.value = prev.value ? D.join(prev.value, ih.value) : ih.value;
        }
        if (ih.labels && ih.labels.length > 0) {
          const lset = new Set(prev.labels || []);
          for (const l of ih.labels) lset.add(l);
          prev.labels = Array.from(lset).sort();
        }
      } else {
        const entry = Object.assign({}, ih, {
          labels: Array.isArray(ih.labels) ? ih.labels.slice() : [],
        });
        mergedIhBySite.set(siteKey, entry);
        mergedIhList.push(entry);
      }
    }
    for (const ih of mergedIhList) {
      const v = ih.value;
      if (v && v.kind === D.V.CONCRETE && typeof v.value === 'string') {
        ih.parsedHtml = HTML.parse(v.value);
        ih.htmlTokens = HTML.tokenize(v.value);
        ih.concrete = v.value;
      } else {
        ih.parsedHtml = null;
        ih.htmlTokens = null;
        ih.concrete = null;
      }
      remapLocationField(ih, inlineOrigin);
      trace.innerHtmlAssignments.push(ih);
    }

    // Join two trace-projected Values while preserving `.props` snapshots on
    // ObjectRef arguments (so multi-variant `fetch(url, init)` and DOM mutations
    // retain all reachable URLs, headers, and bodies instead of keeping only
    // the first B4 variant).
    function joinSnappedValue(a, b) {
      if (!a) return b;
      if (!b) return a;
      if (a.kind === D.V.OBJECT && b.kind === D.V.OBJECT && a.objId === b.objId &&
          (a.props || b.props || a.entries || b.entries)) {
        const base = D.join(a, b);
        const pa = a.props || Object.create(null);
        const pb = b.props || Object.create(null);
        const mergedProps = Object.create(null);
        for (const k in pa) {
          mergedProps[k] = pb[k] !== undefined ? joinSnappedValue(pa[k], pb[k]) : pa[k];
        }
        for (const k in pb) {
          if (mergedProps[k] === undefined) mergedProps[k] = pb[k];
        }
        const extra = { props: Object.freeze(mergedProps) };
        if (a.entries || b.entries) {
          const emap = new Map();
          for (const e of (a.entries || [])) {
            emap.set(e.key, emap.has(e.key) ? joinSnappedValue(emap.get(e.key), e.value) : e.value);
          }
          for (const e of (b.entries || [])) {
            emap.set(e.key, emap.has(e.key) ? joinSnappedValue(emap.get(e.key), e.value) : e.value);
          }
          const mergedEntries = [];
          for (const [k, v] of emap.entries()) mergedEntries.push(Object.freeze({ key: k, value: v }));
          extra.entries = Object.freeze(mergedEntries);
        }
        return Object.freeze(Object.assign({}, base, extra));
      }
      return D.join(a, b);
    }

    const mergedCallByKey = new Map();
    const dedupCalls = [];
    for (const c of ctx.calls) {
      if (c.site) c.site = remapLocation(c.site, inlineOrigin);
      const ck = (c.site ? c.site.file + ':' + c.site.pos : '?') +
        '|' + ((c.callee && c.callee.typeName) || '') +
        '|' + ((c.callee && (c.callee.methodName || c.callee.calleeName)) || '');
      const prev = mergedCallByKey.get(ck);
      if (prev) {
        const maxLen = Math.max((prev.args && prev.args.length) || 0, (c.args && c.args.length) || 0);
        const nextArgs = new Array(maxLen);
        for (let ai = 0; ai < maxLen; ai++) {
          const pa = prev.args && ai < prev.args.length ? prev.args[ai] : null;
          const ca = c.args && ai < c.args.length ? c.args[ai] : null;
          nextArgs[ai] = (pa && ca) ? joinSnappedValue(pa, ca) : (pa || ca);
        }
        prev.args = nextArgs;
        if (c.thisArg) {
          prev.thisArg = prev.thisArg ? D.join(prev.thisArg, c.thisArg) : c.thisArg;
        }
        if (c.resolved) {
          const pr = prev.resolved;
          if (!pr) {
            prev.resolved = c.resolved;
          } else {
            prev.resolved = Object.freeze({
              isUserClosure: !!(pr.isUserClosure && c.resolved.isUserClosure),
              targetType: pr.targetType || c.resolved.targetType || null,
              prop: pr.prop || c.resolved.prop || null,
              effect: pr.effect || c.resolved.effect || null,
              returnType: pr.returnType || c.resolved.returnType || null,
            });
          }
        }
        prev.pathFormula = D.joinPaths(prev.pathFormula, c.pathFormula);
      } else {
        const entry = Object.assign({}, c, {
          args: Array.isArray(c.args) ? c.args.slice() : [],
        });
        mergedCallByKey.set(ck, entry);
        dedupCalls.push(entry);
        trace.calls.push(entry);
      }
    }

    const seenStrKeys = new Set();
    for (const s of ctx.stringLiterals) {
      if (s.site) s.site = remapLocation(s.site, inlineOrigin);
      remapLocationField(s, inlineOrigin);
      const sk = (s.site ? s.site.file + ':' + s.site.pos : '?') + '|' + (s.context || '') + '|' + s.value;
      if (seenStrKeys.has(sk)) continue;
      seenStrKeys.add(sk);
      trace.stringLiterals.push(s);
    }

    const mergedDomByKey = new Map();
    for (const d of ctx.domMutations) {
      if (d.site) d.site = remapLocation(d.site, inlineOrigin);
      const dk = (d.site ? d.site.file + ':' + d.site.pos : '?') + '|' + (d.kind || '') + '|' + (d.prop || d.method || '');
      const prev = mergedDomByKey.get(dk);
      if (prev) {
        if (d.value) {
          prev.value = prev.value ? D.join(prev.value, d.value) : d.value;
        }
        if (Array.isArray(d.args) || Array.isArray(prev.args)) {
          const maxLen = Math.max((prev.args && prev.args.length) || 0, (d.args && d.args.length) || 0);
          const nextArgs = new Array(maxLen);
          for (let ai = 0; ai < maxLen; ai++) {
            const pa = prev.args && ai < prev.args.length ? prev.args[ai] : null;
            const da = d.args && ai < d.args.length ? d.args[ai] : null;
            nextArgs[ai] = (pa && da) ? joinSnappedValue(pa, da) : (pa || da);
          }
          prev.args = nextArgs;
        }
        if (d.target) {
          prev.target = prev.target ? D.join(prev.target, d.target) : d.target;
        }
        prev.pathFormula = D.joinPaths(prev.pathFormula, d.pathFormula);
      } else {
        const entry = Object.assign({}, d, Array.isArray(d.args) ? { args: d.args.slice() } : {});
        mergedDomByKey.set(dk, entry);
        trace.domMutations.push(entry);
      }
    }

    const seenWalkedKeys = new Set();
    for (const w of ctx.walkedHtmlSites) {
      if (w.file && inlineOrigin[w.file]) {
        w.file = inlineOrigin[w.file];
      }
      const wk = (w.file || '') + ':' + (w.pos != null ? w.pos : -1);
      if (seenWalkedKeys.has(wk)) continue;
      seenWalkedKeys.add(wk);
      trace.walkedHtmlSites.push(w);
    }

    for (const c of dedupCalls) {
      const calleeId = (c.callee.typeName ? c.callee.typeName + '.' : '') +
        (c.callee.methodName || c.callee.calleeName || '<anonymous>');
      if (!trace.callGraph.nodes.some(n => n.id === calleeId)) {
        trace.callGraph.nodes.push({ id: calleeId, kind: 'callee' });
      }
      const callerId = filename;
      if (!trace.callGraph.nodes.some(n => n.id === callerId)) {
        trace.callGraph.nodes.push({ id: callerId, kind: 'file' });
      }
      trace.callGraph.edges.push({
        from: callerId,
        to: calleeId,
        site: c.site,
      });
    }
  }

  if (!smtSkipped) {
    await Z3.refuteTrace(trace, smtTimeoutMs, assumptions);
  } else {
    assumptions.raise(
      REASONS.SMT_SKIPPED,
      'Z3 post-pass refutation skipped because consumer accepted smt-skipped',
      { file: '<solver>', line: 0, col: 0, pos: 0 }
    );
  }

  if (watchers && typeof watchers.onFinding === 'function') {
    for (const flow of trace.taintFlows) {
      watchers.onFinding(flow);
    }
  }

  trace.assumptions = assumptions.snapshot();
  if (Object.keys(inlineOrigin).length > 0) {
    trace.assumptions = trace.assumptions.map((a) => {
      if (!a || !a.location || !inlineOrigin[a.location.file]) return a;
      const clone = Object.assign({}, a);
      clone.location = remapLocation(a.location, inlineOrigin);
      return Object.freeze(clone);
    });
  }

  {
    for (const a of trace.assumptions) {
      if (!accept.has(a.reason)) {
        trace.rejectedAssumptions.push(a);
      }
    }
    if (trace.rejectedAssumptions.length > 0) {
      trace.partial = true;
    }
  }

  // A library does not write to the console. Warnings are data
  // (`trace.warnings`, each mirrored by a soundness assumption and
  // `trace.partial`); a consumer that wants them logged passes
  // `options.logger(warning)`.
  if (typeof options.logger === 'function') {
    for (const w of trace.warnings) options.logger(w);
  }
  return trace;
}

const JS_SCRIPT_MIME_TYPES = new Set([
  '',
  'module',
  'text/javascript',
  'application/javascript',
  'application/x-javascript',
  'text/x-javascript',
  'text/ecmascript',
  'application/ecmascript',
  'application/x-ecmascript',
  'text/x-ecmascript',
  'text/jscript',
  'text/livescript',
  'text/javascript1.0',
  'text/javascript1.1',
  'text/javascript1.2',
  'text/javascript1.3',
  'text/javascript1.4',
  'text/javascript1.5',
]);

function isExecutableScriptAttrs(attrs) {
  if (!attrs || attrs.length === 0) return true;
  const typeAttr = attrs.find(a => a.name === 'type');
  if (!typeAttr || typeAttr.value == null) {
    // Without `type`, a non-empty `language` names the script language:
    // `language="vbscript"` is not run, `language="JavaScript1.2"` is.
    const langAttr = attrs.find(a => a.name === 'language');
    if (!langAttr || !langAttr.value) return true;
    return JS_SCRIPT_MIME_TYPES.has('text/' + String(langAttr.value).toLowerCase());
  }
  const mime = String(typeAttr.value).split(';')[0].trim().toLowerCase();
  return JS_SCRIPT_MIME_TYPES.has(mime);
}

function isModuleScriptAttrs(attrs) {
  if (!attrs || attrs.length === 0) return false;
  const typeAttr = attrs.find(a => a.name === 'type');
  if (!typeAttr || typeAttr.value == null) return false;
  return String(typeAttr.value).split(';')[0].trim().toLowerCase() === 'module';
}

// The URLs in attribute `attrName` of start tag `tok` that a browser
// would run if they are `javascript:` URLs: link activation (`a` /
// `area` href, SVG `a` href / xlink:href, MathML href), form submission
// (action / formaction) and nested browsing contexts (iframe / frame /
// embed src, object data). Other URL attributes — `img src`, `link
// href`, `script src` … — never execute a `javascript:` URL. For an
// SVG animation that targets `href`, every value it can set is a
// candidate.
function scriptUrlCandidates(tok, attrName, value) {
  const tag = tok.tagName;
  if (tok.ns === 'svg') {
    if (tag === 'a') return attrName === 'href' || attrName === 'xlink:href' ? [value] : [];
    if (tag === 'animate' || tag === 'set') {
      if (attrName !== 'to' && attrName !== 'from' && attrName !== 'by' && attrName !== 'values') return [];
      const target = tok.attrs.find(a => a.name === 'attributename');
      const targetName = target ? String(target.value).trim().toLowerCase() : '';
      if (targetName !== 'href' && targetName !== 'xlink:href') return [];
      return attrName === 'values' ? String(value).split(';') : [value];
    }
    return [];
  }
  if (tok.ns === 'mathml') return attrName === 'href' || attrName === 'xlink:href' ? [value] : [];
  switch (attrName) {
    case 'href': return tag === 'a' || tag === 'area' ? [value] : [];
    case 'action': return tag === 'form' ? [value] : [];
    case 'formaction': return tag === 'button' || tag === 'input' ? [value] : [];
    case 'src': return tag === 'iframe' || tag === 'frame' || tag === 'embed' ? [value] : [];
    case 'data': return tag === 'object' ? [value] : [];
    default: return [];
  }
}

// Where a script URL points once the document's `<base href>` is applied.
// `file` is the name relative paths resolve against within the project
// (null when the base is on another origin, so no project file can be
// meant); `url` is what the external loader is asked for.
function scriptUrlWithBase(htmlFilename, baseHref, src) {
  const b = baseHref === null ? '' : String(baseHref).trim();
  if (b === '') return { file: htmlFilename, url: src };
  const scheme = HTML.urlScheme(b);
  if (scheme !== null || b.startsWith('//')) {
    // Only http(s) URLs are usable as a base; anything else is ignored.
    if (scheme !== null && scheme !== 'http' && scheme !== 'https') return { file: htmlFilename, url: src };
    const abs = scheme === null ? 'https:' + b : b;
    const url = typeof URL.canParse === 'function' && URL.canParse(String(src), abs)
      ? new URL(String(src), abs).href
      : src;
    return { file: null, url };
  }
  const parts = b.charAt(0) === '/'
    ? []
    : String(htmlFilename || '').replace(/\\/g, '/').split('/').slice(0, -1);
  const dir = b.replace(/[?#].*$/, '').replace(/\\/g, '/').split('/').slice(0, -1);
  for (const seg of dir) {
    if (!seg || seg === '.') continue;
    if (seg === '..') {
      if (parts.length > 0) parts.pop();
    } else {
      parts.push(seg);
    }
  }
  return { file: parts.concat(['_']).join('/'), url: src };
}

function resolveLocalScriptPath(htmlFilename, srcAttr, files) {
  if (!srcAttr) return null;
  let cleaned = String(srcAttr).trim();
  if (!cleaned || /^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(cleaned)) return null;
  const qIdx = cleaned.indexOf('?');
  if (qIdx >= 0) cleaned = cleaned.slice(0, qIdx);
  const hIdx = cleaned.indexOf('#');
  if (hIdx >= 0) cleaned = cleaned.slice(0, hIdx);
  if (!cleaned) return null;
  const isRootRel = cleaned.startsWith('/');
  const htmlParts = isRootRel
    ? []
    : String(htmlFilename || '').replace(/\\/g, '/').split('/').slice(0, -1);
  const relParts = cleaned.replace(/\\/g, '/').split('/');
  const out = htmlParts.slice();
  for (const seg of relParts) {
    if (!seg || seg === '.') continue;
    if (seg === '..') {
      if (out.length > 0) out.pop();
    } else {
      out.push(seg);
    }
  }
  const candidate = out.join('/');
  if (candidate && Object.prototype.hasOwnProperty.call(files, candidate) && !/\.html?$/i.test(candidate)) {
    return candidate;
  }
  if (Object.prototype.hasOwnProperty.call(files, cleaned) && !/\.html?$/i.test(cleaned)) {
    return cleaned;
  }
  return null;
}

// Scan top-level static ES `import` / `export ... from` specifiers using the
// parser's own token stream (`createTokenStream`) so minified forms
// (`import{a}from"..."`, `import*as x from"..."`, `export{a}from"..."`),
// comments, strings, RegExp literals, templates and nested `{ ... }` blocks
// are tokenised exactly as the grammar reads them. The stream never throws:
// for a file that does not parse it ends where the parser stopped (the parse
// error itself is reported when the file is built).
function scanStaticModuleSpecifiers(src, fn) {
  const specs = [];
  if (!src || (src.indexOf('import') < 0 && src.indexOf('export') < 0)) return specs;
  const lex = createTokenStream(src, fn);
  let depth = 0;
  let tok = lex.getToken();
  while (tok && tok.type.label !== 'eof') {
    const lbl = tok.type.label;
    if (lbl === '{' || lbl === '${') {
      depth++;
      tok = lex.getToken();
      continue;
    }
    if (lbl === '}') {
      if (depth > 0) depth--;
      tok = lex.getToken();
      continue;
    }
    if (lbl === 'import') {
      const startPos = tok.start;
      let t = lex.getToken();
      // Dynamic `import("literal")` (at any nesting depth): record with
      // `isDynamic: true` so local project modules stay in the same ES group.
      if (t && t.type.label === '(') {
        const argTok = lex.getToken();
        if (argTok && argTok.type.label === 'string' && typeof argTok.value === 'string') {
          const afterArg = lex.getToken();
          if (afterArg && (afterArg.type.label === ')' || afterArg.type.label === ',')) {
            specs.push({
              spec: argTok.value,
              pos: startPos,
              endPos: afterArg.end,
              specStart: argTok.start,
              specEnd: argTok.end,
              isDynamic: true,
            });
          }
          tok = afterArg;
          continue;
        }
        tok = argTok;
        continue;
      }
      if (depth > 0 || (t && t.type.label === '.')) {
        tok = t;
        continue;
      }
      // Bare side-effect import: `import "spec"`.
      if (t && t.type.label === 'string' && typeof t.value === 'string') {
        specs.push({ spec: t.value, pos: startPos, endPos: t.end, specStart: t.start, specEnd: t.end });
        tok = lex.getToken();
        continue;
      }
      let clauseBrace = 0;
      while (t && t.type.label !== 'eof') {
        const tl = t.type.label;
        if (tl === '{') { clauseBrace++; t = lex.getToken(); continue; }
        if (tl === '}') {
          if (clauseBrace > 0) { clauseBrace--; t = lex.getToken(); continue; }
          break;
        }
        if (clauseBrace === 0) {
          if (tl === 'name' && t.value === 'from') {
            const sTok = lex.getToken();
            if (sTok && sTok.type.label === 'string' && typeof sTok.value === 'string') {
              specs.push({ spec: sTok.value, pos: startPos, endPos: sTok.end, specStart: sTok.start, specEnd: sTok.end });
            }
            t = lex.getToken();
            break;
          }
          if (tl === ';' || tl === '=' || tl === '(' ||
              tl === 'function' || tl === 'class' || tl === 'var' ||
              tl === 'let' || tl === 'const' || tl === 'default' ||
              tl === 'import' || tl === 'export') {
            break;
          }
        }
        t = lex.getToken();
      }
      tok = t;
      continue;
    }
    if (depth === 0 && lbl === 'export') {
      const startPos = tok.start;
      let t = lex.getToken();
      let clauseBrace = 0;
      while (t && t.type.label !== 'eof') {
        const tl = t.type.label;
        if (tl === '{') { clauseBrace++; t = lex.getToken(); continue; }
        if (tl === '}') {
          if (clauseBrace > 0) { clauseBrace--; t = lex.getToken(); continue; }
          break;
        }
        if (clauseBrace === 0) {
          if (tl === 'name' && t.value === 'from') {
            const sTok = lex.getToken();
            if (sTok && sTok.type.label === 'string' && typeof sTok.value === 'string') {
              specs.push({ spec: sTok.value, pos: startPos, endPos: sTok.end, specStart: sTok.start, specEnd: sTok.end });
            }
            t = lex.getToken();
            break;
          }
          if (tl === ';' || tl === '=' || tl === '(' ||
              tl === 'function' || tl === 'class' || tl === 'var' ||
              tl === 'let' || tl === 'const' || tl === 'default' ||
              tl === 'import' || tl === 'export') {
            break;
          }
        }
        t = lex.getToken();
      }
      tok = t;
      continue;
    }
    tok = lex.getToken();
  }
  return specs;
}

function extractStaticModuleDeps(filename, source, workingFiles) {
  if (!source || (source.indexOf('import') < 0 && source.indexOf('export') < 0)) return [];
  const deps = [];
  const seen = new Set();
  const found = scanStaticModuleSpecifiers(source, filename);
  for (let i = 0; i < found.length; i++) {
    const resolved = resolveRelativeModulePath(filename, found[i].spec, workingFiles);
    if (resolved && resolved !== filename && !seen.has(resolved)) {
      seen.add(resolved);
      deps.push(resolved);
    }
  }
  return deps;
}

function projectValue(v) {
  if (!v) return { kind: 'opaque', assumptionIds: [], provenance: [] };
  if (v.kind === 'bottom') return { kind: 'opaque', assumptionIds: [], provenance: [] };
  if (v.kind === 'top') return { kind: 'opaque', assumptionIds: [], provenance: v.provenance || [] };
  return v;
}

// resetCache() — hard-reset the per-process Z3 solver cache.
// Hosts that reuse a single jsanalyze import across many
// analyses (browser UI, analysis server, long-running worker)
// call this when they want to guarantee no stale SAT results
// from a previous analyse() leak into the next. The shared
// Solver is released so its declaration table is rebuilt from
// scratch on the next use. Safe to call at any time.
//
// Not needed for normal CLI / single-analysis workflows — the
// cache is LRU-bounded, so it will stabilise at a constant
// memory footprint without manual intervention.
function resetCache() {
  Z3.resetCache();
}

module.exports = {
  analyze,
  parse: parseModule,
  query,
  smt: SMT,
  z3: Z3,
  html: HTML,
  external: EXTERNAL,
  defaultTypeDB: DEFAULT_TYPEDB,
  resetCache,
  // Re-exports for consumers that want direct access to the
  // assumption system (e.g. tests, browser UIs that need to
  // populate a "choose which assumptions to accept" control).
  AssumptionTracker,
  REASONS,
  DEFAULT_ACCEPT,
};
