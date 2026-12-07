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
function remapFlowLocations(flow, inlineOrigin) {
  if (flow.sink && flow.sink.location) {
    flow.sink.location = remapLocation(flow.sink.location, inlineOrigin);
  }
  if (Array.isArray(flow.source)) {
    for (const s of flow.source) {
      if (s && s.location) {
        s.location = remapLocation(s.location, inlineOrigin);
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

const { buildModule, buildProjectModule } = require('./ir.js');
const { analyseFunction } = require('./worklist.js');
const { AssumptionTracker, REASONS, SEVERITIES, DEFAULT_ACCEPT } = require('./assumptions.js');
const D = require('./domain.js');
const { overlayEntries } = require('./domain.js');
const Z3 = require('./z3.js');
const HTML = require('./html.js');
const HtmlTemplates = require('./html-templates.js');
const DEFAULT_TYPEDB = require('./default-typedb.js');
const query = require('./query.js');
const { walkRegisteredCallback } = require('./transfer.js');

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
async function analyze(input, options) {
  options = options || {};
  const smtTimeoutMs = options.smtTimeoutMs != null ? options.smtTimeoutMs : 5000;
  const watchers = options.watchers || null;
  // Single axis for precision / performance / soundness
  // trade-offs: `accept`. When the consumer doesn't pass
  // one, we use the default set which accepts every reason
  // except 'smt-skipped' (Z3 runs by default).
  const accept = options.accept != null
    ? new Set(Array.isArray(options.accept) ? options.accept : [])
    : DEFAULT_ACCEPT;
  // Derived shortcut gates — read directly from `accept` so
  // the same Set controls every engine decision uniformly.
  const smtSkipped = accept.has(REASONS.SMT_SKIPPED);
  const files = typeof input === 'string'
    ? { '<input>.js': input }
    : Object.assign(Object.create(null), input);

  const trace = {
    schemaVersion: '2',
    files,
    calls: [],
    taintFlows: [],
    innerHtmlAssignments: [],
    // Every syntactic innerHTML / outerHTML write the
    // worklist actually executed, DOM-typed receiver or
    // not. Populated by applySetProp; read by the
    // dom-convert consumer's dead-branch recovery path to
    // avoid rewriting walked plain-object field writes.
    walkedHtmlSites: [],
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
    // Symbolic-object schema: for every SMT source symbol that
    // had property reads during the walk, we record its child
    // symbols keyed by the parent symbol's name. This lets the
    // taint-report consumer reconstruct object shapes from a
    // Z3 witness — a flat witness of
    //   { 'ev.data_1.action' = 'run', 'ev.data_1.payload' = 'alert(1)' }
    // rebuilds as the object {action: 'run', payload: 'alert(1)'}
    // that the reproducer passes to postMessage. Structure:
    //   { [parentSymName]: [{ name: childSymName, prop: string }] }
    sourceSchema: Object.create(null),
    // Provenance for every SMT symbol minted during the walk:
    //
    //   { [symName]: { name, label, delivery, discriminator,
    //                  typeName, prop, scope, parent, fnId,
    //                  handlerContext, location } }
    //
    // A Z3 witness is a flat symbol → value map, and a path
    // condition can name symbols that the flow's own sources do
    // not cover — cross-handler guards put another handler's
    // input into the formula (see domain.gatherStates). This
    // table is how a consumer turns such a symbol back into
    // "deliver this value via postMessage to the message
    // handler registered at line N".
    symbolTable: Object.create(null),
  };

  // Extract inline <script> content from HTML files so the
  // walker sees the JS. For each .html key in `files` we
  // parse the HTML via src/html.js, walk the token stream,
  // pull every inline <script>'s text into a synthetic
  // `<page>.inline.N.js` file, and replace the HTML entry
  // with the extracted JS sources. Non-HTML files pass through
  // unchanged.
  //
  // Consumers (dom-convert, taint-report, csp-derive,
  // fetch-trace) that take raw project files expect HTML
  // inputs to be analyzed as if the <script> blocks were
  // standalone JS — this is the same auto-extraction the
  // legacy engine did inline inside its walker, lifted here
  // to the public entry so every consumer benefits.
  const extracted = Object.create(null);
  // `inlineOrigin[synth]` records the originating HTML file
  // for each extracted inline script. The trace projection
  // rewrites sink locations from synth → original so the
  // UI can click through to example.html:N without a
  // bridge-side filename remapping.
  const inlineOrigin = Object.create(null);
  for (const filename of Object.keys(files)) {
    if (!/\.html?$/i.test(filename)) {
      extracted[filename] = files[filename];
      continue;
    }
    const htmlSource = files[filename];
    const toks = HTML.tokenize(htmlSource);
    let idx = 0;
    const base = filename.replace(/\.html?$/i, '');
    for (let i = 0; i < toks.length; i++) {
      const t = toks[i];
      if (t.type !== 'start' || t.tagName !== 'script') continue;
      const hasSrc = t.attrs && t.attrs.some(a => a.name === 'src');
      if (hasSrc) continue;
      // Scan for the matching </script> and collect inner TEXT.
      let body = '';
      let bodyStart = -1;
      let j = i + 1;
      for (; j < toks.length; j++) {
        if (toks[j].type === 'end' && toks[j].tagName === 'script') break;
        if (toks[j].type === 'text') {
          if (bodyStart < 0) bodyStart = toks[j].start;
          body += toks[j].value;
        }
      }
      if (bodyStart >= 0 && body.length > 0) {
        // Align line numbers: count the newlines in the HTML
        // source before the first body character and prepend
        // that many newlines to the extracted script. acorn
        // then parses the script with line numbers that match
        // the HTML verbatim, so sink locations emitted from
        // inside the script point at the correct HTML line
        // when displayed in the original file.
        const linesBeforeBody = countNewlines(htmlSource, 0, bodyStart);
        const aligned = '\n'.repeat(linesBeforeBody) + body;
        const synth = base + '.inline.' + idx + '.js';
        idx++;
        extracted[synth] = aligned;
        inlineOrigin[synth] = filename;
      }
      i = j;
    }
  }

  // Replace the working set with the extracted map so the
  // walker loop sees only JS entries (HTML files have been
  // replaced by their inline JS; HTML files with no inline
  // scripts simply disappear from the set).
  for (const k of Object.keys(files)) {
    if (/\.html?$/i.test(k)) delete extracted[k];
  }
  const workingFiles = extracted;

  const assumptions = new AssumptionTracker();

  // Wire the streaming watchers into the tracker so onAssumption
  // fires as assumptions are raised, not only at snapshot time.
  if (watchers && typeof watchers.onAssumption === 'function') {
    const origRaise = assumptions.raise.bind(assumptions);
    assumptions.raise = function (...args) {
      const a = origRaise(...args);
      watchers.onAssumption(a);
      return a;
    };
  }

  // D6 Layer 5: the worklist's BRANCH handler calls
  // `ctx.solverCheckPathSat(formula)` when layers 1-4 leave
  // both successors reachable. Bound only when the consumer
  // has NOT accepted 'smt-skipped' (i.e. the default
  // precise-mode path). Results are cached inside z3.js by
  // the formula's expression text.
  const solverCheckPathSat = smtSkipped
    ? null
    : (formula) => Z3.checkPathSat(formula, smtTimeoutMs);

  // Project-mode walk: when `options.project` is set, we
  // build a SINGLE module whose top function body is the
  // concatenation of the listed files' top-level statements
  // in the given order. Declarations in earlier files are
  // visible to later files (shared module-level scope),
  // matching the way a browser evaluates multiple
  // `<script src>` tags into the same global scope. This
  // replaces the per-file-isolated walk below with one
  // project-wide walk.
  //
  // The file iteration (for loop below) is skipped when
  // project mode is active; instead we synthesize a single
  // iteration over the virtual "project module" whose name
  // is the first file's name (for display / trace
  // attribution). Per-instruction source locations already
  // carry their originating file via the sourceMap — see
  // buildProjectModule — so trace projection attributes
  // each observation to the right file.
  const projectOrder = Array.isArray(options.project) ? options.project : null;
  const iterFiles = projectOrder ? [projectOrder[0]] : Object.keys(workingFiles);
  // Verbose-logging diagnostic: print the per-file walk
  for (const filename of iterFiles) {
    let module;
    // Boundary: parse/IR errors. We catch here — and ONLY here —
    // so one bad file doesn't tank the whole multi-file analysis.
    // Every caught error raises an explicit `unimplemented`
    // soundness assumption so consumers that only inspect
    // `trace.assumptions` still see the floor, AND a
    // human-readable entry in `trace.warnings`. The underlying
    // exception's message is recorded on both.
    try {
      if (projectOrder) {
        // Build the shared-scope module from the ordered file list.
        const projectFiles = Object.create(null);
        for (const p of projectOrder) {
          if (workingFiles[p] != null) projectFiles[p] = workingFiles[p];
        }
        module = buildProjectModule(projectFiles, projectOrder, filename);
      } else {
        module = buildModule(workingFiles[filename], filename);
      }
    } catch (e) {
      // Verbose-logging diagnostic (no behavior change): log
      // the actual parse error to the browser console so the
      // user can see WHY the engine couldn't build the IR for
      // this file. Without this the error vanished into a
      // partial-trace warning and the UI looked silently
      // broken.
      console.error('[jsanalyze] parse/IR error in', filename, e && (e.stack || e.message), e);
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
      continue;
    }

    // When the consumer has rejected 'summary-reused' (no
    // longer the permissive default), clear every function's
    // summary cache before this file's walk. Different call
    // sites will then walk the callee independently, getting
    // full context sensitivity at the cost of redoing work.
    // The per-call gate inside transfer.applyCall stops this
    // walk from WRITING or reading summaries; clearing here is
    // what discards entries a PREVIOUS permissive analyse()
    // left on the shared module objects. Both are needed: the
    // gate alone would leave stale entries in place for the
    // next permissive run to pick up.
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
      onCall: (watchers && typeof watchers.onCall === 'function') ? watchers.onCall : null,
      onFinding: (watchers && typeof watchers.onFinding === 'function') ? watchers.onFinding : null,
      // Taint flows emitted by sink classification in
      // transfer.js. The trace projection below copies these
      // into trace.taintFlows after the walk completes.
      taintFlows: [],
      // Wave 12: innerHTML / outerHTML / insertAdjacentHTML
      // assignments recorded during the walk. The DOM-
      // conversion consumer (consumers/dom-convert.js) iterates
      // these to rewrite unsafe sinks into createElement trees.
      innerHtmlAssignments: [],
      // Every syntactic innerHTML / outerHTML SetProp the
      // walker executed, DOM or plain-object. Used by the
      // dom-convert consumer to distinguish walked-plain-
      // object writes (skip) from dead-branch DOM writes
      // (rewrite anyway per the completeness principle).
      walkedHtmlSites: [],
      // Wave 12b: generic call-site recording. Populated by
      // applyCall for every CALL instruction. fetch-trace and
      // csp-derive are the primary consumers; dom-convert reads
      // it for addEventListener / appendChild / setAttribute
      // call resolution.
      calls: [],
      // Wave 12b: concrete string-literal arguments passed to
      // any call, plus concrete string property writes. csp-
      // derive reads this to find script-src / img-src / etc.
      // allow-list origins; fetch-trace reads it to find
      // hardcoded endpoint URLs.
      stringLiterals: [],
      // Wave 12b: DOM mutations (method calls + property writes)
      // on DOM-typed receivers. dom-convert's primary input
      // alongside innerHtmlAssignments; csp-derive checks it
      // for createElement('script') patterns; any consumer
      // that rewrites DOM code reads from here.
      domMutations: [],
      // Flow id counter — assigned at emission time so flows
      // have stable identity within a trace.
      nextFlowId: 1,
      // Z3 hookup. When the consumer has accepted
      // 'smt-skipped', solverCheckPathSat is null and the
      // worklist's branch cascade stops at Layer 4.
      smtTimeoutMs,
      solverCheckPathSat,
      // Accept set. The worklist and transfer functions
      // consult this to decide whether to take performance
      // shortcuts (loop widening, summary-cache reuse) and
      // whether to call Z3 at all. Every engine decision
      // reads from the same set so there's no parallel
      // precision axis.
      accept,
    };

    const initialState = D.createState();
    let result;
    // Boundary: worklist / transfer function errors. Same
    // dual-visibility rule as above — warning + soundness
    // assumption.
    try {
      // Pass 0: module top. During this walk, every callback
      // registration (addEventListener, .then, setTimeout-
      // with-function, etc.) records a CallbackRegistration on
      // ctx._registeredCallbacks — but walkCallback no longer
      // WALKS the callback here. The fixpoint loop below walks
      // every registered callback repeatedly against the
      // accumulated post-top heap until the global state stops
      // changing.
      result = await analyseFunction(module, module.top, initialState, ctx);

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
      const callbacks = ctx._registeredCallbacks || [];
      if (callbacks.length > 0 && persistedState) {
        let iter = 0;
        let fixpointWidened = false;
        while (true) {
          iter++;
          let iterChanged = false;
          const applyWiden = iter > 1;
          for (const cb of callbacks) {
            let cbResult = null;
            try {
              cbResult = await walkRegisteredCallback(ctx, cb, persistedState);
            } catch (cbErr) {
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
            if (!cbResult || !cbResult.exitState) continue;
            // Gather, not plain join: heap cells the callback
            // constrained symbolically keep their formula so a
            // later handler's guard on that cell carries the
            // prerequisite into its path condition. See
            // domain.gatherStates for why that is sound here.
            const merged = applyWiden
              ? D.gatherWidenStates(persistedState, cbResult.exitState)
              : D.gatherStates(persistedState, cbResult.exitState);
            if (!D.stateLeq(merged, persistedState)) {
              persistedState = merged;
              iterChanged = true;
              if (applyWiden) fixpointWidened = true;
            }
          }
          if (!iterChanged) break;
        }
        if (fixpointWidened) {
          // One assumption per fixpoint run. Consumers in exact
          // mode (accept set excluding 'loop-widening') will see
          // this as a rejected assumption and know the whole-
          // program cross-handler analysis traded precision for
          // termination.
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
    } catch (e) {
      console.error('[jsanalyze] worklist error in', filename, e && (e.stack || e.message), e);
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

    // Project final top-level bindings into trace.bindings keyed by
    // source-level name. The AST→IR lowering stores the last SSA
    // register each name maps to in the top function's scope; we
    // walk the exit state and surface those.
    //
    // The minimal slice doesn't track name → register mappings past
    // analysis, so for now we expose register-indexed bindings.
    // A future refinement will record a Name→Register map at IR
    // build time and project through it here.
    if (result.exitState && result.exitState.regs) {
      for (const [reg, value] of overlayEntries(result.exitState.regs)) {
        trace.bindings[reg] = projectValue(value);
      }
    }

    // Reachability: for every block with source locations, record
    // whether the worklist reached it.
    for (const [blockId, block] of module.top.cfg.blocks) {
      const reached = result.blockStates.has(blockId);
      for (const instr of block.instructions) {
        const loc = module.sourceMap.get(instr._id);
        if (loc) {
          trace.reachability.set(loc, reached ? 'reachable' : 'unreachable');
        }
      }
    }

    // Copy taint flows emitted during the walk into the trace.
    // Each flow already has its source labels, sink info,
    // assumption ids, and location attached. Also fire the
    // onFinding watcher for streaming consumers.
    //
    // The location-remap pass rewrites every sink / source
    // location's `file` from the synthetic
    // `<page>.inline.N.js` name back to the originating
    // HTML file, and it propagates the line number as-is
    // (which is already HTML-aligned thanks to the
    // prepended-newlines step in the inline extractor).
    // Consumers then see `example.html:12` instead of
    // `example.inline.0.js:12`, matching the file the user
    // opened in the editor.
    for (const flow of ctx.taintFlows) {
      remapFlowLocations(flow, inlineOrigin);
      trace.taintFlows.push(flow);
      if (watchers && typeof watchers.onFinding === 'function') {
        watchers.onFinding(flow);
      }
    }

    // Merge this file's symbol provenance into the trace-level
    // table. Symbol names are unique per analysis (allocated
    // from ctx.nextSymId), so entries never collide across
    // files; first writer wins if one ever did.
    if (ctx._symbolTable) {
      for (const name in ctx._symbolTable) {
        if (trace.symbolTable[name]) continue;
        const entry = Object.assign({}, ctx._symbolTable[name]);
        entry.location = remapLocation(entry.location, inlineOrigin);
        trace.symbolTable[name] = entry;
      }
    }

    // Merge this file's symbolic-object schema into the
    // trace-level map so consumers can reconstruct objects
    // from witnesses across the whole analysis.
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

    // Wave 12 / Phase E: copy innerHTML-family assignments
    // recorded during the walk into the trace. These records
    // drive the DOM-conversion consumer (and any consumer
    // that wants to inventory unsafe HTML sink sites).
    //
    // Per D11.1 the engine attaches EVERY piece of structured
    // knowledge consumers might need to each record:
    //
    //   * concrete / parsedHtml / htmlTokens — when the
    //     assigned Value is a compile-time string, the
    //     engine parses it via src/html.js (tree + flat
    //     token stream) so consumers can operate on a
    //     structured view without re-parsing.
    //
    //   * template — a structured HtmlTemplate (from
    //     src/html-templates.js) that covers patterns the
    //     value lattice can't fold to a concrete string.
    //     Right now:
    //       - { kind: 'concrete', html, nodes } — same as
    //         the concrete case above, also surfaced here
    //         for uniform consumer reads
    //       - { kind: 'loop', ... } — accumulator loops
    //         (`var H='<tag>'; for (...){H+=...} ...`)
    //       - { kind: 'opaque', reason } — recognised site,
    //         engine couldn't match a pattern
    //     Consumers read `ih.template` first and fall back
    //     to `ih.parsedHtml` only when template is null
    //     (engine couldn't find the site).
    //
    // The template extractor caches its parsed AST per
    // source file so multiple assignments in the same file
    // share a single parse.
    const astCache = Object.create(null);
    for (const ih of ctx.innerHtmlAssignments) {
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
      // Attach the structured template. Ordering:
      //
      //   1. Run the AST-level template extractor FIRST. It
      //      recognises dynamic shapes (accumulator loops,
      //      branches, etc.) that preserve runtime iteration
      //      semantics — consumers that rewrite the source
      //      need these to generate code that still works
      //      when a runtime caller mutates the underlying
      //      data (e.g. items.push from a later event).
      //      If the value-lattice analysis has folded the
      //      accumulator to a specific compile-time value,
      //      we'd be tempted to call it concrete — but that
      //      answer IGNORES the runtime mutability and would
      //      produce an unsound rewrite.
      //
      //   2. Fall back to the value-lattice concrete view
      //      only when the extractor returns null or an
      //      `opaque` verdict. This covers the common
      //      `elem.innerHTML = "<p>" + x + "</p>"` shape
      //      where x is a plain concat hole and the lattice
      //      has resolved the final value but the AST
      //      extractor doesn't currently match concat
      //      chains without a surrounding loop.
      //
      //   3. If neither step produced a template, ih.template
      //      is null so consumers know the site exists but
      //      isn't rewritable.
      const srcFile = ih.location && ih.location.file;
      let astTemplate = null;
      if (srcFile && workingFiles[srcFile] != null) {
        if (!astCache[srcFile]) astCache[srcFile] = Object.create(null);
        astTemplate = HtmlTemplates.extractTemplate(
          workingFiles[srcFile],
          ih.location.pos,
          srcFile,
          astCache[srcFile]);
      }
      if (astTemplate && astTemplate.kind !== 'opaque') {
        ih.template = astTemplate;
      } else if (ih.concrete != null && ih.parsedHtml) {
        ih.template = {
          kind: 'concrete',
          html: ih.concrete,
          nodes: ih.parsedHtml,
        };
      } else {
        ih.template = astTemplate;  // opaque with reason, or null
      }
      // Remap the location back to the originating HTML
      // file now that we're done using the synth name for
      // the template-extractor lookup.
      remapLocationField(ih, inlineOrigin);
      trace.innerHtmlAssignments.push(ih);
    }
    for (const c of ctx.calls) {
      if (c.site) c.site = remapLocation(c.site, inlineOrigin);
      trace.calls.push(c);
    }
    for (const s of ctx.stringLiterals) {
      remapLocationField(s, inlineOrigin);
      trace.stringLiterals.push(s);
    }
    for (const d of ctx.domMutations) {
      if (d.site) d.site = remapLocation(d.site, inlineOrigin);
      trace.domMutations.push(d);
    }
    for (const w of ctx.walkedHtmlSites) {
      if (w.file && inlineOrigin[w.file]) {
        w.file = inlineOrigin[w.file];
      }
      trace.walkedHtmlSites.push(w);
    }

    // Projection: trace.callGraph is derived from ctx.calls.
    // Nodes are unique callee identities (by calleeName +
    // typeName), edges connect caller-file to callee-target.
    // The call graph is intentionally coarse — consumers that
    // need finer-grained edges read trace.calls directly.
    for (const c of ctx.calls) {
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

  // Wave 11 / Phase D: Z3 post-pass refutation. The branch
  // cascade (Layer 5) already kills infeasible paths at the
  // block level; this pass catches residual flows whose
  // pathFormula reached its final disjunctive form only after
  // the flow was emitted. Skipped when the consumer has
  // accepted 'smt-skipped'. Every SMT skip raises a
  // SMT_SKIPPED assumption so the consumer can audit where
  // the engine would have refuted if precision mattered.
  if (!smtSkipped) {
    await Z3.refuteTrace(trace, smtTimeoutMs, assumptions);
  } else {
    assumptions.raise(
      REASONS.SMT_SKIPPED,
      'Z3 post-pass refutation skipped because consumer accepted smt-skipped',
      { file: '<solver>', line: 0, col: 0, pos: 0 }
    );
  }

  trace.assumptions = assumptions.snapshot();
  // Remap assumption locations back to their originating
  // HTML files. Assumptions are frozen records, so we build
  // a new array of unfrozen copies with remapped locations
  // and reassign.
  if (Object.keys(inlineOrigin).length > 0) {
    trace.assumptions = trace.assumptions.map((a) => {
      if (!a || !a.location || !inlineOrigin[a.location.file]) return a;
      const clone = Object.assign({}, a);
      clone.location = remapLocation(a.location, inlineOrigin);
      return Object.freeze(clone);
    });
  }

  // Assumption rejection pass. The accept set is
  // prescriptive — every assumption with a reason NOT in the
  // set is flagged as rejected and sets `partial = true` on
  // the trace. Because the default accept set (when the
  // consumer doesn't pass one) already covers every reason
  // code, default analyse() calls never produce rejections.
  // Consumers that pass a narrower explicit set get
  // fine-grained strict-mode reporting.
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

  // Surface every contained failure on the console too. A
  // partial trace is easy to miss in a consumer that only reads
  // `taintFlows`, and "no findings because the walk died" must
  // not look like "no findings".
  if (trace.warnings.length > 0) {
    for (const w of trace.warnings) {
      console.error('[jsanalyze] trace warning:', w.severity, w.message,
        'in', w.file, w.stack);
    }
  }
  return trace;
}

// Project an internal Value (the immutable lattice record) into
// the public API shape. For now this is mostly a pass-through
// with a few field normalisations.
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
  query,
  resetCache,
  // Re-exports for consumers that want direct access to the
  // assumption system (e.g. tests, browser UIs that need to
  // populate a "choose which assumptions to accept" control).
  AssumptionTracker,
  REASONS,
  DEFAULT_ACCEPT,
};
