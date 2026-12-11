// taint-report.js — human-friendly taint-flow presentation and
// PoC reproducer synthesis.
//
// Reads `trace.taintFlows`, then per flow:
//
//   * Looks up the attempts library at `typeDB.exploits[sink.exploit]`.
//     Every payload shape lives in the TypeDB as pure data — the
//     consumer holds zero hardcoded exploit strings.
//
//   * Builds an SMT predicate from each attempt's `trigger`
//     ('contains' / 'equals' / 'prefixof') applied to the flow's
//     `valueFormula`, conjoins it with the flow's pathFormula,
//     and asks Z3 for a model. First SAT wins.
//
//   * Emits a runnable JavaScript program — a PoC — that
//     orchestrates every source binding through its declared
//     delivery mechanism (URL construction + navigation for
//     location-*, postMessage after load for message handlers,
//     localStorage setItem before navigation, etc.). The PoC is
//     a string the consumer can paste into a browser console to
//     demonstrate the flow.
//
// The consumer does NO hardcoded mapping of sink-kind → payload
// or source-label → delivery. Every choice lives in the TypeDB:
// swap `options.typeDB` and PoCs come out different.
//
// Options:
//
//   contextUrl       — base URL the PoC navigates the victim to.
//                      Default 'https://example.com/'.
//   smtTimeoutMs     — per Z3 call.
//   deliveryEmitters — overrides for per-delivery-code JS
//                      emitters; consumer-supplied JS that takes
//                      (value, context) and returns a snippet.

'use strict';

const { analyze, query, defaultTypeDB: TDB, smt: SMT, z3: Z3 } = require('../src/index.js');
const PocOracle = require('./poc-oracle.js');

// Trigger predicates: map TypeDB trigger-name → SMT helper.
// The ONLY hardcoded knowledge in this consumer. These are
// mathematical primitives of the string theory Z3 implements
// — no user-facing choices encoded here.
const TRIGGERS = {
  contains:       (val, payload) => SMT.mkContains(val, SMT.mkConst(payload)),
  equals:         (val, payload) => SMT.mkCmp('===', val, SMT.mkConst(payload)),
  prefixof:       (val, payload) => SMT.mkPrefixOf(SMT.mkConst(payload), val),
  suffixof:       (val, payload) => SMT.mkSuffixOf(SMT.mkConst(payload), val),
  jsUrlAuthority: (val) => {
    const hostSym = SMT.mkSym('__uauth_host', 'String');
    const urlForm = SMT.mkConcat(
      SMT.mkConst('javascript://'),
      SMT.mkConcat(hostSym, SMT.mkConst('/%0aalert(1)'))
    );
    return SMT.mkAnd(
      SMT.mkCmp('===', val, urlForm),
      SMT.mkCmp('>', SMT.mkLength(hostSym), SMT.mkConst(0))
    );
  },
};

// Default per-delivery JS emitters. Each takes (value, ctx) —
// `value` is the string the attacker must supply at this
// source, `ctx` is the accumulated PoC-build context
// ({ contextUrl, target, seen, parts, ... }). Emitters may
// return either:
//   * a string (inline snippet), or
//   * { setup, navigate, postload } for staged delivery
//     (setup runs synchronously, navigate opens the victim,
//     postload runs after `load` fires on the opened window).
//
// Consumers can override by passing `options.deliveryEmitters`;
// unknown delivery codes fall through to a generic placeholder.
const DEFAULT_DELIVERY_EMITTERS = {
  'location-fragment': (value) => ({
    urlHash: value,
  }),
  'location-search': (value) => ({
    urlSearch: value,
  }),
  'location-pathname': (value) => ({
    urlPath: value,
  }),
  'location-href': (value) => ({
    urlFull: value,
  }),
  'postMessage:data': (value) => ({
    // `value` may be a string OR an object (when the flow's
    // path references multiple fields of `ev.data`). postMessage
    // natively accepts any structured-clone-able value, so we
    // pass it verbatim via JSON.stringify — no field-by-field
    // serialisation needed.
    postload: [
      '  w.postMessage(' + jsRepr(value) + ', "*");',
    ],
  }),
  'postMessage:origin': (value) => ({
    // The attacker can't choose origin — it's determined by
    // where the postMessage call is made from. Emit a note
    // citing the synthesized origin rather than an inert snippet.
    note: '// NOTE: the flow requires `event.origin` = ' + jsRepr(value) + '. ' +
          'Host the PoC on that origin (or use an iframe/popup ' +
          'from it) so `window.postMessage(..., "*")` delivers ' +
          'the expected origin.',
  }),
  'localStorage': (value, ctx) => ({
    setup: [
      'localStorage.setItem(' + jsRepr(ctx.storageKey || 'key') + ', ' + jsRepr(value) + ');',
    ],
  }),
  'sessionStorage': (value, ctx) => ({
    setup: [
      'sessionStorage.setItem(' + jsRepr(ctx.storageKey || 'key') + ', ' + jsRepr(value) + ');',
    ],
  }),
  'cookie': (value, ctx) => ({
    setup: [
      'document.cookie = ' + jsRepr((ctx.cookieKey || 'key') + '=' + value) + ';',
    ],
  }),
  'window-name': (value) => ({
    // `window.name` survives cross-origin navigation when supplied as the
    // second argument to `window.open(url, name)` — assigning `w.name = ...`
    // after opening throws `SecurityError` cross-origin.
    windowName: typeof value === 'string' ? value : JSON.stringify(value),
  }),
  'referrer': (value) => ({
    note: '// NOTE: the flow reads `document.referrer` = ' + jsRepr(value) + '. ' +
          'Serve the PoC page at that URL (with `Referrer-Policy: unsafe-url`, ' +
          'or rewrite the attacker URL via `history.replaceState(null, "", ...)`) ' +
          'and navigate via a link (<a href>, Location header, etc.) to the ' +
          'target URL below.',
  }),
  'network-response': (value, ctx) => ({
    note: '// NOTE: the flow requires a specific network response ' +
          'body. Stand up a service worker or mock server ' +
          'returning ' + jsRepr(value) + ' for the relevant fetch.',
  }),
  'file-drop': (value) => ({
    // UI-interaction: self-XSS. The victim cooperates by
    // dropping a file. Build a lure page that instructs + auto-
    // fills on click (still requires user cooperation, which
    // is what `ui-interaction` means in the assumption model).
    selfXssLure: {
      kind: 'file-drop',
      value: typeof value === 'string' ? value : JSON.stringify(value),
      instruction: 'Drop a file whose content is the value shown.',
    },
  }),
  'clipboard-paste': (value) => ({
    selfXssLure: {
      kind: 'clipboard-paste',
      value: typeof value === 'string' ? value : JSON.stringify(value),
      instruction: 'Paste the following text into the target field.',
    },
  }),
  'ui-form-input': (value) => ({
    selfXssLure: {
      kind: 'form-input',
      value: typeof value === 'string' ? value : JSON.stringify(value),
      instruction: 'Type the value shown into the target field.',
    },
  }),
  'history-state': (value) => ({
    setup: [
      'history.pushState(' + jsRepr(value) + ', "");',
    ],
  }),
};

function jsRepr(v) {
  return JSON.stringify(v);
}

function acceptsSmtSkipped(options) {
  if (!options || !options.accept) return false;
  if (options.accept instanceof Set) return options.accept.has('smt-skipped');
  if (Array.isArray(options.accept)) return options.accept.indexOf('smt-skipped') >= 0;
  return false;
}

async function synthesisePocForFlow(flow, db, options, sourceSchema, symbolTable) {
  const timeoutMs = options.smtTimeoutMs != null ? options.smtTimeoutMs : 5000;
  const val = flow.valueFormula;

  // Concrete-literal flow: no solving needed.
  if (val && val.value && typeof val.value.val === 'string') {
    const direct = buildDirectBindings(flow, val.value.val);
    return {
      verdict: 'trivial',
      payload: val.value.val,
      bindings: direct.bindings,
      deliveries: direct.deliveries,
      prerequisites: [],
      attempt: 'concrete',
      witness: { __const__: val.value.val },
      note: null,
    };
  }

  // Look up exploit attempts from the TypeDB.
  const exploitName = flow.sink && flow.sink.exploit;
  const exploitDesc = exploitName && db && db.exploits && db.exploits[exploitName];
  const attempts = (exploitDesc && exploitDesc.attempts) || null;

  if (!attempts || attempts.length === 0) {
    return {
      verdict: 'unsolvable',
      payload: null,
      bindings: {},
      deliveries: [],
      prerequisites: [],
      attempt: null,
      witness: null,
      note: exploitName
        ? 'no exploit attempts declared for `' + exploitName + '` in typeDB.exploits'
        : 'sink has no `exploit` tag — TypeDB needs an exploit name to drive PoC synthesis',
    };
  }

  // Direct attacker-controlled flow (no path / no symbolic value).
  if (!flow.pathFormula && !val) {
    const primary = attempts[0];
    const direct = buildDirectBindings(flow, primary.payload);
    return {
      verdict: 'synthesised',
      payload: primary.payload,
      bindings: direct.bindings,
      deliveries: direct.deliveries,
      prerequisites: [],
      attempt: primary.name,
      witness: null,
      note: 'direct attacker-controlled flow; attacker-supplied ' +
        'source value equals the sink-arriving payload',
    };
  }

  // When the caller opted into `smt-skipped` (e.g. Fast mode), do not invoke Z3.
  if (acceptsSmtSkipped(options)) {
    return {
      verdict: 'unsolvable',
      payload: null,
      bindings: {},
      deliveries: [],
      prerequisites: [],
      attempt: null,
      witness: null,
      note: 'SMT solving skipped (smt-skipped accepted) — switch to Precise mode for Z3 PoC synthesis',
    };
  }

  // Constrained flow: try each attempt. Conjoin
  // pathFormula ∧ trigger(valueFormula, payload). First SAT wins.
  // Track solver `unknown` / `incompatible` outcomes separately from `unsat`
  // so timeouts and sort conflicts NEVER get mislabeled green `infeasible`.
  const basePath = flow.pathFormula || null;
  if (basePath) {
    const baseReGuards = Z3.addRegexCaptureGuards(basePath, symbolTable);
    if (baseReGuards && typeof Z3.getModelWithStatus === 'function') {
      const pathCheck = SMT.mkAnd(basePath, baseReGuards);
      if (pathCheck && !pathCheck.incompatible) {
        const pr = await Z3.getModelWithStatus(pathCheck, timeoutMs);
        if (pr && pr.status === 'unsat') {
          return {
            verdict: 'infeasible',
            payload: null,
            bindings: {},
            deliveries: [],
            prerequisites: [],
            attempt: null,
            witness: null,
            note: 'path condition contradicts regex capture-group constraints (UNSAT)',
          };
        }
      }
    }
  }
  const notes = [];
  let hadUnknownOrIncompatible = false;
  let hadContextRejection = false;
  if (val && val.expr && PocOracle.HTML_ORACLE_EXPLOITS.has(exploitName) &&
      PocOracle.htmlSlotsProvablyInert(val.expr, basePath ? basePath.expr : null, exploitName)) {
    return {
      verdict: 'unsolvable',
      payload: null,
      bindings: null,
      deliveries: [],
      prerequisites: [],
      attempt: null,
      witness: null,
      note: 'HTML context oracle proved every symbolic body slot cannot open a tag (< is eliminated/forbidden)',
    };
  }
  const isHtmlOracle = PocOracle.HTML_ORACLE_EXPLOITS.has(exploitName);
  const isJsOracle = PocOracle.JS_ORACLE_EXPLOITS.has(exploitName);
  const isFunctionSink = !!(flow && flow.sink &&
    (flow.sink.targetType === 'GlobalFunction' ||
     (typeof flow.sink.prop === 'string' && flow.sink.prop.startsWith('Function.'))));
  if (val && val.expr && isJsOracle &&
      PocOracle.jsSlotsProvablyInert(val.expr, basePath ? basePath.expr : null, exploitName, { allowReturn: isFunctionSink })) {
    return {
      verdict: 'unsolvable',
      payload: null,
      bindings: null,
      deliveries: [],
      prerequisites: [],
      attempt: null,
      witness: null,
      note: 'JS context oracle proved every symbolic string-literal slot cannot break out of its enclosing quote',
    };
  }
  const orderedAttempts = (isHtmlOracle && val && val.expr)
    ? PocOracle.prioritizeHtmlAttempts(attempts, val.expr)
    : (isJsOracle && val && val.expr)
      ? PocOracle.prioritizeJsAttempts(attempts, val.expr)
      : attempts;
  const stripSynthHelperSyms = (model) => {
    if (!model) return model;
    const out = Object.create(null);
    for (const k of Object.keys(model)) {
      if (k.startsWith('__rpre_') || k.startsWith('__cpre_') || k === '__uauth_host') continue;
      out[k] = model[k];
    }
    return out;
  };
  for (const attempt of orderedAttempts) {
    const trig = TRIGGERS[attempt.trigger];
    if (!trig) {
      notes.push(attempt.name + ': unknown trigger `' + attempt.trigger + '`');
      hadUnknownOrIncompatible = true;
      continue;
    }
    if (val && val.expr &&
        (attempt.trigger === 'contains' || attempt.trigger === 'equals' || attempt.trigger === 'prefixof') &&
        (SMT.replaceAllEliminatesSubstr(val.expr, attempt.payload) ||
         SMT.pathForbidsPayloadSubstr(basePath, val.expr, attempt.payload) ||
         PocOracle.segmentAlphabetForbidsPayload(
           val.expr, attempt.payload, attempt.trigger, basePath ? basePath.expr : null))) {
      notes.push(attempt.name + ': UNSAT (eliminated by path/replace_all)');
      continue;
    }
    let formula = basePath;
    if (val) {
      const c = trig(val, attempt.payload);
      if (c) {
        formula = formula ? SMT.mkAnd(formula, c) : c;
      }
    }
    if (!formula) {
      const direct = buildDirectBindings(flow, attempt.payload);
      return {
        verdict: 'synthesised',
        payload: attempt.payload,
        bindings: direct.bindings,
        deliveries: direct.deliveries,
        prerequisites: [],
        attempt: attempt.name,
        witness: null,
        note: 'path and value are unconstrained; direct delivery',
      };
    }
    const splitGuards = Z3.addSplitDelimiterGuards(formula, symbolTable);
    const virtualGuards = Z3.addVirtualSourceGuards(formula, symbolTable);
    const solveFormula = virtualGuards ? SMT.mkAnd(formula, virtualGuards) : formula;
    if (!solveFormula || solveFormula.incompatible) {
      hadUnknownOrIncompatible = true;
      notes.push(attempt.name + ': INCOMPATIBLE');
      continue;
    }
    const solveWithPreferredBrowserInv = (candFormula) =>
      Z3.solveWithBrowserInvariants(candFormula, symbolTable, timeoutMs);
    let res = null;
    let triedCleanStrengthen = false;
    const hasNegContainsGuard = !!(virtualGuards ||
      (solveFormula.expr && (
        (solveFormula.expr.indexOf('(not ') !== -1 &&
         solveFormula.expr.indexOf('(str.contains ') !== -1) ||
        solveFormula.expr.indexOf('(str.indexof ') !== -1
      )));
    if (hasNegContainsGuard && val && attempt.trigger === 'contains') {
      triedCleanStrengthen = true;
      const eqC = TRIGGERS.equals(val, attempt.payload);
      if (eqC) {
        let eqFormula = basePath ? SMT.mkAnd(basePath, eqC) : eqC;
        if (eqFormula && !eqFormula.incompatible) {
          if (virtualGuards) eqFormula = SMT.mkAnd(eqFormula, virtualGuards);
          if (eqFormula && !eqFormula.incompatible) {
            const eqRes = await solveWithPreferredBrowserInv(eqFormula);
            if (eqRes && eqRes.status === 'sat' && eqRes.model) {
              res = eqRes;
            }
          }
        }
      }
    }
    if (!res && val && val.expr && attempt.trigger === 'contains' &&
        val.expr.indexOf('(str.replace ') !== -1) {
      // Sound strengthening for single non-global `str.replace(INNER, NEEDLE, REPL)`:
      //   - When NEEDLE occurs in `payload`, `INNER = __rpre + NEEDLE + payload`
      //     with `not(contains(__rpre, NEEDLE))` replaces only the decoy NEEDLE
      //     and leaves `payload` intact — solving in ~2ms without Z3 `str.replace`
      //     backtracking or broken-tag noise prefixes.
      //   - When NEEDLE does not occur in `payload`, `INNER = payload` with
      //     `not(contains(INNER, NEEDLE))` is a sound no-op reduction.
      const repSegs = PocOracle.singleReplaceSegments(val.expr);
      const isHtmlExploit = PocOracle.HTML_ORACLE_EXPLOITS.has(exploitName);
      for (let ri = 0; ri < repSegs.length && !res; ri++) {
        const rs = repSegs[ri];
        const innerF = { expr: rs.innerExpr, sorts: val.sorts || Object.create(null), isBool: false, stringResult: true };
        const needleLit = SMT.mkConst(rs.needle);
        const payloadLit = SMT.mkConst(attempt.payload);
        if (attempt.payload.indexOf(rs.needle) >= 0) {
          // Try minimal zero-prefix decoy `INNER = NEEDLE + payload` first:
          // avoids unconstrained prefix symbols and keeps Z3 fast & deterministic.
          let minCand = SMT.mkCmp('===', innerF, SMT.mkConst(rs.needle + attempt.payload));
          if (basePath) minCand = SMT.mkAnd(basePath, minCand);
          if (splitGuards) minCand = SMT.mkAnd(minCand, splitGuards);
          if (minCand && !minCand.incompatible) {
            const minRes = await solveWithPreferredBrowserInv(minCand);
            if (minRes && minRes.status === 'sat' && minRes.model) {
              res = minRes;
              triedCleanStrengthen = true;
              continue;
            }
          }
          const preSymName = '__rpre_' + ri;
          const preSym = SMT.mkSym(preSymName, 'String');
          const eqInner = SMT.mkCmp('===', innerF, SMT.mkConcat(preSym, SMT.mkConcat(needleLit, payloadLit)));
          let guard = SMT.mkNot(SMT.mkContains(preSym, needleLit));
          if (isHtmlExploit) {
            for (const mc of ['<', '>', '"', "'"]) {
              if (mc !== rs.needle) {
                guard = SMT.mkAnd(guard, SMT.mkNot(SMT.mkContains(preSym, SMT.mkConst(mc))));
              }
            }
          }
          let cand = SMT.mkAnd(eqInner, guard);
          if (basePath) cand = SMT.mkAnd(basePath, cand);
          if (splitGuards) cand = SMT.mkAnd(cand, splitGuards);
          if (cand && !cand.incompatible) {
            const repRes = await solveWithPreferredBrowserInv(cand);
            if (repRes && repRes.status === 'sat' && repRes.model) {
              res = { status: 'sat', model: stripSynthHelperSyms(repRes.model) };
              triedCleanStrengthen = true;
            }
          }
        } else {
          let cand = SMT.mkAnd(
            SMT.mkCmp('===', innerF, payloadLit),
            SMT.mkNot(SMT.mkContains(innerF, needleLit))
          );
          if (basePath) cand = SMT.mkAnd(basePath, cand);
          if (splitGuards) cand = SMT.mkAnd(cand, splitGuards);
          if (cand && !cand.incompatible) {
            const repRes = await solveWithPreferredBrowserInv(cand);
            if (repRes && repRes.status === 'sat' && repRes.model) {
              res = repRes;
              triedCleanStrengthen = true;
            }
          }
        }
      }
    }
    if (!res && val && val.expr && attempt.trigger === 'contains' &&
        val.expr.indexOf('(str.replace_all ') !== -1) {
      // Exact preimage strengthening for `str.replace_all` chains:
      // e.g. `replace(/"/g, '\\"')` with `payload = '\\\\";alert(1);//'`
      // inverts to `INNER = '\\";alert(1);//'` (verified by forward simulation).
      const raSegs = PocOracle.replaceAllSegments(val.expr);
      for (let ri = 0; ri < raSegs.length && !res; ri++) {
        const rs = raSegs[ri];
        let pre = attempt.payload;
        for (let oi = rs.ops.length - 1; oi >= 0; oi--) {
          const { needle, repl } = rs.ops[oi];
          if (repl.length > 0 && pre.indexOf(repl) >= 0) {
            pre = pre.split(repl).join(needle);
          }
        }
        if (pre === attempt.payload) continue;
        let sim = pre;
        for (let oi = 0; oi < rs.ops.length; oi++) {
          sim = sim.split(rs.ops[oi].needle).join(rs.ops[oi].repl);
        }
        if (sim !== attempt.payload) continue;
        const innerF = { expr: rs.innerExpr, sorts: val.sorts || Object.create(null), isBool: false, stringResult: true };
        let cand = SMT.mkCmp('===', innerF, SMT.mkConst(pre));
        if (basePath) cand = SMT.mkAnd(basePath, cand);
        if (splitGuards) cand = SMT.mkAnd(cand, splitGuards);
        if (cand && !cand.incompatible) {
          const raRes = await solveWithPreferredBrowserInv(cand);
          if (raRes && raRes.status === 'sat' && raRes.model) {
            res = raRes;
            triedCleanStrengthen = true;
          }
        }
      }
    }
    if (!res && val && val.expr && attempt.trigger === 'contains' &&
        (hasNegContainsGuard || solveFormula.expr.indexOf('(str.replace_all ') !== -1)) {
      triedCleanStrengthen = true;
      // Sound strengthening: `opaqueSegment = payload` implies
      // `contains(value, payload)`. Replace_all inside the segment is reduced
      // to its argument under the sound no-occurrence guards.
      const segs = PocOracle.viableOpaqueSegments(val.expr, attempt.payload, basePath ? basePath.expr : null);
      for (const segExpr of segs) {
        const red = SMT.reduceReplaceAllNoOp({ expr: segExpr, sorts: val.sorts, stringResult: true, isBool: false });
        let cand = TRIGGERS.equals(red.formula, attempt.payload);
        if (!cand || cand.incompatible) continue;
        for (const g of red.guards) cand = SMT.mkAnd(cand, { expr: g, sorts: val.sorts, isBool: true });
        let segFormula = basePath ? SMT.mkAnd(basePath, cand) : cand;
        if (splitGuards) segFormula = SMT.mkAnd(segFormula, splitGuards);
        if (!segFormula || segFormula.incompatible) continue;
        const segRes = await solveWithPreferredBrowserInv(segFormula);
        if (segRes && segRes.status === 'sat' && segRes.model) { res = segRes; break; }
      }
    }
    if (!res) {
      res = await solveWithPreferredBrowserInv(solveFormula);
    }
    let status = res ? res.status : null;
    let witness = (res && res.status === 'sat') ? res.model : null;
    if (witness === null && status === 'unknown' &&
        solveFormula.expr && solveFormula.expr.indexOf('(str.replace_all ') !== -1) {
      // Sound no-op strengthening for Z3's incomplete `str.replace_all` solver:
      // `not(str.contains(s, needle)) => str.replace_all(s, needle, repl) = s`.
      // Any model satisfying the reduced formula + non-occurrence guards is a
      // mathematically valid witness for the original `replaceAll` program.
      const redVal = val ? SMT.reduceReplaceAllNoOp(val) : null;
      const redPath = basePath ? SMT.reduceReplaceAllNoOp(basePath) : null;
      const guards = [];
      if (redVal) for (const g of redVal.guards) guards.push(g);
      if (redPath) for (const g of redPath.guards) guards.push(g);
      if (guards.length > 0) {
        const allSorts = Object.assign(Object.create(null), solveFormula.sorts);
        const guardExpr = guards.length === 1 ? guards[0] : '(and ' + guards.join(' ') + ')';
        const guardFormula = { expr: guardExpr, sorts: allSorts, isBool: true };
        const baseReduced = redPath ? redPath.formula : null;
        const valReduced = redVal ? redVal.formula : val;
        const candidates = [];
        if (valReduced && attempt.trigger === 'contains') {
          const eqC = TRIGGERS.equals(valReduced, attempt.payload);
          if (eqC) candidates.push(eqC);
        }
        if (valReduced) {
          const origC = trig(valReduced, attempt.payload);
          if (origC) candidates.push(origC);
        }
        if (candidates.length === 0) candidates.push(null);
        for (const cand of candidates) {
          let rf = guardFormula;
          if (baseReduced) rf = SMT.mkAnd(baseReduced, rf);
          if (cand) rf = SMT.mkAnd(rf, cand);
          if (!rf || rf.incompatible) continue;
          const r2 = await solveWithPreferredBrowserInv(rf);
          if (r2 && r2.status === 'sat' && r2.model) {
            witness = r2.model;
            status = 'sat';
            break;
          }
        }
      }
    }
    if (witness !== null && (isHtmlOracle || isJsOracle) && val && val.expr) {
      // Concrete post-solve verification: `contains` only proves the payload
      // reaches the sink string, not that it executes in the parsed HTML or JS.
      const oracleExecutes = (c) => isHtmlOracle
        ? PocOracle.htmlPocExecutes(c, exploitName)
        : PocOracle.jsCodePocExecutes(c, { allowReturn: isFunctionSink });
      let concrete = PocOracle.evalSmtString(val.expr, witness);
      if (concrete !== null && oracleExecutes(concrete) === false &&
          attempt.trigger === 'contains' && !triedCleanStrengthen) {
        // Z3 is free to pad `contains` with syntax-breaking noise (`<a`, `"`, `/*`).
        // Retry once with clean segment equality / noise-free prefix before
        // rejecting this attempt as inert in the surrounding context.
        const segs = PocOracle.viableOpaqueSegments(val.expr, attempt.payload, basePath ? basePath.expr : null);
        const retryTargets = segs.length > 0 ? segs : [val.expr];
        let recovered = null;
        for (let si = 0; si < retryTargets.length && !recovered; si++) {
          const segF = { expr: retryTargets[si], sorts: val.sorts || Object.create(null), isBool: false, stringResult: true };
          const preSym = SMT.mkSym('__cpre_' + si, 'String');
          const cleanChars = isHtmlOracle ? ['<', '>', '"', "'"] : ['"', "'", '`', '\\', '/', '\n', '\r'];
          let cleanPre = null;
          for (const mc of cleanChars) {
            const g = SMT.mkNot(SMT.mkContains(preSym, SMT.mkConst(mc)));
            cleanPre = cleanPre ? SMT.mkAnd(cleanPre, g) : g;
          }
          const shapes = [
            TRIGGERS.equals(segF, attempt.payload),
            SMT.mkAnd(SMT.mkCmp('===', segF, SMT.mkConcat(preSym, SMT.mkConst(attempt.payload))), cleanPre),
          ];
          for (const sh of shapes) {
            if (!sh || sh.incompatible) continue;
            let rf = basePath ? SMT.mkAnd(basePath, sh) : sh;
            if (splitGuards) rf = SMT.mkAnd(rf, splitGuards);
            if (!rf || rf.incompatible) continue;
            const rr = await solveWithPreferredBrowserInv(rf);
            if (rr && rr.status === 'sat' && rr.model) {
              const cleaned = stripSynthHelperSyms(rr.model);
              const c2 = PocOracle.evalSmtString(val.expr, cleaned);
              if (c2 === null || oracleExecutes(c2) !== false) {
                recovered = cleaned;
                concrete = c2;
                break;
              }
            }
          }
        }
        if (recovered) {
          witness = recovered;
        }
      }
      if (concrete !== null && oracleExecutes(concrete) === false) {
        hadContextRejection = true;
        notes.push(attempt.name + ': REJECTED by ' + (isHtmlOracle ? 'HTML' : 'JS') +
          ' context oracle (inert in rendered code ' +
          JSON.stringify(concrete.length > 120 ? concrete.slice(0, 120) + '…' : concrete) + ')');
        continue;
      }
    }
    if (witness !== null) {
      const resolved = await Z3.resolveVirtualDecoderRoots(
        witness, solveFormula, symbolTable, timeoutMs, 0
      );
      if (resolved) {
        if (resolved.status === 'sat' && resolved.model) {
          witness = resolved.model;
        } else {
          witness = null;
          status = resolved.status || 'unknown';
        }
      }
    }
    if (witness === null) {
      if (status === 'unknown' || status === 'incompatible') {
        hadUnknownOrIncompatible = true;
        notes.push(attempt.name + ': ' + status.toUpperCase());
      } else {
        notes.push(attempt.name + ': UNSAT');
      }
      continue;
    }
    if (witness !== null && witness.__uauth_host !== undefined) {
      witness = stripSynthHelperSyms(witness);
    }
    const split = witnessToBindings(witness, flow, sourceSchema, symbolTable);
    let finalPayload = attempt.payload;
    if (attempt.trigger === 'jsUrlAuthority' && val && val.expr) {
      const evaluated = PocOracle.evalSmtString(val.expr, witness);
      if (evaluated) finalPayload = evaluated;
    }
    return {
      verdict: 'synthesised',
      payload: finalPayload,
      bindings: split.bindings,
      deliveries: split.deliveries,
      prerequisites: split.prerequisites,
      attempt: attempt.name,
      witness,
      note: null,
    };
  }

  if (hadUnknownOrIncompatible || hadContextRejection) {
    return {
      verdict: 'unsolvable',
      payload: null,
      bindings: {},
      deliveries: [],
      prerequisites: [],
      attempt: null,
      witness: null,
      note: (hadUnknownOrIncompatible
        ? 'solver returned unknown/incompatible for one or more exploit attempts (not proven infeasible): '
        : 'payloads reach the sink but none execute in the rendered HTML context (not proven infeasible): ') +
        notes.join('; '),
    };
  }

  return {
    verdict: 'infeasible',
    payload: null,
    bindings: {},
    deliveries: [],
    prerequisites: [],
    attempt: null,
    witness: null,
    note: 'all ' + attempts.length + ' exploit attempts UNSAT: ' + notes.join('; '),
  };
}

const buildChildToParentMap = Z3.buildChildToParentMap;
const walkSymbolAncestry = Z3.walkSymbolAncestry;
const materializeNestedTree = Z3.materializeNestedTree;

function buildDirectBindings(flow, payload) {
  const bindings = {};
  const deliveries = [];
  const sources = (flow && flow.source) || [];
  if (sources.length === 0) {
    bindings['attacker-input'] = payload;
    deliveries.push({ label: 'attacker-input', delivery: null, queryParam: null, value: payload, symbol: null });
    return { bindings, deliveries };
  }
  const seenDeliv = new Set();
  for (const s of sources) {
    const label = s.label || 'attacker-input';
    const delivery = s.delivery || null;
    const queryParam = s.queryParam || null;
    const key = label + '|' + (delivery || '') + '|' + (queryParam || '');
    if (seenDeliv.has(key)) continue;
    seenDeliv.add(key);
    const bindKey = queryParam
      ? (label + ':' + queryParam)
      : ((!(label in bindings)) ? label : (delivery || label));
    bindings[bindKey] = payload;
    deliveries.push({ label, delivery, queryParam, value: payload, symbol: null });
  }
  return { bindings, deliveries };
}

// Group a Z3 witness by its source-schema roots, reconstructing arbitrarily
// nested objects and arrays (e.g. `ev.data.meta.type` + `ev.data.payload.user.bio`,
// `JSON.parse(localStorage.getItem("cfg")).items[0].html`). Handles both
// parent-before-child and child-before-parent key orders cleanly.
function groupWitnessByParent(witness, flow, schema, symbolTable) {
  if (!witness) return {};
  schema = schema || {};
  symbolTable = symbolTable || {};
  const groups = Object.create(null);
  const childToParent = buildChildToParentMap(schema, symbolTable);
  for (const sym of Object.keys(witness)) {
    const anc = walkSymbolAncestry(sym, childToParent);
    if (anc.path.length > 0) {
      if (!groups[anc.root]) {
        groups[anc.root] = { entries: [], members: [] };
      } else if (!groups[anc.root].entries) {
        // Root appeared earlier as a scalar truthiness check (`if (ev.data)`):
        // upgrade cleanly to the structured container so child fields populate it.
        groups[anc.root].entries = [];
        delete groups[anc.root].scalar;
      }
      groups[anc.root].entries.push({ path: anc.path, value: witness[sym] });
      groups[anc.root].members.push(sym);
    } else {
      if (!groups[sym]) {
        groups[sym] = { scalar: witness[sym], members: [sym] };
      } else {
        // Already upgraded to a structured container by a descendant — just record membership.
        groups[sym].members.push(sym);
      }
    }
  }
  for (const parent in groups) {
    const g = groups[parent];
    if (g.entries) {
      g.object = materializeNestedTree(g.entries);
      delete g.entries;
    }
  }

  const sources = (flow && flow.source) || [];
  for (const parent in groups) {
    const g = groups[parent];
    let meta = symbolTable[parent] || null;
    if (!meta) {
      for (const mSym of g.members) {
        if (symbolTable[mSym]) { meta = symbolTable[mSym]; break; }
      }
    }
    let jsonEncoded = !!(meta && meta.jsonEncoded);
    let queryParam = (meta && meta.queryParam) || null;
    let storageKey = (meta && meta.storageKey) || null;
    let cookieKey = (meta && meta.cookieKey) || null;
    for (const mSym of g.members) {
      const mMeta = symbolTable[mSym];
      if (mMeta && mMeta.jsonEncoded) jsonEncoded = true;
      if (!queryParam && mMeta && mMeta.queryParam) queryParam = mMeta.queryParam;
      if (!storageKey && mMeta && mMeta.storageKey) storageKey = mMeta.storageKey;
      if (!cookieKey && mMeta && mMeta.cookieKey) cookieKey = mMeta.cookieKey;
    }
    g.jsonEncoded = jsonEncoded;
    g.queryParam = queryParam;
    g.storageKey = storageKey;
    g.cookieKey = cookieKey;
    if (meta && (meta.label || meta.delivery)) {
      g.label    = meta.label    || null;
      g.delivery = meta.delivery || null;
    } else {
      const m = parent.match(/^(.*)_\d+$/);
      const stem = m ? m[1] : parent;
      let found = null;
      for (const s of sources) {
        if (s.discriminator === stem || s.label === stem) { found = s; break; }
      }
      g.label    = found ? found.label    : (sources.length === 1 ? sources[0].label    : null);
      g.delivery = found ? found.delivery : (sources.length === 1 ? sources[0].delivery : null);
      if (!g.queryParam && found && found.queryParam) g.queryParam = found.queryParam;
    }
    g.own = groupIsOwn(g, parent, flow, symbolTable);
    g.reachesValue = groupReachesValue(g, parent, flow);
  }
  return groups;
}

function groupReachesValue(group, parent, flow) {
  const valueSorts = (flow && flow.valueFormula && flow.valueFormula.sorts) || null;
  if (!valueSorts) return false;
  if (parent in valueSorts) return true;
  for (const sym of group.members) {
    if (sym in valueSorts) return true;
  }
  return false;
}

function groupIsOwn(group, parent, flow, symbolTable) {
  if (groupReachesValue(group, parent, flow)) return true;
  const sinkFnId = flow && flow.sink && flow.sink.fnId;
  if (sinkFnId == null) return true;
  for (const sym of group.members) {
    const meta = symbolTable[sym];
    if (!meta || meta.fnId == null) return true;
    if (meta.fnId === sinkFnId) return true;
  }
  return false;
}

function groupValue(g) {
  if (g.object) {
    return g.jsonEncoded ? JSON.stringify(g.object) : g.object;
  }
  return g.scalar;
}

// Split a witness into the flow's own source bindings/deliveries and
// prerequisite deliveries other handlers need first.
//
// `deliveries` preserves EVERY distinct own source with its exact `delivery`
// code (e.g. both `postMessage:origin` and `postMessage:data`, or both
// `location-search` and `location-fragment`, or multiple `URLSearchParams`
// query parameters) so same-label sources never clobber each other.
function witnessToBindings(witness, flow, schema, symbolTable) {
  const groups = groupWitnessByParent(witness, flow, schema, symbolTable);
  const bindings = {};
  const deliveries = [];
  const prerequisites = [];
  const ownGroups = [];

  for (const parent in groups) {
    const g = groups[parent];
    if (g.own) {
      ownGroups.push({ parent, g });
      continue;
    }
    const meta = (symbolTable && symbolTable[parent]) || null;
    prerequisites.push({
      label:      g.label || parent,
      delivery:   g.delivery || null,
      queryParam: g.queryParam || null,
      storageKey: g.storageKey || null,
      cookieKey:  g.cookieKey || null,
      value:      groupValue(g),
      symbol:     parent,
      handlerContext: meta ? meta.handlerContext || null : null,
    });
  }

  // Order value-reaching own groups first so the primary label key in
  // `bindings` (e.g. `bindings.postMessage`) always maps to the value-carrying
  // source (`ev.data`) rather than a same-label guard (`ev.origin`), while
  // same-label guards still appear under a distinct key (`postMessage:origin`)
  // and in `deliveries`.
  ownGroups.sort((a, b) => (b.g.reachesValue ? 1 : 0) - (a.g.reachesValue ? 1 : 0));

  for (const { parent, g } of ownGroups) {
    const val = groupValue(g);
    const label = g.label || parent;
    const delivery = g.delivery || null;
    const queryParam = g.queryParam || null;
    const storageKey = g.storageKey || null;
    const cookieKey = g.cookieKey || null;
    const bindKey = queryParam
      ? (label + ':' + queryParam)
      : ((!(label in bindings))
          ? label
          : (delivery && !(delivery in bindings) ? delivery : parent));
    bindings[bindKey] = val;
    deliveries.push({
      label,
      delivery,
      queryParam,
      storageKey,
      cookieKey,
      value: val,
      symbol: parent,
    });
  }

  return { bindings, deliveries, prerequisites };
}

// --- Reproducer emission ---------------------------------------------------

function resolveDelivery(label, flow) {
  const sources = (flow && flow.source) || [];
  for (const s of sources) {
    if (s.label === label && s.delivery) return s.delivery;
  }
  return null;
}

// Safely splice pathname, query, and fragment into `contextUrl` while
// preserving `scheme://authority` (never wiping the hostname!) and properly
// ordering `?search` BEFORE `#hash` even when `contextUrl` already has a `#hash`.
function assembleVictimUrl(contextUrl, urlPath, urlSearch, urlHash) {
  const m = String(contextUrl || 'https://example.com/')
    .match(/^([a-z][a-z0-9+.-]*:\/\/[^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?$/i);
  if (!m) {
    let url = String(contextUrl || 'https://example.com/');
    const hashIdx = url.indexOf('#');
    let existingHash = '';
    if (hashIdx >= 0) {
      existingHash = url.slice(hashIdx);
      url = url.slice(0, hashIdx);
    }
    if (urlSearch != null) {
      url += (url.indexOf('?') >= 0 ? '&' : '?') + String(urlSearch).replace(/^\?/, '');
    }
    if (urlHash != null) {
      url += '#' + String(urlHash).replace(/^#/, '');
    } else if (existingHash) {
      url += existingHash;
    }
    return url;
  }
  const origin = m[1];
  let pathname = m[2] || '/';
  let search = m[3] || '';
  let hash = m[4] || '';

  if (urlPath != null) {
    pathname = '/' + String(urlPath).replace(/^\/+/, '');
  }
  if (urlSearch != null) {
    const extra = String(urlSearch).replace(/^\?/, '');
    search = search ? (search + '&' + extra) : ('?' + extra);
  }
  if (urlHash != null) {
    hash = '#' + String(urlHash).replace(/^#/, '');
  }
  return origin + pathname + search + hash;
}

function buildReproducer(flow, pocRecord, db, options) {
  if (!pocRecord || pocRecord.payload == null) return null;
  const emitters = Object.assign({}, DEFAULT_DELIVERY_EMITTERS,
    options.deliveryEmitters || {});
  const contextUrl = options.contextUrl || 'https://example.com/';

  const setup    = [];
  const preopen  = [];
  const postload = [];
  const notes    = [];
  const lures    = [];
  let urlHash     = null;
  const urlSearchParts = [];
  let urlPath     = null;
  let urlFull     = null;
  let windowName  = null;

  function deliver(label, value, deliveryCode, queryParam, storageKey, cookieKey) {
    if (!deliveryCode) {
      notes.push('// delivery unknown for source `' + label +
        '`: attacker must supply ' + jsRepr(value));
      return;
    }
    if (deliveryCode === 'location-search' && queryParam) {
      urlSearchParts.push(
        encodeURIComponent(String(queryParam)) + '=' +
        encodeURIComponent(typeof value === 'string' ? value : JSON.stringify(value))
      );
      return;
    }
    const emit = emitters[deliveryCode];
    if (!emit) {
      notes.push('// no emitter for delivery `' + deliveryCode +
        '` (source `' + label + '`); value = ' + jsRepr(value));
      return;
    }
    const result = emit(value, {
      contextUrl,
      queryParam: queryParam || null,
      storageKey: storageKey || null,
      cookieKey:  cookieKey || null,
    });
    if (typeof result === 'string') {
      setup.push(result);
      return;
    }
    if (!result) return;
    if (result.urlHash    != null) urlHash    = result.urlHash;
    if (result.urlSearch  != null) urlSearchParts.push(String(result.urlSearch).replace(/^\?/, ''));
    if (result.urlPath    != null) urlPath    = result.urlPath;
    if (result.urlFull    != null) urlFull    = result.urlFull;
    if (result.windowName != null) windowName = result.windowName;
    if (result.setup)    for (const s of result.setup)    setup.push(s);
    if (result.preopen)  for (const s of result.preopen)  preopen.push(s);
    if (result.postload) for (const s of result.postload) postload.push(s);
    if (result.note) notes.push(result.note);
    if (result.selfXssLure) lures.push(Object.assign({ label }, result.selfXssLure));
  }

  // Prerequisites FIRST.
  const prereqs = pocRecord.prerequisites || [];
  for (const p of prereqs) {
    const where = p.handlerContext && p.handlerContext.event
      ? ' (the `' + p.handlerContext.event + '` handler at ' +
        describeSite(p.handlerContext.registrationSite) + ')'
      : '';
    notes.push('// PREREQUISITE: source `' + p.label + '`' + where +
      ' must receive ' + jsRepr(p.value) +
      ' first — it sets the shared state this flow is guarded on.');
    deliver(p.label, p.value, p.delivery, p.queryParam, p.storageKey, p.cookieKey);
  }

  if (Array.isArray(pocRecord.deliveries) && pocRecord.deliveries.length > 0) {
    for (const d of pocRecord.deliveries) {
      deliver(d.label, d.value, d.delivery || resolveDelivery(d.label, flow), d.queryParam, d.storageKey, d.cookieKey);
    }
  } else {
    for (const label in pocRecord.bindings) {
      deliver(label, pocRecord.bindings[label], resolveDelivery(label, flow), null, null, null);
    }
  }

  if (lures.length > 0) {
    setup.push('// === Self-XSS lure (requires user cooperation) ===');
    setup.push('var __lure = document.createElement("div");');
    setup.push('__lure.style.cssText = "position:fixed;top:12px;right:12px;z-index:2147483647;background:#1d2024;color:#eee;padding:12px 14px;border:1px solid #e74c3c;border-radius:4px;font:13px/1.4 system-ui;max-width:360px;box-shadow:0 4px 12px rgba(0,0,0,.5)";');
    setup.push('__lure.innerHTML = ' + jsRepr(renderLureHtml(lures)) + ';');
    setup.push('document.body.appendChild(__lure);');
  }

  // Build the victim URL safely without corrupting hostname or #hash.
  const urlSearch = urlSearchParts.length > 0 ? urlSearchParts.join('&') : null;
  const hasUrlDelivery = urlHash != null || urlSearch != null || urlPath != null || urlFull != null;
  const url = urlFull != null
    ? urlFull
    : assembleVictimUrl(contextUrl, urlPath, urlSearch, urlHash);
  pocRecord.exploitUrl = hasUrlDelivery ? url : null;

  const openCall = windowName != null
    ? 'window.open(' + jsRepr(url) + ', ' + jsRepr(windowName) + ')'
    : 'window.open(' + jsRepr(url) + ')';

  const body = [];
  body.push('(function () {');
  body.push('  // Auto-generated PoC from jsanalyze.');
  body.push('  // Flow: ' + describeFlow(flow));
  body.push('  // Attempt: ' + (pocRecord.attempt || 'direct'));
  if (notes.length) {
    for (const n of notes) body.push('  ' + n.split('\n').join('\n  '));
  }
  if (setup.length) {
    body.push('  // Synchronous setup (storage / cookies / state):');
    for (const s of setup) body.push('  ' + s);
  }
  const needsOpener = preopen.length > 0 || postload.length > 0;
  if (needsOpener) {
    body.push('  var w = ' + openCall + ';');
    if (preopen.length) {
      for (const s of preopen) body.push('  ' + s);
    }
    if (postload.length) {
      body.push('  // Wait for the victim page to load before');
      body.push('  // delivering cross-origin postMessage inputs.');
      body.push('  setTimeout(function () {');
      for (const s of postload) body.push('  ' + s);
      body.push('  }, 1000);');
    }
  } else {
    body.push('  // Navigate the victim to the exploit URL:');
    body.push('  ' + openCall + ';');
  }
  body.push('})();');
  return body.join('\n');
}

function renderLureHtml(lures) {
  function esc(s) {
    return String(s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }
  const rows = lures.map(function (l) {
    return '<div style="margin-top:8px"><b>' + esc(l.instruction) +
      '</b><br><pre style="background:#15181b;padding:6px 8px;margin:4px 0 0;border-radius:3px;font:11px/1.3 ui-monospace;white-space:pre-wrap;word-break:break-all">' +
      esc(l.value) +
      '</pre><small style="color:#888">source: ' + esc(l.label) +
      '  kind: ' + esc(l.kind) + '</small></div>';
  }).join('');
  return '<b>jsanalyze self-XSS PoC</b>' +
    '<div style="color:#aaa;margin-top:4px">This flow needs user cooperation to fire (the <code>ui-interaction</code> assumption). Follow the steps below on the victim page.</div>' +
    rows;
}

function describeSite(loc) {
  if (!loc || !loc.file) return 'an unknown site';
  return loc.file + (loc.line ? ':' + loc.line : '');
}

function describeFlow(flow) {
  const srcs = (flow.source || []).map(s => s.label).join(', ');
  const sinkLabel = flow.sink.prop +
    (flow.sink.elementTag ? ' on <' + flow.sink.elementTag + '>' : '');
  return srcs + ' -> ' + sinkLabel +
    (flow.sink.location && flow.sink.location.file
      ? ' (' + flow.sink.location.file +
        (flow.sink.location.line ? ':' + flow.sink.location.line : '') + ')'
      : '');
}

// --- Public API -----------------------------------------------------------

async function synthesisePocs(trace, options) {
  options = options || {};
  const db = options.typeDB || TDB;
  if (!trace || !trace.taintFlows || trace.taintFlows.length === 0) {
    return trace;
  }
  const schema = trace.sourceSchema || {};
  const symbolTable = trace.symbolTable || {};
  for (const flow of trace.taintFlows) {
    try {
      const rec = await synthesisePocForFlow(flow, db, options, schema, symbolTable);
      rec.reproducer = buildReproducer(flow, rec, db, options);
      flow.poc = rec;
    } catch (err) {
      flow.poc = {
        verdict: 'unsolvable',
        payload: null,
        bindings: {},
        deliveries: [],
        prerequisites: [],
        attempt: null,
        witness: null,
        reproducer: null,
        note: 'synthesis threw: ' +
          (err && err.message ? err.message : String(err)),
      };
    }
  }
  return trace;
}

async function analyzeReport(input, options) {
  options = options || {};
  const trace = options.trace || await analyze(input, {
    typeDB: options.typeDB || TDB,
    accept: options.accept,
    watchers: options.watchers,
    smtTimeoutMs: options.smtTimeoutMs,
    contextUrl: options.contextUrl,
    fetchExternal: options.fetchExternal,
    loadExternal: options.loadExternal,
  });

  await synthesisePocs(trace, options);

  const flows = trace.taintFlows || [];
  const refuted = trace.refutedFlows || [];

  const bySource = Object.create(null);
  const bySink = Object.create(null);
  const bySeverity = Object.create(null);
  const byFile = Object.create(null);

  for (const f of flows) {
    const seenSrc = new Set();
    for (const srcEntry of f.source || []) {
      const k = srcEntry.label || '<unknown>';
      if (seenSrc.has(k)) continue;
      seenSrc.add(k);
      if (!bySource[k]) bySource[k] = [];
      bySource[k].push(f);
    }
    const sinkKey = (f.sink && f.sink.prop) || '<unknown>';
    if (!bySink[sinkKey]) bySink[sinkKey] = [];
    bySink[sinkKey].push(f);
    const sev = f.severity || 'medium';
    if (!bySeverity[sev]) bySeverity[sev] = [];
    bySeverity[sev].push(f);
    const file = (f.sink && f.sink.location && f.sink.location.file) || '<anonymous>';
    if (!byFile[file]) byFile[file] = [];
    byFile[file].push(f);
  }

  // Taint escapes: tainted data that left the analysed code (an
  // unresolved callee, an external module, an object of unknown
  // origin). They are reported next to the flows but are NOT
  // findings — nothing is known about what happens to the data — so
  // they get no severity and no PoC, and `counts.total` excludes them.
  const escapes = query.taintEscapes(trace).map(e => ({
    id: e.id,
    source: e.source,
    callee: e.callee,
    expression: e.expression || null,
    role: e.role,
    argIndex: e.argIndex,
    site: e.site,
    reason: e.reason,
    assumptionId: e.assumptionId,
  }));

  const counts = {
    total:    flows.length,
    critical: (bySeverity.critical || []).length,
    high:     (bySeverity.high || []).length,
    medium:   (bySeverity.medium || []).length,
    low:      (bySeverity.low || []).length,
    refuted:  refuted.length,
    escapes:  escapes.length,
  };

  return {
    schemaVersion: '2',
    flows,
    refuted,
    escapes,
    grouped: { bySource, bySink, bySeverity, byFile },
    counts,
    partial:  trace.partial,
    warnings: trace.warnings,
    trace: options.includeTrace ? trace : undefined,
  };
}

function render(report, opts) {
  opts = opts || {};
  const lines = [];
  const c = report.counts;
  lines.push('taint report: ' + c.total + ' flow(s) total' +
    (c.critical ? '  ' + c.critical + ' critical' : '') +
    (c.high     ? '  ' + c.high     + ' high'     : '') +
    (c.medium   ? '  ' + c.medium   + ' medium'   : '') +
    (c.low      ? '  ' + c.low      + ' low'      : '') +
    (c.refuted  ? '  (' + c.refuted + ' refuted by SMT)' : '') +
    (c.escapes  ? '  [' + c.escapes + ' taint escape(s) into unanalysed code]' : ''));
  if (report.partial) lines.push('  partial trace — analysis incomplete');
  if (report.warnings && report.warnings.length) {
    for (const w of report.warnings) {
      lines.push('  ! ' + (w.severity || 'warning') + ': ' + w.message);
    }
  }
  const groupBy = opts.groupBy || 'source';
  const groupMap = {
    source:   { label: 'source',   buckets: report.grouped && report.grouped.bySource },
    sink:     { label: 'sink',     buckets: report.grouped && report.grouped.bySink },
    severity: { label: 'severity', buckets: report.grouped && report.grouped.bySeverity },
    file:     { label: 'file',     buckets: report.grouped && report.grouped.byFile },
  };
  const chosen = groupMap[groupBy] || groupMap.source;
  const buckets = chosen.buckets || {};
  for (const key of Object.keys(buckets).sort()) {
    lines.push('');
    lines.push('  ' + chosen.label + ': ' + key + ' (' + buckets[key].length + ')');
    for (const f of buckets[key]) {
      const loc = f.sink && f.sink.location;
      const poc = f.poc && f.poc.payload != null ? '  payload: ' + f.poc.payload : '';
      lines.push('    ' + (loc ? loc.file + ':' + loc.line : '?') +
        '  ->  ' + ((f.sink && f.sink.prop) || '?') + poc);
    }
  }
  if (report.escapes && report.escapes.length > 0) {
    lines.push('');
    lines.push('  tainted data left the analysed code (not findings — the receiving code was not analysed):');
    for (const e of report.escapes) {
      const loc = e.site;
      const labels = (e.source || []).map(s => s.label).filter((l, i, a) => a.indexOf(l) === i).join(', ');
      const what = e.role === 'argument' ? 'argument ' + e.argIndex + ' of ' + e.callee
        : (e.role === 'receiver' ? '`this` of ' + e.callee : 'assigned to ' + e.callee);
      lines.push('    ' + (loc ? loc.file + ':' + loc.line : '?') + '  ' + labels + '  ->  ' + what +
        '  (' + e.reason + ')');
    }
  }
  return lines.join('\n');
}

module.exports = {
  analyze: analyzeReport,
  render,
  synthesisePocs,
  buildReproducer,
};
