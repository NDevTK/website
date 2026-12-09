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

const { analyze } = require('../src/index.js');
const TDB = require('../src/default-typedb.js');
const SMT = require('../src/smt.js');
const Z3 = require('../src/z3.js');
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
    const baseReGuards = addRegexCaptureGuards(basePath, symbolTable);
    if (baseReGuards && typeof Z3.getModelWithStatus === 'function') {
      const pathCheck = SMT.mkAnd(basePath, baseReGuards);
      if (pathCheck && !pathCheck.incompatible &&
          !hasUrlProtocolOp(pathCheck.expr) && !hasSymbolicNormalizer(pathCheck.expr) && !hasSymbolicDecoder(pathCheck.expr)) {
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
        (replaceAllEliminatesSubstr(val.expr, attempt.payload) ||
         pathForbidsPayloadSubstr(basePath, val.expr, attempt.payload) ||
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
    const splitGuards = addSplitDelimiterGuards(formula, symbolTable);
    const regexGuards = addRegexCaptureGuards(formula, symbolTable);
    const virtualGuards = (splitGuards && regexGuards)
      ? SMT.mkAnd(splitGuards, regexGuards)
      : (splitGuards || regexGuards);
    const solveFormula = virtualGuards ? SMT.mkAnd(formula, virtualGuards) : formula;
    if (!solveFormula || solveFormula.incompatible) {
      hadUnknownOrIncompatible = true;
      notes.push(attempt.name + ': INCOMPATIBLE');
      continue;
    }
    const solveCandidate = async (candFormula) => {
      if (candFormula.expr && hasUrlProtocolOp(candFormula.expr) &&
          typeof Z3.getModelWithStatus === 'function') {
        return await solveWithUrlProtocolAxioms(candFormula, solveCandidate);
      }
      if (candFormula.expr && hasSymbolicNormalizer(candFormula.expr) &&
          typeof Z3.getModelWithStatus === 'function') {
        return await solveWithStringNormalizers(candFormula, timeoutMs, solveCandidate);
      }
      if (candFormula.expr && hasSymbolicDecoder(candFormula.expr) &&
          typeof Z3.getModelWithStatus === 'function') {
        return await solveWithDecoderReduction(candFormula, timeoutMs, 0);
      }
      if (typeof Z3.getModelWithStatus === 'function') {
        return await Z3.getModelWithStatus(candFormula, timeoutMs);
      }
      const m = await Z3.getModel(candFormula, timeoutMs);
      return m ? { status: 'sat', model: m } : { status: 'unsat', model: null };
    };
    const solveWithPreferredBrowserInv = async (candFormula) => {
      const inv = buildBrowserSourceInvariants(candFormula, symbolTable);
      if (inv) {
        // Sound `slice(1)` elimination when the browser source carries a known
        // 1-char prefix (`#` for hash, `?` for search, `/` for pathname):
        //   prefixof(P, X) ∧ substr(X, 1, len(X) - 1)  <=>  X = P ++ tail
        // Rewriting `substr(X, 1, len(X) - 1)` to a fresh `|__sl1_X|` avoids
        // slow Z3 `str.substr`/`str.len` interactions on warm solvers.
        let simpFormula = candFormula;
        const sl1Syms = [];
        if (candFormula && typeof candFormula.expr === 'string' &&
            candFormula.expr.indexOf('(str.substr ') !== -1 && symbolTable && candFormula.sorts) {
          let expr = candFormula.expr;
          let sorts = null;
          const extraEqs = [];
          for (const symName of Object.keys(candFormula.sorts)) {
            if (candFormula.sorts[symName] !== 'String') continue;
            const meta = symbolTable[symName];
            if (!meta) continue;
            let pfx = null;
            if (meta.prop === 'hash' && meta.delivery === 'location-fragment') pfx = '#';
            else if (meta.prop === 'search' && meta.delivery === 'location-search' && !meta.queryParam) pfx = '?';
            else if (meta.prop === 'pathname' && meta.delivery === 'location-pathname') pfx = '/';
            if (!pfx) continue;
            const qSym = SMT._internals.quoteName(symName);
            const subPat = '(str.substr ' + qSym + ' 1 (- (str.len ' + qSym + ') 1))';
            if (expr.indexOf(subPat) === -1) continue;
            const tailSym = '__sl1_' + sl1Syms.length;
            sl1Syms.push(tailSym);
            if (!sorts) sorts = Object.assign(Object.create(null), candFormula.sorts);
            sorts[tailSym] = 'String';
            expr = expr.split(subPat).join('|' + tailSym + '|');
            extraEqs.push('(= ' + qSym + ' (str.++ ' + SMT.mkConst(pfx).expr + ' |' + tailSym + '|))');
          }
          if (extraEqs.length > 0) {
            simpFormula = {
              expr: '(and ' + expr + ' ' + extraEqs.join(' ') + ')',
              sorts,
              isBool: true,
            };
          }
        }
        const preferred = sl1Syms.length > 0 ? simpFormula : SMT.mkAnd(candFormula, inv);
        if (preferred && !preferred.incompatible) {
          const prefRes = await solveCandidate(preferred);
          if (prefRes && prefRes.status === 'sat' && prefRes.model) {
            if (sl1Syms.length > 0) {
              const clean = Object.create(null);
              for (const k of Object.keys(prefRes.model)) {
                if (k.startsWith('__sl1_')) continue;
                clean[k] = prefRes.model[k];
              }
              return { status: 'sat', model: clean };
            }
            return prefRes;
          }
          // Sound strengthening fallback when Z3 returns `unknown` on
          // `str.prefixof(P, X) ∧ str.contains(X, A) ∧ str.contains(X, B)`:
          // pin `X = P ++ tail` and strengthen `(str.contains X S)` to
          // `(str.contains tail S)` so Z3 avoids prefix/substring overlap search.
          if (prefRes && prefRes.status === 'unknown' && sl1Syms.length === 0 &&
              typeof candFormula.expr === 'string' && candFormula.sorts && symbolTable) {
            let stExpr = candFormula.expr;
            const stSorts = Object.assign(Object.create(null), candFormula.sorts);
            const pfxRewrites = [];
            for (const symName of Object.keys(candFormula.sorts)) {
              if (candFormula.sorts[symName] !== 'String') continue;
              const meta = symbolTable[symName];
              if (!meta) continue;
              let pfx = null;
              if (meta.prop === 'hash' && meta.delivery === 'location-fragment') pfx = '#';
              else if (meta.prop === 'search' && meta.delivery === 'location-search' && !meta.queryParam) pfx = '?';
              else if (meta.prop === 'pathname' && meta.delivery === 'location-pathname') pfx = '/';
              else if (meta.delivery === 'postMessage:origin' || meta.delivery === 'referrer') pfx = 'https://';
              if (!pfx) continue;
              const qSym = SMT._internals.quoteName(symName);
              const containsHead = '(str.contains ' + qSym + ' ';
              if (stExpr.indexOf(containsHead) === -1) continue;
              const tailName = '__pfx_' + pfxRewrites.length;
              stSorts[tailName] = 'String';
              stExpr = stExpr.split(containsHead).join('(str.contains |' + tailName + '| ');
              pfxRewrites.push({ symName, tailName, pfx, qSym });
            }
            if (pfxRewrites.length > 0) {
              const eqParts = pfxRewrites.map(rw =>
                '(= ' + rw.qSym + ' (str.++ ' + SMT.mkConst(rw.pfx).expr + ' |' + rw.tailName + '|))'
              );
              const strongFormula = {
                expr: '(and ' + stExpr + ' ' + eqParts.join(' ') + ')',
                sorts: stSorts,
                isBool: true,
              };
              const stRes = await solveCandidate(strongFormula);
              if (stRes && stRes.status === 'sat' && stRes.model) {
                const clean = Object.create(null);
                for (const k of Object.keys(stRes.model)) {
                  if (k.startsWith('__pfx_')) continue;
                  clean[k] = stRes.model[k];
                }
                return { status: 'sat', model: clean };
              }
            }
          }
        }
      }
      return await solveCandidate(candFormula);
    };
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
        const red = reduceReplaceAllNoOp({ expr: segExpr, sorts: val.sorts, stringResult: true, isBool: false });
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
      const redVal = val ? reduceReplaceAllNoOp(val) : null;
      const redPath = basePath ? reduceReplaceAllNoOp(basePath) : null;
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
      const resolved = await resolveVirtualDecoderRoots(
        witness, solveFormula, symbolTable, solveWithPreferredBrowserInv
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

// Advance past a single SMT-LIB s-expression starting at `start` (skipping
// leading spaces), respecting balanced parens, `""`-escaped strings, and
// `|...|` quoted symbols. Returns `{ expr, next }` or null if malformed.
function readSmtSexp(s, start) {
  let i = start;
  while (i < s.length && s[i] === ' ') i++;
  if (i >= s.length) return null;
  const atomStart = i;
  const ch0 = s[i];
  if (ch0 === '(') {
    let depth = 0;
    let inStr = false;
    let inPipe = false;
    while (i < s.length) {
      const ch = s[i];
      if (inStr) {
        if (ch === '"') {
          if (i + 1 < s.length && s[i + 1] === '"') { i += 2; continue; }
          inStr = false;
        }
      } else if (inPipe) {
        if (ch === '|') inPipe = false;
      } else if (ch === '"') {
        inStr = true;
      } else if (ch === '|') {
        inPipe = true;
      } else if (ch === '(') {
        depth++;
      } else if (ch === ')') {
        depth--;
        if (depth === 0) return { expr: s.slice(atomStart, i + 1), next: i + 1 };
      }
      i++;
    }
    return null;
  }
  if (ch0 === '"') {
    i++;
    while (i < s.length) {
      if (s[i] === '"') {
        if (i + 1 < s.length && s[i + 1] === '"') { i += 2; continue; }
        return { expr: s.slice(atomStart, i + 1), next: i + 1 };
      }
      i++;
    }
    return null;
  }
  if (ch0 === '|') {
    i++;
    while (i < s.length) {
      if (s[i] === '|') return { expr: s.slice(atomStart, i + 1), next: i + 1 };
      i++;
    }
    return null;
  }
  while (i < s.length && s[i] !== ' ' && s[i] !== ')') i++;
  return { expr: s.slice(atomStart, i), next: i };
}

// Replace every `(str.replace_all INNER NEEDLE REPL)` inside `formula` with
// `INNER` (innermost-first) and collect the sound non-occurrence guards
// `(not (str.contains INNER NEEDLE))`.
function reduceReplaceAllNoOp(formula) {
  if (!formula || typeof formula.expr !== 'string') {
    return { formula, guards: [] };
  }
  const TAG = '(str.replace_all ';
  let expr = formula.expr;
  const guards = [];
  const seenGuards = new Set();
  while (true) {
    const idx = expr.lastIndexOf(TAG);
    if (idx === -1) break;
    const a1 = readSmtSexp(expr, idx + TAG.length);
    if (!a1) break;
    const a2 = readSmtSexp(expr, a1.next);
    if (!a2) break;
    const a3 = readSmtSexp(expr, a2.next);
    if (!a3) break;
    let close = a3.next;
    while (close < expr.length && expr[close] === ' ') close++;
    if (close >= expr.length || expr[close] !== ')') break;
    const guard = '(not (str.contains ' + a1.expr + ' ' + a2.expr + '))';
    if (!seenGuards.has(guard)) {
      seenGuards.add(guard);
      guards.push(guard);
    }
    expr = expr.slice(0, idx) + a1.expr + expr.slice(close + 1);
  }
  if (guards.length === 0) return { formula, guards };
  return {
    formula: {
      expr,
      sorts: formula.sorts,
      isBool: formula.isBool,
      stringResult: formula.stringResult,
    },
    guards,
  };
}

// Parse an SMT-LIB double-quoted string literal (`"..."` with `""` and `\u{...}`
// escapes) into a raw JS string, or return null if not a string literal.
function parseSmtStringLit(tok) {
  if (typeof tok !== 'string' || tok.length < 2 || tok[0] !== '"' || tok[tok.length - 1] !== '"') {
    return null;
  }
  let out = '';
  for (let i = 1; i < tok.length - 1; i++) {
    const ch = tok[i];
    if (ch === '"' && i + 1 < tok.length - 1 && tok[i + 1] === '"') {
      out += '"';
      i++;
      continue;
    }
    if (ch === '\\' && tok[i + 1] === 'u' && tok[i + 2] === '{') {
      const end = tok.indexOf('}', i + 3);
      if (end > i + 3 && end < tok.length - 1) {
        const cp = parseInt(tok.slice(i + 3, end), 16);
        if (Number.isFinite(cp) && cp >= 0 && cp <= 0x10FFFF) {
          out += String.fromCodePoint(cp);
          i = end;
          continue;
        }
      }
    }
    out += ch;
  }
  return out;
}

// Sound mathematical check: if `expr` is a direct `(str.replace_all ...)` chain
// (with no outer concatenation re-introducing the character) where an elimination
// replaces single character `c` with a replacement string not containing `c`,
// and no outer replacement in the chain introduces `c`, then the output string
// can NEVER contain `c`, so any exploit payload containing `c` is provably UNSAT.
function replaceAllEliminatesSubstr(expr, payload) {
  if (typeof expr !== 'string' || typeof payload !== 'string' || !payload) return false;
  const TAG = '(str.replace_all ';
  const outerRepls = [];
  let cur = expr.trim();
  while (cur.startsWith(TAG)) {
    const a1 = readSmtSexp(cur, TAG.length);
    if (!a1) break;
    const a2 = readSmtSexp(cur, a1.next);
    if (!a2) break;
    const a3 = readSmtSexp(cur, a2.next);
    if (!a3) break;
    let close = a3.next;
    while (close < cur.length && cur[close] === ' ') close++;
    if (close !== cur.length - 1 || cur[close] !== ')') break;
    const needle = parseSmtStringLit(a2.expr);
    const repl = parseSmtStringLit(a3.expr);
    if (needle === null || repl === null) break;
    if (needle.length === 1 &&
        repl.indexOf(needle) === -1 &&
        payload.indexOf(needle) !== -1 &&
        outerRepls.every(r => r.indexOf(needle) === -1)) {
      return true;
    }
    outerRepls.push(repl);
    cur = a1.expr.trim();
  }
  return false;
}

// Sound mathematical check: inspect top-level conjuncts of `basePath` for
// `(not (str.contains valExpr lit))` or `(not (or ... (str.contains valExpr lit) ...))`
// (De Morgan: ¬(A ∨ B) ⟹ ¬A ∧ ¬B). Since substring containment is transitive,
// any payload containing `lit` is provably UNSAT against `contains`/`equals`/`prefixof`.
function pathForbidsPayloadSubstr(basePath, valExpr, payload) {
  if (!basePath || typeof basePath.expr !== 'string' ||
      typeof valExpr !== 'string' || typeof payload !== 'string' || !payload) {
    return false;
  }
  const target = valExpr.trim();
  const targetLowerExpr = '(js.toLowerCase ' + target + ')';
  const payloadLower = payload.toLowerCase();

  const readArgs = (s, start) => {
    const out = [];
    let pos = start;
    while (pos < s.length) {
      while (pos < s.length && s[pos] === ' ') pos++;
      if (pos >= s.length || s[pos] === ')') return { args: out, end: pos };
      const item = readSmtSexp(s, pos);
      if (!item) return null;
      out.push(item.expr);
      pos = item.next;
    }
    return null;
  };

  const checkNegatedTerm = (term) => {
    const t = term.trim();
    if (t.startsWith('(or ')) {
      const parsed = readArgs(t, 4);
      if (parsed && parsed.end === t.length - 1) {
        for (const d of parsed.args) {
          if (checkNegatedTerm(d)) return true;
        }
      }
      return false;
    }
    if (t.startsWith('(str.contains ')) {
      const parsed = readArgs(t, 14);
      if (parsed && parsed.end === t.length - 1 && parsed.args.length === 2) {
        const hay = parsed.args[0].trim();
        const lit = parseSmtStringLit(parsed.args[1].trim());
        if (lit && lit.length > 0) {
          if (hay === target && payload.indexOf(lit) !== -1) return true;
          if (hay === targetLowerExpr && lit === lit.toLowerCase() &&
              payloadLower.indexOf(lit) !== -1) return true;
        }
      }
    }
    return false;
  };

  const checkConjunct = (conj) => {
    const c = conj.trim();
    if (c.startsWith('(and ')) {
      const parsed = readArgs(c, 5);
      if (parsed && parsed.end === c.length - 1) {
        for (const sub of parsed.args) {
          if (checkConjunct(sub)) return true;
        }
      }
      return false;
    }
    if (c.startsWith('(not ')) {
      const parsed = readArgs(c, 5);
      if (parsed && parsed.end === c.length - 1 && parsed.args.length === 1) {
        return checkNegatedTerm(parsed.args[0]);
      }
    }
    return false;
  };

  return checkConjunct(basePath.expr);
}

function hasUrlProtocolOp(expr) {
  return typeof expr === 'string' &&
    (expr.indexOf('(js.urlProtocol ') !== -1 ||
     expr.indexOf('(js.urlOrigin ') !== -1 ||
     expr.indexOf('(js.urlHostname ') !== -1 ||
     expr.indexOf('(js.urlHost ') !== -1);
}

// Replace every `(js.urlProtocol INNER)`, `(js.urlOrigin INNER)`,
// `(js.urlHostname INNER)`, and `(js.urlHost INNER)` with fresh string symbols
// constrained by exact WHATWG URL Standard axioms (including
// `javascript://host/%0aalert(1)` authority hostname parsing), then delegate
// to `solveInner` and strip the synthetic symbols.
async function solveWithUrlProtocolAxioms(formula, solveInner) {
  const TAGS = [
    { tag: '(js.urlProtocol ', kind: 'protocol', prefix: '__uproto_' },
    { tag: '(js.urlOrigin ',   kind: 'origin',   prefix: '__uorig_' },
    { tag: '(js.urlHostname ', kind: 'hostname', prefix: '__uhostn_' },
    { tag: '(js.urlHost ',     kind: 'host',     prefix: '__uhost_' },
  ];
  let cur = formula.expr;
  const keyToSym = new Map();
  const entries = [];
  while (true) {
    let hit = null;
    let i = 0;
    while (i < cur.length) {
      const ch = cur[i];
      if (ch === '"') {
        i++;
        while (i < cur.length) {
          if (cur[i] === '"') {
            if (i + 1 < cur.length && cur[i + 1] === '"') { i += 2; continue; }
            i++;
            break;
          }
          i++;
        }
        continue;
      }
      if (ch === '|') {
        i++;
        while (i < cur.length && cur[i] !== '|') i++;
        if (i < cur.length) i++;
        continue;
      }
      if (ch === '(') {
        for (let ti = 0; ti < TAGS.length; ti++) {
          if (cur.startsWith(TAGS[ti].tag, i)) {
            hit = { idx: i, spec: TAGS[ti] };
            break;
          }
        }
      }
      i++;
    }
    if (!hit) break;
    const arg = readSmtSexp(cur, hit.idx + hit.spec.tag.length);
    if (!arg) break;
    let close = arg.next;
    while (close < cur.length && cur[close] === ' ') close++;
    if (close >= cur.length || cur[close] !== ')') break;
    const dedupKey = hit.spec.kind + '\0' + arg.expr;
    let symName = keyToSym.get(dedupKey);
    if (!symName) {
      symName = hit.spec.prefix + entries.length;
      keyToSym.set(dedupKey, symName);
      entries.push({ symName, kind: hit.spec.kind, innerExpr: arg.expr });
    }
    cur = cur.slice(0, hit.idx) + '|' + symName + '|' + cur.slice(close + 1);
  }
  if (entries.length === 0) {
    return await solveInner(formula);
  }
  const sorts = Object.assign(Object.create(null), formula.sorts || Object.create(null));
  const axioms = [];
  for (const e of entries) {
    sorts[e.symName] = 'String';
    const symTok = '|' + e.symName + '|';
    const lowerInner = '(js.toLowerCase ' + e.innerExpr + ')';
    const authEqNeedle = '(= ' + e.innerExpr + ' (str.++ "javascript://" (str.++ |__uauth_host| "/%0aalert(1)")))';
    const isAuthForm = cur.indexOf(authEqNeedle) !== -1;
    if (e.kind === 'protocol') {
      if (isAuthForm) {
        axioms.push('(= ' + symTok + ' "javascript:")');
      } else {
        axioms.push('(=> (str.prefixof "javascript:" ' + lowerInner + ') (= ' + symTok + ' "javascript:"))');
        axioms.push('(=> (str.prefixof "data:" ' + lowerInner + ') (= ' + symTok + ' "data:"))');
        axioms.push('(=> (str.prefixof "vbscript:" ' + lowerInner + ') (= ' + symTok + ' "vbscript:"))');
        axioms.push('(=> (str.prefixof "https://" ' + lowerInner + ') (= ' + symTok + ' "https:"))');
        axioms.push('(=> (str.prefixof "http://" ' + lowerInner + ') (= ' + symTok + ' "http:"))');
      }
    } else if (e.kind === 'origin') {
      if (isAuthForm) {
        axioms.push('(= ' + symTok + ' "null")');
      } else {
        axioms.push('(=> (str.prefixof "javascript:" ' + lowerInner + ') (= ' + symTok + ' "null"))');
        axioms.push('(=> (str.prefixof "data:" ' + lowerInner + ') (= ' + symTok + ' "null"))');
        axioms.push('(=> (str.prefixof "vbscript:" ' + lowerInner + ') (= ' + symTok + ' "null"))');
        axioms.push('(=> (str.prefixof "https://" ' + lowerInner + ') (str.prefixof "https://" ' + symTok + '))');
        axioms.push('(=> (str.prefixof "http://" ' + lowerInner + ') (str.prefixof "http://" ' + symTok + '))');
      }
    } else {
      // WHATWG URL hostname / host axioms:
      //   - `javascript:` without `//` and `data:` have empty host/hostname (`""`).
      //   - When the trigger fixes `INNER = "javascript://" + __uauth_host + "/%0aalert(1)"`,
      //     `__uauth_host` is already lowercase DNS/host-port charset so `hostname`/`host`
      //     equals `__uauth_host` directly (and `hostname` restricts out `:`).
      if (isAuthForm) {
        axioms.push('(= ' + symTok + ' |__uauth_host|)');
      } else {
        axioms.push('(=> (and (str.prefixof "javascript:" ' + lowerInner + ') (not (str.prefixof "javascript://" ' + lowerInner + '))) (= ' + symTok + ' ""))');
        axioms.push('(=> (str.prefixof "data:" ' + lowerInner + ') (= ' + symTok + ' ""))');
        axioms.push('(=> (and (str.prefixof "vbscript:" ' + lowerInner + ') (not (str.prefixof "vbscript://" ' + lowerInner + '))) (= ' + symTok + ' ""))');
      }
    }
  }
  const hasAuthHost = entries.some(e => e.kind === 'hostname' || e.kind === 'host') &&
    cur.indexOf('|__uauth_host|') !== -1;
  const needNoColon = entries.some(e => e.kind === 'hostname');
  const hostCegarGuards = [];
  const seenHostGuards = new Set();
  for (let round = 0; round < (hasAuthHost ? 4 : 1); round++) {
    const allAx = axioms.concat(hostCegarGuards);
    const nextExpr = '(and ' + cur + ' ' + allAx.join(' ') + ')';
    const res = await solveInner({ expr: nextExpr, sorts, isBool: true });
    if (!res || res.status !== 'sat' || !res.model) {
      return res;
    }
    if (hasAuthHost && typeof res.model.__uauth_host === 'string') {
      const h = res.model.__uauth_host;
      let badChar = null;
      if (h !== h.toLowerCase()) {
        for (let ci = 0; ci < h.length; ci++) {
          if (h[ci] !== h[ci].toLowerCase()) { badChar = h[ci]; break; }
        }
      }
      if (!badChar) {
        const forbidden = needNoColon ? '/?#: \t\r\n@' : '/?# \t\r\n@';
        for (let ci = 0; ci < h.length; ci++) {
          if (forbidden.indexOf(h[ci]) !== -1) { badChar = h[ci]; break; }
        }
      }
      if (!badChar && typeof URL === 'function') {
        let validHost = false;
        try {
          const parsed = new URL('javascript://' + h + '/%0aalert(1)');
          validHost = parsed.protocol === 'javascript:' &&
            (needNoColon ? parsed.hostname === h : parsed.host === h);
        } catch (_) {}
        if (!validHost) {
          for (let ci = 0; ci < h.length; ci++) {
            if (!/[a-z0-9.:-]/.test(h[ci])) { badChar = h[ci]; break; }
          }
        }
      }
      if (badChar) {
        const g = '(not (str.contains |__uauth_host| ' + SMT.mkConst(badChar).expr + '))';
        if (!seenHostGuards.has(g)) {
          seenHostGuards.add(g);
          hostCegarGuards.push(g);
          continue;
        }
        return { status: 'unknown', model: null };
      }
    }
    const clean = Object.create(null);
    for (const k of Object.keys(res.model)) {
      if (k.startsWith('__uproto_') || k.startsWith('__uorig_') ||
          k.startsWith('__uhostn_') || k.startsWith('__uhost_') ||
          k.startsWith('__utail_')) continue;
      clean[k] = res.model[k];
    }
    return { status: 'sat', model: clean };
  }
  return { status: 'unknown', model: null };
}

const SYMBOLIC_NORMALIZER_TAGS = [
  { tag: '(js.trim ', op: 'trim' },
  { tag: '(js.trimStart ', op: 'trimStart' },
  { tag: '(js.trimEnd ', op: 'trimEnd' },
  { tag: '(js.toLowerCase ', op: 'toLowerCase' },
  { tag: '(js.toUpperCase ', op: 'toUpperCase' },
];

function hasSymbolicNormalizer(expr) {
  if (typeof expr !== 'string') return false;
  for (let i = 0; i < SYMBOLIC_NORMALIZER_TAGS.length; i++) {
    if (expr.indexOf(SYMBOLIC_NORMALIZER_TAGS[i].tag) !== -1) return true;
  }
  return false;
}

function applyJsNormalizer(op, str) {
  const s = typeof str === 'string' ? str : '';
  if (op === 'trim') return s.trim();
  if (op === 'trimStart') return s.trimStart();
  if (op === 'trimEnd') return s.trimEnd();
  if (op === 'toLowerCase') return s.toLowerCase();
  if (op === 'toUpperCase') return s.toUpperCase();
  return s;
}

function findRightmostNormalizerTag(expr) {
  let last = null;
  let i = 0;
  while (i < expr.length) {
    const ch = expr[i];
    if (ch === '"') {
      i++;
      while (i < expr.length) {
        if (expr[i] === '"') {
          if (i + 1 < expr.length && expr[i + 1] === '"') { i += 2; continue; }
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    if (ch === '|') {
      i++;
      while (i < expr.length && expr[i] !== '|') i++;
      if (i < expr.length) i++;
      continue;
    }
    if (ch === '(') {
      for (let t = 0; t < SYMBOLIC_NORMALIZER_TAGS.length; t++) {
        if (expr.startsWith(SYMBOLIC_NORMALIZER_TAGS[t].tag, i)) {
          last = { idx: i, tag: SYMBOLIC_NORMALIZER_TAGS[t].tag, op: SYMBOLIC_NORMALIZER_TAGS[t].op };
          break;
        }
      }
    }
    i++;
  }
  return last;
}

function replaceInnermostNormalizers(expr) {
  let cur = expr;
  const keyToSym = new Map();
  const entries = [];
  while (true) {
    const hit = findRightmostNormalizerTag(cur);
    if (!hit) break;
    const arg = readSmtSexp(cur, hit.idx + hit.tag.length);
    if (!arg) break;
    let close = arg.next;
    while (close < cur.length && cur[close] === ' ') close++;
    if (close >= cur.length || cur[close] !== ')') break;
    const dedupKey = hit.op + '\0' + arg.expr;
    let symName = keyToSym.get(dedupKey);
    if (!symName) {
      symName = '__norm_' + entries.length;
      keyToSym.set(dedupKey, symName);
      entries.push({ symName, op: hit.op, innerExpr: arg.expr });
    }
    cur = cur.slice(0, hit.idx) + '|' + symName + '|' + cur.slice(close + 1);
  }
  return { expr: cur, entries };
}

// Sound CEGAR solver for `(js.trim*)`, `(js.toLowerCase)`, and `(js.toUpperCase)`:
//   1. Replace each normalizer call innermost-first with `|__norm_k|` constrained
//      by `(= |__norm_k| INNER)`.
//   2. Evaluate the real JS normalizer on Z3's witness for each `|__norm_k|`.
//      If `actual === witness` for every entry, the model is immediately verified.
//   3. Otherwise, plug each concrete `actual` into the formula with original
//      source symbols pinned to Z3's witness and verify in Z3 (handles mixed-case
//      inputs like `if (h.toUpperCase().startsWith("GO:")) el.innerHTML = h.slice(3)`).
//   4. If verification fails, add a targeted CEGAR blocking clause forbidding the
//      violating whitespace or letter case and retry (proving impossible guards
//      like `s.toLowerCase() === "ADMIN"` UNSAT).
async function solveWithStringNormalizers(formula, timeoutMs, solveInner) {
  const rep = replaceInnermostNormalizers(formula.expr);
  if (rep.entries.length === 0) {
    return await Z3.getModelWithStatus(formula, timeoutMs);
  }
  const origSorts = formula.sorts || Object.create(null);
  const baseSorts = Object.assign(Object.create(null), origSorts);
  const eqGuards = [];
  for (const e of rep.entries) {
    baseSorts[e.symName] = 'String';
    eqGuards.push('(= |' + e.symName + '| ' + e.innerExpr + ')');
  }
  const stripNorms = (model) => {
    const clean = Object.create(null);
    for (const k of Object.keys(model)) {
      if (k.startsWith('__norm_')) continue;
      clean[k] = model[k];
    }
    return clean;
  };

  const cegarGuards = [];
  const seenCegar = new Set();
  for (let round = 0; round < 4; round++) {
    const allGuards = eqGuards.concat(cegarGuards);
    const roundExpr = '(and ' + rep.expr + ' ' + allGuards.join(' ') + ')';
    const res = await solveInner({ expr: roundExpr, sorts: baseSorts, isBool: true });
    if (!res || res.status !== 'sat' || !res.model) {
      return res;
    }
    const actualBySym = Object.create(null);
    const mismatched = [];
    for (const e of rep.entries) {
      let rawVal = typeof res.model[e.symName] === 'string' ? res.model[e.symName] : '';
      if (e.innerExpr.startsWith('|__norm_') && e.innerExpr.endsWith('|')) {
        const refSym = e.innerExpr.slice(1, -1);
        if (Object.prototype.hasOwnProperty.call(actualBySym, refSym)) {
          rawVal = actualBySym[refSym];
        }
      }
      const actual = applyJsNormalizer(e.op, rawVal);
      actualBySym[e.symName] = actual;
      if (actual !== res.model[e.symName]) {
        mismatched.push({ entry: e, rawVal, actual });
      }
    }
    if (mismatched.length === 0) {
      return { status: 'sat', model: stripNorms(res.model) };
    }

    // Concrete verification: substitute exact JS-normalized outputs into `rep.expr`
    // and pin all original source symbols to the candidate witness.
    let verifyExpr = rep.expr;
    for (const e of rep.entries) {
      verifyExpr = verifyExpr.split('|' + e.symName + '|').join(SMT.mkConst(actualBySym[e.symName]).expr);
    }
    const pinEqs = [];
    for (const s of Object.keys(origSorts)) {
      if (!Object.prototype.hasOwnProperty.call(res.model, s)) continue;
      const symTok = SMT.mkSym(s, origSorts[s]).expr;
      pinEqs.push('(= ' + symTok + ' ' + SMT.mkConst(res.model[s]).expr + ')');
    }
    const fullVerifyExpr = pinEqs.length > 0
      ? '(and ' + verifyExpr + ' ' + pinEqs.join(' ') + ')'
      : verifyExpr;
    const verifyRes = await solveInner({ expr: fullVerifyExpr, sorts: origSorts, isBool: true });
    if (verifyRes && verifyRes.status === 'sat' && verifyRes.model) {
      return { status: 'sat', model: stripNorms(res.model) };
    }

    let addedGuard = false;
    for (const m of mismatched) {
      const symTok = '|' + m.entry.symName + '|';
      const op = m.entry.op;
      const rv = m.rawVal;
      let g = null;
      if ((op === 'trim' || op === 'trimStart') && rv.length > 0 && rv.trimStart() !== rv) {
        g = '(not (str.prefixof ' + SMT.mkConst(rv[0]).expr + ' ' + symTok + '))';
      } else if ((op === 'trim' || op === 'trimEnd') && rv.length > 0 && rv.trimEnd() !== rv) {
        g = '(not (str.suffixof ' + SMT.mkConst(rv[rv.length - 1]).expr + ' ' + symTok + '))';
      } else if (op === 'toLowerCase') {
        for (let ci = 0; ci < rv.length; ci++) {
          if (rv[ci] !== rv[ci].toLowerCase()) {
            g = '(not (str.contains ' + symTok + ' ' + SMT.mkConst(rv[ci]).expr + '))';
            break;
          }
        }
      } else if (op === 'toUpperCase') {
        for (let ci = 0; ci < rv.length; ci++) {
          if (rv[ci] !== rv[ci].toUpperCase()) {
            g = '(not (str.contains ' + symTok + ' ' + SMT.mkConst(rv[ci]).expr + '))';
            break;
          }
        }
      }
      if (g && !seenCegar.has(g)) {
        seenCegar.add(g);
        cegarGuards.push(g);
        addedGuard = true;
      }
    }
    if (!addedGuard) break;
  }
  return { status: 'unknown', model: null };
}

const POC_B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function encodeBase64Latin1ForPoc(raw) {
  if (typeof raw !== 'string') return null;
  let out = '';
  for (let i = 0; i < raw.length; i += 3) {
    const b0 = raw.charCodeAt(i);
    if (b0 > 255) return null;
    const has1 = i + 1 < raw.length;
    const has2 = i + 2 < raw.length;
    const b1 = has1 ? raw.charCodeAt(i + 1) : 0;
    const b2 = has2 ? raw.charCodeAt(i + 2) : 0;
    if (b1 > 255 || b2 > 255) return null;
    const triple = (b0 << 16) | (b1 << 8) | b2;
    out += POC_B64_ALPHABET[(triple >> 18) & 63];
    out += POC_B64_ALPHABET[(triple >> 12) & 63];
    out += has1 ? POC_B64_ALPHABET[(triple >> 6) & 63] : '=';
    out += has2 ? POC_B64_ALPHABET[triple & 63] : '=';
  }
  return out;
}

const SYMBOLIC_DECODER_TAGS = [
  { tag: '(js.atob ', op: 'atob' },
  { tag: '(js.decodeURIComponent ', op: 'decodeURIComponent' },
  { tag: '(js.decodeURI ', op: 'decodeURI' },
  { tag: '(js.encodeURIComponent ', op: 'encodeURIComponent' },
  { tag: '(js.encodeURI ', op: 'encodeURI' },
  { tag: '(js.jsonStringifyInner ', op: 'jsonStringifyInner' },
];

function hasSymbolicDecoder(expr) {
  if (typeof expr !== 'string') return false;
  for (let i = 0; i < SYMBOLIC_DECODER_TAGS.length; i++) {
    if (expr.indexOf(SYMBOLIC_DECODER_TAGS[i].tag) !== -1) return true;
  }
  return false;
}

// Compute valid encoded input candidates for a symbolic decoder `op` whose
// runtime result must equal `decoded`. Returns an array of mathematically
// verified candidate inputs (or null if `decoded` cannot be encoded, e.g.
// non-Latin-1 input to `atob` or lone surrogate to `encodeURIComponent`).
function encodeDecoderCandidatesForPoc(op, decoded) {
  if (typeof decoded !== 'string') return null;
  if (op === 'atob') {
    const b64 = encodeBase64Latin1ForPoc(decoded);
    return b64 === null ? null : [b64];
  }
  if (op === 'decodeURIComponent' || op === 'decodeURI') {
    let encoded = null;
    try {
      encoded = op === 'decodeURIComponent'
        ? encodeURIComponent(decoded)
        : encodeURI(decoded);
    } catch (_) {
      return null;
    }
    const candidates = [encoded];
    // Sound raw fallback: when `decoded` contains no '%', `decodeURI*(decoded)`
    // returns `decoded` verbatim, satisfying guards that inspect unescaped chars
    // like `if (raw.startsWith("<")) decodeURIComponent(raw)`.
    if (encoded !== decoded && decoded.indexOf('%') === -1) {
      candidates.push(decoded);
    }
    return candidates;
  }
  if (op === 'encodeURIComponent' || op === 'encodeURI') {
    const allowedRe = op === 'encodeURIComponent'
      ? /^[A-Za-z0-9\-_.!~*'()%]*$/
      : /^[A-Za-z0-9\-_.!~*'();/?:@&=+$,#%]*$/;
    if (!allowedRe.test(decoded)) return null;
    try {
      const raw = op === 'encodeURIComponent'
        ? decodeURIComponent(decoded)
        : decodeURI(decoded);
      const roundTrip = op === 'encodeURIComponent'
        ? encodeURIComponent(raw)
        : encodeURI(raw);
      if (roundTrip !== decoded) return null;
      return [raw];
    } catch (_) {
      return null;
    }
  }
  if (op === 'jsonStringifyInner') {
    try {
      const raw = JSON.parse('"' + decoded + '"');
      if (typeof raw !== 'string') return null;
      if (JSON.stringify(raw).slice(1, -1) !== decoded) return null;
      return [raw];
    } catch (_) {
      return null;
    }
  }
  return null;
}

// Scan `expr` left-to-right (skipping string literals and `|...|` symbols)
// and replace every outermost `(js.<decoder> INNER)` with a fresh SMT string
// symbol `|__dec_<depth>_<k>|`, deduplicating identical `(op, INNER)` pairs.
function replaceOutermostDecoder(expr, depth) {
  const keyToSym = new Map();
  const entries = [];
  let out = '';
  let i = 0;
  while (i < expr.length) {
    const ch = expr[i];
    if (ch === '"') {
      const start = i++;
      while (i < expr.length) {
        if (expr[i] === '"') {
          if (i + 1 < expr.length && expr[i + 1] === '"') { i += 2; continue; }
          i++;
          break;
        }
        i++;
      }
      out += expr.slice(start, i);
      continue;
    }
    if (ch === '|') {
      const start = i++;
      while (i < expr.length && expr[i] !== '|') i++;
      if (i < expr.length) i++;
      out += expr.slice(start, i);
      continue;
    }
    let matched = null;
    if (ch === '(') {
      for (let t = 0; t < SYMBOLIC_DECODER_TAGS.length; t++) {
        if (expr.startsWith(SYMBOLIC_DECODER_TAGS[t].tag, i)) {
          matched = SYMBOLIC_DECODER_TAGS[t];
          break;
        }
      }
    }
    if (matched) {
      const arg = readSmtSexp(expr, i + matched.tag.length);
      if (arg) {
        let close = arg.next;
        while (close < expr.length && expr[close] === ' ') close++;
        if (close < expr.length && expr[close] === ')') {
          const dedupKey = matched.op + '\0' + arg.expr;
          let symName = keyToSym.get(dedupKey);
          if (!symName) {
            symName = '__dec_' + depth + '_' + entries.length;
            keyToSym.set(dedupKey, symName);
            entries.push({ symName, op: matched.op, innerExpr: arg.expr });
          }
          out += '|' + symName + '|';
          i = close + 1;
          continue;
        }
      }
    }
    out += ch;
    i++;
  }
  return { expr: out, entries };
}

function buildBrowserSourceInvariants(formula, symbolTable) {
  if (!formula || !formula.sorts || !symbolTable) return null;
  let acc = null;
  for (const symName of Object.keys(formula.sorts)) {
    if (formula.sorts[symName] !== 'String') continue;
    const meta = symbolTable[symName];
    if (!meta) continue;
    let reqPrefix = null;
    if (meta.prop === 'hash' && meta.delivery === 'location-fragment') {
      reqPrefix = '#';
    } else if (meta.prop === 'search' && meta.delivery === 'location-search' && !meta.queryParam) {
      reqPrefix = '?';
    } else if (meta.prop === 'pathname' && meta.delivery === 'location-pathname') {
      reqPrefix = '/';
    } else if (meta.delivery === 'postMessage:origin' || meta.delivery === 'referrer') {
      reqPrefix = 'https://';
    }
    if (!reqPrefix) continue;
    const symF = SMT.mkSym(symName, 'String');
    const inv = SMT.mkPrefixOf(SMT.mkConst(reqPrefix), symF);
    if (inv && !inv.incompatible) {
      acc = acc ? SMT.mkAnd(acc, inv) : inv;
    }
  }
  return acc;
}

// For every symbolic `str.split(sep)` segment (`__split_N.i`) referenced in
// `formula`, assert `(not (str.contains |sym| sep))` so Z3 never synthesizes
// a segment that would itself be broken apart by `.split(sep)`.
function addSplitDelimiterGuards(formula, symbolTable) {
  if (!formula || !formula.sorts || !symbolTable) return null;
  let acc = null;
  for (const symName of Object.keys(formula.sorts)) {
    if (formula.sorts[symName] !== 'String') continue;
    const meta = symbolTable[symName];
    if (!meta || typeof meta.splitSep !== 'string' || !meta.splitSep) continue;
    const symF = SMT.mkSym(symName, 'String');
    const contains = SMT.mkContains(symF, SMT.mkConst(meta.splitSep));
    const guard = contains ? SMT.mkNot(contains) : null;
    if (guard && !guard.incompatible) {
      acc = acc ? SMT.mkAnd(acc, guard) : guard;
    }
  }
  return acc;
}

// For every symbolic regex capture group (`__re_N.k`) referenced in `formula`,
// assert its sound structural guards: forbidden characters/delimiters (`[^&]+`,
// `.` excluding `\n`/`\r`, following literal delimiter), min/max length bounds,
// and finite literal alternations (`(admin|guest)`).
function addRegexCaptureGuards(formula, symbolTable) {
  if (!formula || !formula.sorts || !symbolTable) return null;
  let acc = null;
  const conjoin = (g) => {
    if (g && !g.incompatible) acc = acc ? SMT.mkAnd(acc, g) : g;
  };
  for (const symName of Object.keys(formula.sorts)) {
    if (formula.sorts[symName] !== 'String') continue;
    const meta = symbolTable[symName];
    if (!meta || typeof meta.reGroupIndex !== 'number') continue;
    const symF = SMT.mkSym(symName, 'String');
    if (Array.isArray(meta.reAllowedLits) && meta.reAllowedLits.length > 0) {
      let disj = null;
      for (const lit of meta.reAllowedLits) {
        const eq = SMT.mkCmp('===', symF, SMT.mkConst(lit));
        if (eq && !eq.incompatible) disj = disj ? SMT.mkOr(disj, eq) : eq;
      }
      conjoin(disj);
      continue;
    }
    if (Array.isArray(meta.reForbidChars)) {
      for (const ch of meta.reForbidChars) {
        const c = SMT.mkContains(symF, SMT.mkConst(ch));
        if (c) conjoin(SMT.mkNot(c));
      }
    }
    if (Array.isArray(meta.reForbidLits)) {
      for (const lit of meta.reForbidLits) {
        const c = SMT.mkContains(symF, SMT.mkConst(lit));
        if (c) conjoin(SMT.mkNot(c));
      }
    }
    if (typeof meta.reMinLen === 'number' && meta.reMinLen > 0) {
      const lenF = SMT.mkLength(symF);
      if (lenF) conjoin(SMT.mkCmp('>=', lenF, SMT.mkConst(meta.reMinLen)));
    }
    if (typeof meta.reMaxLen === 'number' && meta.reMaxLen >= 0) {
      const lenF = SMT.mkLength(symF);
      if (lenF) conjoin(SMT.mkCmp('<=', lenF, SMT.mkConst(meta.reMaxLen)));
    }
  }
  return acc;
}

function buildChildToParentMap(schema, symbolTable) {
  const map = Object.create(null);
  if (schema) {
    for (const parent in schema) {
      const list = schema[parent];
      if (!Array.isArray(list)) continue;
      for (const c of list) {
        if (c && c.name && c.prop !== undefined) {
          map[c.name] = { parent, prop: String(c.prop) };
        }
      }
    }
  }
  if (symbolTable) {
    for (const sym of Object.keys(symbolTable)) {
      if (map[sym]) continue;
      const meta = symbolTable[sym];
      if (meta && meta.parent && meta.prop !== undefined) {
        map[sym] = { parent: meta.parent, prop: String(meta.prop) };
      }
    }
  }
  return map;
}

// Walk parent links from `sym` to its root symbol, returning `{ root, path }`
// where `path` is the property sequence from `root` down to `sym`
// (e.g. `['user', 'profile', 'bio']`). Protected against cycles.
function walkSymbolAncestry(sym, childToParent) {
  const path = [];
  let cur = sym;
  const seen = new Set();
  while (cur && !seen.has(cur)) {
    seen.add(cur);
    const link = childToParent[cur];
    if (!link || !link.parent) break;
    path.unshift(link.prop);
    cur = link.parent;
  }
  return { root: cur, path };
}

const CANONICAL_ARRAY_IDX_RE = /^(?:0|[1-9]\d*)$/;

// Materialize an array of `{ path: string[], value }` leaf/intermediate entries
// into a nested JS object/array structure. Deeper structured children cleanly
// override intermediate truthiness scalars (`if (cfg.user) sink(cfg.user.bio)`),
// and containers whose keys are purely canonical non-negative integers (0..32)
// materialize as real JS Arrays (`cfg.items[0].html` -> `[{ html: ... }]`).
function materializeNestedTree(entries) {
  const root = { hasValue: false, value: undefined, children: new Map() };
  for (const ent of entries) {
    if (!ent || !Array.isArray(ent.path) || ent.path.length === 0) continue;
    let node = root;
    for (let i = 0; i < ent.path.length; i++) {
      const seg = String(ent.path[i]);
      let next = node.children.get(seg);
      if (!next) {
        next = { hasValue: false, value: undefined, children: new Map() };
        node.children.set(seg, next);
      }
      node = next;
    }
    node.hasValue = true;
    node.value = ent.value;
  }
  const toJs = (node) => {
    if (node.children.size === 0) return node.value;
    let allIdx = true;
    let maxIdx = -1;
    for (const k of node.children.keys()) {
      if (!CANONICAL_ARRAY_IDX_RE.test(k)) { allIdx = false; break; }
      const n = Number(k);
      if (!Number.isSafeInteger(n) || n > 32) { allIdx = false; break; }
      if (n > maxIdx) maxIdx = n;
    }
    if (allIdx && maxIdx >= 0) {
      const arr = new Array(maxIdx + 1).fill(null);
      for (const [k, child] of node.children.entries()) {
        arr[Number(k)] = toJs(child);
      }
      return arr;
    }
    const obj = {};
    for (const [k, child] of node.children.entries()) {
      obj[k] = toJs(child);
    }
    return obj;
  };
  return toJs(root);
}

// Resolve virtual decoder roots (`__json_*` from `JSON.parse(derivedExpr)`,
// `__split_*` from `derivedExpr.split(sep)`, and `__re_*` from
// `RegExp.prototype.exec` / `String.prototype.match`) back into concrete
// source-symbol witnesses by serializing the solved child fields and solving
// `(= sourceExpr serialized)` alongside all remaining constraints (composing
// seamlessly with `#`/`?` browser prefix invariants and two-step `atob` /
// `decodeURIComponent` / `decodeURI` solving).
async function resolveVirtualDecoderRoots(witness, solveFormula, symbolTable, solveFn, depth) {
  depth = depth || 0;
  if (!witness || !symbolTable || depth > 4) return null;

  const childToParent = buildChildToParentMap(null, symbolTable);
  const jsonGroups = Object.create(null);
  const splitGroups = Object.create(null);
  const regexGroups = Object.create(null);
  const virtualSyms = new Set();
  const symToVirtualRoot = Object.create(null);

  for (const sym of Object.keys(witness)) {
    const anc = walkSymbolAncestry(sym, childToParent);
    if (!anc.path.length) continue;
    const rMeta = symbolTable[anc.root];
    if (!rMeta) continue;
    if (rMeta.jsonRoot && rMeta.jsonSourceExpr) {
      virtualSyms.add(sym);
      symToVirtualRoot[sym] = anc.root;
      if (!jsonGroups[anc.root]) {
        jsonGroups[anc.root] = { meta: rMeta, entries: [] };
      }
      jsonGroups[anc.root].entries.push({ path: anc.path, value: witness[sym] });
    } else if (rMeta.splitRoot && rMeta.splitSourceExpr) {
      virtualSyms.add(sym);
      symToVirtualRoot[sym] = anc.root;
      if (!splitGroups[anc.root]) {
        splitGroups[anc.root] = { meta: rMeta, parts: Object.create(null), maxIdx: -1 };
      }
      const meta = symbolTable[sym];
      const idx = (meta && typeof meta.splitIndex === 'number') ? meta.splitIndex : Number(anc.path[0]);
      if (Number.isInteger(idx) && idx >= 0) {
        splitGroups[anc.root].parts[idx] = String(witness[sym]);
        if (idx > splitGroups[anc.root].maxIdx) splitGroups[anc.root].maxIdx = idx;
      }
    } else if (rMeta.regexRoot && rMeta.reSourceExpr) {
      virtualSyms.add(sym);
      symToVirtualRoot[sym] = anc.root;
      if (!regexGroups[anc.root]) {
        regexGroups[anc.root] = { meta: rMeta, caps: Object.create(null) };
      }
      const meta = symbolTable[sym];
      const idx = (meta && typeof meta.reGroupIndex === 'number') ? meta.reGroupIndex : Number(anc.path[0]);
      if (Number.isInteger(idx) && idx >= 1) {
        regexGroups[anc.root].caps[idx] = String(witness[sym]);
      }
    }
  }

  // Also check sorts in case a virtual symbol was referenced in solveFormula
  // but omitted from Z3's model as unconstrained.
  if (solveFormula && solveFormula.sorts) {
    for (const sym of Object.keys(solveFormula.sorts)) {
      if (virtualSyms.has(sym)) continue;
      const anc = walkSymbolAncestry(sym, childToParent);
      if (!anc.path.length) continue;
      const rMeta = symbolTable[anc.root];
      if (rMeta && (
          (rMeta.jsonRoot && rMeta.jsonSourceExpr) ||
          (rMeta.splitRoot && rMeta.splitSourceExpr) ||
          (rMeta.regexRoot && rMeta.reSourceExpr))) {
        virtualSyms.add(sym);
        symToVirtualRoot[sym] = anc.root;
      }
    }
  }

  const allJsonRoots = Object.keys(jsonGroups);
  const allSplitRoots = Object.keys(splitGroups);
  const allRegexRoots = Object.keys(regexGroups);
  if (allJsonRoots.length === 0 && allSplitRoots.length === 0 && allRegexRoots.length === 0) return null;

  // Topological leaf-first ordering: if a virtual root `r` has child symbols
  // referenced in another active virtual root's `sourceSorts` (e.g.
  // `JSON.parse(raw.match(/data=(.+)/)[1])` where `__json_12` depends on
  // `__re_8.1`), resolve the outer decoder (`__json_12`) first and defer
  // `__re_8` to depth+1!
  const dependedRoots = new Set();
  const markDeps = (srcSorts) => {
    if (!srcSorts) return;
    for (const s of Object.keys(srcSorts)) {
      const anc = walkSymbolAncestry(s, childToParent);
      if (anc.path.length && (jsonGroups[anc.root] || splitGroups[anc.root] || regexGroups[anc.root])) {
        dependedRoots.add(anc.root);
      }
    }
  };
  for (const r of allJsonRoots) markDeps(jsonGroups[r].meta.jsonSourceSorts);
  for (const r of allSplitRoots) markDeps(splitGroups[r].meta.splitSourceSorts);
  for (const r of allRegexRoots) markDeps(regexGroups[r].meta.reSourceSorts);

  const jsonRoots = allJsonRoots.filter(r => !dependedRoots.has(r));
  const splitRoots = allSplitRoots.filter(r => !dependedRoots.has(r));
  const regexRoots = allRegexRoots.filter(r => !dependedRoots.has(r));
  const activeRootSet = new Set(jsonRoots.concat(splitRoots, regexRoots));
  if (activeRootSet.size === 0) {
    // Fallback if cyclic (should never happen): resolve all.
    for (const r of allJsonRoots) { jsonRoots.push(r); activeRootSet.add(r); }
    for (const r of allSplitRoots) { splitRoots.push(r); activeRootSet.add(r); }
    for (const r of allRegexRoots) { regexRoots.push(r); activeRootSet.add(r); }
  }

  const activeVirtualSyms = new Set();
  for (const sym of virtualSyms) {
    const vr = symToVirtualRoot[sym];
    if (vr && activeRootSet.has(vr)) {
      activeVirtualSyms.add(sym);
    }
  }

  let expr = (solveFormula && typeof solveFormula.expr === 'string') ? solveFormula.expr : 'true';
  const sorts = Object.assign(Object.create(null), (solveFormula && solveFormula.sorts) || Object.create(null));

  for (const sym of activeVirtualSyms) {
    const sort = sorts[sym] || 'String';
    delete sorts[sym];
    const tok = SMT.mkSym(sym, sort).expr;
    const rawVal = Object.prototype.hasOwnProperty.call(witness, sym)
      ? witness[sym]
      : (sort === 'Int' ? 0 : (sort === 'Bool' ? false : ''));
    const lit = SMT.mkConst(rawVal).expr;
    expr = expr.split(tok).join(lit);
  }

  const eqs = [];
  const relaxedEqs = [];
  let hasRelaxed = false;
  for (const root of jsonRoots) {
    const g = jsonGroups[root];
    const materialized = materializeNestedTree(g.entries);
    const encoded = JSON.stringify(materialized);
    const lit = SMT.mkConst(encoded).expr;
    const eq = '(= ' + g.meta.jsonSourceExpr + ' ' + lit + ')';
    eqs.push(eq);
    relaxedEqs.push(eq);
    const srcSorts = g.meta.jsonSourceSorts || {};
    for (const sk of Object.keys(srcSorts)) sorts[sk] = srcSorts[sk];
  }
  for (const root of splitRoots) {
    const g = splitGroups[root];
    const arr = [];
    for (let i = 0; i <= g.maxIdx; i++) {
      arr.push(Object.prototype.hasOwnProperty.call(g.parts, i) ? g.parts[i] : '');
    }
    const encoded = arr.join(g.meta.splitSep);
    const lit = SMT.mkConst(encoded).expr;
    const eq = '(= ' + g.meta.splitSourceExpr + ' ' + lit + ')';
    eqs.push(eq);
    relaxedEqs.push(eq);
    const srcSorts = g.meta.splitSourceSorts || {};
    for (const sk of Object.keys(srcSorts)) sorts[sk] = srcSorts[sk];
  }
  const regexVerifiers = [];
  for (const root of regexRoots) {
    const g = regexGroups[root];
    const segs = g.meta.reSegments || [];
    let encoded = '';
    for (let si = 0; si < segs.length; si++) {
      const seg = segs[si];
      if (seg.kind === 'lit') encoded += seg.value;
      else if (seg.kind === 'noncap') encoded += seg.sample;
      else if (seg.kind === 'cap') {
        encoded += Object.prototype.hasOwnProperty.call(g.caps, seg.index)
          ? g.caps[seg.index]
          : seg.defaultSample;
      }
    }
    let jsRe = null;
    try {
      const cleanFlags = String(g.meta.reFlags || '').replace(/[gy]/g, '');
      jsRe = new RegExp(g.meta.rePattern, cleanFlags);
    } catch (_) {
      return { status: 'unknown', model: null };
    }
    const checkMatch = (str) => {
      const m = jsRe.exec(str);
      if (!m) return false;
      for (const k of Object.keys(g.caps)) {
        if (m[Number(k)] !== g.caps[k]) return false;
      }
      return true;
    };
    if (!checkMatch(encoded)) {
      return { status: 'unknown', model: null };
    }
    // For unanchored regexes applied directly to a browser-prefixed source
    // (e.g. `location.search.match(/q=([^&]+)/)` or `location.hash.match(/bio=(.+)/)`),
    // prepend the browser's mandatory prefix if it preserves every capture group.
    if (!g.meta.reAnchoredStart) {
      const rawSrc = g.meta.reSourceExpr.trim();
      const bareSym = (rawSrc.startsWith('|') && rawSrc.endsWith('|') && rawSrc.indexOf('|', 1) === rawSrc.length - 1)
        ? rawSrc.slice(1, -1)
        : rawSrc;
      const srcMeta = symbolTable[bareSym];
      if (srcMeta) {
        let pfx = null;
        if (srcMeta.prop === 'hash' && srcMeta.delivery === 'location-fragment') pfx = '#';
        else if (srcMeta.prop === 'search' && srcMeta.delivery === 'location-search' && !srcMeta.queryParam) pfx = '?';
        else if (srcMeta.prop === 'pathname' && srcMeta.delivery === 'location-pathname') pfx = '/';
        else if (srcMeta.prop === 'href' && srcMeta.delivery === 'location-href') pfx = 'https://example.com/?';
        if (pfx && !encoded.startsWith(pfx) && checkMatch(pfx + encoded)) {
          encoded = pfx + encoded;
        }
      }
    }
    const lit = SMT.mkConst(encoded).expr;
    eqs.push('(= ' + g.meta.reSourceExpr + ' ' + lit + ')');
    if (!g.meta.reAnchoredStart) {
      hasRelaxed = true;
      relaxedEqs.push('(str.suffixof ' + lit + ' ' + g.meta.reSourceExpr + ')');
      regexVerifiers.push({ sourceExpr: g.meta.reSourceExpr, checkMatch });
    } else if (!g.meta.reAnchoredEnd) {
      hasRelaxed = true;
      relaxedEqs.push('(str.prefixof ' + lit + ' ' + g.meta.reSourceExpr + ')');
      regexVerifiers.push({ sourceExpr: g.meta.reSourceExpr, checkMatch });
    } else {
      relaxedEqs.push('(= ' + g.meta.reSourceExpr + ' ' + lit + ')');
    }
    const srcSorts = g.meta.reSourceSorts || {};
    for (const sk of Object.keys(srcSorts)) sorts[sk] = srcSorts[sk];
  }

  let nextFormula = { expr: '(and ' + expr + ' ' + eqs.join(' ') + ')', sorts, isBool: true };
  let step2 = await solveFn(nextFormula);
  if ((!step2 || step2.status !== 'sat' || !step2.model) && hasRelaxed) {
    const relaxedFormula = { expr: '(and ' + expr + ' ' + relaxedEqs.join(' ') + ')', sorts, isBool: true };
    const r2 = await solveFn(relaxedFormula);
    if (r2 && r2.status === 'sat' && r2.model) {
      let allMatch = true;
      for (const rv of regexVerifiers) {
        const concreteSrc = PocOracle.evalSmtString(rv.sourceExpr, r2.model);
        if (concreteSrc !== null && !rv.checkMatch(concreteSrc)) {
          allMatch = false;
          break;
        }
      }
      if (allMatch) {
        nextFormula = relaxedFormula;
        step2 = r2;
      }
    }
  }
  if (!step2 || step2.status !== 'sat' || !step2.model) {
    return step2 || { status: 'unknown', model: null };
  }

  const merged = Object.create(null);
  for (const k of Object.keys(witness)) {
    if (!activeVirtualSyms.has(k)) merged[k] = witness[k];
  }
  for (const k of Object.keys(step2.model)) {
    if (!activeVirtualSyms.has(k)) merged[k] = step2.model[k];
  }

  const nested = await resolveVirtualDecoderRoots(merged, nextFormula, symbolTable, solveFn, depth + 1);
  if (nested) return nested;
  return { status: 'sat', model: merged };
}

// Two-step SMT decoder solver for `(js.atob INNER)`, `(js.decodeURIComponent INNER)`,
// and `(js.decodeURI INNER)`:
//   Step 1: Replace each outermost `(js.<decoder> INNER)` with a fresh string
//           symbol `|__dec_d_k|` and solve with Z3.
//   Step 2: Encode each solved decoded value `v_k` using the decoder's inverse
//           (`btoa`, `encodeURIComponent`, `encodeURI`, plus sound raw fallback
//           for percent-free strings), pin `|__dec_d_k|` to `v_k`, conjoin
//           `(= INNER "enc_k")`, and solve recursively (supporting arbitrarily
//           nested compositions like `atob(decodeURIComponent(x))` or
//           `decodeURIComponent(atob(x))`).
async function solveWithDecoderReduction(formula, timeoutMs, depth) {
  if (!formula || typeof formula.expr !== 'string' ||
      depth > 4 || !hasSymbolicDecoder(formula.expr)) {
    return await Z3.getModelWithStatus(formula, timeoutMs);
  }
  const rep = replaceOutermostDecoder(formula.expr, depth);
  if (rep.entries.length === 0) {
    return await Z3.getModelWithStatus(formula, timeoutMs);
  }
  const step1Sorts = Object.assign(Object.create(null), formula.sorts || Object.create(null));
  const asciiGuards = [];
  for (const e of rep.entries) {
    step1Sorts[e.symName] = 'String';
    if (e.op === 'jsonStringifyInner') {
      asciiGuards.push('(str.in_re |' + e.symName + '| (re.* (re.union (re.range " " "!") (re.range "#" "[") (re.range "]" "~"))))');
    } else {
      asciiGuards.push('(str.in_re |' + e.symName + '| (re.* (re.range " " "~")))');
    }
  }
  let step1Res = await Z3.getModelWithStatus(
    { expr: rep.expr, sorts: step1Sorts, isBool: true },
    timeoutMs
  );
  if (!step1Res || step1Res.status !== 'sat' || !step1Res.model) {
    return step1Res;
  }

  let needAsciiRetry = false;
  for (const e of rep.entries) {
    const decoded = typeof step1Res.model[e.symName] === 'string'
      ? step1Res.model[e.symName]
      : '';
    if (encodeDecoderCandidatesForPoc(e.op, decoded) === null) {
      needAsciiRetry = true;
      break;
    }
  }
  if (needAsciiRetry) {
    const step1AsciiExpr = '(and ' + rep.expr + ' ' + asciiGuards.join(' ') + ')';
    step1Res = await Z3.getModelWithStatus(
      { expr: step1AsciiExpr, sorts: step1Sorts, isBool: true },
      timeoutMs
    );
    if (!step1Res || step1Res.status !== 'sat' || !step1Res.model) {
      return step1Res;
    }
  }

  let concreteExpr = rep.expr;
  const entrySpecs = [];
  for (const e of rep.entries) {
    const decoded = typeof step1Res.model[e.symName] === 'string'
      ? step1Res.model[e.symName]
      : '';
    const candidates = encodeDecoderCandidatesForPoc(e.op, decoded);
    if (!candidates || candidates.length === 0) {
      return { status: 'unknown', model: null };
    }
    const decodedLit = SMT.mkConst(decoded).expr;
    concreteExpr = concreteExpr.split('|' + e.symName + '|').join(decodedLit);
    entrySpecs.push({ entry: e, candidates });
  }

  // Build candidate assignments: primary first (percent-encoded / base64), then
  // all-secondary (raw percent-free strings for URI decoders) and per-entry
  // toggles if needed.
  const plans = [entrySpecs.map(() => 0)];
  const hasSecondary = entrySpecs.some(s => s.candidates.length > 1);
  if (hasSecondary) {
    plans.push(entrySpecs.map(s => (s.candidates.length > 1 ? 1 : 0)));
    if (entrySpecs.length > 1) {
      for (let i = 0; i < entrySpecs.length; i++) {
        if (entrySpecs[i].candidates.length > 1) {
          const plan = entrySpecs.map(() => 0);
          plan[i] = 1;
          plans.push(plan);
        }
      }
    }
  }

  let lastRes = { status: 'unsat', model: null };
  for (const plan of plans) {
    const eqConstraints = [];
    for (let i = 0; i < entrySpecs.length; i++) {
      const enc = entrySpecs[i].candidates[plan[i]];
      const encLit = SMT.mkConst(enc).expr;
      eqConstraints.push('(= ' + entrySpecs[i].entry.innerExpr + ' ' + encLit + ')');
    }
    const step2Expr = '(and ' + concreteExpr + ' ' + eqConstraints.join(' ') + ')';
    const step2Res = await solveWithDecoderReduction(
      { expr: step2Expr, sorts: formula.sorts || Object.create(null), isBool: true },
      timeoutMs,
      depth + 1
    );
    if (step2Res && step2Res.status === 'sat' && step2Res.model) {
      const cleanModel = Object.create(null);
      for (const k of Object.keys(step2Res.model)) {
        if (k.startsWith('__dec_')) continue;
        cleanModel[k] = step2Res.model[k];
      }
      return { status: 'sat', model: cleanModel };
    }
    lastRes = step2Res || lastRes;
  }
  return lastRes;
}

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

  const counts = {
    total:    flows.length,
    critical: (bySeverity.critical || []).length,
    high:     (bySeverity.high || []).length,
    medium:   (bySeverity.medium || []).length,
    low:      (bySeverity.low || []).length,
    refuted:  refuted.length,
  };

  return {
    schemaVersion: '2',
    flows,
    refuted,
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
    (c.refuted  ? '  (' + c.refuted + ' refuted by SMT)' : ''));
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
  return lines.join('\n');
}

module.exports = {
  analyze: analyzeReport,
  render,
  synthesisePocs,
  buildReproducer,
};
