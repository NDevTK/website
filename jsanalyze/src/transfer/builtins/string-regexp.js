// transfer/builtins/string-regexp.js — String.prototype, String.raw & RegExp.prototype builtins
// Strictly iterative, catch-free builtin transfer handlers.

'use strict';

const { REASONS } = require('../../assumptions.js');
const D = require('../../domain.js');
const SMT = require('../../smt.js');
const TDB = require('../../typedb.js');
const TF = require('../../taint-facts.js');
const RX = require('../../regex.js');
const BOUNDS = require('../../bounds.js');
const { computeBinOp } = require('../operators.js');

function createStringRegexpBuiltins(deps) {
  const {
    ERROR_CTORS, GETTER_PREFIX, SETTER_PREFIX, ACCESSOR_SUFFIX, PROMISE_METHODS,
    hasOwn, dbType, mergeLabelSets, unwrapPromiseValue, wrapPromiseValue,
    collectReachableHeapTaint, allocSourceSym, allocChildSym, recordSourceDelivery,
    extractValueFormula, formulaForValue, extractStringCandidates, isStringLikeValue,
    iteratedElementType, iteratedElementTypeForValue,
    parseSimpleCaptureRegex, classifyBlobMime, buildConcreteRegExpValue,
    evalObjectHasKey, deletePropFromObjectCell, propLookupForVariant,
    writePropCore, writeHeapField, replaceHeapCell, writeHeapCell,
    mergeOpaqueSourceIntoFields, collectWebPairEntries,
    invokeCalleeValue, resolveCallReturnViaDB, applyCallWrites,
    expandSpreadArgs, applyConstructCore, siteObjId,
    hexNibble, decodeBase64Strict, encodeBase64Latin1, decodeUriSafe,
  } = deps;
  const {
    inspectArrayCell, allocArrayFromValues, isCallableValue,
  } = deps.shared;

  // --- Native evaluation of program regexes (ReDoS gate) -------------------
  //
  // A regex taken from the analysed program is run on a concrete string
  // with the host RegExp engine ONLY when the engine's own regex front end
  // parsed it and its structural profile rules out super-linear
  // backtracking (src/regex.js `executionProfile`), and the polynomial
  // step estimate for this subject stays below
  // `RX.NATIVE_REGEX_STEP_BUDGET`. Otherwise the caller produces its
  // opaque / symbolic result (taint preserved) and the skipped evaluation
  // is recorded as a precision assumption. Returns a host RegExp with
  // `lastIndex` 0, or null.
  function nativeRegexFor(ctx, regexValue, subject, loc) {
    const parsed = RX.parseValue(regexValue);
    if (!parsed) return null;
    const describe = () => '/' + String(parsed.source ? parsed.source.pattern : '').slice(0, 60) + '/' +
      (parsed.source ? parsed.source.flags : '');
    if (!parsed.ok) {
      noteRegexNotEvaluated(ctx, loc, describe() + ' is outside the regex front end (' + parsed.error + ')');
      return null;
    }
    if (!parsed.profile) parsed.profile = RX.executionProfile(parsed);
    if (!parsed.profile.safe) {
      noteRegexNotEvaluated(ctx, loc, describe() + ' can backtrack super-linearly (' + parsed.profile.reason + ')');
      return null;
    }
    const len = typeof subject === 'string' ? subject.length : 0;
    if (RX.estimatedSteps(parsed.profile, len) > RX.NATIVE_REGEX_STEP_BUDGET) {
      noteRegexNotEvaluated(ctx, loc, describe() + ' on a ' + len +
        '-character string exceeds NATIVE_REGEX_STEP_BUDGET (' + RX.NATIVE_REGEX_STEP_BUDGET + ' steps)');
      return null;
    }
    if (!parsed.hostRe) {
      parsed.hostRe = parsed.source.host || new RegExp(parsed.source.pattern, parsed.source.flags);
    }
    parsed.hostRe.lastIndex = 0;
    return parsed.hostRe;
  }

  // Concrete `repeat` / `pad*` folding materialises the result string
  // only up to CONCRETE_STRING_FOLD_LIMIT characters; beyond that the
  // call is left to the symbolic path and the skip is recorded.
  function withinFoldLimit(ctx, loc, length) {
    if (length <= BOUNDS.CONCRETE_STRING_FOLD_LIMIT) return true;
    if (ctx && ctx.assumptions) {
      ctx.assumptions.raise(
        REASONS.UNSOLVABLE_MATH,
        'concrete string of ' + length + ' characters not materialised: exceeds CONCRETE_STRING_FOLD_LIMIT (' +
          BOUNDS.CONCRETE_STRING_FOLD_LIMIT + ') — the result is treated as unknown (taint preserved)',
        loc
      );
    }
    return false;
  }

  function noteRegexNotEvaluated(ctx, loc, why) {
    if (!ctx || !ctx.assumptions) return;
    ctx.assumptions.raise(
      REASONS.UNSOLVABLE_MATH,
      'program regex not evaluated on a concrete string: ' + why +
        ' — the result is treated as unknown (taint preserved)',
      loc
    );
  }

  // The concrete regex value object behind an abstract Value, or null.
  function regexValueOf(v) {
    if (!v || v.kind !== D.V.CONCRETE || !v.value || typeof v.value !== 'object') return null;
    return RX.regexSourceOf(v.value) ? v.value : null;
  }

  // If `node` matches exactly one character from a known set (possibly
  // through groups), return that set as a string of its characters when
  // it is small; else null.
  function singleCharSetOf(parsed) {
    let node = parsed.ast;
    while (node.type === 'group') node = node.body;
    if (node.type !== 'char' && node.type !== 'class') return null;
    const set = RX.atomSet(node, parsed.flags);
    if (set === null || RX.csSize(set) > RX.REGEX_FINITE_LANGUAGE_LIMIT) return null;
    let out = '';
    for (let i = 0; i < set.length; i++) {
      for (let cp = set[i][0]; cp <= set[i][1]; cp++) out += String.fromCodePoint(cp);
    }
    return out;
  }

  // SMT predicate equivalent to `re.test(s)` for a NON-stateful regex,
  // built from the regex AST: each top-level alternative contributes
  // equality / prefix / suffix / containment over its exact finite
  // language according to how it is anchored (`/^a|b$/` is
  // "starts with a OR ends with b"). Returns null when the pattern is
  // not expressible this way (then the test result carries no formula).
  function regexTestPredicate(parsed, strF) {
    const flags = parsed.flags;
    if (flags.g || flags.y || flags.m) return null;
    const ci = flags.i;
    const targetF = ci ? SMT.mkApp('js.toLowerCase', [strF], { stringResult: true }) : strF;
    const alts = RX.topAlternatives(parsed.ast, flags);
    // `^[^chars]*$` / `^[set]+$` whose complement is a small set: "contains
    // none of the excluded characters".
    if (alts.length === 1 && alts[0].start && alts[0].end) {
      let body = alts[0].body;
      while (body.type === 'group') body = body.body;
      if (body.type === 'quant' && body.max === Infinity && body.min <= 1) {
        let atom = body.body;
        while (atom.type === 'group') atom = atom.body;
        const set = (atom.type === 'class' || atom.type === 'char') ? RX.atomSet(atom, flags) : null;
        if (set !== null) {
          const excluded = RX.csNegate(set);
          if (RX.csSize(excluded) <= RX.REGEX_FINITE_LANGUAGE_LIMIT) {
            let acc = body.min === 1 ? SMT.mkCmp('>', SMT.mkLength(strF), SMT.mkConst(0)) : SMT.mkConst(true);
            for (let i = 0; i < excluded.length; i++) {
              for (let cp = excluded[i][0]; cp <= excluded[i][1]; cp++) {
                const nc = SMT.mkNot(SMT.mkContains(strF, SMT.mkConst(String.fromCodePoint(cp))));
                if (!nc || nc.incompatible) return null;
                acc = SMT.mkAnd(acc, nc);
              }
            }
            return acc;
          }
        }
      }
    }
    let total = 0;
    let pred = null;
    for (let i = 0; i < alts.length; i++) {
      const alt = alts[i];
      const lang = RX.enumerateLanguage(alt.body, RX.REGEX_FINITE_LANGUAGE_LIMIT);
      if (!lang) return null;
      total += lang.length;
      if (total > RX.REGEX_FINITE_LANGUAGE_LIMIT) return null;
      for (let k = 0; k < lang.length; k++) {
        let lit = lang[k];
        if (ci) {
          // Case-insensitive matching is modelled by lower-casing the
          // subject; only exact for ASCII pattern text.
          if (/[^\x00-\x7f]/.test(lit)) return null;
          lit = lit.toLowerCase();
        }
        const litF = SMT.mkConst(lit);
        let p;
        if (alt.start && alt.end) p = SMT.mkCmp('===', targetF, litF);
        else if (alt.start) p = SMT.mkPrefixOf(litF, targetF);
        else if (alt.end) p = SMT.mkSuffixOf(litF, targetF);
        else p = SMT.mkContains(targetF, litF);
        if (!p || p.incompatible) return null;
        pred = pred ? SMT.mkOr(pred, p) : p;
      }
    }
    return pred;
  }

  const PURE_CONCRETE_STR_METHODS = new Set([
    'trim', 'trimStart', 'trimEnd', 'trimLeft', 'trimRight',
    'toLowerCase', 'toUpperCase', 'slice', 'substring', 'substr',
    'startsWith', 'endsWith', 'includes', 'indexOf', 'lastIndexOf',
    'charAt', 'charCodeAt', 'at', 'repeat', 'padStart', 'padEnd',
  ]);

  async function handle(ctx, state, instr, tv, effectiveArgs, loc, weak, m) {
    // --- 7b. Finite OneOf<string> pointwise dispatch for pure String.prototype methods ---
    if (tv.kind === D.V.ONE_OF && Array.isArray(tv.values) && tv.values.length > 0 &&
        PURE_CONCRETE_STR_METHODS.has(m) &&
        tv.values.every(x => typeof x === 'string')) {
      let joined = null;
      let curState = state;
      let allResolved = true;
      for (let i = 0; i < tv.values.length; i++) {
        let cv = D.concrete(tv.values[i], 'string', loc, tv.labels);
        if (tv.assumptionIds && tv.assumptionIds.length > 0) cv = D.withAssumptionIds(cv, tv.assumptionIds);
        if (tv.sanitizedFor && tv.labels && tv.labels.size > 0) cv = D.withSanitizedFor(cv, tv.sanitizedFor);
        const r = await handle(ctx, curState, instr, cv, effectiveArgs, loc, true, m);
        if (!r || !r.value) { allResolved = false; break; }
        curState = r.state;
        joined = joined ? D.join(joined, r.value) : r.value;
      }
      if (allResolved && joined) return { state: curState, value: joined };
    }
    // --- 8. Concrete String.prototype methods ---
    if (tv.kind === D.V.CONCRETE && typeof tv.value === 'string') {
      // `mode` is the fact-propagation mode of the operation
      // (src/taint-facts.js `propagate`); null drops stored facts (the
      // concrete result's own text still yields its facts at use).
      const wrapConcStr = (strVal, extraLabels, extraIds, mode) => {
        const mergedLabels = extraLabels ? mergeLabelSets(tv.labels, extraLabels) : tv.labels;
        let out = D.concrete(strVal, 'string', loc, mergedLabels);
        const ids = tv.assumptionIds ? tv.assumptionIds.slice() : [];
        if (extraIds) for (const id of extraIds) ids.push(id);
        if (ids.length > 0) out = D.withAssumptionIds(out, ids);
        if (mode && tv.sanitizedFor && mergedLabels && mergedLabels.size > 0) {
          out = D.withSanitizedFor(out, TF.propagate(mode, tv.sanitizedFor));
        }
        return out;
      };
      if (m === 'trim' || m === 'trimStart' || m === 'trimEnd' ||
          m === 'trimLeft' || m === 'trimRight' ||
          m === 'toLowerCase' || m === 'toUpperCase') {
        const resStr = tv.value[m]();
        return { state, value: wrapConcStr(resStr, null, null, (m === 'toLowerCase' || m === 'toUpperCase') ? 'case' : 'identity') };
      }
      if (m === 'slice' || m === 'substring' || m === 'substr') {
        const a0 = effectiveArgs.length >= 1 ? unwrapPromiseValue(effectiveArgs[0]) : null;
        const a1 = effectiveArgs.length >= 2 ? unwrapPromiseValue(effectiveArgs[1]) : null;
        const ok0 = !a0 || (a0.kind === D.V.CONCRETE && (a0.value === undefined || typeof a0.value === 'number'));
        const ok1 = !a1 || (a1.kind === D.V.CONCRETE && (a1.value === undefined || typeof a1.value === 'number'));
        if (ok0 && ok1) {
          const s0 = a0 && typeof a0.value === 'number' ? a0.value : undefined;
          const s1 = a1 && typeof a1.value === 'number' ? a1.value : undefined;
          const resStr = s1 !== undefined ? tv.value[m](s0, s1) : (s0 !== undefined ? tv.value[m](s0) : tv.value[m]());
          return { state, value: wrapConcStr(resStr, null, null, 'substring') };
        }
      }
      if (m === 'charAt' || m === 'charCodeAt' || m === 'codePointAt') {
        const a0 = effectiveArgs.length >= 1 ? unwrapPromiseValue(effectiveArgs[0]) : null;
        if (!a0 || (a0.kind === D.V.CONCRETE && (a0.value === undefined || typeof a0.value === 'number'))) {
          const idx = a0 && typeof a0.value === 'number' ? a0.value : 0;
          const res = tv.value[m](idx);
          if (m === 'charAt') return { state, value: wrapConcStr(res, null, null, 'substring') };
          return { state, value: D.concrete(res, res === undefined ? undefined : 'number', loc) };
        }
      }
      if (m === 'includes' || m === 'startsWith' || m === 'endsWith' ||
          m === 'indexOf' || m === 'lastIndexOf') {
        const a0 = effectiveArgs.length >= 1 ? unwrapPromiseValue(effectiveArgs[0]) : null;
        const a1 = effectiveArgs.length >= 2 ? unwrapPromiseValue(effectiveArgs[1]) : null;
        const ok0 = a0 && a0.kind === D.V.CONCRETE && typeof a0.value === 'string';
        const ok1 = !a1 || (a1.kind === D.V.CONCRETE && (a1.value === undefined || typeof a1.value === 'number'));
        if (ok0 && ok1) {
          const pos = a1 && typeof a1.value === 'number' ? a1.value : undefined;
          const res = pos !== undefined ? tv.value[m](a0.value, pos) : tv.value[m](a0.value);
          return { state, value: D.concrete(res, typeof res === 'boolean' ? 'boolean' : 'number', loc) };
        }
      }
      if (m === 'concat') {
        let allConc = true;
        let acc = tv.value;
        let extraLabels = null;
        const extraIds = [];
        for (const a of effectiveArgs) {
          const u = unwrapPromiseValue(a);
          if (!u || u.kind !== D.V.CONCRETE) { allConc = false; break; }
          acc += String(u.value);
          if (u.labels && u.labels.size > 0) {
            extraLabels = extraLabels ? mergeLabelSets(extraLabels, u.labels) : u.labels;
          }
          if (u.assumptionIds) for (const id of u.assumptionIds) extraIds.push(id);
        }
        if (allConc) {
          return { state, value: wrapConcStr(acc, extraLabels, extraIds, null) };
        }
      }
      if (m === 'at') {
        const idxArg = unwrapPromiseValue(effectiveArgs[0]);
        const idx = (idxArg && idxArg.kind === D.V.CONCRETE && typeof idxArg.value === 'number')
          ? Math.trunc(idxArg.value)
          : (effectiveArgs.length === 0 ? 0 : null);
        if (idx !== null) {
          const realIdx = idx < 0 ? tv.value.length + idx : idx;
          if (realIdx < 0 || realIdx >= tv.value.length) {
            return { state, value: D.concrete(undefined, undefined, loc) };
          }
          let ch = D.concrete(tv.value[realIdx], 'string', loc, tv.labels);
          if (tv.assumptionIds) ch = D.withAssumptionIds(ch, tv.assumptionIds);
          if (tv.sanitizedFor) ch = D.withSanitizedFor(ch, TF.propagate('substring', tv.sanitizedFor));
          return { state, value: ch };
        }
      }
      if (m === 'padStart' || m === 'padEnd') {
        const lenArg = unwrapPromiseValue(effectiveArgs[0]);
        const padArg = effectiveArgs.length >= 2 ? unwrapPromiseValue(effectiveArgs[1]) : null;
        if (lenArg && lenArg.kind === D.V.CONCRETE && typeof lenArg.value === 'number' &&
            Number.isFinite(lenArg.value) && lenArg.value >= 0 &&
            withinFoldLimit(ctx, loc, lenArg.value) &&
            (!padArg || padArg.kind === D.V.CONCRETE)) {
          const padStr = (padArg && padArg.value !== undefined) ? String(padArg.value) : ' ';
          const padded = m === 'padStart'
            ? tv.value.padStart(lenArg.value, padStr)
            : tv.value.padEnd(lenArg.value, padStr);
          const labels = padArg ? D.unionLabels(tv, padArg) : tv.labels;
          let out = D.concrete(padded, 'string', loc, labels);
          if (tv.assumptionIds) out = D.withAssumptionIds(out, tv.assumptionIds);
          return { state, value: out };
        }
      }
      if (m === 'repeat') {
        const cntArg = unwrapPromiseValue(effectiveArgs[0]);
        if (cntArg && cntArg.kind === D.V.CONCRETE && typeof cntArg.value === 'number' &&
            Number.isFinite(cntArg.value) && cntArg.value >= 0 &&
            withinFoldLimit(ctx, loc, Math.trunc(cntArg.value) * tv.value.length)) {
          let out = D.concrete(tv.value.repeat(Math.trunc(cntArg.value)), 'string', loc, tv.labels);
          if (tv.assumptionIds) out = D.withAssumptionIds(out, tv.assumptionIds);
          if (tv.sanitizedFor) out = D.withSanitizedFor(out, tv.sanitizedFor);
          return { state, value: out };
        }
      }
    }

    // --- 8b. String.prototype.concat with a non-concrete operand: the
    //     result (labels, formula, sanitizer facts) is exactly that of the
    //     `+` chain, so it goes through the one string-building path.
    if (m === 'concat' && (tv.typeName === 'String' || (tv.kind === D.V.CONCRETE && typeof tv.value === 'string'))) {
      let acc = tv;
      let ok = true;
      for (const a of effectiveArgs) {
        const u = unwrapPromiseValue(a);
        if (!u || u.kind === D.V.BOTTOM || u.kind === D.V.OBJECT || u.kind === D.V.DISJUNCT ||
            u.kind === D.V.CLOSURE || u.kind === D.V.BOUND_METHOD) { ok = false; break; }
        acc = computeBinOp('+', acc, u, loc, ctx.typeDB);
      }
      if (ok) return { state, value: acc };
    }

    // --- 9. String.prototype.split(sep, limit?) ---
    if (m === 'split' && (
        (tv.kind === D.V.CONCRETE && typeof tv.value === 'string') ||
        tv.typeName === 'String')) {
      const sepArg = unwrapPromiseValue(effectiveArgs[0]);
      const limArg = effectiveArgs.length >= 2 ? unwrapPromiseValue(effectiveArgs[1]) : null;
      const sepReValue = regexValueOf(sepArg);
      const sepRe = (sepReValue && tv.kind === D.V.CONCRETE && typeof tv.value === 'string')
        ? nativeRegexFor(ctx, sepReValue, tv.value, loc)
        : null;
      if (tv.kind === D.V.CONCRETE && typeof tv.value === 'string' &&
          sepArg && sepArg.kind === D.V.CONCRETE &&
          (typeof sepArg.value === 'string' || sepRe) &&
          (!limArg || (limArg.kind === D.V.CONCRETE && typeof limArg.value === 'number'))) {
        const lim = limArg ? Math.max(0, Math.trunc(limArg.value)) : undefined;
        const realSep = sepRe || sepArg.value;
        const parts = lim !== undefined ? tv.value.split(realSep, lim) : tv.value.split(realSep);
        const elems = parts.map(p => {
          let cv = D.concrete(p, 'string', loc, tv.labels);
          if (tv.assumptionIds && tv.assumptionIds.length > 0) cv = D.withAssumptionIds(cv, tv.assumptionIds);
          if (tv.sanitizedFor) cv = D.withSanitizedFor(cv, TF.propagate('substring', tv.sanitizedFor));
          return cv;
        });
        const res = allocArrayFromValues(ctx, state, instr, 'spl', elems, elems.length, loc);
        return { state: res.state, value: res.ref };
      }
      if (sepArg && sepArg.kind === D.V.CONCRETE && typeof sepArg.value === 'string' &&
          sepArg.value.length > 0 && tv.formula && tv.formula.expr &&
          tv.labels && tv.labels.size > 0) {
        const splitRootName = '__split_' + instr._id;
        const firstLabel = Array.from(tv.labels)[0] || 'url';
        if (!ctx._symbolTable) ctx._symbolTable = Object.create(null);
        ctx._symbolTable[splitRootName] = {
          name: splitRootName,
          label: firstLabel,
          delivery: null,
          splitRoot: true,
          splitSep: sepArg.value,
          splitSourceExpr: tv.formula.expr,
          splitSourceSorts: tv.formula.sorts || Object.create(null),
          fnId: ctx.currentFn ? ctx.currentFn.id : null,
        };
        const elems = [];
        for (let i = 0; i < BOUNDS.SPLIT_SYMBOLIC_PIECES; i++) {
          const childSym = allocChildSym(
            ctx, splitRootName + '.' + i, splitRootName, String(i), 'page',
            { splitIndex: i, splitSep: sepArg.value }
          );
          let ev = D.withFormula(D.opaque(tv.assumptionIds || [], 'String', loc, tv.labels), childSym);
          ev = D.withSanitizedFor(ev, TF.propagate('substring', TF.factsOfValue(tv)));
          elems.push(ev);
        }
        const res = allocArrayFromValues(ctx, state, instr, 'spl', elems, null, loc);
        state = res.state;
        // Record unmutated split provenance (when no `limit` arg is present) so
        // `str.split(needle).join(repl)` folds soundly to `SMT.mkReplaceAll`.
        if (!limArg || (limArg.kind === D.V.CONCRETE && limArg.value === undefined)) {
          const sc = D.overlayGet(state.heap, res.ref.objId);
          if (sc && sc.fields) {
            const nf = Object.assign(Object.create(null), sc.fields);
            nf.__splitSource__ = tv;
            nf.__splitSep__ = sepArg;
            state = writeHeapCell(state, res.ref.objId, Object.freeze(Object.assign({}, sc, {
              fields: Object.freeze(nf),
            })));
          }
        }
        return { state, value: res.ref };
      }
    }

    // Prefix/suffix decision on `Opaque('String')` carrying `strPattern`
    // (`"q=<*>".startsWith("?") === false`, `"https://a/<*>".startsWith("https://") === true`).
    if ((m === 'startsWith' || m === 'endsWith') &&
        tv && tv.kind === D.V.OPAQUE && tv.strPattern &&
        effectiveArgs.length >= 1 &&
        (effectiveArgs.length < 2 || !effectiveArgs[1] ||
         (effectiveArgs[1].kind === D.V.CONCRETE && effectiveArgs[1].value === undefined))) {
      const needle = unwrapPromiseValue(effectiveArgs[0]);
      if (needle && needle.kind === D.V.CONCRETE && typeof needle.value === 'string') {
        const ns = needle.value;
        if (ns.length === 0) return { state, value: D.concrete(true, 'boolean', loc) };
        if (m === 'startsWith' && tv.strPattern.prefix) {
          const pre = tv.strPattern.prefix;
          if (pre.startsWith(ns)) return { state, value: D.concrete(true, 'boolean', loc) };
          if (pre.length >= ns.length || !ns.startsWith(pre)) {
            return { state, value: D.concrete(false, 'boolean', loc) };
          }
        }
        if (m === 'endsWith' && tv.strPattern.suffix) {
          const suf = tv.strPattern.suffix;
          if (suf.endsWith(ns)) return { state, value: D.concrete(true, 'boolean', loc) };
          if (suf.length >= ns.length || !ns.endsWith(suf)) {
            return { state, value: D.concrete(false, 'boolean', loc) };
          }
        }
      }
    }

    // --- 9b. String.prototype.replace / replaceAll ---
    //
    // Sanitizer facts of the result are derived by `TF.replaceFacts` from
    // what the pattern provably removes (every occurrence of a set of
    // single characters) and what the replacement text re-introduces. A
    // replace that puts `<` back (`.replace(/&lt;/g, '<')`) loses the
    // "no `<`" fact; anything this code cannot classify falls through to
    // the generic call path, which drops all facts.
    if ((m === 'replace' || m === 'replaceAll') &&
        (tv.typeName === 'String' || (tv.kind === D.V.CONCRETE && typeof tv.value === 'string'))) {
      const patArg = unwrapPromiseValue(effectiveArgs[0]);
      const replArg = unwrapPromiseValue(effectiveArgs[1]);
      const patReValue = regexValueOf(patArg);
      const patParsed = patReValue ? RX.parseValue(patReValue) : null;
      const reInfo = patParsed && patParsed.source
        ? { pattern: patParsed.source.pattern, flags: patParsed.source.flags }
        : null;
      const reOk = !!(patParsed && patParsed.ok);
      const patIsString = !!(patArg && patArg.kind === D.V.CONCRETE && typeof patArg.value === 'string');
      const tvFacts = TF.factsOfValue(tv);
      const tvTainted = !!(tv.labels && tv.labels.size > 0);
      // Concrete receiver + concrete string/RegExp pattern:
      //   1. If pattern does NOT match `tv.value`, return `tv` unchanged even
      //      when `replArg` is Opaque (e.g. `"https://a/b".replace(/^\/\//, proto + "//")`).
      //   2. If pattern matches and `replArg` is also a concrete string, fold directly.
      if (tv.kind === D.V.CONCRETE && typeof tv.value === 'string' && patArg) {
        if (patIsString) {
          if (tv.value.indexOf(patArg.value) === -1) {
            return { state, value: tv };
          }
          if (replArg && replArg.kind === D.V.CONCRETE && typeof replArg.value === 'string') {
            const folded = m === 'replaceAll'
              ? tv.value.replaceAll(patArg.value, replArg.value)
              : tv.value.replace(patArg.value, replArg.value);
            const outLbls = mergeLabelSets(tv.labels, replArg.labels);
            return { state, value: D.concrete(folded, 'string', loc, outLbls) };
          }
        } else if (patReValue) {
          const reObj = nativeRegexFor(ctx, patReValue, tv.value, loc);
          if (reObj) {
            const matched = reObj.test(tv.value);
            reObj.lastIndex = 0;
            if (!matched) {
              return { state, value: tv };
            }
            if (replArg && replArg.kind === D.V.CONCRETE && typeof replArg.value === 'string' &&
                (m === 'replace' || reInfo.flags.indexOf('g') !== -1)) {
              const folded = tv.value.replace(reObj, replArg.value);
              reObj.lastIndex = 0;
              const outLbls = mergeLabelSets(tv.labels, replArg.labels);
              return { state, value: D.concrete(folded, 'string', loc, outLbls) };
            }
          }
        }
      }

      // The exact literal text a regex matches when it is a plain
      // character sequence (no alternation, classes or quantifiers).
      const literalOfRegex = () => {
        if (!reOk) return null;
        let node = patParsed.ast;
        while (node.type === 'group' && !node.capture) node = node.body;
        const items = node.type === 'seq' ? node.items : [node];
        let out = '';
        for (let i = 0; i < items.length; i++) {
          if (items[i].type !== 'char') return null;
          out += String.fromCodePoint(items[i].cp);
        }
        return out.length > 0 ? out : null;
      };

      const tvStaticPrefix = (tv.strPattern && typeof tv.strPattern.prefix === 'string' && tv.strPattern.prefix)
        ? tv.strPattern.prefix
        : ((tv.formula && typeof tv.formula.expr === 'string') ? SMT.extractStaticPrefix(tv.formula.expr) : '');
      const regexLiteral = literalOfRegex();
      // Sound no-op short-circuit for anchored-prefix regexes on strings with a
      // known static prefix (e.g. `("https://api.example.com/" + q).replace(/^\/\//, proto + "//")`):
      // if the prefix already disagrees with `^LIT`, the pattern can never match.
      if (tvStaticPrefix && reOk && !patParsed.flags.m) {
        const alts = RX.topAlternatives(patParsed.ast, patParsed.flags);
        if (alts.length === 1 && alts[0].start && !alts[0].end) {
          const lang = RX.enumerateLanguage(alts[0].body, 1);
          const anchoredLit = lang && lang.length === 1 ? lang[0] : null;
          if (anchoredLit && tvStaticPrefix.length >= anchoredLit.length) {
            const ci = patParsed.flags.i;
            const head = ci ? tvStaticPrefix.slice(0, anchoredLit.length).toLowerCase() : tvStaticPrefix.slice(0, anchoredLit.length);
            const litCmp = ci ? anchoredLit.toLowerCase() : anchoredLit;
            if (head !== litCmp) {
              return { state, value: tv };
            }
          }
        }
      }
      // "Every occurrence is replaced": `replaceAll(string)` or a global,
      // NON-sticky regex. With `y` matching stops at the first position
      // where the pattern fails, so the remainder is left untouched.
      const isGlobalReplace = (m === 'replaceAll' && patIsString) ||
        (reOk && patParsed.flags.g && !patParsed.flags.y);
      const caseSensitive = !reOk || !patParsed.flags.i;
      const replIsCleanString = !!(replArg && replArg.kind === D.V.CONCRETE &&
        typeof replArg.value === 'string' &&
        (!replArg.labels || replArg.labels.size === 0));

      if (isGlobalReplace && replArg && replArg.kind !== D.V.BOTTOM) {
        const literalNeedle = (m === 'replaceAll' && patIsString) ? patArg.value : regexLiteral;
        const replNoDollar = replIsCleanString && replArg.value.indexOf('$') === -1;

        // Branch A: global single literal (`s.replace(/</g, "&lt;")` or `s.replaceAll("<", "&lt;")`).
        if (literalNeedle !== null && literalNeedle.length > 0 &&
            (caseSensitive || literalNeedle.toLowerCase() === literalNeedle.toUpperCase()) &&
            replNoDollar) {
          const replStr = replArg.value;
          const labels = tv.labels || D.EMPTY_LABELS;
          const chainIds = tv.assumptionIds ? tv.assumptionIds.slice() : [];
          let outVal = null;
          if (tv.kind === D.V.CONCRETE && typeof tv.value === 'string') {
            outVal = D.concrete(tv.value.split(literalNeedle).join(replStr), 'string', loc, labels);
            if (chainIds.length > 0) outVal = D.withAssumptionIds(outVal, chainIds);
          } else {
            outVal = D.opaque(chainIds, 'String', loc, labels);
            const recvF = formulaForValue(ctx, tv, loc);
            if (recvF && recvF.expr && recvF.stringResult) {
              const repF = SMT.mkReplaceAll(recvF, SMT.mkConst(literalNeedle), SMT.mkConst(replStr));
              if (repF && !repF.incompatible) outVal = D.withFormula(outVal, repF);
            }
          }
          if (labels.size > 0) {
            outVal = D.withSanitizedFor(outVal, TF.replaceFacts(
              tvFacts, literalNeedle.length === 1 ? literalNeedle : null, [replStr], true
            ));
          }
          return { state, value: outVal };
        }

        // Branch B: global single-character class (`s.replace(/[<>&"']/g, c => map[c])`,
        // `s.replace(/[\r\n]/g, '')`). A callback replacement is invoked once per
        // class character with the arguments the runtime passes — the matched
        // character, an UNKNOWN offset and the subject — so a callback whose
        // result depends on the offset is not mistaken for an escaper.
        // (`singleCharSetOf` already closes the class under the `i` flag.)
        const classStr = (reOk && literalNeedle === null) ? singleCharSetOf(patParsed) : null;
        const classIsEscaperLike = classStr !== null &&
          TF.CHAR_TOKENS.some(c => classStr.indexOf(c) !== -1);
        if (classStr !== null && classStr.length > 0 &&
            (replNoDollar || (replArg.kind === D.V.CLOSURE && classIsEscaperLike))) {
          const replByChar = new Map();          // char -> string[] of possible replacements
          let allKnown = true;
          if (replNoDollar) {
            for (const ch of classStr) replByChar.set(ch, [replArg.value]);
          } else {
            let curState = state;
            for (const ch of classStr) {
              const r = await invokeCalleeValue(
                ctx, curState, instr, replArg, D.concrete(undefined, undefined, loc),
                [D.concrete(ch, 'string', loc), D.interval(0, Infinity, loc, undefined, true), tv], loc
              );
              curState = r.state;
              const rv = r.value;
              const variants = (rv && rv.kind !== D.V.BOTTOM && !(rv.labels && rv.labels.size > 0))
                ? D.disjunctVariants(rv) : [];
              const texts = [];
              for (const v of variants) {
                if (v && v.kind === D.V.CONCRETE && typeof v.value === 'string') texts.push(v.value);
                else if (v && v.kind === D.V.ONE_OF && Array.isArray(v.values) && v.values.every(x => typeof x === 'string')) {
                  for (const x of v.values) texts.push(x);
                } else { texts.length = 0; break; }
              }
              if (variants.length === 0 || texts.length === 0) {
                allKnown = false;
                break;
              }
              replByChar.set(ch, texts);
            }
            state = curState;
          }
          if (allKnown) {
            const labels = tv.labels || D.EMPTY_LABELS;
            const chainIds = tv.assumptionIds ? tv.assumptionIds.slice() : [];
            let single = true;
            const allRepls = [];
            for (const texts of replByChar.values()) {
              if (texts.length !== 1 || !texts.every(t => t === texts[0])) single = false;
              for (const t of texts) if (allRepls.indexOf(t) === -1) allRepls.push(t);
            }
            let outVal = null;
            if (single && tv.kind === D.V.CONCRETE && typeof tv.value === 'string') {
              let replaced = '';
              for (const ch of tv.value) {
                replaced += replByChar.has(ch) ? replByChar.get(ch)[0] : ch;
              }
              outVal = D.concrete(replaced, 'string', loc, labels);
              if (chainIds.length > 0) outVal = D.withAssumptionIds(outVal, chainIds);
            } else {
              outVal = D.opaque(chainIds, 'String', loc, labels);
              // Attach an exact sequential `str.replace_all` chain when all class
              // chars have one concrete replacement forming a DAG (e.g. `&` before
              // `< > " '` so entity ampersands are never double-escaped).
              if (single) {
                const recvF = formulaForValue(ctx, tv, loc);
                if (recvF && recvF.expr && recvF.stringResult) {
                  const chars = Array.from(classStr);
                  const inDeg = new Map();
                  const adj = new Map();
                  for (const c of chars) { inDeg.set(c, 0); adj.set(c, []); }
                  for (const b of chars) {
                    const rb = replByChar.get(b)[0];
                    for (const a of chars) {
                      if (a !== b && rb.indexOf(a) !== -1) {
                        adj.get(a).push(b);
                        inDeg.set(b, inDeg.get(b) + 1);
                      }
                    }
                  }
                  const queue = [];
                  for (const c of chars) if (inDeg.get(c) === 0) queue.push(c);
                  const topo = [];
                  for (let qi = 0; qi < queue.length; qi++) {
                    const u = queue[qi];
                    topo.push(u);
                    for (const v of adj.get(u)) {
                      const nd = inDeg.get(v) - 1;
                      inDeg.set(v, nd);
                      if (nd === 0) queue.push(v);
                    }
                  }
                  if (topo.length === chars.length) {
                    let curF = recvF;
                    for (const ch of topo) {
                      const nextF = SMT.mkReplaceAll(curF, SMT.mkConst(ch), SMT.mkConst(replByChar.get(ch)[0]));
                      if (!nextF || nextF.incompatible) { curF = null; break; }
                      curF = nextF;
                    }
                    if (curF) outVal = D.withFormula(outVal, curF);
                  }
                }
              }
            }
            if (labels.size > 0) {
              outVal = D.withSanitizedFor(outVal, TF.replaceFacts(tvFacts, classStr, allRepls, true));
            }
            return { state, value: outVal };
          }
        }
      }

      // A clean replacement string with `$` patterns (`$&`, `$1`, `$\``, …):
      // what gets inserted is the template's literal text plus pieces of the
      // SUBJECT itself, so the subject's content facts survive as far as the
      // template's own characters allow; nothing is known to be removed.
      if (replIsCleanString && replArg.value.indexOf('$') !== -1 && tvTainted &&
          tv.kind !== D.V.CONCRETE && (patIsString || reOk)) {
        const outVal = D.withSanitizedFor(
          D.opaque(tv.assumptionIds ? tv.assumptionIds.slice() : [], 'String', loc, tv.labels),
          TF.replaceFacts(tvFacts, null, [replArg.value], false)
        );
        return { state, value: outVal };
      }

      // Fallback when replacement argument is a callback function (`str.replace(pat, fn)` /
      // `str.replaceAll(pat, fn)`): invoke `fn` synchronously so sinks / outer-variable
      // mutations inside `fn` are walked and taint returned by `fn` propagates to the result.
      // The callback's text is unknown here, so the result carries no facts.
      if (replArg && replArg.kind !== D.V.BOTTOM && isCallableValue(ctx, replArg)) {
        const matchArg = D.withSanitizedFor(
          D.opaque(tv.assumptionIds || [], 'String', loc, tv.labels),
          tvTainted ? TF.propagate('substring', tvFacts) : null
        );
        const r = await invokeCalleeValue(
          ctx, state, instr, replArg, D.concrete(undefined, undefined, loc),
          [matchArg, matchArg, D.interval(0, Infinity, loc, undefined, true), tv], loc
        );
        state = r.state;
        const rv = r.value;
        let outLabels = tv.labels || D.EMPTY_LABELS;
        const outChain = tv.assumptionIds ? tv.assumptionIds.slice() : [];
        if (rv && rv.labels && rv.labels.size > 0) outLabels = mergeLabelSets(outLabels, rv.labels);
        if (rv && rv.assumptionIds) {
          for (const id of rv.assumptionIds) outChain.push(id);
        }
        return { state, value: D.opaque(outChain, 'String', loc, outLabels) };
      }

      // Exact prefix/suffix preservation when replacing in a concrete string
      // with a concrete non-global RegExp and an Opaque replacement carrying
      // `strPattern` (per ECMA-262 GetSubstitution: segments without `$` in
      // `prefix`/`suffix` are emitted verbatim around the match span).
      if (tv && tv.kind === D.V.CONCRETE && typeof tv.value === 'string' &&
          reOk && !patParsed.flags.g &&
          replArg && replArg.kind === D.V.OPAQUE && replArg.strPattern &&
          !(replArg && isCallableValue(ctx, replArg))) {
        const reObj = nativeRegexFor(ctx, patReValue, tv.value, loc);
        if (reObj) {
          const match = reObj.exec(tv.value);
          reObj.lastIndex = 0;
          if (!match) return { state, value: tv };
          const before = tv.value.slice(0, match.index);
          const after = tv.value.slice(match.index + match[0].length);
          const rp = replArg.strPattern.prefix || '';
          const rs = replArg.strPattern.suffix || '';
          const pre = rp.indexOf('$') === -1 ? (before + rp) : before;
          const suf = rs.indexOf('$') === -1 ? (rs + after) : after;
          const outLbls = mergeLabelSets(tv.labels, replArg.labels);
          const outChain = (tv.assumptionIds || []).concat(replArg.assumptionIds || []);
          let outVal = Object.freeze(Object.assign({},
            D.opaque(outChain, 'String', loc, outLbls),
            (pre || suf) ? { strPattern: Object.freeze({ prefix: pre, suffix: suf }) } : {}
          ));
          // The result is `before + replacement + after`: a concatenation.
          if (outLbls.size > 0 && !(tv.labels && tv.labels.size > 0)) {
            outVal = D.withSanitizedFor(outVal, TF.concatAllFacts(ctx.typeDB, [
              D.concrete(before, 'string', loc), replArg, D.concrete(after, 'string', loc),
            ], null));
          }
          return { state, value: outVal };
        }
      }

      // Sound prefix preservation for regex/string replace when the pattern's
      // mandatory leading literal character cannot appear anywhere inside
      // `tvStaticPrefix` (e.g. stripping `#.*$` from `"https://api.example.com/..." + q`):
      // any match must begin at or after `tvStaticPrefix.length`, so the static
      // prefix is invariant.
      if (tvStaticPrefix && reOk && !(replArg && isCallableValue(ctx, replArg))) {
        let firstChar = null;
        if (patParsed.ast.type !== 'alt') {
          const items = patParsed.ast.type === 'seq' ? patParsed.ast.items : [patParsed.ast];
          if (items.length > 0 && items[0].type === 'char') firstChar = String.fromCodePoint(items[0].cp);
        }
        if (firstChar) {
          const ci = patParsed.flags.i;
          const hay = ci ? tvStaticPrefix.toLowerCase() : tvStaticPrefix;
          const needle = ci ? firstChar.toLowerCase() : firstChar;
          if (hay.indexOf(needle) === -1) {
            const outLbls = mergeLabelSets(tv.labels, replArg && replArg.labels);
            const outChain = tv.assumptionIds ? tv.assumptionIds.slice() : [];
            if (replArg && replArg.assumptionIds) {
              for (const id of replArg.assumptionIds) outChain.push(id);
            }
            let outVal = Object.freeze(Object.assign({},
              D.opaque(outChain, 'String', loc, outLbls),
              { strPattern: Object.freeze({ prefix: tvStaticPrefix, suffix: '' }) }
            ));
            if (outLbls.size > 0 && replIsCleanString) {
              outVal = D.withSanitizedFor(outVal, TF.replaceFacts(tvFacts, null, [replArg.value], false));
            }
            return { state, value: outVal };
          }
        }
      }
    }

    // --- 9c. RegExp.prototype.test(str): concrete eval + sound SMT string-theory predicates ---
    if (m === 'test' && regexValueOf(tv)) {
      const parsed = RX.parseValue(tv.value);
      const strArg = unwrapPromiseValue(effectiveArgs[0]);
      // The program replaced `test` (on this regex or on the prototype;
      // recorded by the worklist): the builtin's meaning does not apply.
      if ((ctx._tamperedMethodNames && ctx._tamperedMethodNames.has('test')) ||
          (ctx._tamperedReceivers && ctx._tamperedReceivers.has(tv.value))) {
        return { state, value: D.opaque((strArg && strArg.assumptionIds) || [], 'Boolean', loc) };
      }
      // Concrete subject and a stateless regex: evaluate (ReDoS-gated).
      if (strArg && strArg.kind === D.V.CONCRETE && typeof strArg.value === 'string' &&
          parsed && parsed.ok && !RX.isStateful(parsed.flags)) {
        const reObj = nativeRegexFor(ctx, tv.value, strArg.value, loc);
        if (reObj) {
          const res = reObj.test(strArg.value);
          reObj.lastIndex = 0;
          return { state, value: D.concrete(res, 'boolean', loc, strArg.labels) };
        }
      }
      const strF = strArg ? formulaForValue(ctx, strArg, loc) : null;
      if (parsed && parsed.ok && strF && strF.stringResult) {
        const predF = regexTestPredicate(parsed, strF);
        if (predF && !predF.incompatible) {
          return {
            state,
            value: D.withFormula(D.opaque(strArg.assumptionIds || [], 'Boolean', loc), predF),
          };
        }
        // A finite language too large to expand: the branch carries no
        // formula (kept feasible both ways), and that is recorded.
        if (!RX.isStateful(parsed.flags) && !parsed.flags.m && ctx.assumptions) {
          const lb = RX.finiteLanguageBound(RX.guardSummary(parsed).body);
          if (Number.isFinite(lb) && lb > RX.REGEX_FINITE_LANGUAGE_LIMIT) {
            ctx.assumptions.raise(
              REASONS.UNSOLVABLE_MATH,
              'regex test over a finite language of ' + lb + ' strings not expanded into a path formula: exceeds ' +
                'REGEX_FINITE_LANGUAGE_LIMIT (' + RX.REGEX_FINITE_LANGUAGE_LIMIT + ')',
              loc
            );
          }
        }
      }
      return { state, value: D.opaque((strArg && strArg.assumptionIds) || [], 'Boolean', loc) };
    }

    // --- 9d. String.raw(template, ...substitutions) tagged template builtin ---
    if (TDB.builtinNameOf(ctx.typeDB, tv) === 'String' && m === 'raw') {
      const tplArg = unwrapPromiseValue(effectiveArgs[0]);
      if (tplArg && tplArg.kind === D.V.OBJECT && tplArg.objId) {
        const tplCell = D.overlayGet(state.heap, tplArg.objId);
        let rawCell = tplCell;
        if (tplCell && tplCell.fields && tplCell.fields.raw &&
            tplCell.fields.raw.kind === D.V.OBJECT && tplCell.fields.raw.objId) {
          rawCell = D.overlayGet(state.heap, tplCell.fields.raw.objId) || tplCell;
        }
        if (rawCell && rawCell.fields) {
          const info = inspectArrayCell(rawCell);
          if (info.exactLen !== null && info.numKeys.length === info.exactLen) {
            const seq = [];
            for (let i = 0; i < info.exactLen; i++) {
              seq.push(info.fields[String(i)] || D.concrete('', 'string', loc));
              if (i + 1 < info.exactLen && i + 1 < effectiveArgs.length) {
                seq.push(unwrapPromiseValue(effectiveArgs[i + 1]) || D.concrete('', 'string', loc));
              }
            }
            let labels = D.EMPTY_LABELS;
            const chainIds = [];
            let allConcrete = true;
            const concreteParts = [];
            let curF = null;
            let allFormulas = true;
            for (const item of seq) {
              if (item && item.labels && item.labels.size > 0) {
                labels = mergeLabelSets(labels, item.labels);
              }
              if (item && item.assumptionIds) {
                for (const id of item.assumptionIds) chainIds.push(id);
              }
              if (item && item.kind === D.V.CONCRETE) {
                const s = item.value == null ? '' : String(item.value);
                concreteParts.push(s);
                if (allFormulas) {
                  const sf = SMT.mkConst(s);
                  curF = curF ? SMT.mkConcat(curF, sf) : sf;
                }
              } else {
                allConcrete = false;
                const ef = extractValueFormula(item);
                if (ef && ef.stringResult) {
                  curF = curF ? SMT.mkConcat(curF, ef) : ef;
                } else {
                  allFormulas = false;
                }
              }
            }
            // The result is the concatenation of the raw chunks and the
            // substitutions: its sanitizer facts come from the one
            // string-building path.
            const rawFacts = allConcrete && labels.size === 0
              ? null
              : TF.concatAllFacts(ctx.typeDB, seq.map(it =>
                  (it && it.kind === D.V.CONCRETE && it.value == null && !(it.labels && it.labels.size > 0))
                    ? D.concrete('', 'string', loc) : it), null);
            if (allConcrete) {
              let out = D.concrete(concreteParts.join(''), 'string', loc, labels);
              if (chainIds.length > 0) out = D.withAssumptionIds(out, chainIds);
              return { state, value: out };
            }
            let out = D.opaque(chainIds, 'String', loc, labels);
            if (allFormulas && curF) out = D.withFormula(out, curF);
            if (rawFacts) out = D.withSanitizedFor(out, rawFacts);
            return { state, value: out };
          }
        }
      }
    }

    // --- 10. RegExp.prototype.exec / String.prototype.match:
    //     (a) Exact cookie-name extraction from `document.cookie`,
    //     (b) Concrete folding for constant string + RegExp,
    //     (c) Symbolic capture-group virtual decoder (`__re_<id>`) with sound
    //         character-class sanitization and named `.groups` support. ---
    const regexInfoOf = (v) => {
      const rv = regexValueOf(v);
      if (!rv) return null;
      const src = RX.regexSourceOf(rv);
      return { pattern: src.pattern, flags: src.flags, value: rv };
    };

const tvReInfo = m === 'exec' ? regexInfoOf(tv) : null;

if (((m === 'match' || m === 'matchAll') && (tv.typeName === 'String' || (tv.kind === D.V.CONCRETE && typeof tv.value === 'string'))) ||
        (m === 'exec' && tvReInfo !== null)) {
      const strVal = (m === 'match' || m === 'matchAll') ? tv : unwrapPromiseValue(effectiveArgs[0]);
      const reInfo = (m === 'match' || m === 'matchAll') ? regexInfoOf(unwrapPromiseValue(effectiveArgs[0])) : tvReInfo;
      const rePattern = reInfo ? reInfo.pattern : null;
      const reFlags = reInfo ? reInfo.flags : '';
      const isMatchAll = m === 'matchAll';
      // Host RegExp for concrete folding (ReDoS-gated); null when the
      // subject is not concrete or the pattern may not be run natively.
      const reNative = (reInfo && strVal && strVal.kind === D.V.CONCRETE && typeof strVal.value === 'string')
        ? nativeRegexFor(ctx, reInfo.value, strVal.value, loc)
        : null;
      // The regex may not be evaluated on this concrete subject (see
      // `nativeRegexFor`; the assumption is already raised): the match
      // result is unknown — an array, an iterator, or null.
      if (reInfo && !reNative && strVal && strVal.kind === D.V.CONCRETE && typeof strVal.value === 'string') {
        return { state, value: D.opaque(strVal.assumptionIds || [], null, loc, strVal.labels) };
      }
      // (a) Cookie-name extraction (kept first for exact cookie delivery).
      if (!isMatchAll && strVal && strVal.labels && strVal.labels.has('cookie') && rePattern !== null) {
        const keyMatch = rePattern.match(/(?:^|\)\s*|\[\^;\]\*|\\b|\s|;)([A-Za-z0-9_.-]+)=\(/);
        if (keyMatch && keyMatch[1]) {
          const cookieKey = keyMatch[1];
          const chainIds = strVal.assumptionIds ? strVal.assumptionIds.slice() : [];
          const capSym = allocSourceSym(
            ctx, 'cookie', loc, 'Document.cookie:' + cookieKey, 'String', 'page',
            { delivery: 'cookie', cookieKey, typeName: 'Document', prop: 'cookie' }
          );
          const capVal = D.withFormula(D.opaque(chainIds, 'String', loc, strVal.labels), capSym);
          const fullVal = D.opaque(chainIds, 'String', loc, strVal.labels);
          const arr = allocArrayFromValues(ctx, state, instr, 'cm', [fullVal, capVal], 2, loc);
          state = arr.state;
          const namedMatch = rePattern.match(/\(\?<([A-Za-z_$][A-Za-z0-9_$]*)>/);
          if (namedMatch && namedMatch[1]) {
            const gId = siteObjId(ctx, state, instr, 'cmg');
            const gFields = Object.create(null);
            gFields[namedMatch[1]] = capVal;
            state = writeHeapCell(state, gId, Object.freeze({
              kind: 'Object', fields: Object.freeze(gFields), typeName: null, origin: loc,
            }));
            state = writeHeapField(state, arr.ref.objId, 'groups', D.objectRef(gId, null, loc));
          }
          return { state, value: arr.ref };
        }
      }
      // (b) Concrete folding when string & RegExp are both concrete (skip stateful g/y exec).
      if (isMatchAll && reNative && reNative.global) {
        const matches = Array.from(strVal.value.matchAll(reNative));
        reNative.lastIndex = 0;
        const matchRefs = [];
        for (let mi = 0; mi < matches.length; mi++) {
          const resMatch = matches[mi];
          const elems = [];
          for (let i = 0; i < resMatch.length; i++) {
            let ev = resMatch[i] === undefined
              ? D.concrete(undefined, 'undefined', loc)
              : D.concrete(resMatch[i], 'string', loc, strVal.labels);
            if (strVal.assumptionIds && strVal.assumptionIds.length > 0 && resMatch[i] !== undefined) {
              ev = D.withAssumptionIds(ev, strVal.assumptionIds);
            }
            if (strVal.sanitizedFor && resMatch[i] !== undefined) {
              ev = D.withSanitizedFor(ev, TF.propagate('substring', strVal.sanitizedFor));
            }
            elems.push(ev);
          }
          const arr = allocArrayFromValues(ctx, state, instr, 'rma' + mi, elems, elems.length, loc);
          state = arr.state;
          if (resMatch.groups && typeof resMatch.groups === 'object') {
            const gId = siteObjId(ctx, state, instr, 'rmag' + mi);
            const gFields = Object.create(null);
            for (const gk of Object.keys(resMatch.groups)) {
              const gv = resMatch.groups[gk];
              let ev = gv === undefined
                ? D.concrete(undefined, 'undefined', loc)
                : D.concrete(gv, 'string', loc, strVal.labels);
              if (strVal.sanitizedFor && gv !== undefined) ev = D.withSanitizedFor(ev, TF.propagate('substring', strVal.sanitizedFor));
              gFields[gk] = ev;
            }
            state = writeHeapCell(state, gId, Object.freeze({
              kind: 'Object', fields: Object.freeze(gFields), typeName: null, origin: loc,
            }));
            state = writeHeapField(state, arr.ref.objId, 'groups', D.objectRef(gId, null, loc));
          }
          matchRefs.push(arr.ref);
        }
        const outerArr = allocArrayFromValues(ctx, state, instr, 'rmall', matchRefs, matchRefs.length, loc);
        return { state: outerArr.state, value: outerArr.ref };
      }
      if (!isMatchAll && reNative &&
          !(m === 'exec' && (reNative.global || reNative.sticky))) {
        const resMatch = m === 'match' ? strVal.value.match(reNative) : reNative.exec(strVal.value);
        reNative.lastIndex = 0;
        if (resMatch === null) {
          return { state, value: D.concrete(null, 'null', loc, strVal.labels) };
        }
        const elems = [];
        for (let i = 0; i < resMatch.length; i++) {
          let ev = resMatch[i] === undefined
            ? D.concrete(undefined, 'undefined', loc)
            : D.concrete(resMatch[i], 'string', loc, strVal.labels);
          if (strVal.assumptionIds && strVal.assumptionIds.length > 0 && resMatch[i] !== undefined) {
            ev = D.withAssumptionIds(ev, strVal.assumptionIds);
          }
          if (strVal.sanitizedFor && resMatch[i] !== undefined) {
            ev = D.withSanitizedFor(ev, TF.propagate('substring', strVal.sanitizedFor));
          }
          elems.push(ev);
        }
        const arr = allocArrayFromValues(ctx, state, instr, 'rm', elems, elems.length, loc);
        state = arr.state;
        if (resMatch.groups && typeof resMatch.groups === 'object') {
          const gId = siteObjId(ctx, state, instr, 'rmg');
          const gFields = Object.create(null);
          for (const gk of Object.keys(resMatch.groups)) {
            const gv = resMatch.groups[gk];
            let ev = gv === undefined
              ? D.concrete(undefined, 'undefined', loc)
              : D.concrete(gv, 'string', loc, strVal.labels);
            if (strVal.sanitizedFor && gv !== undefined) ev = D.withSanitizedFor(ev, TF.propagate('substring', strVal.sanitizedFor));
            gFields[gk] = ev;
          }
          state = writeHeapCell(state, gId, Object.freeze({
            kind: 'Object', fields: Object.freeze(gFields), typeName: null, origin: loc,
          }));
          state = writeHeapField(state, arr.ref.objId, 'groups', D.objectRef(gId, null, loc));
        }
        return { state, value: arr.ref };
      }
      // (c) Symbolic capture-group virtual decoder (`__re_<id>`).
      if (strVal && strVal.formula && strVal.formula.expr &&
          strVal.labels && strVal.labels.size > 0 &&
          rePattern !== null &&
          (m === 'exec' || isMatchAll || reFlags.indexOf('g') === -1)) {
        const parsedRe = parseSimpleCaptureRegex(rePattern, reFlags);
        if (parsedRe && parsedRe.captureCount >= 1) {
          const reRootName = '__re_' + instr._id;
          const firstLabel = Array.from(strVal.labels)[0] || 'url';
          if (!ctx._symbolTable) ctx._symbolTable = Object.create(null);
          ctx._symbolTable[reRootName] = {
            name: reRootName,
            label: firstLabel,
            delivery: null,
            regexRoot: true,
            rePattern,
            reFlags,
            reAnchoredStart: parsedRe.anchoredStart,
            reAnchoredEnd: parsedRe.anchoredEnd,
            reSegments: parsedRe.segments,
            reSourceExpr: strVal.formula.expr,
            reSourceSorts: strVal.formula.sorts || Object.create(null),
            fnId: ctx.currentFn ? ctx.currentFn.id : null,
          };
          const chainIds = strVal.assumptionIds ? strVal.assumptionIds.slice() : [];
          const elems = new Array(parsedRe.captureCount + 1);
          const capSyms = Object.create(null);
          const namedVals = Object.create(null);
          let hasNamed = false;
          let allExactForFull = true;
          let fullF = null;
          for (let si = 0; si < parsedRe.segments.length; si++) {
            const seg = parsedRe.segments[si];
            if (seg.kind === 'lit') {
              if (allExactForFull && seg.value.length > 0) {
                const lf = SMT.mkConst(seg.value);
                fullF = fullF ? SMT.mkConcat(fullF, lf) : lf;
              }
            } else if (seg.kind === 'noncap') {
              allExactForFull = false;
            } else if (seg.kind === 'cap') {
              // If this capture group is followed immediately by a literal delimiter
              // and is unconstrained/greedy, forbid that literal delimiter inside
              // the capture to prevent greedy spillover during PoC reconstruction.
              let forbidLits = null;
              if (si + 1 < parsedRe.segments.length && parsedRe.segments[si + 1].kind === 'lit') {
                const nextLit = parsedRe.segments[si + 1].value;
                if (nextLit.length > 0) {
                  const alreadyBlocked = seg.forbidChars && seg.forbidChars.some(ch => nextLit.indexOf(ch) !== -1);
                  if (!alreadyBlocked && !seg.allowedLits) {
                    forbidLits = [nextLit];
                  }
                }
              }
              const childSym = allocChildSym(
                ctx, reRootName + '.' + seg.index, reRootName, String(seg.index), 'page',
                {
                  reGroupIndex: seg.index,
                  reForbidChars: seg.forbidChars && seg.forbidChars.length > 0 ? seg.forbidChars : null,
                  reForbidLits: forbidLits,
                  reMinLen: seg.minLen,
                  reMaxLen: seg.maxLen,
                  reAllowedLits: seg.allowedLits || null,
                }
              );
              capSyms[seg.index] = childSym;
              let cv = D.withFormula(D.opaque(chainIds, 'String', loc, strVal.labels), childSym);
              // A capture is a substring of the subject AND a member of the
              // group body's language.
              cv = D.withSanitizedFor(cv, TF.unionFacts(
                seg.facts || null, TF.propagate('substring', TF.factsOfValue(strVal))
              ));
              elems[seg.index] = cv;
              if (seg.name) {
                namedVals[seg.name] = cv;
                hasNamed = true;
              }
              if (allExactForFull) {
                fullF = fullF ? SMT.mkConcat(fullF, childSym) : childSym;
              }
            }
          }
          let fullVal = D.opaque(chainIds, 'String', loc, strVal.labels);
          if (allExactForFull && fullF) fullVal = D.withFormula(fullVal, fullF);
          fullVal = D.withSanitizedFor(fullVal, TF.propagate('substring', TF.factsOfValue(strVal)));
          elems[0] = fullVal;
          const arr = allocArrayFromValues(ctx, state, instr, 're', elems, elems.length, loc);
          state = arr.state;
          if (hasNamed) {
            const gId = siteObjId(ctx, state, instr, 'reg');
            state = writeHeapCell(state, gId, Object.freeze({
              kind: 'Object', fields: Object.freeze(namedVals), typeName: null, origin: loc,
            }));
            state = writeHeapField(state, arr.ref.objId, 'groups', D.objectRef(gId, null, loc));
          }
          if (isMatchAll) {
            const iterArr = allocArrayFromValues(ctx, state, instr, 'remall', [arr.ref], null, loc);
            return { state: iterArr.state, value: iterArr.ref };
          }
          return { state, value: D.join(arr.ref, D.concrete(null, 'null', loc)) };
        }
      }
    }
    return null;
  }

  return { handle };
}

module.exports = { createStringRegexpBuiltins };
