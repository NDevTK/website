// transfer/builtins/string-regexp.js — String.prototype, String.raw & RegExp.prototype builtins
// Strictly iterative, catch-free builtin transfer handlers.

'use strict';

const { REASONS } = require('../../assumptions.js');
const D = require('../../domain.js');
const SMT = require('../../smt.js');
const TDB = require('../../typedb.js');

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
      const wrapConcStr = (strVal, extraLabels, extraIds, dropSan) => {
        const mergedLabels = extraLabels ? mergeLabelSets(tv.labels, extraLabels) : tv.labels;
        let out = D.concrete(strVal, 'string', loc, mergedLabels);
        const ids = tv.assumptionIds ? tv.assumptionIds.slice() : [];
        if (extraIds) for (const id of extraIds) ids.push(id);
        if (ids.length > 0) out = D.withAssumptionIds(out, ids);
        if (!dropSan && tv.sanitizedFor && mergedLabels && mergedLabels.size > 0) {
          out = D.withSanitizedFor(out, tv.sanitizedFor);
        }
        return out;
      };
      if (m === 'trim' || m === 'trimStart' || m === 'trimEnd' ||
          m === 'trimLeft' || m === 'trimRight' ||
          m === 'toLowerCase' || m === 'toUpperCase') {
        const resStr = tv.value[m]();
        return { state, value: wrapConcStr(resStr) };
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
          return { state, value: wrapConcStr(resStr) };
        }
      }
      if (m === 'charAt' || m === 'charCodeAt' || m === 'codePointAt') {
        const a0 = effectiveArgs.length >= 1 ? unwrapPromiseValue(effectiveArgs[0]) : null;
        if (!a0 || (a0.kind === D.V.CONCRETE && (a0.value === undefined || typeof a0.value === 'number'))) {
          const idx = a0 && typeof a0.value === 'number' ? a0.value : 0;
          const res = tv.value[m](idx);
          if (m === 'charAt') return { state, value: wrapConcStr(res) };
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
        let dropSan = false;
        for (const a of effectiveArgs) {
          const u = unwrapPromiseValue(a);
          if (!u || u.kind !== D.V.CONCRETE) { allConc = false; break; }
          acc += String(u.value);
          if (u.labels && u.labels.size > 0) {
            extraLabels = extraLabels ? mergeLabelSets(extraLabels, u.labels) : u.labels;
            dropSan = true;
          }
          if (u.assumptionIds) for (const id of u.assumptionIds) extraIds.push(id);
        }
        if (allConc) {
          return { state, value: wrapConcStr(acc, extraLabels, extraIds, dropSan) };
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
          if (tv.sanitizedFor) ch = D.withSanitizedFor(ch, tv.sanitizedFor);
          return { state, value: ch };
        }
      }
      if (m === 'padStart' || m === 'padEnd') {
        const lenArg = unwrapPromiseValue(effectiveArgs[0]);
        const padArg = effectiveArgs.length >= 2 ? unwrapPromiseValue(effectiveArgs[1]) : null;
        if (lenArg && lenArg.kind === D.V.CONCRETE && typeof lenArg.value === 'number' &&
            Number.isFinite(lenArg.value) && lenArg.value >= 0 && lenArg.value <= 4096 &&
            (!padArg || padArg.kind === D.V.CONCRETE)) {
          const padStr = (padArg && padArg.value !== undefined) ? String(padArg.value) : ' ';
          const padded = m === 'padStart'
            ? tv.value.padStart(lenArg.value, padStr)
            : tv.value.padEnd(lenArg.value, padStr);
          const labels = padArg ? D.unionLabels(tv, padArg) : tv.labels;
          let out = D.concrete(padded, 'string', loc, labels);
          if (tv.assumptionIds) out = D.withAssumptionIds(out, tv.assumptionIds);
          if (tv.sanitizedFor && (!padArg || !padArg.labels || padArg.labels.size === 0)) {
            out = D.withSanitizedFor(out, tv.sanitizedFor);
          }
          return { state, value: out };
        }
      }
      if (m === 'repeat') {
        const cntArg = unwrapPromiseValue(effectiveArgs[0]);
        if (cntArg && cntArg.kind === D.V.CONCRETE && typeof cntArg.value === 'number' &&
            Number.isFinite(cntArg.value) && cntArg.value >= 0 &&
            Math.trunc(cntArg.value) * tv.value.length <= 4096) {
          let out = D.concrete(tv.value.repeat(Math.trunc(cntArg.value)), 'string', loc, tv.labels);
          if (tv.assumptionIds) out = D.withAssumptionIds(out, tv.assumptionIds);
          if (tv.sanitizedFor) out = D.withSanitizedFor(out, tv.sanitizedFor);
          return { state, value: out };
        }
      }
    }

    // --- 9. String.prototype.split(sep, limit?) ---
    if (m === 'split' && (
        (tv.kind === D.V.CONCRETE && typeof tv.value === 'string') ||
        tv.typeName === 'String')) {
      const sepArg = unwrapPromiseValue(effectiveArgs[0]);
      const limArg = effectiveArgs.length >= 2 ? unwrapPromiseValue(effectiveArgs[1]) : null;
      const sepRe = (sepArg && sepArg.kind === D.V.CONCRETE && sepArg.value)
        ? (sepArg.value instanceof RegExp
            ? sepArg.value
            : (sepArg.value.value instanceof RegExp ? sepArg.value.value : null))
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
          if (tv.sanitizedFor) cv = D.withSanitizedFor(cv, tv.sanitizedFor);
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
        for (let i = 0; i < 6; i++) {
          const childSym = allocChildSym(
            ctx, splitRootName + '.' + i, splitRootName, String(i), 'page',
            { splitIndex: i, splitSep: sepArg.value }
          );
          let ev = D.withFormula(D.opaque(tv.assumptionIds || [], 'String', loc, tv.labels), childSym);
          if (tv.sanitizedFor) ev = D.withSanitizedFor(ev, tv.sanitizedFor);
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

    // --- 9b. String.prototype.replace / replaceAll: global literal regexes -> SMT str.replace_all + sound HTML escaper tracking ---
    if ((m === 'replace' || m === 'replaceAll') &&
        (tv.typeName === 'String' || (tv.kind === D.V.CONCRETE && typeof tv.value === 'string'))) {
      const HTML_META_CHARS = ['<', '>', '"', "'"];
      const patArg = unwrapPromiseValue(effectiveArgs[0]);
      const replArg = unwrapPromiseValue(effectiveArgs[1]);
      const parseRegexInfo = (v) => {
        if (!v || v.kind !== D.V.CONCRETE || !v.value) return null;
        if (v.value instanceof RegExp) return { pattern: v.value.source, flags: v.value.flags };
        if (typeof v.value.pattern === 'string') {
          return { pattern: v.value.pattern, flags: typeof v.value.flags === 'string' ? v.value.flags : '' };
        }
        if (v.value.value instanceof RegExp) return { pattern: v.value.value.source, flags: v.value.value.flags };
        return null;
      };
      // Concrete receiver + concrete string/RegExp pattern:
      //   1. If pattern does NOT match `tv.value`, return `tv` unchanged even
      //      when `replArg` is Opaque (e.g. `"https://a/b".replace(/^\/\//, proto + "//")`).
      //   2. If pattern matches and `replArg` is also a concrete string, fold directly.
      if (tv.kind === D.V.CONCRETE && typeof tv.value === 'string' && patArg) {
        const reInfoC = parseRegexInfo(patArg);
        if (patArg.kind === D.V.CONCRETE && typeof patArg.value === 'string') {
          if (tv.value.indexOf(patArg.value) === -1) {
            return { state, value: tv };
          }
          if (replArg && replArg.kind === D.V.CONCRETE && typeof replArg.value === 'string') {
            const folded = m === 'replaceAll'
              ? tv.value.split(patArg.value).join(replArg.value)
              : tv.value.replace(patArg.value, replArg.value);
            const outLbls = mergeLabelSets(tv.labels, replArg.labels);
            return { state, value: D.concrete(folded, 'string', loc, outLbls) };
          }
        } else if (reInfoC && patArg.value) {
          const reObj = patArg.value instanceof RegExp
            ? patArg.value
            : (patArg.value.value instanceof RegExp
              ? patArg.value.value
              : new RegExp(reInfoC.pattern, reInfoC.flags));
          if (reObj) {
            reObj.lastIndex = 0;
            const matched = reObj.test(tv.value);
            reObj.lastIndex = 0;
            if (!matched) {
              return { state, value: tv };
            }
            if (replArg && replArg.kind === D.V.CONCRETE && typeof replArg.value === 'string' &&
                (m === 'replace' || reInfoC.flags.indexOf('g') !== -1)) {
              const folded = tv.value.replace(reObj, replArg.value);
              reObj.lastIndex = 0;
              const outLbls = mergeLabelSets(tv.labels, replArg.labels);
              return { state, value: D.concrete(folded, 'string', loc, outLbls) };
            }
          }
        }
      }
      const extractExactRegexLiteral = (pattern) => {
        if (typeof pattern !== 'string' || pattern.length === 0) return null;
        let out = '';
        for (let i = 0; i < pattern.length; i++) {
          const ch = pattern[i];
          if (ch === '\\') {
            if (i + 1 >= pattern.length) return null;
            const nx = pattern[++i];
            if ('dDwWsSbBpPk0123456789c'.indexOf(nx) !== -1) return null;
            if (nx === 'n') { out += '\n'; continue; }
            if (nx === 'r') { out += '\r'; continue; }
            if (nx === 't') { out += '\t'; continue; }
            if (nx === 'x') {
              if (i + 2 >= pattern.length) return null;
              const h1 = hexNibble(pattern.charCodeAt(i + 1));
              const h2 = hexNibble(pattern.charCodeAt(i + 2));
              if (h1 < 0 || h2 < 0) return null;
              out += String.fromCharCode((h1 << 4) | h2);
              i += 2;
              continue;
            }
            if (nx === 'u') {
              if (i + 4 >= pattern.length) return null;
              let code = 0;
              for (let k = 1; k <= 4; k++) {
                const nib = hexNibble(pattern.charCodeAt(i + k));
                if (nib < 0) return null;
                code = (code << 4) | nib;
              }
              out += String.fromCharCode(code);
              i += 4;
              continue;
            }
            out += nx;
            continue;
          }
          if ('^$*+?.()|[]{}'.indexOf(ch) !== -1) return null;
          out += ch;
        }
        return out;
      };
      const extractSimpleCharClass = (pattern) => {
        if (typeof pattern !== 'string' || pattern.length < 3 ||
            pattern[0] !== '[' || pattern[pattern.length - 1] !== ']' ||
            pattern[1] === '^') return null;
        const chars = new Set();
        for (let i = 1; i < pattern.length - 1; i++) {
          const ch = pattern[i];
          if (ch === '\\') {
            if (i + 1 >= pattern.length - 1) return null;
            const nx = pattern[++i];
            if ('dDwWsSbBpPk0123456789cu'.indexOf(nx) !== -1) return null;
            chars.add(nx);
            continue;
          }
          if (ch === '[' || ch === ']') return null;
          if (ch === '-' && i > 1 && i < pattern.length - 2) return null;
          chars.add(ch);
        }
        return chars.size > 0 ? chars : null;
      };
      const isSafeHtmlReplStr = (s) =>
        typeof s === 'string' &&
        s.indexOf('<') === -1 && s.indexOf('>') === -1 &&
        s.indexOf('"') === -1 && s.indexOf("'") === -1;
  
      const reInfo = parseRegexInfo(patArg);
      const tvStaticPrefix = (tv.strPattern && typeof tv.strPattern.prefix === 'string' && tv.strPattern.prefix)
        ? tv.strPattern.prefix
        : ((tv.formula && typeof tv.formula.expr === 'string') ? SMT.extractStaticPrefix(tv.formula.expr) : '');
      // Sound no-op short-circuit for anchored-prefix regexes on strings with a
      // known static prefix (e.g. `("https://api.example.com/" + q).replace(/^\/\//, proto + "//")`):
      // if the prefix already disagrees with `^LIT`, the pattern can never match.
      if (tvStaticPrefix && reInfo && reInfo.pattern.startsWith('^') && reInfo.flags.indexOf('m') === -1) {
        const anchoredLit = extractExactRegexLiteral(reInfo.pattern.slice(1));
        if (anchoredLit && tvStaticPrefix.length >= anchoredLit.length) {
          const ci = reInfo.flags.indexOf('i') !== -1;
          const head = ci ? tvStaticPrefix.slice(0, anchoredLit.length).toLowerCase() : tvStaticPrefix.slice(0, anchoredLit.length);
          const litCmp = ci ? anchoredLit.toLowerCase() : anchoredLit;
          if (head !== litCmp) {
            return { state, value: tv };
          }
        }
      }
      const isGlobalReplace = (m === 'replaceAll' && patArg && patArg.kind === D.V.CONCRETE && typeof patArg.value === 'string') ||
        (reInfo && reInfo.flags.indexOf('g') !== -1);
      const isCaseSensitiveOrAsciiPunct = !reInfo || reInfo.flags.indexOf('i') === -1;
  
      if (isGlobalReplace && replArg && replArg.kind !== D.V.BOTTOM) {
        const literalNeedle = (m === 'replaceAll' && patArg.kind === D.V.CONCRETE && typeof patArg.value === 'string')
          ? patArg.value
          : (reInfo ? extractExactRegexLiteral(reInfo.pattern) : null);
        const classChars = (reInfo && literalNeedle === null)
          ? extractSimpleCharClass(reInfo.pattern)
          : null;
        const replIsConcreteSafeStr = replArg.kind === D.V.CONCRETE &&
          typeof replArg.value === 'string' &&
          replArg.value.indexOf('$') === -1 &&
          (!replArg.labels || replArg.labels.size === 0);
  
        // Branch A: global single literal (`s.replace(/</g, "&lt;")` or `s.replaceAll("<", "&lt;")`).
        if (literalNeedle !== null && literalNeedle.length > 0 &&
            (isCaseSensitiveOrAsciiPunct || literalNeedle.toLowerCase() === literalNeedle.toUpperCase()) &&
            replIsConcreteSafeStr) {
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
          const escaped = new Set(tv.htmlEscaped || []);
          for (const mc of HTML_META_CHARS) {
            if (replStr.indexOf(mc) !== -1) escaped.delete(mc);
          }
          if (literalNeedle.length === 1 && HTML_META_CHARS.indexOf(literalNeedle) !== -1 &&
              replStr.indexOf(literalNeedle) === -1) {
            escaped.add(literalNeedle);
          }
          if (tv.sanitizedFor && labels.size > 0) {
            outVal = D.withSanitizedFor(outVal, tv.sanitizedFor);
          }
          if (escaped.size > 0) {
            const allFour = HTML_META_CHARS.every(mc => escaped.has(mc));
            if (allFour && labels.size > 0) {
              const mergedSan = new Set(outVal.sanitizedFor || []);
              mergedSan.add('html');
              outVal = D.withSanitizedFor(outVal, mergedSan);
            }
            outVal = Object.freeze(Object.assign({}, outVal, { htmlEscaped: Object.freeze(escaped) }));
          }
          return { state, value: outVal };
        }
  
        // Branch B: global character-class HTML escaper (`s.replace(/[<>&"']/g, c => map[c])` or safe string).
        if (classChars && HTML_META_CHARS.some(mc => classChars.has(mc))) {
          const coveredNow = [];
          let replTaint = D.EMPTY_LABELS;
          let allSafe = false;
          const replByChar = new Map();
          let allCharsConcrete = true;
          if (replIsConcreteSafeStr && isSafeHtmlReplStr(replArg.value)) {
            allSafe = true;
            for (const ch of classChars) {
              replByChar.set(ch, replArg.value);
              if (HTML_META_CHARS.indexOf(ch) !== -1) coveredNow.push(ch);
            }
          } else if (replArg.kind === D.V.CLOSURE) {
            allSafe = true;
            let curState = state;
            for (const ch of classChars) {
              const isHtmlMeta = HTML_META_CHARS.indexOf(ch) !== -1;
              const r = await invokeCalleeValue(
                ctx, curState, instr, replArg, D.concrete(undefined, undefined, loc),
                [D.concrete(ch, 'string', loc)], loc
              );
              curState = r.state;
              const rv = r.value;
              if (!rv || rv.kind === D.V.BOTTOM) {
                allCharsConcrete = false;
                if (isHtmlMeta) { allSafe = false; break; }
                continue;
              }
              if (rv.labels && rv.labels.size > 0) {
                replTaint = mergeLabelSets(replTaint, rv.labels);
                allCharsConcrete = false;
                if (isHtmlMeta) { allSafe = false; break; }
                continue;
              }
              const variants = D.disjunctVariants(rv);
              const allConcreteStr = variants.length > 0 && variants.every(v =>
                v && v.kind === D.V.CONCRETE && typeof v.value === 'string'
              );
              if (allConcreteStr && variants.every(v => v.value === variants[0].value) &&
                  variants[0].value.indexOf('$') === -1) {
                replByChar.set(ch, variants[0].value);
              } else {
                allCharsConcrete = false;
              }
              if (isHtmlMeta) {
                const charSafe = allConcreteStr && variants.every(v => isSafeHtmlReplStr(v.value));
                if (!charSafe) { allSafe = false; break; }
                coveredNow.push(ch);
              }
            }
            state = curState;
          }
          if (allSafe && coveredNow.length > 0) {
            const labels = mergeLabelSets(tv.labels || D.EMPTY_LABELS, replTaint);
            const chainIds = tv.assumptionIds ? tv.assumptionIds.slice() : [];
            let outVal = null;
            if (allCharsConcrete && replByChar.size === classChars.size &&
                tv.kind === D.V.CONCRETE && typeof tv.value === 'string') {
              let replaced = '';
              for (let si = 0; si < tv.value.length; si++) {
                const ch = tv.value[si];
                replaced += replByChar.has(ch) ? replByChar.get(ch) : ch;
              }
              outVal = D.concrete(replaced, 'string', loc, labels);
              if (chainIds.length > 0) outVal = D.withAssumptionIds(outVal, chainIds);
            } else {
              outVal = D.opaque(chainIds, 'String', loc, labels);
              // Attach an exact sequential `str.replace_all` chain when all class
              // chars have concrete replacements forming a DAG (e.g. `&` before
              // `< > " '` so entity ampersands are never double-escaped).
              if (allCharsConcrete && replByChar.size === classChars.size &&
                  replTaint.size === 0 && isCaseSensitiveOrAsciiPunct) {
                const recvF = formulaForValue(ctx, tv, loc);
                if (recvF && recvF.expr && recvF.stringResult) {
                  const chars = Array.from(classChars);
                  const inDeg = new Map();
                  const adj = new Map();
                  for (const c of chars) { inDeg.set(c, 0); adj.set(c, []); }
                  for (const b of chars) {
                    const rb = replByChar.get(b);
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
                      const nextF = SMT.mkReplaceAll(curF, SMT.mkConst(ch), SMT.mkConst(replByChar.get(ch)));
                      if (!nextF || nextF.incompatible) { curF = null; break; }
                      curF = nextF;
                    }
                    if (curF) outVal = D.withFormula(outVal, curF);
                  }
                }
              }
            }
            const escaped = new Set(tv.htmlEscaped || []);
            for (const mc of coveredNow) escaped.add(mc);
            if (tv.sanitizedFor && labels.size > 0) {
              outVal = D.withSanitizedFor(outVal, tv.sanitizedFor);
            }
            const allFour = HTML_META_CHARS.every(mc => escaped.has(mc));
            if (allFour && labels.size > 0 && replTaint.size === 0) {
              const mergedSan = new Set(outVal.sanitizedFor || []);
              mergedSan.add('html');
              outVal = D.withSanitizedFor(outVal, mergedSan);
            }
            outVal = Object.freeze(Object.assign({}, outVal, { htmlEscaped: Object.freeze(escaped) }));
            return { state, value: outVal };
          }
        }
      }
  
      // Fallback when replacement argument is a callback function (`str.replace(pat, fn)` /
      // `str.replaceAll(pat, fn)`): invoke `fn` synchronously so sinks / outer-variable
      // mutations inside `fn` are walked and taint returned by `fn` propagates to the result.
      if (replArg && replArg.kind !== D.V.BOTTOM && isCallableValue(ctx, replArg)) {
        const matchArg = D.opaque(tv.assumptionIds || [], 'String', loc, tv.labels);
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
        let outVal = D.opaque(outChain, 'String', loc, outLabels);
        const mergedSan = rv ? D.mergeSanitizedFor(tv, rv) : null;
        if (mergedSan && outLabels.size > 0) outVal = D.withSanitizedFor(outVal, mergedSan);
        return { state, value: outVal };
      }

      // Exact prefix/suffix preservation when replacing in a concrete string
      // with a concrete non-global RegExp and an Opaque replacement carrying
      // `strPattern` (per ECMA-262 GetSubstitution: segments without `$` in
      // `prefix`/`suffix` are emitted verbatim around the match span).
      if (tv && tv.kind === D.V.CONCRETE && typeof tv.value === 'string' &&
          reInfo && reInfo.flags.indexOf('g') === -1 &&
          replArg && replArg.kind === D.V.OPAQUE && replArg.strPattern &&
          !(replArg && isCallableValue(ctx, replArg))) {
        const reObj = (patArg && patArg.kind === D.V.CONCRETE && patArg.value)
          ? (patArg.value instanceof RegExp
            ? patArg.value
            : (patArg.value.value instanceof RegExp ? patArg.value.value : null))
          : null;
        if (reObj) {
          const match = reObj.exec(tv.value);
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
          if (replArg.sanitizedFor && outLbls.size > 0 && !(tv.labels && tv.labels.size > 0)) {
            outVal = D.withSanitizedFor(outVal, replArg.sanitizedFor);
          }
          return { state, value: outVal };
        }
      }

      // Sound prefix preservation for regex/string replace when the pattern's
      // mandatory leading literal character cannot appear anywhere inside
      // `tvStaticPrefix` (e.g. stripping `#.*$` from `"https://api.example.com/..." + q`):
      // any match must begin at or after `tvStaticPrefix.length`, so the static
      // prefix is invariant.
      if (tvStaticPrefix && reInfo && reInfo.pattern.length > 0 &&
          reInfo.pattern.indexOf('|') === -1 && !(replArg && isCallableValue(ctx, replArg))) {
        let firstChar = null;
        let nextIdx = 0;
        if (reInfo.pattern[0] === '\\' && reInfo.pattern.length >= 2) {
          const esc = reInfo.pattern[1];
          if ('dDwWsSbBpPk0123456789cux'.indexOf(esc) === -1) {
            firstChar = esc;
            nextIdx = 2;
          }
        } else if ('^$*+?.()|[]{}'.indexOf(reInfo.pattern[0]) === -1) {
          firstChar = reInfo.pattern[0];
          nextIdx = 1;
        }
        const quant = reInfo.pattern[nextIdx];
        if (firstChar && quant !== '?' && quant !== '*' && quant !== '{') {
          const ci = reInfo.flags.indexOf('i') !== -1;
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
            if (tv.sanitizedFor && outLbls.size > 0 && !(replArg && replArg.labels && replArg.labels.size > 0)) {
              outVal = D.withSanitizedFor(outVal, tv.sanitizedFor);
            }
            return { state, value: outVal };
          }
        }
      }
    }

    // --- 9c. RegExp.prototype.test(str): concrete eval + sound SMT string-theory predicates ---
    if (m === 'test' && tv && tv.kind === D.V.CONCRETE && tv.value) {
      let rePat = null;
      let reFlags = '';
      let reObj = null;
      if (tv.value instanceof RegExp) {
        reObj = tv.value;
        rePat = reObj.source;
        reFlags = reObj.flags;
      } else if (typeof tv.value.pattern === 'string') {
        rePat = tv.value.pattern;
        reFlags = typeof tv.value.flags === 'string' ? tv.value.flags : '';
        if (tv.value.value instanceof RegExp) reObj = tv.value.value;
      }
      if (rePat !== null) {
        const strArg = unwrapPromiseValue(effectiveArgs[0]);
        if (strArg && strArg.kind === D.V.CONCRETE && typeof strArg.value === 'string' &&
            reObj && reFlags.indexOf('g') === -1 && reFlags.indexOf('y') === -1) {
          return { state, value: D.concrete(reObj.test(strArg.value), 'boolean', loc, strArg.labels) };
        }
        const strF = strArg ? formulaForValue(ctx, strArg, loc) : null;
        if (strF && strF.stringResult &&
            reFlags.indexOf('m') === -1 && reFlags.indexOf('y') === -1) {
          const ci = reFlags.indexOf('i') !== -1;
          const targetF = ci
            ? SMT.mkApp('js.toLowerCase', [strF], { stringResult: true })
            : strF;
  
          const expandLiteralAlts = (pat) => {
            if (typeof pat !== 'string' || pat.length === 0) return null;
            // Split top-level `|` branches outside `(...)`.
            const splitTop = (s) => {
              const parts = [];
              let depth = 0;
              let start = 0;
              for (let i = 0; i < s.length; i++) {
                const c = s[i];
                if (c === '\\') { i++; continue; }
                if (c === '(') depth++;
                else if (c === ')') { depth--; if (depth < 0) return null; }
                else if (c === '|' && depth === 0) {
                  parts.push(s.slice(start, i));
                  start = i + 1;
                }
              }
              if (depth !== 0) return null;
              parts.push(s.slice(start));
              return parts;
            };
            const expandSeq = (s) => {
              let acc = [''];
              let i = 0;
              while (i < s.length) {
                if (acc.length > 8) return null;
                const c = s[i];
                if (c === '(') {
                  let depth = 1;
                  let j = i + 1;
                  while (j < s.length && depth > 0) {
                    if (s[j] === '\\') { j += 2; continue; }
                    if (s[j] === '(') depth++;
                    else if (s[j] === ')') depth--;
                    j++;
                  }
                  if (depth !== 0) return null;
                  let inner = s.slice(i + 1, j - 1);
                  if (inner.startsWith('?:')) inner = inner.slice(2);
                  else if (inner.startsWith('?')) return null; // lookahead/lookbehind unsupported
                  const subAlts = expandAlts(inner);
                  if (!subAlts) return null;
                  const isOpt = j < s.length && s[j] === '?';
                  if (isOpt) j++;
                  const nextAcc = [];
                  for (const a of acc) {
                    for (const sub of subAlts) nextAcc.push(a + sub);
                    if (isOpt) nextAcc.push(a);
                  }
                  if (nextAcc.length > 8) return null;
                  acc = nextAcc;
                  i = j;
                  continue;
                }
                let ch = null;
                let nextIdx = i + 1;
                if (c === '\\') {
                  if (i + 1 >= s.length) return null;
                  const nx = s[i + 1];
                  if ('dDwWsSbBpPk0123456789c'.indexOf(nx) !== -1) return null;
                  if (nx === 'n') { ch = '\n'; nextIdx = i + 2; }
                  else if (nx === 'r') { ch = '\r'; nextIdx = i + 2; }
                  else if (nx === 't') { ch = '\t'; nextIdx = i + 2; }
                  else if (nx === 'x') {
                    if (i + 3 >= s.length) return null;
                    const h1 = hexNibble(s.charCodeAt(i + 2));
                    const h2 = hexNibble(s.charCodeAt(i + 3));
                    if (h1 < 0 || h2 < 0) return null;
                    ch = String.fromCharCode((h1 << 4) | h2);
                    nextIdx = i + 4;
                  } else {
                    ch = nx;
                    nextIdx = i + 2;
                  }
                } else if ('^$*+?.()|[]{}'.indexOf(c) !== -1) {
                  return null;
                } else {
                  ch = c;
                }
                const isOpt = nextIdx < s.length && s[nextIdx] === '?';
                if (isOpt) nextIdx++;
                const nextAcc = [];
                for (const a of acc) {
                  if (isOpt) nextAcc.push(a);
                  nextAcc.push(a + ch);
                }
                if (nextAcc.length > 8) return null;
                acc = nextAcc;
                i = nextIdx;
              }
              return acc;
            };
            const expandAlts = (s) => {
              const branches = splitTop(s);
              if (!branches) return null;
              const out = [];
              for (const br of branches) {
                const vals = expandSeq(br);
                if (!vals) return null;
                for (const v of vals) {
                  if (out.length >= 8) return null;
                  out.push(v);
                }
              }
              return out;
            };
            const res = expandAlts(pat);
            if (!res || res.length === 0) return null;
            return ci ? res.map(x => x.toLowerCase()) : res;
          };
  
          const mkOrList = (items) => {
            let acc = null;
            for (const it of items) {
              if (!it || it.incompatible) return null;
              acc = acc ? SMT.mkOr(acc, it) : it;
            }
            return acc;
          };
  
          let predF = null;
          // 1. Anchored negated character class `/^[^<>]+$/` or `/^[^<>]*$/`
          const negMatch = rePat.match(/^\^\[\^([^\[\]]+)\]([*+])\$$/);
          if (negMatch) {
            const rawChars = negMatch[1];
            const isPlus = negMatch[2] === '+';
            const forb = [];
            let ok = true;
            for (let i = 0; i < rawChars.length; i++) {
              let ch = rawChars[i];
              if (ch === '\\') {
                if (i + 1 >= rawChars.length) { ok = false; break; }
                const nx = rawChars[++i];
                if ('dDwWsSbBpPk0123456789cu'.indexOf(nx) !== -1) { ok = false; break; }
                ch = nx;
              } else if (ch === '-' && i > 0 && i < rawChars.length - 1) {
                ok = false; break;
              }
              forb.push(ch);
              if (ci && ch.toLowerCase() !== ch.toUpperCase()) {
                forb.push(ch === ch.toLowerCase() ? ch.toUpperCase() : ch.toLowerCase());
              }
            }
            if (ok && forb.length > 0) {
              let acc = isPlus ? SMT.mkCmp('>', SMT.mkLength(strF), SMT.mkConst(0)) : null;
              const seenF = new Set();
              for (const ch of forb) {
                if (seenF.has(ch)) continue;
                seenF.add(ch);
                const nc = SMT.mkNot(SMT.mkContains(strF, SMT.mkConst(ch)));
                if (!nc || nc.incompatible) { acc = null; break; }
                acc = acc ? SMT.mkAnd(acc, nc) : nc;
              }
              predF = acc;
            }
          }
          // 2. Fully anchored literal(s) `/^(?:a|b)$/`
          if (!predF && rePat.startsWith('^') && rePat.endsWith('$') && rePat.length >= 3) {
            const alts = expandLiteralAlts(rePat.slice(1, -1));
            if (alts) {
              predF = mkOrList(alts.map(a => SMT.mkCmp('===', targetF, SMT.mkConst(a))));
            }
          }
          // 3. Anchored prefix `/^https?:\/\//i` or `/^http:\/\/|^https:\/\//i`
          if (!predF && rePat.startsWith('^') && !rePat.endsWith('$')) {
            const topParts = rePat.split('|');
            const allPref = topParts.every(p => p.startsWith('^') && !p.endsWith('$'));
            let alts = null;
            if (allPref && topParts.length > 1) {
              alts = [];
              for (const p of topParts) {
                const sub = expandLiteralAlts(p.slice(1));
                if (!sub) { alts = null; break; }
                for (const s of sub) alts.push(s);
              }
            } else {
              alts = expandLiteralAlts(rePat.slice(1));
            }
            if (alts && alts.length > 0) {
              predF = mkOrList(alts.map(a => SMT.mkPrefixOf(SMT.mkConst(a), targetF)));
            }
          }
          // 4. Anchored suffix `/\.html$/`
          if (!predF && !rePat.startsWith('^') && rePat.endsWith('$') && rePat.length >= 2) {
            const alts = expandLiteralAlts(rePat.slice(0, -1));
            if (alts) {
              predF = mkOrList(alts.map(a => SMT.mkSuffixOf(SMT.mkConst(a), targetF)));
            }
          }
          // 5. Unanchored literal or alternation `/https:\/\//`, `/<|>/`
          if (!predF && rePat.indexOf('^') === -1 && rePat.indexOf('$') === -1) {
            const alts = expandLiteralAlts(rePat);
            if (alts) {
              predF = mkOrList(alts.map(a => SMT.mkContains(targetF, SMT.mkConst(a))));
            }
          }
          if (predF && !predF.incompatible) {
            return {
              state,
              value: D.withFormula(D.opaque(strArg.assumptionIds || [], 'Boolean', loc), predF),
            };
          }
        }
        return { state, value: D.opaque((strArg && strArg.assumptionIds) || [], 'Boolean', loc) };
      }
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
            let sanCarrier = null;
            let allConcrete = true;
            const concreteParts = [];
            let curF = null;
            let allFormulas = true;
            for (const item of seq) {
              if (item && item.labels && item.labels.size > 0) {
                labels = mergeLabelSets(labels, item.labels);
                if (!sanCarrier) sanCarrier = item;
                else {
                  const ms = D.mergeSanitizedFor(sanCarrier, item);
                  sanCarrier = ms
                    ? D.withSanitizedFor(D.opaque([], 'String', loc, labels), ms)
                    : D.opaque([], 'String', loc, labels);
                }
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
            if (allConcrete) {
              let out = D.concrete(concreteParts.join(''), 'string', loc, labels);
              if (chainIds.length > 0) out = D.withAssumptionIds(out, chainIds);
              if (sanCarrier && sanCarrier.sanitizedFor && labels.size > 0) {
                out = D.withSanitizedFor(out, sanCarrier.sanitizedFor);
              }
              return { state, value: out };
            }
            let out = D.opaque(chainIds, 'String', loc, labels);
            if (allFormulas && curF) out = D.withFormula(out, curF);
            if (sanCarrier && sanCarrier.sanitizedFor && labels.size > 0) {
              out = D.withSanitizedFor(out, sanCarrier.sanitizedFor);
            }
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
      if (!v || v.kind !== D.V.CONCRETE || !v.value) return null;
      if (v.value instanceof RegExp) {
        return { pattern: v.value.source, flags: v.value.flags, reObj: v.value };
      }
      if (typeof v.value.pattern === 'string') {
        return {
          pattern: v.value.pattern,
          flags: typeof v.value.flags === 'string' ? v.value.flags : '',
          reObj: v.value.value instanceof RegExp ? v.value.value : null,
        };
      }
      if (v.value.value instanceof RegExp) {
        return { pattern: v.value.value.source, flags: v.value.value.flags, reObj: v.value.value };
      }
      return null;
    };

const tvReInfo = m === 'exec' ? regexInfoOf(tv) : null;

if (((m === 'match' || m === 'matchAll') && (tv.typeName === 'String' || (tv.kind === D.V.CONCRETE && typeof tv.value === 'string'))) ||
        (m === 'exec' && tvReInfo !== null)) {
      const strVal = (m === 'match' || m === 'matchAll') ? tv : unwrapPromiseValue(effectiveArgs[0]);
      const reInfo = (m === 'match' || m === 'matchAll') ? regexInfoOf(unwrapPromiseValue(effectiveArgs[0])) : tvReInfo;
      const rePattern = reInfo ? reInfo.pattern : null;
      const reFlags = reInfo ? reInfo.flags : '';
      const isMatchAll = m === 'matchAll';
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
      if (isMatchAll && strVal && strVal.kind === D.V.CONCRETE && typeof strVal.value === 'string' &&
          reInfo && reInfo.reObj instanceof RegExp && reInfo.reObj.global) {
        const reCopy = new RegExp(reInfo.reObj.source, reInfo.reObj.flags);
        const matches = Array.from(strVal.value.matchAll(reCopy));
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
              ev = D.withSanitizedFor(ev, strVal.sanitizedFor);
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
              if (strVal.sanitizedFor && gv !== undefined) ev = D.withSanitizedFor(ev, strVal.sanitizedFor);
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
      if (!isMatchAll && strVal && strVal.kind === D.V.CONCRETE && typeof strVal.value === 'string' &&
          reInfo && reInfo.reObj instanceof RegExp &&
          !(m === 'exec' && (reInfo.reObj.global || reInfo.reObj.sticky))) {
        const prevIdx = reInfo.reObj.lastIndex;
        reInfo.reObj.lastIndex = 0;
        const resMatch = m === 'match' ? strVal.value.match(reInfo.reObj) : reInfo.reObj.exec(strVal.value);
        reInfo.reObj.lastIndex = prevIdx;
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
            ev = D.withSanitizedFor(ev, strVal.sanitizedFor);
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
            if (strVal.sanitizedFor && gv !== undefined) ev = D.withSanitizedFor(ev, strVal.sanitizedFor);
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
              if (strVal.sanitizedFor || (seg.sanitizedFor && seg.sanitizedFor.length > 0)) {
                const sanSet = new Set(strVal.sanitizedFor || []);
                if (seg.sanitizedFor) {
                  for (let k = 0; k < seg.sanitizedFor.length; k++) sanSet.add(seg.sanitizedFor[k]);
                }
                cv = D.withSanitizedFor(cv, sanSet);
              }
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
          if (strVal.sanitizedFor) fullVal = D.withSanitizedFor(fullVal, strVal.sanitizedFor);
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
