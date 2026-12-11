// z3.js — Wave 11 / Phase D: Z3-backed SMT, per D5.
//
// Contract (DESIGN-DECISIONS.md §D5):
//
//   * Z3 is vendored under `jsanalyze/vendor/z3-solver/` as
//     the single on-disk copy of the 33 MB WASM.
//
//   * The SMT layer imports Z3 through a single `_initZ3()`
//     function that works in BOTH Node (`require('z3-solver')`)
//     and the browser (via `globalThis.__htmldomZ3Init`, the
//     pre-registered loader from `analyzer/jsanalyze-z3-browser.js`).
//
// Z3 is REQUIRED. There is no fallback path; if the solver
// can't load, analysis fails loudly. This mirrors the legacy
// engine's "every formula goes through Z3; no fallback" rule.
//
// Reachability cascade (D6, Layer 5)
// ----------------------------------
//
// The worklist's BRANCH handling calls `checkPathSat(formula)`
// once per unresolved-at-layers-1-4 edge. The function returns
// 'sat' | 'unsat' | 'unknown' and caches results by the
// formula's string expression so repeated branch decisions on
// the same conjunction hit the cache.
//
// The solver uses Z3's push/pop frames to isolate each check
// from subsequent checks: declarations are installed once at
// the persistent solver level, the per-check extras go inside
// a push frame, and pop() restores the solver after the check.
// This matches the legacy engine's `smtSat` pattern.
//
// Post-pass refutation
// --------------------
//
// `refuteTrace(trace)` runs after the worklist completes and
// drops any taint flow whose pathFormula is UNSAT that wasn't
// already killed by the Layer 5 cascade (which kills flows at
// the block level, not at the flow emission point). This is a
// secondary check: Layer 5 handles the common case during the
// walk; refuteTrace catches residuals from flows emitted
// before the path formula reached its final disjunctive form.

'use strict';

const SMT = require('./smt.js');
const RX = require('./regex.js');
const BOUNDS = require('./bounds.js');
const { REASONS } = require('./assumptions.js');

// --- Loader ---------------------------------------------------------------
//
// Three loading paths, tried in order, matching the legacy
// engine's _initZ3 exactly:
//
//   1. `globalThis.__htmldomZ3Init` — browser, pre-registered
//      by `analyzer/jsanalyze-z3-browser.js`. Returns an init
//      function that boots the vendored WASM lazily.
//
//   2. Node `require('z3-solver')` — the test harness and any
//      CommonJS consumer. The vendored copy at
//      `jsanalyze/vendor/z3-solver/` is required by absolute
//      path (see below).
//
//   3. Error — neither path was set up. Loud failure.
let _z3 = null;
let _z3Promise = null;
function _initZ3() {
  if (_z3Promise) return _z3Promise;
  const p = (async function () {
    let initFn = null;
    if (typeof globalThis !== 'undefined' && typeof globalThis.__htmldomZ3Init === 'function') {
      initFn = globalThis.__htmldomZ3Init;
    } else if (typeof window === 'undefined' && typeof module === 'object' && module && module.exports && typeof require === 'function') {
      // Node: require the vendored package by its absolute
      // path under jsanalyze/vendor/z3-solver/.
      const path = require('path');
      const vendorEntry = path.join(__dirname, '..', 'vendor', 'z3-solver', 'node.js');
      const mod = require(vendorEntry);
      initFn = mod.init;
    } else {
      throw new Error(
        'jsanalyze: Z3 is not available. In the browser, load ' +
        'analyzer/jsanalyze-z3-browser.js before jsanalyze. ' +
        'In Node, ensure jsanalyze/vendor/z3-solver/ is populated.'
      );
    }
    const api = await initFn();
    const context = api.Context('jsanalyze');
    _z3 = { api: api, Context: context, Solver: context.Solver };
    return _z3;
  })();
  // Clear cached promise if init fails so a transient load error
  // doesn't permanently poison the process.
  _z3Promise = p.then(
    (res) => res,
    (err) => {
      if (_z3Promise === p || _z3Promise === wrapped) _z3Promise = null;
      throw err;
    }
  );
  const wrapped = _z3Promise;
  return _z3Promise;
}

// --- Shared solver state & FIFO mutex ------------------------------------
//
// One persistent Solver, a declaration tracker, and a
// satisfiability LRU cache keyed by (sorted declarations +
// assertion text). All accesses to `_sharedSolver` are serialized
// through `_withSolverLock` so concurrent `analyze()` calls never
// interleave `push()`/`fromString()`/`check()`/`pop()`.
let _sharedSolver = null;
let _sharedSolverUses = 0;
const _declaredSorts = new Map();   // symName → 'Int' | 'String' | 'Bool'
let _solverQueue = Promise.resolve();

// Isolate heavy string/regex ops (`str.replace_all`, `str.replace`, `str.in_re`)
// onto a fresh Solver released immediately via `.release()`, and recycle
// `_sharedSolver` periodically so long Node/browser sessions stay rock-solid.
const Z3_ISOLATED_OP_RE = /\((?:str\.replace_all|str\.replace|str\.in_re) /;
const SHARED_SOLVER_RECYCLE_USES = 64;
const SHARED_SOLVER_RECYCLE_DECLS = 128;

async function _withSolverLock(fn) {
  const prev = _solverQueue;
  let release;
  _solverQueue = new Promise((resolve) => { release = resolve; });
  await prev;
  try {
    return await fn();
  } finally {
    release();
  }
}

function _invalidateSharedSolver() {
  if (_sharedSolver && typeof _sharedSolver.release === 'function') {
    _sharedSolver.release();
  }
  _sharedSolver = null;
  _sharedSolverUses = 0;
  _declaredSorts.clear();
}

const SAT_CACHE_LIMIT = 10000;
const _satCache = new Map();        // (declKey + '\n' + assertText) → 'sat' | 'unsat'

function _satCacheGet(key) {
  if (!_satCache.has(key)) return undefined;
  const v = _satCache.get(key);
  _satCache.delete(key);
  _satCache.set(key, v);
  return v;
}

function _satCachePut(key, verdict) {
  _satCache.set(key, verdict);
  if (_satCache.size > SAT_CACHE_LIMIT) {
    const oldest = _satCache.keys().next().value;
    if (oldest !== undefined) _satCache.delete(oldest);
  }
}

// resetCache() — hard reset of the per-process solver cache and
// shared Solver instance. Safe to call at any time.
function resetCache() {
  _satCache.clear();
  _invalidateSharedSolver();
}

// resetZ3Instance() — tear down the cached Z3 WASM/runtime handle so
// a subsequent check re-initialises a clean instance (used by the
// browser watchdog to recover instead of permanently locking out).
function resetZ3Instance() {
  _z3 = null;
  _z3Promise = null;
  _invalidateSharedSolver();
}
if (typeof globalThis !== 'undefined') {
  globalThis.__jsanalyzeResetZ3 = resetZ3Instance;
}

function _buildDeclSignature(formula) {
  if (!formula || !formula.sorts) return '';
  const names = Object.keys(formula.sorts).sort();
  let sig = '';
  for (let i = 0; i < names.length; i++) {
    const name = names[i];
    if (name === '__conflict') continue;
    sig += name + ':' + (formula.sorts[name] || 'Int') + ';';
  }
  return sig;
}

// Emit declare-const lines for every sort in `formula.sorts`
// that isn't already installed on the shared solver. Returns null
// if any sym has a conflicting prior sort (caller resets solver).
function computePendingDecls(formula) {
  if (!formula || !formula.sorts) return '';
  let pending = '';
  for (const name in formula.sorts) {
    if (name === '__conflict') continue;
    const sort = formula.sorts[name] || 'Int';
    const prev = _declaredSorts.get(name);
    if (prev === sort) continue;
    if (prev && prev !== sort) return null;  // sort conflict: reset solver
    pending += '(declare-const ' + SMT._internals.quoteName(name) + ' ' + sort + ')\n';
  }
  return pending;
}

function _recordDecls(formula) {
  if (!formula || !formula.sorts) return;
  for (const name in formula.sorts) {
    if (name === '__conflict') continue;
    const sort = formula.sorts[name] || 'Int';
    _declaredSorts.set(name, sort);
  }
}

const JS_UNARY_STR_OPS = [
  'js.atob',
  'js.decodeURIComponent',
  'js.decodeURI',
  'js.encodeURIComponent',
  'js.encodeURI',
  'js.jsonStringifyInner',
  'js.trim',
  'js.trimStart',
  'js.trimEnd',
  'js.toLowerCase',
  'js.toUpperCase',
  'js.urlProtocol',
  'js.urlOrigin',
  'js.urlHostname',
  'js.urlHost',
];
const JS_UNARY_STR_PREAMBLE = JS_UNARY_STR_OPS
  .map(op => '(declare-fun ' + op + ' (String) String)\n')
  .join('');
const JS_CUSTOM_OP_RE = /\(js\.(?:atob|decodeURIComponent|decodeURI|encodeURIComponent|encodeURI|jsonStringifyInner|trim|trimStart|trimEnd|toLowerCase|toUpperCase|urlProtocol|urlOrigin|urlHostname|urlHost) /;

function _createSharedSolver(z3) {
  const s = new z3.Solver();
  s.fromString(JS_UNARY_STR_PREAMBLE);
  return s;
}

function _resetSharedSolver(z3) {
  if (_sharedSolver && typeof _sharedSolver.release === 'function') {
    _sharedSolver.release();
  }
  _sharedSolver = _createSharedSolver(z3);
  _sharedSolverUses = 0;
  _declaredSorts.clear();
}

// Install missing declarations and per-check timeout on
// `_sharedSolver`. Must be called inside `_withSolverLock`.
function _prepareSharedSolver(z3, formula, timeoutMs, forceReset) {
  if (!_sharedSolver || forceReset ||
      _sharedSolverUses >= SHARED_SOLVER_RECYCLE_USES ||
      _declaredSorts.size >= SHARED_SOLVER_RECYCLE_DECLS) {
    _resetSharedSolver(z3);
  }
  let pending = computePendingDecls(formula);
  if (pending === null) {
    _resetSharedSolver(z3);
    pending = computePendingDecls(formula);
  }
  if (pending) {
    _sharedSolver.fromString(pending);
    _recordDecls(formula);
  }
  const effectiveTimeout = (typeof timeoutMs === 'number' && timeoutMs > 0)
    ? Math.floor(timeoutMs)
    : 0;
  _sharedSolver.set('timeout', effectiveTimeout);
  if (typeof globalThis !== 'undefined') {
    globalThis.__jsanalyzeZ3TimeoutMs = effectiveTimeout;
  }
}

// --- checkPathSat ---------------------------------------------------------
//
// Ask Z3 whether `formula` is satisfiable. Returns:
//
//   'sat'     — a model exists; the path is feasible
//   'unsat'   — no model; the path is statically dead
//   'unknown' — timeout, sort conflict, or unhandled fragment
//
// Callers treat 'unsat' as a refutation and 'sat'/'unknown'
// as "keep the edge/flow". Soundness is one-sided.
async function checkPathSat(formula, timeoutMs) {
  if (!formula) return 'sat';                    // null = top, trivially SAT
  if (formula.incompatible || (formula.sorts && formula.sorts.__conflict)) {
    return 'unknown';
  }

  const asserted = formula.isBool
    ? formula.expr
    : SMT._internals.toBool(formula);

  // Fully concrete boolean constants resolve without Z3.
  if (asserted === 'true') return 'sat';
  if (asserted === 'false') return 'unsat';

  const assertText = '(assert ' + asserted + ')\n';
  const cacheKey = _buildDeclSignature(formula) + '\n' + assertText;
  const hit = _satCacheGet(cacheKey);
  if (hit !== undefined) return hit;

  // Formulas containing custom JS string/URL ops (`js.toLowerCase`, `js.trim`,
  // `js.urlProtocol`, `js.atob`, `js.decodeURIComponent`, `js.jsonStringifyInner`,
  // etc.) are lowered into a single sound over-approximating SMT formula with
  // universal range/WHATWG axioms and checked in ONE `check()` call (zero
  // `model()` allocations, 100% sound for UNSAT refutation).
  if (JS_CUSTOM_OP_RE.test(asserted)) {
    const lowered = _lowerCustomJsOpsForRefutation(asserted, formula.sorts || Object.create(null));
    const verdict = await _checkPathSatRaw(lowered.formula, lowered.assertText, timeoutMs);
    if (verdict === 'sat' || verdict === 'unsat') {
      _satCachePut(cacheKey, verdict);
    }
    return verdict;
  }

  const verdict = await _checkPathSatRaw(formula, assertText, timeoutMs);
  if (verdict === 'sat' || verdict === 'unsat') {
    _satCachePut(cacheKey, verdict);
  }
  return verdict;
}

async function _checkPathSatRaw(formula, assertText, timeoutMs) {
  const z3 = await _initZ3();
  const asserted = formula.isBool ? formula.expr : SMT._internals.toBool(formula);
  return _withSolverLock(async () => {
    const isolated = Z3_ISOLATED_OP_RE.test(asserted);
    let pushed = false;
    let completed = false;
    let result;
    try {
      _prepareSharedSolver(z3, formula, timeoutMs, isolated);
      if (!isolated) {
        _sharedSolver.push();
        pushed = true;
      }
      _sharedSolver.fromString(assertText);
      result = await _sharedSolver.check();
      _sharedSolverUses++;
      completed = true;
    } finally {
      if (!completed) {
        _invalidateSharedSolver();
      } else if (isolated) {
        _resetSharedSolver(z3);
      } else if (pushed && _sharedSolver) {
        _sharedSolver.pop();
      }
    }

    if (result === 'unsat') return 'unsat';
    if (result === 'sat') return 'sat';
    return 'unknown';
  });
}

// Extract all decoded double-quoted SMT string literals appearing in `expr`.
function _extractSmtStringLiterals(expr) {
  const lits = [];
  let i = 0;
  while (i < expr.length) {
    const ch = expr[i];
    if (ch === '|') {
      i++;
      while (i < expr.length && expr[i] !== '|') i++;
      if (i < expr.length) i++;
      continue;
    }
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
      const lit = SMT.parseSmtStringLit(expr.slice(start, i));
      if (lit !== null) lits.push(lit);
      continue;
    }
    i++;
  }
  return lits;
}

// Lower custom `js.*` operators into a single sound over-approximation with
// universal range & WHATWG URL axioms so `checkPathSat` refutes impossible
// branches (e.g. `s.toLowerCase() === "ADMIN"`, `s.trim().startsWith(" ")`,
// `encodeURIComponent(s) === "<x>"`, `u.startsWith("javascript:") && new URL(u).protocol === "https:"`)
// in a single model-free Z3 `check()` call without EVER falsely refuting SAT branches.
function _lowerCustomJsOpsForRefutation(expr, origSorts) {
  let cur = expr;
  const sorts = Object.assign(Object.create(null), origSorts);
  const axioms = [];

  // 1. Replace WHATWG URL ops with fresh symbols + exact lowercase prefix axioms.
  if (_hasUrlProtocolOp(cur)) {
    const rep = _replaceUrlOpsAst(cur, '__ru');
    cur = rep.expr;
    const hasPrefixConstraint =
      cur.indexOf('(str.prefixof ') !== -1 || cur.indexOf('(str.++ ') !== -1;
    for (let ei = 0; ei < rep.entries.length; ei++) {
      const e = rep.entries[ei];
      sorts[e.symName] = 'String';
      const symTok = '|' + e.symName + '|';
      // Only attach URL-scheme prefix implications when `cur` actually constrains
      // a string prefix/equality — otherwise contrapositive case-splitting across
      // 5 schemes against `(str.substr ...)` + `(str.contains ...)` causes Z3
      // timeouts on trivially SAT branches.
      const innerHasEq = cur.indexOf('(= ' + e.innerExpr + ' ') !== -1 ||
        cur.indexOf(' ' + e.innerExpr + ')') !== -1;
      if (!hasPrefixConstraint && !innerHasEq) continue;
      let innerTok = e.innerExpr;
      if (innerTok[0] === '(') {
        const aliasName = '__ruin_' + ei;
        sorts[aliasName] = 'String';
        innerTok = '|' + aliasName + '|';
        axioms.push('(= ' + innerTok + ' ' + e.innerExpr + ')');
      }
      if (e.kind === 'protocol') {
        axioms.push('(=> (str.prefixof "javascript:" ' + innerTok + ') (= ' + symTok + ' "javascript:"))');
        axioms.push('(=> (str.prefixof "data:" ' + innerTok + ') (= ' + symTok + ' "data:"))');
        axioms.push('(=> (str.prefixof "vbscript:" ' + innerTok + ') (= ' + symTok + ' "vbscript:"))');
        axioms.push('(=> (str.prefixof "https://" ' + innerTok + ') (= ' + symTok + ' "https:"))');
        axioms.push('(=> (str.prefixof "http://" ' + innerTok + ') (= ' + symTok + ' "http:"))');
      } else if (e.kind === 'origin') {
        axioms.push('(=> (str.prefixof "javascript:" ' + innerTok + ') (= ' + symTok + ' "null"))');
        axioms.push('(=> (str.prefixof "data:" ' + innerTok + ') (= ' + symTok + ' "null"))');
        axioms.push('(=> (str.prefixof "vbscript:" ' + innerTok + ') (= ' + symTok + ' "null"))');
        axioms.push('(=> (str.prefixof "https://" ' + innerTok + ') (str.prefixof "https://" ' + symTok + '))');
        axioms.push('(=> (str.prefixof "http://" ' + innerTok + ') (str.prefixof "http://" ' + symTok + '))');
      } else {
        axioms.push('(=> (and (str.prefixof "javascript:" ' + innerTok + ') (not (str.prefixof "javascript://" ' + innerTok + '))) (= ' + symTok + ' ""))');
        axioms.push('(=> (str.prefixof "data:" ' + innerTok + ') (= ' + symTok + ' ""))');
        axioms.push('(=> (and (str.prefixof "vbscript:" ' + innerTok + ') (not (str.prefixof "vbscript://" ' + innerTok + '))) (= ' + symTok + ' ""))');
      }
    }
  }

  // 2. Replace normalizers with fresh symbols + universal idempotency range axioms.
  if (_hasSymbolicNormalizer(cur)) {
    const rep = _replaceInnermostNormalizers(cur);
    cur = rep.expr;
    const lits = _extractSmtStringLiterals(cur);
    const upperChars = new Set();
    const lowerChars = new Set();
    const leadWs = new Set();
    const trailWs = new Set();
    for (const s of lits) {
      if (s.length > 0 && s.trimStart() !== s) leadWs.add(s[0]);
      if (s.length > 0 && s.trimEnd() !== s) trailWs.add(s[s.length - 1]);
      for (let i = 0; i < s.length; i++) {
        const c = s[i];
        if (c !== c.toLowerCase()) upperChars.add(c);
        if (c !== c.toUpperCase()) lowerChars.add(c);
      }
    }
    for (const e of rep.entries) {
      sorts[e.symName] = 'String';
      const symTok = '|' + e.symName + '|';
      if (e.op === 'toLowerCase') {
        for (const uc of upperChars) {
          axioms.push('(not (str.contains ' + symTok + ' ' + SMT.mkConst(uc).expr + '))');
        }
      } else if (e.op === 'toUpperCase') {
        for (const lc of lowerChars) {
          axioms.push('(not (str.contains ' + symTok + ' ' + SMT.mkConst(lc).expr + '))');
        }
      } else if (e.op === 'trim' || e.op === 'trimStart') {
        for (const ws of leadWs) {
          axioms.push('(not (str.prefixof ' + SMT.mkConst(ws).expr + ' ' + symTok + '))');
        }
      }
      if (e.op === 'trim' || e.op === 'trimEnd') {
        for (const ws of trailWs) {
          axioms.push('(not (str.suffixof ' + SMT.mkConst(ws).expr + ' ' + symTok + '))');
        }
      }
    }
  }

  // 3. Replace decoders/encoders with fresh symbols + sound output-charset axioms.
  if (_hasSymbolicDecoder(cur)) {
    const rep = _replaceOutermostDecoder(cur, 0);
    cur = rep.expr;
    const lits = _extractSmtStringLiterals(cur);
    for (const e of rep.entries) {
      sorts[e.symName] = 'String';
      const symTok = '|' + e.symName + '|';
      if (e.op === 'encodeURIComponent' || e.op === 'encodeURI') {
        const allowed = e.op === 'encodeURIComponent'
          ? /[A-Za-z0-9\-_.!~*'()%]/
          : /[A-Za-z0-9\-_.!~*'();/?:@&=+$,#%]/;
        const bad = new Set();
        for (const s of lits) {
          for (let i = 0; i < s.length; i++) {
            if (!allowed.test(s[i])) bad.add(s[i]);
          }
        }
        for (const b of bad) {
          axioms.push('(not (str.contains ' + symTok + ' ' + SMT.mkConst(b).expr + '))');
        }
      } else if (e.op === 'jsonStringifyInner') {
        const bad = new Set();
        for (const s of lits) {
          for (let i = 0; i < s.length; i++) {
            if (s.charCodeAt(i) < 0x20) bad.add(s[i]);
          }
        }
        for (const b of bad) {
          axioms.push('(not (str.contains ' + symTok + ' ' + SMT.mkConst(b).expr + '))');
        }
      }
    }
  }

  const finalExpr = axioms.length > 0 ? '(and ' + cur + ' ' + axioms.join(' ') + ')' : cur;
  const loweredFormula = { expr: finalExpr, sorts, isBool: true };
  return {
    formula: loweredFormula,
    assertText: '(assert ' + finalExpr + ')\n',
  };
}

// --- Custom JS-op exact SMT reduction layer (engine-owned) ----------------
//
// Shared by both `checkPathSat` (Layer 5 / post-pass refutation) and
// `getModelWithStatus` (PoC witness synthesis). Catch-free per no-caps.test.js.

function _hasUrlProtocolOp(expr) {
  return typeof expr === 'string' &&
    (expr.indexOf('(js.urlProtocol ') !== -1 ||
     expr.indexOf('(js.urlOrigin ') !== -1 ||
     expr.indexOf('(js.urlHostname ') !== -1 ||
     expr.indexOf('(js.urlHost ') !== -1);
}

const _NORMALIZER_TAGS = [
  { tag: '(js.trim ', op: 'trim' },
  { tag: '(js.trimStart ', op: 'trimStart' },
  { tag: '(js.trimEnd ', op: 'trimEnd' },
  { tag: '(js.toLowerCase ', op: 'toLowerCase' },
  { tag: '(js.toUpperCase ', op: 'toUpperCase' },
];

function _hasSymbolicNormalizer(expr) {
  if (typeof expr !== 'string') return false;
  for (let i = 0; i < _NORMALIZER_TAGS.length; i++) {
    if (expr.indexOf(_NORMALIZER_TAGS[i].tag) !== -1) return true;
  }
  return false;
}

const _DECODER_TAGS = [
  { tag: '(js.atob ', op: 'atob' },
  { tag: '(js.decodeURIComponent ', op: 'decodeURIComponent' },
  { tag: '(js.decodeURI ', op: 'decodeURI' },
  { tag: '(js.encodeURIComponent ', op: 'encodeURIComponent' },
  { tag: '(js.encodeURI ', op: 'encodeURI' },
  { tag: '(js.jsonStringifyInner ', op: 'jsonStringifyInner' },
];

function _hasSymbolicDecoder(expr) {
  if (typeof expr !== 'string') return false;
  for (let i = 0; i < _DECODER_TAGS.length; i++) {
    if (expr.indexOf(_DECODER_TAGS[i].tag) !== -1) return true;
  }
  return false;
}

function _applyJsNormalizer(op, str) {
  const s = typeof str === 'string' ? str : '';
  if (op === 'trim') return s.trim();
  if (op === 'trimStart') return s.trimStart();
  if (op === 'trimEnd') return s.trimEnd();
  if (op === 'toLowerCase') return s.toLowerCase();
  if (op === 'toUpperCase') return s.toUpperCase();
  return s;
}

const _URL_OP_SPEC = Object.freeze({
  'js.urlProtocol': { kind: 'protocol', suffix: 'proto_' },
  'js.urlOrigin':   { kind: 'origin',   suffix: 'orig_' },
  'js.urlHostname': { kind: 'hostname', suffix: 'hostn_' },
  'js.urlHost':     { kind: 'host',     suffix: 'host_' },
});

const _NORMALIZER_OP_MAP = Object.freeze({
  'js.trim': 'trim',
  'js.trimStart': 'trimStart',
  'js.trimEnd': 'trimEnd',
  'js.toLowerCase': 'toLowerCase',
  'js.toUpperCase': 'toUpperCase',
});

const _DECODER_OP_MAP = Object.freeze({
  'js.atob': 'atob',
  'js.decodeURIComponent': 'decodeURIComponent',
  'js.decodeURI': 'decodeURI',
  'js.encodeURIComponent': 'encodeURIComponent',
  'js.encodeURI': 'encodeURI',
  'js.jsonStringifyInner': 'jsonStringifyInner',
});

function _replaceUrlOpsAst(expr, prefixBase) {
  const root = SMT.parseSmtExpr(expr);
  if (!root) return { expr, entries: [] };
  const keyToSym = new Map();
  const entries = [];
  const pfx = prefixBase || '__u';
  const rewritten = SMT.rewriteSmtAst(root, (n) => {
    if (n && n.op && Object.prototype.hasOwnProperty.call(_URL_OP_SPEC, n.op) &&
        Array.isArray(n.args) && n.args.length === 1) {
      const spec = _URL_OP_SPEC[n.op];
      const innerExpr = SMT.serializeSmtAst(n.args[0]);
      const dedupKey = spec.kind + '\0' + innerExpr;
      let symName = keyToSym.get(dedupKey);
      if (!symName) {
        symName = pfx + spec.suffix + entries.length;
        keyToSym.set(dedupKey, symName);
        entries.push({ symName, kind: spec.kind, innerExpr });
      }
      return { sym: symName, piped: true };
    }
    return n;
  });
  return { expr: entries.length > 0 ? SMT.serializeSmtAst(rewritten) : expr, entries };
}

function _replaceInnermostNormalizers(expr) {
  const root = SMT.parseSmtExpr(expr);
  if (!root) return { expr, entries: [] };
  const keyToSym = new Map();
  const entries = [];
  const rewritten = SMT.rewriteSmtAst(root, (n) => {
    if (n && n.op && Object.prototype.hasOwnProperty.call(_NORMALIZER_OP_MAP, n.op) &&
        Array.isArray(n.args) && n.args.length === 1) {
      const op = _NORMALIZER_OP_MAP[n.op];
      const innerExpr = SMT.serializeSmtAst(n.args[0]);
      const dedupKey = op + '\0' + innerExpr;
      let symName = keyToSym.get(dedupKey);
      if (!symName) {
        symName = '__norm_' + entries.length;
        keyToSym.set(dedupKey, symName);
        entries.push({ symName, op, innerExpr });
      }
      return { sym: symName, piped: true };
    }
    return n;
  });
  return { expr: entries.length > 0 ? SMT.serializeSmtAst(rewritten) : expr, entries };
}

// Strictly iterative top-down AST pass replacing outermost `(js.<decoder> INNER)`
// calls without descending into their inner arguments.
function _replaceOutermostDecoder(expr, depth) {
  const root = SMT.parseSmtExpr(expr);
  if (!root) return { expr, entries: [] };
  const keyToSym = new Map();
  const entries = [];
  const stack = [{ node: root, idx: 0, args: null, changed: false }];
  let lastVal = null;
  while (stack.length > 0) {
    const f = stack[stack.length - 1];
    const n = f.node;
    if (n && n.op && Object.prototype.hasOwnProperty.call(_DECODER_OP_MAP, n.op) &&
        Array.isArray(n.args) && n.args.length === 1) {
      const op = _DECODER_OP_MAP[n.op];
      const innerExpr = SMT.serializeSmtAst(n.args[0]);
      const dedupKey = op + '\0' + innerExpr;
      let symName = keyToSym.get(dedupKey);
      if (!symName) {
        symName = '__dec_' + depth + '_' + entries.length;
        keyToSym.set(dedupKey, symName);
        entries.push({ symName, op, innerExpr });
      }
      stack.pop();
      lastVal = { sym: symName, piped: true };
      continue;
    }
    if (!n || !Array.isArray(n.args)) {
      stack.pop();
      lastVal = n;
      continue;
    }
    if (!f.args) f.args = new Array(n.args.length);
    if (f.idx > 0) {
      const prevIdx = f.idx - 1;
      f.args[prevIdx] = lastVal;
      if (lastVal !== n.args[prevIdx]) f.changed = true;
    }
    if (f.idx < n.args.length) {
      stack.push({ node: n.args[f.idx++], idx: 0, args: null, changed: false });
      continue;
    }
    stack.pop();
    lastVal = f.changed ? { op: n.op, args: f.args } : n;
  }
  return { expr: entries.length > 0 ? SMT.serializeSmtAst(lastVal) : expr, entries };
}

function _encodeDecoderCandidates(op, decoded) {
  if (typeof decoded !== 'string') return null;
  if (op === 'atob') {
    const b64 = SMT.encodeBase64Latin1(decoded);
    return b64 === null ? null : [b64];
  }
  if (op === 'decodeURIComponent' || op === 'decodeURI') {
    const encoded = SMT.encodePercentUtf8(decoded, op === 'decodeURI');
    if (encoded === null) return null;
    const candidates = [encoded];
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
    const raw = SMT.decodePercentUtf8(decoded, op === 'encodeURI');
    if (raw === null) return null;
    const roundTrip = SMT.encodePercentUtf8(raw, op === 'encodeURI');
    if (roundTrip !== decoded) return null;
    return [raw];
  }
  if (op === 'jsonStringifyInner') {
    const raw = SMT.decodeJsonStringInner(decoded);
    return raw === null ? null : [raw];
  }
  return null;
}

async function _solveWithUrlProtocolAxioms(formula, timeoutMs, opts) {
  const rep = _replaceUrlOpsAst(formula.expr, '__u');
  const cur = rep.expr;
  const entries = rep.entries;
  if (entries.length === 0) {
    return await _solveWithCustomJsOps(formula, timeoutMs, opts);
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
    const res = await _solveWithCustomJsOps({ expr: nextExpr, sorts, isBool: true }, timeoutMs, opts);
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
      if (!badChar && typeof URL === 'function' && typeof URL.canParse === 'function') {
        const candUrl = 'javascript://' + h + '/%0aalert(1)';
        let validHost = false;
        if (URL.canParse(candUrl)) {
          const parsed = new URL(candUrl);
          validHost = parsed.protocol === 'javascript:' &&
            (needNoColon ? parsed.hostname === h : parsed.host === h);
        }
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

function _rangeGuardForNormalizer(symTok, op, rv) {
  if ((op === 'trim' || op === 'trimStart') && rv.length > 0 && rv.trimStart() !== rv) {
    return '(not (str.prefixof ' + SMT.mkConst(rv[0]).expr + ' ' + symTok + '))';
  }
  if ((op === 'trim' || op === 'trimEnd') && rv.length > 0 && rv.trimEnd() !== rv) {
    return '(not (str.suffixof ' + SMT.mkConst(rv[rv.length - 1]).expr + ' ' + symTok + '))';
  }
  if (op === 'toLowerCase') {
    for (let ci = 0; ci < rv.length; ci++) {
      if (rv[ci] !== rv[ci].toLowerCase()) {
        return '(not (str.contains ' + symTok + ' ' + SMT.mkConst(rv[ci]).expr + '))';
      }
    }
  }
  if (op === 'toUpperCase') {
    for (let ci = 0; ci < rv.length; ci++) {
      if (rv[ci] !== rv[ci].toUpperCase()) {
        return '(not (str.contains ' + symTok + ' ' + SMT.mkConst(rv[ci]).expr + '))';
      }
    }
  }
  return null;
}

async function _solveWithStringNormalizers(formula, timeoutMs, opts) {
  const rep = _replaceInnermostNormalizers(formula.expr);
  if (rep.entries.length === 0) {
    return await _getModelRaw(formula, timeoutMs);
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
  const verifyConcreteModel = async (model, actualBySym) => {
    let verifyExpr = rep.expr;
    for (const e of rep.entries) {
      verifyExpr = verifyExpr.split('|' + e.symName + '|').join(SMT.mkConst(actualBySym[e.symName]).expr);
    }
    const pinEqs = [];
    for (const s of Object.keys(origSorts)) {
      if (!Object.prototype.hasOwnProperty.call(model, s)) continue;
      const symTok = SMT.mkSym(s, origSorts[s]).expr;
      pinEqs.push('(= ' + symTok + ' ' + SMT.mkConst(model[s]).expr + ')');
    }
    const fullVerifyExpr = pinEqs.length > 0
      ? '(and ' + verifyExpr + ' ' + pinEqs.join(' ') + ')'
      : verifyExpr;
    const verifyRes = await _solveWithCustomJsOps({ expr: fullVerifyExpr, sorts: origSorts, isBool: true }, timeoutMs, opts);
    return !!(verifyRes && verifyRes.status === 'sat' && verifyRes.model);
  };

  // Optimistic fixed-point CEGAR (`|__norm_k| = INNER_k`) + sound range axioms
  // in `cegarGuards`. Fast SAT synthesis with exact JS verification.
  const cegarGuards = [];
  const seenCegar = new Set();
  for (let round = 0; round < 4; round++) {
    const allGuards = eqGuards.concat(cegarGuards);
    const roundExpr = '(and ' + rep.expr + ' ' + allGuards.join(' ') + ')';
    const res = await _solveWithCustomJsOps({ expr: roundExpr, sorts: baseSorts, isBool: true }, timeoutMs, opts);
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
      const actual = _applyJsNormalizer(e.op, rawVal);
      actualBySym[e.symName] = actual;
      if (actual !== res.model[e.symName]) {
        mismatched.push({ entry: e, rawVal, actual });
      }
    }
    if (mismatched.length === 0) {
      return { status: 'sat', model: stripNorms(res.model) };
    }
    if (await verifyConcreteModel(res.model, actualBySym)) {
      return { status: 'sat', model: stripNorms(res.model) };
    }

    let addedGuard = false;
    for (const m of mismatched) {
      const g = _rangeGuardForNormalizer('|' + m.entry.symName + '|', m.entry.op, m.rawVal);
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

async function _solveWithDecoderReduction(formula, timeoutMs, depth, opts) {
  if (!formula || typeof formula.expr !== 'string' ||
      depth > BOUNDS.WITNESS_DECODER_NESTING_LIMIT || !_hasSymbolicDecoder(formula.expr)) {
    return await _getModelRaw(formula, timeoutMs);
  }
  const rep = _replaceOutermostDecoder(formula.expr, depth);
  if (rep.entries.length === 0) {
    return await _getModelRaw(formula, timeoutMs);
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
  let step1Res = await _getModelRaw(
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
    if (_encodeDecoderCandidates(e.op, decoded) === null) {
      needAsciiRetry = true;
      break;
    }
  }
  if (needAsciiRetry) {
    const step1AsciiExpr = '(and ' + rep.expr + ' ' + asciiGuards.join(' ') + ')';
    step1Res = await _getModelRaw(
      { expr: step1AsciiExpr, sorts: step1Sorts, isBool: true },
      timeoutMs
    );
    if (!step1Res || step1Res.status !== 'sat' || !step1Res.model) {
      if (opts && opts.soundRefutationOnly && step1Res && step1Res.status === 'unsat') {
        return { status: 'unknown', model: null };
      }
      return step1Res;
    }
  }

  let concreteExpr = rep.expr;
  const entrySpecs = [];
  for (const e of rep.entries) {
    const decoded = typeof step1Res.model[e.symName] === 'string'
      ? step1Res.model[e.symName]
      : '';
    const candidates = _encodeDecoderCandidates(e.op, decoded);
    if (!candidates || candidates.length === 0) {
      return { status: 'unknown', model: null };
    }
    const decodedLit = SMT.mkConst(decoded).expr;
    concreteExpr = concreteExpr.split('|' + e.symName + '|').join(decodedLit);
    entrySpecs.push({ entry: e, candidates });
  }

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
    const step2Res = await _solveWithDecoderReduction(
      { expr: step2Expr, sorts: formula.sorts || Object.create(null), isBool: true },
      timeoutMs, depth + 1, opts
    );
    if (step2Res && step2Res.status === 'sat' && step2Res.model) {
      const cleanModel = Object.create(null);
      for (const k of Object.keys(step2Res.model)) {
        if (k.startsWith('__dec_')) continue;
        cleanModel[k] = step2Res.model[k];
      }
      return { status: 'sat', model: cleanModel };
    }
    if (step2Res) lastRes = step2Res;
  }
  if (opts && opts.soundRefutationOnly && lastRes && lastRes.status === 'unsat') {
    return { status: 'unknown', model: null };
  }
  return lastRes;
}

async function _solveWithCustomJsOps(formula, timeoutMs, opts) {
  if (!formula || typeof formula.expr !== 'string') {
    return await _getModelRaw(formula, timeoutMs);
  }
  if (_hasUrlProtocolOp(formula.expr)) {
    return await _solveWithUrlProtocolAxioms(formula, timeoutMs, opts);
  }
  if (_hasSymbolicNormalizer(formula.expr)) {
    return await _solveWithStringNormalizers(formula, timeoutMs, opts);
  }
  if (_hasSymbolicDecoder(formula.expr)) {
    return await _solveWithDecoderReduction(formula, timeoutMs, 0, opts);
  }
  return await _getModelRaw(formula, timeoutMs);
}

// --- getModelWithStatus / getModel ----------------------------------------
//
// Ask Z3 to produce a satisfying assignment for `formula`.
// `getModelWithStatus` returns:
//   { status: 'sat',          model: { [symName]: primitive } }
//   { status: 'unsat',        model: null }
//   { status: 'unknown',      model: null }
//   { status: 'incompatible', model: null }
// so consumers never misreport solver timeouts or sort-incompatible
// formulas as provably infeasible (`unsat`).
async function getModelWithStatus(formula, timeoutMs) {
  if (!formula) return { status: 'sat', model: Object.create(null) };
  if (formula.incompatible || (formula.sorts && formula.sorts.__conflict)) {
    return { status: 'incompatible', model: null };
  }

  const asserted = formula.isBool
    ? formula.expr
    : SMT._internals.toBool(formula);
  if (asserted === 'true') return { status: 'sat', model: Object.create(null) };
  if (asserted === 'false') return { status: 'unsat', model: null };
  if (JS_CUSTOM_OP_RE.test(asserted)) {
    return await _solveWithCustomJsOps(
      { expr: asserted, sorts: formula.sorts || Object.create(null), isBool: true },
      timeoutMs, null
    );
  }
  return await _getModelRaw(formula, timeoutMs);
}

async function _getModelRaw(formula, timeoutMs) {
  if (!formula) return { status: 'sat', model: Object.create(null) };
  if (formula.incompatible || (formula.sorts && formula.sorts.__conflict)) {
    return { status: 'incompatible', model: null };
  }
  const asserted = formula.isBool
    ? formula.expr
    : SMT._internals.toBool(formula);
  if (asserted === 'true') return { status: 'sat', model: Object.create(null) };
  if (asserted === 'false') return { status: 'unsat', model: null };
  if (JS_CUSTOM_OP_RE.test(asserted)) {
    return { status: 'unknown', model: null };
  }

  const assertText = '(assert ' + asserted + ')\n';
  const z3 = await _initZ3();

  // Map Z3's unpiped encoded symbol names back to the original
  // keys in `formula.sorts`.
  const encodedToOrig = Object.create(null);
  if (formula.sorts) {
    for (const origName in formula.sorts) {
      if (origName === '__conflict') continue;
      const q = SMT._internals.quoteName(origName);
      encodedToOrig[q.slice(1, -1)] = origName;
      encodedToOrig[origName] = origName;
    }
  }

  return _withSolverLock(async () => {
    const isolated = Z3_ISOLATED_OP_RE.test(asserted);
    let pushed = false;
    let completed = false;
    let status = 'unknown';
    let out = null;
    try {
      _prepareSharedSolver(z3, formula, timeoutMs, isolated);
      if (!isolated) {
        _sharedSolver.push();
        pushed = true;
      }
      _sharedSolver.fromString(assertText);
      const verdict = await _sharedSolver.check();
      _sharedSolverUses++;
      if (verdict === 'sat') {
        status = 'sat';
        const model = _sharedSolver.model();
        try {
          out = Object.create(null);
          for (const decl of model) {
            const rawName = String(typeof decl.name === 'function' ? decl.name() : decl.name);
            const origName = encodedToOrig[rawName] || SMT._internals.unquoteName(rawName);
            if (!formula.sorts || !(origName in formula.sorts) || origName === '__conflict') continue;
            const ast = model.eval(decl.call(), true);
            out[origName] = astToJs(ast, formula.sorts[origName]);
          }
        } finally {
          if (model && typeof model.release === 'function') {
            model.release();
          }
        }
      } else if (verdict === 'unsat') {
        status = 'unsat';
      } else {
        status = 'unknown';
      }
      completed = true;
    } finally {
      if (!completed) {
        _invalidateSharedSolver();
      } else if (isolated) {
        _resetSharedSolver(z3);
      } else if (pushed && _sharedSolver) {
        _sharedSolver.pop();
      }
    }
    return { status, model: out };
  });
}

async function getModel(formula, timeoutMs) {
  const res = await getModelWithStatus(formula, timeoutMs);
  return res.status === 'sat' ? res.model : null;
}

// Decode SMT-LIB v2.6 `\u{hex}` escapes emitted by Z3's String
// AST printer into JS UTF-16 code units / code points.
function decodeZ3StringEscapes(s) {
  return s.replace(/\\u\{([0-9a-fA-F]{1,6})\}/g, (_, hex) => {
    const cp = parseInt(hex, 16);
    if (cp <= 0xffff) return String.fromCharCode(cp);
    return String.fromCodePoint(cp);
  });
}

// astToJs — decode a Z3 model AST into a JS primitive.
function astToJs(ast, sort) {
  if (ast == null) return undefined;
  const hasAsString = typeof ast.asString === 'function';
  if (sort === 'String') {
    // On real z3-solver 5.x `SeqImpl` objects (`typeof ast.ast === 'number'`),
    // `asString()` throws `Not a string value` if the evaluated AST is not a
    // concrete string literal (e.g. an uninterpreted/symbolic term). Check the
    // SMT-LIB printer first so we stay 100% catch-free.
    if (hasAsString && typeof ast.ast === 'number') {
      const printed = String(ast);
      if (printed.length >= 2 && printed[0] === '"' && printed[printed.length - 1] === '"') {
        return decodeZ3StringEscapes(ast.asString());
      }
      return '';
    }
    const raw = hasAsString ? ast.asString() : String(ast);
    if (raw == null) return undefined;
    let str = raw;
    if (!hasAsString && str.length >= 2 && str[0] === '"' && str[str.length - 1] === '"') {
      str = str.slice(1, -1).replace(/""/g, '"');
    }
    return decodeZ3StringEscapes(str);
  }
  const raw = (hasAsString && typeof ast.ast !== 'number') ? ast.asString() : String(ast);
  if (raw == null) return undefined;
  if (sort === 'Bool') {
    return raw === 'true';
  }
  // Int / Real: handle `(- N)`, `a/b`, `-a/b`, `(/ a b)`, `(- (/ a b))`.
  const negRat = raw.match(/^\(- \(\/ (\d+(?:\.\d+)?) (\d+(?:\.\d+)?)\)\)$/);
  if (negRat) return -(Number(negRat[1]) / Number(negRat[2]));
  const posRat = raw.match(/^\(\/ (\d+(?:\.\d+)?) (\d+(?:\.\d+)?)\)$/);
  if (posRat) return Number(posRat[1]) / Number(posRat[2]);
  const slashRat = raw.match(/^(-?\d+(?:\.\d+)?)\/(\d+(?:\.\d+)?)$/);
  if (slashRat) return Number(slashRat[1]) / Number(slashRat[2]);
  const negNum = raw.match(/^\(- (\d+(?:\.\d+)?)\)$/);
  if (negNum) return -Number(negNum[1]);
  const n = Number(raw);
  return Number.isNaN(n) ? raw : n;
}

// --- refuteTrace ----------------------------------------------------------
//
// Post-pass refutation over a completed trace. For each flow
// whose pathFormula is non-null, ask checkPathSat; drop flows
// with 'unsat' verdicts into `trace.refutedFlows`. Raises an
// `unsolvable-math` assumption when Z3 returns 'unknown' and an
// AssumptionTracker is supplied.
async function refuteTrace(trace, timeoutMs, assumptions) {
  if (!trace || !trace.taintFlows || trace.taintFlows.length === 0) {
    return trace;
  }
  const kept = [];
  const refuted = trace.refutedFlows ? trace.refutedFlows.slice() : [];
  for (const flow of trace.taintFlows) {
    const f = flow.pathFormula;
    if (!f) {
      kept.push(flow);
      continue;
    }
    const verdict = await checkPathSat(f, timeoutMs);
    if (verdict === 'unsat') {
      refuted.push(flow);
    } else {
      if (verdict === 'unknown' && assumptions) {
        const loc = (flow.sink && flow.sink.location) ||
          { file: '<solver>', line: 0, col: 0, pos: 0 };
        assumptions.raise(
          REASONS.UNSOLVABLE_MATH,
          f.incompatible
            ? 'SMT formula incompatible with solver sorts — kept flow conservatively'
            : 'Z3 returned unknown/timeout on path feasibility — kept flow conservatively',
          loc
        );
      }
      kept.push(flow);
    }
  }
  trace.taintFlows = kept;
  if (refuted.length > 0) trace.refutedFlows = refuted;
  return trace;
}

// --- Engine-owned witness solver (browser invariants & virtual decoders) --
//
// Moves all knowledge of engine-internal source metadata (`Location.hash_1`,
// `__json_*`, `__split_*`, `__re_*`) into the engine so consumers never encode
// internal symbol conventions or re-implement virtual-decoder solving.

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

function addVirtualSourceGuards(formula, symbolTable) {
  const splitGuards = addSplitDelimiterGuards(formula, symbolTable);
  const regexGuards = addRegexCaptureGuards(formula, symbolTable);
  if (splitGuards && regexGuards) return SMT.mkAnd(splitGuards, regexGuards);
  return splitGuards || regexGuards || null;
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

const _CANONICAL_ARRAY_IDX_RE = /^(?:0|[1-9]\d*)$/;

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
  const stack = [{ node: root, keys: null, idx: 0, allIdx: true, maxIdx: -1, vals: null }];
  let lastVal = undefined;
  while (stack.length > 0) {
    const f = stack[stack.length - 1];
    const n = f.node;
    if (n.children.size === 0) {
      stack.pop();
      lastVal = n.value;
      continue;
    }
    if (!f.keys) {
      f.keys = Array.from(n.children.keys());
      f.vals = new Array(f.keys.length);
      for (let i = 0; i < f.keys.length; i++) {
        const k = f.keys[i];
        if (!_CANONICAL_ARRAY_IDX_RE.test(k)) { f.allIdx = false; break; }
        const num = Number(k);
        if (!Number.isSafeInteger(num) || num > 32) { f.allIdx = false; break; }
        if (num > f.maxIdx) f.maxIdx = num;
      }
    }
    if (f.idx > 0) {
      f.vals[f.idx - 1] = lastVal;
    }
    if (f.idx < f.keys.length) {
      const child = n.children.get(f.keys[f.idx++]);
      stack.push({ node: child, keys: null, idx: 0, allIdx: true, maxIdx: -1, vals: null });
      continue;
    }
    stack.pop();
    if (f.allIdx && f.maxIdx >= 0) {
      const arr = new Array(f.maxIdx + 1).fill(null);
      for (let i = 0; i < f.keys.length; i++) arr[Number(f.keys[i])] = f.vals[i];
      lastVal = arr;
    } else {
      const obj = {};
      for (let i = 0; i < f.keys.length; i++) obj[f.keys[i]] = f.vals[i];
      lastVal = obj;
    }
  }
  return lastVal;
}

async function solveWithBrowserInvariants(candFormula, symbolTable, timeoutMs) {
  const inv = buildBrowserSourceInvariants(candFormula, symbolTable);
  if (inv) {
    let simpFormula = candFormula;
    const sl1Syms = [];
    const candRoot = SMT.astOf(candFormula);
    if (candRoot && symbolTable && candFormula.sorts) {
      const sliceBySym = new Map();
      for (const symName of Object.keys(candFormula.sorts)) {
        if (candFormula.sorts[symName] !== 'String') continue;
        const meta = symbolTable[symName];
        if (!meta) continue;
        let pfx = null;
        if (meta.prop === 'hash' && meta.delivery === 'location-fragment') pfx = '#';
        else if (meta.prop === 'search' && meta.delivery === 'location-search' && !meta.queryParam) pfx = '?';
        else if (meta.prop === 'pathname' && meta.delivery === 'location-pathname') pfx = '/';
        if (!pfx) continue;
        const encSym = SMT._internals.quoteName(symName).slice(1, -1);
        sliceBySym.set(encSym, { symName, pfx, tailSym: null });
      }
      if (sliceBySym.size > 0) {
        let sorts = null;
        const extraEqs = [];
        const rewritten = SMT.rewriteSmtAst(candRoot, (n) => {
          if (n && n.op === 'str.substr' && Array.isArray(n.args) && n.args.length === 3 &&
              n.args[0] && n.args[0].sym !== undefined &&
              n.args[1] && n.args[1].int === 1 &&
              n.args[2] && n.args[2].op === '-' && Array.isArray(n.args[2].args) && n.args[2].args.length === 2 &&
              n.args[2].args[1] && n.args[2].args[1].int === 1 &&
              n.args[2].args[0] && n.args[2].args[0].op === 'str.len' &&
              Array.isArray(n.args[2].args[0].args) && n.args[2].args[0].args.length === 1 &&
              n.args[2].args[0].args[0] && n.args[2].args[0].args[0].sym === n.args[0].sym) {
            const spec = sliceBySym.get(n.args[0].sym);
            if (spec) {
              if (!spec.tailSym) {
                spec.tailSym = '__sl1_' + sl1Syms.length;
                sl1Syms.push(spec.tailSym);
                if (!sorts) sorts = Object.assign(Object.create(null), candFormula.sorts);
                sorts[spec.tailSym] = 'String';
                const qSym = SMT._internals.quoteName(spec.symName);
                extraEqs.push('(= ' + qSym + ' (str.++ ' + SMT.mkConst(spec.pfx).expr + ' |' + spec.tailSym + '|))');
              }
              return { sym: spec.tailSym, piped: true };
            }
          }
          return n;
        });
        if (extraEqs.length > 0) {
          simpFormula = {
            expr: '(and ' + SMT.serializeSmtAst(rewritten) + ' ' + extraEqs.join(' ') + ')',
            sorts,
            isBool: true,
          };
        }
      }
    }
    const preferred = sl1Syms.length > 0 ? simpFormula : SMT.mkAnd(candFormula, inv);
    if (preferred && !preferred.incompatible) {
      const prefRes = await getModelWithStatus(preferred, timeoutMs);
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
          const stRes = await getModelWithStatus(strongFormula, timeoutMs);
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
  return await getModelWithStatus(candFormula, timeoutMs);
}

async function resolveVirtualDecoderRoots(witness, solveFormula, symbolTable, timeoutMs, depth) {
  depth = depth || 0;
  if (!witness || !symbolTable || depth > BOUNDS.WITNESS_DECODER_NESTING_LIMIT) return null;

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
      if (!jsonGroups[anc.root]) jsonGroups[anc.root] = { meta: rMeta, entries: [] };
      jsonGroups[anc.root].entries.push({ path: anc.path, value: witness[sym] });
    } else if (rMeta.splitRoot && rMeta.splitSourceExpr) {
      virtualSyms.add(sym);
      symToVirtualRoot[sym] = anc.root;
      if (!splitGroups[anc.root]) splitGroups[anc.root] = { meta: rMeta, parts: Object.create(null), maxIdx: -1 };
      const meta = symbolTable[sym];
      const idx = (meta && typeof meta.splitIndex === 'number') ? meta.splitIndex : Number(anc.path[0]);
      if (Number.isInteger(idx) && idx >= 0) {
        splitGroups[anc.root].parts[idx] = String(witness[sym]);
        if (idx > splitGroups[anc.root].maxIdx) splitGroups[anc.root].maxIdx = idx;
      }
    } else if (rMeta.regexRoot && rMeta.reSourceExpr) {
      virtualSyms.add(sym);
      symToVirtualRoot[sym] = anc.root;
      if (!regexGroups[anc.root]) regexGroups[anc.root] = { meta: rMeta, caps: Object.create(null) };
      const meta = symbolTable[sym];
      const idx = (meta && typeof meta.reGroupIndex === 'number') ? meta.reGroupIndex : Number(anc.path[0]);
      if (Number.isInteger(idx) && idx >= 1) {
        regexGroups[anc.root].caps[idx] = String(witness[sym]);
      }
    }
  }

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
    for (const r of allJsonRoots) { jsonRoots.push(r); activeRootSet.add(r); }
    for (const r of allSplitRoots) { splitRoots.push(r); activeRootSet.add(r); }
    for (const r of allRegexRoots) { regexRoots.push(r); activeRootSet.add(r); }
  }

  const activeVirtualSyms = new Set();
  for (const sym of virtualSyms) {
    const vr = symToVirtualRoot[sym];
    if (vr && activeRootSet.has(vr)) activeVirtualSyms.add(sym);
  }

  const sorts = Object.assign(Object.create(null), (solveFormula && solveFormula.sorts) || Object.create(null));
  const substMap = new Map();
  for (const sym of activeVirtualSyms) {
    const sort = sorts[sym] || 'String';
    delete sorts[sym];
    const encSym = SMT._internals.quoteName(sym).slice(1, -1);
    const rawVal = Object.prototype.hasOwnProperty.call(witness, sym)
      ? witness[sym]
      : (sort === 'Int' ? 0 : (sort === 'Bool' ? false : ''));
    const constAst = SMT.astOf(SMT.mkConst(rawVal));
    substMap.set(encSym, constAst);
    substMap.set(sym, constAst);
  }
  const solveRoot = SMT.astOf(solveFormula);
  const expr = solveRoot
    ? SMT.serializeSmtAst(SMT.rewriteSmtAst(solveRoot, (n) => {
        if (n && n.sym !== undefined && substMap.has(n.sym)) return substMap.get(n.sym);
        return n;
      }))
    : 'true';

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
    const cleanFlags = String(g.meta.reFlags || '').replace(/[gy]/g, '');
    if (typeof g.meta.rePattern !== 'string' || !/^[dimsuv]*$/.test(cleanFlags)) {
      return { status: 'unknown', model: null };
    }
    // The program's regex is only run natively when the engine's regex
    // front end proves it free of super-linear backtracking.
    const reParsed = RX.parseRegex(g.meta.rePattern, cleanFlags);
    if (!reParsed.ok || !RX.executionProfile(reParsed).safe) {
      return { status: 'unknown', model: null };
    }
    const reProfile = RX.executionProfile(reParsed);
    const jsRe = new RegExp(g.meta.rePattern, cleanFlags);
    const checkMatch = (str) => {
      if (RX.estimatedSteps(reProfile, str.length) > RX.NATIVE_REGEX_STEP_BUDGET) return false;
      const m = jsRe.exec(str);
      if (!m) return false;
      for (const k of Object.keys(g.caps)) {
        if (m[Number(k)] !== g.caps[k]) return false;
      }
      return true;
    };
    if (!checkMatch(encoded)) return { status: 'unknown', model: null };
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
  let step2 = await solveWithBrowserInvariants(nextFormula, symbolTable, timeoutMs);
  if ((!step2 || step2.status !== 'sat' || !step2.model) && hasRelaxed) {
    const relaxedFormula = { expr: '(and ' + expr + ' ' + relaxedEqs.join(' ') + ')', sorts, isBool: true };
    const r2 = await solveWithBrowserInvariants(relaxedFormula, symbolTable, timeoutMs);
    if (r2 && r2.status === 'sat' && r2.model) {
      let allMatch = true;
      for (const rv of regexVerifiers) {
        const concreteSrc = SMT.evalSmtString(rv.sourceExpr, r2.model);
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

  const nested = await resolveVirtualDecoderRoots(merged, nextFormula, symbolTable, timeoutMs, depth + 1);
  if (nested) return nested;
  return { status: 'sat', model: merged };
}

// High-level engine witness solver: conjoins virtual source guards (split /
// regex capture invariants), solves with browser prefix invariants + slice(1)
// strengthening, and resolves any virtual decoder roots back to concrete
// input source witnesses.
async function solveWitness(formula, symbolTable, options) {
  const opts = options || {};
  const timeoutMs = opts.timeoutMs != null ? opts.timeoutMs : 5000;
  if (!formula) return { status: 'sat', model: Object.create(null) };
  const virtualGuards = addVirtualSourceGuards(formula, symbolTable);
  const fullFormula = virtualGuards ? SMT.mkAnd(formula, virtualGuards) : formula;
  if (!fullFormula || fullFormula.incompatible) {
    return { status: 'incompatible', model: null };
  }
  let res = await solveWithBrowserInvariants(fullFormula, symbolTable, timeoutMs);
  if (res && res.status === 'sat' && res.model && symbolTable) {
    const resolved = await resolveVirtualDecoderRoots(res.model, fullFormula, symbolTable, timeoutMs, 0);
    if (resolved) res = resolved;
  }
  return res;
}

module.exports = {
  _initZ3,
  checkPathSat,
  getModel,
  getModelWithStatus,
  solveWithBrowserInvariants,
  resolveVirtualDecoderRoots,
  solveWitness,
  addSplitDelimiterGuards,
  addRegexCaptureGuards,
  addVirtualSourceGuards,
  buildBrowserSourceInvariants,
  buildChildToParentMap,
  walkSymbolAncestry,
  materializeNestedTree,
  refuteTrace,
  resetCache,
  resetZ3Instance,
  _internals: { astToJs, decodeZ3StringEscapes },
};
