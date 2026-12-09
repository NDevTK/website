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

// Z3 4.16's incremental `seq` theory can leave dangling enodes after `pop()`
// on `str.replace_all` / `str.in_re` / `str.replace` assertions, eventually
// triggering `smt::context::propagate_bool_var_enode` WASM OOB memory faults.
// Run those queries on a fresh one-shot Solver and recycle `_sharedSolver`
// periodically so long Node/browser sessions stay rock-solid.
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
    const URL_TAGS = [
      { tag: '(js.urlProtocol ', kind: 'protocol', prefix: '__ruproto_' },
      { tag: '(js.urlOrigin ',   kind: 'origin',   prefix: '__ruorig_' },
      { tag: '(js.urlHostname ', kind: 'hostname', prefix: '__ruhostn_' },
      { tag: '(js.urlHost ',     kind: 'host',     prefix: '__ruhost_' },
    ];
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
          for (let ti = 0; ti < URL_TAGS.length; ti++) {
            if (cur.startsWith(URL_TAGS[ti].tag, i)) {
              hit = { idx: i, spec: URL_TAGS[ti] };
              break;
            }
          }
        }
        i++;
      }
      if (!hit) break;
      const arg = SMT.readSmtSexp(cur, hit.idx + hit.spec.tag.length);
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
    for (const e of entries) {
      sorts[e.symName] = 'String';
      const symTok = '|' + e.symName + '|';
      if (e.kind === 'protocol') {
        axioms.push('(=> (str.prefixof "javascript:" ' + e.innerExpr + ') (= ' + symTok + ' "javascript:"))');
        axioms.push('(=> (str.prefixof "data:" ' + e.innerExpr + ') (= ' + symTok + ' "data:"))');
        axioms.push('(=> (str.prefixof "vbscript:" ' + e.innerExpr + ') (= ' + symTok + ' "vbscript:"))');
        axioms.push('(=> (str.prefixof "https://" ' + e.innerExpr + ') (= ' + symTok + ' "https:"))');
        axioms.push('(=> (str.prefixof "http://" ' + e.innerExpr + ') (= ' + symTok + ' "http:"))');
      } else if (e.kind === 'origin') {
        axioms.push('(=> (str.prefixof "javascript:" ' + e.innerExpr + ') (= ' + symTok + ' "null"))');
        axioms.push('(=> (str.prefixof "data:" ' + e.innerExpr + ') (= ' + symTok + ' "null"))');
        axioms.push('(=> (str.prefixof "vbscript:" ' + e.innerExpr + ') (= ' + symTok + ' "null"))');
        axioms.push('(=> (str.prefixof "https://" ' + e.innerExpr + ') (str.prefixof "https://" ' + symTok + '))');
        axioms.push('(=> (str.prefixof "http://" ' + e.innerExpr + ') (str.prefixof "http://" ' + symTok + '))');
      } else {
        axioms.push('(=> (and (str.prefixof "javascript:" ' + e.innerExpr + ') (not (str.prefixof "javascript://" ' + e.innerExpr + '))) (= ' + symTok + ' ""))');
        axioms.push('(=> (str.prefixof "data:" ' + e.innerExpr + ') (= ' + symTok + ' ""))');
        axioms.push('(=> (and (str.prefixof "vbscript:" ' + e.innerExpr + ') (not (str.prefixof "vbscript://" ' + e.innerExpr + '))) (= ' + symTok + ' ""))');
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

function _findRightmostNormalizerTag(expr) {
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
      for (let t = 0; t < _NORMALIZER_TAGS.length; t++) {
        if (expr.startsWith(_NORMALIZER_TAGS[t].tag, i)) {
          last = { idx: i, tag: _NORMALIZER_TAGS[t].tag, op: _NORMALIZER_TAGS[t].op };
          break;
        }
      }
    }
    i++;
  }
  return last;
}

function _replaceInnermostNormalizers(expr) {
  let cur = expr;
  const keyToSym = new Map();
  const entries = [];
  while (true) {
    const hit = _findRightmostNormalizerTag(cur);
    if (!hit) break;
    const arg = SMT.readSmtSexp(cur, hit.idx + hit.tag.length);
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

function _replaceOutermostDecoder(expr, depth) {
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
      for (let t = 0; t < _DECODER_TAGS.length; t++) {
        if (expr.startsWith(_DECODER_TAGS[t].tag, i)) {
          matched = _DECODER_TAGS[t];
          break;
        }
      }
    }
    if (matched) {
      const arg = SMT.readSmtSexp(expr, i + matched.tag.length);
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
    const arg = SMT.readSmtSexp(cur, hit.idx + hit.spec.tag.length);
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
      depth > 4 || !_hasSymbolicDecoder(formula.expr)) {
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
            const ast = model.eval(decl.call());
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
  const raw = hasAsString ? ast.asString() : String(ast);
  if (raw == null) return undefined;
  if (sort === 'String') {
    let str = raw;
    // `asString()` on the vendored build already returns the
    // unquoted content; stripping outer quotes there would
    // corrupt real string values like `"quoted"`. Only strip
    // SMT-LIB outer quotes when falling back to `toString()`.
    if (!hasAsString && str.length >= 2 && str[0] === '"' && str[str.length - 1] === '"') {
      str = str.slice(1, -1).replace(/""/g, '"');
    }
    return decodeZ3StringEscapes(str);
  }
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

module.exports = {
  _initZ3,
  checkPathSat,
  getModel,
  getModelWithStatus,
  refuteTrace,
  resetCache,
  resetZ3Instance,
  _internals: { astToJs, decodeZ3StringEscapes },
};
