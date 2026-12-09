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
  if (!_sharedSolver) {
    _sharedSolver = _createSharedSolver(z3);
  } else if (typeof _sharedSolver.reset === 'function') {
    _sharedSolver.reset();
    _sharedSolver.fromString(JS_UNARY_STR_PREAMBLE);
  } else {
    _sharedSolver = _createSharedSolver(z3);
  }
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

  const z3 = await _initZ3();
  return _withSolverLock(async () => {
    const hit2 = _satCacheGet(cacheKey);
    if (hit2 !== undefined) return hit2;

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
        // Any throw from `fromString` or `check` can leave Z3's
        // push stack or parser decl table out of sync; discard
        // the solver so subsequent calls start clean.
        _invalidateSharedSolver();
      } else if (isolated) {
        _resetSharedSolver(z3);
      } else if (pushed && _sharedSolver) {
        _sharedSolver.pop();
      }
    }

    let verdict;
    if (result === 'unsat') verdict = 'unsat';
    else if (result === 'sat') verdict = 'sat';
    else verdict = 'unknown';

    // Only cache definite verdicts — 'unknown' depends on
    // timeoutMs and shouldn't poison future calls with a larger
    // budget.
    if (verdict === 'sat' || verdict === 'unsat') {
      _satCachePut(cacheKey, verdict);
    }
    return verdict;
  });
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
  // Never return an uninterpreted-function witness for custom JS ops —
  // callers (taint-report.js) must reduce them with exact JS semantics first.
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
        out = Object.create(null);
        for (const decl of model) {
          const rawName = String(typeof decl.name === 'function' ? decl.name() : decl.name);
          const origName = encodedToOrig[rawName] || SMT._internals.unquoteName(rawName);
          if (!formula.sorts || !(origName in formula.sorts) || origName === '__conflict') continue;
          const ast = model.eval(decl.call());
          out[origName] = astToJs(ast, formula.sorts[origName]);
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
