// worklist.js — iterative fixpoint engine (Wave 10 / B4: multi-variant)
//
// The worklist algorithm drives a monotone fixpoint over the CFG
// of each function. Each block carries a SET of variants rather
// than a single joined state. A variant is a full State with its
// own `path`: the SMT formula describing the reachability
// condition for this variant (the conjunction of every branch
// outcome that had to hold for execution to reach this point).
//
// Multi-variant worklist (B4)
// ---------------------------
//
// Before B4, every block had one in-state produced by pointwise-
// joining the predecessor states. Pointwise join loses cross-
// register correlation: after `if (c) { x = 1; y = "a"; } else
// { x = 2; y = "b"; }`, the joined state has x = oneOf(1,2) and
// y = oneOf("a","b"), and the analyzer no longer knows that
// x=1 implies y="a". A later `if (x === 1)` refines x to 1 but
// CAN'T refine y, so a sink on y inside the true branch fires
// spuriously.
//
// B4 keeps the two branches as separate variants all the way
// through the join. The `if (x === 1)` true branch eliminates
// the x=2 variant via refinement; only the x=1 variant (with
// y="a") survives into the sink. The cross-register correlation
// is preserved because each variant is a complete state, not a
// pointwise abstraction.
//
// Variants and equivalence
// ------------------------
//
// Two variants are equivalent iff their (regs, heap) are equal
// under `stateEquals`. `path` and `assumptionIds` are NOT part
// of the equivalence check — they are merged disjunctively
// (path via SMT OR, assumptionIds via set union) when
// equivalent variants collide.
//
// This keeps the variant count per block bounded by the number
// of distinct (regs, heap) shapes reachable at that block,
// which is finite because the underlying Value lattice has
// finite height. Back-edges from loops eventually either add a
// new shape (monotonic growth, terminates) or hit an existing
// one (fixpoint).
//
// Per-variant transfer
// --------------------
//
// Transfer functions are unchanged: they still operate on a
// single State at a time. The worklist loop processes each
// variant independently, restoring `ctx.currentPath` per
// variant so emitTaintFlow can attach the correct per-variant
// pathFormula to any flow it emits.
//
// Per-variant branching
// ---------------------
//
// A BRANCH terminator splits its parent variant into up to two
// children — one for each successor — refined according to the
// branch outcome. The true child's path conjoins the branch
// formula; the false child's conjoins its negation. Children
// that collapse to a Bottom register (statically infeasible)
// are not enqueued.
//
// Branch reachability cascade (D6 — 5-layer)
// ------------------------------------------
//
// Every branch check runs through the 5-layer cascade from
// DESIGN-DECISIONS.md §D6:
//
//   1. structural          — JUMP / UNREACHABLE terminators,
//                            both successors inherit the variant
//                            (O(1)).
//   2. constant fold       — truthiness() on a Concrete/OneOf
//                            cond value returns true/false/null
//                            (O(1)).
//   3. value-set refutation — refineEq/refineNeq on the branch
//                            operand when one side is a literal;
//                            contradictions collapse to Bottom
//                            (O(value-set size)).
//   4. path-sensitive propagation — the conjunction of earlier
//                            refinements is what actually sits
//                            in each successor's `path` and in
//                            its register values (O(refined vars)).
//   5. SMT (Z3)            — if layers 1-4 leave both successors
//                            reachable, ask Z3 whether
//                            (path ∧ cond) is SAT and
//                            (path ∧ ¬cond) is SAT. Edges whose
//                            SAT check returns `unsat` are
//                            statically infeasible and dropped.
//
// The cascade is short-circuited at the earliest layer that can
// decide. Layer 5 is only called when layers 1-4 return unknown.
//
// Exit state
// ----------
//
// The function's exit is the list of variants that reach a
// RETURN terminator. Callers that want a single joined view
// (e.g. top-level trace projection) use `joinExitVariants`.
// Callers that want per-path precision (e.g. C3 summary cache)
// iterate the variants directly.
//
// Strictly iterative: no recursion. Deep call graphs cannot
// blow the JavaScript call stack. The call stack stored in
// Each state's `callStack` frame list handles interprocedural
// cycle detection per D7 (see domain.callStackContains).

'use strict';

const { OP } = require('./ir.js');
const D = require('./domain.js');
const TDB = require('./typedb.js');
const { applyInstruction } = require('./transfer.js');
const SMT = require('./smt.js');
const RX = require('./regex.js');
const TF = require('./taint-facts.js');
const GEN = require('./generations.js');
const { REASONS } = require('./assumptions.js');

// Build (or reuse) the function's def map: register → instruction
// that writes it. SSA gives us the invariant that every register
// has at most one def, so this is a simple map. Cached on the
// function so we only build it once.
function buildDefs(fn) {
  if (fn._defs) return fn._defs;
  const defs = new Map();
  for (const [, block] of fn.cfg.blocks) {
    for (const instr of block.instructions) {
      if (instr.dest != null) defs.set(instr.dest, instr);
    }
  }
  fn._defs = defs;
  return defs;
}

// Compute (and cache) exact backward register liveness (`liveAfterPhis`)
// for every block in `fn.cfg`. A register `r` is in `liveAfterPhis.get(B)`
// iff `r` may be read by any instruction, terminator, branch-refinement
// def-slice, closure capture, or successor PHI reachable from `B` (after
// `B`'s own PHIs have been baked at edge-enqueue time).
//
// Strictly iterative fixed point; zero precision loss — dead registers
// cannot affect any downstream computation.
function computeBlockLiveIn(fn, defs) {
  if (fn._liveAfterPhis) return fn._liveAfterPhis;
  const cfg = fn.cfg;

  const addReg = (set, r) => {
    if (typeof r === 'string') set.add(r);
  };

  // Detect any capture `outerReg` that was NOT already defined earlier
  // in the same block as its `OP.FUNC` (e.g. hoisted function declarations
  // or legacy captures without `slotKey`). Those registers can be read
  // directly from caller `state.regs` at later CALL/NEW/GET_PROP/SET_PROP
  // sites if `c.value` was absent at `OP.FUNC` time.
  const hoistedCaptureRegs = new Set();
  for (const [, block] of cfg.blocks) {
    const seenInBlock = new Set();
    for (const instr of block.instructions) {
      if (instr.op === OP.FUNC && instr.captures) {
        for (const c of instr.captures) {
          if (!c) continue;
          if (typeof c.outerReg === 'string' && (!c.slotKey || !seenInBlock.has(c.outerReg))) {
            hoistedCaptureRegs.add(c.outerReg);
          }
          if (typeof c.finalOuterReg === 'string' && c.finalOuterReg !== c.outerReg) {
            hoistedCaptureRegs.add(c.finalOuterReg);
          }
        }
      }
      if (instr.dest != null) seenInBlock.add(instr.dest);
    }
  }

  const bodyUse = new Map();
  const bodyDef = new Map();
  const phiDefs = new Map();
  const blockPhis = new Map();   // blockId -> Array<PhiInstr>
  const branchPhiPredUses = new Map(); // predBlockId -> Set<reg> (for BRANCH short-circuit PHI slices)

  for (const [bid, block] of cfg.blocks) {
    const use = new Set();
    const def = new Set();
    const pDef = new Set();
    const phis = [];
    use.add('__pendingThrown__');
    use.add('__definiteThrow__');
    use.add('__mayThrow__');
    use.add(MUTATION_EPOCH_REG);

    for (const instr of block.instructions) {
      if (instr.op === OP.PHI) {
        if (instr.dest != null) pDef.add(instr.dest);
        phis.push(instr);
        continue;
      }

      const ops = [];
      switch (instr.op) {
        case OP.YIELD:
          ops.push(instr.value);
          break;
        case OP.BIN_OP:
          ops.push(instr.left, instr.right);
          break;
        case OP.UN_OP:
          ops.push(instr.operand);
          break;
        case OP.GET_PROP:
          ops.push(instr.object, instr.superFallbackThis);
          for (const r of hoistedCaptureRegs) ops.push(r);
          break;
        case OP.GET_INDEX:
          ops.push(instr.object, instr.key, instr.superFallbackThis);
          for (const r of hoistedCaptureRegs) ops.push(r);
          break;
        case OP.SET_PROP:
          ops.push(instr.object, instr.value);
          for (const r of hoistedCaptureRegs) ops.push(r);
          break;
        case OP.SET_INDEX:
          ops.push(instr.object, instr.key, instr.value);
          for (const r of hoistedCaptureRegs) ops.push(r);
          break;
        case OP.SET_GLOBAL:
          ops.push(instr.value);
          break;
        case OP.DELETE_PROP:
          ops.push(instr.object);
          break;
        case OP.DELETE_INDEX:
          ops.push(instr.object, instr.key);
          break;
        case OP.ALLOC:
          if (instr.entries) {
            for (const e of instr.entries) {
              ops.push(e.valReg, e.keyReg, e.reg);
            }
          }
          if (instr.fields) {
            for (const pair of instr.fields) {
              if (Array.isArray(pair)) ops.push(pair[1]);
            }
          }
          if (instr.spreads) {
            for (const sp of instr.spreads) {
              if (typeof sp === 'string') ops.push(sp);
              else if (sp && sp.reg) ops.push(sp.reg);
            }
          }
          if (instr.computed) {
            for (const pair of instr.computed) {
              ops.push(pair.keyReg, pair.valReg);
            }
          }
          ops.push(instr.restSource);
          break;
        case OP.FUNC:
          if (instr.captures) {
            for (const c of instr.captures) {
              if (c) ops.push(c.outerReg, c.finalOuterReg);
            }
          }
          break;
        case OP.CALL:
          ops.push(instr.callee, instr.thisArg);
          if (instr.args) for (const a of instr.args) ops.push(a);
          if (instr.liveBindings) {
            for (const k in instr.liveBindings) ops.push(instr.liveBindings[k]);
          }
          for (const r of hoistedCaptureRegs) ops.push(r);
          break;
        case OP.NEW:
          ops.push(instr.ctor);
          if (instr.args) for (const a of instr.args) ops.push(a);
          if (instr.liveBindings) {
            for (const k in instr.liveBindings) ops.push(instr.liveBindings[k]);
          }
          for (const r of hoistedCaptureRegs) ops.push(r);
          break;
        case OP.CAST:
          ops.push(instr.source, instr.catchFallbackReg);
          break;
        case OP.OPAQUE:
          ops.push(instr.catchFallbackReg, instr.savedThrowReg, instr.savedDefReg);
          break;
        default:
          break;
      }

      for (let i = 0; i < ops.length; i++) {
        const r = ops[i];
        if (typeof r === 'string' && !def.has(r)) use.add(r);
      }
      if (instr.dest != null) def.add(instr.dest);
    }

    const term = block.terminator;
    if (term) {
      if (term.op === OP.RETURN || term.op === OP.THROW) {
        if (typeof term.value === 'string' && !def.has(term.value)) use.add(term.value);
      } else if (term.op === OP.BRANCH && typeof term.cond === 'string') {
        // Include the backward def-slice of `term.cond` so
        // `refineForBranch` can inspect operand registers even when
        // those operands aren't directly read after the branch.
        // Route PHI incoming operands to `branchPhiPredUses[inc.pred]`
        // so registers defined only on one short-circuit branch never
        // leak backwards into sibling branches.
        const visited = new Set([term.cond]);
        const stack = [term.cond];
        while (stack.length > 0) {
          const r = stack.pop();
          if (!def.has(r)) use.add(r);
          const d = defs.get(r);
          if (!d) continue;
          if (d.op === OP.PHI) {
            for (const inc of d.incoming || []) {
              if (inc && inc.pred != null && typeof inc.value === 'string') {
                let ps = branchPhiPredUses.get(inc.pred);
                if (!ps) { ps = new Set(); branchPhiPredUses.set(inc.pred, ps); }
                if (!ps.has(inc.value)) {
                  const pVisited = new Set([inc.value]);
                  const pStack = [inc.value];
                  while (pStack.length > 0) {
                    const pr = pStack.pop();
                    ps.add(pr);
                    const pd = defs.get(pr);
                    if (!pd || pd.op === OP.PHI) continue;
                    const pNext = [];
                    if (pd.op === OP.UN_OP) pNext.push(pd.operand);
                    else if (pd.op === OP.BIN_OP) pNext.push(pd.left, pd.right);
                    else if (pd.op === OP.GET_PROP) pNext.push(pd.object);
                    else if (pd.op === OP.GET_INDEX) pNext.push(pd.object, pd.key);
                    else if (pd.op === OP.CALL) {
                      pNext.push(pd.callee, pd.thisArg);
                      if (pd.args) for (const a of pd.args) pNext.push(a);
                    }
                    for (let pi = 0; pi < pNext.length; pi++) {
                      const nr = pNext[pi];
                      if (typeof nr === 'string' && !pVisited.has(nr)) {
                        pVisited.add(nr);
                        pStack.push(nr);
                      }
                    }
                  }
                }
              }
            }
            continue;
          }
          const next = [];
          if (d.op === OP.UN_OP) {
            next.push(d.operand);
          } else if (d.op === OP.BIN_OP) {
            next.push(d.left, d.right);
          } else if (d.op === OP.GET_PROP) {
            next.push(d.object);
          } else if (d.op === OP.GET_INDEX) {
            next.push(d.object, d.key);
          } else if (d.op === OP.CALL) {
            next.push(d.callee, d.thisArg);
            if (d.args) for (const a of d.args) next.push(a);
          }
          for (let i = 0; i < next.length; i++) {
            const nr = next[i];
            if (typeof nr === 'string' && !visited.has(nr)) {
              visited.add(nr);
              stack.push(nr);
            }
          }
        }
      }
    }

    bodyUse.set(bid, use);
    bodyDef.set(bid, def);
    phiDefs.set(bid, pDef);
    blockPhis.set(bid, phis);
  }

  // Backward worklist fixed point with DEMAND-DRIVEN PHI liveness:
  // a PHI `dest = Phi((p1, v1), (p2, v2))` in successor `S` ONLY
  // marks `v_i` live-out of `p_i` when `dest` is actually in
  // `liveAfterPhis(S)`. Dead loop-header PHI cycles (e.g. function-
  // scoped `var`s declared inside an `if` inside a `for` loop and
  // never read outside the `if`) stay dead and never bloat variants.
  const liveAfterPhis = new Map();
  const wl = [];
  const inWl = new Set();
  for (const [bid] of cfg.blocks) {
    liveAfterPhis.set(bid, new Set(bodyUse.get(bid)));
    wl.push(bid);
    inWl.add(bid);
  }

  while (wl.length > 0) {
    const bid = wl.pop();
    inWl.delete(bid);
    const block = cfg.blocks.get(bid);
    if (!block) continue;
    const cur = liveAfterPhis.get(bid);
    const def = bodyDef.get(bid);
    let grew = false;

    const bUses = branchPhiPredUses.get(bid);
    if (bUses) {
      for (const r of bUses) {
        if (!def.has(r) && !cur.has(r)) { cur.add(r); grew = true; }
      }
    }
    for (const succId of block.succs || []) {
      const sLive = liveAfterPhis.get(succId);
      if (!sLive) continue;
      const sPhiDefs = phiDefs.get(succId);
      for (const r of sLive) {
        if (sPhiDefs && sPhiDefs.has(r)) continue;
        if (!def.has(r) && !cur.has(r)) { cur.add(r); grew = true; }
      }
      const sPhis = blockPhis.get(succId);
      if (sPhis && sPhis.length > 0) {
        for (let pi = 0; pi < sPhis.length; pi++) {
          const phi = sPhis[pi];
          if (!phi || phi.dest == null || !sLive.has(phi.dest)) continue;
          for (const inc of phi.incoming || []) {
            if (inc && inc.pred === bid && typeof inc.value === 'string') {
              if (!def.has(inc.value) && !cur.has(inc.value)) {
                cur.add(inc.value);
                grew = true;
              }
            }
          }
        }
      }
    }
    if (grew) {
      for (const predId of block.preds || []) {
        if (!inWl.has(predId)) {
          inWl.add(predId);
          wl.push(predId);
        }
      }
    }
  }

  // Ensure every block's own PHI-defined registers stay live if used in that block
  // (already in bodyUse/liveOut, guaranteed by equations above; also check empty sets).
  fn._liveAfterPhis = liveAfterPhis;
  return liveAfterPhis;
}

// Compute per-block control-relevant live registers (`ctrlRegs`: registers
// that can flow into a downstream BRANCH condition, CALL callee, NEW ctor, or
// GET_INDEX computed key) and control-relevant property names (`ctrlProps`).
// Used for trace-partitioned variant merging: variants that agree on `path`,
// every control-relevant register/property, taint labels, formulas, and
// ObjectRef/Closure identities can merge without losing branch correlation.
function computeControlRelevant(fn, defs) {
  if (fn._controlRelevant) return fn._controlRelevant;
  const cfg = fn.cfg;
  const seed = new Map();     // BlockId -> Set<Reg>
  const bodyDef = new Map();  // BlockId -> Set<Reg>
  const phiDefs = new Map();  // BlockId -> Set<Reg>
  const blockPhis = new Map();
  const ctrlProps = new Set();

  for (const [bid, block] of cfg.blocks) {
    const def = new Set();
    const pDefs = new Set();
    const phis = [];
    const roots = [];
    for (const instr of block.instructions) {
      if (instr.op === OP.PHI) {
        if (instr.dest != null) pDefs.add(instr.dest);
        phis.push(instr);
        continue;
      }
      if (instr.op === OP.CALL && typeof instr.callee === 'string') roots.push(instr.callee);
      else if (instr.op === OP.NEW && typeof instr.ctor === 'string') roots.push(instr.ctor);
      else if (instr.op === OP.GET_INDEX && typeof instr.key === 'string') roots.push(instr.key);
      if (instr.dest != null) def.add(instr.dest);
    }
    if (block.terminator && block.terminator.op === OP.BRANCH && typeof block.terminator.cond === 'string') {
      roots.push(block.terminator.cond);
    }
    const s = new Set();
    const seen = new Set();
    const stk = roots.slice();
    while (stk.length > 0) {
      const r = stk.pop();
      if (seen.has(r)) continue;
      seen.add(r);
      if (!def.has(r)) s.add(r);
      const d = defs.get(r);
      if (!d || d.op === OP.PHI) continue;
      if (d.op === OP.GET_PROP && typeof d.propName === 'string') {
        ctrlProps.add(d.propName);
      }
      const next = [];
      if (d.op === OP.UN_OP) next.push(d.operand);
      else if (d.op === OP.BIN_OP) next.push(d.left, d.right);
      else if (d.op === OP.GET_PROP) next.push(d.object);
      else if (d.op === OP.GET_INDEX) next.push(d.object, d.key);
      else if (d.op === OP.CAST) next.push(d.source);
      else if (d.op === OP.CALL) {
        next.push(d.callee, d.thisArg);
        if (d.args) for (let i = 0; i < d.args.length; i++) next.push(d.args[i]);
      }
      for (let i = 0; i < next.length; i++) {
        const nr = next[i];
        if (typeof nr === 'string' && !seen.has(nr)) stk.push(nr);
      }
    }
    seed.set(bid, s);
    bodyDef.set(bid, def);
    phiDefs.set(bid, pDefs);
    blockPhis.set(bid, phis);
  }

  const ctrlAfterPhis = new Map();
  const wl = [];
  const inWl = new Set();
  for (const [bid] of cfg.blocks) {
    ctrlAfterPhis.set(bid, new Set(seed.get(bid)));
    wl.push(bid);
    inWl.add(bid);
  }
  const addBackwardSlice = (cur, def, reg) => {
    let added = false;
    const stk = [reg];
    const seen = new Set();
    while (stk.length > 0) {
      const r = stk.pop();
      if (seen.has(r)) continue;
      seen.add(r);
      if (!def.has(r)) {
        if (!cur.has(r)) { cur.add(r); added = true; }
        continue;
      }
      const d = defs.get(r);
      if (!d || d.op === OP.PHI) continue;
      if (d.op === OP.GET_PROP && typeof d.propName === 'string') {
        ctrlProps.add(d.propName);
      }
      const next = [];
      if (d.op === OP.UN_OP) next.push(d.operand);
      else if (d.op === OP.BIN_OP) next.push(d.left, d.right);
      else if (d.op === OP.GET_PROP) next.push(d.object);
      else if (d.op === OP.GET_INDEX) next.push(d.object, d.key);
      else if (d.op === OP.CAST) next.push(d.source);
      else if (d.op === OP.CALL) {
        next.push(d.callee, d.thisArg);
        if (d.args) for (let i = 0; i < d.args.length; i++) next.push(d.args[i]);
      }
      for (let i = 0; i < next.length; i++) {
        const nr = next[i];
        if (typeof nr === 'string' && !seen.has(nr)) stk.push(nr);
      }
    }
    return added;
  };
  while (wl.length > 0) {
    const bid = wl.pop();
    inWl.delete(bid);
    const block = cfg.blocks.get(bid);
    if (!block) continue;
    const cur = ctrlAfterPhis.get(bid);
    const def = bodyDef.get(bid);
    let grew = false;
    for (const succId of block.succs || []) {
      const sCtrl = ctrlAfterPhis.get(succId);
      if (!sCtrl) continue;
      const sPhiDefs = phiDefs.get(succId);
      for (const r of sCtrl) {
        if (sPhiDefs && sPhiDefs.has(r)) continue;
        if (addBackwardSlice(cur, def, r)) grew = true;
      }
      const sPhis = blockPhis.get(succId);
      if (sPhis && sPhis.length > 0) {
        for (let pi = 0; pi < sPhis.length; pi++) {
          const phi = sPhis[pi];
          if (!phi || phi.dest == null || !sCtrl.has(phi.dest)) continue;
          for (const inc of phi.incoming || []) {
            if (inc && inc.pred === bid && typeof inc.value === 'string') {
              if (addBackwardSlice(cur, def, inc.value)) grew = true;
            }
          }
        }
      }
    }
    if (grew) {
      for (const predId of block.preds || []) {
        if (!inWl.has(predId)) {
          inWl.add(predId);
          wl.push(predId);
        }
      }
    }
  }
  const res = { ctrlAfterPhis, ctrlProps };
  fn._controlRelevant = res;
  return res;
}

// Add `newState` to the variant list for `blockId`. Returns a
// descriptor: { added: boolean, variantIdx: number }.
//
// The equivalence check is on (regs, heap, fromBlock). Two
// variants that arrived from different predecessors keep
// separate entries even if their post-predecessor shapes happen
// to match, because their phis resolve against different
// incoming edges. Once phis are resolved and the state enters
// the block body, `fromBlock` is immaterial — we still use it
// for subsumption just to err toward precision.
//
//   * If an existing variant has the same (regs, heap) shape
//     AND the same `fromBlock`, we merge the newcomer's
//     `path` and assumptionIds via disjunction / union. If
//     the merge does not change the existing variant, `added`
//     is false and no re-processing is required.
//   * If the newcomer is a back-edge arrival at a loop header
//     (`wideningJoin === true`), we pointwise-join it with any
//     existing variant that also arrived on a back edge from
//     the same predecessor. This collapses iteration-count
//     differences into a single widening variant so loops
//     converge at the lattice level rather than spawning
//     per-iteration variants.
//   * Otherwise the newcomer is appended and `added` is true.
function insertVariant(blockVariants, blockId, newState, wideningJoin, liveRegs, keepDeadRegs, exactForInIdxReg, noMergeRegs, typeDB, ctrlRegs, ctrlProps) {
  let list = blockVariants.get(blockId);
  if (!list) {
    list = [];
    blockVariants.set(blockId, list);
  }
  // Exact structurally-finite `for (k in obj)` back-edge join: collapse
  // multiple intra-iteration branch variants that arrive at the header
  // with the SAME concrete key index `idx = k` into ONE joined variant
  // (preserving `idx = Concrete(k)` so each object key runs once in O(N)
  // rather than branching 2^N across N keys).
  if (exactForInIdxReg) {
    const newIdxV = D.getReg(newState, exactForInIdxReg);
    const newIdxNum = (newIdxV && newIdxV.kind === D.V.CONCRETE && typeof newIdxV.value === 'number')
      ? newIdxV.value : null;
    if (newIdxNum !== null) {
      for (let i = 0; i < list.length; i++) {
        const existing = list[i];
        if (!existing || existing._fromBlock !== newState._fromBlock) continue;
        const exIdxV = D.getReg(existing, exactForInIdxReg);
        if (exIdxV && exIdxV.kind === D.V.CONCRETE && exIdxV.value === newIdxNum) {
          // Preserve enclosing outer exact-loop indices (`noMergeRegs`) in
          // nested loops (`for (r of list) for ([k, v] of Object.entries(r))`)
          // so inner iteration `j` from outer `i = 2` never collapses with
          // inner `j` from outer `i = 3` and widens the outer loop.
          let outerIdxMatches = true;
          if (noMergeRegs) {
            for (const nmr of noMergeRegs) {
              if (nmr === exactForInIdxReg) continue;
              const va = D.getReg(existing, nmr);
              const vb = D.getReg(newState, nmr);
              if (va !== vb && !D.equals(va, vb)) { outerIdxMatches = false; break; }
            }
          }
          if (!outerIdxMatches) continue;
          const joined = D.joinStates(existing, newState);
          if (D.liveStateSubsumes(existing, joined, liveRegs, typeDB)) {
            return { added: false, variantIdx: i };
          }
          list[i] = Object.freeze({
            regs: joined.regs,
            heap: joined.heap,
            path: joined.path,
            effects: joined.effects,
            assumptionIds: joined.assumptionIds,
            callStack: joined.callStack,
            _fromBlock: existing._fromBlock,
            _frozen: true,
          });
          return { added: true, variantIdx: i };
        }
      }
      list.push(newState);
      return { added: true, variantIdx: list.length - 1 };
    }
  }
  // Back-edge widening: fold into any variant with the same
  // _fromBlock regardless of (regs, heap) equality. Use the
  // domain's widen operator (D.widenStates), NOT join, so
  // per-register values that grew along a numeric axis
  // extrapolate to ±Infinity in one step. That gives the
  // lattice finite height without any iteration cap /
  // value-set cap / cartesian-product cap. See D14.
  if (wideningJoin) {
    const widenOpts = (liveRegs || typeDB) ? { liveRegs: liveRegs || null, typeDB: typeDB || null } : undefined;
    for (let i = 0; i < list.length; i++) {
      const existing = list[i];
      if (!existing) continue;
      if (existing._fromBlock !== newState._fromBlock) continue;
      const joined = D.widenStates(existing, newState, widenOpts);
      if (D.liveStateSubsumes(existing, joined, liveRegs, typeDB)) {
        // Widening is a no-op on (liveRegs, heap): widen the path
        // condition structurally (conjunct intersection) and
        // merge assumption ids so back-edges always converge.
        const mergedPath = D.widenPaths(existing.path, newState.path);
        const pcChanged = (existing.path ? existing.path.expr : '') !==
          (mergedPath ? mergedPath.expr : '');
        const seen = new Set(existing.assumptionIds);
        const mergedIds = existing.assumptionIds.slice();
        let idsChanged = false;
        for (const id of newState.assumptionIds) {
          if (!seen.has(id)) { seen.add(id); mergedIds.push(id); idsChanged = true; }
        }
        if (!pcChanged && !idsChanged) return { added: false, variantIdx: i };
        list[i] = Object.freeze({
          regs: existing.regs,
          heap: existing.heap,
          path: mergedPath,
          effects: existing.effects,
          assumptionIds: Object.freeze(mergedIds),
          callStack: existing.callStack,
          _fromBlock: existing._fromBlock,
          _frozen: true,
        });
        return { added: true, variantIdx: i };
      }
      // Widening grew the variant — replace in place and
      // re-process. Preserve _fromBlock tag.
      list[i] = Object.freeze({
        regs: joined.regs,
        heap: joined.heap,
        path: joined.path,
        effects: joined.effects,
        assumptionIds: joined.assumptionIds,
        callStack: joined.callStack,
        _fromBlock: existing._fromBlock,
        _frozen: true,
      });
      return { added: true, variantIdx: i };
    }
    // First back-edge arrival at this header: append as-is.
    list.push(newState);
    return { added: true, variantIdx: list.length - 1 };
  }
  // Forward / normal arrival: PHIs at `blockId` were ALREADY baked at
  // edge-enqueue time (`bakePhis`).
  //   1. Exact lattice subsumption: if an existing variant already subsumes
  //      `newState` (`newState ⊑ existing` on liveRegs + heap, same path),
  //      fold dead regs/assumptions and stop. Conversely, if `newState`
  //      subsumes one or more stale existing variants (e.g. a widened loop-
  //      exit state subsuming earlier 0-iter / 1-iter exit variants), replace
  //      the first subsumed slot in place and tombstone any additional ones.
  //   2. 0-diff / 1-diff exact merge (`tryMergeVariantStates`): collapses
  //      identical live states (even across paths) and independent 1-diff
  //      joins (`x = obj.p || fallback`) with zero correlation loss.
  for (let i = 0; i < list.length; i++) {
    const existing = list[i];
    if (!existing) continue;
    if (D.liveStateSubsumes(existing, newState, liveRegs, typeDB)) {
      const seen = new Set(existing.assumptionIds);
      const mergedIds = existing.assumptionIds.slice();
      let idsChanged = false;
      for (const id of newState.assumptionIds) {
        if (!seen.has(id)) { seen.add(id); mergedIds.push(id); idsChanged = true; }
      }
      const deadMerge = keepDeadRegs
        ? D.mergeDeadRegs(existing, newState, liveRegs, keepDeadRegs)
        : { regs: existing.regs, changed: false };
      if (idsChanged || deadMerge.changed) {
        list[i] = Object.freeze({
          regs: deadMerge.regs,
          heap: existing.heap,
          path: existing.path,
          effects: existing.effects,
          assumptionIds: Object.freeze(mergedIds),
          callStack: existing.callStack,
          _fromBlock: existing._fromBlock,
          _frozen: true,
        });
      }
      // Never re-enqueue a block solely because a DEAD register changed.
      return { added: idsChanged, variantIdx: i };
    }
  }
  let subsumedIdx = -1;
  let subsumedRegs = newState.regs;
  let subsumedIds = null;
  for (let i = 0; i < list.length; i++) {
    const existing = list[i];
    if (!existing) continue;
    if (D.liveStateSubsumes(newState, existing, liveRegs, typeDB)) {
      if (keepDeadRegs) {
        const deadMerge = D.mergeDeadRegs(
          { regs: subsumedRegs }, existing, liveRegs, keepDeadRegs
        );
        subsumedRegs = deadMerge.regs;
      }
      if (!subsumedIds) subsumedIds = new Set(newState.assumptionIds);
      for (const id of existing.assumptionIds) subsumedIds.add(id);
      if (subsumedIdx < 0) {
        subsumedIdx = i;
      } else {
        list[i] = null;
      }
    }
  }
  if (subsumedIdx >= 0) {
    list[subsumedIdx] = Object.freeze({
      regs: subsumedRegs,
      heap: newState.heap,
      path: newState.path,
      effects: newState.effects,
      assumptionIds: Object.freeze(Array.from(subsumedIds)),
      callStack: newState.callStack,
      _fromBlock: newState._fromBlock,
      _frozen: true,
    });
    return { added: true, variantIdx: subsumedIdx };
  }
  for (let i = 0; i < list.length; i++) {
    const existing = list[i];
    if (!existing) continue;
    const merged = D.tryMergeVariantStates(existing, newState, liveRegs, keepDeadRegs, noMergeRegs, ctrlRegs, ctrlProps);
    if (!merged) continue;
    const mergedPath = D.joinPaths(existing.path, newState.path);
    const existingPcKey = existing.path ? existing.path.expr : '';
    const mergedPcKey = mergedPath ? mergedPath.expr : '';
    const pcChanged = existingPcKey !== mergedPcKey;
    const seen = new Set(existing.assumptionIds);
    const mergedIds = existing.assumptionIds.slice();
    let idsChanged = false;
    for (const id of newState.assumptionIds) {
      if (!seen.has(id)) { seen.add(id); mergedIds.push(id); idsChanged = true; }
    }
    if (pcChanged || idsChanged || merged.changed || merged.deadChanged) {
      list[i] = Object.freeze({
        regs: merged.regs,
        heap: merged.heap,
        path: mergedPath,
        effects: existing.effects,
        assumptionIds: Object.freeze(mergedIds),
        callStack: existing.callStack,
        _fromBlock: existing._fromBlock,
        _frozen: true,
      });
    }
    // Never re-enqueue a block solely because a DEAD register changed.
    return { added: pcChanged || idsChanged || merged.changed, variantIdx: i };
  }
  list.push(newState);
  return { added: true, variantIdx: list.length - 1 };
}

// Tag a state with its arriving predecessor block so phi
// resolution at the target block can pick the correct incoming
// edge. `fromBlock` is null for the initial-state arrival at
// the function entry.
function withFromBlock(state, fromBlock) {
  return Object.freeze({
    regs: state.regs,
    heap: state.heap,
    path: state.path || null,
    effects: state.effects,
    assumptionIds: state.assumptionIds,
    callStack: state.callStack,
    _fromBlock: fromBlock,
    _frozen: true,
  });
}

// Join all variants in a list into a single State, pointwise.
// Used for backward-compatible projections (blockStates / exit
// state / reachability) where a consumer wants a single summary
// view rather than the per-variant list. The per-variant
// information is still available via `blockVariants`.
function joinVariantList(list) {
  if (!list || list.length === 0) return null;
  let s = null;
  for (let i = 0; i < list.length; i++) {
    if (!list[i]) continue;
    s = s ? D.joinStates(s, list[i]) : list[i];
  }
  return s;
}

// Pseudo-register stamped with the last instruction at which a source or
// an opaque object may have been mutated on this path. It keeps states
// before and after such an event distinct (so a loop body is re-walked
// with post-mutation symbol versions) and is always live.
const MUTATION_EPOCH_REG = '__mutationEpoch__';

// Drop every value-level refinement of opaque-object fields
// (`refinedProps`) from the registers of `state`.
function stripRefinedProps(state) {
  const hits = [];
  for (const [reg, value] of D.overlayEntries(state.regs)) {
    if (value && value.refinedProps) hits.push([reg, value]);
  }
  let next = state;
  for (let i = 0; i < hits.length; i++) {
    const base = Object.assign({}, hits[i][1]);
    delete base.refinedProps;
    next = D.setReg(next, hits[i][0], Object.freeze(base));
  }
  return next;
}

async function analyseFunction(module, fn, initialState, ctx) {
  const cfg = fn.cfg;
  // Track the currently-walking function so transfer.js can
  // key 'call' scope on the containing handler. Save/restore
  // around the whole walk so recursive / interprocedural calls
  // restore the outer function's id on return.
  const _savedFnId = ctx._currentFnId;
  ctx._currentFnId = fn.id;
  // A walk that starts while no other function is being walked is a JOB:
  // the module top level, or one invocation of a registered callback.
  // Callback jobs see the values earlier invocations stored as distinct
  // "previous" instances of per-invocation symbols (src/generations.js).
  const depth = ctx._walkDepth || 0;
  const isCallbackJob = depth === 0 && !!module && fn !== module.top;
  ctx._walkDepth = depth + 1;
  if (!ctx._fnStack) ctx._fnStack = [];
  ctx._fnStack.push(fn);
  const savedJobKey = ctx._jobKey || null;
  const savedInvalidated = ctx._jobInvalidated || null;
  if (depth === 0) GEN.beginJob(ctx, isCallbackJob ? 'cb:' + fn.id : null);
  try {
    if (!isCallbackJob) {
      return await _analyseFunctionBody(module, fn, cfg, initialState, ctx);
    }
    const entryState = GEN.enterJob(ctx, initialState);
    const result = await _analyseFunctionBody(module, fn, cfg, entryState, ctx);
    const exitState = GEN.leaveJob(ctx, entryState, result.exitState);
    if (exitState === result.exitState) return result;
    return Object.create(result, { exitState: { value: exitState, enumerable: true } });
  } finally {
    ctx._fnStack.pop();
    if (depth === 0) {
      ctx._jobKey = savedJobKey;
      ctx._jobInvalidated = savedInvalidated;
    }
    ctx._walkDepth = depth;
    ctx._currentFnId = _savedFnId;
  }
}

async function _analyseFunctionBody(module, fn, cfg, initialState, ctx) {

  // Per-block in-state: each block holds a list of variants
  // merged from its predecessors. Equivalent shapes collapse;
  // distinct shapes stay separate so cross-register correlation
  // survives join points.
  const blockVariants = new Map();       // BlockId → Variant[]
  // Per-(block, variantIdx) out-state: the state produced after
  // running the block's instructions against that variant's
  // in-state. Used to resolve phis for successors and to collect
  // per-variant exit states for RETURN terminators.
  const variantOutStates = new Map();    // BlockId → Array<State>
  const defs = buildDefs(fn);
  defs._ctx = ctx;
  const liveAfterPhis = computeBlockLiveIn(fn, defs);
  const { ctrlAfterPhis, ctrlProps } = computeControlRelevant(fn, defs);
  let noMergeRegs = null;
  for (const [, blk] of cfg.blocks) {
    if (blk._exactForInIdx && blk._exactForInIdx.idxReg) {
      if (!noMergeRegs) noMergeRegs = new Set();
      noMergeRegs.add(blk._exactForInIdx.idxReg);
    }
  }
  const isTopFn = !!(module && fn === module.top);
  let keepDeadRegs = false;
  if (isTopFn) {
    keepDeadRegs = true;
  } else if (fn.name && fn._finalScope) {
    if (!fn._finalScopeRegs) {
      const s = new Set();
      for (const k in fn._finalScope) {
        if (typeof fn._finalScope[k] === 'string') s.add(fn._finalScope[k]);
      }
      fn._finalScopeRegs = s;
    }
    keepDeadRegs = fn._finalScopeRegs.size > 0 ? fn._finalScopeRegs : false;
  }

  // Legacy per-block path map, used by the tests (path-cond.test.js)
  // and by consumers that want a single-formula-per-block view.
  // It's the disjunction of every variant's `path` at the block
  // — equivalent to the old "OR over edge formulas" computation.
  const pathConds = new Map();           // BlockId → Formula | null

  // Reverse postorder so blocks are processed in topological-
  // forward order on the first pass.
  const blockOrder = computeReversePostorder(cfg);

  // Identify loop-header blocks and their back-edge predecessors.
  // A predecessor `P` of block `L` is a back-edge predecessor iff
  // blockOrder(P) >= blockOrder(L) (under the reverse-postorder
  // numbering, forward edges point to strictly-higher-numbered
  // successors, so an equal-or-lower-numbered predecessor is
  // reached from a back edge).
  //
  // backPreds: Map<BlockId, Set<PredBlockId>>
  //
  // At loop headers we MUST widen variants that arrive via a
  // back edge — otherwise every loop iteration produces a new
  // variant with a slightly-different register value, and the
  // fixpoint never terminates in reasonable time (1000-iter
  // loops explode to 1000 variants → ~100s walks). Forward-
  // edge variants (from the loop pre-header) are still kept
  // distinct so cross-register correlation across the merge
  // of pre-loop and post-loop states is preserved.
  const backPreds = new Map();
  for (const [bid, blk] of cfg.blocks) {
    for (const pred of blk.preds || []) {
      const predOrder = blockOrder.get(pred);
      const selfOrder = blockOrder.get(bid);
      if (predOrder == null || selfOrder == null) continue;
      if (predOrder >= selfOrder) {
        if (!backPreds.has(bid)) backPreds.set(bid, new Set());
        backPreds.get(bid).add(pred);
      }
    }
  }

  // Detect structurally-finite indexed loops over materialized concrete
  // Array/Arguments heap objects — both count-up (`for (i = 0; i < arr.length; i++)`)
  // and count-down (`for (i = arr.length - 1; i >= 0; --i)`, `for (i = arr.length; i-- > 0;)`),
  // generalizing `_exactForInIdx`. Termination is structurally guaranteed because
  // every element `0..len-1` is already materialized in `arr`'s heap cell (never
  // unrolls numeric literals like `i < 1e6` or sparse `new Array(1e6)`).
  const exactArrLoops = new Map(); // blockId -> { idxReg, lenReg, arrReg, countDown }
  const loopNoMergeRegs = new Map(); // blockId -> Set<Reg>
  for (const [bid, bPreds] of backPreds) {
    const blk = cfg.blocks.get(bid);
    if (!blk || blk._exactForInIdx) continue;
    const term = blk.terminator;
    if (!term || term.op !== OP.BRANCH || !term.cond) continue;
    const condDef = defs.get(term.cond);
    if (!condDef || condDef.op !== OP.BIN_OP) continue;

    // Helper: resolve `reg` (possibly invariant through a PHI) to `GET_PROP(arrReg, 'length')`.
    const resolveLengthDef = (reg) => {
      let d = defs.get(reg);
      if (d && d.op === OP.PHI && Array.isArray(d.incoming)) {
        let invReg = null;
        let invariant = true;
        for (const inc of d.incoming) {
          if (bPreds.has(inc.pred)) {
            if (inc.value !== reg) { invariant = false; break; }
          } else {
            if (invReg === null) invReg = inc.value;
            else if (invReg !== inc.value) { invariant = false; break; }
          }
        }
        if (invariant && invReg) d = defs.get(invReg);
      }
      if (d && d.op === OP.GET_PROP && d.propName === 'length' && d.object) return d;
      return null;
    };

    const findHeaderPhi = (reg) => {
      for (const ins of blk.instructions) {
        if (ins.op === OP.PHI && ins.dest === reg) return ins;
      }
      return null;
    };

    // Case A: count-up (`idx < len` or `len > idx` with back-edge `idx + 1`).
    let matchedMeta = null;
    if (condDef.operator === '<' || condDef.operator === '>') {
      const idxReg = condDef.operator === '<' ? condDef.left : condDef.right;
      const lenReg = condDef.operator === '<' ? condDef.right : condDef.left;
      const idxPhi = findHeaderPhi(idxReg);
      const lenDef = idxPhi && Array.isArray(idxPhi.incoming) ? resolveLengthDef(lenReg) : null;
      if (lenDef) {
        let backStepOk = false;
        let sawBack = false;
        for (const inc of idxPhi.incoming) {
          if (!bPreds.has(inc.pred)) continue;
          sawBack = true;
          const stepDef = defs.get(inc.value);
          if (stepDef && stepDef.op === OP.BIN_OP && stepDef.operator === '+') {
            const lDef = defs.get(stepDef.left);
            const rDef = defs.get(stepDef.right);
            const isInc = (stepDef.left === idxReg && rDef && rDef.op === OP.CONST && rDef.value === 1) ||
                          (stepDef.right === idxReg && lDef && lDef.op === OP.CONST && lDef.value === 1);
            if (isInc) { backStepOk = true; continue; }
          }
          backStepOk = false;
          break;
        }
        if (sawBack && backStepOk) {
          matchedMeta = { idxReg, lenReg, arrReg: lenDef.object, countDown: false };
        }
      }
    }

    // Case B: count-down (`idx >= 0`, `idx > 0`, `0 <= idx`, `0 < idx`) where
    // `idx` starts at `arr.length` or `arr.length - 1` and decrements by `- 1`.
    if (!matchedMeta && (condDef.operator === '>=' || condDef.operator === '>' ||
                         condDef.operator === '<=' || condDef.operator === '<')) {
      const lConst = defs.get(condDef.left);
      const rConst = defs.get(condDef.right);
      let idxReg = null;
      if ((condDef.operator === '>=' || condDef.operator === '>') &&
          rConst && rConst.op === OP.CONST && rConst.value === 0) {
        idxReg = condDef.left;
      } else if ((condDef.operator === '<=' || condDef.operator === '<') &&
          lConst && lConst.op === OP.CONST && lConst.value === 0) {
        idxReg = condDef.right;
      }
      const idxPhi = idxReg ? findHeaderPhi(idxReg) : null;
      if (idxPhi && Array.isArray(idxPhi.incoming)) {
        let backDecOk = false;
        let sawBack = false;
        let initLenReg = null;
        let initLenDef = null;
        let allInitOk = true;
        for (const inc of idxPhi.incoming) {
          if (bPreds.has(inc.pred)) {
            sawBack = true;
            const stepDef = defs.get(inc.value);
            const r1 = stepDef && stepDef.op === OP.BIN_OP && stepDef.operator === '-'
              ? defs.get(stepDef.right) : null;
            if (stepDef && stepDef.op === OP.BIN_OP && stepDef.operator === '-' &&
                stepDef.left === idxReg && r1 && r1.op === OP.CONST && r1.value === 1) {
              backDecOk = true;
            } else {
              backDecOk = false;
              break;
            }
          } else {
            let candLenReg = inc.value;
            let ld = resolveLengthDef(candLenReg);
            if (!ld) {
              const initDef = defs.get(inc.value);
              const r1 = initDef && initDef.op === OP.BIN_OP && initDef.operator === '-'
                ? defs.get(initDef.right) : null;
              if (initDef && initDef.op === OP.BIN_OP && initDef.operator === '-' &&
                  r1 && r1.op === OP.CONST && r1.value === 1) {
                candLenReg = initDef.left;
                ld = resolveLengthDef(candLenReg);
              }
            }
            if (!ld) { allInitOk = false; break; }
            if (initLenReg === null) { initLenReg = candLenReg; initLenDef = ld; }
            else if (initLenReg !== candLenReg) { allInitOk = false; break; }
          }
        }
        if (sawBack && backDecOk && allInitOk && initLenDef) {
          matchedMeta = { idxReg, lenReg: initLenReg, arrReg: initLenDef.object, countDown: true };
        }
      }
    }

    if (matchedMeta) {
      exactArrLoops.set(bid, matchedMeta);
      // Keep `lenReg` and `arrReg` live AND `idxReg` unmerged ONLY on blocks
      // inside this natural loop (reverse-BFS from `bPreds` stopping at `bid`)
      // so inner `if/else` diamonds don't collapse `idx` into `OneOf` before
      // the back-edge, without polluting liveness or merging in unrelated blocks.
      const loopBlocks = new Set([bid]);
      const q = Array.from(bPreds);
      while (q.length > 0) {
        const cur = q.pop();
        if (loopBlocks.has(cur)) continue;
        loopBlocks.add(cur);
        const cb = cfg.blocks.get(cur);
        if (cb && cb.preds) {
          for (let pi = 0; pi < cb.preds.length; pi++) {
            const p = cb.preds[pi];
            if (!loopBlocks.has(p)) q.push(p);
          }
        }
      }
      for (const lb of loopBlocks) {
        const lset = liveAfterPhis.get(lb);
        if (lset) { lset.add(matchedMeta.lenReg); lset.add(matchedMeta.arrReg); }
        let nm = loopNoMergeRegs.get(lb);
        if (!nm) { nm = new Set(); loopNoMergeRegs.set(lb, nm); }
        nm.add(matchedMeta.idxReg);
      }
    }
  }

  // Priority queue of (blockId, variantIdx) pairs to process,
  // keyed primarily by blockOrder (so forward blocks run before
  // back-edge re-enqueues). We use a plain array + sorted
  // insertion because CFG sizes are small.
  const pending = [];
  const queuedKeys = new Set();    // dedup: "blockId:variantIdx"

  function makeKey(blockId, variantIdx) {
    return blockId + ':' + variantIdx;
  }

  function enqueueVariant(blockId, variantIdx) {
    const key = makeKey(blockId, variantIdx);
    if (queuedKeys.has(key)) return;
    queuedKeys.add(key);
    const order = blockOrder.get(blockId) || 0;
    let lo = 0, hi = pending.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      const midOrder = blockOrder.get(pending[mid].blockId) || 0;
      if (midOrder <= order) lo = mid + 1;
      else hi = mid;
    }
    pending.splice(lo, 0, { blockId, variantIdx });
  }

  // Add a state to a block's variant list, re-enqueue if it's
  // a new or grown variant, and update the legacy pathConds
  // map from the merged block disjunction. `fromBlock`
  // identifies the predecessor block whose terminator is
  // enqueueing this edge — we eagerly resolve the target's
  // phis *here* at enqueue time, using the specific
  // predecessor's state, so each variant at `blockId` carries
  // its own correlated phi outputs rather than pulling from a
  // pooled predecessor out-state list. This is what preserves
  // cross-register correlation through nested join points.
  //
  // Back-edge widening: if the edge is a back edge (fromBlock
  // is a back-edge predecessor of blockId), the new variant
  // gets pointwise-joined with any existing variant that also
  // arrived via a back edge. This ensures loop iterations
  // converge to a single widening variant rather than producing
  // a fresh variant per iteration count. Forward edges from the
  // loop pre-header stay distinct.
  function enqueue(blockId, state, fromBlock) {
    const target = cfg.blocks.get(blockId);
    let baked = state;
    if (target && fromBlock != null) {
      baked = bakePhis(target, state, fromBlock);
    }
    let stamped = withFromBlock(baked, fromBlock);
    const isBackEdge = fromBlock != null && backPreds.has(blockId) &&
      backPreds.get(blockId).has(fromBlock);
    // Exact structurally-finite `for (k in obj)` iteration: when iterating
    // over a concrete object's own finite key array (`idx = 0, 1, ..., len`),
    // step through each concrete key index without widening `idx` so property-
    // copy loops (`for (k in src) dst[k] = src[k]`) preserve exact per-key
    // values. Termination is structurally guaranteed by `idx <= len`.
    let isExactFiniteForInStep = false;
    let exactLoopIdxReg = null;
    if (isBackEdge && target && target._exactForInIdx) {
      const idxV = D.getReg(baked, target._exactForInIdx.idxReg);
      const lenV = D.getReg(baked, target._exactForInIdx.lenReg);
      const keysV = target._exactForInIdx.keysReg ? D.getReg(baked, target._exactForInIdx.keysReg) : null;
      let exactOk = !(keysV && keysV.kind === D.V.KEY_LIST && keysV.isArrayKeys) &&
        idxV && idxV.kind === D.V.CONCRETE && typeof idxV.value === 'number' &&
        Number.isInteger(idxV.value) && idxV.value >= 0 &&
        lenV && lenV.kind === D.V.CONCRETE && typeof lenV.value === 'number' &&
        Number.isInteger(lenV.value) && lenV.value >= 0 &&
        idxV.value <= lenV.value;
      if (exactOk && target._exactForInIdx.isForOf) {
        exactOk = false;
        if (keysV && keysV.kind === D.V.OBJECT && keysV.objId) {
          const ac = D.overlayGet(baked.heap, keysV.objId);
          if (ac && ac.fields && !ac.fields.__widened__ &&
              (ac.kind === 'Array' || ac.kind === 'Arguments' || keysV.typeName === 'Array')) {
            exactOk = true;
            for (let ki = 0; ki < lenV.value; ki++) {
              if (!Object.prototype.hasOwnProperty.call(ac.fields, String(ki))) {
                exactOk = false;
                break;
              }
            }
          }
        }
      }
      if (exactOk) {
        isExactFiniteForInStep = true;
        exactLoopIdxReg = target._exactForInIdx.idxReg;
      }
    } else if (isBackEdge && exactArrLoops.has(blockId)) {
      const meta = exactArrLoops.get(blockId);
      const idxV = D.getReg(baked, meta.idxReg);
      const lenV = D.getReg(baked, meta.lenReg);
      const arrV = D.getReg(baked, meta.arrReg);
      const minIdx = meta.countDown ? -1 : 0;
      if (idxV && idxV.kind === D.V.CONCRETE && typeof idxV.value === 'number' &&
          Number.isInteger(idxV.value) && idxV.value >= minIdx &&
          lenV && lenV.kind === D.V.CONCRETE && typeof lenV.value === 'number' &&
          Number.isInteger(lenV.value) && lenV.value >= 0 &&
          idxV.value <= lenV.value &&
          arrV && arrV.kind === D.V.OBJECT && arrV.objId) {
        const ac = D.overlayGet(baked.heap, arrV.objId);
        if (ac && ac.fields && !ac.fields.__widened__ &&
            (ac.kind === 'Array' || ac.kind === 'Arguments' || arrV.typeName === 'Array')) {
          let allMat = true;
          for (let ki = 0; ki < lenV.value; ki++) {
            if (!Object.prototype.hasOwnProperty.call(ac.fields, String(ki))) {
              allMat = false;
              break;
            }
          }
          if (allMat) {
            isExactFiniteForInStep = true;
            exactLoopIdxReg = meta.idxReg;
          }
        }
      }
    }
    const widenAllowed = !isExactFiniteForInStep &&
      (ctx.accept == null || ctx.accept.has(REASONS.LOOP_WIDENING));
    if (isBackEdge && widenAllowed && ctx.assumptions) {
      const headerLoc = cfg.blocks.get(blockId) &&
        cfg.blocks.get(blockId).instructions[0] &&
        module.sourceMap.get(cfg.blocks.get(blockId).instructions[0]._id);
      const widenA = ctx.assumptions.raise(
        REASONS.LOOP_WIDENING,
        'loop header at block ' + blockId + ' widened back-edge variants into one (widening is finite but may over-approximate per-iteration state)',
        headerLoc || { file: module.name || '<input>', line: 0, col: 0, pos: 0 }
      );
      // Attach the widening assumption id to the incoming
      // variant's state so every taint flow emitted from this
      // loop body (via emitTaintFlow's ctx._stateAssumptionIds
      // read) carries it in `flow.assumptionIds`. The finding
      // chips in the UI then show "loop-widening" next to
      // sinks whose value depends on the widened fixpoint.
      const existingIds = stamped.assumptionIds || [];
      if (existingIds.indexOf(widenA.id) < 0) {
        stamped = Object.freeze(Object.assign({}, stamped, {
          assumptionIds: Object.freeze(existingIds.concat([widenA.id])),
        }));
      }
    }
    const extraNoMerge = loopNoMergeRegs.get(blockId);
    let blockNoMerge = noMergeRegs;
    if (extraNoMerge || exactLoopIdxReg) {
      blockNoMerge = noMergeRegs ? new Set(noMergeRegs) : new Set();
      if (extraNoMerge) for (const r of extraNoMerge) blockNoMerge.add(r);
      if (exactLoopIdxReg) blockNoMerge.add(exactLoopIdxReg);
    }
    const { added, variantIdx } = insertVariant(
      blockVariants, blockId, stamped,
      isBackEdge && widenAllowed,
      liveAfterPhis.get(blockId),
      keepDeadRegs,
      exactLoopIdxReg,
      blockNoMerge,
      ctx.typeDB,
      ctrlAfterPhis.get(blockId),
      ctrlProps
    );
    // Update legacy pathConds projection: disjunction over all
    // variants at this block.
    const list = blockVariants.get(blockId);
    let disj = null;
    let anyNull = false;
    for (const v of list) {
      if (!v) continue;
      if (v.path == null) { anyNull = true; break; }
      disj = disj ? D.joinPaths(disj, v.path) : v.path;
    }
    pathConds.set(blockId, anyNull ? null : disj);

    if (added) enqueueVariant(blockId, variantIdx);
  }

  // Uncaught definite throws that stopped a block mid-execution
  // outside any enclosing `try/catch` or `try/finally`.
  const uncaughtThrowStates = [];
  // Every state in which the function ends by an uncaught throw: the
  // ones above plus (filled in at exit collection) those that reached
  // a THROW terminator. Exposed as `thrownStates` so the driver can
  // keep what a job did before it threw.
  const thrownStates = [];

  // Entry block is reachable under whatever `path` the caller
  // passed in — null for the top-level (outermost) function, a
  // non-trivial formula for a callee walked from
  // transfer.applyCall (the caller seeds the callee's initial
  // `path` with its own current path so any flow fired inside
  // the callee inherits the full interprocedural path
  // condition). We preserve `initialState.path` instead of
  // forcing it to null.
  enqueue(cfg.entry, initialState, null);

  // No iteration cap. The value lattice has finite height and
  // the per-block variant set is bounded by the distinct
  // (regs, heap) shapes reachable at that block, so the
  // fixpoint terminates without an artificial limit.
  while (pending.length > 0) {
    const { blockId, variantIdx } = pending.shift();
    queuedKeys.delete(makeKey(blockId, variantIdx));

    const block = cfg.blocks.get(blockId);
    if (!block) continue;
    const variants = blockVariants.get(blockId);
    if (!variants || variantIdx >= variants.length) continue;
    const inState = variants[variantIdx];
    if (!inState) continue;

    // Phis were resolved eagerly at enqueue time (bakePhis).
    // For variants arriving via the initial-state entry where
    // fromBlock is null, there are no phis to resolve (the
    // function entry block has no predecessors in the CFG
    // sense, so its IR never contains phi instructions).
    let state = inState;

    // Expose the variant's path to the transfer functions so
    // sink emission attaches the correct per-variant pathFormula.
    // `ctx.currentPath` is a read-only side channel; transfer
    // functions must not mutate it.
    const currentPath = state.path;
    const prevPath = ctx.currentPath;
    const prevBlockId = ctx.currentBlockId;
    const prevStateIds = ctx._stateAssumptionIds;
    ctx.currentPath = currentPath;
    ctx.currentBlockId = blockId;
    ctx._stateAssumptionIds = state.assumptionIds || [];

    let instrThrew = false;
    let threwRoutedToCheck = false;
    try {
      state = D.unfreezeState(state);
      const instrs = block.instructions;
      const lastInstr = instrs.length > 0 ? instrs[instrs.length - 1] : null;
      const hasTrailingThrowCheck = !!(lastInstr && lastInstr.op === OP.OPAQUE &&
        (lastInstr.isTryThrowCheck || lastInstr.isFinallyThrowCheck) &&
        block.terminator && block.terminator.op === OP.BRANCH);
      for (let ii = 0; ii < instrs.length; ii++) {
        const instr = instrs[ii];
        if (instr.op === OP.PHI) continue;
        if (isTopFn) ctx._liveTopState = state;
        ctx._instrThrew = false;
        ctx._curInstrId = instr._id;
        const mutSeqBefore = ctx._mutSeq || 0;
        const mutCountBefore = ctx._mutCount || 0;
        let dropRefinements = false;
        if (instr.op === OP.CALL || instr.op === OP.NEW) {
          const calleeVal = D.getReg(state, instr.op === OP.CALL ? instr.callee : instr.ctor);
          const opaqueCallee = !calleeVal || calleeVal.kind === D.V.TOP ||
            (calleeVal.kind === D.V.OPAQUE && !calleeVal.typeName && !calleeVal.boundCall);
          if (opaqueCallee) {
            // A call whose target the engine cannot resolve may have
            // rewritten the sources the TypeDB lists
            // (`sourceInvalidation.byOpaqueCall`) and any opaque object
            // it was handed (receiver or argument).
            const inv = ctx.typeDB && ctx.typeDB.sourceInvalidation;
            if (inv && Array.isArray(inv.byOpaqueCall)) {
              for (let oi = 0; oi < inv.byOpaqueCall.length; oi++) GEN.invalidateSource(ctx, inv.byOpaqueCall[oi]);
            }
            if (instr.thisArg != null) GEN.markOpaqueMutated(ctx, D.getReg(state, instr.thisArg));
            if (instr.args) for (let ai = 0; ai < instr.args.length; ai++) GEN.markOpaqueMutated(ctx, D.getReg(state, instr.args[ai]));
          }
          // Whatever the callee is, an opaque object passed to it may come
          // back changed: refinements on its fields do not survive the call.
          if (ctx._hasRefinements && instr.args) {
            for (let ai = 0; ai < instr.args.length; ai++) {
              const av = D.getReg(state, instr.args[ai]);
              if (av && av.refinedProps) { dropRefinements = true; break; }
            }
            const tv = instr.thisArg != null ? D.getReg(state, instr.thisArg) : null;
            if (tv && tv.refinedProps) dropRefinements = true;
          }
        } else if (instr.op === OP.SET_PROP || instr.op === OP.SET_INDEX ||
                   instr.op === OP.DELETE_PROP || instr.op === OP.DELETE_INDEX) {
          if (instr.op === OP.SET_PROP) noteMethodTamper(ctx, state, defs, instr);
          // A write through an opaque object: the engine cannot track it.
          const recvVal = D.getReg(state, instr.object);
          GEN.markOpaqueMutated(ctx, recvVal);
          if (recvVal && recvVal.refinedProps) dropRefinements = true;
        }
        state = await applyInstruction(ctx, state, instr);
        if (dropRefinements && (ctx._mutCount || 0) === mutCountBefore) ctx._mutCount = mutCountBefore + 1;
        if ((ctx._mutSeq || 0) !== mutSeqBefore || (ctx._mutCount || 0) !== mutCountBefore) {
          if (ctx._hasRefinements) state = stripRefinedProps(state);
          if ((ctx._mutSeq || 0) !== mutSeqBefore) {
            state = D.setReg(state, MUTATION_EPOCH_REG, D.concrete(String(instr._id), 'string', null));
          }
        }
        if (ctx._instrThrew) {
          ctx._instrThrew = false;
          instrThrew = true;
          if (hasTrailingThrowCheck && ii < instrs.length - 1) {
            // Route definite mid-block throw straight through this
            // block's trailing throw check so `catch` / `finally` runs
            // with the exact throw-point state and remaining statements
            // in the block are skipped.
            state = await applyInstruction(ctx, state, lastInstr);
            threwRoutedToCheck = true;
          }
          break;
        }
      }
      state = D.freezeState(state);
    } finally {
      ctx.currentPath = prevPath;
      ctx.currentBlockId = prevBlockId;
      ctx._stateAssumptionIds = prevStateIds;
      ctx._instrThrew = false;
    }

    if (instrThrew && !threwRoutedToCheck) {
      uncaughtThrowStates.push(state);
      thrownStates.push(state);
      continue;
    }

    // Stash the per-variant out-state for phi resolution in
    // successors and for exit collection.
    let outList = variantOutStates.get(blockId);
    if (!outList) { outList = []; variantOutStates.set(blockId, outList); }
    outList[variantIdx] = state;

    // Handle the terminator: queue each successor with a
    // refined / re-conditioned variant. The variant's `path` is
    // preserved across a JUMP and conjoined with the branch
    // outcome across a BRANCH.
    const term = block.terminator;
    if (!term) continue;

    const varPath = state.path;

    switch (term.op) {
      case OP.JUMP: {
        // Layer 1 (structural): unconditional edge, target
        // inherits this variant's `path`.
        enqueue(term.target, state, blockId);
        break;
      }
      case OP.BRANCH: {
        // D6: 5-layer reachability cascade. Every check goes
        // through all 5 layers in order, stopping at the first
        // layer that can decide.
        const cond = D.getReg(state, term.cond);
        // Layer 2 (constant fold): concrete truthiness decides
        // the branch unambiguously.
        const truthy = D.truthiness(cond);
        if (truthy === true) {
          enqueue(term.trueTarget, state, blockId);
          break;
        }
        if (truthy === false) {
          enqueue(term.falseTarget, state, blockId);
          break;
        }

        // Build the per-edge `path` formula: varPath ∧ cond for
        // the true edge, varPath ∧ ¬cond for the false edge.
        const condForm = (cond && cond.formula) ? cond.formula : null;
        let trueEdge = varPath, falseEdge = varPath;
        if (condForm) {
          trueEdge = varPath ? SMT.mkAnd(varPath, condForm) : condForm;
          const negCond = SMT.mkNot(condForm);
          falseEdge = varPath ? SMT.mkAnd(varPath, negCond) : negCond;
        }
        const isFormulaFalse = (f) => !!(f && f.value && f.value.kind === 'bool' && f.value.val === false);
        const isFormulaTrue = (f) => !!(f && f.value && f.value.kind === 'bool' && f.value.val === true);
        if (isFormulaTrue(trueEdge)) trueEdge = null;
        if (isFormulaTrue(falseEdge)) falseEdge = null;

        // Layers 3 + 4 (value-set refutation + path-sensitive
        // propagation): refineEq/refineNeq on the branch
        // operand when one side is a literal. Collapses
        // contradictory sides to Bottom.
        const trueState = refineForBranch(state, term.cond, defs, true, ctx.typeDB, inState.fromBlock, cfg.blocks, blockId, ctx);
        const falseState = refineForBranch(state, term.cond, defs, false, ctx.typeDB, inState.fromBlock, cfg.blocks, blockId, ctx);
        // A refinement may have strengthened the edge's path with a
        // constraint the condition value itself carries no formula for
        // (membership in a concrete allowlist).
        if (trueState.path && trueState.path !== varPath) {
          trueEdge = condForm ? SMT.mkAnd(trueState.path, condForm) : trueState.path;
          if (isFormulaTrue(trueEdge)) trueEdge = null;
        }
        if (falseState.path && falseState.path !== varPath) {
          falseEdge = condForm ? SMT.mkAnd(falseState.path, SMT.mkNot(condForm)) : falseState.path;
          if (isFormulaTrue(falseEdge)) falseEdge = null;
        }
        let trueDead = isFormulaFalse(trueEdge) || refinementContradicts(state, trueState);
        let falseDead = isFormulaFalse(falseEdge) || refinementContradicts(state, falseState);

        // Layer 5 (SMT): if both sides are still reachable
        // after value-level refinement, ask Z3 whether each
        // edge's `path` is satisfiable. UNSAT edges are dead.
        //
        // Skipped entirely when the consumer has accepted
        // 'smt-skipped' (ctx.solverCheckPathSat is null in
        // that case — the index.js wiring only binds it
        // when smt-skipped is NOT in the accept set).
        // Skipped also when the cond value has no symbolic
        // formula (no SMT representation, so Z3 can't help).
        if ((!trueDead || !falseDead) &&
            condForm &&
            ctx.solverCheckPathSat) {
          const termLoc = (module.sourceMap && term._id != null && module.sourceMap.get(term._id)) ||
            { file: module.name, line: 0, col: 0, pos: 0 };
          if (!trueDead && SMT.hasSym(trueEdge) && !trueEdge.incompatible) {
            const verdict = await ctx.solverCheckPathSat(trueEdge);
            if (verdict === 'unsat') {
              trueDead = true;
            } else if (verdict === 'unknown' && ctx.assumptions) {
              ctx.assumptions.raise(
                REASONS.UNSOLVABLE_MATH,
                'Z3 returned unknown on branch true-edge feasibility — kept edge conservatively',
                termLoc
              );
            }
          }
          if (!falseDead && SMT.hasSym(falseEdge) && !falseEdge.incompatible) {
            const verdict = await ctx.solverCheckPathSat(falseEdge);
            if (verdict === 'unsat') {
              falseDead = true;
            } else if (verdict === 'unknown' && ctx.assumptions) {
              ctx.assumptions.raise(
                REASONS.UNSOLVABLE_MATH,
                'Z3 returned unknown on branch false-edge feasibility — kept edge conservatively',
                termLoc
              );
            }
          }
        }

        if (!trueDead) {
          enqueue(term.trueTarget, D.withPath(trueState, trueEdge), blockId);
        }
        if (!falseDead) {
          enqueue(term.falseTarget, D.withPath(falseState, falseEdge), blockId);
        }
        break;
      }
      case OP.RETURN: {
        // Nothing more to do — exit state is collected below.
        break;
      }
      case OP.THROW: {
        // A THROW terminator means the IR builder found no
        // enclosing handler — a `throw` inside a try lowers to a
        // Jump to its handler block instead, see ir.js's
        // catchStack. So the exception leaves the function and
        // this path has no successor. Nothing to enqueue.
        break;
      }
      case OP.SWITCH: {
        // Each case successor inherits the variant's `path`
        // unchanged. Per-case refinement of the discriminant
        // is handled at IR lowering time via explicit equality
        // tests (Wave 9 switch lowering).
        for (const c of term.cases) enqueue(c.target, state, blockId);
        if (term.default) enqueue(term.default, state, blockId);
        break;
      }
      case OP.UNREACHABLE: break;
      default:
        throw new Error('worklist: unknown terminator ' + term.op);
    }
  }

  // Compact variant lists and record reached blocks in O(|blocks|).
  // `blockStates` and `outStates` are materialized lazily on first access
  // so interprocedural callees (which only consume exitState / returnValue)
  // don't waste time pointwise-joining every intermediate block's variants.
  if (!ctx._reachedBlocks) ctx._reachedBlocks = new Set();
  for (const [blockId, list] of blockVariants) {
    const liveList = list.filter(Boolean);
    blockVariants.set(blockId, liveList);
    if (liveList.length > 0) {
      ctx._reachedBlocks.add(fn.id + ':' + blockId);
    }
  }
  let _blockStatesCache = null;
  let _outStatesCache = null;

  // Exit state: collect every variant that reached a RETURN
  // terminator. Evaluate each RETURN site's value in its own
  // variant state BEFORE joining exitState so guard-clause
  // early returns (`if (safe) return s; return undefined;`)
  // never have their refined register polluted by other paths.
  const exitVariants = [];
  let returnValue = null;
  for (const [blockId, block] of cfg.blocks) {
    const t = block.terminator;
    if (t && t.op === OP.RETURN) {
      const list = variantOutStates.get(blockId);
      if (list) {
        for (const s of list) {
          if (!s) continue;
          exitVariants.push(s);
          const rv = t.value != null
            ? D.getReg(s, t.value)
            : D.concrete(undefined, undefined, null);
          if (rv && rv.kind !== D.V.BOTTOM) {
            returnValue = returnValue ? D.join(returnValue, rv) : rv;
          }
        }
      }
    }
  }
  // If the function has no explicit Return-terminated block
  // (void function), fall back to the exit block's variants.
  if (exitVariants.length === 0) {
    const list = variantOutStates.get(cfg.exit);
    if (list) for (const s of list) if (s) exitVariants.push(s);
  }
  let exitState = null;
  for (const s of exitVariants) {
    exitState = exitState ? D.joinStates(exitState, s) : s;
  }
  if (!exitState) exitState = initialState;

  // Uncaught throws leaving the function (used by async functions
  // to populate the returned Promise's `rejectionValue` and by
  // callers' enclosing try/catch handlers). Also retain
  // the throwing states' heap overlays (`thrownHeap`) so objects
  // allocated just before `throw` (like `new Error(tainted)`) remain
  // dereferenceable in the caller's exception handler.
  let thrownValue = null;
  let thrownHeap = null;
  const mergeThrownHeap = (h) => {
    if (!h) return;
    if (!thrownHeap) {
      thrownHeap = h;
    } else if (thrownHeap !== h) {
      thrownHeap = D.joinStates(
        D.withHeap(D.createState(), thrownHeap),
        D.withHeap(D.createState(), h)
      ).heap;
    }
  };
  for (const [blockId, block] of cfg.blocks) {
    const t = block.terminator;
    if (t && t.op === OP.THROW && t.value != null) {
      const list = variantOutStates.get(blockId);
      if (!list) continue;
      for (const s of list) {
        if (!s) continue;
        const tv = D.getReg(s, t.value);
        if (tv && tv.kind !== D.V.BOTTOM) {
          thrownValue = thrownValue ? D.join(thrownValue, tv) : tv;
          mergeThrownHeap(s.heap);
        }
        thrownStates.push(s);
      }
    }
  }
  for (const s of uncaughtThrowStates) {
    if (!s) continue;
    const pt = D.getReg(s, '__pendingThrown__');
    const tv = (pt && pt.kind !== D.V.BOTTOM) ? pt : D.opaque([], 'Error', null);
    thrownValue = thrownValue ? D.join(thrownValue, tv) : tv;
    mergeThrownHeap(s.heap);
  }
  let mayThrow = false;
  for (const s of exitVariants) {
    if (!s) continue;
    const pt = D.getReg(s, '__pendingThrown__');
    if (pt && pt.kind !== D.V.BOTTOM) {
      thrownValue = thrownValue ? D.join(thrownValue, pt) : pt;
      mergeThrownHeap(s.heap);
    }
    const mt = D.getReg(s, '__mayThrow__');
    if (mt && mt.kind === D.V.CONCRETE && mt.value === true) {
      mayThrow = true;
    }
  }
  const alwaysThrows = exitVariants.length === 0 && !!(thrownValue && thrownValue.kind !== D.V.BOTTOM);

  // Record named variable value sets for `trace.mayBe` / `query.valueSetOf`.
  if (fn._finalScope && exitState && exitState.regs) {
    if (!ctx._fnMayBe) ctx._fnMayBe = Object.create(null);
    const isTop = module && fn === module.top;
    const prefix = !isTop && fn.name ? fn.name + '.' : '';
    for (const varName in fn._finalScope) {
      const reg = fn._finalScope[varName];
      let val = D.getReg(exitState, reg);
      if (!val || val.kind === D.V.BOTTOM) continue;
      if (val.kind === D.V.OBJECT && val.typeName === 'ClosureCell' && val.objId && exitState.heap) {
        const cc = D.overlayGet(exitState.heap, val.objId);
        if (cc && cc.kind === 'ClosureCell' && cc.fields && cc.fields.v !== undefined) {
          val = cc.fields.v;
        }
      }
      if (!val || val.kind === D.V.BOTTOM) continue;
      const key = isTop ? varName : (prefix ? prefix + varName : null);
      if (!key) continue;
      ctx._fnMayBe[key] = ctx._fnMayBe[key] ? D.join(ctx._fnMayBe[key], val) : val;
    }
  }

  if (isTopFn && exitState) ctx._liveTopState = exitState;

  return {
    get blockStates() {
      if (!_blockStatesCache) {
        _blockStatesCache = new Map();
        for (const [blockId, list] of blockVariants) {
          const joined = joinVariantList(list);
          if (joined) _blockStatesCache.set(blockId, joined);
        }
      }
      return _blockStatesCache;
    },
    get outStates() {
      if (!_outStatesCache) {
        _outStatesCache = new Map();
        for (const [blockId, list] of variantOutStates) {
          const joined = joinVariantList(list.filter(Boolean));
          if (joined) _outStatesCache.set(blockId, joined);
        }
      }
      return _outStatesCache;
    },
    exitState,
    exitVariants,
    blockVariants,
    pathConds,
    returnValue,
    thrownValue,
    thrownHeap,
    thrownStates,
    alwaysThrows,
    mayThrow,
  };
}

// B5: refine the state across a branch edge. If `condReg` is
// the result of a refinable BinOp (=== / !== / == / !=), narrow
// the operand registers in the returned state so a contradiction
// reduces them to Bottom. `taken` distinguishes the true vs
// false successor.
//
// Refinement rules:
//   x === lit  on true:  x ← refineEq(x, lit)
//   x === lit  on false: x ← refineNeq(x, lit)
//   x !== lit  on true:  x ← refineNeq(x, lit)
//   x !== lit  on false: x ← refineEq(x, lit)
//
// "lit" is detected as a Concrete operand whose value type is
// a primitive (string / number / boolean / null / undefined).
// "x" is the OTHER operand register. If neither operand is a
// concrete literal, no refinement is performed.
//
// Returns a fresh State (the input is untouched) so the caller
// can pass refined states to each successor independently.
//
// Short-circuit conditions (`a && b || c`) are refined operand by
// operand. The decomposition is driven by an explicit stack — no
// recursion and no nesting cap, so a chain of any length is refined in
// full: `refineStep` either returns the refined state or a split request
// (refine lhs then rhs sequentially, or refine both and join), and this
// driver schedules the pieces.
function refineForBranch(state, condReg, defs, taken, db, fromBlock, blocks, curBlockId, ctx) {
  const operands = [state];
  const ops = [{ k: 'eval', reg: condReg, taken, from: fromBlock, cur: curBlockId }];
  while (ops.length > 0) {
    const op = ops.pop();
    if (op.k === 'eval') {
      const s = operands.pop();
      const r = refineStep(s, op.reg, defs, op.taken, db, op.from, blocks, op.cur, ctx);
      if (!r || r.__refineSplit !== true) { operands.push(r); continue; }
      if (r.mode === 'seq') {
        operands.push(r.state);
        ops.push({ k: 'eval', reg: r.rhsReg, taken: r.taken, from: null, cur: r.rhsBlock });
        ops.push({ k: 'eval', reg: r.lhsReg, taken: r.taken, from: null, cur: r.lhsBlock });
      } else {
        operands.push(r.state);
        ops.push({ k: 'join', base: r.state });
        ops.push({ k: 'evalWith', base: r.state, reg: r.rhsReg, taken: r.taken, cur: r.rhsBlock });
        ops.push({ k: 'eval', reg: r.lhsReg, taken: r.taken, from: null, cur: r.lhsBlock });
      }
    } else if (op.k === 'evalWith') {
      operands.push(op.base);
      ops.push({ k: 'eval', reg: op.reg, taken: op.taken, from: null, cur: op.cur });
    } else {
      const s1 = operands.pop();
      const s0 = operands.pop();
      operands.push((s0 === op.base && s1 === op.base) ? op.base : D.joinStates(s0, s1));
    }
  }
  return operands.pop();
}

function refineSplit(mode, state, taken, lhsReg, lhsBlock, rhsReg, rhsBlock) {
  return { __refineSplit: true, mode, state, taken, lhsReg, lhsBlock, rhsReg, rhsBlock };
}

function refineStep(state, condReg, defs, taken, db, fromBlock, blocks, curBlockId, ctx) {
  let curReg = condReg;
  let curTaken = taken;
  // Narrow Bool-typed Opaque condition register AND filter Disjunct variants
  // by truthiness on `if (x)` / `if (!x)` so `x && use(x)` strips `undefined`/
  // `null`/`false`/`0`/`""` from `x` on the taken branch.
  const condVal = D.getReg(state, condReg);
  if (condVal && condVal.kind === D.V.OPAQUE && condVal.typeName === 'Boolean') {
    const narrowed = D.withFormula(
      D.concrete(curTaken, undefined, condVal.provenance, condVal.labels, condVal.assumptionIds),
      SMT.mkConst(curTaken)
    );
    state = D.setReg(state, condReg, narrowed);
  } else if (condVal && condVal.kind === D.V.DISJUNCT && Array.isArray(condVal.variants)) {
    const kept = [];
    for (let vi = 0; vi < condVal.variants.length; vi++) {
      const vv = condVal.variants[vi];
      const tr = D.truthiness(vv);
      if (tr === null || tr === curTaken) kept.push(vv);
    }
    if (kept.length !== condVal.variants.length) {
      const narrowed = kept.length === 0 ? D.bottom() : D.disjunct(kept, condVal.provenance);
      state = D.setReg(state, condReg, narrowed);
    }
  }
  const seen = new Set();
  while (curReg != null && !seen.has(curReg)) {
    seen.add(curReg);
    const d = defs.get(curReg);
    if (!d) return state;
    if (d.op === OP.PHI) {
      if (fromBlock != null) {
        let matched = null;
        for (const inc of d.incoming || []) {
          if (inc.pred === fromBlock) { matched = inc.value; break; }
        }
        if (matched != null) {
          curReg = matched;
          continue;
        }
      }
      // Short-circuit `lhs || rhs` and `lhs && rhs` lower to a 2-incoming PHI
      // in the join block where one predecessor branches on `lhs` directly to
      // this block (trueTarget -> `||`, falseTarget -> `&&`) and the other
      // supplies `rhs`. Refine both operands soundly.
      if (blocks && curBlockId != null && Array.isArray(d.incoming) && d.incoming.length === 2) {
        for (let idx = 0; idx < 2; idx++) {
          const shortInc = d.incoming[idx];
          const rhsInc = d.incoming[1 - idx];
          const predBlock = blocks.get(shortInc.pred);
          if (!predBlock || !predBlock.terminator || predBlock.terminator.op !== OP.BRANCH) continue;
          const lhsReg = predBlock.terminator.cond;
          const shortVal = D.getReg(state, shortInc.value);
          const isOr = predBlock.terminator.trueTarget === curBlockId &&
            (shortInc.value === lhsReg || (shortVal && shortVal.kind === D.V.CONCRETE && Boolean(shortVal.value) === true));
          const isAnd = predBlock.terminator.falseTarget === curBlockId &&
            (shortInc.value === lhsReg || (shortVal && shortVal.kind === D.V.CONCRETE && Boolean(shortVal.value) === false));
          if (isOr) {
            // `a || b` true: either operand holds (join); false: both fail.
            return refineSplit(curTaken ? 'join' : 'seq', state, curTaken,
              lhsReg, shortInc.pred, rhsInc.value, rhsInc.pred);
          }
          if (isAnd) {
            // `a && b` true: both hold; false: either fails (join).
            return refineSplit(curTaken ? 'seq' : 'join', state, curTaken,
              lhsReg, shortInc.pred, rhsInc.value, rhsInc.pred);
          }
        }
      }
      return state;
    }
    if (d.op === OP.UN_OP && d.operator === '!') {
      curReg = d.operand;
      curTaken = !curTaken;
      continue;
    }
    break;
  }
  // Narrow DISJUNCT / ONE_OF condition register by branch truthiness
  // (e.g. `RegExp.exec` returning `Array | null`, or boolean flag `OneOf(false, true)`).
  const curVal = D.getReg(state, curReg);
  if (curVal && curVal.kind === D.V.DISJUNCT && Array.isArray(curVal.variants)) {
    const kept = [];
    for (let i = 0; i < curVal.variants.length; i++) {
      const v = curVal.variants[i];
      const vt = D.truthiness(v);
      if (curTaken ? (vt !== false) : (vt !== true)) kept.push(v);
    }
    if (kept.length !== curVal.variants.length) {
      let narrowed = kept.length === 0 ? D.bottom() : kept[0];
      for (let i = 1; i < kept.length; i++) narrowed = D.join(narrowed, kept[i]);
      state = D.setReg(state, curReg, narrowed);
      state = refineClosureCellIfRead(state, defs, curReg, narrowed);
    }
  } else if (curVal && curVal.kind === D.V.ONE_OF && Array.isArray(curVal.values)) {
    const kept = [];
    for (let i = 0; i < curVal.values.length; i++) {
      const v = curVal.values[i];
      const truthy = Boolean(v);
      if (curTaken ? truthy : !truthy) kept.push(v);
    }
    if (kept.length !== curVal.values.length) {
      let narrowed = kept.length === 0
        ? D.bottom()
        : (kept.length === 1
          ? D.concrete(kept[0], curVal.typeName, curVal.provenance, curVal.labels)
          : D.oneOf(kept, curVal.typeName, curVal.provenance, curVal.labels));
      if (narrowed.kind !== D.V.BOTTOM) {
        if (curVal.formula) narrowed = D.withFormula(narrowed, curVal.formula);
        if (curVal.assumptionIds && curVal.assumptionIds.length > 0) {
          narrowed = D.withAssumptionIds(narrowed, curVal.assumptionIds);
        }
        if (curVal.sanitizedFor && narrowed.labels && narrowed.labels.size > 0) {
          narrowed = D.withSanitizedFor(narrowed, curVal.sanitizedFor);
        }
      }
      state = D.setReg(state, curReg, narrowed);
      state = refineClosureCellIfRead(state, defs, curReg, narrowed);
    }
  }
  const def = defs.get(curReg);
  if (!def) return state;

  // --- Dictionary truthiness allowlist (`if (OK[k])`) and memoization
  //     exclusion (`if (!cache[k]) cache[k] = ...`): when `cache[k]` is falsy
  //     and `k` is a finite `OneOf`, drop any candidate key whose `cache[s]`
  //     is already definitely truthy so memoization writes don't overwrite
  //     existing exact cache entries. ---
  if (def.op === OP.GET_INDEX && curTaken === true) {
    const objVal = D.getReg(state, def.object);
    const allowedKeys = extractExactConcreteObjectKeys(state, objVal, { truthyOnly: true, includeProto: true });
    if (allowedKeys !== null) {
      return refineByConcreteAllowlist(state, defs, def.key, allowedKeys);
    }
    return state;
  }
  if (def.op === OP.GET_INDEX && curTaken === false) {
    const objVal = D.getReg(state, def.object);
    const keyVal = D.getReg(state, def.key);
    if (objVal && objVal.kind === D.V.OBJECT && objVal.objId && state.heap &&
        keyVal && keyVal.kind === D.V.ONE_OF && Array.isArray(keyVal.values)) {
      const cell = D.overlayGet(state.heap, objVal.objId);
      if (cell && cell.fields) {
        const kept = [];
        for (let i = 0; i < keyVal.values.length; i++) {
          const kv = keyVal.values[i];
          const fv = cell.fields[String(kv)];
          if (fv !== undefined && D.truthiness(fv) === true) continue;
          kept.push(kv);
        }
        if (kept.length !== keyVal.values.length) {
          const narrowed = kept.length === 0
            ? D.bottom()
            : (kept.length === 1
              ? D.concrete(kept[0], keyVal.typeName, keyVal.provenance, keyVal.labels)
              : D.oneOf(kept, keyVal.typeName, keyVal.provenance, keyVal.labels));
          state = D.setReg(state, def.key, narrowed);
          return refineClosureCellIfRead(state, defs, def.key, narrowed);
        }
      }
    }
    return state;
  }

  // --- Guards expressed as method calls -------------------------------
  //
  // Every refinement below first establishes WHAT is being called from
  // the abstract values — a concrete RegExp, a string receiver, an exact
  // Array / Set / Map heap cell — and that the callee is not a function
  // defined by the analysed program (a user object with a method that
  // merely shares the name proves nothing). Unknown receiver → no
  // refinement.
  if (def.op === OP.CALL && curTaken === true && !calleeIsUserFunction(state, def) &&
      !builtinMethodTampered(ctx, state, def)) {
    // 1. Regex validation (`re.test(s)` / `re.exec(s)` / `s.match(re)`):
    let reVal = null;
    let targetReg = null;
    if ((def.methodName === 'test' || def.methodName === 'exec') &&
        def.thisArg != null && def.args && def.args.length >= 1) {
      reVal = D.getReg(state, def.thisArg);
      targetReg = def.args[0];
    } else if (def.methodName === 'match' && def.thisArg != null && def.args && def.args.length >= 1 &&
               isStringReceiver(D.getReg(state, def.thisArg))) {
      reVal = D.getReg(state, def.args[0]);
      targetReg = def.thisArg;
    }
    if (reVal && targetReg != null && parsedRegexOf(reVal)) {
      const tDef = defs.get(targetReg);
      if (tDef && tDef.op === OP.GET_PROP && tDef.propName === 'protocol' &&
          isSafeUrlProtocolRegex(reVal)) {
        const uState = refineUrlObjectSafeProtocol(state, defs, tDef.object, null, false);
        if (uState !== state) return uState;
      }
      const guardFacts = sanitizesForAnchoredRegex(reVal);
      if (guardFacts && guardFacts.length > 0) {
        const next = addGuardFacts(state, defs, targetReg, guardFacts);
        if (next !== state) return next;
      }
    }
    // 2. Prefix check (`s.startsWith(prefix)`): the facts are whatever
    //    the URL-prefix automaton decides for a string beginning with
    //    `prefix` and continuing arbitrarily.
    if (def.methodName === 'startsWith' && def.thisArg != null && def.args && def.args.length >= 1) {
      const posArg = def.args.length >= 2 ? D.getReg(state, def.args[1]) : null;
      const posZero = !posArg ||
        (posArg.kind === D.V.CONCRETE && (posArg.value === 0 || posArg.value === undefined));
      if (posZero) {
        const prefVal = D.getReg(state, def.args[0]);
        if (prefVal && prefVal.kind === D.V.CONCRETE && typeof prefVal.value === 'string' &&
            (!prefVal.labels || prefVal.labels.size === 0) &&
            isStringReceiver(D.getReg(state, def.thisArg))) {
          const prefixFacts = TF.factsFromUrlPrefixStates(new Set([TF.urlRun('0', prefVal.value)]));
          if (prefixFacts) {
            const next = addGuardFacts(state, defs, def.thisArg, prefixFacts);
            if (next !== state) return next;
          }
        }
      }
    }
    // 3. Object own-key allowlist (`Object.hasOwn(obj, k)`, `obj.hasOwnProperty(k)`,
    //    `Object.prototype.hasOwnProperty.call(obj, k)`):
    let hasOwnObjReg = null;
    let hasOwnKeyReg = null;
    if (def.methodName === 'hasOwn' && def.thisArg != null && def.args && def.args.length >= 2) {
      const recvVal = D.getReg(state, def.thisArg);
      if (TDB.builtinNameOf(db, recvVal) === 'Object') {
        hasOwnObjReg = def.args[0];
        hasOwnKeyReg = def.args[1];
      }
    } else if (def.methodName === 'hasOwnProperty' && def.thisArg != null && def.args && def.args.length >= 1) {
      hasOwnObjReg = def.thisArg;
      hasOwnKeyReg = def.args[0];
    } else if (def.methodName === 'call' && def.thisArg != null && def.args && def.args.length >= 2) {
      const fnDef = defs.get(def.thisArg);
      const fnVal = D.getReg(state, def.thisArg);
      if (fnDef && fnDef.op === OP.GET_PROP && fnDef.propName === 'hasOwnProperty' &&
          !(fnVal && D.disjunctVariants(fnVal).some(v => v && v.kind === D.V.CLOSURE))) {
        hasOwnObjReg = def.args[0];
        hasOwnKeyReg = def.args[1];
      }
    }
    if (hasOwnObjReg != null && hasOwnKeyReg != null) {
      const ownKeys = extractExactConcreteObjectKeys(
        state, D.getReg(state, hasOwnObjReg), { includeProto: false }
      );
      if (ownKeys !== null) {
        return refineByConcreteAllowlist(state, defs, hasOwnKeyReg, ownKeys);
      }
    }
    // 4. Collection membership allowlist (`arr.includes(x)` / `set.has(x)` / `map.has(x)`):
    if ((def.methodName === 'includes' || def.methodName === 'has') &&
        def.thisArg != null && def.args && def.args.length >= 1) {
      const recvVal = D.getReg(state, def.thisArg);
      const allowed = extractExactConcreteCollectionValues(state, recvVal, def.methodName);
      if (allowed !== null) {
        return refineByConcreteAllowlist(state, defs, def.args[0], allowed);
      }
    }
  }

  if (def.op !== OP.BIN_OP) return state;
  taken = curTaken;
  const op = def.operator;

  // --- `key in obj` object-dictionary allowlist refinement ---
  if (op === 'in' && taken === true) {
    const allowedKeys = extractExactConcreteObjectKeys(
      state, D.getReg(state, def.right), { includeProto: true }
    );
    if (allowedKeys !== null) {
      return refineByConcreteAllowlist(state, defs, def.left, allowedKeys);
    }
    return state;
  }

  // --- instanceof refinement ---
  if (op === 'instanceof') {
    const ctorName = resolveCtorName(state, defs, def.right, db);
    if (!ctorName) return state;
    const varReg = def.left;
    const varValue = D.getReg(state, varReg);
    if (!varValue) return state;
    // A value typed as String / Number / Boolean / Symbol / BigInt may be
    // the PRIMITIVE, which is never `instanceof` its wrapper constructor:
    // "not an instance" stays possible, so the false edge is not refuted.
    if (!taken && PRIMITIVE_WRAPPER_CTORS.has(ctorName) &&
        D.disjunctVariants(varValue).some(v => v && v.kind === D.V.OPAQUE && v.typeName === ctorName)) {
      return state;
    }
    const refined = taken
      ? D.refineInstanceof(varValue, ctorName, db)
      : D.refineNotInstanceof(varValue, ctorName, db);
    if (refined === varValue) return state;
    return D.setReg(state, varReg, refined);
  }

  // --- numeric-range refinement (<, <=, >, >=) ---
  //
  // `x < lit` on true:  x ← refineNumericRange(x, '<',  lit)
  // `x < lit` on false: x ← refineNumericRange(x, '>=', lit)
  // Same pattern for <=, >, >=.
  //
  // Without this, a loop `for (var i = 0; i < N; i++) …`
  // can't prune its counter — OneOf(i) grows monotonically
  // until the ONE_OF_CAP promotes it to Interval, and the
  // Interval itself has no upper bound because the branch
  // constraint isn't applied. The consequence is that
  // `items[i]` inside the loop body hits the imprecise-
  // index fallback despite the loop being fully analysable.
  // This restores proper convergence.
  const rangeOps = {
    '<':  { taken: '<',  notTaken: '>=' },
    '<=': { taken: '<=', notTaken: '>'  },
    '>':  { taken: '>',  notTaken: '<=' },
    '>=': { taken: '>=', notTaken: '<'  },
  };
  if (rangeOps[op]) {
    const lv0 = D.getReg(state, def.left);
    const rv0 = D.getReg(state, def.right);
    // Identify whichever side is a concrete numeric literal;
    // refine the OTHER side. When swapping, invert the
    // operator so the refinement remains semantically
    // `var OP literal`.
    let varReg, lit, effOp;
    if (rv0 && rv0.kind === D.V.CONCRETE && typeof rv0.value === 'number') {
      varReg = def.left;
      lit = rv0.value;
      effOp = op;
    } else if (lv0 && lv0.kind === D.V.CONCRETE && typeof lv0.value === 'number') {
      varReg = def.right;
      lit = lv0.value;
      // Invert: `lit < var` is equivalent to `var > lit`.
      effOp = { '<': '>', '<=': '>=', '>': '<', '>=': '<=' }[op];
    } else {
      return state;
    }
    const varValue = D.getReg(state, varReg);
    if (!varValue) return state;
    // Collection allowlist via `arr.indexOf(x) >= 0` / `> -1` / `!(< 0)` / `!(<= -1)`.
    const idxDef = defs.get(varReg);
    const indexInAllowlist =
      (effOp === '>=' && lit === 0 && taken) ||
      (effOp === '>' && lit === -1 && taken) ||
      (effOp === '<' && lit === 0 && !taken) ||
      (effOp === '<=' && lit === -1 && !taken);
    if (indexInAllowlist && idxDef && idxDef.op === OP.CALL &&
        idxDef.methodName === 'indexOf' && idxDef.thisArg != null &&
        idxDef.args && idxDef.args.length >= 1) {
      const allowed = calleeIsUserFunction(state, idxDef)
        ? null
        : extractExactConcreteCollectionValues(state, D.getReg(state, idxDef.thisArg), 'indexOf');
      if (allowed !== null) {
        state = refineByConcreteAllowlist(state, defs, idxDef.args[0], allowed);
      }
    }
    const refined = D.refineNumericRange(varValue, effOp, lit, !taken);
    if (refined === varValue) return state;
    return D.setReg(state, varReg, refined);
  }

  // --- equality / inequality refinement (+ typeof) ---
  const isEq  = (op === '===' || op === '==');
  const isNeq = (op === '!==' || op === '!=');
  if (!isEq && !isNeq) return state;

  const lv = D.getReg(state, def.left);
  const rv = D.getReg(state, def.right);
  // Same-origin check on a parsed URL: `u.origin === location.origin` /
  // `window.origin`. (A message event's `ev.origin` needs no refinement
  // here: the comparison's SMT formula lands in the path condition, and
  // the sink asks whether the path ENTAILS a trusted origin — see
  // sinks.isFromTrustedOrigin.)
  if ((isEq && taken) || (isNeq && !taken)) {
    const lDef = defs.get(def.left);
    const rDef = defs.get(def.right);
    const isSelfOriginDef = (sideDef) => {
      if (!sideDef) return false;
      if (sideDef.op === OP.GET_GLOBAL && sideDef.name === 'origin') return true;
      if (sideDef.op === OP.GET_PROP && sideDef.propName === 'origin') {
        const oVal = D.getReg(state, sideDef.object);
        if (oVal && (oVal.typeName === 'Location' || oVal.typeName === 'Window')) return true;
      }
      return false;
    };
    const checkSameOriginPair = (uSideDef, locSideDef) => {
      if (!uSideDef || uSideDef.op !== OP.GET_PROP || uSideDef.propName !== 'origin') return null;
      if (!isSelfOriginDef(locSideDef)) return null;
      const oVal = D.getReg(state, uSideDef.object);
      if (oVal && oVal.typeName === 'URL') {
        return refineUrlObjectSafeProtocol(state, defs, uSideDef.object, null, true);
      }
      return null;
    };
    const so = checkSameOriginPair(lDef, rDef) || checkSameOriginPair(rDef, lDef);
    if (so && so !== state) return so;
  }

  let varReg = null;
  let lit = undefined;
  if (lv && lv.kind === D.V.CONCRETE && isPrimitive(lv.value)) {
    varReg = def.right;
    lit = lv.value;
  } else if (rv && rv.kind === D.V.CONCRETE && isPrimitive(rv.value)) {
    varReg = def.left;
    lit = rv.value;
  } else {
    return state;
  }

  const varValue = D.getReg(state, varReg);
  if (!varValue) return state;

  // --- typeof refinement ---
  // `typeof x` always produces a string, so `==` and `===` against
  // a string literal are identical.
  const varDef = defs.get(varReg);
  // Collection allowlist via `arr.indexOf(x) !== -1` (or `!(arr.indexOf(x) === -1)`).
  if (varDef && varDef.op === OP.CALL && varDef.methodName === 'indexOf' &&
      varDef.thisArg != null && varDef.args && varDef.args.length >= 1 &&
      lit === -1 && ((isNeq && taken) || (isEq && !taken))) {
    const allowed = calleeIsUserFunction(state, varDef)
      ? null
      : extractExactConcreteCollectionValues(state, D.getReg(state, varDef.thisArg), 'indexOf');
    if (allowed !== null) {
      state = refineByConcreteAllowlist(state, defs, varDef.args[0], allowed);
    }
  }
  if (varDef && varDef.op === OP.UN_OP && varDef.operator === 'typeof' &&
      typeof lit === 'string') {
    const innerReg = varDef.operand;
    const innerValue = D.getReg(state, innerReg);
    if (!innerValue) return state;
    let refined;
    if (isEq) {
      refined = taken
        ? D.refineByType(innerValue, lit, db)
        : D.refineNotByType(innerValue, lit, db);
    } else {
      refined = taken
        ? D.refineNotByType(innerValue, lit, db)
        : D.refineByType(innerValue, lit, db);
    }
    if (refined === innerValue) return state;
    state = D.setReg(state, innerReg, refined);
    return refineClosureCellIfRead(state, defs, innerReg, refined);
  }

  // --- URL.protocol / URL.origin safe-scheme refinement ---
  if (varDef && varDef.op === OP.GET_PROP &&
      typeof lit === 'string' && ((isEq && taken) || (isNeq && !taken))) {
    if (varDef.propName === 'protocol' && (lit === 'https:' || lit === 'http:')) {
      state = refineUrlObjectSafeProtocol(state, defs, varDef.object, lit, false);
    } else if (varDef.propName === 'origin' && /^https?:\/\/[^/?#]+$/i.test(lit)) {
      state = refineUrlObjectSafeProtocol(state, defs, varDef.object, null, true);
    }
  }

  // Dictionary exact-value allowlist: `if (OK[k] === true)` / `if (OK[k] === 1)`
  // (primitive equality excludes Object.prototype function methods).
  if (varDef && varDef.op === OP.GET_INDEX &&
      op === '===' && taken && lit !== undefined) {
    const allowedKeys = extractExactConcreteObjectKeys(
      state, D.getReg(state, varDef.object), { equalsLit: lit, includeProto: false }
    );
    if (allowedKeys !== null) {
      state = refineByConcreteAllowlist(state, defs, varDef.key, allowedKeys);
    }
  }

  // Loose equality against `null` / `undefined` (`x != null`, `x == undefined`)
  // has exact, coercion-free semantics in ECMA-262: `x == null` iff `x === null || x === undefined`.
  if ((op === '==' || op === '!=') && (lit === null || lit === undefined)) {
    const excludeNullish = (op === '!=' && taken) || (op === '==' && !taken);
    const refined = excludeNullish
      ? D.refineNeq(D.refineNeq(varValue, null), undefined)
      : D.join(D.refineEq(varValue, null), D.refineEq(varValue, undefined));
    if (refined === varValue) return state;
    state = D.setReg(state, varReg, refined);
    return refineClosureCellIfRead(state, defs, varReg, refined);
  }

  // Only apply strict value refinement to strict `===` / `!==`.
  // Loose `==` / `!=` performs JS type coercions (`"1" == 1`, `"" == 0`)
  // that strictEq would unsoundly refute.
  if (op !== '===' && op !== '!==') return state;

  // Discriminated-union narrowing (`if (c.type === "normal")`, `if (ev.kind !== "err")`):
  // when comparing a property of a Disjunct of heap Objects against a concrete
  // primitive literal with `===` / `!==`, drop any Object variant whose field
  // is refuted by the comparison so downstream reads (`c.arg`, `ev.payload`)
  // see only the matching union member(s).
  if (varDef && varDef.op === OP.GET_PROP && typeof varDef.propName === 'string' &&
      state.heap) {
    const recvVal = D.getReg(state, varDef.object);
    if (recvVal && recvVal.kind === D.V.DISJUNCT && Array.isArray(recvVal.variants)) {
      const wantEq = (isEq && taken) || (isNeq && !taken);
      const kept = [];
      for (let vi = 0; vi < recvVal.variants.length; vi++) {
        const vv = recvVal.variants[vi];
        if (vv && vv.kind === D.V.OBJECT && vv.objId) {
          const cell = D.overlayGet(state.heap, vv.objId);
          if (cell && cell.fields && !cell.fields.__any__ && !cell.fields.__opaqueSource__) {
            const hasField = Object.prototype.hasOwnProperty.call(cell.fields, varDef.propName);
            const fv = hasField
              ? cell.fields[varDef.propName]
              : (!cell.proto ? D.concrete(undefined, undefined, null) : null);
            if (fv) {
              const r = wantEq ? D.refineEq(fv, lit) : D.refineNeq(fv, lit);
              if (r && r.kind === D.V.BOTTOM) continue;
            }
          }
        }
        kept.push(vv);
      }
      if (kept.length !== recvVal.variants.length) {
        const narrowedRecv = kept.length === 0
          ? D.bottom()
          : D.disjunct(kept, recvVal.provenance);
        state = D.setReg(state, varDef.object, narrowedRecv);
        state = refineClosureCellIfRead(state, defs, varDef.object, narrowedRecv);
      }
    }
  }

  let refined;
  if (isEq) {
    refined = taken ? D.refineEq(varValue, lit) : D.refineNeq(varValue, lit);
  } else {
    refined = taken ? D.refineNeq(varValue, lit) : D.refineEq(varValue, lit);
  }
  if (refined === varValue) return state;

  state = D.setReg(state, varReg, refined);
  return refineClosureCellIfRead(state, defs, varReg, refined);
}

// When refining a register produced by `GET_PROP(obj, prop)` (either a boxed
// `ClosureCell.v`, a plain heap `Object` field, or a property on an `Opaque`
// object like `JSON.parse(h).tab` / `ev.data.url`), propagate the refinement
// onto the receiver so repeated property reads inside the guarded branch
// (`if (ALLOWED.includes(d.tab)) el.innerHTML = d.tab;`) see the narrowed value.
function refineClosureCellIfRead(state, defs, reg, refinedVal) {
  if (!state || !defs) return state;
  const d = defs.get(reg);
  if (!d || d.op !== OP.GET_PROP || typeof d.propName !== 'string') return state;
  if (refinedVal && refinedVal.kind === D.V.BOTTOM) return state;
  const recvVal = D.getReg(state, d.object);
  if (!recvVal) return state;
  if (recvVal.kind === D.V.OBJECT && recvVal.objId && state.heap) {
    const cell = D.overlayGet(state.heap, recvVal.objId);
    if (!cell || !cell.fields) return state;
    if (cell.kind === 'ClosureCell' && d.propName === 'v') {
      const nf = Object.assign(Object.create(null), cell.fields);
      nf.v = refinedVal;
      const nextCell = Object.freeze(Object.assign({}, cell, { fields: Object.freeze(nf) }));
      return D.withHeap(state, D.overlaySet(state.heap, recvVal.objId, nextCell));
    }
    if ((cell.kind === 'Object' || cell.kind === 'object') &&
        !(d.propName.startsWith('__') && d.propName.endsWith('__'))) {
      const nf = Object.assign(Object.create(null), cell.fields);
      nf[d.propName] = refinedVal;
      const nextCell = Object.freeze(Object.assign({}, cell, { fields: Object.freeze(nf) }));
      return D.withHeap(state, D.overlaySet(state.heap, recvVal.objId, nextCell));
    }
    return state;
  }
  if (recvVal.kind === D.V.OPAQUE &&
      !(d.propName.startsWith('__') && d.propName.endsWith('__'))) {
    const rctx = defs._ctx || null;
    const prevMap = GEN.refinementLive(rctx, recvVal.refinedProps) ? recvVal.refinedProps : null;
    const nextMap = Object.freeze(Object.assign(Object.create(null), prevMap, { [d.propName]: refinedVal }));
    GEN.noteRefinement(rctx, recvVal, nextMap);
    const nextRecv = Object.freeze(Object.assign({}, recvVal, { refinedProps: nextMap }));
    return D.setReg(state, d.object, nextRecv);
  }
  return state;
}

// ECMAScript primitive wrapper constructors.
const PRIMITIVE_WRAPPER_CTORS = new Set(['String', 'Number', 'Boolean', 'Symbol', 'BigInt']);

// The TypeDB type name a constructor expression denotes, resolved from
// the constructor VALUE — never from the spelling of the expression:
//
//   * a function / class / object defined by the analysed program
//     (`UI.Element`, a local `function Element(){}`, a class with a
//     static `[Symbol.hasInstance]`) is not a platform type: null, and
//     no refinement is drawn from the test;
//   * a value the TypeDB identifies as a builtin constructor;
//   * an unshadowed global binding read directly (`Element`) or off the
//     global object (`window.Element`).
function resolveCtorName(state, defs, ctorReg, db) {
  const ctorVal = D.getReg(state, ctorReg);
  if (!ctorVal) return null;
  const variants = D.disjunctVariants(ctorVal);
  if (variants.length !== 1) return null;
  const cv = variants[0];
  if (!cv || cv.kind === D.V.CLOSURE || cv.kind === D.V.OBJECT || cv.kind === D.V.BOUND_METHOD ||
      cv.kind === D.V.CONCRETE || cv.kind === D.V.BOTTOM) {
    return null;
  }
  const builtin = TDB.builtinNameOf(db, cv);
  if (builtin) return builtin;
  const ctorDef = defs.get(ctorReg);
  if (!ctorDef) return null;
  if (ctorDef.op === OP.GET_GLOBAL) return ctorDef.name;
  if (ctorDef.op === OP.GET_PROP && typeof ctorDef.propName === 'string') {
    const recv = D.getReg(state, ctorDef.object);
    if (recv && recv.kind === D.V.OPAQUE && recv.typeName === 'Window') return ctorDef.propName;
  }
  return null;
}

// The analysed program replaced a builtin method the guard refinements
// rely on — by assigning to the builtin prototype
// (`RegExp.prototype.test = …`) or to the receiver object itself
// (`re.test = …`). The worklist records such writes (it cannot model
// them); a guard call through a tampered method proves nothing.
function builtinMethodTampered(ctx, state, callDef) {
  if (!ctx || !callDef || typeof callDef.methodName !== 'string') return false;
  if (ctx._tamperedMethodNames && ctx._tamperedMethodNames.has(callDef.methodName)) return true;
  if (ctx._tamperedReceivers) {
    const regs = [callDef.thisArg];
    if (callDef.args && callDef.args.length > 0) regs.push(callDef.args[0]);
    for (let i = 0; i < regs.length; i++) {
      const v = regs[i] != null ? D.getReg(state, regs[i]) : null;
      if (v && v.kind === D.V.CONCRETE && v.value && typeof v.value === 'object' &&
          ctx._tamperedReceivers.has(v.value)) {
        return true;
      }
    }
  }
  return false;
}

// Record a property write the engine cannot model that replaces a
// builtin method: on a concrete regex value, or on `X.prototype`.
function noteMethodTamper(ctx, state, defs, instr) {
  if (typeof instr.propName !== 'string') return;
  const recv = D.getReg(state, instr.object);
  if (!recv) return;
  if (recv.kind === D.V.CONCRETE && recv.value && typeof recv.value === 'object') {
    if (!ctx._tamperedReceivers) ctx._tamperedReceivers = new WeakSet();
    ctx._tamperedReceivers.add(recv.value);
    return;
  }
  const rDef = defs.get(instr.object);
  const isProtoObject =
    (recv.kind === D.V.OBJECT && typeof recv.objId === 'string' && recv.objId.startsWith('builtin:')) ||
    (rDef && rDef.op === OP.GET_PROP && rDef.propName === 'prototype' && recv.kind !== D.V.CLOSURE);
  if (isProtoObject) {
    if (!ctx._tamperedMethodNames) ctx._tamperedMethodNames = new Set();
    ctx._tamperedMethodNames.add(instr.propName);
  }
}

// True iff a call instruction's callee value is (or may be) a function
// defined by the analysed program. Guard refinements keyed on a builtin
// method's semantics must not fire for such callees.
function calleeIsUserFunction(state, callDef) {
  if (!callDef || callDef.callee == null) return false;
  const cv = D.getReg(state, callDef.callee);
  if (!cv) return false;
  const variants = D.disjunctVariants(cv);
  for (let i = 0; i < variants.length; i++) {
    if (variants[i] && variants[i].kind === D.V.CLOSURE) return true;
  }
  return false;
}

// True iff `v` is known to be a primitive string (so `v.startsWith` /
// `v.match` are String.prototype methods).
function isStringReceiver(v) {
  return !!(v && (
    (v.kind === D.V.CONCRETE && typeof v.value === 'string') ||
    (v.kind === D.V.ONE_OF && Array.isArray(v.values) && v.values.length > 0 &&
      v.values.every(x => typeof x === 'string')) ||
    v.kind === D.V.STR_PATTERN ||
    (v.kind === D.V.OPAQUE && (v.typeName === 'String' || (v.formula && v.formula.stringResult)))
  ));
}

// Add guard-established fact tokens to the tainted value in `reg` (and
// to the property it was read from, so re-reads inside the guarded
// branch see them).
function addGuardFacts(state, defs, reg, tokens) {
  const v = D.getReg(state, reg);
  if (!v || !v.labels || v.labels.size === 0) return state;
  const add = tokens instanceof Set ? tokens : new Set(tokens);
  if (add.size === 0) return state;
  const merged = TF.unionFacts(add, v.sanitizedFor);
  const next = D.withSanitizedFor(v, merged);
  state = D.setReg(state, reg, next);
  return refineClosureCellIfRead(state, defs, reg, next);
}

// A `URL` object passed a scheme check (`u.protocol === 'https:'`) or an
// origin check (`u.origin === location.origin`, `originProven`).
//
//   * `u.href` is the serialised absolute URL, so it BEGINS with the
//     proven scheme (and origin): a prefix fact that survives appending.
//   * The constructor's raw input (and any `String(...)` wrapper) is only
//     known to RESOLVE to such a URL as a whole — `"x"` resolves to
//     https but `"x" + ":…"` need not — so it gets the whole-value fact.
//
// A scheme check never establishes an origin fact.
function refineUrlObjectSafeProtocol(state, defs, uReg, litProtocol, originProven) {
  const uVal = D.getReg(state, uReg);
  if (!uVal || uVal.typeName !== 'URL') return state;
  const hrefFacts = TF.closeAtom([TF.U_PREFIX + (originProven ? 'O' : 'S')]);
  const rawFacts = TF.closeAtom([TF.U_PREFIX + (originProven ? 'Wo' : 'W')]);
  const addFacts = (val, facts) => {
    if (!val || !val.labels || val.labels.size === 0) return val;
    return D.withSanitizedFor(val, TF.unionFacts(facts, val.sanitizedFor));
  };
  if (uVal.kind === D.V.OBJECT && uVal.objId && state.heap) {
    const cell = D.overlayGet(state.heap, uVal.objId);
    if (cell && cell.fields) {
      const nf = Object.assign(Object.create(null), cell.fields);
      if (nf.href) nf.href = addFacts(nf.href, hrefFacts);
      if (litProtocol) nf.protocol = D.concrete(litProtocol, 'string', cell.origin);
      const nextCell = Object.freeze(Object.assign({}, cell, { fields: Object.freeze(nf) }));
      state = D.withHeap(state, D.overlaySet(state.heap, uVal.objId, nextCell));
    }
  }
  const uDef = defs.get(uReg);
  if (uDef && (uDef.op === OP.NEW || uDef.op === OP.CALL) && uDef.args && uDef.args.length >= 1) {
    let curRawReg = uDef.args[0];
    const rawSeen = new Set();
    while (curRawReg != null && !rawSeen.has(curRawReg)) {
      rawSeen.add(curRawReg);
      const rvNow = D.getReg(state, curRawReg);
      const rvSan = addFacts(rvNow, rawFacts);
      if (rvSan !== rvNow) state = D.setReg(state, curRawReg, rvSan);
      const rDef = defs.get(curRawReg);
      if (rDef && rDef.op === OP.CALL && rDef.calleeName === 'String' &&
          rDef.args && rDef.args.length >= 1) {
        const calleeV = rDef.callee != null ? D.getReg(state, rDef.callee) : null;
        if (!calleeV || calleeV.kind !== D.V.CLOSURE) {
          curRawReg = rDef.args[0];
          continue;
        }
      }
      break;
    }
  }
  return state;
}

// The parsed regex (src/regex.js) denoted by a concrete regex Value, or
// null when the value is not a regex or the pattern is outside what the
// front end understands (then NO fact may be drawn from it).
function parsedRegexOf(reVal) {
  if (!reVal || reVal.kind !== D.V.CONCRETE || !reVal.value || typeof reVal.value !== 'object') return null;
  const parsed = RX.parseValue(reVal.value);
  return parsed && parsed.ok ? parsed : null;
}

// True iff a successful match of `reVal` proves the WHOLE subject is
// exactly `http:` or `https:` (any ASCII case).
function isSafeUrlProtocolRegex(reVal) {
  const parsed = parsedRegexOf(reVal);
  if (!parsed) return false;
  const g = RX.guardSummary(parsed);
  if (!g.wholeString) return false;
  const lang = RX.enumerateLanguage(g.body, RX.REGEX_FINITE_LANGUAGE_LIMIT);
  if (!lang || lang.length === 0) return false;
  for (let i = 0; i < lang.length; i++) {
    const l = lang[i].toLowerCase();
    if (l !== 'http:' && l !== 'https:') return false;
  }
  return true;
}

// Extract the exact finite list of concrete untainted primitive values from an
// exact Array, Set, or Map (keys) heap cell. Returns null if the collection is
// widened, imprecise, or contains any non-concrete or tainted entry.
//
// `methodName` is the membership method being called: it must be the
// builtin of that collection kind (`includes` / `indexOf` on an Array,
// `has` on a Set or Map) and must not be shadowed by an own property of
// the object (`list.includes = () => true`).
function extractExactConcreteCollectionValues(state, recvVal, methodName) {
  if (!recvVal || recvVal.kind !== D.V.OBJECT || !recvVal.objId || !state.heap) return null;
  const cell = D.overlayGet(state.heap, recvVal.objId);
  if (!cell || !cell.fields) return null;
  const fields = cell.fields;
  if (Object.prototype.hasOwnProperty.call(fields, methodName)) return null;
  const isArrayCell = cell.kind === 'Array' || recvVal.typeName === 'Array';
  const isSetCell = !isArrayCell && (cell.kind === 'Set' || recvVal.typeName === 'Set');
  const isMapCell = !isArrayCell && !isSetCell && (cell.kind === 'Map' || recvVal.typeName === 'Map');
  if (methodName === 'has' ? !(isSetCell || isMapCell) : !isArrayCell) return null;
  const isCleanPrim = (v) =>
    v && v.kind === D.V.CONCRETE &&
    (!v.labels || v.labels.size === 0) &&
    (typeof v.value !== 'object' || v.value === null);

  if (cell.kind === 'Array' || recvVal.typeName === 'Array') {
    const lenV = fields.length;
    if (!lenV || lenV.kind !== D.V.CONCRETE || typeof lenV.value !== 'number' ||
        !Number.isInteger(lenV.value) || lenV.value < 0) return null;
    const out = [];
    for (let i = 0; i < lenV.value; i++) {
      const k = String(i);
      if (!Object.prototype.hasOwnProperty.call(fields, k)) return null;
      if (!isCleanPrim(fields[k])) return null;
      out.push(fields[k].value);
    }
    return out;
  }
  if (cell.kind === 'Set' || recvVal.typeName === 'Set') {
    if (fields.__any__ || fields.__widened__) return null;
    const numKeys = [];
    for (const k in fields) {
      if (k === 'size') continue;
      if (!/^\d+$/.test(k)) return null;
      numKeys.push(Number(k));
    }
    numKeys.sort((a, b) => a - b);
    const out = [];
    for (let i = 0; i < numKeys.length; i++) {
      const v = fields[String(numKeys[i])];
      if (!isCleanPrim(v)) return null;
      out.push(v.value);
    }
    return out;
  }
  if (cell.kind === 'Map' || recvVal.typeName === 'Map') {
    if (fields.__any__) return null;
    if (fields.__keys__ && fields.__keys__.labels && fields.__keys__.labels.size > 0) return null;
    const out = [];
    for (const k in fields) {
      if (k === 'size' || k === '__keys__') continue;
      if (k.startsWith('k:string:')) out.push(k.slice('k:string:'.length));
      else if (k.startsWith('k:number:')) out.push(Number(k.slice('k:number:'.length)));
      else if (k.startsWith('k:boolean:')) out.push(k.slice('k:boolean:'.length) === 'true');
      else return null;
    }
    return out;
  }
  return null;
}

const WORKLIST_OBJECT_PROTO_KEYS = [
  'constructor', 'hasOwnProperty', 'isPrototypeOf', 'propertyIsEnumerable',
  'toLocaleString', 'toString', 'valueOf', '__proto__',
  '__defineGetter__', '__defineSetter__', '__lookupGetter__', '__lookupSetter__',
];

// Extract the exact finite list of concrete own keys from an exact non-widened
// plain object heap cell. Supports:
//   - `truthyOnly`: skip own keys whose stored value is concrete falsy (`if (OK[k])`)
//   - `equalsLit`:  skip own keys whose stored value cannot equal `equalsLit` (`if (OK[k] === true)`)
//   - `includeProto`: append standard `Object.prototype` keys unless `cell.nullProto` is true
function extractExactConcreteObjectKeys(state, objVal, opts) {
  if (!objVal || objVal.kind !== D.V.OBJECT || !objVal.objId || !state.heap) return null;
  if (D.disjunctVariants(objVal).length !== 1) return null;
  const cell = D.overlayGet(state.heap, objVal.objId);
  if (!cell || !cell.fields || (cell.kind !== 'object' && cell.kind !== 'Object')) return null;
  const fields = cell.fields;
  if (fields.__any__ || fields.__widened__ || fields.__urlParamsBacked__) return null;
  const keys = [];
  const hasEqFilter = opts && Object.prototype.hasOwnProperty.call(opts, 'equalsLit');
  for (const k in fields) {
    if (k.startsWith('__') && k.endsWith('__')) continue;
    const v = fields[k];
    if (opts && opts.truthyOnly) {
      if (v && v.kind === D.V.CONCRETE && !v.value) continue;
    }
    if (hasEqFilter) {
      if (v && v.kind === D.V.CONCRETE && v.value !== opts.equalsLit) continue;
    }
    keys.push(k);
  }
  if (opts && opts.includeProto && !cell.nullProto) {
    for (let i = 0; i < WORKLIST_OBJECT_PROTO_KEYS.length; i++) {
      if (keys.indexOf(WORKLIST_OBJECT_PROTO_KEYS[i]) === -1) {
        keys.push(WORKLIST_OBJECT_PROTO_KEYS[i]);
      }
    }
  }
  return keys;
}

function refineByConcreteAllowlist(state, defs, targetReg, allowedVals) {
  if (targetReg == null || !Array.isArray(allowedVals)) return state;
  const targetVal = D.getReg(state, targetReg);
  if (!targetVal) return state;
  if (allowedVals.length === 0) {
    return D.setReg(state, targetReg, D.bottom());
  }
  const tDef = defs.get(targetReg);
  if (tDef && tDef.op === OP.GET_PROP && tDef.propName === 'protocol') {
    // WHATWG URL.protocol always ends with ':'; non-colon Object.prototype
    // keys (e.g. 'toString') can never match a URL's protocol.
    const colonVals = allowedVals.filter(v => typeof v === 'string' && v.endsWith(':'));
    const allSafeProto = colonVals.length > 0 && colonVals.every(v => v === 'http:' || v === 'https:');
    if (allSafeProto) {
      state = refineUrlObjectSafeProtocol(
        state, defs, tDef.object, colonVals.length === 1 ? colonVals[0] : null, false
      );
    }
  } else if (tDef && tDef.op === OP.GET_PROP && tDef.propName === 'origin') {
    const origVals = allowedVals.filter(v => typeof v === 'string' && v.indexOf('://') !== -1);
    const allSafeOrigin = origVals.length > 0 && origVals.every(v => /^https?:\/\/[^/?#]+$/i.test(v));
    if (allSafeOrigin) {
      state = refineUrlObjectSafeProtocol(state, defs, tDef.object, null, true);
    }
  }
  if (targetVal.kind === D.V.CONCRETE) {
    const match = allowedVals.some(v => v === targetVal.value || (Number.isNaN(v) && Number.isNaN(targetVal.value)));
    return match ? state : D.setReg(state, targetReg, D.bottom());
  }
  if (targetVal.kind === D.V.ONE_OF) {
    const kept = targetVal.values.filter(val =>
      allowedVals.some(a => a === val || (Number.isNaN(a) && Number.isNaN(val)))
    );
    if (kept.length === 0) return D.setReg(state, targetReg, D.bottom());
    let narrowed = kept.length === 1
      ? D.concrete(kept[0], targetVal.typeName, targetVal.provenance, targetVal.labels)
      : D.oneOf(kept, targetVal.typeName, targetVal.provenance, targetVal.labels);
    if (targetVal.formula) narrowed = D.withFormula(narrowed, targetVal.formula);
    if (targetVal.assumptionIds && targetVal.assumptionIds.length > 0) {
      narrowed = D.withAssumptionIds(narrowed, targetVal.assumptionIds);
    }
    if (targetVal.sanitizedFor && narrowed.labels && narrowed.labels.size > 0) {
      narrowed = D.withSanitizedFor(narrowed, targetVal.sanitizedFor);
    }
    state = D.setReg(state, targetReg, narrowed);
    state = refineClosureCellIfRead(state, defs, targetReg, narrowed);
  }
  // The value is one of a finite set of developer-written literals: its
  // facts are whatever all of those literals satisfy.
  const literalFacts = TF.factsFromLiterals(allowedVals);
  if (literalFacts) state = addGuardFacts(state, defs, targetReg, literalFacts);
  // Record the membership in the path condition too, so it is visible to
  // the solver and to path-entailment checks (message-origin trust).
  const tv = D.getReg(state, targetReg);
  const tf = tv && tv.formula;
  if (tf && tf.stringResult && !tf.incompatible && allowedVals.every(v => typeof v === 'string')) {
    let member = null;
    for (let i = 0; i < allowedVals.length; i++) {
      const eq = SMT.mkCmp('===', tf, SMT.mkConst(allowedVals[i]));
      if (!eq || eq.incompatible) { member = null; break; }
      member = member ? SMT.mkOr(member, eq) : eq;
    }
    if (member) state = D.withPath(state, state.path ? SMT.mkAnd(state.path, member) : member);
  }
  return state;
}

// What a successful `re.test(s)` / `re.exec(s)` / `s.match(re)` proves
// about the whole subject string, as fact tokens (src/taint-facts.js).
//
// The regex is parsed by the engine's regex front end and the facts are
// derived from its AST: only when EVERY top-level alternative is anchored
// at both ends (and the regex is not multiline) does a match constrain
// the whole string — `/^a|b$/` is `(^a)|(b$)` and proves nothing. A
// pattern the front end cannot classify yields no fact.
//
// A global / sticky regex resumes at `lastIndex`. Facts are only drawn
// from start-anchored patterns, and `^` (non-multiline) can only match
// at index 0, so a successful match implies the scan covered the whole
// string even when `lastIndex` was not 0.
function sanitizesForAnchoredRegex(reVal) {
  const parsed = parsedRegexOf(reVal);
  if (!parsed) return null;
  const facts = TF.factsFromRegexGuard(parsed);
  return facts ? Array.from(facts) : null;
}

function isPrimitive(v) {
  if (v === null || v === undefined) return true;
  const t = typeof v;
  return t === 'string' || t === 'number' || t === 'boolean';
}

// True iff `refined` contains a register that's been narrowed
// to Bottom relative to `original`. A single bottom is enough
// to mark the successor as unreachable.
function refinementContradicts(original, refined) {
  if (original === refined) return false;
  for (const [reg, value] of D.overlayEntries(refined.regs)) {
    if (value && value.kind === D.V.BOTTOM) {
      const orig = D.getReg(original, reg);
      if (!orig || orig.kind !== D.V.BOTTOM) return true;
    }
  }
  return false;
}

// Bourdoncle / Tarjan SCC-first reverse postorder:
// Every strongly connected component (loop) is scheduled strictly BEFORE
// any block reachable only after exiting that loop, and within each SCC
// blocks follow reverse-succs RPO (so loop headers come first and nested
// loop bodies come before nested loop exits). This guarantees every loop
// converges to its widened fixpoint before its exit block executes even
// once — allowing subsumption at loop exits to collapse stale pre-widening
// variants in place instead of re-running the rest of the function per
// iteration. Strictly iterative (zero recursion).
function computeReversePostorder(cfg) {
  // 1. Iterative Tarjan SCC from cfg.entry (visiting succs in reverse so
  //    false/exit edges finish before true/body edges).
  let nextIndex = 0;
  const index = new Map();
  const lowlink = new Map();
  const onStack = new Set();
  const tarjanStack = [];
  const sccsRev = []; // Tarjan emits SCCs in reverse topological order

  const dfs = [{ blockId: cfg.entry, childIndex: -1, succs: null }];
  while (dfs.length > 0) {
    const frame = dfs[dfs.length - 1];
    const bid = frame.blockId;
    if (frame.childIndex === -1) {
      index.set(bid, nextIndex);
      lowlink.set(bid, nextIndex);
      nextIndex++;
      tarjanStack.push(bid);
      onStack.add(bid);
      const blk = cfg.blocks.get(bid);
      frame.succs = (blk && blk.succs) ? blk.succs : [];
      frame.childIndex = frame.succs.length;
    }
    if (frame.childIndex > 0) {
      const next = frame.succs[--frame.childIndex];
      if (!index.has(next)) {
        dfs.push({ blockId: next, childIndex: -1, succs: null });
      } else if (onStack.has(next)) {
        const nl = index.get(next);
        if (nl < lowlink.get(bid)) lowlink.set(bid, nl);
      }
      continue;
    }
    // Finished all children of `bid`.
    dfs.pop();
    if (dfs.length > 0) {
      const parentId = dfs[dfs.length - 1].blockId;
      const cl = lowlink.get(bid);
      if (cl < lowlink.get(parentId)) lowlink.set(parentId, cl);
    }
    if (lowlink.get(bid) === index.get(bid)) {
      const comp = [];
      while (true) {
        const w = tarjanStack.pop();
        onStack.delete(w);
        comp.push(w);
        if (w === bid) break;
      }
      sccsRev.push(comp);
    }
  }

  // 2. Process SCCs in topological order (reverse of sccsRev). For any
  //    multi-block SCC (a loop), order its internal blocks via reverse-
  //    succs RPO starting from its entry header (the block with smallest
  //    Tarjan discovery index, i.e. the loop header first entered from
  //    outside the SCC).
  const order = new Map();
  let nextOrd = 0;
  for (let si = sccsRev.length - 1; si >= 0; si--) {
    const comp = sccsRev[si];
    if (comp.length === 1) {
      order.set(comp[0], nextOrd++);
      continue;
    }
    const compSet = new Set(comp);
    let header = comp[0];
    let minIdx = index.get(header);
    for (let i = 1; i < comp.length; i++) {
      const idx = index.get(comp[i]);
      if (idx < minIdx) { minIdx = idx; header = comp[i]; }
    }
    const post = [];
    const vis = new Set([header]);
    const st = [{ blockId: header, succs: null, ci: -1 }];
    while (st.length > 0) {
      const f = st[st.length - 1];
      if (f.ci === -1) {
        const blk = cfg.blocks.get(f.blockId);
        f.succs = (blk && blk.succs) ? blk.succs : [];
        f.ci = f.succs.length;
      }
      if (f.ci > 0) {
        const nxt = f.succs[--f.ci];
        if (compSet.has(nxt) && !vis.has(nxt)) {
          vis.add(nxt);
          st.push({ blockId: nxt, succs: null, ci: -1 });
        }
        continue;
      }
      post.push(f.blockId);
      st.pop();
    }
    for (let i = post.length - 1; i >= 0; i--) {
      order.set(post[i], nextOrd++);
    }
    for (let i = 0; i < comp.length; i++) {
      if (!order.has(comp[i])) order.set(comp[i], nextOrd++);
    }
  }

  for (const [blockId] of cfg.blocks) {
    if (!order.has(blockId)) order.set(blockId, nextOrd++);
  }
  return order;
}

// bakePhis — eagerly resolve the target block's phis using the
// predecessor variant's state, writing the phi dest registers
// into the outgoing state. Called at terminator time so each
// enqueued successor variant carries its own correlated phi
// values. Phi resolution therefore happens exactly once, on the
// predecessor side of the edge — the block body skips PHI
// instructions entirely.
//
// The phi's `incoming` list is keyed by predecessor block id;
// we pick the entry whose `pred` matches `fromBlock` and read
// the source register from `predState` (the outgoing state of
// the predecessor, NOT from any pooled variantOutStates list).
// This is exactly the semantics of SSA phi resolution at the
// predecessor side of the edge, and it preserves cross-register
// correlation because every variant carries its own register
// map into the target block.
//
// If no incoming matches the predecessor (shouldn't happen for
// a well-formed CFG, but we stay total just in case), the phi
// dest is left unchanged — the target's existing value (if any)
// is preserved.
function bakePhis(targetBlock, predState, fromBlock) {
  let state = predState;
  for (const instr of targetBlock.instructions) {
    if (instr.op !== OP.PHI) break;
    let selected = null;
    for (const { pred, value } of instr.incoming) {
      if (pred !== fromBlock) continue;
      const v = D.getReg(predState, value);
      selected = selected == null ? v : D.join(selected, v);
    }
    if (selected != null) {
      state = D.setReg(state, instr.dest, selected);
    }
  }
  return state;
}

module.exports = {
  analyseFunction,
};
