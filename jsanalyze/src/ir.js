// ir.js — SSA intermediate representation and AST→IR builder
//
// The rest of the engine operates on the IR, not the AST.
// Every analysis pass dispatches on IR instruction kinds.
//
// Design constraints:
//  - SSA: every register is written exactly once
//  - Iterative builder: no recursion; a worklist walks AST nodes
//  - All source locations preserved via sourceMap
//  - Unimplemented AST kinds raise an `unimplemented` assumption
//    and emit an `Opaque` instruction — the IR is always valid

'use strict';

const { parseModule, locFromNode } = require('./parse.js');
const { REASONS } = require('./assumptions.js');
const { isHttpUrl, resolveExternalUrl } = require('./external.js');

// --- Instruction kinds (opcodes) -----------------------------------------
//
// Closed enumeration. Adding a new kind requires a transfer function in
// transfer.js and a source-level lowering in this file. Order here is
// purely for readability; callers dispatch on the string.
const OP = Object.freeze({
  // Value-producing
  CONST:        'Const',
  ALLOC:        'Alloc',
  FUNC:         'Func',
  PHI:          'Phi',
  BIN_OP:       'BinOp',
  UN_OP:        'UnOp',
  GET_PROP:     'GetProp',
  GET_INDEX:    'GetIndex',
  GET_GLOBAL:   'GetGlobal',
  GET_THIS:     'GetThis',
  GET_ARGS:     'GetArguments',
  CALL:         'Call',
  NEW:          'New',
  CAST:         'Cast',
  YIELD:        'Yield',
  OPAQUE:       'Opaque',

  // Side-effecting (no dest)
  SET_PROP:     'SetProp',
  SET_INDEX:    'SetIndex',
  SET_GLOBAL:   'SetGlobal',
  DELETE_PROP:  'DeleteProp',
  DELETE_INDEX: 'DeleteIndex',

  // Terminators
  JUMP:         'Jump',
  BRANCH:       'Branch',
  RETURN:       'Return',
  THROW:        'Throw',
  SWITCH:       'Switch',
  UNREACHABLE:  'Unreachable',
});

const TERMINATOR_KINDS = new Set([
  OP.JUMP, OP.BRANCH, OP.RETURN, OP.THROW, OP.SWITCH, OP.UNREACHABLE,
]);

// --- Core types ----------------------------------------------------------
//
// A Module owns functions; a Function owns a CFG; a CFG owns blocks; a
// block owns instructions. Everything is plain data — no classes — so
// consumers can freeze, clone, or serialise freely.

function createModule(name) {
  return {
    name: name || '<anon>',
    functions: [],
    top: null,              // set by the builder to the top-level function
    sourceMap: new Map(),   // InstrId → Location
    assumptions: [],        // IR-time assumptions replayed into trace.assumptions
    nextInstrId: 1,
    nextBlockId: 1,
    nextFunctionId: 1,
    nextRegister: 1,
    nextFrameId: 1,
  };
}

function createIRAssumptions(module) {
  return {
    raise(reason, details, loc, extra) {
      const entry = {
        reason,
        details,
        loc: loc || { file: module.name, line: 0, col: 0, pos: 0 },
        extra: extra || null,
      };
      module.assumptions.push(entry);
      return entry;
    },
  };
}

function createFunction(module, name, paramNames) {
  const id = 'F' + (module.nextFunctionId++);
  const fn = {
    id,
    name: name || null,
    params: [],             // registers bound to caller args
    paramNames: paramNames ? paramNames.slice() : [],
    thisReg: null,
    selfReg: null,          // named FunctionExpression self-reference register
    cfg: null,              // set after buildCFG
    captures: [],           // registers from enclosing scopes
    returns: [],            // registers that flow into `return`
    isGenerator: false,
    isAsync: false,
    isArrow: false,
    hasExplicitSuper: false,
    _superBindingName: null,
    _funcInstrs: [],
    location: null,         // source location of the function
  };
  module.functions.push(fn);
  return fn;
}

function createBlock(module) {
  return {
    id: 'B' + (module.nextBlockId++),
    instructions: [],
    terminator: null,
    preds: [],
    succs: [],
  };
}

// Fresh SSA register. Registers are globally unique within a module so
// cross-function summaries can reference them without ambiguity.
function newRegister(module) {
  return '%r' + (module.nextRegister++);
}

// Attach a location to the next instruction emitted on `block`.
const MAY_THROW_BIN_OPS = new Set([
  'in', 'instanceof', '+', '-', '*', '/', '%', '**', '&', '|', '^', '<<', '>>', '>>>',
]);

function instrMayThrowAtRuntime(instr) {
  switch (instr.op) {
    case OP.CALL:
    case OP.NEW:
    case OP.GET_PROP:
    case OP.SET_PROP:
    case OP.GET_INDEX:
    case OP.SET_INDEX:
    case OP.DELETE_PROP:
    case OP.DELETE_INDEX:
    case OP.GET_GLOBAL:
    case OP.SET_GLOBAL:
    case OP.YIELD:
      return true;
    case OP.CAST:
      return instr.castKind === 'await' || instr.castKind === 'forOfItems';
    case OP.BIN_OP:
      return MAY_THROW_BIN_OPS.has(instr.operator);
    default:
      return false;
  }
}

function emit(module, block, instr, loc) {
  instr._id = module.nextInstrId++;
  if (loc) module.sourceMap.set(instr._id, loc);
  if (TERMINATOR_KINDS.has(instr.op)) {
    if (block.terminator) {
      throw new Error(
        'ir: block ' + block.id + ' already has a terminator ' + block.terminator.op
      );
    }
    block.terminator = instr;
  } else {
    if (block.terminator) {
      throw new Error(
        'ir: instructions cannot be added to block ' + block.id +
        ' after its terminator ' + block.terminator.op
      );
    }
    if (instrMayThrowAtRuntime(instr)) block._hasMayThrow = true;
    block.instructions.push(instr);
  }
  return instr;
}

// Wire a CFG edge from src to dst. Both directions are stored so
// transfer functions can look up predecessors for phi resolution.
function addEdge(src, dst) {
  if (!src.succs.includes(dst.id)) src.succs.push(dst.id);
  if (!dst.preds.includes(src.id)) dst.preds.push(src.id);
}

// --- Scope map: source names → current SSA register --------------------
//
// Each scope frame is tagged with its lexical kind and unique id:
//
//   { id, kind: 'function', bindings: { name → binding } }
//   { id, kind: 'block',    bindings: { name → binding } }
//
// A binding records the current SSA register, declaration kind,
// and owning frame id:
//
//   { reg, kind: 'var' | 'let' | 'const' | 'function' | 'param', frameId }
//
// Declaration kind drives several JS semantics:
//
//   * `var` and `function` are FUNCTION-scoped: defineHoisted walks
//     outward until it finds the nearest 'function' frame, so
//     `{ var x = 1; } x` is visible.
//   * `let` and `const` are BLOCK-scoped: defineLexical only touches
//     the innermost (block or function) frame. A post-pop reference
//     becomes unbound.
//   * Reassigning a `const` binding raises an explicit
//     assumption — the value lattice still updates (we stay
//     sound) but the imprecision is visible.
//   * TDZ: let/const/class declarations seed the binding with a
//     placeholder (`tdz: true`) at block entry so closures declared
//     before the initializer capture the lexical slot instead of
//     falling through to GetGlobal.

const BIND = Object.freeze({
  VAR:      'var',
  LET:      'let',
  CONST:    'const',
  FUNCTION: 'function',
  PARAM:    'param',
});

let _fallbackFrameId = 1;
function nextScopeFrameId(module) {
  return module ? (module.nextFrameId++) : (_fallbackFrameId++);
}

function createScopeMap(module, scopeNode) {
  return {
    frames: [{ id: nextScopeFrameId(module), kind: 'function', scopeNode: scopeNode || null, bindings: Object.create(null) }],
  };
}
function pushFunctionFrame(scope, module, scopeNode) {
  scope.frames.push({ id: nextScopeFrameId(module), kind: 'function', scopeNode: scopeNode || null, bindings: Object.create(null) });
}
function pushBlockFrame(scope, module, scopeNode) {
  scope.frames.push({ id: nextScopeFrameId(module), kind: 'block', scopeNode: scopeNode || null, bindings: Object.create(null) });
}
function popFrame(scope) { scope.frames.pop(); }

// Find the nearest enclosing 'function' frame index (or 0 if none).
function nearestFunctionFrame(scope) {
  for (let i = scope.frames.length - 1; i >= 0; i--) {
    if (scope.frames[i].kind === 'function') return i;
  }
  return 0;
}

// var / function / param binding: define in the nearest function frame.
function defineHoisted(scope, name, reg, kind, boxed) {
  const i = nearestFunctionFrame(scope);
  const frame = scope.frames[i];
  frame.bindings[name] = boxed
    ? { reg, kind, frameId: frame.id, boxed: true }
    : { reg, kind, frameId: frame.id };
}
// let / const binding: define in the innermost (block or function) frame.
function defineLexical(scope, name, reg, kind, boxed) {
  const i = scope.frames.length - 1;
  const frame = scope.frames[i];
  frame.bindings[name] = boxed
    ? { reg, kind, frameId: frame.id, boxed: true }
    : { reg, kind, frameId: frame.id };
}
// Pre-bind a lexical declaration in the innermost frame as a TDZ
// placeholder (without emitting any instruction) so inner closures
// declared earlier in the same block capture the lexical slot.
function defineLexicalTDZ(scope, name, reg, kind, boxed) {
  const i = scope.frames.length - 1;
  const frame = scope.frames[i];
  if (!frame.bindings[name]) {
    frame.bindings[name] = boxed
      ? { reg, kind, frameId: frame.id, tdz: true, boxed: true }
      : { reg, kind, frameId: frame.id, tdz: true };
  }
}

// Selective mutable closure cell boxing helpers:
// A binding declared in an outer scope that is assigned/updated inside
// a nested function is allocated in a single-field heap `ClosureCell`
// (`{ v }`). Reads emit `GET_PROP(cell, 'v')` and writes emit
// `SET_PROP(cell, 'v', val)`. All other bindings remain pure immutable
// SSA registers with zero overhead.
function isBoxedSlot(ctx, frame, name) {
  if (!ctx || !ctx._boxedByScope || !frame || !frame.scopeNode) return false;
  const set = ctx._boxedByScope.get(frame.scopeNode);
  return !!(set && set.has(name));
}
function emitAllocBox(ctx, initReg, loc) {
  const boxReg = newRegister(ctx.module);
  const fields = new Map([['v', initReg]]);
  emit(ctx.module, ctx.currentBlock, {
    op: OP.ALLOC, dest: boxReg, kind: 'ClosureCell', fields,
  }, loc);
  return boxReg;
}
function emitReadBox(ctx, boxReg, loc) {
  const dest = newRegister(ctx.module);
  emit(ctx.module, ctx.currentBlock, {
    op: OP.GET_PROP, dest, object: boxReg, propName: 'v',
  }, loc);
  return dest;
}
function emitWriteBox(ctx, boxReg, valReg, loc) {
  emit(ctx.module, ctx.currentBlock, {
    op: OP.SET_PROP, object: boxReg, propName: 'v', value: valReg,
  }, loc);
}
function bindOrWriteBox(ctx, frameIdx, name, reg, kind, loc) {
  const frame = ctx.scope.frames[frameIdx];
  const existing = frame.bindings[name];
  if (existing && existing.boxed) {
    emitWriteBox(ctx, existing.reg, reg, loc);
    frame.bindings[name] = { reg: existing.reg, kind, frameId: frame.id, boxed: true };
    return existing.reg;
  }
  if (isBoxedSlot(ctx, frame, name)) {
    const boxReg = emitAllocBox(ctx, reg, loc);
    frame.bindings[name] = { reg: boxReg, kind, frameId: frame.id, boxed: true };
    return boxReg;
  }
  frame.bindings[name] = { reg, kind, frameId: frame.id };
  return reg;
}

// Compute which (scopeNode, varName) declarations are mutated inside a
// nested function. Strictly iterative (explicit DFS stack, no recursion).
function computeMutatedCaptures(roots, topScopeKey, isEsModuleGroup) {
  const boxedByScope = new Map();
  const markBoxed = (ownerNode, name) => {
    if (!ownerNode || !name) return;
    let s = boxedByScope.get(ownerNode);
    if (!s) { s = new Set(); boxedByScope.set(ownerNode, s); }
    s.add(name);
  };

  // Iterative helper: collect Identifier names written by an assignment/for-lhs target.
  // Does NOT treat MemberExpression bases (`obj.x = 1`) as binding writes.
  const collectWriteTargetNames = (target, out) => {
    if (!target) return;
    const st = [target];
    while (st.length > 0) {
      const p = st.pop();
      if (!p) continue;
      if (p.type === 'Identifier') { out.add(p.name); continue; }
      if (p.type === 'AssignmentPattern') { st.push(p.left); continue; }
      if (p.type === 'RestElement' || p.type === 'SpreadElement') { st.push(p.argument); continue; }
      if (p.type === 'ObjectPattern' || p.type === 'ObjectExpression') {
        const props = p.properties || [];
        for (let i = props.length - 1; i >= 0; i--) {
          const prop = props[i];
          if (!prop) continue;
          if (prop.type === 'RestElement' || prop.type === 'SpreadElement') st.push(prop.argument);
          else if (prop.value) st.push(prop.value);
        }
        continue;
      }
      if (p.type === 'ArrayPattern' || p.type === 'ArrayExpression') {
        const elems = p.elements || [];
        for (let i = elems.length - 1; i >= 0; i--) {
          if (elems[i]) st.push(elems[i]);
        }
        continue;
      }
    }
  };

  const scopeStack = [{
    node: topScopeKey,
    isFn: true,
    fnDepth: 0,
    bindings: new Map(),
  }];

  const nearestFnFrame = () => {
    for (let i = scopeStack.length - 1; i >= 0; i--) {
      if (scopeStack[i].isFn) return scopeStack[i];
    }
    return scopeStack[0];
  };

  const declareInFrame = (frame, name, kind) => {
    if (!frame || !name) return;
    if (!frame.bindings.has(name)) {
      frame.bindings.set(name, { ownerNode: frame.node, fnDepth: frame.fnDepth, kind });
    }
  };

  const hoistBodyIntoCurrent = (bodyNodes) => {
    if (!bodyNodes || bodyNodes.length === 0) return;
    const fnF = nearestFnFrame();
    const curF = scopeStack[scopeStack.length - 1];
    const vars = new Set();
    collectHoistedVarNames(bodyNodes, vars);
    for (const nm of vars) declareInFrame(fnF, nm, BIND.VAR);
    const lex = [];
    collectDirectLexicalNames(bodyNodes, lex);
    for (const d of lex) declareInFrame(curF, d.name, d.kind);
    const fns = [];
    collectHoistedFunctionDecls(bodyNodes, fns);
    for (const fnNode of fns) {
      if (fnNode && fnNode.id && fnNode.id.name) {
        declareInFrame(fnF, fnNode.id.name, BIND.FUNCTION);
      }
    }
  };

  const recordWrite = (name) => {
    const curDepth = scopeStack[scopeStack.length - 1].fnDepth;
    if (curDepth === 0) return;
    for (let i = scopeStack.length - 1; i >= 0; i--) {
      const b = scopeStack[i].bindings.get(name);
      if (b) {
        if (b.fnDepth < curDepth && b.kind !== BIND.CONST) {
          markBoxed(b.ownerNode, name);
        }
        return;
      }
    }
  };

  // Pre-hoist all top-level scripts into the shared root frame when classic scripts.
  if (!isEsModuleGroup) {
    for (const ast of roots) {
      if (ast && Array.isArray(ast.body)) hoistBodyIntoCurrent(ast.body);
    }
  }

  const stack = [];
  for (let i = roots.length - 1; i >= 0; i--) {
    const ast = roots[i];
    if (!ast) continue;
    if (isEsModuleGroup) {
      stack.push({ kind: 'pop_scope' });
      if (Array.isArray(ast.body)) {
        for (let j = ast.body.length - 1; j >= 0; j--) {
          stack.push({ kind: 'node', node: ast.body[j] });
        }
      }
      stack.push({ kind: 'push_module', node: ast });
    } else if (Array.isArray(ast.body)) {
      for (let j = ast.body.length - 1; j >= 0; j--) {
        stack.push({ kind: 'node', node: ast.body[j] });
      }
    }
  }

  const SKIP_KEYS = new Set(['type', 'loc', 'start', 'end', 'range', 'raw', 'regex', 'comments', 'tokens']);

  while (stack.length > 0) {
    const item = stack.pop();
    if (item.kind === 'pop_scope') {
      scopeStack.pop();
      continue;
    }
    if (item.kind === 'push_module') {
      const ast = item.node;
      const curDepth = scopeStack[scopeStack.length - 1].fnDepth;
      scopeStack.push({ node: ast, isFn: true, fnDepth: curDepth, bindings: new Map() });
      if (Array.isArray(ast.body)) hoistBodyIntoCurrent(ast.body);
      continue;
    }
    if (item.kind === 'push_block_custom') {
      const bf = { node: item.node, isFn: false, fnDepth: item.curDepth, bindings: new Map() };
      const lex = [];
      collectDirectLexicalNames(item.lexBody || [], lex);
      for (const d of lex) declareInFrame(bf, d.name, d.kind);
      scopeStack.push(bf);
      continue;
    }
    if (item.kind === 'push_frame_direct') {
      scopeStack.push(item.frame);
      continue;
    }
    const n = item.node;
    if (!n || typeof n !== 'object' || typeof n.type !== 'string') continue;

    switch (n.type) {
      case 'FunctionDeclaration':
      case 'FunctionExpression':
      case 'ArrowFunctionExpression': {
        const nextDepth = scopeStack[scopeStack.length - 1].fnDepth + 1;
        const fnFrame = { node: n, isFn: true, fnDepth: nextDepth, bindings: new Map() };
        if (n.type === 'FunctionExpression' && n.id && n.id.name) {
          declareInFrame(fnFrame, n.id.name, BIND.CONST);
        }
        const pNames = new Set();
        for (const p of (n.params || [])) collectPatternIdentifiers(p, pNames);
        for (const nm of pNames) declareInFrame(fnFrame, nm, BIND.PARAM);
        scopeStack.push(fnFrame);
        if (n.body && n.body.type === 'BlockStatement' && Array.isArray(n.body.body)) {
          hoistBodyIntoCurrent(n.body.body);
        }
        stack.push({ kind: 'pop_scope' });
        if (n.body) {
          if (n.body.type === 'BlockStatement' && Array.isArray(n.body.body)) {
            for (let i = n.body.body.length - 1; i >= 0; i--) {
              stack.push({ kind: 'node', node: n.body.body[i] });
            }
          } else {
            stack.push({ kind: 'node', node: n.body });
          }
        }
        // Visit default parameter expressions inside the function scope!
        for (let i = (n.params || []).length - 1; i >= 0; i--) {
          stack.push({ kind: 'node', node: n.params[i] });
        }
        continue;
      }
      case 'StaticBlock': {
        const nextDepth = scopeStack[scopeStack.length - 1].fnDepth + 1;
        scopeStack.push({ node: n, isFn: true, fnDepth: nextDepth, bindings: new Map() });
        if (Array.isArray(n.body)) hoistBodyIntoCurrent(n.body);
        stack.push({ kind: 'pop_scope' });
        for (let i = (n.body || []).length - 1; i >= 0; i--) {
          stack.push({ kind: 'node', node: n.body[i] });
        }
        continue;
      }
      case 'BlockStatement': {
        const curDepth = scopeStack[scopeStack.length - 1].fnDepth;
        const bf = { node: n, isFn: false, fnDepth: curDepth, bindings: new Map() };
        scopeStack.push(bf);
        const lex = [];
        collectDirectLexicalNames(n.body || [], lex);
        for (const d of lex) declareInFrame(bf, d.name, d.kind);
        stack.push({ kind: 'pop_scope' });
        for (let i = (n.body || []).length - 1; i >= 0; i--) {
          stack.push({ kind: 'node', node: n.body[i] });
        }
        continue;
      }
      case 'SwitchStatement': {
        const curDepth = scopeStack[scopeStack.length - 1].fnDepth;
        if (n.discriminant) {
          // Discriminant runs in the enclosing scope before switch block.
          const swBody = [];
          for (const c of (n.cases || [])) {
            if (c && Array.isArray(c.consequent)) {
              for (const s of c.consequent) swBody.push(s);
            }
          }
          stack.push({ kind: 'pop_scope' });
          for (let i = (n.cases || []).length - 1; i >= 0; i--) {
            stack.push({ kind: 'node', node: n.cases[i] });
          }
          stack.push({ kind: 'push_block_custom', node: n, lexBody: swBody, curDepth });
          stack.push({ kind: 'node', node: n.discriminant });
          continue;
        }
        break;
      }
      case 'ForStatement': {
        const isLex = !!(n.init && n.init.type === 'VariableDeclaration' &&
          (n.init.kind === 'let' || n.init.kind === 'const'));
        if (isLex) {
          const curDepth = scopeStack[scopeStack.length - 1].fnDepth;
          const bf = { node: n, isFn: false, fnDepth: curDepth, bindings: new Map() };
          const bindKind = n.init.kind === 'const' ? BIND.CONST : BIND.LET;
          const names = new Set();
          for (const d of (n.init.declarations || [])) {
            if (d && d.id) collectPatternIdentifiers(d.id, names);
          }
          for (const nm of names) declareInFrame(bf, nm, bindKind);
          scopeStack.push(bf);
          stack.push({ kind: 'pop_scope' });
        }
        if (n.body) stack.push({ kind: 'node', node: n.body });
        if (n.update) stack.push({ kind: 'node', node: n.update });
        if (n.test) stack.push({ kind: 'node', node: n.test });
        if (n.init) stack.push({ kind: 'node', node: n.init });
        continue;
      }
      case 'ForInStatement':
      case 'ForOfStatement': {
        if (n.left && n.left.type !== 'VariableDeclaration') {
          const written = new Set();
          collectWriteTargetNames(n.left, written);
          for (const nm of written) recordWrite(nm);
        }
        const isLex = !!(n.left && n.left.type === 'VariableDeclaration' &&
          (n.left.kind === 'let' || n.left.kind === 'const'));
        if (isLex) {
          const curDepth = scopeStack[scopeStack.length - 1].fnDepth;
          const bf = { node: n, isFn: false, fnDepth: curDepth, bindings: new Map() };
          const bindKind = n.left.kind === 'const' ? BIND.CONST : BIND.LET;
          const names = new Set();
          for (const d of (n.left.declarations || [])) {
            if (d && d.id) collectPatternIdentifiers(d.id, names);
          }
          for (const nm of names) declareInFrame(bf, nm, bindKind);
          stack.push({ kind: 'pop_scope' });
          if (n.body) stack.push({ kind: 'node', node: n.body });
          if (n.left) stack.push({ kind: 'node', node: n.left });
          stack.push({ kind: 'push_frame_direct', frame: bf });
          if (n.right) stack.push({ kind: 'node', node: n.right });
          continue;
        }
        if (n.body) stack.push({ kind: 'node', node: n.body });
        if (n.left) stack.push({ kind: 'node', node: n.left });
        if (n.right) stack.push({ kind: 'node', node: n.right });
        continue;
      }
      case 'CatchClause': {
        const curDepth = scopeStack[scopeStack.length - 1].fnDepth;
        const bf = { node: n, isFn: false, fnDepth: curDepth, bindings: new Map() };
        if (n.param) {
          const names = new Set();
          collectPatternIdentifiers(n.param, names);
          for (const nm of names) declareInFrame(bf, nm, BIND.LET);
        }
        scopeStack.push(bf);
        stack.push({ kind: 'pop_scope' });
        if (n.body) stack.push({ kind: 'node', node: n.body });
        if (n.param) stack.push({ kind: 'node', node: n.param });
        continue;
      }
      case 'AssignmentExpression': {
        const written = new Set();
        collectWriteTargetNames(n.left, written);
        for (const nm of written) recordWrite(nm);
        if (n.right) stack.push({ kind: 'node', node: n.right });
        if (n.left) stack.push({ kind: 'node', node: n.left });
        continue;
      }
      case 'UpdateExpression': {
        if (n.argument && n.argument.type === 'Identifier') {
          recordWrite(n.argument.name);
        }
        if (n.argument) stack.push({ kind: 'node', node: n.argument });
        continue;
      }
      default:
        break;
    }

    // Generic AST child traversal.
    const keys = Object.keys(n);
    for (let i = keys.length - 1; i >= 0; i--) {
      const k = keys[i];
      if (SKIP_KEYS.has(k)) continue;
      const v = n[k];
      if (!v) continue;
      if (Array.isArray(v)) {
        for (let j = v.length - 1; j >= 0; j--) {
          if (v[j] && typeof v[j] === 'object' && typeof v[j].type === 'string') {
            stack.push({ kind: 'node', node: v[j] });
          }
        }
      } else if (typeof v === 'object' && typeof v.type === 'string') {
        stack.push({ kind: 'node', node: v });
      }
    }
  }

  return boxedByScope;
}

// Legacy catch-all. Defaults to var-style (function-scoped).
function defineName(scope, name, reg) {
  defineHoisted(scope, name, reg, BIND.VAR);
}

// Walk frames innermost-outward; return the register only.
function lookupName(scope, name) {
  for (let i = scope.frames.length - 1; i >= 0; i--) {
    const b = scope.frames[i].bindings[name];
    if (b) return b.reg;
  }
  return null;
}

// Full lookup: returns the binding record ({reg, kind, frameId}) or null.
function lookupBinding(scope, name) {
  for (let i = scope.frames.length - 1; i >= 0; i--) {
    const b = scope.frames[i].bindings[name];
    if (b) return b;
  }
  return null;
}

// Look up a specific (frameId, name) slot inside a scope or snapshot.
function lookupSlotInScope(scope, frameId, name) {
  if (!scope || !scope.frames) return null;
  for (let i = scope.frames.length - 1; i >= 0; i--) {
    const f = scope.frames[i];
    if (f.id === frameId) {
      return f.bindings[name] || null;
    }
  }
  return null;
}

// Update (reassignment) — finds the nearest existing binding and
// replaces it with a fresh record. We do NOT mutate the existing
// binding object because scope snapshots hold shallow references
// to the same binding objects; mutating in place would retroactively
// change the captured then/else scopes used to emit phis.
//
// const reassignment is tolerated at the IR level (the transfer
// still tracks the new value), but the caller may want to raise an
// assumption about it. If no binding exists we create one in the
// nearest FUNCTION frame (implicit global in sloppy mode).
function updateName(scope, name, reg) {
  for (let i = scope.frames.length - 1; i >= 0; i--) {
    const f = scope.frames[i];
    const b = f.bindings[name];
    if (b) {
      f.bindings[name] = b.implicitGlobal
        ? { reg, kind: b.kind, frameId: f.id, implicitGlobal: true }
        : (b.boxed
          ? { reg, kind: b.kind, frameId: f.id, boxed: true }
          : { reg, kind: b.kind, frameId: f.id });
      return { frameIndex: i, kind: b.kind, frameId: f.id };
    }
  }
  const fi = nearestFunctionFrame(scope);
  const ff = scope.frames[fi];
  ff.bindings[name] = { reg, kind: BIND.VAR, frameId: ff.id, implicitGlobal: true };
  return { frameIndex: fi, kind: BIND.VAR, frameId: ff.id };
}

// --- Iterative AST walker -----------------------------------------------
//
// The builder drives a work stack of tasks. Each task is either:
//   { kind: 'stmt', node, block }    — lower a statement into `block`
//   { kind: 'expr', node, block,
//     resume: (reg, block) => void } — lower an expression, then call
//                                      resume with the resulting register
//                                      and the block the expression ended in
//   { kind: 'resume', fn, args }     — call a deferred resume fn
//
// Using a work stack keeps the builder non-recursive so deeply nested
// source cannot blow the call stack. All recursion in the builder
// bottoms out via tasks pushed onto `_work`.

function buildModule(source, filename) {
  const ast = parseModule(source, filename, { sourceType: 'script' });
  const module = createModule(filename || '<anon>');

  // Top-level program = an implicit function with no params.
  const topFn = createFunction(module, '<top>', []);
  module.top = topFn;

  const topScopeKey = { _topScope: true };
  const boxedByScope = computeMutatedCaptures([ast], topScopeKey, false);

  const scope = createScopeMap(module, topScopeKey);
  const entry = createBlock(module);
  topFn.cfg = { entry: entry.id, exit: null, blocks: new Map([[entry.id, entry]]) };

  const ctx = {
    module,
    filename,
    fn: topFn,
    scope,
    blocks: topFn.cfg.blocks,
    currentBlock: entry,
    assumptions: createIRAssumptions(module),
    // Stack of enclosing catch targets: when an instruction inside a
    // try body throws, control transfers to the top of this stack.
    // Empty means "uncaught → module exit".
    _catchStack: [],
    _loopStack: [],
    _finallyStack: [],
    _pendingLabels: null,
    _hoistedFnNodes: new Map(),
    _callInstrs: [],
    _nextSuperId: 1,
    _boxedByScope: boxedByScope,
  };

  lowerProgram(ctx, ast);
  return finalizeModule(module, ctx, entry);
}

// buildProjectModule(files, orderedNames, moduleName)
//
// Lowers a set of JavaScript files into ONE module whose top
// function's body is the concatenation of the files' top-level
// statements in the given order. Declarations in earlier files
// are visible to later files (shared module-level scope),
// matching the way a browser evaluates multiple `<script src>`
// tags into the same global scope.
//
// Each file is parsed independently so per-statement source
// locations (loc.file + loc.pos + loc.endPos) reference the
// ORIGINATING file, not a concatenated virtual source. The
// ctx.filename is switched per file before lowering its
// statements so `locFromNode(n, ctx.filename)` attributes each
// instruction to the right file.
//
// Files whose parse or lowering fails don't abort the whole
// module; the boundary catch in src/index.js already handles
// per-file errors. `buildProjectModule` itself is synchronous
// and throws on any parse error, matching `buildModule`'s
// semantics; the caller runs it inside its existing try/catch.
//
// Arguments:
//   files         — { [filename]: source } map
//   orderedNames  — Array<string> of filenames to lower, in order
//   moduleName    — display name for the module (the first
//                   filename in the list by default)
function buildProjectModule(files, orderedNames, moduleName, opts) {
  opts = opts || {};
  const module = createModule(moduleName || orderedNames[0] || '<project>');
  const topFn = createFunction(module, '<top>', []);
  module.top = topFn;

  const topScopeKey = { _topScope: true };
  const scope = createScopeMap(module, topScopeKey);
  const entry = createBlock(module);
  topFn.cfg = { entry: entry.id, exit: null, blocks: new Map([[entry.id, entry]]) };

  const ctx = {
    module,
    filename: moduleName || orderedNames[0] || '<project>',
    fn: topFn,
    scope,
    blocks: topFn.cfg.blocks,
    currentBlock: entry,
    assumptions: createIRAssumptions(module),
    _catchStack: [],
    _loopStack: [],
    _finallyStack: [],
    _pendingLabels: null,
    _hoistedFnNodes: new Map(),
    _callInstrs: [],
    _nextSuperId: 1,
    _moduleExports: new Map(),
    _moduleExportBoxed: new Map(),
    _projectFileSet: new Set(orderedNames),
    _boxedByScope: null,
  };

  // Parse all files first so cross-file top-level declarations
  // (var, let, const, class, function) share a single hoisted
  // top-level scope for classic scripts, or isolated per-module
  // frames with explicit import/export wiring for ES modules.
  const parsedFiles = [];
  for (const fname of orderedNames) {
    const src = files[fname];
    if (src == null) continue;
    const ast = parseModule(src, fname, { sourceType: 'script' });
    parsedFiles.push({ fname, ast });
  }
  ctx._boxedByScope = computeMutatedCaptures(
    parsedFiles.map(pf => pf.ast), topScopeKey, !!opts.isEsModuleGroup
  );

  ctx._work = [];
  if (opts.isEsModuleGroup) {
    for (let fi = parsedFiles.length - 1; fi >= 0; fi--) {
      const { fname, ast } = parsedFiles[fi];
      ctx._work.push({ kind: 'module_exit', fname });
      for (let i = ast.body.length - 1; i >= 0; i--) {
        ctx._work.push({ kind: 'prog_after_stmt' });
        ctx._work.push({ kind: 'lower_stmt', node: ast.body[i] });
      }
      ctx._work.push({ kind: 'module_enter', fname, bodyNodes: ast.body, astNode: ast });
    }
  } else {
    for (let fi = parsedFiles.length - 1; fi >= 0; fi--) {
      const { fname, ast } = parsedFiles[fi];
      for (let i = ast.body.length - 1; i >= 0; i--) {
        ctx._work.push({ kind: 'prog_after_stmt' });
        ctx._work.push({ kind: 'lower_stmt', node: ast.body[i] });
      }
      ctx._work.push({ kind: 'set_filename', filename: fname });
    }
    ctx._work.push({ kind: 'hoist_project_decls', parsedFiles });
  }
  drainWork(ctx);

  if (ctx.fn) {
    recordFinalSlotRegs(ctx.fn, ctx.scope);
    ctx.fn._finalScope = snapshotFinalBindings(ctx.scope);
  }

  return finalizeModule(module, ctx, entry);
}

// finalizeModule — shared tail logic between buildModule and
// buildProjectModule. Ensures the top function has an exit
// block, runs the closure-capture fixup, and returns the
// module for downstream analysis.
function finalizeModule(module, ctx, entry) {
  const topFn = module.top;

  // Ensure any hoisted FunctionDeclaration whose body wasn't
  // reached during statement lowering (e.g. inside a skipped
  // construct) still has a valid terminated CFG.
  if (ctx._hoistedFnNodes) {
    for (const [fnNode, shell] of ctx._hoistedFnNodes) {
      if (!shell.bodyLowered) {
        shell.bodyLowered = true;
        ctx._work = [];
        enqueueFunctionBody(ctx, shell.fn, fnNode);
        drainWork(ctx);
      }
    }
  }

  // Dispose any top-level `using` / `await using` resources before program exit.
  emitDisposeDownToDepth(ctx, 0);

  // Ensure the top-level function has an exit block: any fall-through
  // at the end of the program becomes an implicit `Return(undefined)`.
  if (ctx.currentBlock && !ctx.currentBlock.terminator) {
    const undefReg = newRegister(module);
    emit(module, ctx.currentBlock, {
      op: OP.CONST, dest: undefReg, value: undefined,
    }, null);
    emit(module, ctx.currentBlock, {
      op: OP.RETURN, value: undefReg,
    }, null);
  }
  topFn.cfg.exit = ctx.currentBlock ? ctx.currentBlock.id : entry.id;
  recordFinalSlotRegs(topFn, ctx.scope);
  topFn._finalScope = snapshotFinalBindings(ctx.scope);
  if (ctx._moduleExports) module._moduleExports = ctx._moduleExports;
  if (ctx._moduleExportBoxed) module._moduleExportBoxed = ctx._moduleExportBoxed;
  if (ctx._projectFileSet) module._projectFileSet = ctx._projectFileSet;

  // Ensure every reachable or dead block across every function
  // has a terminator (blocks created by afterStmtStep after the
  // last statement of a function/program can be left empty).
  for (const fn of module.functions) {
    if (!fn.cfg) continue;
    for (const [, block] of fn.cfg.blocks) {
      if (!block.terminator) {
        emit(module, block, { op: OP.UNREACHABLE }, null);
      }
    }
  }

  // Fixup closure captures and call-site live-slot maps.
  runCaptureFixup(module, ctx);

  validateModule(module);
  return module;
}

// Record all non-TDZ slot registers from a single scope frame
// onto `fn._finalSlotRegs` before that frame is popped.
function recordDyingFrameSlots(fn, frame) {
  if (!fn || !frame) return;
  if (!fn._finalSlotRegs) fn._finalSlotRegs = Object.create(null);
  for (const k in frame.bindings) {
    const b = frame.bindings[k];
    if (b && !b.tdz && b.reg != null) {
      fn._finalSlotRegs[fn.id + ':' + frame.id + ':' + k] = b.reg;
    }
  }
}

// Record all non-TDZ slot registers across every remaining frame
// in `scope` onto `fn._finalSlotRegs`.
function recordFinalSlotRegs(fn, scope) {
  if (!fn || !scope) return;
  for (const frame of scope.frames) {
    recordDyingFrameSlots(fn, frame);
  }
}

// runCaptureFixup — populate each OP.FUNC instruction's `captures`
// using the exact register live for each captured (frameId, name)
// slot AT THAT OP.FUNC SITE (preserving early-returned closures,
// pre-reassignment snapshots, and shadowed block-scoped `let`s),
// AND attach pruned `liveBindings` maps onto OP.CALL / OP.NEW
// instructions for captured slots so live mutations in the
// enclosing function are observed at call time without clobbering
// escaped or pre-mutation snapshots.
function runCaptureFixup(module, ctx) {
  const capturedSlots = new Set();
  for (const fn of module.functions) {
    if (!fn.captures || fn.captures.length === 0) continue;
    for (const c of fn.captures) {
      if (c.slotKey) capturedSlots.add(c.slotKey);
    }
  }

  for (const fn of module.functions) {
    const funcInstrs = fn._funcInstrs || (fn._funcInstr ? [fn._funcInstr] : []);
    if (fn.captures && fn.captures.length > 0) {
      for (const funcInstr of funcInstrs) {
        const emitScope = funcInstr._emitScope || null;
        funcInstr.captures = fn.captures.map(c => {
          const declaringFn = c.definingFn;
          const finalSlotReg = (declaringFn && declaringFn._finalSlotRegs && c.slotKey)
            ? (declaringFn._finalSlotRegs[c.slotKey] || null)
            : null;
          // Prefer the exact register bound to THIS (frameId, name)
          // slot at the OP.FUNC emission site (when initialized).
          let creationReg = null;
          if (emitScope && c.frameId != null) {
            const slotBinding = lookupSlotInScope(emitScope, c.frameId, c.name);
            if (slotBinding && !slotBinding.tdz && slotBinding.reg != null) {
              creationReg = slotBinding.reg;
            }
          }
          if (creationReg == null) {
            // Hoisted OP.FUNC emitted before a block/TDZ lexical init:
            // fall back to the slot's final register, or original capture reg.
            creationReg = finalSlotReg || c.outerReg;
          }
          return {
            slotKey: c.slotKey || null,
            outerReg: creationReg,
            finalOuterReg: finalSlotReg || creationReg,
            isTopSlot: !!(declaringFn && module.top && declaringFn.id === module.top.id),
            innerReg: c.innerReg,
          };
        });
      }
      // Update fn.captures metadata for consumers/tests that inspect it.
      for (const c of fn.captures) {
        const declaringFn = c.definingFn;
        const finalSlotReg = (declaringFn && declaringFn._finalSlotRegs && c.slotKey)
          ? (declaringFn._finalSlotRegs[c.slotKey] || null)
          : null;
        if (c.tdzAtCapture && finalSlotReg != null) {
          c.outerReg = finalSlotReg;
        }
      }
    }
    for (const funcInstr of funcInstrs) {
      delete funcInstr._emitScope;
    }
  }

  // Prune and attach `liveBindings` onto every recorded OP.CALL /
  // OP.NEW instruction for slots that are actually captured.
  const callInstrs = (ctx && ctx._callInstrs) || [];
  for (const entry of callInstrs) {
    const instr = entry.instr;
    if (capturedSlots.size > 0 && entry.scope && entry.fn) {
      let liveBindings = null;
      const fnId = entry.fn.id;
      for (const frame of entry.scope.frames) {
        for (const name in frame.bindings) {
          const b = frame.bindings[name];
          if (!b || b.tdz || b.reg == null) continue;
          const slotKey = fnId + ':' + frame.id + ':' + name;
          if (capturedSlots.has(slotKey)) {
            if (!liveBindings) liveBindings = Object.create(null);
            liveBindings[slotKey] = b.reg;
          }
        }
      }
      if (liveBindings) {
        instr.liveBindings = liveBindings;
      }
    }
  }
}

// --- Statement lowering (iterative) -------------------------------------
//
// The statement lowerer is driven by an explicit work stack on
// ctx._work. Each task is `{ kind, ... }` and maps to a step in the
// statement's lowering state machine. No lowering function recurses
// into another — they all push tasks instead.
//
// Tasks:
//   lower_stmt(node)         — dispatch a single statement node.
//   after_stmt               — post-statement bookkeeping (kill dead blocks).
//   block_enter              — push a scope frame for a block.
//   block_exit               — pop the scope frame.
//   if_after_then(ctx)       — resume an if-statement after the consequent.
//   if_after_else(ctx)       — resume an if-statement after the alternate.
//   if_merge(ctx)            — emit phi nodes at the merge block.
//   prog_after_stmt          — top-level post-statement dead-block handling.

function lowerProgram(ctx, programNode) {
  // Seed the work stack with a lower_stmt task for each top-level
  // statement, in reverse order so the bottom of the stack is the
  // first statement (LIFO: last pushed = first popped).
  ctx._work = [];
  for (let i = programNode.body.length - 1; i >= 0; i--) {
    ctx._work.push({ kind: 'prog_after_stmt' });
    ctx._work.push({ kind: 'lower_stmt', node: programNode.body[i] });
  }
  // Hoist var and function declarations at the program level so
  // they are visible to any earlier reference (matches JS's
  // hoisting semantics: `f(); function f(){}` and `x = 1; var x`
  // both work). The hoist task runs first because it's at the
  // bottom of the LIFO stack.
  ctx._work.push({ kind: 'hoist_decls', bodyNodes: programNode.body });
  drainWork(ctx);
  // Snapshot the top-level function's final scope so the
  // capture fixup pass can resolve module-level names.
  if (ctx.fn) {
    recordFinalSlotRegs(ctx.fn, ctx.scope);
    ctx.fn._finalScope = snapshotFinalBindings(ctx.scope);
  }
}

// drainWork — the central dispatch loop. Pops tasks from ctx._work
// and runs each; tasks may push more tasks. Terminates when the
// stack is empty.
function drainWork(ctx) {
  while (ctx._work.length > 0) {
    const task = ctx._work.pop();
    stepStmtTask(ctx, task);
  }
}

function stepStmtTask(ctx, task) {
  switch (task.kind) {
    case 'lower_stmt':           return lowerStatement(ctx, task.node);
    case 'block_enter': {
      pushBlockFrame(ctx.scope, ctx.module, task.scopeNode || null);
      if (task.bodyNodes) prebindDirectLexicals(ctx, task.bodyNodes);
      return;
    }
    case 'block_exit': {
      if (ctx.scope.frames.length > 0) {
        const dying = ctx.scope.frames[ctx.scope.frames.length - 1];
        emitDisposeForFrame(ctx, dying);
        if (ctx.fn) recordDyingFrameSlots(ctx.fn, dying);
      }
      popFrame(ctx.scope);
      return;
    }
    case 'set_filename':         ctx.filename = task.filename; return;
    case 'module_enter': {
      ctx.filename = task.fname;
      pushFunctionFrame(ctx.scope, ctx.module, task.astNode || null);
      if (ctx._moduleExports && !ctx._moduleExports.has(task.fname)) {
        ctx._moduleExports.set(task.fname, Object.create(null));
      }
      if (ctx._moduleExportBoxed && !ctx._moduleExportBoxed.has(task.fname)) {
        ctx._moduleExportBoxed.set(task.fname, new Set());
      }
      hoistDeclarationsStep(ctx, { bodyNodes: task.bodyNodes });
      return;
    }
    case 'module_exit': {
      if (ctx.scope.frames.length > 0) {
        const dying = ctx.scope.frames[ctx.scope.frames.length - 1];
        emitDisposeForFrame(ctx, dying);
        if (ctx.fn) recordDyingFrameSlots(ctx.fn, dying);
      }
      popFrame(ctx.scope);
      return;
    }
    case 'record_named_export_decl': {
      const exportsMap = ensureModuleExports(ctx, task.fname);
      const boxedSet = ctx._moduleExportBoxed ? ctx._moduleExportBoxed.get(task.fname) : null;
      const decl = task.decl;
      if (decl && (decl.type === 'FunctionDeclaration' || decl.type === 'ClassDeclaration') &&
          decl.id && decl.id.name) {
        const b = lookupBinding(ctx.scope, decl.id.name);
        if (b && b.reg != null) {
          exportsMap[decl.id.name] = b.reg;
          if (b.boxed && boxedSet) boxedSet.add(decl.id.name);
        }
      } else if (decl && decl.type === 'VariableDeclaration') {
        const names = new Set();
        for (const d of decl.declarations || []) {
          if (d && d.id) collectPatternIdentifiers(d.id, names);
        }
        for (const nm of names) {
          const b = lookupBinding(ctx.scope, nm);
          if (b && b.reg != null) {
            exportsMap[nm] = b.reg;
            if (b.boxed && boxedSet) boxedSet.add(nm);
          }
        }
      }
      return;
    }
    case 'record_default_export_decl': {
      const exportsMap = ensureModuleExports(ctx, task.fname);
      const boxedSet = ctx._moduleExportBoxed ? ctx._moduleExportBoxed.get(task.fname) : null;
      const b = lookupBinding(ctx.scope, task.name);
      if (b && b.reg != null) {
        exportsMap['default'] = b.reg;
        if (b.boxed && boxedSet) boxedSet.add('default');
      }
      return;
    }
    case 'after_stmt':           return afterStmtStep(ctx);
    case 'prog_after_stmt':      return progAfterStmtStep(ctx);
    case 'if_after_then':        return ifAfterThenStep(ctx, task);
    case 'if_after_else':        return ifAfterElseStep(ctx, task);
    case 'if_merge':             return ifMergeStep(ctx, task);
    case 'set_block':            ctx.currentBlock = task.block; return;
    case 'enter_function':       return enterFunctionStep(ctx, task);
    case 'leave_function':       return leaveFunctionStep(ctx, task);
    case 'hoist_decls':          return hoistDeclarationsStep(ctx, task);
    case 'hoist_project_decls':  return hoistProjectDeclarationsStep(ctx, task);
    case 'finish_loop_body':     return finishLoopBodyStep(ctx, task);
    case 'finish_do_while_cond': return finishDoWhileCondStep(ctx, task);
    case 'finish_labeled_stmt':  return finishLabeledStmtStep(ctx, task);
    case 'finish_try_body':      return finishTryBodyStep(ctx, task);
    case 'finish_try_catch':     return finishTryCatchStep(ctx, task);
    case 'finish_try_finally':   return finishTryFinallyStep(ctx, task);
    case 'leave_with':
      if (ctx._withStack && ctx._withStack.length > 0) ctx._withStack.pop();
      return;
    case 'begin_switch_case':    return beginSwitchCaseStep(ctx, task);
    case 'finish_switch':        return finishSwitchStep(ctx, task);
    case 'finish_switch_case':   return finishSwitchCaseStep(ctx, task);
    case 'finish_abrupt_return':   return finishAbruptReturnStep(ctx, task);
    case 'finish_abrupt_break':    return finishAbruptBreakStep(ctx, task);
    case 'finish_abrupt_continue': return finishAbruptContinueStep(ctx, task);
    case 'finish_abrupt_throw':    return finishAbruptThrowStep(ctx, task);
    default:
      throw new Error('ir: unknown statement task ' + task.kind);
  }
}

// --- Hoisting ----------------------------------------------------------
//
// `hoist_decls` pre-scans a list of statement AST nodes for:
//
//   1. VariableDeclarations with kind === 'var': pre-binds each
//      name (including destructuring pattern identifiers) to an
//      `undefined` concrete in the enclosing function frame.
//
//   2. Direct lexical declarations (`let`, `const`, `class`) in
//      this statement list: pre-binds each name as a TDZ
//      placeholder in the current frame so closures declared
//      earlier in the same block capture the lexical slot instead
//      of emitting GetGlobal.
//
//   3. FunctionDeclarations at this level (not inside inner
//      functions): creates each function shell, emits its hoisted
//      OP.FUNC in the entry block so earlier reads (e.g.
//      `addEventListener('click', fn); function fn(){}`) receive
//      a real Closure, and binds the name in the enclosing
//      function frame. The function's BODY is lowered when
//      lowerStatement reaches the FunctionDeclaration at its
//      source-order position (so enclosing block-scoped let/const
//      frames are active on _funcStack).
function hoistDeclarationsStep(ctx, task) {
  const bodyNodes = task.bodyNodes || [];
  // Step 1: pre-scan for var names and hoist them as undefined.
  const varNames = new Set();
  collectHoistedVarNames(bodyNodes, varNames);
  for (const name of varNames) {
    // Skip names that are already bound (e.g. parameter names).
    if (lookupBinding(ctx.scope, name)) continue;
    const reg = newRegister(ctx.module);
    emit(ctx.module, ctx.currentBlock, {
      op: OP.CONST, dest: reg, value: undefined,
    }, null);
    bindOrWriteBox(ctx, nearestFunctionFrame(ctx.scope), name, reg, BIND.VAR, null);
  }
  // Step 2: pre-bind direct lexical (let/const/class) names in the
  // current frame so earlier closures capture the lexical slot.
  prebindDirectLexicals(ctx, bodyNodes);

  // Step 3: pre-scan for FunctionDeclarations, create shells, and
  // emit hoisted OP.FUNC instructions at block entry.
  const fnDecls = [];
  collectHoistedFunctionDecls(bodyNodes, fnDecls);
  for (const fnNode of fnDecls) {
    hoistSingleFunctionDecl(ctx, fnNode, locFromNode(fnNode, ctx.filename));
  }
}

function hoistProjectDeclarationsStep(ctx, task) {
  const parsedFiles = task.parsedFiles || [];
  const savedFile = ctx.filename;
  // Step 1: hoist all var declarations across all project files.
  const varNames = new Set();
  for (const pf of parsedFiles) {
    collectHoistedVarNames(pf.ast.body, varNames);
  }
  for (const name of varNames) {
    if (lookupBinding(ctx.scope, name)) continue;
    const reg = newRegister(ctx.module);
    emit(ctx.module, ctx.currentBlock, {
      op: OP.CONST, dest: reg, value: undefined,
    }, null);
    bindOrWriteBox(ctx, nearestFunctionFrame(ctx.scope), name, reg, BIND.VAR, null);
  }
  // Step 2: pre-bind direct top-level lexical declarations across all files.
  for (const pf of parsedFiles) {
    prebindDirectLexicals(ctx, pf.ast.body);
  }
  // Step 3: hoist all FunctionDeclarations with per-file locations.
  for (const pf of parsedFiles) {
    ctx.filename = pf.fname;
    const fnDecls = [];
    collectHoistedFunctionDecls(pf.ast.body, fnDecls);
    for (const fnNode of fnDecls) {
      hoistSingleFunctionDecl(ctx, fnNode, locFromNode(fnNode, pf.fname));
    }
  }
  ctx.filename = savedFile;
}

function hoistSingleFunctionDecl(ctx, fnNode, loc) {
  if (!ctx._hoistedFnNodes) ctx._hoistedFnNodes = new Map();
  const shell = createHoistedFunctionShell(ctx, fnNode, loc);
  ctx._hoistedFnNodes.set(fnNode, shell);
  // Emit hoisted OP.FUNC at entry so forward references (including
  // callback registrations like `addEventListener('click', fn)`)
  // receive a valid Closure immediately.
  const funcInstr = {
    op: OP.FUNC,
    dest: shell.dest,
    functionId: shell.fn.id,
    captures: [],
    _emitScope: snapshotScope(ctx.scope),
  };
  emit(ctx.module, ctx.currentBlock, funcInstr, loc);
  shell.fn._funcInstr = funcInstr;
  shell.fn._funcInstrs.push(funcInstr);
  if (fnNode.id) {
    bindOrWriteBox(ctx, nearestFunctionFrame(ctx.scope), fnNode.id.name, shell.dest, BIND.FUNCTION, loc);
  }
}

// Pre-bind direct lexical declarations (let / const / class) in
// `bodyNodes` into the current innermost frame as TDZ placeholders.
function prebindDirectLexicals(ctx, bodyNodes) {
  if (!bodyNodes || bodyNodes.length === 0) return;
  const lexDecls = [];
  collectDirectLexicalNames(bodyNodes, lexDecls);
  const curFrame = ctx.scope.frames[ctx.scope.frames.length - 1];
  for (const d of lexDecls) {
    if (isBoxedSlot(ctx, curFrame, d.name)) {
      const undefReg = newRegister(ctx.module);
      emit(ctx.module, ctx.currentBlock, {
        op: OP.CONST, dest: undefReg, value: undefined,
      }, null);
      const boxReg = emitAllocBox(ctx, undefReg, null);
      defineLexicalTDZ(ctx.scope, d.name, boxReg, d.kind, true);
    } else {
      const placeholderReg = newRegister(ctx.module);
      defineLexicalTDZ(ctx.scope, d.name, placeholderReg, d.kind);
    }
  }
}

// Iteratively collect every bound Identifier name from a binding
// or assignment destructuring pattern.
function collectPatternIdentifiers(pattern, out) {
  if (!pattern) return;
  const stack = [pattern];
  while (stack.length > 0) {
    const p = stack.pop();
    if (!p) continue;
    if (p.type === 'Identifier') {
      out.add(p.name);
      continue;
    }
    if (p.type === 'AssignmentPattern') {
      stack.push(p.left);
      continue;
    }
    if (p.type === 'RestElement' || p.type === 'SpreadElement') {
      stack.push(p.argument);
      continue;
    }
    if (p.type === 'ObjectPattern' || p.type === 'ObjectExpression') {
      const props = p.properties || [];
      for (let i = props.length - 1; i >= 0; i--) {
        const prop = props[i];
        if (!prop) continue;
        if (prop.type === 'RestElement' || prop.type === 'SpreadElement') {
          stack.push(prop.argument);
        } else if (prop.value) {
          stack.push(prop.value);
        }
      }
      continue;
    }
    if (p.type === 'ArrayPattern' || p.type === 'ArrayExpression') {
      const elems = p.elements || [];
      for (let i = elems.length - 1; i >= 0; i--) {
        if (elems[i]) stack.push(elems[i]);
      }
      continue;
    }
  }
}

// Collect direct lexical declarations (let, const, class) in a
// statement list without descending into nested block scopes.
function collectDirectLexicalNames(nodes, out) {
  const seen = new Set();
  for (const raw of nodes) {
    if (!raw) continue;
    const n = ((raw.type === 'ExportNamedDeclaration' || raw.type === 'ExportDefaultDeclaration') && raw.declaration)
      ? raw.declaration
      : raw;
    if (n.type === 'VariableDeclaration' && (n.kind === 'let' || n.kind === 'const')) {
      const kind = n.kind === 'const' ? BIND.CONST : BIND.LET;
      const names = new Set();
      for (const d of n.declarations) {
        if (d && d.id) collectPatternIdentifiers(d.id, names);
      }
      for (const name of names) {
        if (!seen.has(name)) {
          seen.add(name);
          out.push({ name, kind });
        }
      }
    } else if (n.type === 'ClassDeclaration' && n.id && n.id.name) {
      if (!seen.has(n.id.name)) {
        seen.add(n.id.name);
        out.push({ name: n.id.name, kind: BIND.LET });
      }
    }
  }
}

// Collect var names from a statement list. Descends into nested
// BlockStatement / IfStatement / LabeledStatement / SwitchStatement
// / TryStatement (the places where `var` might appear), but
// stops at any function boundary.
function collectHoistedVarNames(nodes, out) {
  const stack = nodes.slice().reverse();
  while (stack.length > 0) {
    const n = stack.pop();
    if (!n) continue;
    if (n.type === 'ExportNamedDeclaration' && n.declaration) {
      stack.push(n.declaration);
      continue;
    }
    if (n.type === 'VariableDeclaration' && n.kind === 'var') {
      for (const d of n.declarations) {
        if (d && d.id) collectPatternIdentifiers(d.id, out);
      }
      continue;
    }
    if (n.type === 'BlockStatement') {
      for (let i = n.body.length - 1; i >= 0; i--) stack.push(n.body[i]);
      continue;
    }
    if (n.type === 'IfStatement') {
      if (n.alternate) stack.push(n.alternate);
      if (n.consequent) stack.push(n.consequent);
      continue;
    }
    if (n.type === 'LabeledStatement') {
      stack.push(n.body);
      continue;
    }
    if (n.type === 'WithStatement') {
      if (n.body) stack.push(n.body);
      continue;
    }
    if (n.type === 'ForStatement' || n.type === 'ForInStatement' ||
        n.type === 'ForOfStatement' || n.type === 'WhileStatement' ||
        n.type === 'DoWhileStatement') {
      const initDecl = n.init || n.left;
      if (initDecl && initDecl.type === 'VariableDeclaration' && initDecl.kind === 'var') {
        for (const d of initDecl.declarations) {
          if (d && d.id) collectPatternIdentifiers(d.id, out);
        }
      }
      if (n.body) stack.push(n.body);
      continue;
    }
    if (n.type === 'SwitchStatement') {
      for (const c of n.cases) {
        for (let i = c.consequent.length - 1; i >= 0; i--) stack.push(c.consequent[i]);
      }
      continue;
    }
    if (n.type === 'TryStatement') {
      if (n.block) stack.push(n.block);
      if (n.handler && n.handler.body) stack.push(n.handler.body);
      if (n.finalizer) stack.push(n.finalizer);
      continue;
    }
    // Function boundaries stop the walk: FunctionDeclaration /
    // FunctionExpression / ArrowFunctionExpression. We DO walk
    // into the function's body separately when we hoist it.
    // Other statement kinds (Expression, Return, Break, etc.)
    // don't contain `var` bindings we care about.
  }
}

// Collect FunctionDeclaration nodes at the current function's
// top level (not inside nested functions). Walks the same shape
// tree as collectHoistedVarNames but matches FunctionDeclaration
// instead. Order is preserved so hoisted functions appear in
// source-order in the IR.
function collectHoistedFunctionDecls(nodes, out) {
  // BFS to preserve source order at each level; DFS into blocks.
  const stack = nodes.slice().reverse();
  while (stack.length > 0) {
    const n = stack.pop();
    if (!n) continue;
    if ((n.type === 'ExportNamedDeclaration' || n.type === 'ExportDefaultDeclaration') && n.declaration) {
      stack.push(n.declaration);
      continue;
    }
    if (n.type === 'FunctionDeclaration') {
      out.push(n);
      continue;
    }
    if (n.type === 'BlockStatement') {
      for (let i = n.body.length - 1; i >= 0; i--) stack.push(n.body[i]);
      continue;
    }
    if (n.type === 'IfStatement') {
      if (n.alternate) stack.push(n.alternate);
      if (n.consequent) stack.push(n.consequent);
      continue;
    }
    if (n.type === 'LabeledStatement') { stack.push(n.body); continue; }
    if (n.type === 'WithStatement') { if (n.body) stack.push(n.body); continue; }
    if (n.type === 'ForStatement' || n.type === 'ForInStatement' ||
        n.type === 'ForOfStatement' || n.type === 'WhileStatement' ||
        n.type === 'DoWhileStatement') {
      if (n.body) stack.push(n.body);
      continue;
    }
    if (n.type === 'SwitchStatement') {
      for (const c of n.cases) {
        for (let i = c.consequent.length - 1; i >= 0; i--) stack.push(c.consequent[i]);
      }
      continue;
    }
    if (n.type === 'TryStatement') {
      if (n.block) stack.push(n.block);
      if (n.handler && n.handler.body) stack.push(n.handler.body);
      if (n.finalizer) stack.push(n.finalizer);
      continue;
    }
  }
}

function afterStmtStep(ctx) {
  if (ctx.currentBlock && isLiveOpenBlock(ctx.currentBlock) && ctx.currentBlock._hasMayThrow) {
    emitTryThrowCheck(ctx, null);
  }
  if (ctx.currentBlock && ctx.currentBlock.terminator) {
    const dead = createBlock(ctx.module);
    dead._dead = true;
    ctx.blocks.set(dead.id, dead);
    ctx.currentBlock = dead;
  }
}

function progAfterStmtStep(ctx) {
  afterStmtStep(ctx);
}

// lowerStatement now dispatches one statement and returns without
// recursing into child statements. Children are queued as tasks.
function lowerStatement(ctx, node) {
  if (!node) return;
  const loc = locFromNode(node, ctx.filename);
  switch (node.type) {
    case 'VariableDeclaration': return lowerVarDecl(ctx, node, loc);
    case 'ExpressionStatement': {
      lowerExpression(ctx, node.expression);
      return;
    }
    case 'BlockStatement':      return enqueueBlock(ctx, node);
    case 'IfStatement':         return beginIf(ctx, node, loc);
    case 'ReturnStatement':     return lowerReturn(ctx, node, loc);
    case 'FunctionDeclaration': {
      // Hoist_decls pre-reserved the function shell (fn record +
      // hoisted OP.FUNC). At the source-order declaration point
      // we emit a fresh OP.FUNC capturing post-init outer values
      // and enqueue the function's body lowering inside the
      // enclosing lexical block scope.
      return lowerFunctionDecl(ctx, node, loc);
    }
    case 'ClassDeclaration':
    case 'ClassExpression':    return lowerClassDeclaration(ctx, node, loc);
    case 'LabeledStatement':   return beginLabeled(ctx, node, loc);
    case 'WhileStatement':     return beginWhile(ctx, node, loc);
    case 'DoWhileStatement':   return beginDoWhile(ctx, node, loc);
    case 'ForStatement':       return beginFor(ctx, node, loc);
    case 'ForOfStatement':
    case 'ForInStatement':     return beginForInOf(ctx, node, loc);
    case 'BreakStatement':     return lowerBreak(ctx, node, loc);
    case 'ContinueStatement':  return lowerContinue(ctx, node, loc);
    case 'TryStatement':       return beginTry(ctx, node, loc);
    case 'ThrowStatement':     return lowerThrow(ctx, node, loc);
    case 'WithStatement':      return lowerWith(ctx, node, loc);
    case 'SwitchStatement':    return beginSwitch(ctx, node, loc);
    case 'ImportDeclaration':  return lowerImportDeclaration(ctx, node, loc);
    case 'ExportNamedDeclaration':   return lowerExportNamedDeclaration(ctx, node, loc);
    case 'ExportDefaultDeclaration': return lowerExportDefaultDeclaration(ctx, node, loc);
    case 'ExportAllDeclaration':     return lowerExportAllDeclaration(ctx, node, loc);
    case 'EmptyStatement':      return;
    case 'UnimplementedStatement': {
      const dest = newRegister(ctx.module);
      emit(ctx.module, ctx.currentBlock, {
        op: OP.OPAQUE,
        dest,
        reason: REASONS.UNIMPLEMENTED,
        details: 'statement kind not yet implemented: ' + (node.kind || 'unknown'),
        affects: null,
      }, loc);
      return;
    }
    default:
      return lowerUnimplementedStmt(ctx, node, loc);
  }
}

// Pure path resolution for local ES module relative/root-relative specifiers
// and fetched remote URL modules. Returns the matching key in `fileSet`
// (a Set or plain Object) or null.
function resolveRelativeModulePath(fromFile, specifier, fileSet) {
  if (!specifier || !fileSet) return null;
  let cleaned = String(specifier).trim();
  if (!cleaned) return null;
  const hasFile = (k) => (fileSet instanceof Set ? fileSet.has(k) : Object.prototype.hasOwnProperty.call(fileSet, k));

  // Direct hit (e.g. a fetched external URL `https://cdn.example/lib.js`
  // or custom-loaded package specifier already present in `fileSet`).
  if (hasFile(cleaned)) return cleaned;

  // Remote URL or relative import inside a fetched remote URL module.
  if (isHttpUrl(cleaned) || cleaned.startsWith('//') || isHttpUrl(fromFile)) {
    const resolvedUrl = resolveExternalUrl(cleaned, fromFile, null, 'es-import');
    if (resolvedUrl && hasFile(resolvedUrl)) return resolvedUrl;
    if (!cleaned.startsWith('./') && !cleaned.startsWith('../') && !cleaned.startsWith('/')) {
      return null;
    }
  }

  // Bare package specifiers (`"react"`, `"m"`) not in `fileSet` are external.
  if (!cleaned.startsWith('./') && !cleaned.startsWith('../') && !cleaned.startsWith('/')) {
    return null;
  }
  const qIdx = cleaned.indexOf('?');
  if (qIdx >= 0) cleaned = cleaned.slice(0, qIdx);
  const hIdx = cleaned.indexOf('#');
  if (hIdx >= 0) cleaned = cleaned.slice(0, hIdx);
  if (!cleaned) return null;
  const isRootRel = cleaned.startsWith('/');
  const baseParts = isRootRel
    ? []
    : String(fromFile || '').replace(/\\/g, '/').split('/').slice(0, -1);
  const relParts = cleaned.replace(/\\/g, '/').split('/');
  const out = baseParts.slice();
  for (const seg of relParts) {
    if (!seg || seg === '.') continue;
    if (seg === '..') {
      if (out.length > 0) out.pop();
    } else {
      out.push(seg);
    }
  }
  const base = out.join('/');
  if (!base) return null;
  const candidates = [
    base,
    base + '.js',
    base + '.mjs',
    base + '.cjs',
    base + '/index.js',
    base + '/index.mjs',
  ];
  for (const c of candidates) {
    if (hasFile(c)) return c;
  }
  return null;
}

function ensureModuleExports(ctx, fname) {
  if (!ctx._moduleExports) ctx._moduleExports = new Map();
  let map = ctx._moduleExports.get(fname);
  if (!map) {
    map = Object.create(null);
    ctx._moduleExports.set(fname, map);
  }
  return map;
}

function allocNamespaceObjectReg(ctx, depExports, loc) {
  const dest = newRegister(ctx.module);
  const fields = new Map();
  for (const k in depExports) {
    if (depExports[k] != null) fields.set(k, depExports[k]);
  }
  emit(ctx.module, ctx.currentBlock, {
    op: OP.ALLOC, dest, kind: 'Object', fields,
  }, loc);
  return dest;
}

function lowerImportDeclaration(ctx, node, loc) {
  const spec = node.source && typeof node.source.value === 'string' ? node.source.value : '';
  const targetFile = resolveRelativeModulePath(ctx.filename, spec, ctx._projectFileSet);
  const depExports = (targetFile && ctx._moduleExports) ? ctx._moduleExports.get(targetFile) : null;
  const specs = node.specifiers || [];
  if (!depExports) {
    // External or unbundled module import: emit an explicit soundness
    // assumption so callers see the boundary, and bind each imported
    // identifier to an Opaque register so downstream code still walks.
    const baseDest = newRegister(ctx.module);
    emit(ctx.module, ctx.currentBlock, {
      op: OP.OPAQUE,
      dest: baseDest,
      reason: REASONS.UNIMPLEMENTED,
      details: 'unresolved external module import: ' + JSON.stringify(spec),
      affects: null,
    }, loc);
    for (const s of specs) {
      if (s && s.local && s.local.name) {
        defineLexical(ctx.scope, s.local.name, baseDest, BIND.CONST);
      }
    }
    return;
  }
  const depBoxed = (targetFile && ctx._moduleExportBoxed) ? ctx._moduleExportBoxed.get(targetFile) : null;
  for (const s of specs) {
    if (!s || !s.local || !s.local.name) continue;
    if (s.type === 'ImportNamespaceSpecifier') {
      const nsReg = allocNamespaceObjectReg(ctx, depExports, loc);
      defineLexical(ctx.scope, s.local.name, nsReg, BIND.CONST);
    } else if (s.type === 'ImportDefaultSpecifier') {
      let reg = depExports['default'];
      const isBoxed = !!(depBoxed && depBoxed.has('default'));
      if (reg == null) {
        reg = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.CONST, dest: reg, value: undefined,
        }, loc);
      }
      defineLexical(ctx.scope, s.local.name, reg, BIND.CONST, isBoxed);
    } else if (s.type === 'ImportSpecifier') {
      const impName = s.imported && s.imported.name ? s.imported.name : s.local.name;
      let reg = depExports[impName];
      const isBoxed = !!(depBoxed && depBoxed.has(impName));
      if (reg == null) {
        reg = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.CONST, dest: reg, value: undefined,
        }, loc);
      }
      defineLexical(ctx.scope, s.local.name, reg, BIND.CONST, isBoxed);
    }
  }
}

function lowerExportNamedDeclaration(ctx, node, loc) {
  const exportsMap = ensureModuleExports(ctx, ctx.filename);
  if (node.declaration) {
    ctx._work.push({ kind: 'record_named_export_decl', decl: node.declaration, fname: ctx.filename });
    ctx._work.push({ kind: 'lower_stmt', node: node.declaration });
    return;
  }
  const specs = node.specifiers || [];
  if (node.source && typeof node.source.value === 'string') {
    const targetFile = resolveRelativeModulePath(ctx.filename, node.source.value, ctx._projectFileSet);
    const depExports = (targetFile && ctx._moduleExports) ? ctx._moduleExports.get(targetFile) : null;
    if (!depExports) {
      const dest = newRegister(ctx.module);
      emit(ctx.module, ctx.currentBlock, {
        op: OP.OPAQUE,
        dest,
        reason: REASONS.UNIMPLEMENTED,
        details: 'unresolved external module re-export: ' + JSON.stringify(node.source.value),
        affects: null,
      }, loc);
      for (const s of specs) {
        if (s && s.exported && s.exported.name) exportsMap[s.exported.name] = dest;
      }
      return;
    }
    for (const s of specs) {
      if (!s || !s.local || !s.exported) continue;
      if (depExports[s.local.name] != null) {
        exportsMap[s.exported.name] = depExports[s.local.name];
      }
    }
    return;
  }
  const boxedSet = ctx._moduleExportBoxed ? ctx._moduleExportBoxed.get(ctx.filename) : null;
  for (const s of specs) {
    if (!s || !s.local || !s.exported) continue;
    const b = lookupBinding(ctx.scope, s.local.name);
    if (b && b.reg != null) {
      exportsMap[s.exported.name] = b.reg;
      if (b.boxed && boxedSet) boxedSet.add(s.exported.name);
    }
  }
}

function lowerExportDefaultDeclaration(ctx, node, loc) {
  const exportsMap = ensureModuleExports(ctx, ctx.filename);
  const decl = node.declaration;
  if (!decl) return;
  if ((decl.type === 'FunctionDeclaration' || decl.type === 'ClassDeclaration') &&
      decl.id && decl.id.name) {
    ctx._work.push({ kind: 'record_default_export_decl', name: decl.id.name, fname: ctx.filename });
    ctx._work.push({ kind: 'lower_stmt', node: decl });
    return;
  }
  const reg = lowerExpression(ctx, decl);
  exportsMap['default'] = reg;
}

function lowerExportAllDeclaration(ctx, node, loc) {
  const exportsMap = ensureModuleExports(ctx, ctx.filename);
  const spec = node.source && typeof node.source.value === 'string' ? node.source.value : '';
  const targetFile = resolveRelativeModulePath(ctx.filename, spec, ctx._projectFileSet);
  const depExports = (targetFile && ctx._moduleExports) ? ctx._moduleExports.get(targetFile) : null;
  if (!depExports) {
    const dest = newRegister(ctx.module);
    emit(ctx.module, ctx.currentBlock, {
      op: OP.OPAQUE,
      dest,
      reason: REASONS.UNIMPLEMENTED,
      details: 'unresolved external module export *: ' + JSON.stringify(spec),
      affects: null,
    }, loc);
    if (node.exported && node.exported.name) exportsMap[node.exported.name] = dest;
    return;
  }
  if (node.exported && node.exported.name) {
    exportsMap[node.exported.name] = allocNamespaceObjectReg(ctx, depExports, loc);
    return;
  }
  for (const k in depExports) {
    if (k === 'default') continue;
    exportsMap[k] = depExports[k];
  }
}

// Enqueue a BlockStatement's body: push block_enter (with direct
// lexical pre-binding), then each statement in reverse order
// (each followed by after_stmt), then block_exit at the bottom.
function enqueueBlock(ctx, node) {
  // LIFO order: we want the first body stmt to run first, so push
  // block_exit first, then each stmt in reverse with after_stmt.
  ctx._work.push({ kind: 'block_exit' });
  for (let i = node.body.length - 1; i >= 0; i--) {
    ctx._work.push({ kind: 'after_stmt' });
    ctx._work.push({ kind: 'lower_stmt', node: node.body[i] });
  }
  ctx._work.push({ kind: 'block_enter', bodyNodes: node.body, scopeNode: node });
}

// --- If statement -------------------------------------------------------
//
// Lowering produces: predBlock (Branch), thenBlock, elseBlock?,
// mergeBlock. The consequent and alternate are lowered as child
// statement tasks that run in between the phase transitions.

function beginIf(ctx, node, loc) {
  const condReg = lowerExpression(ctx, node.test);
  if (ctx.currentBlock && ctx.currentBlock._hasMayThrow) emitTryThrowCheck(ctx, loc);
  const predBlock = ctx.currentBlock;
  const predLive = isLiveOpenBlock(predBlock);

  const thenBlock = createBlock(ctx.module);
  ctx.blocks.set(thenBlock.id, thenBlock);

  const elseBlock = node.alternate ? createBlock(ctx.module) : null;
  if (elseBlock) {
    ctx.blocks.set(elseBlock.id, elseBlock);
  }

  const mergeBlock = createBlock(ctx.module);
  ctx.blocks.set(mergeBlock.id, mergeBlock);

  if (predLive) {
    addEdge(predBlock, thenBlock);
    if (elseBlock) addEdge(predBlock, elseBlock);
    else addEdge(predBlock, mergeBlock);
    emit(ctx.module, predBlock, {
      op: OP.BRANCH,
      cond: condReg,
      trueTarget: thenBlock.id,
      falseTarget: elseBlock ? elseBlock.id : mergeBlock.id,
    }, loc);
  } else {
    thenBlock._dead = true;
    if (elseBlock) elseBlock._dead = true;
    mergeBlock._dead = true;
  }

  // Snapshot the scope for phi generation at the merge.
  const entryScope = snapshotScope(ctx.scope);

  const ifCtx = {
    startLoc: loc,
    predBlock,
    thenBlock,
    elseBlock,
    mergeBlock,
    entryScope,
    thenExitBlock: null,
    thenScope: null,
    elseExitBlock: null,
    elseScope: null,
  };

  ctx._work.push({ kind: 'if_merge', ifCtx });
  if (elseBlock) {
    ctx._work.push({ kind: 'if_after_else', ifCtx });
    ctx._work.push({ kind: 'after_stmt' });
    ctx._work.push({ kind: 'lower_stmt', node: node.alternate });
    ctx._work.push({ kind: 'if_after_then', ifCtx, hasElse: true });
  } else {
    ctx._work.push({ kind: 'if_after_then', ifCtx, hasElse: false });
  }
  ctx._work.push({ kind: 'after_stmt' });
  ctx._work.push({ kind: 'lower_stmt', node: node.consequent });
  ctx.currentBlock = thenBlock;
}

function ifAfterThenStep(ctx, task) {
  const c = task.ifCtx;
  c.thenExitBlock = ctx.currentBlock;
  c.thenScope = snapshotScope(ctx.scope);
  restoreScope(ctx.scope, c.entryScope);
  if (isLiveOpenBlock(c.thenExitBlock)) {
    emit(ctx.module, c.thenExitBlock, {
      op: OP.JUMP, target: c.mergeBlock.id,
    }, null);
    addEdge(c.thenExitBlock, c.mergeBlock);
  }
  if (task.hasElse) {
    ctx.currentBlock = c.elseBlock;
  } else {
    ctx.currentBlock = c.mergeBlock;
  }
}

function ifAfterElseStep(ctx, task) {
  const c = task.ifCtx;
  c.elseExitBlock = ctx.currentBlock;
  c.elseScope = snapshotScope(ctx.scope);
  restoreScope(ctx.scope, c.entryScope);
  if (isLiveOpenBlock(c.elseExitBlock)) {
    emit(ctx.module, c.elseExitBlock, {
      op: OP.JUMP, target: c.mergeBlock.id,
    }, null);
    addEdge(c.elseExitBlock, c.mergeBlock);
  }
  ctx.currentBlock = c.mergeBlock;
}

function ifMergeStep(ctx, task) {
  const c = task.ifCtx;
  const loc = c.startLoc;
  // Determine which predecessor scopes actually reach the merge block
  // (excluding branches that terminated via return/throw/break/continue).
  const rawPhiBlocks = c.elseExitBlock
    ? [[c.thenExitBlock, c.thenScope], [c.elseExitBlock, c.elseScope]]
    : [[c.thenExitBlock, c.thenScope], [c.predBlock, c.entryScope]];
  const phiBlocks = rawPhiBlocks.filter(
    ([exitBlock]) => exitBlock && exitBlock.succs.includes(c.mergeBlock.id)
  );
  if (phiBlocks.length === 0) {
    c.mergeBlock._dead = true;
    return;
  }

  const allNames = new Set();
  for (const [, s] of phiBlocks) {
    for (const k of allNamesInSnapshot(s)) allNames.add(k);
  }
  for (const name of allNames) {
    const incoming = [];
    for (const [exitBlock, exitScope] of phiBlocks) {
      const reg = lookupInSnapshot(exitScope, name);
      if (reg != null) incoming.push({ pred: exitBlock.id, value: reg });
    }
    if (incoming.length === 0) continue;
    const first = incoming[0].value;
    const allSame = incoming.every(i => i.value === first);
    if (allSame) {
      updateName(ctx.scope, name, first);
      continue;
    }
    const dest = newRegister(ctx.module);
    emit(ctx.module, c.mergeBlock, {
      op: OP.PHI, dest, incoming,
    }, loc);
    updateName(ctx.scope, name, dest);
  }
}

// --- Class lowering -----------------------------------------------------
//
// A class desugars into:
//   1. A heap-allocated Class object (`classObjReg`) storing:
//        __ctor__        — constructor closure
//        __parent__      — parent class register (when `extends` is present)
//        __proto_<name>  — instance methods (installed root-to-leaf on
//                          instances by applyNew and resolved by `super.m`)
//        <staticName>    — static methods & static fields
//   2. A constructor function whose body runs instance field
//      initializers (placed after top-level `super(...)` when
//      present) and the user constructor body.
//   3. Static initialization blocks (`static { ... }`) invoked in
//      source order with `this` bound to `classObjReg`.

// Helper: detect whether a constructor body contains an explicit
// `super(...)` call (stopping at nested function boundaries),
// and return the top-level statement index of the first one (or -1).
function findSuperCallInfo(stmts) {
  let hasSuper = false;
  let firstTopIdx = -1;
  for (let idx = 0; idx < stmts.length; idx++) {
    const stack = [stmts[idx]];
    let foundHere = false;
    while (stack.length > 0) {
      const n = stack.pop();
      if (!n || typeof n !== 'object') continue;
      if (n.type === 'FunctionDeclaration' || n.type === 'FunctionExpression' ||
          n.type === 'ArrowFunctionExpression' || n.type === 'ClassDeclaration' ||
          n.type === 'ClassExpression') {
        continue;
      }
      if (n.type === 'CallExpression' && n.callee && n.callee.type === 'Super') {
        foundHere = true;
        break;
      }
      for (const k in n) {
        if (k === 'loc' || k === 'type' || k === 'start' || k === 'end') continue;
        const v = n[k];
        if (!v || typeof v !== 'object') continue;
        if (Array.isArray(v)) {
          for (let i = v.length - 1; i >= 0; i--) {
            if (v[i] && typeof v[i] === 'object') stack.push(v[i]);
          }
        } else {
          stack.push(v);
        }
      }
    }
    if (foundHere) {
      hasSuper = true;
      if (firstTopIdx === -1) firstTopIdx = idx;
    }
  }
  return { hasSuper, firstTopIdx };
}

function manglePrivateKey(ctx, propName) {
  if (typeof propName !== 'string') return propName;
  let prefix = '';
  let suffix = '';
  let raw = propName;
  if (propName.startsWith('__get_#') && propName.endsWith('__')) {
    prefix = '__get_';
    suffix = '__';
    raw = propName.slice(6, -2);
  } else if (propName.startsWith('__set_#') && propName.endsWith('__')) {
    prefix = '__set_';
    suffix = '__';
    raw = propName.slice(6, -2);
  } else if (!propName.startsWith('#')) {
    return propName;
  }
  const stack = ctx._privateScopeStack;
  if (stack) {
    for (let i = stack.length - 1; i >= 0; i--) {
      if (stack[i] && stack[i].names && stack[i].names.has(raw)) {
        return prefix + '__priv_' + stack[i].id + '_' + raw + suffix;
      }
    }
  }
  return propName;
}

function staticKeyNameOf(m) {
  if (!m || !m.key || m.computed) return null;
  if (m.key.type === 'Identifier') return m.key.name;
  if (m.key.type === 'Literal') return String(m.key.value);
  return null;
}

// Lower a class body once its optional `parentReg` has already
// been evaluated (used by both ClassDeclaration and iterative
// ClassExpression lowering). Returns `classObjReg`.
function emitClassFromParent(ctx, node, parentReg, loc) {
  const className = node.id && node.id.name;
  const isDecl = node.type === 'ClassDeclaration';

  // If `extends` is present, bind a synthetic local holding the
  // parent class register so methods and constructor can capture
  // it for `super(...)` and `super.method(...)`.
  let superBindingName = null;
  if (parentReg != null) {
    superBindingName = '__super_class_' + (ctx._nextSuperId++);
    defineLexical(ctx.scope, superBindingName, parentReg, BIND.CONST);
  }

  const members = (node.body && node.body.body) || [];
  let ctorDef = null;
  const instanceMethods = [];
  const instanceFields = [];
  const staticItems = [];
  const privateNames = new Set();
  for (const m of members) {
    if (!m) continue;
    const rawKey = staticKeyNameOf(m);
    if (rawKey) {
      if (rawKey.startsWith('#')) privateNames.add(rawKey);
      else if ((rawKey.startsWith('__get_#') || rawKey.startsWith('__set_#')) && rawKey.endsWith('__')) {
        privateNames.add(rawKey.slice(6, -2));
      }
    }
    if (m.type === 'MethodDefinition' && m.kind === 'constructor') {
      ctorDef = m;
      continue;
    }
    if (m.type === 'StaticBlock') {
      staticItems.push({ kind: 'block', m });
      continue;
    }
    if (m.type === 'MethodDefinition') {
      if (m.static) staticItems.push({ kind: 'member', m });
      else instanceMethods.push(m);
      continue;
    }
    if (m.type === 'PropertyDefinition') {
      if (m.static) staticItems.push({ kind: 'member', m });
      else instanceFields.push(m);
      continue;
    }
    if (m.type === 'UnimplementedClassMember') {
      ctx.assumptions.raise(
        REASONS.UNIMPLEMENTED,
        'class member kind `' + m.kind + '` not yet modeled',
        loc
      );
      continue;
    }
  }

  let privateScope = null;
  if (privateNames.size > 0) {
    ctx._nextPrivateClassId = (ctx._nextPrivateClassId || 0) + 1;
    privateScope = { id: 'c' + ctx._nextPrivateClassId, names: privateNames };
  }
  const outerPrivStack = ctx._privateScopeStack ? ctx._privateScopeStack.slice() : [];
  const classPrivStack = privateScope ? outerPrivStack.concat([privateScope]) : outerPrivStack;
  const savedPrivStack = ctx._privateScopeStack;
  ctx._privateScopeStack = classPrivStack;

  // Build synthetic instance field assignments (`this.field = init`
  // or `this[computedKey] = init`). Instance methods live on
  // `classObjReg` as `__proto_<key>` and are installed onto
  // instances root-to-leaf by `applyNew` before constructors run.
  const instanceFieldAssigns = [];
  for (const m of instanceFields) {
    const valueNode = m.value || { type: 'Literal', value: undefined };
    const keyName = staticKeyNameOf(m);
    if (keyName != null) {
      instanceFieldAssigns.push(mkExprStmt(mkAssignThis(manglePrivateKey(ctx, keyName), valueNode, loc)));
    } else if (m.computed && m.key) {
      instanceFieldAssigns.push(mkExprStmt(mkAssignThisComputed(m.key, valueNode)));
    }
  }

  const origCtorBody = ctorDef && ctorDef.value && ctorDef.value.body
    && ctorDef.value.body.body
    ? ctorDef.value.body.body
    : [];
  const ctorParams = ctorDef && ctorDef.value ? ctorDef.value.params : [];
  const superInfo = parentReg != null
    ? findSuperCallInfo(origCtorBody)
    : { hasSuper: false, firstTopIdx: -1 };

  let combinedCtorBody;
  if (superInfo.firstTopIdx >= 0 && instanceFieldAssigns.length > 0) {
    // JS semantics: instance fields initialize right after `super(...)`.
    combinedCtorBody = origCtorBody.slice(0, superInfo.firstTopIdx + 1)
      .concat(instanceFieldAssigns)
      .concat(origCtorBody.slice(superInfo.firstTopIdx + 1));
  } else {
    combinedCtorBody = instanceFieldAssigns.concat(origCtorBody);
  }

  const syntheticBody = {
    type: 'BlockStatement',
    body: combinedCtorBody,
    loc: node.body ? node.body.loc : null,
    start: node.start || 0,
    end: node.end || 0,
  };

  const syntheticDecl = {
    type: 'FunctionDeclaration',
    id: className ? { type: 'Identifier', name: className, loc: node.id ? node.id.loc : null, start: node.id ? node.id.start : 0, end: node.id ? node.id.end : 0 } : null,
    params: ctorParams,
    body: syntheticBody,
    async: false,
    generator: false,
    loc: node.loc,
    start: node.start || 0,
    end: node.end || 0,
  };

  // Allocate the class object FIRST and bind `className` immediately
  // so methods/static blocks inside the class capture `classObjReg`.
  const classObjReg = newRegister(ctx.module);
  emit(ctx.module, ctx.currentBlock, {
    op: OP.ALLOC,
    dest: classObjReg,
    kind: 'Class',
    className: className || null,
    fields: new Map(),   // populated via SetProp below
  }, loc);

  // For ClassDeclaration, bind in the current lexical frame (or
  // update pre-bound TDZ slot). For named ClassExpression, store
  // the class object under a hidden synthetic binding and inject
  // `className` only into the class's own methods/ctor/static blocks
  // so outer scope is never polluted and `const C = class Foo {}`
  // binds `C` in the right frame.
  let classExprSelf = null;
  if (className) {
    if (isDecl) {
      bindOrWriteBox(ctx, ctx.scope.frames.length - 1, className, classObjReg, BIND.LET, loc);
    } else {
      const hiddenName = '__class_expr_' + (ctx._nextSuperId++);
      defineLexical(ctx.scope, hiddenName, classObjReg, BIND.CONST);
      classExprSelf = { name: className, hiddenName };
    }
  }

  const ctorReg = lowerFunctionDecl(ctx, syntheticDecl, loc, {
    bindOuter: false,
    superBindingName,
    hasExplicitSuper: superInfo.hasSuper,
    classExprSelf,
    privateScopeStack: classPrivStack,
    origNode: ctorDef ? ctorDef.value : null,
  });

  emit(ctx.module, ctx.currentBlock, {
    op: OP.SET_PROP,
    object: classObjReg,
    propName: '__ctor__',
    value: ctorReg,
  }, loc);
  if (parentReg != null) {
    emit(ctx.module, ctx.currentBlock, {
      op: OP.SET_PROP,
      object: classObjReg,
      propName: '__parent__',
      value: parentReg,
    }, loc);
  }

  // Emit instance methods (both static-key and computed-key, including
  // `[Symbol.iterator]()` and `get [k]()`) onto `classObjReg` under
  // `__proto_<key>` at class-definition time so `applyNew` installs
  // them root-to-leaf and `super` resolves ancestor methods cleanly.
  for (const m of instanceMethods) {
    if (!m.value) continue;
    const methodLoc = locFromNode(m, ctx.filename);
    const keyName = staticKeyNameOf(m);
    if (keyName != null) {
      const mangledKey = manglePrivateKey(ctx, keyName);
      const methodReg = lowerFunctionExprNode(ctx, m.value, methodLoc, {
        superBindingName,
        classExprSelf,
        privateScopeStack: classPrivStack,
      });
      emit(ctx.module, ctx.currentBlock, {
        op: OP.SET_PROP,
        object: classObjReg,
        propName: '__proto_' + mangledKey,
        value: methodReg,
      }, methodLoc);
    } else if (m.computed && m.key) {
      const keyReg = lowerExpression(ctx, m.key);
      const methodReg = lowerFunctionExprNode(ctx, m.value, methodLoc, {
        superBindingName,
        classExprSelf,
        privateScopeStack: classPrivStack,
      });
      emit(ctx.module, ctx.currentBlock, {
        op: OP.SET_INDEX,
        object: classObjReg,
        key: keyReg,
        value: methodReg,
        isProtoMethod: true,
        accessorKind: (m.kind === 'get' || m.kind === 'set') ? m.kind : null,
      }, methodLoc);
    }
  }

  // Emit static members and `static { ... }` blocks in source order.
  for (const item of staticItems) {
    const m = item.m;
    const itemLoc = locFromNode(m, ctx.filename);
    if (item.kind === 'block') {
      const staticBlockDecl = {
        type: 'FunctionDeclaration',
        id: null,
        params: [],
        body: {
          type: 'BlockStatement',
          body: m.body || [],
          loc: m.loc || loc,
          start: m.start || 0,
          end: m.end || 0,
        },
        async: false,
        generator: false,
        loc: m.loc || loc,
        start: m.start || 0,
        end: m.end || 0,
      };
      const blockFnReg = lowerFunctionDecl(ctx, staticBlockDecl, itemLoc, {
        bindOuter: false,
        superBindingName,
        classExprSelf,
        privateScopeStack: classPrivStack,
        origNode: m,
      });
      const callDest = newRegister(ctx.module);
      const callInstr = {
        op: OP.CALL,
        dest: callDest,
        callee: blockFnReg,
        args: [],
        thisArg: classObjReg,
        methodName: null,
        calleeName: null,
        spreadAt: null,
      };
      emit(ctx.module, ctx.currentBlock, callInstr, itemLoc);
      recordCallInstr(ctx, callInstr);
      continue;
    }

    let valueReg;
    if (m.type === 'MethodDefinition') {
      valueReg = lowerFunctionExprNode(ctx, m.value, itemLoc, {
        superBindingName,
        classExprSelf,
        privateScopeStack: classPrivStack,
      });
    } else {
      valueReg = m.value ? lowerExpression(ctx, m.value) : emitUndefinedConst(ctx, itemLoc);
    }

    const keyName = staticKeyNameOf(m);
    if (keyName != null) {
      emit(ctx.module, ctx.currentBlock, {
        op: OP.SET_PROP,
        object: classObjReg,
        propName: manglePrivateKey(ctx, keyName),
        value: valueReg,
      }, itemLoc);
    } else if (m.computed && m.key) {
      const keyReg = lowerExpression(ctx, m.key);
      emit(ctx.module, ctx.currentBlock, {
        op: OP.SET_INDEX,
        object: classObjReg,
        key: keyReg,
        value: valueReg,
        accessorKind: (m.kind === 'get' || m.kind === 'set') ? m.kind : null,
      }, itemLoc);
    }
  }

  ctx._privateScopeStack = savedPrivStack;
  return classObjReg;
}

function lowerClassDeclaration(ctx, node, loc) {
  let parentReg = null;
  if (node.superClass) {
    parentReg = lowerExpression(ctx, node.superClass);
  }
  const classObjReg = emitClassFromParent(ctx, node, parentReg, loc);
  if (node.type === 'ClassExpression' && ctx._classExprResult != null) {
    ctx._classExprResult = classObjReg;
  }
}

function emitUndefinedConst(ctx, loc) {
  const reg = newRegister(ctx.module);
  emit(ctx.module, ctx.currentBlock, {
    op: OP.CONST, dest: reg, value: undefined,
  }, loc);
  return reg;
}

// Synthesis helpers for the class desugaring — build tiny AST
// snippets that mirror `this.key = value;`. Because the class
// desugaring creates nodes programmatically, we leave `loc` as
// null: locFromNode returns a safe `{file: filename, line: 0,
// ...}` placeholder when loc is absent.
function mkExprStmt(expr) {
  return {
    type: 'ExpressionStatement',
    expression: expr,
    loc: null,
    start: 0, end: 0,
  };
}

function mkAssignThis(key, valueNode /*, loc */) {
  return {
    type: 'AssignmentExpression',
    operator: '=',
    left: {
      type: 'MemberExpression',
      object: { type: 'ThisExpression', loc: null, start: 0, end: 0 },
      property: { type: 'Identifier', name: key, loc: null, start: 0, end: 0 },
      computed: false,
      optional: false,
      loc: null, start: 0, end: 0,
    },
    right: valueNode,
    loc: null, start: 0, end: 0,
  };
}

function mkAssignThisComputed(keyExpr, valueNode) {
  return {
    type: 'AssignmentExpression',
    operator: '=',
    left: {
      type: 'MemberExpression',
      object: { type: 'ThisExpression', loc: null, start: 0, end: 0 },
      property: keyExpr,
      computed: true,
      optional: false,
      loc: null, start: 0, end: 0,
    },
    right: valueNode,
    loc: null, start: 0, end: 0,
  };
}

// Helper: true iff `block` is live (reachable) and has no terminator yet.
function isLiveOpenBlock(block) {
  return !!(block && !block.terminator && !block._dead);
}

// Trim a scope snapshot down to `depth` frames so block-local
// `let`/`const` bindings inside exited inner blocks never leak
// into outer loop/switch/label merge Phis.
function trimSnapshotToDepth(snap, depth) {
  if (!snap || !snap.frames) return snap;
  if (snap.frames.length <= depth) return snap;
  return { frames: snap.frames.slice(0, depth) };
}

// --- Labeled statements -------------------------------------------------
//
// `a: b: stmt`: collect stacked labels iteratively. If the inner
// statement is a loop or `switch`, pass the labels to its entry on
// `ctx._loopStack`. Otherwise push a labeled-block break target
// onto `ctx._loopStack` and reconcile `break <label>` at its exit.
function beginLabeled(ctx, node, loc) {
  const labels = [];
  let cur = node;
  while (cur && cur.type === 'LabeledStatement') {
    if (cur.label && cur.label.name) labels.push(cur.label.name);
    cur = cur.body;
  }
  if (!cur) return;
  if (cur.type === 'WhileStatement' || cur.type === 'DoWhileStatement' ||
      cur.type === 'ForStatement' || cur.type === 'ForInStatement' ||
      cur.type === 'ForOfStatement' || cur.type === 'SwitchStatement') {
    ctx._pendingLabels = labels;
    ctx._work.push({ kind: 'lower_stmt', node: cur });
    return;
  }
  const exitBlock = createBlock(ctx.module);
  ctx.blocks.set(exitBlock.id, exitBlock);
  const entryScope = snapshotScope(ctx.scope);
  const exitScopeDepth = ctx.scope.frames.length;
  if (!ctx._loopStack) ctx._loopStack = [];
  ctx._loopStack.push({
    isLabeledBlock: true,
    labels,
    exitBlock,
    continueTarget: null,
    breakSources: [],
    exitScopeDepth,
    finallyDepth: ctx._finallyStack ? ctx._finallyStack.length : 0,
    catchDepth: ctx._catchStack ? ctx._catchStack.length : 0,
  });
  ctx._work.push({
    kind: 'finish_labeled_stmt',
    exitBlock,
    entryScope,
    exitScopeDepth,
    loc,
  });
  ctx._work.push({ kind: 'after_stmt' });
  ctx._work.push({ kind: 'lower_stmt', node: cur });
}

function finishLabeledStmtStep(ctx, task) {
  const entry = ctx._loopStack.pop();
  const bodyExitBlock = ctx.currentBlock;
  const bodyExitScope = trimSnapshotToDepth(snapshotScope(ctx.scope), task.exitScopeDepth);
  const preds = [];
  if (isLiveOpenBlock(bodyExitBlock)) {
    emit(ctx.module, bodyExitBlock, {
      op: OP.JUMP, target: task.exitBlock.id,
    }, task.loc);
    addEdge(bodyExitBlock, task.exitBlock);
    preds.push({ block: bodyExitBlock, scope: bodyExitScope });
  }
  for (const src of entry.breakSources || []) {
    preds.push({
      block: src.block,
      scope: trimSnapshotToDepth(src.scope, task.exitScopeDepth),
    });
  }
  ctx.currentBlock = task.exitBlock;
  restoreScope(ctx.scope, task.entryScope);
  if (preds.length > 0) {
    emitScopePhis(ctx, task.exitBlock, preds, task.loc);
  } else {
    task.exitBlock._dead = true;
  }
}

// --- Loop lowering ------------------------------------------------------
//
// All loop forms share the same CFG backbone:
//
//   predBlock (falls through) → headerBlock (branch on cond)
//     condExitBlock.trueTarget  = bodyBlock
//     condExitBlock.falseTarget = exitBlock
//   bodyBlock → ... → headerBlock  (back edge)
//
// Phi nodes at the header merge the pre-loop values with the
// body's output values. To insert them correctly we have to
// precompute which names the body assigns — we walk the body
// AST and collect written identifier names (stopping at
// nested function boundaries).
//
// `break` and `continue` jump to the loop's exitBlock and
// continueTarget respectively. We track these on a
// ctx._loopStack so nested loops and labeled targets work.
//
// The worklist's monotone fixpoint handles loop convergence:
// each back edge re-enqueues the header with the joined state,
// and the finite-height Value lattice guarantees termination.
// No iteration cap is needed — divergence would be a lattice
// bug that should surface as a hang rather than silent
// imprecision.

function beginWhile(ctx, node, loc) {
  const labels = ctx._pendingLabels || null;
  ctx._pendingLabels = null;
  const predBlock = ctx.currentBlock;
  const exitScopeDepth = ctx.scope.frames.length;

  // Pre-scan the body AND test AST for names that get assigned inside
  // (not counting inner functions).
  const loopDefs = new Set();
  collectAssignedNames([node.body], loopDefs);
  if (node.test) collectAssignedNamesFromExpression(node.test, loopDefs);

  // Allocate header, body, and exit blocks.
  const headerBlock = createBlock(ctx.module);
  ctx.blocks.set(headerBlock.id, headerBlock);
  if (isLiveOpenBlock(predBlock)) {
    addEdge(predBlock, headerBlock);
    emit(ctx.module, predBlock, {
      op: OP.JUMP, target: headerBlock.id,
    }, loc);
  } else {
    headerBlock._dead = true;
  }

  const bodyBlock = createBlock(ctx.module);
  ctx.blocks.set(bodyBlock.id, bodyBlock);

  const exitBlock = createBlock(ctx.module);
  ctx.blocks.set(exitBlock.id, exitBlock);

  // Emit a Phi at the header for each loop-def name, with one
  // incoming entry (from predBlock) for now. Back-edge incomings
  // are appended in finishLoopBodyStep.
  const phis = [];  // { name, destReg, instr }
  for (const name of loopDefs) {
    const b = lookupBinding(ctx.scope, name);
    if (!b || b.reg == null || b.boxed) continue;
    const currentReg = b.reg;
    const destReg = newRegister(ctx.module);
    const phiInstr = {
      op: OP.PHI,
      dest: destReg,
      incoming: isLiveOpenBlock(predBlock) || predBlock.succs.includes(headerBlock.id)
        ? [{ pred: predBlock.id, value: currentReg }]
        : [],
    };
    emit(ctx.module, headerBlock, phiInstr, loc);
    updateName(ctx.scope, name, destReg);
    phis.push({ name, destReg, instr: phiInstr });
  }

  // Lower the condition starting at headerBlock. Note that
  // ternary/logical expressions inside `node.test` may advance
  // `ctx.currentBlock` to a new merge block (`condExitBlock`).
  ctx.currentBlock = headerBlock;
  const condReg = lowerExpression(ctx, node.test);
  const condExitBlock = ctx.currentBlock;
  const headerExitScope = snapshotScope(ctx.scope);
  if (isLiveOpenBlock(condExitBlock)) {
    emit(ctx.module, condExitBlock, {
      op: OP.BRANCH,
      cond: condReg,
      trueTarget: bodyBlock.id,
      falseTarget: exitBlock.id,
    }, loc);
    addEdge(condExitBlock, bodyBlock);
    addEdge(condExitBlock, exitBlock);
  } else {
    bodyBlock._dead = true;
  }

  if (!ctx._loopStack) ctx._loopStack = [];
  ctx._loopStack.push({
    labels,
    headerBlock,
    condExitBlock,
    headerExitScope,
    bodyBlock,
    exitBlock,
    continueTarget: headerBlock,
    phis,
    hasLexicalFrame: false,
    bodyScopeDepth: exitScopeDepth,
    exitScopeDepth,
    finallyDepth: ctx._finallyStack ? ctx._finallyStack.length : 0,
    catchDepth: ctx._catchStack ? ctx._catchStack.length : 0,
  });

  // Switch to the body block and queue body lowering + finish.
  ctx.currentBlock = bodyBlock;
  ctx._work.push({ kind: 'finish_loop_body', loc });
  ctx._work.push({ kind: 'after_stmt' });
  ctx._work.push({ kind: 'lower_stmt', node: node.body });
}

// beginForInOf — lower `for (LEFT of RIGHT) BODY` and
// `for (LEFT in RIGHT) BODY`.
function beginForInOf(ctx, node, loc) {
  const labels = ctx._pendingLabels || null;
  ctx._pendingLabels = null;
  const isOf = node.type === 'ForOfStatement';
  const exitScopeDepth = ctx.scope.frames.length;

  // Evaluate the iterable ONCE, in the pred block.
  const iterReg = lowerExpression(ctx, node.right);
  const predExitBlock = ctx.currentBlock;

  const isLexicalDecl = !!(node.left && node.left.type === 'VariableDeclaration' &&
    (node.left.kind === 'let' || node.left.kind === 'const'));
  if (isLexicalDecl) {
    pushBlockFrame(ctx.scope, ctx.module, node);
  }
  const bodyScopeDepth = ctx.scope.frames.length;

  // Names assigned in the body (and bare loop targets) need header phis.
  const loopDefs = new Set();
  collectAssignedNames([node.body], loopDefs);
  if (node.left && node.left.type !== 'VariableDeclaration') {
    collectPatternIdentifiers(node.left, loopDefs);
  } else if (node.left && node.left.type === 'VariableDeclaration' && node.left.kind === 'var') {
    for (const d of node.left.declarations) {
      if (d && d.id) collectPatternIdentifiers(d.id, loopDefs);
    }
  }

  const headerBlock = createBlock(ctx.module);
  ctx.blocks.set(headerBlock.id, headerBlock);

  // Lower both `for (k in obj)` (`forInKeys`) and `for (v of iterable)`
  // (`forOfItems`) to an indexed loop over the materialized key/element array
  // so concrete objects/arrays/sets/maps/entries preserve exact per-iteration
  // bindings and closure captures, while dynamic/opaque iterables fall back
  // soundly to an opaque length and over-approximated element.
  let forInMeta = null;
  let updateBlock = null;
  if (isLiveOpenBlock(predExitBlock)) {
    const keysReg = newRegister(ctx.module);
    const lenReg = newRegister(ctx.module);
    const zeroReg = newRegister(ctx.module);
    const oneReg = newRegister(ctx.module);
    emit(ctx.module, predExitBlock, {
      op: OP.CAST,
      castKind: isOf ? 'forOfItems' : 'forInKeys',
      dest: keysReg,
      source: iterReg,
      forAwait: !!(isOf && node.await),
    }, loc);
    emit(ctx.module, predExitBlock, {
      op: OP.GET_PROP, dest: lenReg, object: keysReg, propName: 'length',
    }, loc);
    emit(ctx.module, predExitBlock, { op: OP.CONST, dest: zeroReg, value: 0 }, loc);
    emit(ctx.module, predExitBlock, { op: OP.CONST, dest: oneReg, value: 1 }, loc);
    updateBlock = createBlock(ctx.module);
    ctx.blocks.set(updateBlock.id, updateBlock);
    forInMeta = { keysReg, lenReg, zeroReg, oneReg, idxReg: null, idxPhi: null, isForOf: isOf };
  }

  if (isLiveOpenBlock(predExitBlock)) {
    addEdge(predExitBlock, headerBlock);
    emit(ctx.module, predExitBlock, {
      op: OP.JUMP, target: headerBlock.id,
    }, loc);
  } else {
    headerBlock._dead = true;
  }

  const bodyBlock = createBlock(ctx.module);
  ctx.blocks.set(bodyBlock.id, bodyBlock);

  const exitBlock = createBlock(ctx.module);
  ctx.blocks.set(exitBlock.id, exitBlock);

  if (forInMeta) {
    const idxReg = newRegister(ctx.module);
    const idxPhi = {
      op: OP.PHI,
      dest: idxReg,
      incoming: predExitBlock.succs.includes(headerBlock.id)
        ? [{ pred: predExitBlock.id, value: forInMeta.zeroReg }]
        : [],
    };
    emit(ctx.module, headerBlock, idxPhi, loc);
    headerBlock._exactForInIdx = {
      idxReg,
      lenReg: forInMeta.lenReg,
      keysReg: forInMeta.keysReg,
      isForOf: !!forInMeta.isForOf,
    };
    forInMeta.idxReg = idxReg;
    forInMeta.idxPhi = idxPhi;
  }

  const phis = [];
  for (const name of loopDefs) {
    const b = lookupBinding(ctx.scope, name);
    if (!b || b.reg == null || b.boxed) continue;
    const currentReg = b.reg;
    const destReg = newRegister(ctx.module);
    const phiInstr = {
      op: OP.PHI,
      dest: destReg,
      incoming: predExitBlock.succs.includes(headerBlock.id)
        ? [{ pred: predExitBlock.id, value: currentReg }]
        : [],
    };
    emit(ctx.module, headerBlock, phiInstr, loc);
    updateName(ctx.scope, name, destReg);
    phis.push({ name, destReg, instr: phiInstr });
  }

  const headerExitScope = snapshotScope(ctx.scope);

  // Header: branch on whether another element remains.
  ctx.currentBlock = headerBlock;
  if (isLiveOpenBlock(headerBlock)) {
    const condReg = newRegister(ctx.module);
    if (forInMeta) {
      emit(ctx.module, headerBlock, {
        op: OP.BIN_OP, dest: condReg, operator: '<',
        left: forInMeta.idxReg, right: forInMeta.lenReg,
      }, loc);
    } else {
      emit(ctx.module, headerBlock, {
        op: OP.OPAQUE,
        dest: condReg,
        reason: REASONS.UNIMPLEMENTED,
        details: 'for-' + (isOf ? 'of' : 'in') +
          ' trip count is not derived from the iterable; the body is ' +
          'analysed as may-execute, so the loop is entered and exited ' +
          'without a bound',
        affects: null,
      }, loc);
    }
    emit(ctx.module, headerBlock, {
      op: OP.BRANCH,
      cond: condReg,
      trueTarget: bodyBlock.id,
      falseTarget: exitBlock.id,
    }, loc);
    addEdge(headerBlock, bodyBlock);
    addEdge(headerBlock, exitBlock);
  } else {
    bodyBlock._dead = true;
  }

  // Body: bind LEFT, then lower the user's body into the same block.
  ctx.currentBlock = bodyBlock;
  let boundReg;
  if (forInMeta) {
    boundReg = newRegister(ctx.module);
    emit(ctx.module, bodyBlock, {
      op: OP.GET_INDEX, dest: boundReg, object: forInMeta.keysReg, key: forInMeta.idxReg,
    }, loc);
  } else {
    const keyReg = newRegister(ctx.module);
    emit(ctx.module, bodyBlock, {
      op: OP.OPAQUE,
      dest: keyReg,
      reason: REASONS.UNIMPLEMENTED,
      details: isOf
        ? 'for-of element position is not tracked per iteration'
        : 'for-in enumerates property names the analysis does not list',
      affects: null,
    }, loc);

    if (isOf) {
      boundReg = newRegister(ctx.module);
      emit(ctx.module, bodyBlock, {
        op: OP.GET_INDEX, dest: boundReg, object: iterReg, key: keyReg,
      }, loc);
    } else {
      boundReg = keyReg;
    }
  }
  bindForTarget(ctx, node.left, boundReg, loc);

  if (!ctx._loopStack) ctx._loopStack = [];
  ctx._loopStack.push({
    labels,
    headerBlock,
    condExitBlock: headerBlock,
    headerExitScope,
    bodyBlock,
    updateBlock,
    exitBlock,
    continueTarget: updateBlock || headerBlock,
    phis,
    forInMeta,
    hasLexicalFrame: isLexicalDecl,
    bodyScopeDepth,
    exitScopeDepth,
    finallyDepth: ctx._finallyStack ? ctx._finallyStack.length : 0,
    catchDepth: ctx._catchStack ? ctx._catchStack.length : 0,
  });

  ctx._work.push({ kind: 'finish_loop_body', loc });
  ctx._work.push({ kind: 'after_stmt' });
  ctx._work.push({ kind: 'lower_stmt', node: node.body });
}

// bindForTarget — bind a for-in / for-of loop target to the
// register holding this iteration's value.
function bindForTarget(ctx, left, valueReg, loc) {
  if (!left) return;
  if (left.type === 'VariableDeclaration') {
    const declKind = left.kind || 'var';
    const bindingKind = declKind === 'let' ? BIND.LET
      : declKind === 'const' ? BIND.CONST
      : BIND.VAR;
    const decl = left.declarations && left.declarations[0];
    if (decl) bindDestructuringTarget(ctx, decl.id, valueReg, bindingKind, loc);
    return;
  }
  if (left.type === 'Identifier') {
    let existing = lookupBinding(ctx.scope, left.name);
    if (!existing) {
      tryCaptureFromOuterScope(ctx, left.name, loc);
      existing = lookupBinding(ctx.scope, left.name);
    }
    if (existing && existing.boxed) {
      emitWriteBox(ctx, existing.reg, valueReg, loc);
    } else {
      updateName(ctx.scope, left.name, valueReg);
    }
    return;
  }
  // ObjectPattern / ArrayPattern / MemberExpression in the bare form.
  assignDestructuringTarget(ctx, exprToPattern(left), valueReg, loc);
}

function beginDoWhile(ctx, node, loc) {
  const labels = ctx._pendingLabels || null;
  ctx._pendingLabels = null;
  const predBlock = ctx.currentBlock;
  const exitScopeDepth = ctx.scope.frames.length;

  const loopDefs = new Set();
  collectAssignedNames([node.body], loopDefs);
  if (node.test) collectAssignedNamesFromExpression(node.test, loopDefs);

  const bodyBlock = createBlock(ctx.module);
  ctx.blocks.set(bodyBlock.id, bodyBlock);
  if (isLiveOpenBlock(predBlock)) {
    addEdge(predBlock, bodyBlock);
    emit(ctx.module, predBlock, {
      op: OP.JUMP, target: bodyBlock.id,
    }, loc);
  } else {
    bodyBlock._dead = true;
  }

  const condBlock = createBlock(ctx.module);
  ctx.blocks.set(condBlock.id, condBlock);

  const exitBlock = createBlock(ctx.module);
  ctx.blocks.set(exitBlock.id, exitBlock);

  // Phis at bodyBlock: pre-loop entry + back edge from condExitBlock.
  const phis = [];
  for (const name of loopDefs) {
    const b = lookupBinding(ctx.scope, name);
    if (!b || b.reg == null || b.boxed) continue;
    const currentReg = b.reg;
    const destReg = newRegister(ctx.module);
    const phiInstr = {
      op: OP.PHI,
      dest: destReg,
      incoming: predBlock.succs.includes(bodyBlock.id)
        ? [{ pred: predBlock.id, value: currentReg }]
        : [],
    };
    emit(ctx.module, bodyBlock, phiInstr, loc);
    updateName(ctx.scope, name, destReg);
    phis.push({ name, destReg, instr: phiInstr });
  }
  const entryScope = snapshotScope(ctx.scope);

  if (!ctx._loopStack) ctx._loopStack = [];
  ctx._loopStack.push({
    labels,
    headerBlock: bodyBlock,
    bodyBlock,
    exitBlock,
    condBlock,
    continueTarget: condBlock,
    entryScope,
    phis,
    isDoWhile: true,
    testNode: node.test,
    hasLexicalFrame: false,
    bodyScopeDepth: exitScopeDepth,
    exitScopeDepth,
    finallyDepth: ctx._finallyStack ? ctx._finallyStack.length : 0,
    catchDepth: ctx._catchStack ? ctx._catchStack.length : 0,
  });

  ctx.currentBlock = bodyBlock;
  ctx._work.push({ kind: 'finish_do_while_cond', loc });
  ctx._work.push({ kind: 'after_stmt' });
  ctx._work.push({ kind: 'lower_stmt', node: node.body });
}

function beginFor(ctx, node, loc) {
  const labels = ctx._pendingLabels || null;
  ctx._pendingLabels = null;
  const exitScopeDepth = ctx.scope.frames.length;

  const isLexicalInit = !!(node.init && node.init.type === 'VariableDeclaration' &&
    (node.init.kind === 'let' || node.init.kind === 'const'));
  if (isLexicalInit) {
    pushBlockFrame(ctx.scope, ctx.module, node);
  }
  const bodyScopeDepth = ctx.scope.frames.length;

  // Lower init (if any) directly into the current block.
  if (node.init) {
    if (node.init.type === 'VariableDeclaration') {
      lowerVarDecl(ctx, node.init, loc);
    } else {
      lowerExpression(ctx, node.init);
    }
  }
  const initExitBlock = ctx.currentBlock;

  // Collect names assigned inside body, test, OR update.
  const loopDefs = new Set();
  collectAssignedNames([node.body], loopDefs);
  if (node.test) collectAssignedNamesFromExpression(node.test, loopDefs);
  if (node.update) collectAssignedNamesFromExpression(node.update, loopDefs);

  const headerBlock = createBlock(ctx.module);
  ctx.blocks.set(headerBlock.id, headerBlock);
  if (isLiveOpenBlock(initExitBlock)) {
    addEdge(initExitBlock, headerBlock);
    emit(ctx.module, initExitBlock, {
      op: OP.JUMP, target: headerBlock.id,
    }, loc);
  } else {
    headerBlock._dead = true;
  }

  const bodyBlock = createBlock(ctx.module);
  ctx.blocks.set(bodyBlock.id, bodyBlock);

  const updateBlock = createBlock(ctx.module);
  ctx.blocks.set(updateBlock.id, updateBlock);

  const exitBlock = createBlock(ctx.module);
  ctx.blocks.set(exitBlock.id, exitBlock);

  // Phis at header: incoming from init-exit + update-exit.
  const phis = [];
  for (const name of loopDefs) {
    const b = lookupBinding(ctx.scope, name);
    if (!b || b.reg == null || b.boxed) continue;
    const currentReg = b.reg;
    const destReg = newRegister(ctx.module);
    const phiInstr = {
      op: OP.PHI,
      dest: destReg,
      incoming: initExitBlock.succs.includes(headerBlock.id)
        ? [{ pred: initExitBlock.id, value: currentReg }]
        : [],
    };
    emit(ctx.module, headerBlock, phiInstr, loc);
    updateName(ctx.scope, name, destReg);
    phis.push({ name, destReg, instr: phiInstr });
  }

  // Lower test starting at headerBlock (ternary/logical in test may
  // advance ctx.currentBlock to a merge block `condExitBlock`).
  ctx.currentBlock = headerBlock;
  let condReg;
  if (node.test) {
    condReg = lowerExpression(ctx, node.test);
  } else {
    condReg = newRegister(ctx.module);
    emit(ctx.module, headerBlock, {
      op: OP.CONST, dest: condReg, value: true,
    }, loc);
  }
  const condExitBlock = ctx.currentBlock;
  const headerExitScope = snapshotScope(ctx.scope);
  if (isLiveOpenBlock(condExitBlock)) {
    emit(ctx.module, condExitBlock, {
      op: OP.BRANCH,
      cond: condReg,
      trueTarget: bodyBlock.id,
      falseTarget: exitBlock.id,
    }, loc);
    addEdge(condExitBlock, bodyBlock);
    addEdge(condExitBlock, exitBlock);
  } else {
    bodyBlock._dead = true;
  }

  if (!ctx._loopStack) ctx._loopStack = [];
  ctx._loopStack.push({
    labels,
    headerBlock,
    condExitBlock,
    headerExitScope,
    bodyBlock,
    updateBlock,       // where `continue` lands (runs update then header)
    exitBlock,
    continueTarget: updateBlock,
    phis,
    updateNode: node.update,
    hasLexicalFrame: isLexicalInit,
    bodyScopeDepth,
    exitScopeDepth,
    finallyDepth: ctx._finallyStack ? ctx._finallyStack.length : 0,
    catchDepth: ctx._catchStack ? ctx._catchStack.length : 0,
  });

  ctx.currentBlock = bodyBlock;
  ctx._work.push({ kind: 'finish_loop_body', loc });
  ctx._work.push({ kind: 'after_stmt' });
  ctx._work.push({ kind: 'lower_stmt', node: node.body });
}

// finish_loop_body — runs after the body has been lowered for
// while / for / for-in / for-of loops. Closes the back edge,
// merges continue-source Phis (in updateBlock for `for` loops or
// headerBlock for `while`), completes header Phis, pops any
// loop-lexical frame, and reconciles exit Phis from `condExitBlock`
// (headerExitScope) and `breakSources`.
function finishLoopBodyStep(ctx, task) {
  const loop = ctx._loopStack.pop();
  const bodyExitBlock = ctx.currentBlock;
  const bodyExitScope = trimSnapshotToDepth(snapshotScope(ctx.scope), loop.bodyScopeDepth);
  const bodyFellThrough = isLiveOpenBlock(bodyExitBlock);

  let backEdgeSource = bodyExitBlock;
  let backEdgeScope = bodyExitScope;
  let hasBackEdge = false;

  if (loop.updateBlock) {
    const updatePreds = [];
    if (bodyFellThrough) {
      emit(ctx.module, bodyExitBlock, {
        op: OP.JUMP, target: loop.updateBlock.id,
      }, task.loc);
      addEdge(bodyExitBlock, loop.updateBlock);
      updatePreds.push({ block: bodyExitBlock, scope: bodyExitScope });
    }
    for (const src of loop.continueSources || []) {
      updatePreds.push({
        block: src.block,
        scope: trimSnapshotToDepth(src.scope, loop.bodyScopeDepth),
      });
    }
    ctx.currentBlock = loop.updateBlock;
    restoreScope(ctx.scope, loop.headerExitScope);
    if (updatePreds.length > 0) {
      emitScopePhis(ctx, loop.updateBlock, updatePreds, task.loc);
      if (loop.updateNode) {
        lowerExpression(ctx, loop.updateNode);
      }
      let nextForInIdxReg = null;
      if (loop.forInMeta) {
        nextForInIdxReg = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.BIN_OP, dest: nextForInIdxReg, operator: '+',
          left: loop.forInMeta.idxReg, right: loop.forInMeta.oneReg,
        }, task.loc);
      }
      backEdgeSource = ctx.currentBlock;
      backEdgeScope = trimSnapshotToDepth(snapshotScope(ctx.scope), loop.bodyScopeDepth);
      if (isLiveOpenBlock(backEdgeSource)) {
        emit(ctx.module, backEdgeSource, {
          op: OP.JUMP, target: loop.headerBlock.id,
        }, task.loc);
        addEdge(backEdgeSource, loop.headerBlock);
        if (loop.forInMeta && nextForInIdxReg != null) {
          loop.forInMeta.idxPhi.incoming.push({ pred: backEdgeSource.id, value: nextForInIdxReg });
        }
        hasBackEdge = true;
      }
    } else {
      loop.updateBlock._dead = true;
      emit(ctx.module, loop.updateBlock, { op: OP.UNREACHABLE }, task.loc);
    }
  } else {
    if (bodyFellThrough) {
      emit(ctx.module, bodyExitBlock, {
        op: OP.JUMP, target: loop.headerBlock.id,
      }, task.loc);
      addEdge(bodyExitBlock, loop.headerBlock);
      hasBackEdge = true;
    }
  }

  // --- Header phi completion ---
  for (const phi of loop.phis) {
    if (hasBackEdge) {
      const finalReg = lookupInSnapshot(backEdgeScope, phi.name);
      if (finalReg != null) {
        phi.instr.incoming.push({ pred: backEdgeSource.id, value: finalReg });
      }
    }
    if (!loop.updateBlock && loop.continueSources) {
      for (const src of loop.continueSources) {
        const reg = lookupInSnapshot(
          trimSnapshotToDepth(src.scope, loop.bodyScopeDepth),
          phi.name
        );
        if (reg != null) {
          phi.instr.incoming.push({ pred: src.block.id, value: reg });
        }
      }
    }
  }

  // Restore scope to the header-exit snapshot, then pop any
  // `for (let/const ...)` lexical frame so outer variables of
  // the same name are never clobbered.
  restoreScope(ctx.scope, loop.headerExitScope);
  if (loop.hasLexicalFrame) {
    if (ctx.fn && ctx.scope.frames.length > 0) {
      recordDyingFrameSlots(ctx.fn, ctx.scope.frames[ctx.scope.frames.length - 1]);
    }
    popFrame(ctx.scope);
  }

  // --- Exit block phi nodes ---
  const exitPreds = [];
  if (loop.condExitBlock && loop.condExitBlock.succs.includes(loop.exitBlock.id)) {
    exitPreds.push({
      block: loop.condExitBlock,
      scope: trimSnapshotToDepth(loop.headerExitScope, loop.exitScopeDepth),
    });
  }
  for (const src of loop.breakSources || []) {
    exitPreds.push({
      block: src.block,
      scope: trimSnapshotToDepth(src.scope, loop.exitScopeDepth),
    });
  }

  ctx.currentBlock = loop.exitBlock;
  if (exitPreds.length > 0) {
    emitScopePhis(ctx, loop.exitBlock, exitPreds, task.loc);
  } else {
    loop.exitBlock._dead = true;
  }
}

// finish_do_while_cond — runs after a do-while's body has been
// lowered. Merges body-exit + continueSources at condBlock,
// evaluates the test (handling ternaries/logicals), emits the
// Branch on condExitBlock, completes header Phis, and reconciles
// exit Phis from condExitBlock + breakSources.
function finishDoWhileCondStep(ctx, task) {
  const loop = ctx._loopStack.pop();
  const bodyExitBlock = ctx.currentBlock;
  const bodyExitScope = trimSnapshotToDepth(snapshotScope(ctx.scope), loop.bodyScopeDepth);
  const bodyFellThrough = isLiveOpenBlock(bodyExitBlock);

  const condPreds = [];
  if (bodyFellThrough) {
    emit(ctx.module, bodyExitBlock, {
      op: OP.JUMP, target: loop.condBlock.id,
    }, task.loc);
    addEdge(bodyExitBlock, loop.condBlock);
    condPreds.push({ block: bodyExitBlock, scope: bodyExitScope });
  }
  for (const src of loop.continueSources || []) {
    condPreds.push({
      block: src.block,
      scope: trimSnapshotToDepth(src.scope, loop.bodyScopeDepth),
    });
  }

  ctx.currentBlock = loop.condBlock;
  restoreScope(ctx.scope, loop.entryScope);
  let condExitBlock = null;
  let condExitScope = null;

  if (condPreds.length > 0) {
    emitScopePhis(ctx, loop.condBlock, condPreds, task.loc);
    const condReg = lowerExpression(ctx, loop.testNode);
    condExitBlock = ctx.currentBlock;
    condExitScope = trimSnapshotToDepth(snapshotScope(ctx.scope), loop.bodyScopeDepth);
    if (isLiveOpenBlock(condExitBlock)) {
      emit(ctx.module, condExitBlock, {
        op: OP.BRANCH,
        cond: condReg,
        trueTarget: loop.bodyBlock.id,    // back edge
        falseTarget: loop.exitBlock.id,
      }, task.loc);
      addEdge(condExitBlock, loop.bodyBlock);
      addEdge(condExitBlock, loop.exitBlock);
      // Complete bodyBlock header phis with the condExitBlock back edge.
      for (const phi of loop.phis) {
        const finalReg = lookupInSnapshot(condExitScope, phi.name);
        if (finalReg != null) {
          phi.instr.incoming.push({ pred: condExitBlock.id, value: finalReg });
        }
      }
    }
  } else {
    loop.condBlock._dead = true;
    emit(ctx.module, loop.condBlock, { op: OP.UNREACHABLE }, task.loc);
  }

  // Exit block phi reconciliation (condExitBlock false edge + breakSources).
  const exitPreds = [];
  if (condExitBlock && condExitBlock.succs.includes(loop.exitBlock.id)) {
    exitPreds.push({
      block: condExitBlock,
      scope: trimSnapshotToDepth(condExitScope, loop.exitScopeDepth),
    });
  }
  for (const src of loop.breakSources || []) {
    exitPreds.push({
      block: src.block,
      scope: trimSnapshotToDepth(src.scope, loop.exitScopeDepth),
    });
  }

  ctx.currentBlock = loop.exitBlock;
  restoreScope(ctx.scope, loop.entryScope);
  if (exitPreds.length > 0) {
    emitScopePhis(ctx, loop.exitBlock, exitPreds, task.loc);
  } else {
    loop.exitBlock._dead = true;
  }
}

function activeDirectCatch(ctx, minDepth) {
  const floor = minDepth || 0;
  if (!ctx._catchStack || ctx._catchStack.length <= floor) return null;
  const entry = ctx._catchStack[ctx._catchStack.length - 1];
  if (!entry || !entry.isCatch || !entry.block) return null;
  const finDepth = ctx._finallyStack ? ctx._finallyStack.length : 0;
  if (finDepth > (entry.finallyDepth || 0)) return null;
  return entry;
}

function activeDirectFinally(ctx) {
  if (!ctx._finallyStack || ctx._finallyStack.length === 0) return null;
  const entry = ctx._finallyStack[ctx._finallyStack.length - 1];
  if (!entry || !entry.finallyBlock) return null;
  // Only route directly to `finally` when it is strictly inside any active `catch`.
  const catchEntry = (ctx._catchStack && ctx._catchStack.length > 0)
    ? ctx._catchStack[ctx._catchStack.length - 1]
    : null;
  if (catchEntry && catchEntry.isCatch && ctx._finallyStack.length <= (catchEntry.finallyDepth || 0)) {
    return null;
  }
  return entry;
}

// Emit a dynamic exception check right after potentially-throwing IR ops
// inside a `try` block. The worklist evaluates `isTryThrowCheck`:
//   * no throw / mayThrow -> folds to `false` (catch never visited)
//   * definite throw      -> folds to `true`  (continuation pruned)
//   * possible throw      -> opaque boolean   (both catch & continuation visited)
function emitTryThrowCheck(ctx, loc, minCatchDepth) {
  if (!isLiveOpenBlock(ctx.currentBlock)) return;
  if (!ctx.currentBlock._hasMayThrow) return;
  const catchEntry = activeDirectCatch(ctx, minCatchDepth);
  if (catchEntry) {
    const preBlock = ctx.currentBlock;
    const contBlock = createBlock(ctx.module);
    ctx.blocks.set(contBlock.id, contBlock);
    const condReg = newRegister(ctx.module);
    emit(ctx.module, preBlock, {
      op: OP.OPAQUE,
      dest: condReg,
      isTryThrowCheck: true,
      affects: null,
    }, loc);
    emit(ctx.module, preBlock, {
      op: OP.BRANCH,
      cond: condReg,
      trueTarget: catchEntry.block.id,
      falseTarget: contBlock.id,
    }, loc);
    addEdge(preBlock, catchEntry.block);
    addEdge(preBlock, contBlock);
    catchEntry.implicitCatchSources.push({
      block: preBlock,
      scope: snapshotScope(ctx.scope),
    });
    ctx.currentBlock = contBlock;
    emit(ctx.module, contBlock, {
      op: OP.OPAQUE,
      dest: newRegister(ctx.module),
      isCatchParam: true,
      catchClearOnly: true,
      affects: null,
    }, loc);
    return;
  }
  const finEntry = activeDirectFinally(ctx);
  if (finEntry) {
    const preBlock = ctx.currentBlock;
    const contBlock = createBlock(ctx.module);
    ctx.blocks.set(contBlock.id, contBlock);
    const condReg = newRegister(ctx.module);
    emit(ctx.module, preBlock, {
      op: OP.OPAQUE,
      dest: condReg,
      isFinallyThrowCheck: true,
      affects: null,
    }, loc);
    emit(ctx.module, preBlock, {
      op: OP.BRANCH,
      cond: condReg,
      trueTarget: finEntry.finallyBlock.id,
      falseTarget: contBlock.id,
    }, loc);
    addEdge(preBlock, finEntry.finallyBlock);
    addEdge(preBlock, contBlock);
    finEntry.throwExitPreds.push({
      block: preBlock,
      scope: snapshotScope(ctx.scope),
    });
    ctx.currentBlock = contBlock;
  }
}

// Emit a dynamic exception check before an abrupt completion (`return`,
// `break`, `continue`) leaves its `try` body if the current block has
// un-checked potentially-throwing instructions.
function emitPreAbruptCatchFork(ctx, loc, targetCatchDepth) {
  emitTryThrowCheck(ctx, loc, targetCatchDepth);
}

function findBreakTarget(ctx, labelName) {
  if (!ctx._loopStack || ctx._loopStack.length === 0) return null;
  for (let i = ctx._loopStack.length - 1; i >= 0; i--) {
    const entry = ctx._loopStack[i];
    if (labelName) {
      if (entry.labels && entry.labels.includes(labelName)) return entry;
    } else {
      if (!entry.isLabeledBlock) return entry;
    }
  }
  return null;
}

function findContinueTarget(ctx, labelName) {
  if (!ctx._loopStack || ctx._loopStack.length === 0) return null;
  for (let i = ctx._loopStack.length - 1; i >= 0; i--) {
    const entry = ctx._loopStack[i];
    if (!entry.continueTarget) continue;
    if (labelName) {
      if (entry.labels && entry.labels.includes(labelName)) return entry;
    } else {
      return entry;
    }
  }
  return null;
}

function lowerBreak(ctx, node, loc) {
  const labelName = node.label ? node.label.name : null;
  const target = findBreakTarget(ctx, labelName);
  if (!target) {
    lowerUnimplementedStmt(ctx, node, loc);
    return;
  }
  const targetCatchDepth = target.catchDepth != null ? target.catchDepth : 0;
  const targetFinallyDepth = target.finallyDepth != null ? target.finallyDepth : 0;
  emitPreAbruptCatchFork(ctx, loc, targetCatchDepth);

  if (ctx._finallyStack && ctx._finallyStack.length > targetFinallyDepth && isLiveOpenBlock(ctx.currentBlock)) {
    const poppedFinallies = ctx._finallyStack.splice(targetFinallyDepth);
    ctx._work.push({
      kind: 'finish_abrupt_break',
      target,
      poppedFinallies,
      loc,
    });
    for (let i = 0; i < poppedFinallies.length; i++) {
      ctx._work.push({ kind: 'after_stmt' });
      ctx._work.push({ kind: 'lower_stmt', node: poppedFinallies[i].finalizer });
    }
    return;
  }
  emitBreakJump(ctx, target, loc);
}

function emitBreakJump(ctx, target, loc) {
  if (!isLiveOpenBlock(ctx.currentBlock)) return;
  emit(ctx.module, ctx.currentBlock, {
    op: OP.JUMP, target: target.exitBlock.id,
  }, loc);
  addEdge(ctx.currentBlock, target.exitBlock);
  if (!target.breakSources) target.breakSources = [];
  target.breakSources.push({
    block: ctx.currentBlock,
    scope: snapshotScope(ctx.scope),
  });
}

function finishAbruptBreakStep(ctx, task) {
  if (task.poppedFinallies && task.poppedFinallies.length > 0) {
    ctx._finallyStack.push(...task.poppedFinallies);
  }
  emitBreakJump(ctx, task.target, task.loc);
}

function lowerContinue(ctx, node, loc) {
  const labelName = node.label ? node.label.name : null;
  const target = findContinueTarget(ctx, labelName);
  if (!target) {
    lowerUnimplementedStmt(ctx, node, loc);
    return;
  }
  const targetCatchDepth = target.catchDepth != null ? target.catchDepth : 0;
  const targetFinallyDepth = target.finallyDepth != null ? target.finallyDepth : 0;
  emitPreAbruptCatchFork(ctx, loc, targetCatchDepth);

  if (ctx._finallyStack && ctx._finallyStack.length > targetFinallyDepth && isLiveOpenBlock(ctx.currentBlock)) {
    const poppedFinallies = ctx._finallyStack.splice(targetFinallyDepth);
    ctx._work.push({
      kind: 'finish_abrupt_continue',
      target,
      poppedFinallies,
      loc,
    });
    for (let i = 0; i < poppedFinallies.length; i++) {
      ctx._work.push({ kind: 'after_stmt' });
      ctx._work.push({ kind: 'lower_stmt', node: poppedFinallies[i].finalizer });
    }
    return;
  }
  emitContinueJump(ctx, target, loc);
}

function emitContinueJump(ctx, target, loc) {
  if (!isLiveOpenBlock(ctx.currentBlock)) return;
  const destBlock = target.continueTarget;
  emit(ctx.module, ctx.currentBlock, {
    op: OP.JUMP, target: destBlock.id,
  }, loc);
  addEdge(ctx.currentBlock, destBlock);
  if (!target.continueSources) target.continueSources = [];
  target.continueSources.push({
    block: ctx.currentBlock,
    scope: snapshotScope(ctx.scope),
  });
}

function finishAbruptContinueStep(ctx, task) {
  if (task.poppedFinallies && task.poppedFinallies.length > 0) {
    ctx._finallyStack.push(...task.poppedFinallies);
  }
  emitContinueJump(ctx, task.target, task.loc);
}

// emitScopePhis — merges a set of predecessor scopes at a merge
// block and emits phi nodes for any name whose value differs
// between predecessors. Updates ctx.scope to bind each name to
// either the single common register (if all preds agree) or the
// newly-emitted phi dest.
function emitScopePhis(ctx, mergeBlock, preds, loc) {
  // Filter to predecessors that actually have an edge to mergeBlock
  // (avoiding dead/unreachable branches leaking into Phis).
  const activePreds = preds.filter(
    p => p && p.block && p.block.succs.includes(mergeBlock.id)
  );
  if (activePreds.length === 0) return;
  // Deduplicate identical predecessor block IDs (keep last seen).
  const deduped = [];
  const seenPreds = new Set();
  for (let i = activePreds.length - 1; i >= 0; i--) {
    if (seenPreds.has(activePreds[i].block.id)) continue;
    seenPreds.add(activePreds[i].block.id);
    deduped.unshift(activePreds[i]);
  }
  const allNames = new Set();
  for (const p of deduped) {
    for (const k of allNamesInSnapshot(p.scope)) allNames.add(k);
  }
  for (const name of allNames) {
    const incoming = [];
    for (const p of deduped) {
      const reg = lookupInSnapshot(p.scope, name);
      if (reg != null) incoming.push({ pred: p.block.id, value: reg });
    }
    if (incoming.length === 0) continue;
    const first = incoming[0].value;
    const allSame = incoming.every(i => i.value === first);
    if (allSame) {
      updateName(ctx.scope, name, first);
      continue;
    }
    const dest = newRegister(ctx.module);
    emit(ctx.module, mergeBlock, {
      op: OP.PHI, dest, incoming,
    }, loc);
    updateName(ctx.scope, name, dest);
  }
}

// --- try / catch / finally lowering -------------------------------------
//
// Sound exception-flow lowering:
//   * If `catch` exists, `try` entry may throw immediately (carrying
//     pre-try `entryScope`), `try` normal exit may throw (carrying
//     `tryExitScope`), abrupt exits (`return`/`break`/`continue`)
//     fork a may-throw edge (carrying pre-abrupt scope), and explicit
//     `throw expr` jumps directly to `catchBlock` (carrying `expr`
//     and throw-point scope). `catchBlock` emits scope Phis over ALL
//     active incoming edges AND a catch-param Phi over thrown values.
//   * If `finally` exists, it is pushed onto `ctx._finallyStack` for
//     the duration of `try` and `catch`. Normal completion flows into
//     `finallyBlock -> mergeBlock`. Any abrupt exit (`return`, `break`,
//     `continue`, uncaught or re-thrown `throw`) inlines the crossed
//     `finally` body BEFORE completing the abrupt exit — so `finally`
//     always executes on every path, and `try { throw ... } finally {}`
//     leaves post-try code cleanly unreachable.

function tryStartsWithPureThrow(blockNode) {
  if (!blockNode || !blockNode.body || blockNode.body.length === 0) return false;
  const first = blockNode.body[0];
  return !!(first && first.type === 'ThrowStatement');
}

function beginTry(ctx, node, loc) {
  const predBlock = ctx.currentBlock;
  const outerScopeDepth = ctx.scope.frames.length;
  const entryScope = snapshotScope(ctx.scope);

  const tryBlock = createBlock(ctx.module);
  ctx.blocks.set(tryBlock.id, tryBlock);

  const catchBlock = node.handler ? createBlock(ctx.module) : null;
  if (catchBlock) ctx.blocks.set(catchBlock.id, catchBlock);

  const finallyBlock = node.finalizer ? createBlock(ctx.module) : null;
  if (finallyBlock) ctx.blocks.set(finallyBlock.id, finallyBlock);

  const mergeBlock = createBlock(ctx.module);
  ctx.blocks.set(mergeBlock.id, mergeBlock);

  // Define a zero-assumption sentinel register in `predBlock` for
  // implicit catch Phi edges; `applyOpaqueInstr(isCatchParam)` resolves
  // actual runtime/interprocedural thrown values from `__pendingThrown__`
  // and only introduces an `Opaque('Error')` if the catch edge is taken.
  let implicitErrReg = null;
  const predBranchedToCatch = false;
  if (isLiveOpenBlock(predBlock)) {
    if (catchBlock) {
      implicitErrReg = newRegister(ctx.module);
      emit(ctx.module, predBlock, {
        op: OP.CONST,
        dest: implicitErrReg,
        value: '__JSANALYZE_IMPLICIT_ERR__',
      }, loc);
    }
    emit(ctx.module, predBlock, {
      op: OP.JUMP, target: tryBlock.id,
    }, loc);
    addEdge(predBlock, tryBlock);
  } else {
    tryBlock._dead = true;
  }

  // Push `finally` BEFORE `catch` so `catchEntry.finallyDepth`
  // records that throws caught by THIS `catch` do NOT leave this
  // `try`'s `finally` (the `finally` runs after `catch` instead).
  if (!ctx._finallyStack) ctx._finallyStack = [];
  if (node.finalizer) {
    ctx._finallyStack.push({
      finalizer: node.finalizer,
      finallyBlock,
      throwExitPreds: [],
      loc,
    });
  }
  const tryFinallyDepth = ctx._finallyStack.length;

  // Only push onto `_catchStack` when there IS a `catch` handler.
  // For `try { ... } finally { ... }` without `catch`, `throw`
  // crosses `finally` and propagates to any outer `catch` or
  // terminates with `OP.THROW`.
  if (!ctx._catchStack) ctx._catchStack = [];
  if (catchBlock) {
    ctx._catchStack.push({
      block: catchBlock,
      isCatch: true,
      scope: entryScope,
      throwSources: [],
      implicitCatchSources: [],
      finallyDepth: tryFinallyDepth,
    });
  }

  ctx.currentBlock = tryBlock;
  if (catchBlock && isLiveOpenBlock(tryBlock)) {
    emit(ctx.module, tryBlock, {
      op: OP.OPAQUE,
      dest: newRegister(ctx.module),
      isCatchParam: true,
      catchClearOnly: true,
      affects: null,
    }, loc);
  }
  ctx._work.push({
    kind: 'finish_try_body',
    loc,
    predBlock,
    predBranchedToCatch,
    implicitErrReg,
    tryBlock,
    catchBlock,
    finallyBlock,
    mergeBlock,
    entryScope,
    outerScopeDepth,
    handler: node.handler,
    finalizer: node.finalizer,
  });
  ctx._work.push({ kind: 'after_stmt' });
  ctx._work.push({ kind: 'lower_stmt', node: node.block });
}

function finishTryBodyStep(ctx, task) {
  const tryExitBlock = ctx.currentBlock;
  const tryExitScope = trimSnapshotToDepth(snapshotScope(ctx.scope), task.outerScopeDepth);
  const tryFellThrough = isLiveOpenBlock(tryExitBlock);

  let throwSources = [];
  let implicitCatchSources = [];
  if (task.catchBlock && ctx._catchStack && ctx._catchStack.length > 0) {
    const popped = ctx._catchStack.pop();
    throwSources = popped.throwSources || [];
    implicitCatchSources = popped.implicitCatchSources || [];
  }

  const normalTarget = task.finallyBlock || task.mergeBlock;
  let tryExitBranchedToCatch = false;
  let tryNormalPred = tryExitBlock;
  if (tryFellThrough) {
    if (task.catchBlock && tryExitBlock._hasMayThrow) {
      const tryNormalBlock = createBlock(ctx.module);
      ctx.blocks.set(tryNormalBlock.id, tryNormalBlock);
      const condReg = newRegister(ctx.module);
      emit(ctx.module, tryExitBlock, {
        op: OP.OPAQUE,
        dest: condReg,
        isTryThrowCheck: true,
        affects: null,
      }, task.loc);
      emit(ctx.module, tryExitBlock, {
        op: OP.BRANCH,
        cond: condReg,
        trueTarget: task.catchBlock.id,
        falseTarget: tryNormalBlock.id,
      }, task.loc);
      addEdge(tryExitBlock, task.catchBlock);
      addEdge(tryExitBlock, tryNormalBlock);
      // On the non-throwing fall-through path, clear `__pendingThrown__` so
      // an exception that was caught or didn't happen cannot leak past this try/catch.
      emit(ctx.module, tryNormalBlock, {
        op: OP.OPAQUE,
        dest: newRegister(ctx.module),
        isCatchParam: true,
        catchClearOnly: true,
        affects: null,
      }, task.loc);
      emit(ctx.module, tryNormalBlock, {
        op: OP.JUMP, target: normalTarget.id,
      }, task.loc);
      addEdge(tryNormalBlock, normalTarget);
      tryNormalPred = tryNormalBlock;
      tryExitBranchedToCatch = true;
    } else {
      if (task.catchBlock) {
        emit(ctx.module, tryExitBlock, {
          op: OP.OPAQUE,
          dest: newRegister(ctx.module),
          isCatchParam: true,
          catchClearOnly: true,
          affects: null,
        }, task.loc);
      }
      emit(ctx.module, tryExitBlock, {
        op: OP.JUMP, target: normalTarget.id,
      }, task.loc);
      addEdge(tryExitBlock, normalTarget);
    }
  }

  if (task.catchBlock && task.handler) {
    // Collect ALL predecessors that actually reach catchBlock.
    const catchPreds = [];
    const implicitParamPreds = [];
    if (task.predBranchedToCatch) {
      catchPreds.push({ block: task.predBlock, scope: task.entryScope });
      implicitParamPreds.push(task.predBlock);
    }
    if (tryExitBranchedToCatch) {
      catchPreds.push({ block: tryExitBlock, scope: tryExitScope });
      implicitParamPreds.push(tryExitBlock);
    }
    for (const imp of implicitCatchSources) {
      catchPreds.push({
        block: imp.block,
        scope: trimSnapshotToDepth(imp.scope, task.outerScopeDepth),
      });
      implicitParamPreds.push(imp.block);
    }
    for (const ts of throwSources) {
      catchPreds.push({
        block: ts.block,
        scope: trimSnapshotToDepth(ts.scope, task.outerScopeDepth),
      });
    }

    ctx.currentBlock = task.catchBlock;
    restoreScope(ctx.scope, task.entryScope);

    // Emit scope Phis first (all PHIs must precede non-PHI instructions).
    if (catchPreds.length > 0) {
      emitScopePhis(ctx, task.catchBlock, catchPreds, task.loc);
    } else {
      task.catchBlock._dead = true;
    }

    // Bind the catch parameter in its own lexical block frame.
    pushBlockFrame(ctx.scope, ctx.module, task.handler);
    if (task.handler.param) {
      let paramReg;
      if (throwSources.length === 0) {
        paramReg = newRegister(ctx.module);
        emit(ctx.module, task.catchBlock, {
          op: OP.OPAQUE, dest: paramReg,
          reason: REASONS.ENVIRONMENTAL,
          isCatchParam: true,
          details: 'catch parameter binds an implicit runtime or interprocedural error',
          affects: null,
        }, task.loc);
      } else if (implicitParamPreds.length === 0 && throwSources.length === 1) {
        paramReg = throwSources[0].reg;
      } else {
        // Emit a Phi joining explicit throws and any implicit catch edges.
        const paramIncoming = [];
        const seenParamPreds = new Set();
        for (const ts of throwSources) {
          if (seenParamPreds.has(ts.block.id)) continue;
          seenParamPreds.add(ts.block.id);
          paramIncoming.push({ pred: ts.block.id, value: ts.reg });
        }
        if (implicitParamPreds.length > 0) {
          const errReg = task.implicitErrReg != null ? task.implicitErrReg : newRegister(ctx.module);
          for (const impBlock of implicitParamPreds) {
            if (seenParamPreds.has(impBlock.id)) continue;
            seenParamPreds.add(impBlock.id);
            paramIncoming.push({ pred: impBlock.id, value: errReg });
          }
        }
        let phiReg;
        if (paramIncoming.length === 1) {
          phiReg = paramIncoming[0].value;
        } else {
          phiReg = newRegister(ctx.module);
          emit(ctx.module, task.catchBlock, {
            op: OP.PHI,
            dest: phiReg,
            incoming: paramIncoming,
          }, task.loc);
        }
        if (implicitParamPreds.length > 0) {
          paramReg = newRegister(ctx.module);
          emit(ctx.module, task.catchBlock, {
            op: OP.OPAQUE,
            dest: paramReg,
            reason: REASONS.ENVIRONMENTAL,
            isCatchParam: true,
            catchFallbackReg: phiReg,
            details: 'catch parameter joins explicit and interprocedural throws',
            affects: null,
          }, task.loc);
        } else {
          paramReg = phiReg;
        }
      }
      bindDestructuringTarget(ctx, task.handler.param, paramReg, BIND.LET, task.loc);
    } else {
      // Parameterless `catch {}`: clear any pending interprocedural throw so it
      // does not leak out of the catch block to an enclosing try/catch.
      emit(ctx.module, task.catchBlock, {
        op: OP.OPAQUE,
        dest: newRegister(ctx.module),
        isCatchParam: true,
        catchClearOnly: true,
        affects: null,
      }, task.loc);
    }

    ctx._work.push({
      kind: 'finish_try_catch',
      loc: task.loc,
      catchBlock: task.catchBlock,
      finallyBlock: task.finallyBlock,
      mergeBlock: task.mergeBlock,
      tryExitScope,
      tryExitBlock: tryNormalPred,
      tryFellThrough,
      finalizer: task.finalizer,
      entryScope: task.entryScope,
      outerScopeDepth: task.outerScopeDepth,
    });
    ctx._work.push({ kind: 'after_stmt' });
    ctx._work.push({ kind: 'lower_stmt', node: task.handler.body });
    return;
  }

  // No catch — pop this try's finally from _finallyStack before
  // lowering the normal finally body (so statements inside finally
  // don't re-enter this same finally).
  let poppedFinally = null;
  if (task.finalizer && ctx._finallyStack && ctx._finallyStack.length > 0) {
    poppedFinally = ctx._finallyStack.pop();
  }

  if (task.finallyBlock) {
    const finPreds = [];
    if (tryFellThrough) {
      finPreds.push({ block: tryExitBlock, scope: tryExitScope });
    }
    if (poppedFinally && poppedFinally.throwExitPreds && poppedFinally.throwExitPreds.length > 0) {
      for (const tp of poppedFinally.throwExitPreds) {
        finPreds.push({
          block: tp.block,
          scope: trimSnapshotToDepth(tp.scope, task.outerScopeDepth),
        });
      }
    }
    ctx.currentBlock = task.finallyBlock;
    restoreScope(ctx.scope, tryFellThrough ? tryExitScope : task.entryScope);
    if (finPreds.length === 0) {
      // Try never completes normally (e.g. unconditional throw/return
      // whose abrupt exit already inlined `finally`). Mark normal
      // finallyBlock & mergeBlock unreachable so post-try code is dead.
      task.finallyBlock._dead = true;
      emit(ctx.module, task.finallyBlock, { op: OP.UNREACHABLE }, task.loc);
      task.mergeBlock._dead = true;
      ctx.currentBlock = task.mergeBlock;
      return;
    }
    emitScopePhis(ctx, task.finallyBlock, finPreds, task.loc);
    let savedThrowReg = null;
    let savedDefReg = null;
    if (poppedFinally && poppedFinally.throwExitPreds && poppedFinally.throwExitPreds.length > 0) {
      savedThrowReg = newRegister(ctx.module);
      emit(ctx.module, task.finallyBlock, {
        op: OP.OPAQUE,
        dest: savedThrowReg,
        isFinallySaveThrow: true,
        affects: null,
      }, task.loc);
      savedDefReg = newRegister(ctx.module);
      emit(ctx.module, task.finallyBlock, {
        op: OP.OPAQUE,
        dest: savedDefReg,
        isFinallySaveDef: true,
        affects: null,
      }, task.loc);
    }
    ctx._work.push({
      kind: 'finish_try_finally',
      loc: task.loc,
      finallyBlock: task.finallyBlock,
      mergeBlock: task.mergeBlock,
      savedThrowReg,
      savedDefReg,
    });
    ctx._work.push({ kind: 'after_stmt' });
    ctx._work.push({ kind: 'lower_stmt', node: task.finalizer });
    return;
  }

  ctx.currentBlock = task.mergeBlock;
  if (!tryFellThrough) {
    task.mergeBlock._dead = true;
  }
}

function finishTryCatchStep(ctx, task) {
  const catchExitBlock = ctx.currentBlock;
  const catchFellThrough = isLiveOpenBlock(catchExitBlock);
  if (ctx.fn && ctx.scope.frames.length > 0) {
    recordDyingFrameSlots(ctx.fn, ctx.scope.frames[ctx.scope.frames.length - 1]);
  }
  popFrame(ctx.scope);  // pop the block frame we pushed for catch param
  const catchExitScope = trimSnapshotToDepth(snapshotScope(ctx.scope), task.outerScopeDepth);

  // Pop this try's finally from _finallyStack before entering normal finally.
  if (task.finalizer && ctx._finallyStack && ctx._finallyStack.length > 0) {
    ctx._finallyStack.pop();
  }

  const afterCatchTarget = task.finallyBlock || task.mergeBlock;
  if (catchFellThrough) {
    emit(ctx.module, catchExitBlock, {
      op: OP.JUMP, target: afterCatchTarget.id,
    }, task.loc);
    addEdge(catchExitBlock, afterCatchTarget);
  }

  const normalPreds = [];
  if (task.tryFellThrough) {
    normalPreds.push({ block: task.tryExitBlock, scope: task.tryExitScope });
  }
  if (catchFellThrough) {
    normalPreds.push({ block: catchExitBlock, scope: catchExitScope });
  }

  if (task.finallyBlock) {
    ctx.currentBlock = task.finallyBlock;
    restoreScope(ctx.scope, task.entryScope);
    if (normalPreds.length === 0) {
      task.finallyBlock._dead = true;
      emit(ctx.module, task.finallyBlock, { op: OP.UNREACHABLE }, task.loc);
      task.mergeBlock._dead = true;
      ctx.currentBlock = task.mergeBlock;
      return;
    }
    emitScopePhis(ctx, task.finallyBlock, normalPreds, task.loc);
    ctx._work.push({
      kind: 'finish_try_finally',
      loc: task.loc,
      finallyBlock: task.finallyBlock,
      mergeBlock: task.mergeBlock,
    });
    ctx._work.push({ kind: 'after_stmt' });
    ctx._work.push({ kind: 'lower_stmt', node: task.finalizer });
    return;
  }

  ctx.currentBlock = task.mergeBlock;
  restoreScope(ctx.scope, task.entryScope);
  if (normalPreds.length > 0) {
    emitScopePhis(ctx, task.mergeBlock, normalPreds, task.loc);
  } else {
    task.mergeBlock._dead = true;
  }
}

function finishTryFinallyStep(ctx, task) {
  const finallyExitBlock = ctx.currentBlock;
  if (isLiveOpenBlock(finallyExitBlock)) {
    if (task.savedThrowReg != null) {
      const outerCatch = activeDirectCatch(ctx);
      const outerFin = !outerCatch ? activeDirectFinally(ctx) : null;
      const condReg = newRegister(ctx.module);
      emit(ctx.module, finallyExitBlock, {
        op: OP.OPAQUE,
        dest: condReg,
        isPostFinallyThrowCheck: true,
        savedThrowReg: task.savedThrowReg,
        savedDefReg: task.savedDefReg,
        toOuterCatch: !!outerCatch,
        affects: null,
      }, task.loc);
      if (outerCatch) {
        emit(ctx.module, finallyExitBlock, {
          op: OP.BRANCH,
          cond: condReg,
          trueTarget: outerCatch.block.id,
          falseTarget: task.mergeBlock.id,
        }, task.loc);
        addEdge(finallyExitBlock, outerCatch.block);
        addEdge(finallyExitBlock, task.mergeBlock);
        outerCatch.implicitCatchSources.push({
          block: finallyExitBlock,
          scope: snapshotScope(ctx.scope),
        });
      } else if (outerFin) {
        emit(ctx.module, finallyExitBlock, {
          op: OP.BRANCH,
          cond: condReg,
          trueTarget: outerFin.finallyBlock.id,
          falseTarget: task.mergeBlock.id,
        }, task.loc);
        addEdge(finallyExitBlock, outerFin.finallyBlock);
        addEdge(finallyExitBlock, task.mergeBlock);
        outerFin.throwExitPreds.push({
          block: finallyExitBlock,
          scope: snapshotScope(ctx.scope),
        });
      } else {
        const rethrowBlock = createBlock(ctx.module);
        ctx.blocks.set(rethrowBlock.id, rethrowBlock);
        emit(ctx.module, finallyExitBlock, {
          op: OP.BRANCH,
          cond: condReg,
          trueTarget: rethrowBlock.id,
          falseTarget: task.mergeBlock.id,
        }, task.loc);
        addEdge(finallyExitBlock, rethrowBlock);
        addEdge(finallyExitBlock, task.mergeBlock);
        const rethrowVal = newRegister(ctx.module);
        emit(ctx.module, rethrowBlock, {
          op: OP.OPAQUE,
          dest: rethrowVal,
          isRethrowValue: true,
          savedThrowReg: task.savedThrowReg,
          affects: null,
        }, task.loc);
        emit(ctx.module, rethrowBlock, {
          op: OP.THROW,
          value: rethrowVal,
        }, task.loc);
      }
    } else {
      emit(ctx.module, finallyExitBlock, {
        op: OP.JUMP, target: task.mergeBlock.id,
      }, task.loc);
      addEdge(finallyExitBlock, task.mergeBlock);
    }
  } else {
    task.mergeBlock._dead = true;
  }
  ctx.currentBlock = task.mergeBlock;
}

// --- switch statement lowering ----------------------------------------
//
// `switch (disc) { case v1: body1; case v2: body2; default: bodyD; }`
//
// Each case restores its pre-case dispatch scope (merging via Phis
// with any fall-through from the preceding case), runs inside a
// switch-scoped block frame (for `let`/`const`), and `finish_switch`
// emits exit Phis across all `breakSources`, final fall-through, and
// the no-default miss edge.
function beginSwitch(ctx, node, loc) {
  const labels = ctx._pendingLabels || null;
  ctx._pendingLabels = null;

  const discReg = lowerExpression(ctx, node.discriminant);
  if (ctx.currentBlock && ctx.currentBlock._hasMayThrow) emitTryThrowCheck(ctx, loc);
  const predBlock = ctx.currentBlock;
  const outerScopeDepth = ctx.scope.frames.length;
  const preSwitchScope = snapshotScope(ctx.scope);

  const bodyBlocks = node.cases.map(() => {
    const b = createBlock(ctx.module);
    ctx.blocks.set(b.id, b);
    return b;
  });
  const exitBlock = createBlock(ctx.module);
  ctx.blocks.set(exitBlock.id, exitBlock);

  let defaultIndex = -1;
  for (let i = 0; i < node.cases.length; i++) {
    if (node.cases[i].test == null) { defaultIndex = i; break; }
  }

  const testIndices = [];
  for (let i = 0; i < node.cases.length; i++) {
    if (node.cases[i].test != null) testIndices.push(i);
  }
  const finalFallback = defaultIndex >= 0
    ? bodyBlocks[defaultIndex]
    : exitBlock;

  if (node.cases.length === 0) {
    if (isLiveOpenBlock(predBlock)) {
      emit(ctx.module, predBlock, {
        op: OP.JUMP, target: exitBlock.id,
      }, loc);
      addEdge(predBlock, exitBlock);
    } else {
      exitBlock._dead = true;
    }
    ctx.currentBlock = exitBlock;
    return;
  }

  // Push a block frame for the switch body so `let`/`const` declared
  // inside cases are scoped to the switch block.
  pushBlockFrame(ctx.scope, ctx.module, node);
  const switchBodyStmts = [];
  for (const c of node.cases) {
    if (c && c.consequent) {
      for (const s of c.consequent) switchBodyStmts.push(s);
    }
  }
  prebindDirectLexicals(ctx, switchBodyStmts);
  const switchScopeDepth = ctx.scope.frames.length;

  const testBlocks = new Array(node.cases.length).fill(null);
  const testScopes = new Array(node.cases.length).fill(null);
  let missBlock = null;
  let missScope = null;

  if (!isLiveOpenBlock(predBlock)) {
    for (const b of bodyBlocks) b._dead = true;
    exitBlock._dead = true;
  } else if (testIndices.length === 0) {
    // Only `default:`
    emit(ctx.module, predBlock, {
      op: OP.JUMP, target: finalFallback.id,
    }, loc);
    addEdge(predBlock, finalFallback);
    testBlocks[defaultIndex] = predBlock;
    testScopes[defaultIndex] = snapshotScope(ctx.scope);
  } else {
    let curTestBlock = predBlock;
    for (let k = 0; k < testIndices.length; k++) {
      const i = testIndices[k];
      const caseNode = node.cases[i];
      ctx.currentBlock = curTestBlock;
      const caseValReg = lowerExpression(ctx, caseNode.test);
      const eqReg = newRegister(ctx.module);
      emit(ctx.module, ctx.currentBlock, {
        op: OP.BIN_OP,
        dest: eqReg,
        operator: '===',
        left: discReg,
        right: caseValReg,
      }, loc);
      const nextTestBlock = (k + 1 < testIndices.length)
        ? (() => {
            const b = createBlock(ctx.module);
            ctx.blocks.set(b.id, b);
            return b;
          })()
        : finalFallback;
      const dispatchBlock = ctx.currentBlock;
      const dispatchScope = snapshotScope(ctx.scope);
      emit(ctx.module, dispatchBlock, {
        op: OP.BRANCH,
        cond: eqReg,
        trueTarget: bodyBlocks[i].id,
        falseTarget: nextTestBlock.id,
      }, loc);
      addEdge(dispatchBlock, bodyBlocks[i]);
      addEdge(dispatchBlock, nextTestBlock);
      testBlocks[i] = dispatchBlock;
      testScopes[i] = dispatchScope;
      if (k + 1 === testIndices.length) {
        if (defaultIndex >= 0) {
          testBlocks[defaultIndex] = dispatchBlock;
          testScopes[defaultIndex] = dispatchScope;
        } else {
          missBlock = dispatchBlock;
          missScope = dispatchScope;
        }
      }
      curTestBlock = nextTestBlock;
    }
  }

  if (!ctx._loopStack) ctx._loopStack = [];
  const loopEntry = {
    labels,
    headerBlock: predBlock,
    bodyBlock: null,
    exitBlock,
    continueTarget: null,
    phis: [],
    breakSources: [],
    exitScopeDepth: outerScopeDepth,
    finallyDepth: ctx._finallyStack ? ctx._finallyStack.length : 0,
    catchDepth: ctx._catchStack ? ctx._catchStack.length : 0,
  };
  ctx._loopStack.push(loopEntry);

  const switchCtx = {
    loc,
    exitBlock,
    bodyBlocks,
    cases: node.cases,
    preSwitchScope,
    outerScopeDepth,
    switchScopeDepth,
    testBlocks,
    testScopes,
    missBlock,
    missScope,
    prevFallthrough: null,
    lastFallthrough: null,
    loopEntry,
  };

  ctx._work.push({ kind: 'finish_switch', switchCtx });
  for (let i = node.cases.length - 1; i >= 0; i--) {
    const caseNode = node.cases[i];
    const nextBody = (i + 1 < node.cases.length)
      ? bodyBlocks[i + 1]
      : exitBlock;
    ctx._work.push({
      kind: 'finish_switch_case',
      switchCtx,
      caseIdx: i,
      bodyBlock: bodyBlocks[i],
      nextBody,
      exitBlock,
      loc,
    });
    for (let j = caseNode.consequent.length - 1; j >= 0; j--) {
      ctx._work.push({ kind: 'after_stmt' });
      ctx._work.push({ kind: 'lower_stmt', node: caseNode.consequent[j] });
    }
    ctx._work.push({
      kind: 'begin_switch_case',
      switchCtx,
      caseIdx: i,
      loc,
    });
  }
}

function beginSwitchCaseStep(ctx, task) {
  const sc = task.switchCtx;
  const i = task.caseIdx;
  const bodyBlock = sc.bodyBlocks[i];
  const directBlock = sc.testBlocks[i];
  const directScope = sc.testScopes[i] || sc.preSwitchScope;

  ctx.currentBlock = bodyBlock;
  restoreScope(ctx.scope, directScope);

  const preds = [];
  if (directBlock && directBlock.succs.includes(bodyBlock.id)) {
    preds.push({ block: directBlock, scope: directScope });
  }
  if (sc.prevFallthrough) {
    preds.push(sc.prevFallthrough);
  }
  sc.prevFallthrough = null;

  if (preds.length > 0) {
    emitScopePhis(ctx, bodyBlock, preds, task.loc);
  } else {
    bodyBlock._dead = true;
  }
}

function finishSwitchCaseStep(ctx, task) {
  const sc = task.switchCtx;
  const curBlock = ctx.currentBlock;
  if (isLiveOpenBlock(curBlock)) {
    emit(ctx.module, curBlock, {
      op: OP.JUMP, target: task.nextBody.id,
    }, task.loc);
    addEdge(curBlock, task.nextBody);
    const ft = {
      block: curBlock,
      scope: trimSnapshotToDepth(snapshotScope(ctx.scope), sc.switchScopeDepth),
    };
    sc.prevFallthrough = ft;
    if (task.caseIdx === sc.cases.length - 1) {
      sc.lastFallthrough = ft;
    }
  } else {
    sc.prevFallthrough = null;
  }
}

function finishSwitchStep(ctx, task) {
  const sc = task.switchCtx;
  if (ctx._loopStack && ctx._loopStack.length > 0) {
    ctx._loopStack.pop();
  }
  if (ctx.fn && ctx.scope.frames.length > 0) {
    recordDyingFrameSlots(ctx.fn, ctx.scope.frames[ctx.scope.frames.length - 1]);
  }
  popFrame(ctx.scope);

  const exitPreds = [];
  if (sc.missBlock && sc.missBlock.succs.includes(sc.exitBlock.id)) {
    exitPreds.push({
      block: sc.missBlock,
      scope: trimSnapshotToDepth(sc.missScope, sc.outerScopeDepth),
    });
  }
  if (sc.lastFallthrough) {
    exitPreds.push({
      block: sc.lastFallthrough.block,
      scope: trimSnapshotToDepth(sc.lastFallthrough.scope, sc.outerScopeDepth),
    });
  }
  for (const src of sc.loopEntry.breakSources || []) {
    exitPreds.push({
      block: src.block,
      scope: trimSnapshotToDepth(src.scope, sc.outerScopeDepth),
    });
  }

  ctx.currentBlock = sc.exitBlock;
  restoreScope(ctx.scope, sc.preSwitchScope);
  if (exitPreds.length > 0) {
    emitScopePhis(ctx, sc.exitBlock, exitPreds, sc.loc);
  } else {
    sc.exitBlock._dead = true;
  }
}

function lowerWith(ctx, node, loc) {
  let withObjReg = null;
  if (node.object) {
    const rawObjReg = lowerExpression(ctx, node.object);
    withObjReg = newRegister(ctx.module);
    emit(ctx.module, ctx.currentBlock, {
      op: OP.CAST, castKind: 'withScope', dest: withObjReg, source: rawObjReg,
    }, loc);
    if (ctx.currentBlock && ctx.currentBlock._hasMayThrow) emitTryThrowCheck(ctx, loc);
  }
  if (node.body) {
    if (!ctx._withStack) ctx._withStack = [];
    if (withObjReg != null) {
      ctx._withStack.push({ objReg: withObjReg, scopeDepth: ctx.scope.frames.length });
      ctx._work.push({ kind: 'leave_with' });
    }
    ctx._work.push({ kind: 'after_stmt' });
    ctx._work.push({ kind: 'lower_stmt', node: node.body });
  }
}

function lowerThrow(ctx, node, loc) {
  let argReg = null;
  if (node.argument) {
    argReg = lowerExpression(ctx, node.argument);
    if (ctx.currentBlock && ctx.currentBlock._hasMayThrow) emitTryThrowCheck(ctx, loc);
  } else {
    argReg = newRegister(ctx.module);
    emit(ctx.module, ctx.currentBlock, {
      op: OP.CONST, dest: argReg, value: undefined,
    }, loc);
  }
  const catchEntry = (ctx._catchStack && ctx._catchStack.length > 0)
    ? ctx._catchStack[ctx._catchStack.length - 1]
    : null;
  const targetFinallyDepth = catchEntry && catchEntry.finallyDepth != null
    ? catchEntry.finallyDepth
    : 0;

  // If this throw crosses one or more `finally` blocks before
  // reaching its enclosing `catch` (or uncaught exit), inline
  // those `finally` bodies first, then complete the throw.
  if (ctx._finallyStack && ctx._finallyStack.length > targetFinallyDepth && isLiveOpenBlock(ctx.currentBlock)) {
    const poppedFinallies = ctx._finallyStack.splice(targetFinallyDepth);
    ctx._work.push({
      kind: 'finish_abrupt_throw',
      argReg,
      catchEntry,
      poppedFinallies,
      loc,
    });
    for (let i = 0; i < poppedFinallies.length; i++) {
      ctx._work.push({ kind: 'after_stmt' });
      ctx._work.push({ kind: 'lower_stmt', node: poppedFinallies[i].finalizer });
    }
    return;
  }
  emitThrowTransfer(ctx, argReg, catchEntry, loc);
}

function emitThrowTransfer(ctx, argReg, catchEntry, loc) {
  if (!isLiveOpenBlock(ctx.currentBlock)) return;
  if (catchEntry && catchEntry.block) {
    catchEntry.throwSources.push({
      block: ctx.currentBlock,
      reg: argReg,
      scope: snapshotScope(ctx.scope),
    });
    emit(ctx.module, ctx.currentBlock, {
      op: OP.JUMP, target: catchEntry.block.id,
    }, loc);
    addEdge(ctx.currentBlock, catchEntry.block);
    return;
  }
  emit(ctx.module, ctx.currentBlock, {
    op: OP.THROW, value: argReg,
  }, loc);
}

function finishAbruptThrowStep(ctx, task) {
  if (task.poppedFinallies && task.poppedFinallies.length > 0) {
    ctx._finallyStack.push(...task.poppedFinallies);
  }
  emitThrowTransfer(ctx, task.argReg, task.catchEntry, task.loc);
}

// --- Helpers for loop lowering ------------------------------------------

// collectAssignedNames(nodes, out)
//
// Walks a list of statement AST nodes and collects the names of
// all identifiers declared or assigned (including destructuring
// patterns, loop tests, initializers, and updates). Stops at
// nested function boundaries.
function collectAssignedNames(nodes, out) {
  const stack = nodes.slice().reverse();
  while (stack.length > 0) {
    const n = stack.pop();
    if (!n) continue;
    if (n.type === 'VariableDeclaration') {
      for (const d of n.declarations) {
        if (!d) continue;
        if (d.id) collectPatternIdentifiers(d.id, out);
        if (d.init) collectAssignedNamesFromExpression(d.init, out);
      }
      continue;
    }
    if (n.type === 'ExpressionStatement') {
      collectAssignedNamesFromExpression(n.expression, out);
      continue;
    }
    if (n.type === 'ReturnStatement' || n.type === 'ThrowStatement') {
      if (n.argument) collectAssignedNamesFromExpression(n.argument, out);
      continue;
    }
    if (n.type === 'BlockStatement') {
      for (let i = n.body.length - 1; i >= 0; i--) stack.push(n.body[i]);
      continue;
    }
    if (n.type === 'IfStatement') {
      if (n.test) collectAssignedNamesFromExpression(n.test, out);
      if (n.consequent) stack.push(n.consequent);
      if (n.alternate) stack.push(n.alternate);
      continue;
    }
    if (n.type === 'ForStatement' || n.type === 'WhileStatement' ||
        n.type === 'DoWhileStatement') {
      if (n.init) {
        if (n.init.type === 'VariableDeclaration') {
          for (const d of n.init.declarations) {
            if (!d) continue;
            if (d.id) collectPatternIdentifiers(d.id, out);
            if (d.init) collectAssignedNamesFromExpression(d.init, out);
          }
        } else {
          collectAssignedNamesFromExpression(n.init, out);
        }
      }
      if (n.test) collectAssignedNamesFromExpression(n.test, out);
      if (n.update) collectAssignedNamesFromExpression(n.update, out);
      if (n.body) stack.push(n.body);
      continue;
    }
    if (n.type === 'ForInStatement' || n.type === 'ForOfStatement') {
      if (n.left && n.left.type === 'VariableDeclaration') {
        for (const d of n.left.declarations) {
          if (d && d.id) collectPatternIdentifiers(d.id, out);
        }
      } else if (n.left) {
        collectPatternIdentifiers(n.left, out);
      }
      if (n.right) collectAssignedNamesFromExpression(n.right, out);
      if (n.body) stack.push(n.body);
      continue;
    }
    if (n.type === 'LabeledStatement') { stack.push(n.body); continue; }
    if (n.type === 'WithStatement') {
      if (n.object) collectAssignedNamesFromExpression(n.object, out);
      if (n.body) stack.push(n.body);
      continue;
    }
    if (n.type === 'TryStatement') {
      if (n.block) stack.push(n.block);
      if (n.handler && n.handler.body) stack.push(n.handler.body);
      if (n.finalizer) stack.push(n.finalizer);
      continue;
    }
    if (n.type === 'SwitchStatement') {
      if (n.discriminant) collectAssignedNamesFromExpression(n.discriminant, out);
      for (const c of n.cases) {
        if (c.test) collectAssignedNamesFromExpression(c.test, out);
        for (let i = c.consequent.length - 1; i >= 0; i--) stack.push(c.consequent[i]);
      }
      continue;
    }
  }
}

function collectAssignedNamesFromExpression(node, out) {
  const stack = [node];
  while (stack.length > 0) {
    const n = stack.pop();
    if (!n) continue;
    if (n.type === 'AssignmentExpression') {
      if (n.left) {
        collectPatternIdentifiers(n.left, out);
        if (n.left.type === 'MemberExpression') {
          stack.push(n.left);
        }
      }
      stack.push(n.right);
      continue;
    }
    if (n.type === 'UpdateExpression') {
      if (n.argument && n.argument.type === 'Identifier') out.add(n.argument.name);
      else if (n.argument && n.argument.type === 'MemberExpression') stack.push(n.argument);
      continue;
    }
    if (n.type === 'BinaryExpression' || n.type === 'LogicalExpression') {
      stack.push(n.left); stack.push(n.right); continue;
    }
    if (n.type === 'UnaryExpression' || n.type === 'SpreadElement' ||
        n.type === 'YieldExpression' || n.type === 'AwaitExpression') {
      stack.push(n.argument); continue;
    }
    if (n.type === 'ConditionalExpression') {
      stack.push(n.test); stack.push(n.consequent); stack.push(n.alternate);
      continue;
    }
    if (n.type === 'CallExpression' || n.type === 'NewExpression') {
      stack.push(n.callee);
      if (n.arguments) for (const a of n.arguments) stack.push(a);
      continue;
    }
    if (n.type === 'MemberExpression') {
      stack.push(n.object);
      if (n.computed && n.property) stack.push(n.property);
      continue;
    }
    if (n.type === 'SequenceExpression') {
      for (const e of n.expressions) stack.push(e);
      continue;
    }
    if (n.type === 'TemplateLiteral' && n.expressions) {
      for (const e of n.expressions) stack.push(e);
      continue;
    }
    if (n.type === 'ArrayExpression' && n.elements) {
      for (const e of n.elements) if (e) stack.push(e);
      continue;
    }
    if (n.type === 'ObjectExpression' && n.properties) {
      for (const p of n.properties) {
        if (!p) continue;
        if (p.type === 'SpreadElement') stack.push(p.argument);
        else {
          if (p.computed && p.key) stack.push(p.key);
          if (p.value) stack.push(p.value);
        }
      }
      continue;
    }
  }
}

// tryCaptureFromOuterScope — if `name` is bound in any enclosing
// function's scope (recorded on ctx._funcStack), mark the
// current function as capturing that register, bind the name
// in the inner scope to a fresh "capture register", and return
// the inner register. Returns null if the name isn't found in
// any outer scope.
//
// Captures are threaded at call time: applyCall reads each
// captured outer register's value from the caller's state and
// binds it to the inner register in the callee's initial state.
// This models JavaScript closure semantics where an inner
// function "sees" the outer variables via reference.
//
// Note: since our SSA registers are immutable, captures
// snapshot the outer register at the point of the inner
// function's invocation (not at the point of its definition).
// This matches JS semantics when the outer variable isn't
// reassigned between closure creation and invocation, which is
// the dominant case. For correct mutation-across-closure
// modeling a future refinement would introduce "cell" boxes.
function recordCallInstr(ctx, instr) {
  if (!ctx._callInstrs) ctx._callInstrs = [];
  ctx._callInstrs.push({
    instr,
    fn: ctx.fn,
    scope: snapshotScope(ctx.scope),
  });
}

function tryCaptureFromOuterScope(ctx, name, loc) {
  if (!ctx._funcStack || ctx._funcStack.length === 0) return null;

  // Find the frame where the name is defined (walking from
  // the immediate parent up to the module top).
  let frameIdx = -1;
  for (let i = ctx._funcStack.length - 1; i >= 0; i--) {
    if (lookupBinding(ctx._funcStack[i].scope, name) != null) {
      frameIdx = i;
      break;
    }
  }
  if (frameIdx === -1) return null;

  // Walk outermost-to-innermost so every intermediate function in
  // the chain records its own slot-keyed capture.
  for (let level = frameIdx + 1; level <= ctx._funcStack.length; level++) {
    const levelFn = (level === ctx._funcStack.length)
      ? ctx.fn
      : ctx._funcStack[level].fn;
    const levelScope = (level === ctx._funcStack.length)
      ? ctx.scope
      : ctx._funcStack[level].scope;

    if (lookupBinding(levelScope, name) != null) continue;

    const parentScope = ctx._funcStack[level - 1].scope;
    const parentFn = ctx._funcStack[level - 1].fn;
    const parentBinding = lookupBinding(parentScope, name);
    if (!parentBinding || parentBinding.reg == null) continue;

    if (!levelFn._captureMap) levelFn._captureMap = Object.create(null);
    if (levelFn._captureMap[name] != null) {
      if (lookupBinding(levelScope, name) == null) {
        defineHoisted(levelScope, name, levelFn._captureMap[name], BIND.VAR, !!parentBinding.boxed);
      }
      continue;
    }
    const innerReg = newRegister(ctx.module);
    levelFn._captureMap[name] = innerReg;
    if (!levelFn.captures) levelFn.captures = [];
    const slotKey = parentFn.id + ':' + parentBinding.frameId + ':' + name;
    levelFn.captures.push({
      name,
      slotKey,
      frameId: parentBinding.frameId,
      outerReg: parentBinding.reg,
      innerReg,
      definingFn: parentFn,
      tdzAtCapture: !!parentBinding.tdz,
      boxed: !!parentBinding.boxed,
    });
    defineHoisted(levelScope, name, innerReg, BIND.VAR, !!parentBinding.boxed);
  }

  return lookupName(ctx.scope, name);
}

// exprToPattern — iteratively convert ArrayExpression / ObjectExpression
// trees into ArrayPattern / ObjectPattern trees for destructuring
// assignment without growing the JS call stack.
function exprToPattern(root) {
  if (!root) return root;
  const converted = new Map();
  const stack = [{ node: root, visited: false }];
  while (stack.length > 0) {
    const item = stack.pop();
    const n = item.node;
    if (!n) continue;
    if (n.type === 'ArrayPattern' || n.type === 'ObjectPattern' ||
        n.type === 'Identifier' || n.type === 'MemberExpression' ||
        n.type === 'RestElement' || n.type === 'AssignmentPattern') {
      converted.set(n, n);
      continue;
    }
    if (n.type === 'ArrayExpression') {
      if (!item.visited) {
        stack.push({ node: n, visited: true });
        for (let i = n.elements.length - 1; i >= 0; i--) {
          const e = n.elements[i];
          if (!e) continue;
          if (e.type === 'SpreadElement') stack.push({ node: e.argument, visited: false });
          else stack.push({ node: e, visited: false });
        }
      } else {
        const elems = n.elements.map(e => {
          if (e == null) return null;
          if (e.type === 'SpreadElement') {
            return {
              type: 'RestElement',
              argument: converted.get(e.argument) || e.argument,
              loc: e.loc, start: e.start, end: e.end,
            };
          }
          return converted.get(e) || e;
        });
        converted.set(n, {
          type: 'ArrayPattern',
          elements: elems,
          loc: n.loc, start: n.start, end: n.end,
        });
      }
      continue;
    }
    if (n.type === 'ObjectExpression') {
      if (!item.visited) {
        stack.push({ node: n, visited: true });
        for (let i = n.properties.length - 1; i >= 0; i--) {
          const p = n.properties[i];
          if (!p) continue;
          if (p.type === 'SpreadElement') stack.push({ node: p.argument, visited: false });
          else if (p.value) stack.push({ node: p.value, visited: false });
        }
      } else {
        const props = n.properties.map(p => {
          if (p.type === 'SpreadElement') {
            return {
              type: 'RestElement',
              argument: converted.get(p.argument) || p.argument,
              loc: p.loc, start: p.start, end: p.end,
            };
          }
          return {
            type: 'Property',
            key: p.key,
            value: converted.get(p.value) || p.value,
            kind: 'init',
            shorthand: !!p.shorthand,
            computed: !!p.computed,
            method: false,
            loc: p.loc, start: p.start, end: p.end,
          };
        });
        converted.set(n, {
          type: 'ObjectPattern',
          properties: props,
          loc: n.loc, start: n.start, end: n.end,
        });
      }
      continue;
    }
    converted.set(n, n);
  }
  return converted.get(root) || root;
}

// Shared iterative destructuring engine used by BOTH
// `bindDestructuringTarget` (declaration) and
// `assignDestructuringTarget` (reassignment). Supports arbitrarily
// deep nested patterns in O(1) JS stack, computed property keys
// (`const { [k]: v } = o`), rest elements, and defaults.
function destructureTargetIter(ctx, rootTarget, rootSrcReg, isAssign, bindKind, loc) {
  if (!rootTarget) return;
  const work = [{ kind: 'node', target: rootTarget, srcReg: rootSrcReg }];

  while (work.length > 0) {
    const item = work.pop();
    if (item.kind === 'obj_prop') {
      const { prop, srcReg, namedKeys } = item;
      if (prop.type === 'RestElement') {
        const restReg = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.ALLOC,
          dest: restReg,
          kind: 'Object',
          fields: new Map(),
          restSource: srcReg,
          restOmit: namedKeys.slice(),
        }, loc);
        work.push({ kind: 'node', target: prop.argument, srcReg: restReg });
        continue;
      }
      if (prop.type !== 'Property') continue;
      let elemReg;
      if (prop.computed && prop.key) {
        const keyReg = lowerExpression(ctx, prop.key);
        elemReg = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.GET_INDEX, dest: elemReg, object: srcReg, key: keyReg,
        }, loc);
      } else {
        const keyName = prop.key && prop.key.type === 'Identifier' ? prop.key.name
          : prop.key && prop.key.type === 'Literal' ? String(prop.key.value) : null;
        if (keyName == null) continue;
        elemReg = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.GET_PROP, dest: elemReg, object: srcReg, propName: keyName,
        }, loc);
      }
      work.push({ kind: 'node', target: prop.value, srcReg: elemReg });
      continue;
    }

    if (item.kind === 'arr_elem') {
      const { elem, index, srcReg } = item;
      if (elem.type === 'RestElement') {
        const restReg = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.ALLOC,
          dest: restReg,
          kind: 'Array',
          fields: new Map(),
          restSource: srcReg,
          restSliceFrom: index,
        }, loc);
        work.push({ kind: 'node', target: elem.argument, srcReg: restReg });
        continue;
      }
      const idxReg = newRegister(ctx.module);
      emit(ctx.module, ctx.currentBlock, {
        op: OP.CONST, dest: idxReg, value: index,
      }, loc);
      const elemReg = newRegister(ctx.module);
      emit(ctx.module, ctx.currentBlock, {
        op: OP.GET_INDEX, dest: elemReg, object: srcReg, key: idxReg,
      }, loc);
      work.push({ kind: 'node', target: elem, srcReg: elemReg });
      continue;
    }

    const { target, srcReg } = item;
    if (!target) continue;

    if (target.type === 'Identifier') {
      if (isAssign) {
        let existing = lookupBinding(ctx.scope, target.name);
        if (!existing) {
          tryCaptureFromOuterScope(ctx, target.name, loc);
          existing = lookupBinding(ctx.scope, target.name);
        }
        if (existing && existing.boxed) {
          emitWriteBox(ctx, existing.reg, srcReg, loc);
        } else if (!existing || existing.implicitGlobal) {
          emit(ctx.module, ctx.currentBlock, {
            op: OP.SET_GLOBAL, name: target.name, value: srcReg,
          }, loc);
          if (target.name !== 'location' && target.name !== 'window' && target.name !== 'document') {
            updateName(ctx.scope, target.name, srcReg);
          }
        } else {
          updateName(ctx.scope, target.name, srcReg);
        }
      } else if (bindKind === BIND.VAR || bindKind === BIND.PARAM) {
        bindOrWriteBox(ctx, nearestFunctionFrame(ctx.scope), target.name, srcReg, bindKind, loc);
      } else {
        bindOrWriteBox(ctx, ctx.scope.frames.length - 1, target.name, srcReg, bindKind, loc);
      }
      continue;
    }

    if (target.type === 'AssignmentPattern') {
      const defReg = lowerExpression(ctx, target.right);
      const mergedReg = newRegister(ctx.module);
      emit(ctx.module, ctx.currentBlock, {
        op: OP.BIN_OP, dest: mergedReg, operator: '??',
        left: srcReg, right: defReg,
      }, loc);
      work.push({ kind: 'node', target: target.left, srcReg: mergedReg });
      continue;
    }

    if (target.type === 'ObjectPattern') {
      const namedKeys = [];
      for (const prop of target.properties) {
        if (prop && prop.type === 'Property' && !prop.computed && prop.key) {
          const keyName = prop.key.type === 'Identifier' ? prop.key.name
            : prop.key.type === 'Literal' ? String(prop.key.value) : null;
          if (keyName != null) namedKeys.push(keyName);
        }
      }
      for (let i = target.properties.length - 1; i >= 0; i--) {
        const prop = target.properties[i];
        if (!prop) continue;
        work.push({ kind: 'obj_prop', prop, srcReg, namedKeys });
      }
      continue;
    }

    if (target.type === 'ArrayPattern') {
      let restPos = -1;
      for (let i = 0; i < target.elements.length; i++) {
        if (target.elements[i] && target.elements[i].type === 'RestElement') {
          restPos = i;
          break;
        }
      }
      const limit = restPos >= 0 ? restPos : target.elements.length - 1;
      for (let i = limit; i >= 0; i--) {
        const elem = target.elements[i];
        if (elem == null) continue;
        work.push({ kind: 'arr_elem', elem, index: i, srcReg });
      }
      continue;
    }

    if (isAssign && target.type === 'MemberExpression') {
      const objReg = lowerExpression(ctx, target.object);
      if (target.computed) {
        const keyReg = lowerExpression(ctx, target.property);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.SET_INDEX, object: objReg, key: keyReg, value: srcReg,
        }, loc);
      } else {
        emit(ctx.module, ctx.currentBlock, {
          op: OP.SET_PROP, object: objReg, propName: target.property.name, value: srcReg,
        }, loc);
      }
      continue;
    }

    if (!isAssign) {
      const r = newRegister(ctx.module);
      emit(ctx.module, ctx.currentBlock, {
        op: OP.OPAQUE,
        dest: r,
        reason: REASONS.UNIMPLEMENTED,
        details: 'destructuring target shape not yet modeled: ' + target.type,
        affects: null,
      }, loc);
    }
  }
}

function assignDestructuringTarget(ctx, target, srcReg, loc) {
  destructureTargetIter(ctx, target, srcReg, true, BIND.VAR, loc);
}

function emitDisposeForFrame(ctx, frame) {
  if (!frame || !frame._disposables || frame._disposables.length === 0) return;
  if (!isLiveOpenBlock(ctx.currentBlock)) return;
  // ES2026 Explicit Resource Management: dispose resources in reverse (LIFO) order.
  for (let i = frame._disposables.length - 1; i >= 0; i--) {
    const d = frame._disposables[i];
    if (!d || d.reg == null || !isLiveOpenBlock(ctx.currentBlock)) continue;
    const loc = d.loc || null;
    const predBlock = ctx.currentBlock;
    const callBlock = createBlock(ctx.module);
    const doneBlock = createBlock(ctx.module);
    ctx.blocks.set(callBlock.id, callBlock);
    ctx.blocks.set(doneBlock.id, doneBlock);
    // Check `resource != null` before looking up `[Symbol.dispose]` / `[Symbol.asyncDispose]`
    const nullReg = newRegister(ctx.module);
    emit(ctx.module, predBlock, { op: OP.CONST, dest: nullReg, value: null }, loc);
    const notNullReg = newRegister(ctx.module);
    emit(ctx.module, predBlock, {
      op: OP.BIN_OP, dest: notNullReg, operator: '!=', left: d.reg, right: nullReg,
    }, loc);
    emit(ctx.module, predBlock, {
      op: OP.BRANCH, cond: notNullReg, trueTarget: callBlock.id, falseTarget: doneBlock.id,
    }, loc);
    addEdge(predBlock, callBlock);
    addEdge(predBlock, doneBlock);
    ctx.currentBlock = callBlock;
    const dispFnReg = newRegister(ctx.module);
    emit(ctx.module, callBlock, {
      op: OP.GET_PROP,
      dest: dispFnReg,
      object: d.reg,
      propName: d.isAsync ? '__sym:asyncDispose' : '__sym:dispose',
    }, loc);
    const fnCallBlock = createBlock(ctx.module);
    ctx.blocks.set(fnCallBlock.id, fnCallBlock);
    emit(ctx.module, callBlock, {
      op: OP.BRANCH, cond: dispFnReg, trueTarget: fnCallBlock.id, falseTarget: doneBlock.id,
    }, loc);
    addEdge(callBlock, fnCallBlock);
    addEdge(callBlock, doneBlock);
    ctx.currentBlock = fnCallBlock;
    const callDest = newRegister(ctx.module);
    const callInstr = {
      op: OP.CALL,
      dest: callDest,
      callee: dispFnReg,
      args: [],
      thisArg: d.reg,
      methodName: d.isAsync ? 'asyncDispose' : 'dispose',
      calleeName: null,
      spreadAt: null,
    };
    emit(ctx.module, fnCallBlock, callInstr, loc);
    recordCallInstr(ctx, callInstr);
    if (d.isAsync) {
      const awDest = newRegister(ctx.module);
      emit(ctx.module, fnCallBlock, {
        op: OP.CAST, castKind: 'await', dest: awDest, source: callDest,
      }, loc);
    }
    emitTryThrowCheck(ctx, loc);
    if (isLiveOpenBlock(ctx.currentBlock)) {
      emit(ctx.module, ctx.currentBlock, { op: OP.JUMP, target: doneBlock.id }, loc);
      addEdge(ctx.currentBlock, doneBlock);
    }
    ctx.currentBlock = doneBlock;
  }
}

function emitDisposeDownToDepth(ctx, targetDepth) {
  if (!ctx.scope || !ctx.scope.frames) return;
  for (let i = ctx.scope.frames.length - 1; i >= targetDepth; i--) {
    emitDisposeForFrame(ctx, ctx.scope.frames[i]);
  }
}

function lowerVarDecl(ctx, node, loc) {
  const declKind = node.kind || 'var';
  const isUsing = declKind === 'using' || declKind === 'await using';
  const bindingKind = (declKind === 'const' || isUsing) ? BIND.CONST
    : declKind === 'let' ? BIND.LET
    : BIND.VAR;

  for (const decl of node.declarations) {
    if (!decl.init && declKind === 'var' && decl.id && decl.id.type === 'Identifier') {
      // Bare `var x;` without an initializer is a no-op if `x` is
      // already bound in the current function frame (e.g. a formal
      // parameter `function f(x) { var x; return x; }` or a prior
      // `var x = value; var x;`).
      const fnIdx = nearestFunctionFrame(ctx.scope);
      const existing = ctx.scope.frames[fnIdx].bindings[decl.id.name];
      if (existing && !existing.tdz) continue;
    }
    let reg;
    if (decl.init) {
      reg = lowerExpression(ctx, decl.init);
      if (ctx.currentBlock && ctx.currentBlock._hasMayThrow) emitTryThrowCheck(ctx, loc);
    } else {
      reg = newRegister(ctx.module);
      emit(ctx.module, ctx.currentBlock, {
        op: OP.CONST, dest: reg, value: undefined,
      }, loc);
    }
    bindDestructuringTarget(ctx, decl.id, reg, bindingKind, loc);
    if (isUsing && ctx.scope.frames.length > 0) {
      const topFrame = ctx.scope.frames[ctx.scope.frames.length - 1];
      if (!topFrame._disposables) topFrame._disposables = [];
      topFrame._disposables.push({ reg, isAsync: declKind === 'await using', loc });
    }
  }
}

function bindDestructuringTarget(ctx, target, srcReg, kind, loc) {
  destructureTargetIter(ctx, target, srcReg, false, kind, loc);
}

function lowerReturn(ctx, node, loc) {
  let reg = null;
  if (node.argument) reg = lowerExpression(ctx, node.argument);
  else {
    reg = newRegister(ctx.module);
    emit(ctx.module, ctx.currentBlock, {
      op: OP.CONST, dest: reg, value: undefined,
    }, loc);
  }
  // Dispose any `using` / `await using` resources declared in active frames
  // before returning.
  emitDisposeDownToDepth(ctx, 0);
  // If inside a `try` with a `catch`, fork a conservative may-throw
  // edge before returning so pre-return assignments reach `catch`.
  emitPreAbruptCatchFork(ctx, loc, 0);

  // If inside one or more `finally` blocks, inline them before returning.
  if (ctx._finallyStack && ctx._finallyStack.length > 0 && isLiveOpenBlock(ctx.currentBlock)) {
    const poppedFinallies = ctx._finallyStack.splice(0);
    ctx._work.push({
      kind: 'finish_abrupt_return',
      valReg: reg,
      poppedFinallies,
      loc,
    });
    for (let i = 0; i < poppedFinallies.length; i++) {
      ctx._work.push({ kind: 'after_stmt' });
      ctx._work.push({ kind: 'lower_stmt', node: poppedFinallies[i].finalizer });
    }
    return;
  }
  emitReturnInstr(ctx, reg, loc);
}

function emitReturnInstr(ctx, reg, loc) {
  if (!isLiveOpenBlock(ctx.currentBlock)) return;
  emit(ctx.module, ctx.currentBlock, {
    op: OP.RETURN, value: reg,
  }, loc);
  ctx.fn.returns.push(reg);
}

function finishAbruptReturnStep(ctx, task) {
  if (task.poppedFinallies && task.poppedFinallies.length > 0) {
    ctx._finallyStack.push(...task.poppedFinallies);
  }
  emitReturnInstr(ctx, task.valReg, task.loc);
}

// createHoistedFunctionShell — creates the function record + CFG
// entry + reserved destination register WITHOUT pushing body tasks.
// Used by hoist_decls so FunctionDeclaration bodies are lowered
// later at their source-order declaration point (inside enclosing
// block-scoped let/const frames).
function createHoistedFunctionShell(ctx, node, loc) {
  const params = (node.params || []).map(p =>
    p && p.type === 'Identifier' ? p.name : null
  );
  const fn = createFunction(ctx.module, node.id && node.id.name, params);
  fn.parentId = ctx.fn ? ctx.fn.id : null;
  fn.paramNodes = (node.params || []).slice();
  fn.isAsync = !!node.async;
  fn.isGenerator = !!node.generator;
  fn.location = loc;
  fn._astNode = node;
  const fnEntry = createBlock(ctx.module);
  fn.cfg = { entry: fnEntry.id, exit: null, blocks: new Map([[fnEntry.id, fnEntry]]) };
  const dest = newRegister(ctx.module);
  return { fn, dest, bodyLowered: false };
}

function enqueueFunctionBody(ctx, fn, node) {
  ctx._work.push({ kind: 'leave_function', fn });
  if (node.body && node.body.type === 'BlockStatement') {
    for (let i = node.body.body.length - 1; i >= 0; i--) {
      ctx._work.push({ kind: 'after_stmt' });
      ctx._work.push({ kind: 'lower_stmt', node: node.body.body[i] });
    }
    ctx._work.push({ kind: 'hoist_decls', bodyNodes: node.body.body });
  }
  ctx._work.push({ kind: 'enter_function', fn });
}

function reserveFunctionShell(ctx, node, loc) {
  const shell = createHoistedFunctionShell(ctx, node, loc);
  shell.bodyLowered = true;
  enqueueFunctionBody(ctx, shell.fn, node);
  return shell;
}

function lowerFunctionDecl(ctx, node, loc, opts) {
  let fn, dest;
  if (!opts && ctx._hoistedFnNodes && ctx._hoistedFnNodes.has(node)) {
    const shell = ctx._hoistedFnNodes.get(node);
    fn = shell.fn;
    // Emit a fresh OP.FUNC register at the source-order position
    // (preserving SSA single-assignment alongside the hoisted
    // OP.FUNC emitted at block entry) so post-init captures
    // snapshot initialized outer bindings.
    dest = newRegister(ctx.module);
    const funcInstr = {
      op: OP.FUNC,
      dest,
      functionId: fn.id,
      captures: [],
      _emitScope: snapshotScope(ctx.scope),
    };
    emit(ctx.module, ctx.currentBlock, funcInstr, loc);
    fn._funcInstr = funcInstr;
    fn._funcInstrs.push(funcInstr);
    if (node.id) {
      bindOrWriteBox(ctx, nearestFunctionFrame(ctx.scope), node.id.name, dest, BIND.FUNCTION, loc);
    }
    if (!shell.bodyLowered) {
      shell.bodyLowered = true;
      enqueueFunctionBody(ctx, fn, node);
    }
    return dest;
  }

  const shell = createHoistedFunctionShell(ctx, node, loc);
  fn = shell.fn;
  dest = shell.dest;
  if (opts) {
    if (opts.origNode) fn._astNode = opts.origNode;
    if (opts.isArrow) fn.isArrow = true;
    if (opts.isNamedExpr) fn._isNamedExpr = true;
    if (opts.superBindingName) fn._superBindingName = opts.superBindingName;
    if (opts.hasExplicitSuper) fn.hasExplicitSuper = true;
    if (opts.classExprSelf) fn._classExprSelf = opts.classExprSelf;
    if (opts.privateScopeStack) fn._privateScopeStack = opts.privateScopeStack;
    if (opts.isObjectMethod) fn._isObjectMethod = true;
  }
  if (!fn._privateScopeStack && ctx._privateScopeStack && ctx._privateScopeStack.length > 0) {
    fn._privateScopeStack = ctx._privateScopeStack.slice();
  }
  const funcInstr = {
    op: OP.FUNC,
    dest,
    functionId: fn.id,
    captures: [],
    _emitScope: snapshotScope(ctx.scope),
  };
  emit(ctx.module, ctx.currentBlock, funcInstr, loc);
  fn._funcInstr = funcInstr;
  fn._funcInstrs.push(funcInstr);
  if (node.id && (!opts || opts.bindOuter !== false)) {
    bindOrWriteBox(ctx, nearestFunctionFrame(ctx.scope), node.id.name, dest, BIND.FUNCTION, loc);
  }
  shell.bodyLowered = true;
  enqueueFunctionBody(ctx, fn, node);
  return dest;
}

function lowerFunctionExprNode(ctx, node, loc, extraOpts) {
  const isArrow = node.type === 'ArrowFunctionExpression';
  const isNamedExpr = node.type === 'FunctionExpression' && !!(node.id && node.id.name);
  const syntheticDecl = {
    type: 'FunctionDeclaration',
    id: isNamedExpr ? node.id : null,
    params: node.params || [],
    body: node.body && node.body.type === 'BlockStatement'
      ? node.body
      : {
          type: 'BlockStatement',
          body: [{
            type: 'ReturnStatement',
            argument: node.body,
            loc: node.loc,
            start: node.start,
            end: node.end,
          }],
          loc: node.loc,
          start: node.start,
          end: node.end,
        },
    async: !!node.async,
    generator: !!node.generator,
    loc: node.loc,
    start: node.start,
    end: node.end,
  };
  const opts = Object.assign({
    bindOuter: false,
    isArrow,
    isNamedExpr,
    origNode: node,
  }, extraOpts || {});
  return lowerFunctionDecl(ctx, syntheticDecl, loc, opts);
}

// enter_function — snapshots ALL per-function ctx state (including
// _catchStack, _loopStack, _finallyStack, _pendingLabels) and
// installs the new function's scope and formal parameter bindings.
function enterFunctionStep(ctx, task) {
  if (!ctx._funcStack) ctx._funcStack = [];
  ctx._funcStack.push({
    fn: ctx.fn,
    scope: ctx.scope,
    blocks: ctx.blocks,
    currentBlock: ctx.currentBlock,
    _catchStack: ctx._catchStack,
    _loopStack: ctx._loopStack,
    _finallyStack: ctx._finallyStack,
    _pendingLabels: ctx._pendingLabels,
    _privateScopeStack: ctx._privateScopeStack,
    _withStack: ctx._withStack,
  });
  const fn = task.fn;
  ctx.fn = fn;
  ctx.scope = createScopeMap(ctx.module, fn._astNode || null);
  ctx.blocks = fn.cfg.blocks;
  ctx.currentBlock = fn.cfg.blocks.get(fn.cfg.entry);
  ctx._catchStack = [];
  ctx._loopStack = [];
  ctx._finallyStack = [];
  ctx._pendingLabels = null;
  ctx._privateScopeStack = fn._privateScopeStack ? fn._privateScopeStack.slice() : null;
  ctx._withStack = [];

  // Named FunctionExpression: bind its own name inside its own
  // scope (BEFORE formal params so params shadow it per JS spec).
  if (fn._isNamedExpr && fn.name) {
    const selfReg = newRegister(ctx.module);
    fn.selfReg = selfReg;
    defineHoisted(ctx.scope, fn.name, selfReg, BIND.CONST);
  }

  // Named ClassExpression method/ctor/static-block: capture the
  // hidden outer class binding and expose it under the class name.
  if (fn._classExprSelf) {
    const capReg = tryCaptureFromOuterScope(ctx, fn._classExprSelf.hiddenName, fn.location);
    if (capReg != null) {
      defineHoisted(ctx.scope, fn._classExprSelf.name, capReg, BIND.CONST);
    }
  }

  // Bind formal parameters in the function frame.
  const paramNodes = fn.paramNodes || [];
  for (let i = 0; i < paramNodes.length; i++) {
    const p = paramNodes[i];
    const paramReg = newRegister(ctx.module);
    fn.params.push(paramReg);
    if (!p) continue;
    if (p.type === 'Identifier') {
      bindOrWriteBox(ctx, nearestFunctionFrame(ctx.scope), p.name, paramReg, BIND.PARAM, fn.location);
      continue;
    }
    if (p.type === 'RestElement') {
      fn.restParamIndex = i;
      bindDestructuringTarget(ctx, p.argument, paramReg, BIND.PARAM, fn.location);
      continue;
    }
    bindDestructuringTarget(ctx, p, paramReg, BIND.PARAM, fn.location);
  }
}

// leave_function — adds the implicit `return undefined` if control
// can fall off the end of the body, snapshots final slot registers,
// and restores the outer function's ctx state.
function leaveFunctionStep(ctx, task) {
  const fn = task.fn;
  emitDisposeDownToDepth(ctx, 0);
  if (isLiveOpenBlock(ctx.currentBlock)) {
    const undefReg = newRegister(ctx.module);
    emit(ctx.module, ctx.currentBlock, {
      op: OP.CONST, dest: undefReg, value: undefined,
    }, null);
    emit(ctx.module, ctx.currentBlock, {
      op: OP.RETURN, value: undefReg,
    }, null);
    fn.returns.push(undefReg);
  }
  fn.cfg.exit = ctx.currentBlock ? ctx.currentBlock.id : fn.cfg.entry;
  recordFinalSlotRegs(fn, ctx.scope);
  fn._finalScope = snapshotFinalBindings(ctx.scope);
  if (!ctx._funcStack || ctx._funcStack.length === 0) {
    throw new Error('ir: leave_function with empty _funcStack');
  }
  const saved = ctx._funcStack.pop();
  ctx.fn = saved.fn;
  ctx.scope = saved.scope;
  ctx.blocks = saved.blocks;
  ctx.currentBlock = saved.currentBlock;
  ctx._catchStack = saved._catchStack;
  ctx._loopStack = saved._loopStack;
  ctx._finallyStack = saved._finallyStack;
  ctx._pendingLabels = saved._pendingLabels;
  ctx._privateScopeStack = saved._privateScopeStack;
  ctx._withStack = saved._withStack;
}

// snapshotFinalBindings — flatten a scope's frames into a
// name→reg map (excluding uninitialized TDZ placeholders).
function snapshotFinalBindings(scope) {
  const out = Object.create(null);
  for (const f of scope.frames) {
    for (const k in f.bindings) {
      const b = f.bindings[k];
      if (b && !b.tdz) out[k] = b.reg;
    }
  }
  return out;
}

function lowerUnimplementedStmt(ctx, node, loc) {
  const reg = newRegister(ctx.module);
  emit(ctx.module, ctx.currentBlock, {
    op: OP.OPAQUE,
    dest: reg,
    reason: REASONS.UNIMPLEMENTED,
    details: 'statement kind not yet implemented: ' + node.type,
    affects: null,
  }, loc);
}

// --- Expression lowering ------------------------------------------------
//
// lowerExpression is the public entry point. It delegates to an
// iterative work-stack lowerer so deeply nested expression trees
// (e.g. `1 + 2 + ... + 10000`) do not blow the JS call stack.
//
// The iterative lowerer maintains two stacks:
//   tasks[]   — pending work items (see below)
//   results[] — register results produced so far
//
// When a task completes, it pushes its output register onto
// results. Higher-level tasks then pop their operand registers
// from results and emit the combining instruction.

function lowerExpression(ctx, node) {
  return lowerExpressionIter(ctx, node);
}

function lowerExpressionIter(ctx, root) {
  const tasks = [{ kind: 'visit', node: root }];
  const results = [];

  while (tasks.length > 0) {
    const task = tasks.pop();
    switch (task.kind) {
      case 'visit': {
        visitNode(ctx, task.node, tasks, results);
        break;
      }
      case 'emit_binop': {
        const rightReg = results.pop();
        const leftReg = results.pop();
        const dest = newRegister(ctx.module);
        const binInstr = {
          op: OP.BIN_OP,
          dest,
          operator: task.operator,
          left: leftReg,
          right: rightReg,
        };
        if (task.isPrivateIn) binInstr.isPrivateIn = true;
        emit(ctx.module, ctx.currentBlock, binInstr, task.loc);
        results.push(dest);
        break;
      }
      case 'emit_unop': {
        const operandReg = results.pop();
        const dest = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.UN_OP,
          dest,
          operator: task.operator,
          operand: operandReg,
        }, task.loc);
        results.push(dest);
        break;
      }
      case 'emit_member_prop': {
        const objReg = results.pop();
        const dest = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.GET_PROP, dest, object: objReg, propName: manglePrivateKey(ctx, task.propName),
        }, task.loc);
        results.push(dest);
        break;
      }
      case 'emit_member_index': {
        const keyReg = results.pop();
        const objReg = results.pop();
        const dest = newRegister(ctx.module);
        const gi = { op: OP.GET_INDEX, dest, object: objReg, key: keyReg };
        if (task.superProp) {
          gi.superProp = true;
          gi.superFallbackThis = task.superFallbackThis;
          if (task.superIsProtoObj) gi.superIsProtoObj = true;
        }
        emit(ctx.module, ctx.currentBlock, gi, task.loc);
        results.push(dest);
        break;
      }
      case 'emit_super_call_index': {
        const keyReg = results.pop();
        const dest = newRegister(ctx.module);
        const gi = {
          op: OP.GET_INDEX, dest, object: task.superReg, key: keyReg,
          superProp: true, superFallbackThis: task.thisReg,
        };
        if (task.superIsProtoObj) gi.superIsProtoObj = true;
        emit(ctx.module, ctx.currentBlock, gi, task.loc);
        results.push(dest);
        results.push(task.thisReg);
        break;
      }
      case 'emit_call': {
        // Pop nArgs from results (these were pushed left-to-right, so
        // in task execution order they come off in reverse).
        const argRegs = [];
        for (let i = 0; i < task.nArgs; i++) argRegs.unshift(results.pop());
        let thisReg = null;
        if (task.hasThis) thisReg = results.pop();
        const calleeReg = results.pop();
        const dest = newRegister(ctx.module);
        const callInstr = {
          op: OP.CALL,
          dest,
          callee: calleeReg,
          args: argRegs,
          thisArg: thisReg,
          methodName: task.methodName || null,
          calleeName: task.calleeName || null,
          spreadAt: task.spreadAt && task.spreadAt.length > 0 ? task.spreadAt.slice() : null,
          isSuperCtorCall: !!task.isSuperCtorCall,
        };
        emit(ctx.module, ctx.currentBlock, callInstr, task.loc);
        recordCallInstr(ctx, callInstr);
        emitTryThrowCheck(ctx, task.loc);
        results.push(task.isSuperCtorCall && thisReg != null ? thisReg : dest);
        break;
      }
      case 'emit_call_member_index': {
        const keyReg = results.pop();
        const objReg = results[results.length - 1];
        const dest = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.GET_INDEX, dest, object: objReg, key: keyReg,
        }, task.loc);
        const thisReg = results.pop();
        results.push(dest);
        results.push(thisReg);
        break;
      }
      case 'emit_call_member_prop': {
        const objReg = results[results.length - 1];  // peek (leave `this` on stack)
        const dest = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.GET_PROP, dest, object: objReg, propName: manglePrivateKey(ctx, task.propName),
        }, task.loc);
        // Swap: [..., this] → [..., callee, this] (callee below this for emit_call)
        const thisReg = results.pop();
        results.push(dest);
        results.push(thisReg);
        break;
      }
      case 'emit_new': {
        const argRegs = [];
        for (let i = 0; i < task.nArgs; i++) argRegs.unshift(results.pop());
        const ctorReg = results.pop();
        const dest = newRegister(ctx.module);
        const newInstr = {
          op: OP.NEW, dest, ctor: ctorReg, args: argRegs,
          calleeName: task.calleeName || null,
          spreadAt: task.spreadAt && task.spreadAt.length > 0 ? task.spreadAt.slice() : null,
        };
        emit(ctx.module, ctx.currentBlock, newInstr, task.loc);
        recordCallInstr(ctx, newInstr);
        emitTryThrowCheck(ctx, task.loc);
        results.push(dest);
        break;
      }
      case 'emit_await': {
        const argReg = results.pop();
        const dest = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.CAST, castKind: 'await', dest, source: argReg,
        }, task.loc);
        emitTryThrowCheck(ctx, task.loc);
        results.push(dest);
        break;
      }
      case 'emit_delete_prop': {
        const objReg = results.pop();
        emit(ctx.module, ctx.currentBlock, {
          op: OP.DELETE_PROP,
          object: objReg,
          propName: manglePrivateKey(ctx, task.propName),
        }, task.loc);
        const dest = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.CONST, dest, value: true,
        }, task.loc);
        results.push(dest);
        break;
      }
      case 'emit_delete_index': {
        const keyReg = results.pop();
        const objReg = results.pop();
        emit(ctx.module, ctx.currentBlock, {
          op: OP.DELETE_INDEX,
          object: objReg,
          key: keyReg,
        }, task.loc);
        const dest = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.CONST, dest, value: true,
        }, task.loc);
        results.push(dest);
        break;
      }
      case 'emit_delete_discard': {
        results.pop();
        const dest = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.CONST, dest, value: true,
        }, task.loc);
        results.push(dest);
        break;
      }
      case 'emit_class_expr': {
        const parentReg = task.hasSuper ? results.pop() : null;
        const classObjReg = emitClassFromParent(ctx, task.node, parentReg, task.loc);
        results.push(classObjReg);
        break;
      }
      case 'opt_chain_check': {
        const ch = task.chainCtx;
        const curReg = results[results.length - 1];
        if (ctx.currentBlock && ctx.currentBlock._hasMayThrow) emitTryThrowCheck(ctx, task.loc);
        const predBlock = ctx.currentBlock;
        const entryScope = snapshotScope(ctx.scope);
        if (isLiveOpenBlock(predBlock)) {
          const nullReg = newRegister(ctx.module);
          emit(ctx.module, predBlock, { op: OP.CONST, dest: nullReg, value: null }, task.loc);
          const isNullReg = newRegister(ctx.module);
          emit(ctx.module, predBlock, {
            op: OP.BIN_OP, dest: isNullReg, operator: '==', left: curReg, right: nullReg,
          }, task.loc);
          const shortBlock = createBlock(ctx.module);
          const contBlock = createBlock(ctx.module);
          ctx.blocks.set(shortBlock.id, shortBlock);
          ctx.blocks.set(contBlock.id, contBlock);
          emit(ctx.module, predBlock, {
            op: OP.BRANCH, cond: isNullReg, trueTarget: shortBlock.id, falseTarget: contBlock.id,
          }, task.loc);
          addEdge(predBlock, shortBlock);
          addEdge(predBlock, contBlock);
          const undefReg = newRegister(ctx.module);
          emit(ctx.module, shortBlock, { op: OP.CONST, dest: undefReg, value: undefined }, task.loc);
          emit(ctx.module, shortBlock, { op: OP.JUMP, target: ch.mergeBlock.id }, task.loc);
          addEdge(shortBlock, ch.mergeBlock);
          ch.shortPreds.push({ block: shortBlock, scope: entryScope, reg: undefReg });
          ctx.currentBlock = contBlock;
        }
        break;
      }
      case 'opt_chain_step': {
        const ch = task.chainCtx;
        const link = task.link;
        const linkLoc = locFromNode(link, ctx.filename);
        if (link.type === 'MemberExpression') {
          if (link.computed) {
            const objReg = results[results.length - 1];
            const linkState = { objReg };
            tasks.push({ kind: 'opt_chain_finish_index', chainCtx: ch, linkState, loc: linkLoc });
            tasks.push({ kind: 'visit', node: link.property });
          } else {
            const objReg = results.pop();
            ch.prevThisReg = objReg;
            const dest = newRegister(ctx.module);
            emit(ctx.module, ctx.currentBlock, {
              op: OP.GET_PROP, dest, object: objReg, propName: manglePrivateKey(ctx, link.property.name),
            }, linkLoc);
            results.push(dest);
          }
        } else if (link.type === 'CallExpression') {
          const calleeReg = results.pop();
          const hasThis = ch.prevThisReg != null;
          const thisReg = ch.prevThisReg;
          ch.prevThisReg = null;
          const nArgs = link.arguments.length;
          const spreadAt = [];
          const argNodes = link.arguments.map((arg, i) => {
            if (arg && arg.type === 'SpreadElement') {
              spreadAt.push(i);
              return arg.argument;
            }
            return arg;
          });
          let methodName = null;
          if (hasThis && link.callee && link.callee.type === 'MemberExpression' &&
              !link.callee.computed && link.callee.property) {
            methodName = link.callee.property.name;
          }
          results.push(calleeReg);
          if (hasThis) results.push(thisReg);
          tasks.push({
            kind: 'emit_call', nArgs, hasThis, loc: linkLoc,
            methodName, calleeName: null, spreadAt,
          });
          for (let i = nArgs - 1; i >= 0; i--) {
            tasks.push({ kind: 'visit', node: argNodes[i] });
          }
        }
        break;
      }
      case 'opt_chain_finish_index': {
        const ch = task.chainCtx;
        const keyReg = results.pop();
        const objReg = results.pop();
        ch.prevThisReg = objReg;
        const dest = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.GET_INDEX, dest, object: objReg, key: keyReg,
        }, task.loc);
        results.push(dest);
        break;
      }
      case 'opt_chain_merge': {
        const ch = task.chainCtx;
        const normalReg = results.pop();
        const normalExitBlock = ctx.currentBlock;
        const normalScope = snapshotScope(ctx.scope);
        const preds = [];
        const valIncoming = [];
        for (let i = 0; i < ch.shortPreds.length; i++) {
          const sp = ch.shortPreds[i];
          preds.push({ block: sp.block, scope: sp.scope });
          valIncoming.push({ pred: sp.block.id, value: sp.reg });
        }
        if (isLiveOpenBlock(normalExitBlock)) {
          emit(ctx.module, normalExitBlock, { op: OP.JUMP, target: ch.mergeBlock.id }, task.loc);
          addEdge(normalExitBlock, ch.mergeBlock);
          preds.push({ block: normalExitBlock, scope: normalScope });
          valIncoming.push({ pred: normalExitBlock.id, value: normalReg });
        }
        ctx.currentBlock = ch.mergeBlock;
        restoreScope(ctx.scope, ch.entryScope);
        if (preds.length > 0) {
          emitScopePhis(ctx, ch.mergeBlock, preds, task.loc);
          if (valIncoming.length === 1) {
            results.push(valIncoming[0].value);
          } else {
            const dest = newRegister(ctx.module);
            emit(ctx.module, ch.mergeBlock, { op: OP.PHI, dest, incoming: valIncoming }, task.loc);
            results.push(dest);
          }
        } else {
          ch.mergeBlock._dead = true;
          const undefReg = newRegister(ctx.module);
          emit(ctx.module, ch.mergeBlock, { op: OP.CONST, dest: undefReg, value: undefined }, task.loc);
          results.push(undefReg);
        }
        break;
      }
      case 'cond_after_test': {
        const c = task.condCtx;
        const condReg = results.pop();
        if (ctx.currentBlock && ctx.currentBlock._hasMayThrow) emitTryThrowCheck(ctx, task.loc);
        c.predBlock = ctx.currentBlock;
        const predLive = isLiveOpenBlock(c.predBlock);
        c.thenBlock = createBlock(ctx.module);
        ctx.blocks.set(c.thenBlock.id, c.thenBlock);
        c.elseBlock = createBlock(ctx.module);
        ctx.blocks.set(c.elseBlock.id, c.elseBlock);
        c.mergeBlock = createBlock(ctx.module);
        ctx.blocks.set(c.mergeBlock.id, c.mergeBlock);
        if (predLive) {
          emit(ctx.module, c.predBlock, {
            op: OP.BRANCH,
            cond: condReg,
            trueTarget: c.thenBlock.id,
            falseTarget: c.elseBlock.id,
          }, task.loc);
          addEdge(c.predBlock, c.thenBlock);
          addEdge(c.predBlock, c.elseBlock);
        } else {
          c.thenBlock._dead = true;
          c.elseBlock._dead = true;
          c.mergeBlock._dead = true;
        }
        c.entryScope = snapshotScope(ctx.scope);
        ctx.currentBlock = c.thenBlock;
        break;
      }
      case 'cond_after_then': {
        const c = task.condCtx;
        c.thenReg = results.pop();
        c.thenExitBlock = ctx.currentBlock;
        c.thenScope = snapshotScope(ctx.scope);
        if (isLiveOpenBlock(c.thenExitBlock)) {
          emit(ctx.module, c.thenExitBlock, {
            op: OP.JUMP, target: c.mergeBlock.id,
          }, task.loc);
          addEdge(c.thenExitBlock, c.mergeBlock);
        }
        restoreScope(ctx.scope, c.entryScope);
        ctx.currentBlock = c.elseBlock;
        break;
      }
      case 'cond_merge': {
        const c = task.condCtx;
        const elseReg = results.pop();
        const elseExitBlock = ctx.currentBlock;
        const elseScope = snapshotScope(ctx.scope);
        if (isLiveOpenBlock(elseExitBlock)) {
          emit(ctx.module, elseExitBlock, {
            op: OP.JUMP, target: c.mergeBlock.id,
          }, task.loc);
          addEdge(elseExitBlock, c.mergeBlock);
        }
        ctx.currentBlock = c.mergeBlock;
        restoreScope(ctx.scope, c.entryScope);
        const preds = [];
        const resIncoming = [];
        if (c.thenExitBlock.succs.includes(c.mergeBlock.id)) {
          preds.push({ block: c.thenExitBlock, scope: c.thenScope });
          resIncoming.push({ pred: c.thenExitBlock.id, value: c.thenReg });
        }
        if (elseExitBlock.succs.includes(c.mergeBlock.id)) {
          preds.push({ block: elseExitBlock, scope: elseScope });
          resIncoming.push({ pred: elseExitBlock.id, value: elseReg });
        }
        if (preds.length > 0) {
          emitScopePhis(ctx, c.mergeBlock, preds, task.loc);
          if (resIncoming.length === 1) {
            results.push(resIncoming[0].value);
          } else {
            const resultReg = newRegister(ctx.module);
            emit(ctx.module, c.mergeBlock, {
              op: OP.PHI, dest: resultReg, incoming: resIncoming,
            }, task.loc);
            results.push(resultReg);
          }
        } else {
          c.mergeBlock._dead = true;
          const undefReg = newRegister(ctx.module);
          emit(ctx.module, c.mergeBlock, {
            op: OP.CONST, dest: undefReg, value: undefined,
          }, task.loc);
          results.push(undefReg);
        }
        break;
      }
      case 'logic_after_left': {
        const l = task.logicCtx;
        l.leftReg = results.pop();
        if (ctx.currentBlock && ctx.currentBlock._hasMayThrow) emitTryThrowCheck(ctx, task.loc);
        l.predBlock = ctx.currentBlock;
        l.entryScope = snapshotScope(ctx.scope);
        const predLive = isLiveOpenBlock(l.predBlock);
        l.rhsBlock = createBlock(ctx.module);
        ctx.blocks.set(l.rhsBlock.id, l.rhsBlock);
        l.mergeBlock = createBlock(ctx.module);
        ctx.blocks.set(l.mergeBlock.id, l.mergeBlock);
        if (predLive) {
          if (l.operator === '&&') {
            emit(ctx.module, l.predBlock, {
              op: OP.BRANCH,
              cond: l.leftReg,
              trueTarget: l.rhsBlock.id,
              falseTarget: l.mergeBlock.id,
            }, task.loc);
            addEdge(l.predBlock, l.rhsBlock);
            addEdge(l.predBlock, l.mergeBlock);
          } else if (l.operator === '||') {
            emit(ctx.module, l.predBlock, {
              op: OP.BRANCH,
              cond: l.leftReg,
              trueTarget: l.mergeBlock.id,
              falseTarget: l.rhsBlock.id,
            }, task.loc);
            addEdge(l.predBlock, l.mergeBlock);
            addEdge(l.predBlock, l.rhsBlock);
          } else {
            // `??`: evaluate RHS iff left == null (null or undefined).
            const nullReg = newRegister(ctx.module);
            emit(ctx.module, l.predBlock, {
              op: OP.CONST, dest: nullReg, value: null,
            }, task.loc);
            const isNullishReg = newRegister(ctx.module);
            emit(ctx.module, l.predBlock, {
              op: OP.BIN_OP,
              dest: isNullishReg,
              operator: '==',
              left: l.leftReg,
              right: nullReg,
            }, task.loc);
            emit(ctx.module, l.predBlock, {
              op: OP.BRANCH,
              cond: isNullishReg,
              trueTarget: l.rhsBlock.id,
              falseTarget: l.mergeBlock.id,
            }, task.loc);
            addEdge(l.predBlock, l.rhsBlock);
            addEdge(l.predBlock, l.mergeBlock);
          }
        } else {
          l.rhsBlock._dead = true;
          l.mergeBlock._dead = true;
        }
        ctx.currentBlock = l.rhsBlock;
        break;
      }
      case 'logic_merge': {
        const l = task.logicCtx;
        const rightReg = results.pop();
        const rhsExitBlock = ctx.currentBlock;
        const rhsScope = snapshotScope(ctx.scope);
        if (isLiveOpenBlock(rhsExitBlock)) {
          emit(ctx.module, rhsExitBlock, {
            op: OP.JUMP, target: l.mergeBlock.id,
          }, task.loc);
          addEdge(rhsExitBlock, l.mergeBlock);
        }
        ctx.currentBlock = l.mergeBlock;
        restoreScope(ctx.scope, l.entryScope);
        const preds = [];
        const resIncoming = [];
        if (l.predBlock.succs.includes(l.mergeBlock.id)) {
          preds.push({ block: l.predBlock, scope: l.entryScope });
          resIncoming.push({ pred: l.predBlock.id, value: l.leftReg });
        }
        if (rhsExitBlock.succs.includes(l.mergeBlock.id)) {
          preds.push({ block: rhsExitBlock, scope: rhsScope });
          resIncoming.push({ pred: rhsExitBlock.id, value: rightReg });
        }
        if (preds.length > 0) {
          emitScopePhis(ctx, l.mergeBlock, preds, task.loc);
          if (resIncoming.length === 1) {
            results.push(resIncoming[0].value);
          } else {
            const resultReg = newRegister(ctx.module);
            emit(ctx.module, l.mergeBlock, {
              op: OP.PHI, dest: resultReg, incoming: resIncoming,
            }, task.loc);
            results.push(resultReg);
          }
        } else {
          l.mergeBlock._dead = true;
          results.push(l.leftReg);
        }
        break;
      }
      case 'emit_template': {
        const exprRegs = [];
        for (let i = 0; i < task.nExprs; i++) exprRegs.unshift(results.pop());
        const quasiRegs = task.quasiValues.map(v => {
          const r = newRegister(ctx.module);
          emit(ctx.module, ctx.currentBlock, {
            op: OP.CONST, dest: r, value: v,
          }, task.loc);
          return r;
        });
        let acc = quasiRegs[0];
        for (let i = 0; i < task.nExprs; i++) {
          let dest = newRegister(ctx.module);
          emit(ctx.module, ctx.currentBlock, {
            op: OP.BIN_OP, dest, operator: '+', left: acc, right: exprRegs[i], isTemplateConcat: true,
          }, task.loc);
          acc = dest;
          dest = newRegister(ctx.module);
          emit(ctx.module, ctx.currentBlock, {
            op: OP.BIN_OP, dest, operator: '+', left: acc, right: quasiRegs[i + 1], isTemplateConcat: true,
          }, task.loc);
          acc = dest;
        }
        results.push(acc);
        break;
      }
      case 'emit_const': {
        const dest = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.CONST, dest, value: task.value,
        }, task.loc);
        results.push(dest);
        break;
      }
      case 'emit_array_alloc': {
        const visitCount = task.kinds.filter(k => k !== 'hole').length;
        const popped = [];
        for (let i = 0; i < visitCount; i++) popped.unshift(results.pop());
        let pIdx = 0;
        const fields = new Map();
        const spreadSources = [];  // [ { position, reg } ]
        let index = 0;
        for (const k of task.kinds) {
          if (k === 'hole') { index++; continue; }
          const reg = popped[pIdx++];
          if (k === 'spread') {
            spreadSources.push({ position: index, reg });
            index++;
          } else {
            fields.set(String(index), reg);
            index++;
          }
        }
        const lengthReg = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.CONST, dest: lengthReg, value: index,
        }, task.loc);
        fields.set('length', lengthReg);
        const dest = newRegister(ctx.module);
        const allocInstr = {
          op: OP.ALLOC, dest, kind: 'Array', fields,
          spreads: spreadSources.length > 0 ? spreadSources : null,
        };
        if (task.templateRaw) allocInstr.templateRaw = task.templateRaw;
        emit(ctx.module, ctx.currentBlock, allocInstr, task.loc);
        results.push(dest);
        break;
      }
      case 'emit_object_alloc': {
        const totalPops = task.kinds.reduce((n, k) => {
          if (k === 'computed' || k === 'computed_get' || k === 'computed_set') return n + 2;
          return n + 1;
        }, 0);
        const popped = [];
        for (let i = 0; i < totalPops; i++) popped.unshift(results.pop());
        let pIdx = 0;
        const fields = new Map();
        const computedPairs = [];   // [ { keyReg, valReg, accessorKind? } ]
        const spreadSources = [];   // [ reg ]
        const entries = [];         // source-ordered property/computed/spread entries
        for (let i = 0; i < task.kinds.length; i++) {
          const k = task.kinds[i];
          if (k === 'prop' || k === 'shorthand') {
            const valReg = popped[pIdx++];
            const key = task.staticKeys[i];
            if (key != null) {
              fields.set(key, valReg);
              entries.push({ kind: 'prop', key, valReg });
            }
            continue;
          }
          if (k === 'computed' || k === 'computed_get' || k === 'computed_set') {
            const keyReg = popped[pIdx++];
            const valReg = popped[pIdx++];
            const accessorKind = k === 'computed_get' ? 'get' : (k === 'computed_set' ? 'set' : null);
            const pair = accessorKind ? { keyReg, valReg, accessorKind } : { keyReg, valReg };
            computedPairs.push(pair);
            entries.push(Object.assign({ kind: 'computed' }, pair));
            continue;
          }
          if (k === 'spread') {
            const srcReg = popped[pIdx++];
            spreadSources.push(srcReg);
            entries.push({ kind: 'spread', reg: srcReg });
            continue;
          }
        }
        const dest = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.ALLOC, dest, kind: 'Object', fields,
          computed: computedPairs.length > 0 ? computedPairs : null,
          spreads: spreadSources.length > 0 ? spreadSources : null,
          entries: entries.length > 0 ? entries : null,
        }, task.loc);
        results.push(dest);
        break;
      }
      case 'emit_assign': {
        if (ctx.currentBlock && ctx.currentBlock._hasMayThrow) emitTryThrowCheck(ctx, task.loc);
        const rhsReg = results[results.length - 1];  // leave as final result
        const performOuterAssign = () => {
          let existingBinding = lookupBinding(ctx.scope, task.name);
          if (!existingBinding) {
            tryCaptureFromOuterScope(ctx, task.name, task.loc);
            existingBinding = lookupBinding(ctx.scope, task.name);
          }
          if (existingBinding && existingBinding.boxed) {
            emitWriteBox(ctx, existingBinding.reg, rhsReg, task.loc);
          } else if (!existingBinding || existingBinding.implicitGlobal) {
            emit(ctx.module, ctx.currentBlock, {
              op: OP.SET_GLOBAL,
              name: task.name,
              value: rhsReg,
            }, task.loc);
            if (task.name !== 'location' && task.name !== 'window' && task.name !== 'document') {
              updateName(ctx.scope, task.name, rhsReg);
            }
          } else {
            updateName(ctx.scope, task.name, rhsReg);
          }
        };
        if (ctx._withStack && ctx._withStack.length > 0 && isLiveOpenBlock(ctx.currentBlock)) {
          let bindDepth = -1;
          for (let fi = ctx.scope.frames.length - 1; fi >= 0; fi--) {
            if (Object.prototype.hasOwnProperty.call(ctx.scope.frames[fi].bindings, task.name)) {
              bindDepth = fi;
              break;
            }
          }
          const topWith = ctx._withStack[ctx._withStack.length - 1];
          if (bindDepth < topWith.scopeDepth) {
            const predBlock = ctx.currentBlock;
            const entryScope = snapshotScope(ctx.scope);
            const keyReg = newRegister(ctx.module);
            emit(ctx.module, predBlock, { op: OP.CONST, dest: keyReg, value: task.name }, task.loc);
            const hasReg = newRegister(ctx.module);
            emit(ctx.module, predBlock, {
              op: OP.BIN_OP, dest: hasReg, operator: 'in', left: keyReg, right: topWith.objReg, isWithCheck: true,
            }, task.loc);
            const hitBlock = createBlock(ctx.module);
            const missBlock = createBlock(ctx.module);
            const mergeBlock = createBlock(ctx.module);
            ctx.blocks.set(hitBlock.id, hitBlock);
            ctx.blocks.set(missBlock.id, missBlock);
            ctx.blocks.set(mergeBlock.id, mergeBlock);
            emit(ctx.module, predBlock, {
              op: OP.BRANCH, cond: hasReg, trueTarget: hitBlock.id, falseTarget: missBlock.id,
            }, task.loc);
            addEdge(predBlock, hitBlock);
            addEdge(predBlock, missBlock);
            ctx.currentBlock = hitBlock;
            emit(ctx.module, hitBlock, {
              op: OP.SET_PROP, object: topWith.objReg, propName: task.name, value: rhsReg,
            }, task.loc);
            const hitScope = snapshotScope(ctx.scope);
            emit(ctx.module, hitBlock, { op: OP.JUMP, target: mergeBlock.id }, task.loc);
            addEdge(hitBlock, mergeBlock);
            ctx.currentBlock = missBlock;
            restoreScope(ctx.scope, entryScope);
            performOuterAssign();
            const missExitBlock = ctx.currentBlock;
            const missScope = snapshotScope(ctx.scope);
            if (isLiveOpenBlock(missExitBlock)) {
              emit(ctx.module, missExitBlock, { op: OP.JUMP, target: mergeBlock.id }, task.loc);
              addEdge(missExitBlock, mergeBlock);
            }
            ctx.currentBlock = mergeBlock;
            restoreScope(ctx.scope, entryScope);
            emitScopePhis(ctx, mergeBlock, [
              { block: hitBlock, scope: hitScope },
              { block: missExitBlock, scope: missScope },
            ], task.loc);
            break;
          }
        }
        performOuterAssign();
        break;
      }
      case 'emit_assign_compound': {
        const rhsReg = results.pop();
        let existingBinding = lookupBinding(ctx.scope, task.name);
        if (!existingBinding) {
          tryCaptureFromOuterScope(ctx, task.name, task.loc);
          existingBinding = lookupBinding(ctx.scope, task.name);
        }
        let lhsReg = existingBinding ? existingBinding.reg : null;
        const isBoxed = !!(existingBinding && existingBinding.boxed);
        if (isBoxed) {
          lhsReg = emitReadBox(ctx, existingBinding.reg, task.loc);
        } else if (lhsReg == null) {
          lhsReg = newRegister(ctx.module);
          emit(ctx.module, ctx.currentBlock, {
            op: OP.CONST, dest: lhsReg, value: undefined,
          }, task.loc);
          defineHoisted(ctx.scope, task.name, lhsReg, BIND.VAR);
          ctx.assumptions.raise(
            REASONS.ENVIRONMENTAL,
            'implicit global creation via compound assignment to `' + task.name + '`',
            task.loc
          );
        }
        const dest = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.BIN_OP,
          dest,
          operator: task.operator,
          left: lhsReg,
          right: rhsReg,
        }, task.loc);
        if (isBoxed) {
          emitWriteBox(ctx, existingBinding.reg, dest, task.loc);
        } else {
          updateName(ctx.scope, task.name, dest);
        }
        results.push(dest);
        break;
      }
      case 'emit_update_ident': {
        let existingBinding = lookupBinding(ctx.scope, task.name);
        if (!existingBinding) {
          tryCaptureFromOuterScope(ctx, task.name, task.loc);
          existingBinding = lookupBinding(ctx.scope, task.name);
        }
        let lhsReg = existingBinding ? existingBinding.reg : null;
        const isBoxed = !!(existingBinding && existingBinding.boxed);
        if (isBoxed) {
          lhsReg = emitReadBox(ctx, existingBinding.reg, task.loc);
        } else if (lhsReg == null) {
          lhsReg = newRegister(ctx.module);
          emit(ctx.module, ctx.currentBlock, {
            op: OP.CONST, dest: lhsReg, value: undefined,
          }, task.loc);
          defineHoisted(ctx.scope, task.name, lhsReg, BIND.VAR);
          ctx.assumptions.raise(
            REASONS.ENVIRONMENTAL,
            'implicit global creation via update of `' + task.name + '`',
            task.loc
          );
        }
        const oneReg = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.CONST, dest: oneReg, value: 1,
        }, task.loc);
        const newReg = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.BIN_OP,
          dest: newReg,
          operator: task.op,
          left: lhsReg,
          right: oneReg,
        }, task.loc);
        if (isBoxed) {
          emitWriteBox(ctx, existingBinding.reg, newReg, task.loc);
        } else {
          updateName(ctx.scope, task.name, newReg);
        }
        // Prefix returns the updated value; postfix returns the prior value.
        results.push(task.prefix ? newReg : lhsReg);
        break;
      }
      case 'emit_yield': {
        const valReg = results.pop();
        const dest = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.YIELD, dest, value: valReg, delegate: !!task.delegate,
        }, task.loc);
        emitTryThrowCheck(ctx, task.loc);
        results.push(dest);
        break;
      }
      case 'emit_sequence': {
        const last = results.pop();
        for (let i = 1; i < task.count; i++) results.pop();
        results.push(last);
        break;
      }
      case 'emit_unimplemented_expr': {
        const dest = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.OPAQUE, dest,
          reason: REASONS.UNIMPLEMENTED,
          details: task.details,
          affects: null,
        }, task.loc);
        results.push(dest);
        break;
      }
      case 'emit_set_prop': {
        if (ctx.currentBlock && ctx.currentBlock._hasMayThrow) emitTryThrowCheck(ctx, task.loc);
        const valReg = results.pop();
        const objReg = results.pop();
        emit(ctx.module, ctx.currentBlock, {
          op: OP.SET_PROP,
          object: objReg,
          propName: manglePrivateKey(ctx, task.propName),
          value: valReg,
        }, task.loc);
        results.push(valReg);
        break;
      }
      case 'emit_set_index': {
        if (ctx.currentBlock && ctx.currentBlock._hasMayThrow) emitTryThrowCheck(ctx, task.loc);
        const valReg = results.pop();
        const keyReg = results.pop();
        const objReg = results.pop();
        emit(ctx.module, ctx.currentBlock, {
          op: OP.SET_INDEX,
          object: objReg,
          key: keyReg,
          value: valReg,
        }, task.loc);
        results.push(valReg);
        break;
      }
      case 'emit_set_prop_compound': {
        const rhsReg = results.pop();
        const objReg = results.pop();
        const mProp = manglePrivateKey(ctx, task.propName);
        const oldReg = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.GET_PROP, dest: oldReg, object: objReg, propName: mProp,
        }, task.loc);
        const newReg = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.BIN_OP, dest: newReg, operator: task.op, left: oldReg, right: rhsReg,
        }, task.loc);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.SET_PROP, object: objReg, propName: mProp, value: newReg,
        }, task.loc);
        results.push(newReg);
        break;
      }
      case 'emit_set_index_compound': {
        const rhsReg = results.pop();
        const keyReg = results.pop();
        const objReg = results.pop();
        const oldReg = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.GET_INDEX, dest: oldReg, object: objReg, key: keyReg,
        }, task.loc);
        const newReg = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.BIN_OP, dest: newReg, operator: task.op, left: oldReg, right: rhsReg,
        }, task.loc);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.SET_INDEX, object: objReg, key: keyReg, value: newReg,
        }, task.loc);
        results.push(newReg);
        break;
      }
      case 'emit_update_member_prop': {
        const objReg = results.pop();
        const mProp = manglePrivateKey(ctx, task.propName);
        const oldReg = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.GET_PROP, dest: oldReg, object: objReg, propName: mProp,
        }, task.loc);
        const oneReg = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.CONST, dest: oneReg, value: 1,
        }, task.loc);
        const newReg = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.BIN_OP, dest: newReg, operator: task.op, left: oldReg, right: oneReg,
        }, task.loc);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.SET_PROP, object: objReg, propName: mProp, value: newReg,
        }, task.loc);
        results.push(task.prefix ? newReg : oldReg);
        break;
      }
      case 'emit_update_member_index': {
        const keyReg = results.pop();
        const objReg = results.pop();
        const oldReg = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.GET_INDEX, dest: oldReg, object: objReg, key: keyReg,
        }, task.loc);
        const oneReg = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.CONST, dest: oneReg, value: 1,
        }, task.loc);
        const newReg = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.BIN_OP, dest: newReg, operator: task.op, left: oldReg, right: oneReg,
        }, task.loc);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.SET_INDEX, object: objReg, key: keyReg, value: newReg,
        }, task.loc);
        results.push(task.prefix ? newReg : oldReg);
        break;
      }
      case 'emit_destructure_assign': {
        const srcReg = results.pop();
        assignDestructuringTarget(ctx, task.target, srcReg, task.loc);
        results.push(srcReg);
        break;
      }
      default:
        throw new Error('ir: unknown task kind ' + task.kind);
    }
  }

  if (results.length !== 1) {
    if (results.length === 0) {
      const dest = newRegister(ctx.module);
      emit(ctx.module, ctx.currentBlock, {
        op: OP.CONST, dest, value: undefined,
      }, locFromNode(root, ctx.filename));
      return dest;
    }
    return results[results.length - 1];
  }
  return results[0];
}

// Resolve `this` inside a regular function (OP.GET_THIS) or an
// arrow function (lexical `this` captured from the nearest
// enclosing non-arrow function's `thisReg`).
function emitThisExpr(ctx, loc) {
  if (ctx.fn && ctx.fn.isArrow && ctx._funcStack && ctx._funcStack.length > 0) {
    let hostIdx = -1;
    for (let i = ctx._funcStack.length - 1; i >= 0; i--) {
      if (!ctx._funcStack[i].fn.isArrow) {
        hostIdx = i;
        break;
      }
    }
    if (hostIdx >= 0 && ctx._funcStack[hostIdx].fn !== ctx.module.top) {
      const hostFn = ctx._funcStack[hostIdx].fn;
      const hostScope = ctx._funcStack[hostIdx].scope;
      if (hostFn.thisReg == null) {
        hostFn.thisReg = newRegister(ctx.module);
      }
      if (lookupBinding(hostScope, '__lexical_this__') == null) {
        defineHoisted(hostScope, '__lexical_this__', hostFn.thisReg, BIND.CONST);
      }
      const capReg = tryCaptureFromOuterScope(ctx, '__lexical_this__', loc);
      if (capReg != null) return capReg;
    }
  }
  const dest = newRegister(ctx.module);
  emit(ctx.module, ctx.currentBlock, { op: OP.GET_THIS, dest }, loc);
  return dest;
}

// Resolve `new.target` inside a regular function/constructor
// (OP.GET_THIS with isNewTarget: true) or lexically from an enclosing
// non-arrow function when referenced inside an arrow function.
function emitNewTargetExpr(ctx, loc) {
  if (ctx.fn && ctx.fn.isArrow && ctx._funcStack && ctx._funcStack.length > 0) {
    let hostIdx = -1;
    for (let i = ctx._funcStack.length - 1; i >= 0; i--) {
      if (!ctx._funcStack[i].fn.isArrow) {
        hostIdx = i;
        break;
      }
    }
    if (hostIdx >= 0 && ctx._funcStack[hostIdx].fn !== ctx.module.top) {
      const hostFn = ctx._funcStack[hostIdx].fn;
      const hostScope = ctx._funcStack[hostIdx].scope;
      if (hostFn.newTargetReg == null) {
        hostFn.newTargetReg = newRegister(ctx.module);
      }
      if (lookupBinding(hostScope, '__lexical_new_target__') == null) {
        defineHoisted(hostScope, '__lexical_new_target__', hostFn.newTargetReg, BIND.CONST);
      }
      const capReg = tryCaptureFromOuterScope(ctx, '__lexical_new_target__', loc);
      if (capReg != null) return capReg;
    }
  }
  const dest = newRegister(ctx.module);
  emit(ctx.module, ctx.currentBlock, { op: OP.GET_THIS, dest, isNewTarget: true }, loc);
  return dest;
}

// Resolve `super` for either a class constructor/method (`isProtoObj: false`,
// returning the parent class object register) or an object-literal method
// (`isProtoObj: true`, returning `this.__proto__`).
function resolveSuperTarget(ctx, loc) {
  const superClassReg = resolveSuperClassReg(ctx, loc);
  if (superClassReg != null) return { reg: superClassReg, isProtoObj: false };
  let isObjMethod = !!(ctx.fn && ctx.fn._isObjectMethod);
  if (!isObjMethod && ctx._funcStack) {
    for (let i = ctx._funcStack.length - 1; i >= 0; i--) {
      const f = ctx._funcStack[i].fn;
      if (f && f._isObjectMethod) { isObjMethod = true; break; }
      if (f && !f.isArrow) break;
    }
  }
  if (isObjMethod) {
    const thisReg = emitThisExpr(ctx, loc);
    const protoReg = newRegister(ctx.module);
    emit(ctx.module, ctx.currentBlock, {
      op: OP.GET_PROP, dest: protoReg, object: thisReg, propName: '__proto__',
    }, loc);
    return { reg: protoReg, isProtoObj: true };
  }
  return null;
}

// Unwind an optional chain (`a?.b.c(x)?.[k]`) iteratively into its base
// expression and ordered link list. Returns null if no link is optional.
function unwindOptionalChain(node) {
  const links = [];
  let hasOpt = false;
  let cur = node;
  while (cur && (cur.type === 'MemberExpression' || cur.type === 'CallExpression')) {
    if (cur.optional) hasOpt = true;
    links.push(cur);
    const next = cur.type === 'MemberExpression' ? cur.object : cur.callee;
    if (next && next._paren) {
      cur = next;
      break;
    }
    cur = next;
  }
  if (!hasOpt) return null;
  links.reverse();
  return { root: cur, links };
}

function enqueueOptionalChain(ctx, chain, tasks, loc) {
  const mergeBlock = createBlock(ctx.module);
  ctx.blocks.set(mergeBlock.id, mergeBlock);
  const chainCtx = {
    mergeBlock,
    entryScope: snapshotScope(ctx.scope),
    shortPreds: [],
    prevThisReg: null,
  };
  tasks.push({ kind: 'opt_chain_merge', chainCtx, loc });
  for (let i = chain.links.length - 1; i >= 0; i--) {
    const link = chain.links[i];
    const linkLoc = locFromNode(link, ctx.filename);
    tasks.push({ kind: 'opt_chain_step', chainCtx, link, loc: linkLoc });
    if (link.optional) {
      tasks.push({ kind: 'opt_chain_check', chainCtx, loc: linkLoc });
    }
  }
  tasks.push({ kind: 'visit', node: chain.root });
}

// Resolve the parent class register for `super` / `super.method`
// inside a class constructor or method (walking enclosing arrow
// functions if `super` is referenced inside an arrow inside a method).
function resolveSuperClassReg(ctx, loc) {
  let superName = ctx.fn ? ctx.fn._superBindingName : null;
  if (!superName && ctx._funcStack) {
    for (let i = ctx._funcStack.length - 1; i >= 0; i--) {
      const f = ctx._funcStack[i].fn;
      if (f && f._superBindingName) {
        superName = f._superBindingName;
        break;
      }
      if (f && !f.isArrow) break;
    }
  }
  if (!superName) return null;
  const existing = lookupName(ctx.scope, superName);
  if (existing != null) return existing;
  return tryCaptureFromOuterScope(ctx, superName, loc);
}

// visitNode: first-visit dispatch for an AST node. Pushes follow-up
// tasks onto `tasks` (in reverse order, because tasks is a stack)
// and either pushes immediate results or leaves them to be produced
// by the follow-up tasks.
function visitNode(ctx, node, tasks, results) {
  if (!node) {
    tasks.push({ kind: 'emit_const', value: undefined, loc: null });
    return;
  }
  const loc = locFromNode(node, ctx.filename);
  switch (node.type) {
    case 'Literal': {
      const dest = newRegister(ctx.module);
      emit(ctx.module, ctx.currentBlock, {
        op: OP.CONST, dest, value: node.value,
      }, loc);
      results.push(dest);
      return;
    }
    case 'Identifier': {
      const resolveOuterIdent = () => {
        let binding = lookupBinding(ctx.scope, node.name);
        if (binding && binding.reg != null) {
          return binding.boxed ? emitReadBox(ctx, binding.reg, loc) : binding.reg;
        }
        if (node.name === 'arguments' && ctx.fn && !ctx.fn.isArrow && ctx.fn !== ctx.module.top) {
          const dest = newRegister(ctx.module);
          emit(ctx.module, ctx.currentBlock, { op: OP.GET_ARGS, dest }, loc);
          return dest;
        }
        const captured = tryCaptureFromOuterScope(ctx, node.name, loc);
        if (captured != null) {
          binding = lookupBinding(ctx.scope, node.name);
          return (binding && binding.boxed) ? emitReadBox(ctx, captured, loc) : captured;
        }
        const dest = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.GET_GLOBAL, dest, name: node.name,
        }, loc);
        return dest;
      };
      if (ctx._withStack && ctx._withStack.length > 0 && isLiveOpenBlock(ctx.currentBlock)) {
        let bindDepth = -1;
        for (let fi = ctx.scope.frames.length - 1; fi >= 0; fi--) {
          if (Object.prototype.hasOwnProperty.call(ctx.scope.frames[fi].bindings, node.name)) {
            bindDepth = fi;
            break;
          }
        }
        const activeWiths = [];
        for (let wi = ctx._withStack.length - 1; wi >= 0; wi--) {
          if (bindDepth < ctx._withStack[wi].scopeDepth) activeWiths.push(ctx._withStack[wi]);
          else break;
        }
        if (activeWiths.length > 0) {
          const mergeBlock = createBlock(ctx.module);
          ctx.blocks.set(mergeBlock.id, mergeBlock);
          const phiIncoming = [];
          for (let wi = 0; wi < activeWiths.length; wi++) {
            const wEntry = activeWiths[wi];
            const checkBlock = ctx.currentBlock;
            const keyReg = newRegister(ctx.module);
            emit(ctx.module, checkBlock, { op: OP.CONST, dest: keyReg, value: node.name }, loc);
            const hasReg = newRegister(ctx.module);
            emit(ctx.module, checkBlock, {
              op: OP.BIN_OP, dest: hasReg, operator: 'in', left: keyReg, right: wEntry.objReg, isWithCheck: true,
            }, loc);
            const hitBlock = createBlock(ctx.module);
            const missBlock = createBlock(ctx.module);
            ctx.blocks.set(hitBlock.id, hitBlock);
            ctx.blocks.set(missBlock.id, missBlock);
            emit(ctx.module, checkBlock, {
              op: OP.BRANCH, cond: hasReg, trueTarget: hitBlock.id, falseTarget: missBlock.id,
            }, loc);
            addEdge(checkBlock, hitBlock);
            addEdge(checkBlock, missBlock);
            const hitReg = newRegister(ctx.module);
            emit(ctx.module, hitBlock, {
              op: OP.GET_PROP, dest: hitReg, object: wEntry.objReg, propName: node.name,
            }, loc);
            emit(ctx.module, hitBlock, { op: OP.JUMP, target: mergeBlock.id }, loc);
            addEdge(hitBlock, mergeBlock);
            phiIncoming.push({ pred: hitBlock.id, value: hitReg });
            ctx.currentBlock = missBlock;
          }
          const outerReg = resolveOuterIdent();
          const outerExitBlock = ctx.currentBlock;
          emit(ctx.module, outerExitBlock, { op: OP.JUMP, target: mergeBlock.id }, loc);
          addEdge(outerExitBlock, mergeBlock);
          phiIncoming.push({ pred: outerExitBlock.id, value: outerReg });
          ctx.currentBlock = mergeBlock;
          const dest = newRegister(ctx.module);
          emit(ctx.module, mergeBlock, { op: OP.PHI, dest, incoming: phiIncoming }, loc);
          results.push(dest);
          return;
        }
      }
      results.push(resolveOuterIdent());
      return;
    }
    case 'Super': {
      const superReg = resolveSuperClassReg(ctx, loc);
      if (superReg != null) {
        results.push(superReg);
        return;
      }
      results.push(emitThisExpr(ctx, loc));
      return;
    }
    case 'ThisExpression': {
      results.push(emitThisExpr(ctx, loc));
      return;
    }
    case 'MetaProperty': {
      if (node.meta && node.meta.name === 'new' && node.property && node.property.name === 'target') {
        results.push(emitNewTargetExpr(ctx, loc));
        return;
      }
      if (node.meta && node.meta.name === 'import' && node.property && node.property.name === 'meta') {
        const dest = newRegister(ctx.module);
        emit(ctx.module, ctx.currentBlock, {
          op: OP.GET_GLOBAL, dest, name: '__import_meta__', isImportMeta: true, moduleFile: ctx.filename || '',
        }, loc);
        results.push(dest);
        return;
      }
      const dest = lowerUnimplementedExpr(ctx, node, loc);
      results.push(dest);
      return;
    }
    case 'PrivateIdentifier': {
      const dest = newRegister(ctx.module);
      emit(ctx.module, ctx.currentBlock, {
        op: OP.CONST, dest, value: manglePrivateKey(ctx, node.name),
      }, loc);
      results.push(dest);
      return;
    }
    case 'AwaitExpression': {
      tasks.push({ kind: 'emit_await', loc });
      tasks.push({ kind: 'visit', node: node.argument });
      return;
    }
    case 'BinaryExpression': {
      const isPrivateIn = node.operator === 'in' && node.left && node.left.type === 'PrivateIdentifier';
      tasks.push({ kind: 'emit_binop', operator: node.operator, isPrivateIn, loc });
      tasks.push({ kind: 'visit', node: node.right });
      tasks.push({ kind: 'visit', node: node.left });
      return;
    }
    case 'LogicalExpression': {
      // Short-circuit CFG lowering for `&&`, `||`, `??` (iterative).
      const logicCtx = { operator: node.operator };
      tasks.push({ kind: 'logic_merge', logicCtx, loc });
      tasks.push({ kind: 'visit', node: node.right });
      tasks.push({ kind: 'logic_after_left', logicCtx, loc });
      tasks.push({ kind: 'visit', node: node.left });
      return;
    }
    case 'UnaryExpression': {
      if (node.operator === 'delete') {
        if (node.argument && node.argument.type === 'MemberExpression') {
          if (node.argument.computed) {
            tasks.push({ kind: 'emit_delete_index', loc });
            tasks.push({ kind: 'visit', node: node.argument.property });
            tasks.push({ kind: 'visit', node: node.argument.object });
          } else {
            tasks.push({ kind: 'emit_delete_prop', propName: node.argument.property.name, loc });
            tasks.push({ kind: 'visit', node: node.argument.object });
          }
          return;
        }
        if (node.argument && node.argument.type !== 'Identifier') {
          tasks.push({ kind: 'emit_delete_discard', loc });
          tasks.push({ kind: 'visit', node: node.argument });
          return;
        }
        tasks.push({ kind: 'emit_const', value: true, loc });
        return;
      }
      tasks.push({ kind: 'emit_unop', operator: node.operator, loc });
      tasks.push({ kind: 'visit', node: node.argument });
      return;
    }
    case 'UpdateExpression': {
      const op = node.operator === '++' ? '+' : '-';
      if (node.argument.type === 'Identifier') {
        tasks.push({ kind: 'emit_update_ident',
          name: node.argument.name, op, prefix: node.prefix, loc });
        return;
      }
      if (node.argument.type === 'MemberExpression') {
        if (node.argument.computed) {
          tasks.push({
            kind: 'emit_update_member_index',
            op, prefix: node.prefix, loc,
          });
          tasks.push({ kind: 'visit', node: node.argument.property });
          tasks.push({ kind: 'visit', node: node.argument.object });
        } else {
          tasks.push({
            kind: 'emit_update_member_prop',
            propName: node.argument.property.name,
            op, prefix: node.prefix, loc,
          });
          tasks.push({ kind: 'visit', node: node.argument.object });
        }
        return;
      }
      tasks.push({ kind: 'emit_unimplemented_expr',
        details: 'UpdateExpression on unrecognised target', loc });
      return;
    }
    case 'YieldExpression': {
      if (node.argument) {
        tasks.push({ kind: 'emit_yield', delegate: !!node.delegate, loc });
        tasks.push({ kind: 'visit', node: node.argument });
      } else {
        tasks.push({ kind: 'emit_yield', delegate: false, loc });
        tasks.push({ kind: 'emit_const', value: undefined, loc });
      }
      return;
    }
    case 'SequenceExpression': {
      const exprs = node.expressions || [];
      if (exprs.length === 0) {
        tasks.push({ kind: 'emit_unimplemented_expr',
          details: 'empty SequenceExpression', loc });
        return;
      }
      tasks.push({ kind: 'emit_sequence', count: exprs.length, loc });
      for (let i = exprs.length - 1; i >= 0; i--) {
        tasks.push({ kind: 'visit', node: exprs[i] });
      }
      return;
    }
    case 'MemberExpression': {
      const optChain = unwindOptionalChain(node);
      if (optChain) {
        enqueueOptionalChain(ctx, optChain, tasks, loc);
        return;
      }
      if (node.object && node.object.type === 'Super' && node.property) {
        const sup = resolveSuperTarget(ctx, loc);
        const thisReg = emitThisExpr(ctx, loc);
        if (sup != null) {
          if (!node.computed) {
            const dest = newRegister(ctx.module);
            const gp = {
              op: OP.GET_PROP,
              dest,
              object: sup.reg,
              propName: node.property.name,
              superProp: true,
              superFallbackThis: thisReg,
            };
            if (sup.isProtoObj) gp.superIsProtoObj = true;
            emit(ctx.module, ctx.currentBlock, gp, loc);
            results.push(dest);
            return;
          }
          tasks.push({
            kind: 'emit_member_index',
            superProp: true,
            superFallbackThis: thisReg,
            superIsProtoObj: sup.isProtoObj,
            loc,
          });
          results.push(sup.reg);
          tasks.push({ kind: 'visit', node: node.property });
          return;
        }
      }
      if (node.computed) {
        tasks.push({ kind: 'emit_member_index', loc });
        tasks.push({ kind: 'visit', node: node.property });
        tasks.push({ kind: 'visit', node: node.object });
      } else {
        tasks.push({ kind: 'emit_member_prop', propName: node.property.name, loc });
        tasks.push({ kind: 'visit', node: node.object });
      }
      return;
    }
    case 'AssignmentExpression': {
      if (node.left.type === 'Identifier') {
        if (node.operator === '=') {
          tasks.push({ kind: 'emit_assign', name: node.left.name, loc });
          tasks.push({ kind: 'visit', node: node.right });
        } else {
          tasks.push({
            kind: 'emit_assign_compound',
            name: node.left.name,
            operator: node.operator.slice(0, -1),
            loc,
          });
          tasks.push({ kind: 'visit', node: node.right });
        }
        return;
      }
      if (node.left.type === 'MemberExpression') {
        const isCompound = node.operator !== '=';
        const op = isCompound ? node.operator.slice(0, -1) : null;
        if (node.left.computed) {
          if (isCompound) {
            tasks.push({ kind: 'emit_set_index_compound', op, loc });
          } else {
            tasks.push({ kind: 'emit_set_index', loc });
          }
          tasks.push({ kind: 'visit', node: node.right });
          tasks.push({ kind: 'visit', node: node.left.property });
          tasks.push({ kind: 'visit', node: node.left.object });
        } else {
          if (isCompound) {
            tasks.push({
              kind: 'emit_set_prop_compound',
              propName: node.left.property.name,
              op,
              loc,
            });
          } else {
            tasks.push({
              kind: 'emit_set_prop',
              propName: node.left.property.name,
              loc,
            });
          }
          tasks.push({ kind: 'visit', node: node.right });
          tasks.push({ kind: 'visit', node: node.left.object });
        }
        return;
      }
      if (node.left.type === 'ObjectPattern' || node.left.type === 'ArrayPattern' ||
          node.left.type === 'ObjectExpression' || node.left.type === 'ArrayExpression') {
        const pattern = exprToPattern(node.left);
        tasks.push({
          kind: 'emit_destructure_assign',
          target: pattern,
          loc,
        });
        tasks.push({ kind: 'visit', node: node.right });
        return;
      }
      const dest = lowerUnimplementedExpr(ctx, node, loc);
      results.push(dest);
      return;
    }
    case 'CallExpression': {
      const optChain = unwindOptionalChain(node);
      if (optChain) {
        enqueueOptionalChain(ctx, optChain, tasks, loc);
        return;
      }
      const nArgs = node.arguments.length;
      const spreadAt = [];
      const argNodes = node.arguments.map((arg, i) => {
        if (arg && arg.type === 'SpreadElement') {
          spreadAt.push(i);
          return arg.argument;
        }
        return arg;
      });
      // `super(args)` inside a subclass constructor: invoke parent's
      // `__ctor__` with `this` and the exact `super` arguments.
      if (node.callee.type === 'Super') {
        const superReg = resolveSuperClassReg(ctx, loc);
        const thisReg = emitThisExpr(ctx, loc);
        if (superReg != null) {
          const ctorReg = newRegister(ctx.module);
          emit(ctx.module, ctx.currentBlock, {
            op: OP.GET_PROP, dest: ctorReg, object: superReg, propName: '__ctor__',
          }, loc);
          results.push(ctorReg);
          results.push(thisReg);
          tasks.push({
            kind: 'emit_call', nArgs, hasThis: true, loc,
            methodName: null, calleeName: null, spreadAt, isSuperCtorCall: true,
          });
          for (let i = nArgs - 1; i >= 0; i--) {
            tasks.push({ kind: 'visit', node: argNodes[i] });
          }
          return;
        }
      }
      // `super.method(args)` / `super[expr](args)` (both class and object-literal methods):
      if (node.callee.type === 'MemberExpression' &&
          node.callee.object && node.callee.object.type === 'Super' &&
          node.callee.property) {
        const sup = resolveSuperTarget(ctx, loc);
        const thisReg = emitThisExpr(ctx, loc);
        if (sup != null) {
          if (!node.callee.computed) {
            const propName = node.callee.property.name;
            const methodReg = newRegister(ctx.module);
            const gp = {
              op: OP.GET_PROP,
              dest: methodReg,
              object: sup.reg,
              propName,
              superProp: true,
              superFallbackThis: thisReg,
            };
            if (sup.isProtoObj) gp.superIsProtoObj = true;
            emit(ctx.module, ctx.currentBlock, gp, loc);
            results.push(methodReg);
            results.push(thisReg);
            tasks.push({
              kind: 'emit_call', nArgs, hasThis: true, loc,
              methodName: propName, spreadAt,
            });
            for (let i = nArgs - 1; i >= 0; i--) {
              tasks.push({ kind: 'visit', node: argNodes[i] });
            }
            return;
          }
          tasks.push({
            kind: 'emit_call', nArgs, hasThis: true, loc,
            methodName: null, spreadAt,
          });
          for (let i = nArgs - 1; i >= 0; i--) {
            tasks.push({ kind: 'visit', node: argNodes[i] });
          }
          tasks.push({
            kind: 'emit_super_call_index',
            superReg: sup.reg,
            thisReg,
            superIsProtoObj: sup.isProtoObj,
            loc,
          });
          tasks.push({ kind: 'visit', node: node.callee.property });
          return;
        }
      }
      const hasMemberCallee = node.callee.type === 'MemberExpression';
      if (hasMemberCallee) {
        const methodName = !node.callee.computed && node.callee.property
          ? node.callee.property.name
          : null;
        tasks.push({
          kind: 'emit_call', nArgs, hasThis: true, loc,
          methodName, spreadAt,
        });
        for (let i = nArgs - 1; i >= 0; i--) {
          tasks.push({ kind: 'visit', node: argNodes[i] });
        }
        if (node.callee.computed) {
          tasks.push({ kind: 'emit_call_member_index', loc });
          tasks.push({ kind: 'visit', node: node.callee.property });
        } else {
          tasks.push({
            kind: 'emit_call_member_prop',
            propName: node.callee.property.name,
            loc,
          });
        }
        tasks.push({ kind: 'visit', node: node.callee.object });
      } else {
        const calleeName = node.callee.type === 'Identifier'
          ? node.callee.name
          : null;
        tasks.push({
          kind: 'emit_call', nArgs, hasThis: false, loc,
          calleeName, spreadAt,
        });
        for (let i = nArgs - 1; i >= 0; i--) {
          tasks.push({ kind: 'visit', node: argNodes[i] });
        }
        tasks.push({ kind: 'visit', node: node.callee });
      }
      return;
    }
    case 'NewExpression': {
      const nArgs = node.arguments.length;
      let calleeName = null;
      if (node.callee.type === 'Identifier') {
        calleeName = node.callee.name;
      } else if (node.callee.type === 'MemberExpression' &&
                 node.callee.property && node.callee.property.type === 'Identifier') {
        calleeName = node.callee.property.name;
      }
      const spreadAt = [];
      for (let i = 0; i < nArgs; i++) {
        if (node.arguments[i] && node.arguments[i].type === 'SpreadElement') {
          spreadAt.push(i);
        }
      }
      tasks.push({ kind: 'emit_new', nArgs, loc, calleeName, spreadAt });
      for (let i = nArgs - 1; i >= 0; i--) {
        const arg = node.arguments[i];
        tasks.push({
          kind: 'visit',
          node: (arg && arg.type === 'SpreadElement') ? arg.argument : arg,
        });
      }
      tasks.push({ kind: 'visit', node: node.callee });
      return;
    }
    case 'ClassExpression': {
      // Iterative: evaluate optional superClass on the task stack first,
      // then build the class object in `emit_class_expr`.
      if (node.superClass) {
        tasks.push({ kind: 'emit_class_expr', node, hasSuper: true, loc });
        tasks.push({ kind: 'visit', node: node.superClass });
      } else {
        tasks.push({ kind: 'emit_class_expr', node, hasSuper: false, loc });
      }
      return;
    }
    case 'FunctionExpression':
    case 'ArrowFunctionExpression': {
      const dest = lowerFunctionExprNode(
        ctx, node, loc, node._isObjectMethod ? { isObjectMethod: true } : null
      );
      results.push(dest);
      return;
    }
    case 'ConditionalExpression': {
      // Iterative lowering via cond_after_test / cond_after_then / cond_merge.
      const condCtx = {};
      tasks.push({ kind: 'cond_merge', condCtx, loc });
      tasks.push({ kind: 'visit', node: node.alternate });
      tasks.push({ kind: 'cond_after_then', condCtx, loc });
      tasks.push({ kind: 'visit', node: node.consequent });
      tasks.push({ kind: 'cond_after_test', condCtx, loc });
      tasks.push({ kind: 'visit', node: node.test });
      return;
    }
    case 'TemplateLiteral': {
      const quasis = node.quasis || [];
      const exprs = node.expressions || [];
      if (quasis.length === 0) {
        tasks.push({ kind: 'emit_const', value: '', loc });
        return;
      }
      tasks.push({
        kind: 'emit_template',
        quasiValues: quasis.map(q => q.value.cooked || ''),
        nExprs: exprs.length,
        loc,
      });
      for (let i = exprs.length - 1; i >= 0; i--) {
        tasks.push({ kind: 'visit', node: exprs[i] });
      }
      return;
    }
    case 'ArrayExpression': {
      const elements = node.elements || [];
      const kinds = [];
      const visitNodes = [];
      for (const e of elements) {
        if (e == null) {
          kinds.push('hole');
        } else if (e.type === 'SpreadElement') {
          kinds.push('spread');
          visitNodes.push(e.argument);
        } else {
          kinds.push('elem');
          visitNodes.push(e);
        }
      }
      tasks.push({
        kind: 'emit_array_alloc', kinds, loc,
        templateRaw: node._templateRaw || null,
      });
      for (let i = visitNodes.length - 1; i >= 0; i--) {
        tasks.push({ kind: 'visit', node: visitNodes[i] });
      }
      return;
    }
    case 'ObjectExpression': {
      const properties = node.properties || [];
      const kinds = [];
      const staticKeys = [];
      const visitNodes = [];
      for (const p of properties) {
        if (p.type === 'SpreadElement') {
          kinds.push('spread');
          staticKeys.push(null);
          visitNodes.push(p.argument);
          continue;
        }
        if (p.kind === 'get' || p.kind === 'set') {
          if (p.value && p.value.type === 'FunctionExpression') p.value._isObjectMethod = true;
          if (p.computed) {
            kinds.push('computed_' + p.kind);
            staticKeys.push(null);
            visitNodes.push(p.key);
            visitNodes.push(p.value);
            continue;
          }
          kinds.push('prop');
          const base = p.key.type === 'Identifier' ? p.key.name
            : p.key.type === 'Literal' ? String(p.key.value) : null;
          staticKeys.push(base ? '__' + p.kind + '_' + base + '__' : null);
          visitNodes.push(p.value);
          continue;
        }
        if (p.method && p.value && p.value.type === 'FunctionExpression') {
          p.value._isObjectMethod = true;
        }
        if (p.computed) {
          kinds.push('computed');
          staticKeys.push(null);
          visitNodes.push(p.key);
          visitNodes.push(p.value);
          continue;
        }
        kinds.push('prop');
        const key = p.key.type === 'Identifier' ? p.key.name
          : p.key.type === 'Literal' ? String(p.key.value) : null;
        staticKeys.push(key);
        visitNodes.push(p.value);
      }
      tasks.push({ kind: 'emit_object_alloc', kinds, staticKeys, loc });
      for (let i = visitNodes.length - 1; i >= 0; i--) {
        tasks.push({ kind: 'visit', node: visitNodes[i] });
      }
      return;
    }
    default: {
      const dest = lowerUnimplementedExpr(ctx, node, loc);
      results.push(dest);
      return;
    }
  }
}

function lowerUnimplementedExpr(ctx, node, loc) {
  const dest = newRegister(ctx.module);
  emit(ctx.module, ctx.currentBlock, {
    op: OP.OPAQUE,
    dest,
    reason: REASONS.UNIMPLEMENTED,
    details: 'expression kind not yet implemented: ' + node.type,
    affects: null,
  }, loc);
  return dest;
}

// --- Scope snapshots for phi generation ---------------------------------

// Shallow-clone each frame so the snapshot captures the current
// binding registers and frame IDs without aliasing future mutations.
function snapshotScope(scope) {
  return {
    frames: scope.frames.map(f => ({
      id: f.id,
      kind: f.kind,
      scopeNode: f.scopeNode || null,
      bindings: Object.assign(Object.create(null), f.bindings),
    })),
  };
}
function restoreScope(scope, snap) {
  scope.frames = snap.frames.map(f => ({
    id: f.id,
    kind: f.kind,
    scopeNode: f.scopeNode || null,
    bindings: Object.assign(Object.create(null), f.bindings),
  }));
}
function lookupInSnapshot(snap, name) {
  for (let i = snap.frames.length - 1; i >= 0; i--) {
    const b = snap.frames[i].bindings[name];
    if (b) return b.reg;
  }
  return null;
}
function allNamesInSnapshot(snap) {
  const out = new Set();
  for (const f of snap.frames) {
    for (const k in f.bindings) out.add(k);
  }
  return out;
}

// --- Module validation --------------------------------------------------
//
// Verifies all structural SSA & CFG invariants across every function:
//   1. module.top exists and is registered in module.functions.
//   2. Every function has a CFG with valid entry and exit blocks.
//   3. Every block has a valid terminator and no mid-block terminators.
//   4. All OP.PHI instructions appear before non-PHI instructions.
//   5. SSA single-assignment: each dest register is written at most once.
//   6. Every terminator target exists within the owning function's CFG.
//   7. Block preds/succs are symmetric and all PHI incoming preds exist.
function validateModule(module) {
  if (!module || !module.top) {
    throw new Error('ir: module has no top function');
  }
  const writtenRegs = new Set();
  for (const fn of module.functions) {
    if (!fn.cfg) throw new Error('ir: function ' + fn.id + ' has no cfg');
    if (!fn.cfg.blocks.has(fn.cfg.entry)) {
      throw new Error('ir: function ' + fn.id + ' entry block missing: ' + fn.cfg.entry);
    }
    if (fn.cfg.exit && !fn.cfg.blocks.has(fn.cfg.exit)) {
      throw new Error('ir: function ' + fn.id + ' exit block missing: ' + fn.cfg.exit);
    }
    for (const [blockId, block] of fn.cfg.blocks) {
      if (!block.terminator || !TERMINATOR_KINDS.has(block.terminator.op)) {
        throw new Error('ir: block ' + blockId + ' in ' + fn.id + ' has no valid terminator');
      }
      let sawNonPhi = false;
      for (const instr of block.instructions) {
        if (!instr.op) throw new Error('ir: instr missing op in ' + blockId);
        if (TERMINATOR_KINDS.has(instr.op)) {
          throw new Error('ir: terminator ' + instr.op + ' in middle of block ' + blockId);
        }
        if (instr.op === OP.PHI) {
          if (sawNonPhi) {
            throw new Error('ir: PHI after non-PHI instruction in ' + blockId + ' of ' + fn.id);
          }
          for (const inc of instr.incoming || []) {
            if (!fn.cfg.blocks.has(inc.pred)) {
              throw new Error('ir: PHI incoming pred ' + inc.pred + ' not in ' + fn.id);
            }
          }
        } else {
          sawNonPhi = true;
        }
        if (instr.dest != null) {
          if (writtenRegs.has(instr.dest)) {
            throw new Error('ir: SSA violation — register ' + instr.dest + ' written more than once');
          }
          writtenRegs.add(instr.dest);
        }
      }
      const term = block.terminator;
      const targets = [];
      if (term.op === OP.JUMP && term.target) targets.push(term.target);
      if (term.op === OP.BRANCH) {
        if (term.trueTarget) targets.push(term.trueTarget);
        if (term.falseTarget) targets.push(term.falseTarget);
      }
      if (term.op === OP.SWITCH) {
        if (term.defaultTarget) targets.push(term.defaultTarget);
        for (const c of term.cases || []) if (c.target) targets.push(c.target);
      }
      for (const t of targets) {
        if (!fn.cfg.blocks.has(t)) {
          throw new Error('ir: terminator target ' + t + ' in ' + blockId + ' not in ' + fn.id);
        }
      }
      for (const sId of block.succs) {
        const succ = fn.cfg.blocks.get(sId);
        if (!succ) {
          throw new Error('ir: succ ' + sId + ' of ' + blockId + ' not in ' + fn.id);
        }
        if (!succ.preds.includes(blockId)) {
          throw new Error('ir: asymmetric edge ' + blockId + ' -> ' + sId + ' in ' + fn.id);
        }
      }
      for (const pId of block.preds) {
        const pred = fn.cfg.blocks.get(pId);
        if (!pred) {
          throw new Error('ir: pred ' + pId + ' of ' + blockId + ' not in ' + fn.id);
        }
        if (!pred.succs.includes(blockId)) {
          throw new Error('ir: asymmetric pred ' + pId + ' -> ' + blockId + ' in ' + fn.id);
        }
      }
    }
  }
}

module.exports = {
  OP,
  TERMINATOR_KINDS,
  buildModule,
  buildProjectModule,
  resolveRelativeModulePath,
  createModule,
  createFunction,
  createBlock,
  newRegister,
  emit,
  addEdge,
  validateModule,
  // Exposed for tests
  lowerExpression,
  lowerStatement,
};
