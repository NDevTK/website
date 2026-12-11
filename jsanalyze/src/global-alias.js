// global-alias.js — the global object reflects top-level declarations.
//
// In a classic script every top-level `var` and function declaration
// is a property of the global object: after `var cfg = …`,
// `window.cfg`, `self.cfg`, `globalThis.cfg`, `window['cfg']` and
// (at the top level) `this.cfg` all name the SAME variable as the
// bare identifier `cfg`, for reads and for writes.
//
// The IR keeps top-level variables in SSA registers, not on the heap
// cell of the global object, so without help the two spellings are
// unrelated and `var g = location.hash; el.innerHTML = window.g` loses
// the value. `aliasGlobalObjectVars` runs on the parsed ASTs before
// lowering and replaces each such member expression with the
// identifier it is an alias of. Everything downstream — hoisting,
// closure capture, cross-script visibility — then treats the two
// spellings identically, because they are one node kind.
//
// What is rewritten: `<G>.name` / `<G>["name"]` where
//   * `<G>` is `window`, `self` or `globalThis`, not shadowed by any
//     enclosing declaration — or `this` outside every non-arrow
//     function and class body;
//   * `name` is declared with `var`, or as a function declaration, at
//     the top level of a classic script of the same unit;
//   * no enclosing function declares its own `name`, and no top-level
//     `let` / `const` / `class` does.
//
// What is not: `let` / `const` / `class` bindings (not properties of
// the global object), ES modules (their top level is not global),
// `delete window.name`, event-handler properties (`window.onload = f`
// installs a handler whatever variable shares the name), and access
// through an alias (`var w = window; w.name`) or a computed key
// (`window[k]`). The names are returned so the engine can flag those
// last two instead of answering silently.

'use strict';

const GLOBAL_OBJECT_NAMES = new Set(['window', 'self', 'globalThis']);
const SKIP_KEYS = new Set(['type', 'loc', 'start', 'end', 'range', 'raw']);
const FUNCTION_TYPES = new Set(['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression']);
const EVENT_HANDLER_NAME = /^on[a-z]+$/;

function isNode(v) {
  return v !== null && typeof v === 'object' && typeof v.type === 'string';
}

function isModuleAst(ast) {
  if (ast && typeof ast._jsanalyzeFilename === 'string' && /\.mjs$/i.test(ast._jsanalyzeFilename)) return true;
  const body = (ast && ast.body) || [];
  for (let i = 0; i < body.length; i++) {
    const t = body[i] && body[i].type;
    if (t === 'ImportDeclaration' || t === 'ExportNamedDeclaration' ||
        t === 'ExportDefaultDeclaration' || t === 'ExportAllDeclaration') {
      return true;
    }
  }
  return false;
}

// Identifiers bound by a binding pattern.
function patternNames(pattern, out) {
  const stack = [pattern];
  while (stack.length > 0) {
    const p = stack.pop();
    if (!isNode(p)) continue;
    switch (p.type) {
      case 'Identifier': out.add(p.name); break;
      case 'ObjectPattern':
        for (const prop of p.properties || []) {
          if (!prop) continue;
          stack.push(prop.type === 'RestElement' ? prop.argument : prop.value);
        }
        break;
      case 'ArrayPattern':
        for (const el of p.elements || []) stack.push(el);
        break;
      case 'RestElement': stack.push(p.argument); break;
      case 'AssignmentPattern': stack.push(p.left); break;
      default: break;
    }
  }
}

// Declarations made by the statements of one function body (or one
// program), not looking into nested functions. `vars` receives `var`
// names; `lexical` receives everything else that binds a name there
// (let / const / class / catch parameters / import bindings, and
// function declarations nested in blocks). `directFns` receives the
// function declarations that are direct children of `roots`.
function collectDeclarations(roots, vars, lexical, directFns) {
  const stack = [];
  for (let i = roots.length - 1; i >= 0; i--) stack.push({ node: roots[i], direct: true });
  while (stack.length > 0) {
    const { node, direct } = stack.pop();
    if (!isNode(node)) continue;
    if (node.type === 'FunctionDeclaration') {
      if (node.id && node.id.name) (direct ? directFns : lexical).add(node.id.name);
      continue;
    }
    if (FUNCTION_TYPES.has(node.type)) continue;
    if (node.type === 'VariableDeclaration') {
      const into = node.kind === 'var' ? vars : lexical;
      for (const d of node.declarations || []) {
        if (!d) continue;
        patternNames(d.id, into);
        if (d.init) stack.push({ node: d.init, direct: false });
      }
      continue;
    }
    if (node.type === 'ClassDeclaration' && node.id && node.id.name) lexical.add(node.id.name);
    if (node.type === 'CatchClause' && node.param) patternNames(node.param, lexical);
    if (node.type === 'ImportDeclaration') {
      for (const s of node.specifiers || []) {
        if (s && s.local && s.local.name) lexical.add(s.local.name);
      }
      continue;
    }
    for (const k in node) {
      if (SKIP_KEYS.has(k) || k.charCodeAt(0) === 95) continue;
      const v = node[k];
      if (Array.isArray(v)) {
        for (let i = v.length - 1; i >= 0; i--) stack.push({ node: v[i], direct: false });
      } else if (isNode(v)) {
        stack.push({ node: v, direct: false });
      }
    }
  }
}

// Names a function binds for its own body.
function functionScopeNames(fn) {
  const names = new Set();
  for (const p of fn.params || []) patternNames(p, names);
  if (fn.type === 'FunctionExpression' && fn.id && fn.id.name) names.add(fn.id.name);
  if (fn.type !== 'ArrowFunctionExpression') names.add('arguments');
  const body = fn.body;
  if (isNode(body)) collectDeclarations(body.type === 'BlockStatement' ? (body.body || []) : [body], names, names, names);
  return names;
}

function shadowed(scope, name) {
  for (let s = scope; s; s = s.parent) {
    if (s.names.has(name)) return true;
  }
  return false;
}

// The property name of `<G>.name` / `<G>["name"]`, or null.
function staticMemberName(node) {
  const p = node.property;
  if (!isNode(p)) return null;
  if (!node.computed) return p.type === 'Identifier' ? p.name : null;
  return (p.type === 'Literal' && typeof p.value === 'string') ? p.value : null;
}

// aliasGlobalObjectVars(asts) → Set of top-level `var` / function names
// of the classic scripts among `asts`. Mutates the ASTs in place. The
// returned set carries `.published`: the names that were assigned
// through the global object (`window.api = …`).
function aliasGlobalObjectVars(asts) {
  const globalVars = new Set();
  const topLexical = new Set();
  const scripts = [];
  for (const ast of asts) {
    if (!ast || !Array.isArray(ast.body) || isModuleAst(ast)) continue;
    scripts.push(ast);
    collectDeclarations(ast.body, globalVars, topLexical, globalVars);
  }
  for (const n of topLexical) globalVars.delete(n);
  const published = new Set();
  globalVars.published = published;
  if (globalVars.size === 0) return globalVars;

  // Walk every script; `scope` is the chain of enclosing FUNCTION
  // scopes (the top level contributes its lexical names only — its
  // `var`s are the aliases themselves).
  const topScope = { names: topLexical, parent: null };
  const stack = [];
  for (let i = scripts.length - 1; i >= 0; i--) {
    stack.push({ node: scripts[i], scope: topScope, thisIsGlobal: true });
  }
  while (stack.length > 0) {
    const { node, scope, thisIsGlobal } = stack.pop();
    let childScope = scope;
    let childThis = thisIsGlobal;
    if (FUNCTION_TYPES.has(node.type)) {
      childScope = { names: functionScopeNames(node), parent: scope };
      if (node.type !== 'ArrowFunctionExpression') childThis = false;
    } else if (node.type === 'ClassBody') {
      childThis = false;
    }
    for (const k in node) {
      if (SKIP_KEYS.has(k) || k.charCodeAt(0) === 95) continue;
      const v = node[k];
      const list = Array.isArray(v) ? v : null;
      const count = list ? list.length : 1;
      for (let i = count - 1; i >= 0; i--) {
        const child = list ? list[i] : v;
        if (!isNode(child)) continue;
        // A function's own name and parameters belong to ITS scope.
        const inFnScope = childScope !== scope && (k === 'params' || k === 'body');
        const cScope = inFnScope ? childScope : scope;
        const cThis = inFnScope || node.type === 'ClassBody' ? childThis : thisIsGlobal;
        if (child.type === 'MemberExpression' &&
            !(node.type === 'UnaryExpression' && node.operator === 'delete')) {
          const alias = aliasFor(child, cScope, cThis, globalVars);
          if (alias) {
            if (list) list[i] = alias; else node[k] = alias;
            // `window.api = …` is how a script publishes something for
            // other scripts; remember that it was spelled that way.
            if (node.type === 'AssignmentExpression' && k === 'left') published.add(alias.name);
            continue;
          }
        }
        stack.push({ node: child, scope: cScope, thisIsGlobal: cThis });
      }
    }
  }
  return globalVars;
}

function aliasFor(member, scope, thisIsGlobal, globalVars) {
  const obj = member.object;
  if (!isNode(obj)) return null;
  const viaGlobal = obj.type === 'Identifier' && GLOBAL_OBJECT_NAMES.has(obj.name) &&
    !shadowed(scope, obj.name) && !globalVars.has(obj.name);
  const viaThis = obj.type === 'ThisExpression' && thisIsGlobal;
  if (!viaGlobal && !viaThis) return null;
  const name = staticMemberName(member);
  if (name === null || !globalVars.has(name) || EVENT_HANDLER_NAME.test(name)) return null;
  if (shadowed(scope, name)) return null;
  return {
    type: 'Identifier', name,
    loc: member.loc, start: member.start, end: member.end,
    globalObjectAlias: true,
  };
}

module.exports = { aliasGlobalObjectVars };
