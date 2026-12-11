// inline-code.js — code that is written as a string LITERAL is code.
//
// `eval("el.innerHTML = h")`, `setTimeout("tick()", 100)` and
// `new Function("h", "el.innerHTML = h")` run source text the analyser
// can read: it is right there in the program. `inlineLiteralCode` runs
// on the parsed ASTs before lowering and puts that code next to the
// call that runs it, so the IR and the engine see ordinary statements
// and functions:
//
//   eval("S1; S2");              →  { eval("S1; S2"); S1; S2 }
//   x = eval("S1; E");           →  x = (eval("S1; E"), (() => { S1; return E; })())
//   setTimeout("S", n)           →  setTimeout((queueMicrotask(function () { S }), "S"), n)
//   new Function("a", "b", "S")  →  (new Function("a", "b", "S"), function (a, b) { S })
//   Function("a,b", "S")         →  (Function("a,b", "S"), function (a, b) { S })
//
// `window.eval(…)` / `self.…` / `globalThis.…` spellings, and
// `setInterval`, are covered the same way.
//
// The ORIGINAL CALL STAYS, with its original arguments and location:
// it is how consumers learn that the page evaluates strings (a CSP
// needs `'unsafe-eval'`; a converter rewrites the call), and for the
// engine it is inert — an evaluator applied to an untainted constant.
// The code beside it is what makes the string's effects visible. A
// timer's code is handed to `queueMicrotask` so that it is analysed as
// the asynchronous callback it is, not as part of the current job.
//
// Every inlined node takes the source location of the call it came
// from, so a finding inside the string points at that call.
//
// Scope: a direct `eval` reads and writes the variables around it, and
// the block / arrow forms above do exactly that. Timer strings and
// `Function` bodies run in GLOBAL scope; the function expressions they
// become are closures of the place they are written in, so a body that
// names a variable which is local at that place resolves to the local
// where the real code would see the global of that name.
//
// What is NOT inlined — a string that is computed, concatenated or
// reaches the evaluator through an alias (`var e = eval; e(s)`), and a
// literal that does not parse — stays a bare call. The engine raises
// `code-from-data` there: code runs that it did not analyse. The set
// of call sites that WERE inlined is returned so it can tell the two
// apart.

'use strict';

const { parseModule } = require('./parse.js');

const SKIP_KEYS = new Set(['type', 'loc', 'start', 'end', 'range', 'raw']);
const GLOBAL_OBJECT_NAMES = new Set(['window', 'self', 'globalThis']);
const TIMER_NAMES = new Set(['setTimeout', 'setInterval']);
const IDENTIFIER = /^[A-Za-z_$][\w$]*$/;

function isNode(v) {
  return v !== null && typeof v === 'object' && typeof v.type === 'string';
}

function stringLiteral(node) {
  if (!isNode(node)) return null;
  if (node.type === 'Literal' && typeof node.value === 'string') return node.value;
  return null;
}

// The global function a callee expression names: `eval`,
// `window.eval`, `globalThis["setTimeout"]` → its name; else null.
function globalCalleeName(callee) {
  if (!isNode(callee)) return null;
  if (callee.type === 'Identifier') return callee.name;
  if (callee.type === 'MemberExpression' && isNode(callee.object) &&
      callee.object.type === 'Identifier' && GLOBAL_OBJECT_NAMES.has(callee.object.name)) {
    if (!callee.computed && isNode(callee.property) && callee.property.type === 'Identifier') {
      return callee.property.name;
    }
    if (callee.computed) return stringLiteral(callee.property);
  }
  return null;
}

function located(node, at) {
  node.loc = at.loc;
  node.start = at.start;
  node.end = at.end;
  return node;
}

function relocate(nodes, at) {
  const stack = nodes.slice();
  while (stack.length > 0) {
    const n = stack.pop();
    if (!isNode(n)) continue;
    located(n, at);
    for (const k in n) {
      if (SKIP_KEYS.has(k) || k.charCodeAt(0) === 95) continue;
      const v = n[k];
      if (Array.isArray(v)) { for (let i = 0; i < v.length; i++) stack.push(v[i]); }
      else if (isNode(v)) stack.push(v);
    }
  }
  return nodes;
}

function sequence(expressions, at) {
  return located({ type: 'SequenceExpression', expressions }, at);
}

function functionFromBody(params, body, at) {
  return located({
    type: 'FunctionExpression',
    id: null,
    params,
    body: located({ type: 'BlockStatement', body }, at),
    async: false,
    generator: false,
  }, at);
}

// The value of `eval(lit)`: an arrow called on the spot, its last
// expression statement turned into the return value.
function evalValue(stmts, at) {
  const body = stmts.slice();
  const last = body.length > 0 ? body[body.length - 1] : null;
  if (last && last.type === 'ExpressionStatement') {
    body[body.length - 1] = located({ type: 'ReturnStatement', argument: last.expression }, at);
  }
  const arrow = located({
    type: 'ArrowFunctionExpression',
    id: null,
    params: [],
    body: located({ type: 'BlockStatement', body }, at),
    async: false,
    generator: false,
    expression: false,
  }, at);
  return located({ type: 'CallExpression', callee: arrow, arguments: [], optional: false }, at);
}

// Parameter names of `Function("a", "b, c", body)`; null if any is
// not a plain identifier list.
function functionCtorParams(argNodes, at) {
  const params = [];
  for (let i = 0; i < argNodes.length - 1; i++) {
    const text = stringLiteral(argNodes[i]);
    if (text === null) return null;
    const parts = text.split(',');
    for (let j = 0; j < parts.length; j++) {
      const name = parts[j].trim();
      if (!IDENTIFIER.test(name)) return null;
      params.push(located({ type: 'Identifier', name }, at));
    }
  }
  return params;
}

// --- Failure handling ----------------------------------------------------------
//
// A code string may not parse (it would be a SyntaxError at run time
// too), or may use a construct the IR cannot lower. Neither may cost
// the analysis of the file it sits in. The parser and the IR builder
// report errors by throwing, and engine code does not handle
// exceptions outside the driver's boundaries (test/no-caps.test.js),
// so the recovery lives there: the driver calls `configure(true)`
// before building a module, and if the build throws while
// `sitesAttempted() > 0` it rebuilds with `configure(false)`. The
// sites then stay bare calls and the engine raises `code-from-data`
// at each — reported, not analysed.
const session = { enabled: true, attempted: 0 };

function configure(enabled) {
  session.enabled = !!enabled;
  session.attempted = 0;
}

function sitesAttempted() {
  return session.attempted;
}

// Statement nodes of `source` (of a function body when
// `asFunctionBody`), or null when it is not a statement list.
function parseStatements(source, filename, asFunctionBody) {
  session.attempted++;
  const text = asFunctionBody ? '(function(){' + source + '\n})' : source;
  const ast = parseModule(text, filename || '<inline>', { sourceType: 'script' });
  if (!ast || !Array.isArray(ast.body)) return null;
  if (!asFunctionBody) return ast.body;
  const expr = ast.body.length === 1 && ast.body[0].type === 'ExpressionStatement' ? ast.body[0].expression : null;
  return (expr && expr.type === 'FunctionExpression' && expr.body && Array.isArray(expr.body.body))
    ? expr.body.body
    : null;
}

function siteKey(file, node) {
  return (file || '') + ':' + (node.start || 0);
}

// inlineLiteralCode(asts) → Set of `file:pos` keys, one per call whose
// literal code was placed beside it. Mutates the ASTs in place. Does
// nothing (empty set) while inlining is switched off.
function inlineLiteralCode(asts) {
  const sites = new Set();
  if (!session.enabled) return sites;
  const stack = [];
  for (let i = asts.length - 1; i >= 0; i--) {
    if (asts[i]) stack.push({ node: asts[i], file: asts[i]._jsanalyzeFilename || null });
  }
  while (stack.length > 0) {
    const { node, file } = stack.pop();
    for (const k in node) {
      if (SKIP_KEYS.has(k) || k.charCodeAt(0) === 95) continue;
      const v = node[k];
      const list = Array.isArray(v) ? v : null;
      const count = list ? list.length : 1;
      for (let i = count - 1; i >= 0; i--) {
        let child = list ? list[i] : v;
        if (!isNode(child)) continue;
        const replacement = inlineSite(child, file, sites);
        if (replacement) {
          child = replacement;
          if (list) list[i] = child; else node[k] = child;
        }
        // Inlined code is walked too: a string may evaluate a string.
        stack.push({ node: child, file });
      }
    }
  }
  return sites;
}

// Returns the node that replaces `node`, or null when it stays (a
// timer call is edited in place).
function inlineSite(node, file, sites) {
  // Statement `eval("…");` — the code, in place, in the same scope.
  if (node.type === 'ExpressionStatement' && isNode(node.expression) &&
      node.expression.type === 'CallExpression' && !node.expression.codeInlined) {
    const call = node.expression;
    if (globalCalleeName(call.callee) !== 'eval' || call.arguments.length < 1) return null;
    const src = stringLiteral(call.arguments[0]);
    const stmts = src === null ? null : parseStatements(src, file, false);
    if (!stmts) return null;
    call.codeInlined = true;
    sites.add(siteKey(file, call));
    return located({ type: 'BlockStatement', body: [node].concat(relocate(stmts, call)) }, node);
  }
  if ((node.type !== 'CallExpression' && node.type !== 'NewExpression') || node.codeInlined) return null;
  const name = globalCalleeName(node.callee);
  const args = node.arguments || [];
  if (node.type === 'CallExpression' && name === 'eval' && args.length >= 1) {
    const src = stringLiteral(args[0]);
    const stmts = src === null ? null : parseStatements(src, file, false);
    if (!stmts) return null;
    node.codeInlined = true;
    sites.add(siteKey(file, node));
    return sequence([node, evalValue(relocate(stmts, node), node)], node);
  }
  if (node.type === 'CallExpression' && TIMER_NAMES.has(name) && args.length >= 1) {
    const src = stringLiteral(args[0]);
    const stmts = src === null ? null : parseStatements(src, file, false);
    if (!stmts) return null;
    node.codeInlined = true;
    sites.add(siteKey(file, node));
    const literal = args[0];
    const schedule = located({
      type: 'CallExpression',
      callee: located({ type: 'Identifier', name: 'queueMicrotask' }, node),
      arguments: [functionFromBody([], relocate(stmts, node), node)],
      optional: false,
    }, node);
    args[0] = sequence([schedule, literal], literal);
    return null;
  }
  if (name === 'Function' && args.length >= 1) {
    const body = stringLiteral(args[args.length - 1]);
    const params = body === null ? null : functionCtorParams(args, node);
    const stmts = params ? parseStatements(body, file, true) : null;
    if (!stmts) return null;
    node.codeInlined = true;
    sites.add(siteKey(file, node));
    return sequence([node, functionFromBody(params, relocate(stmts, node), node)], node);
  }
  return null;
}

module.exports = { inlineLiteralCode, configure, sitesAttempted };
