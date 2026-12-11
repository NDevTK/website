// html-templates.js — structured HTML-template extraction
// from JS accumulator patterns (Wave 12d / D11.1).
//
// Observation: a lot of real-world code builds HTML by
// concatenating strings at runtime — `var H = '<nav>'; for
// (...) { H += '<a>'+item+'</a>'; } ...; el.innerHTML = H;`
// is the canonical shape. The value that reaches the
// innerHTML sink is not a compile-time constant, but the
// STRUCTURE of the HTML being built IS static: the engine
// can recognise the accumulator pattern and record what the
// final DOM tree will look like.
//
// This module is the engine's template-extraction pass. For
// each concrete assignment site on the trace, it walks the
// enclosing JS AST looking for one of a set of known
// accumulator patterns and returns an `HtmlTemplate` record
// describing what the assignment builds. Consumers read the
// template off the trace's innerHtmlAssignment records and
// emit code without re-parsing the source themselves.
//
// This is the knowledge half of D11.1. Emitting code from
// the template is consumer work (consumers/dom-convert.js).
//
// HtmlTemplate shape:
//
//   type HtmlTemplate =
//     | { kind: 'concrete'; html: string; nodes: HtmlNode[] }
//         -- fully static; nodes is the parsed tree.
//     | { kind: 'loop';
//         receiver: { start, end };    -- the `elem.innerHTML` LHS
//         outer: null | {               -- optional wrapper element
//           tag: string;
//           attrList: HtmlAttr[];       -- static attributes from the open literal
//         };
//         loopShape: {
//           initSrc: string;            -- verbatim init clause
//           testSrc: string;            -- verbatim test clause
//           updateSrc: string;          -- verbatim update clause
//           bodyStart: number;          -- body block start
//           bodyEnd: number;            -- body block end
//         };
//         child: {                      -- per-iteration child element
//           tag: string;
//           attrs: HtmlAttrTemplate[];
//           textExpr: { start, end } | null;  -- source range of the text expression
//         };
//         rangeStart: number;           -- source range to replace
//         rangeEnd: number;
//       }
//     | { kind: 'branch';
//         // Conditional HTML assignment:
//         //
//         //   var H; if (cond) H = '<a>'; else H = '<b>'; elem.innerHTML = H;
//         //   var H = cond ? '<a>' : '<b>'; elem.innerHTML = H;
//         //
//         // emitFromTemplate emits `receiver.replaceChildren()`
//         // followed by `if (cond) { consequent } else
//         // { alternate }` where each branch recursively
//         // emits its own HtmlTemplate.
//         receiver: { start, end };
//         testExpr: { start, end };     -- source range of the if test
//         consequent: HtmlTemplate;      -- recursive template for the if branch
//         alternate: HtmlTemplate;       -- recursive template for the else branch
//         rangeStart: number;            -- full source range to replace
//         rangeEnd: number;
//       }
//     | { kind: 'switch';
//         // Switch-built HTML assignment:
//         //
//         //   var H;
//         //   switch (x) {
//         //     case 'a': H = '<a>'; break;
//         //     case 'b': H = '<b>'; break;
//         //     default:  H = '<c>';
//         //   }
//         //   elem.innerHTML = H;
//         //
//         // Each case branch must contain a single
//         // `H = <string literal>;` assignment (optionally
//         // followed by a `break`). Fall-through between
//         // cases isn't supported yet.
//         receiver: { start, end };
//         discriminant: { start, end }; -- the switch value
//         cases: Array<{
//           testExpr: { start, end } | null;  -- null for `default`
//           template: HtmlTemplate;
//         }>;
//         rangeStart: number;
//         rangeEnd: number;
//       }
//     | { kind: 'opaque'; reason: string };
//
//   type HtmlAttrTemplate = {
//     name: string;
//     parts: Array<
//       | { kind: 'literal'; value: string }
//       | { kind: 'expr'; start: number; end: number }
//     >;
//   };
//
// `start` / `end` are absolute source positions into the JS
// source. Consumers slice the source at those positions to
// get the exact expression text to re-emit.
//
// Each file's AST is cached on ctx so the detector doesn't
// re-parse the source for every innerHtmlAssignment.

'use strict';

const { html, parse: parseModule } = require('../src/index.js');

// --- AST source resolution ---
//
// Uses the public `parse` entry point (`src/parse.js` — iterative, zero
// external dependencies, exact `start`/`end` byte offsets on every ESTree node).
function parseAst(source, filename, cache) {
  if (cache && cache.ast) return cache.ast;
  const ast = parseModule(source, filename || '<input>.js');
  if (cache) cache.ast = ast;
  return ast;
}

// findAllAssignments(jsSource, filename, astCache?) →
//   Array<{ kind, pos, endPos, line, col, file }>
//
// Walks the AST for `jsSource` and returns every
// syntactically-present innerHTML / outerHTML /
// insertAdjacentHTML / document.write / document.writeln
// site, INCLUDING ones inside:
//
//   * dead branches (`if (false) { el.innerHTML = … }`)
//   * never-called functions
//   * nested closures / class methods
//
// This is the "completeness" half of the completeness /
// precision split: DOM conversion is a source-to-source
// rewrite and must handle every syntactic sink regardless
// of the engine's reachability verdict, because the
// rewrite preserves runtime behaviour and the engine's
// reachability may disagree with what the runtime actually
// executes (refutation is sound w.r.t. a specific model;
// a real execution may take a path the model excluded).
//
// Taint-flow emission, by contrast, is reachability-gated:
// flows behind an SMT-refuted branch are dropped at Layer 5
// or by the post-pass (refuteTrace). That's the precision
// half — false positives matter.
//
// Each record's `pos` / `endPos` match the location the
// transfer function records on innerHtmlAssignments when
// the block IS walked, so the consumer can match records
// by position and merge taint / template info from the
// trace when available.
// True iff `initNode` definitely evaluates to a plain non-DOM JS object/array/primitive.
function isPlainNonDomInit(initNode) {
  if (!initNode) return false;
  if (initNode.type === 'ObjectExpression' || initNode.type === 'ArrayExpression' ||
      initNode.type === 'Literal' || initNode.type === 'TemplateLiteral' ||
      initNode.type === 'ArrowFunctionExpression' || initNode.type === 'FunctionExpression') {
    return true;
  }
  if (initNode.type === 'CallExpression' && initNode.callee &&
      initNode.callee.type === 'MemberExpression' && !initNode.callee.computed &&
      initNode.callee.object && initNode.callee.object.type === 'Identifier' &&
      initNode.callee.object.name === 'Object' &&
      initNode.callee.property && initNode.callee.property.type === 'Identifier' &&
      (initNode.callee.property.name === 'create' || initNode.callee.property.name === 'fromEntries')) {
    return true;
  }
  return false;
}

// Check whether a receiver expression is statically known to be a plain non-DOM
// object in the current lexical scope stack (used for uncalled helper functions
// that the abstract walker did not execute).
function isKnownNonDomReceiver(recvNode, scopeStack) {
  if (!recvNode) return false;
  if (isPlainNonDomInit(recvNode)) return true;
  if (recvNode.type !== 'Identifier') return false;
  const name = recvNode.name;
  for (let i = scopeStack.length - 1; i >= 0; i--) {
    if (scopeStack[i].has(name)) {
      return scopeStack[i].get(name) === 'non-dom';
    }
  }
  return false;
}

function findAllAssignments(jsSource, filename, astCache) {
  const ast = getAst(jsSource, filename, astCache);
  if (!ast) return [];
  const sites = [];
  const scopeStack = [new Map()];
  const stack = [{ node: ast, parent: null, grandparent: null }];
  while (stack.length > 0) {
    const item = stack.pop();
    if (item.kind === 'pop_scope') {
      scopeStack.pop();
      continue;
    }
    const { node, parent, grandparent } = item;
    if (!node || typeof node.type !== 'string') continue;

    if (node.type === 'VariableDeclarator' && node.id && node.id.type === 'Identifier') {
      const curScope = scopeStack[scopeStack.length - 1];
      curScope.set(node.id.name, isPlainNonDomInit(node.init) ? 'non-dom' : 'unknown');
    } else if (node.type === 'AssignmentExpression' && node.operator === '=' &&
               node.left && node.left.type === 'Identifier') {
      // Reassignment may change a previously non-DOM binding to a DOM element.
      for (let si = scopeStack.length - 1; si >= 0; si--) {
        if (scopeStack[si].has(node.left.name)) {
          if (!isPlainNonDomInit(node.right)) scopeStack[si].set(node.left.name, 'unknown');
          break;
        }
      }
    }

    const context = (parent && parent.type === 'ExpressionStatement')
      ? {
          parentType: 'ExpressionStatement',
          enclosingStmtType: grandparent ? grandparent.type : null,
          stmtStart: parent.start,
          stmtEnd: parent.end,
        }
      : {
          parentType: parent ? parent.type : null,
          enclosingStmtType: null,
          stmtStart: node.start,
          stmtEnd: node.end,
        };
    if (node.type === 'AssignmentExpression' &&
        (node.operator === '=' || node.operator === '+=')) {
      const lhs = node.left;
      if (lhs && lhs.type === 'MemberExpression' &&
          !lhs.computed && lhs.property && lhs.property.type === 'Identifier') {
        const name = lhs.property.name;
        if (name === 'innerHTML' || name === 'outerHTML') {
          if (!isKnownNonDomReceiver(lhs.object, scopeStack)) {
            sites.push(Object.assign(locOf(node, name, filename), context, {
              receiver: { start: lhs.object.start, end: lhs.object.end },
            }));
          }
        }
      }
    }
    if (node.type === 'CallExpression') {
      const callee = node.callee;
      if (callee && callee.type === 'MemberExpression' &&
          !callee.computed && callee.property &&
          callee.property.type === 'Identifier') {
        const m = callee.property.name;
        if (m === 'insertAdjacentHTML' || m === 'setHTMLUnsafe' || m === 'write' || m === 'writeln') {
          if (!isKnownNonDomReceiver(callee.object, scopeStack)) {
            sites.push(Object.assign(locOf(node, m, filename), context));
          }
        }
      }
    }

    const pushesScope = node.type === 'BlockStatement' ||
      node.type === 'FunctionDeclaration' ||
      node.type === 'FunctionExpression' ||
      node.type === 'ArrowFunctionExpression';
    if (pushesScope) {
      scopeStack.push(new Map());
      if (Array.isArray(node.params)) {
        const sc = scopeStack[scopeStack.length - 1];
        for (const p of node.params) {
          if (p && p.type === 'Identifier') sc.set(p.name, 'unknown');
        }
      }
      stack.push({ kind: 'pop_scope' });
    }
    const keys = Object.keys(node);
    for (let ki = keys.length - 1; ki >= 0; ki--) {
      const key = keys[ki];
      if (key === 'type' || key === 'start' || key === 'end' ||
          key === 'loc' || key === 'range' || key === 'parent') continue;
      const child = node[key];
      if (!child) continue;
      if (Array.isArray(child)) {
        for (let ci = child.length - 1; ci >= 0; ci--) {
          const c = child[ci];
          if (c && typeof c === 'object' && typeof c.type === 'string') {
            stack.push({ node: c, parent: node, grandparent: parent });
          }
        }
      } else if (typeof child === 'object' && typeof child.type === 'string') {
        stack.push({ node: child, parent: node, grandparent: parent });
      }
    }
  }
  return sites;
}

// walkAll(node, visitor) — iterative O(1)-stack pre-order AST walker
// covering every child node kind the template extractor cares about.
function walkAll(root, visitor) {
  if (!root || typeof root.type !== 'string') return;
  const stack = [{ node: root, parent: null, grandparent: null }];
  while (stack.length > 0) {
    const { node, parent, grandparent } = stack.pop();
    if (!node || typeof node.type !== 'string') continue;
    visitor(node, parent, grandparent);
    const keys = Object.keys(node);
    for (let ki = keys.length - 1; ki >= 0; ki--) {
      const key = keys[ki];
      if (key === 'type' || key === 'start' || key === 'end' ||
          key === 'loc' || key === 'range' || key === 'parent') continue;
      const child = node[key];
      if (!child) continue;
      if (Array.isArray(child)) {
        for (let ci = child.length - 1; ci >= 0; ci--) {
          const c = child[ci];
          if (c && typeof c === 'object' && typeof c.type === 'string') {
            stack.push({ node: c, parent: node, grandparent: parent });
          }
        }
      } else if (typeof child === 'object' && typeof child.type === 'string') {
        stack.push({ node: child, parent: node, grandparent: parent });
      }
    }
  }
}

// Iterative check whether `root` (node or array of nodes) contains any
// free identifier reference to `name` (ignoring non-computed property keys,
// object literal non-computed keys, and labels). Conservative when uncertain.
function referencesIdentifier(root, name) {
  if (!root || !name) return false;
  const stack = Array.isArray(root) ? root.slice() : [root];
  while (stack.length > 0) {
    const node = stack.pop();
    if (!node || typeof node.type !== 'string') continue;
    if (node.type === 'Identifier') {
      if (node.name === name) return true;
      continue;
    }
    if (node.type === 'MemberExpression') {
      if (node.object) stack.push(node.object);
      if (node.computed && node.property) stack.push(node.property);
      continue;
    }
    if (node.type === 'Property') {
      if (node.computed && node.key) stack.push(node.key);
      if (node.value) stack.push(node.value);
      continue;
    }
    if (node.type === 'MethodDefinition' || node.type === 'PropertyDefinition') {
      if (node.computed && node.key) stack.push(node.key);
      if (node.value) stack.push(node.value);
      continue;
    }
    if (node.type === 'LabeledStatement') {
      if (node.body) stack.push(node.body);
      continue;
    }
    if (node.type === 'BreakStatement' || node.type === 'ContinueStatement') {
      continue;
    }
    for (const key in node) {
      if (key === 'type' || key === 'start' || key === 'end' ||
          key === 'loc' || key === 'range' || key === 'parent') continue;
      const child = node[key];
      if (!child) continue;
      if (Array.isArray(child)) {
        for (let i = 0; i < child.length; i++) {
          const c = child[i];
          if (c && typeof c === 'object' && typeof c.type === 'string') stack.push(c);
        }
      } else if (typeof child === 'object' && typeof child.type === 'string') {
        stack.push(child);
      }
    }
  }
  return false;
}

function isSideEffectFreeInit(init) {
  if (!init) return true;
  if (init.type === 'Literal') return true;
  if (init.type === 'Identifier' && init.name === 'undefined') return true;
  if (init.type === 'TemplateLiteral' && init.expressions.length === 0) return true;
  return false;
}

function isPureStringLiteral(node) {
  if (!node) return null;
  if (node.type === 'Literal' && typeof node.value === 'string') return node.value;
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0) {
    return node.quasis.map(q => q.value.cooked).join('');
  }
  return null;
}

function locOf(node, kind, filename) {
  const startLoc = node.loc && node.loc.start;
  return {
    kind,
    pos: node.start,
    endPos: node.end,
    line: startLoc ? startLoc.line : 0,
    col:  startLoc ? startLoc.column + 1 : 0,
    file: filename,
  };
}

// extractTemplate(jsSource, assignStmtPos, astCache?) → HtmlTemplate | null
//
// The main entry point. `assignStmtPos` is the absolute
// source position of the innerHTML assignment statement
// (matching the `location.pos` the engine records on the
// innerHtmlAssignment record). `astCache` is an optional
// object that caches the parsed AST for the source so
// multiple calls on the same file don't reparse.
//
// Returns an HtmlTemplate describing the shape, or null
// when the assignment isn't found in the source (e.g. the
// consumer passed in a position that doesn't correspond to
// a known site). An `{ kind: 'opaque', reason }` template
// is returned for recognised-but-unmatchable shapes so the
// consumer knows the site exists but the engine can't tell
// what it builds.
function extractTemplate(jsSource, assignStmtPos, filename, astCache) {
  const ast = getAst(jsSource, filename, astCache);
  if (!ast) return null;
  // Find the block (or function body, or Program) whose
  // statement list contains the site, and the index of the
  // containing ExpressionStatement in that list. Accumulator-
  // pattern detection (loop/branch/switch) is scoped to this
  // statement list — the innermost block the site lives in —
  // so a dead-branch sink inside `if (cond) { … }` works the
  // same way a top-level sink does.
  const located = findEnclosingStmtList(ast, assignStmtPos);
  if (!located) return null;
  const stmts = located.stmts;
  const assignIdx = located.index;
  const assignStmt = stmts[assignIdx];
  if (assignStmt.type !== 'ExpressionStatement') return null;
  const expr = assignStmt.expression;
  if (!expr || expr.type !== 'AssignmentExpression') return null;
  if (expr.operator !== '=' && expr.operator !== '+=') return null;
  const lhs = expr.left;
  const rhs = expr.right;
  if (!lhs || lhs.type !== 'MemberExpression') return null;
  if (lhs.computed || !lhs.property || lhs.property.type !== 'Identifier') return null;
  const targetProp = lhs.property.name;
  if (targetProp !== 'innerHTML' && targetProp !== 'outerHTML') return null;

  // `el.outerHTML += ...` replaces `el` with its own serialized HTML plus
  // the appended string — not an in-place appendChild. Treat as opaque.
  if (expr.operator === '+=') {
    if (targetProp === 'outerHTML') {
      return { kind: 'opaque', targetProp, reason: 'outerHTML += not supported' };
    }
    return extractAppend(jsSource, stmts, assignStmt, assignIdx,
      lhs.object, rhs, '+=', targetProp);
  }

  // The RHS must be a plain Identifier referencing an
  // accumulator variable or a string concatenation / literal.
  if (rhs && rhs.type === 'Identifier') {
    const res = extractFromAccumulator(jsSource, stmts, assignIdx, rhs.name, lhs.object, targetProp);
    if (res) res.targetProp = targetProp;
    return res;
  }

  // Right-hand side is a literal string. Parse it as HTML.
  // Template literals with no expressions fold to their
  // cooked string and take the same path.
  const pureLit = isPureStringLiteral(rhs);
  if (pureLit !== null) {
    return {
      kind: 'concrete',
      targetProp,
      html: pureLit,
      nodes: html.parse(pureLit),
    };
  }

  // ConditionalExpression RHS (`el.innerHTML = c ? '<b>' + x + '</b>' : '<i>y</i>'`).
  if (rhs && rhs.type === 'ConditionalExpression') {
    const condTpl = branchTemplateFromExpr(rhs, lhs.object, targetProp);
    if (condTpl) {
      condTpl.rangeStart = assignStmt.start;
      condTpl.rangeEnd = assignStmt.end;
      condTpl.singleSite = true;
      return condTpl;
    }
  }

  // Non-literal RHS: `.map(...).join('')` / `.reduce(...)` (bare or wrapped),
  // array push-accumulator `out.join('')` (bare or wrapped), a concat chain,
  // or a template literal with ${…}.
  // Try map-loop and array-push-loop FIRST so `'<ul>' + out.join('') + '</ul>'`
  // is not misclassified as a `<ul>` containing a text node!
  if (rhs && (
      rhs.type === 'CallExpression' ||
      (rhs.type === 'BinaryExpression' && rhs.operator === '+') ||
      rhs.type === 'TemplateLiteral')) {
    const mapTpl = extractMapLoop(jsSource, assignStmt, lhs.object, rhs, '=', targetProp);
    if (mapTpl) return mapTpl;
    const arrPushTpl = extractArrayPushLoop(jsSource, stmts, assignIdx, rhs, lhs.object, targetProp);
    if (arrPushTpl) return arrPushTpl;
    if (rhs.type !== 'CallExpression') {
      const t = extractAppend(jsSource, stmts, assignStmt, assignIdx,
        lhs.object, rhs, '=', targetProp);
      if (t && t.kind !== 'opaque') return t;
    }
  }

  return { kind: 'opaque', targetProp, reason: 'unrecognised rhs shape' };
}

// extractAppend — build an `append` template for an
// innerHTML/outerHTML assignment whose RHS is a string-shaped
// expression. The `operator` argument distinguishes `=`
// (prepend replaceChildren) from `+=` (pure append); the
// consumer reads `tmpl.operator` and `tmpl.targetProp` and emits accordingly.
function extractAppend(jsSource, stmts, assignStmt, assignIdx,
                       receiverNode, rhs, operator, targetProp) {
  const prop = targetProp || 'innerHTML';
  const mapTpl = extractMapLoop(jsSource, assignStmt, receiverNode, rhs, operator, prop);
  if (mapTpl) return mapTpl;
  const pureLit = isPureStringLiteral(rhs);
  if (pureLit !== null) {
    return {
      kind: 'append',
      targetProp: prop,
      operator,
      receiver: { start: receiverNode.start, end: receiverNode.end },
      nodes: html.parse(pureLit),
      child: null,
      rangeStart: assignStmt.start,
      rangeEnd: assignStmt.end,
    };
  }
  const frags = flattenConcat(rhs);
  if (frags) {
    const parsed = parseLoopBodyFragments(frags) || parseFragmentTree(frags, true);
    if (parsed) {
      return {
        kind: 'append',
        targetProp: prop,
        operator,
        receiver: { start: receiverNode.start, end: receiverNode.end },
        nodes: null,
        child: {
          tag: parsed.childTag,
          attrs: parsed.childAttrs,
          textExpr: parsed.textExpr
            ? { start: parsed.textExpr.start, end: parsed.textExpr.end }
            : null,
          textParts: parsed.textParts || null,
          tree: parsed.tree || null,
          treeNodes: parsed.treeNodes || null,
        },
        rangeStart: assignStmt.start,
        rangeEnd: assignStmt.end,
      };
    }
  }
  return { kind: 'opaque', targetProp: prop, reason: 'append rhs not recognised' };
}

// Iterative O(1)-stack walk looking for the innermost statement list
// that contains `pos`. Returns `{ stmts, index }` where `stmts[index]`
// is the ExpressionStatement containing the site, or null.
function findEnclosingStmtList(root, pos) {
  if (!root || typeof root.type !== 'string') return null;
  let bestMatch = null;
  const stack = [{ n: root, currentStmts: Array.isArray(root.body) ? root.body : null }];
  while (stack.length > 0) {
    const { n, currentStmts } = stack.pop();
    if (!n || typeof n.type !== 'string') continue;
    if (n.start > pos || n.end <= pos) continue;

    let listHere = currentStmts;
    if ((n.type === 'Program' || n.type === 'BlockStatement' ||
         n.type === 'StaticBlock') && Array.isArray(n.body)) {
      listHere = n.body;
    } else if (n.type === 'SwitchCase' && Array.isArray(n.consequent)) {
      listHere = n.consequent;
    } else if ((n.type === 'FunctionDeclaration' ||
                n.type === 'FunctionExpression' ||
                n.type === 'ArrowFunctionExpression') &&
               n.body && n.body.type === 'BlockStatement' && Array.isArray(n.body.body)) {
      listHere = n.body.body;
    }

    if (n.type === 'ExpressionStatement') {
      if (n.start <= pos && n.end > pos) {
        const idx = currentStmts ? currentStmts.indexOf(n) : -1;
        if (idx >= 0) bestMatch = { stmts: currentStmts, index: idx };
        else bestMatch = { stmts: [n], index: 0 };
      }
    }

    const keys = Object.keys(n);
    for (let ki = keys.length - 1; ki >= 0; ki--) {
      const key = keys[ki];
      if (key === 'type' || key === 'start' || key === 'end' ||
          key === 'loc' || key === 'range' || key === 'parent') continue;
      const child = n[key];
      if (!child) continue;
      if (Array.isArray(child)) {
        for (let ci = child.length - 1; ci >= 0; ci--) {
          const c = child[ci];
          if (c && typeof c === 'object' && typeof c.type === 'string' &&
              c.start <= pos && c.end > pos) {
            stack.push({ n: c, currentStmts: listHere });
          }
        }
      } else if (typeof child === 'object' && typeof child.type === 'string' &&
                 child.start <= pos && child.end > pos) {
        stack.push({ n: child, currentStmts: listHere });
      }
    }
  }
  return bestMatch;
}

function getAst(jsSource, filename, astCache) {
  return parseAst(jsSource, filename, astCache);
}

// detectBranchAccumulator — recognise the if/else or
// conditional-expression shapes that write `varName`. Returns
// a `branch` template or null.
//
// Safety invariants:
//   * Never skip intervening statements (prevents deleting sideEffect()!).
//   * Never delete a multi-declarator VariableDeclaration (`var a = 1, H = ...`).
//   * Never delete a VariableDeclaration whose initializer may have side effects.
//   * Never rewrite when `varName` is referenced after the sink or in `receiverNode`.
function detectBranchAccumulator(jsSource, stmts, assignIdx, varName, receiverNode, targetProp) {
  if (assignIdx - 1 < 0) return null;
  if (referencesIdentifier(receiverNode, varName)) return null;
  if (referencesIdentifier(stmts.slice(assignIdx + 1), varName)) return null;

  const prev = stmts[assignIdx - 1];

  // Case 3: single-declarator ternary `var X = cond ? a : b;` immediately
  // preceding `el.innerHTML = X;`.
  if (prev && prev.type === 'VariableDeclaration' && prev.declarations.length === 1) {
    const d = prev.declarations[0];
    if (d && d.id && d.id.type === 'Identifier' && d.id.name === varName &&
        d.init && d.init.type === 'ConditionalExpression' &&
        !referencesIdentifier(d.init, varName)) {
      const tpl = branchTemplateFromExpr(d.init, receiverNode, targetProp);
      if (tpl) {
        tpl.rangeStart = prev.start;
        tpl.rangeEnd = stmts[assignIdx].end;
        return tpl;
      }
    }
  }

  // Cases 1+2: an IfStatement immediately before the assignment whose
  // branches write to X.
  if (!prev || prev.type !== 'IfStatement') return null;
  if (referencesIdentifier(prev.test, varName)) return null;
  const tpl = branchTemplateFromStmt(prev, varName, receiverNode, targetProp);
  if (!tpl) return null;

  // Look one statement further back for an optional single-declarator
  // side-effect-free `var X;` or `var X = '';` declaration.
  let rangeStart = prev.start;
  if (assignIdx - 2 >= 0) {
    const declStmt = stmts[assignIdx - 2];
    if (declStmt && declStmt.type === 'VariableDeclaration' &&
        declStmt.declarations.length === 1) {
      const d = declStmt.declarations[0];
      if (d && d.id && d.id.type === 'Identifier' && d.id.name === varName &&
          isSideEffectFreeInit(d.init)) {
        rangeStart = declStmt.start;
      }
    }
  }

  tpl.rangeStart = rangeStart;
  tpl.rangeEnd = stmts[assignIdx].end;
  return tpl;
}

// Iterative O(1)-stack builder for nested `if (...) ... else if (...) ... else ...`
// templates writing `varName`.
function branchTemplateFromStmt(rootIfStmt, varName, receiverNode, targetProp) {
  if (!rootIfStmt || rootIfStmt.type !== 'IfStatement') return null;
  const prop = targetProp || 'innerHTML';
  const rootHolder = { slot: null };
  const stack = [{ node: rootIfStmt, target: rootHolder, key: 'slot' }];

  while (stack.length > 0) {
    const { node, target, key } = stack.pop();
    if (!node) return null;
    if (node.type === 'IfStatement') {
      if (!node.test || !node.alternate) return null;
      if (referencesIdentifier(node.test, varName)) return null;
      const tpl = {
        kind: 'branch',
        targetProp: prop,
        receiver: { start: receiverNode.start, end: receiverNode.end },
        testExpr: { start: node.test.start, end: node.test.end },
        consequent: null,
        alternate: null,
        rangeStart: node.start,
        rangeEnd: node.end,
      };
      target[key] = tpl;
      stack.push({ node: node.alternate, target: tpl, key: 'alternate' });
      stack.push({ node: node.consequent, target: tpl, key: 'consequent' });
      continue;
    }
    const writeTpl = getSingleHtmlWriteTemplate(node, varName, prop);
    if (writeTpl) {
      target[key] = writeTpl;
      continue;
    }
    if (node.type === 'BlockStatement' && node.body.length >= 2) {
      const blkLoop = extractBlockLoop(node.body, varName, receiverNode);
      if (blkLoop) {
        target[key] = blkLoop;
        continue;
      }
    }
    return null;
  }
  return rootHolder.slot;
}

// extractBlockLoop — loop-in-branch detector. Preserves non-accumulator
// statements before `openIdx`, between `openIdx` and `loopIdx` (such as
// `var j = 0;`), and after `closeIdx`/`loopIdx` as explicit source ranges so
// the consumer re-emits them verbatim instead of dropping them.
function extractBlockLoop(stmts, varName, receiverNode) {
  let openIdx = -1;
  let loopIdx = -1;
  let closeIdx = -1;
  for (let i = 0; i < stmts.length; i++) {
    const s = stmts[i];
    if (s.type === 'ExpressionStatement') {
      const e = s.expression;
      if (e && e.type === 'AssignmentExpression' && e.operator === '=' &&
          e.left && e.left.type === 'Identifier' && e.left.name === varName) {
        const litVal = isPureStringLiteral(e.right);
        if (litVal !== null) {
          openIdx = i;
          break;
        }
        return null;
      }
    }
    if (referencesIdentifier(s, varName)) return null;
  }
  if (openIdx < 0) return null;

  // Find the loop after the open statement; only allow non-varName
  // VariableDeclarations between open and loop (e.g. `var j = 0;`).
  for (let i = openIdx + 1; i < stmts.length; i++) {
    const s = stmts[i];
    if (isLoopStatement(s) && s.body && s.body.type === 'BlockStatement') {
      loopIdx = i;
      break;
    }
    if (s.type === 'VariableDeclaration' && !referencesIdentifier(s, varName)) {
      continue;
    }
    return null;
  }
  if (loopIdx < 0) return null;

  // Optional close-accum `X += '</lit>';` immediately after the loop.
  if (loopIdx + 1 < stmts.length) {
    const post = stmts[loopIdx + 1];
    if (isAccumAssign(post, varName)) {
      const lit = literalOfAccumAssign(post);
      if (typeof lit === 'string' && /<\/[a-z][^>]*>/i.test(lit)) {
        closeIdx = loopIdx + 1;
      }
    }
  }

  const lastAccumIdx = closeIdx >= 0 ? closeIdx : loopIdx;
  for (let i = lastAccumIdx + 1; i < stmts.length; i++) {
    if (referencesIdentifier(stmts[i], varName)) return null;
  }

  const openStmt = stmts[openIdx];
  const loopStmt = stmts[loopIdx];
  const closeStmt = closeIdx >= 0 ? stmts[closeIdx] : null;
  const openLit = isPureStringLiteral(openStmt.expression.right);
  const closeLit = closeStmt ? literalOfAccumAssign(closeStmt) : null;

  let outer = null;
  if (openLit.length > 0) {
    const openTree = html.parse(openLit);
    let outerElem = null;
    for (const c of openTree.children) {
      if (c.type === 'element') { outerElem = c; break; }
    }
    if (outerElem == null) return null;
    if (closeLit == null) return null;
    const closeMatch = closeLit.match(/<\/([a-z][a-z0-9-]*)\s*>/i);
    if (!closeMatch || closeMatch[1].toLowerCase() !== outerElem.tag) return null;
    outer = {
      tag: outerElem.tag,
      attrList: outerElem.attrList || [],
    };
  } else if (closeLit != null && closeLit.length > 0) {
    return null;
  }

  const accumSites = [];
  if (!collectAccumAppends(loopStmt.body, varName, accumSites)) return null;
  if (accumSites.length === 0) return null;
  for (const site of accumSites) {
    if (!site.child) return null;
  }

  const beforeRange = openIdx > 0
    ? { start: stmts[0].start, end: stmts[openIdx - 1].end }
    : null;
  const betweenRange = loopIdx > openIdx + 1
    ? { start: stmts[openIdx + 1].start, end: stmts[loopIdx - 1].end }
    : null;
  const afterRange = lastAccumIdx + 1 < stmts.length
    ? { start: stmts[lastAccumIdx + 1].start, end: stmts[stmts.length - 1].end }
    : null;

  return {
    kind: 'block-loop',
    outer,
    beforeRange,
    betweenRange,
    afterRange,
    loopShape: {
      loopType: loopStmt.type,
      headerEnd: loopStmt.body.start + 1,
      bodyEnd:   loopStmt.body.end - 1,
      loopStart: loopStmt.start,
      loopEnd: loopStmt.end,
    },
    accumSites,
  };
}

// Iterative O(1)-stack builder for nested `c1 ? '<a>' : c2 ? '<b>' : '<c>'`
// ConditionalExpression chains.
function branchTemplateFromExpr(rootCondExpr, receiverNode, targetProp) {
  if (!rootCondExpr || rootCondExpr.type !== 'ConditionalExpression') return null;
  const prop = targetProp || 'innerHTML';
  const rootHolder = { slot: null };
  const stack = [{ node: rootCondExpr, target: rootHolder, key: 'slot' }];

  while (stack.length > 0) {
    const { node, target, key } = stack.pop();
    if (!node) return null;
    if (node.type === 'ConditionalExpression') {
      const tpl = {
        kind: 'branch',
        targetProp: prop,
        receiver: { start: receiverNode.start, end: receiverNode.end },
        testExpr: { start: node.test.start, end: node.test.end },
        consequent: null,
        alternate: null,
        rangeStart: node.start,
        rangeEnd: node.end,
      };
      target[key] = tpl;
      stack.push({ node: node.alternate, target: tpl, key: 'alternate' });
      stack.push({ node: node.consequent, target: tpl, key: 'consequent' });
      continue;
    }
    const lit = isPureStringLiteral(node);
    if (lit !== null) {
      target[key] = concreteTemplate(lit, prop);
      continue;
    }
    const dynChild = childTemplateFromExpr(node, prop);
    if (dynChild) {
      target[key] = dynChild;
      continue;
    }
    return null;
  }
  return rootHolder.slot;
}

// detectSwitchAccumulator — recognise the shape
//
//   var H; // or `var H = '<default>';`
//   switch (disc) {
//     case lit1: H = '<a>'; break;
//     case lit2: H = '<b>'; break;
//     default:   H = '<c>';
//   }
//   elem.innerHTML = H;
//
// Safety invariants:
//   * Non-last non-empty cases MUST end with `break;` (never silently
//     truncate fall-through assignments).
//   * Empty fall-through labels (`case 'a': case 'b': H = '...'; break;`)
//     are preserved explicitly with `fallthrough: true, template: null`.
//   * A `default:` case must exist, OR a preceding single-declarator
//     `var H = '<lit>';` provides the synthesized `default:` template.
//   * Never delete multi-declarator vars, side-effecting inits, or vars
//     referenced after the sink.
function detectSwitchAccumulator(jsSource, stmts, assignIdx, varName, receiverNode, targetProp) {
  if (assignIdx - 1 < 0) return null;
  if (referencesIdentifier(receiverNode, varName)) return null;
  if (referencesIdentifier(stmts.slice(assignIdx + 1), varName)) return null;

  const swStmt = stmts[assignIdx - 1];
  if (!swStmt || swStmt.type !== 'SwitchStatement') return null;
  if (!Array.isArray(swStmt.cases) || swStmt.cases.length === 0) return null;
  if (referencesIdentifier(swStmt.discriminant, varName)) return null;

  const prop = targetProp || 'innerHTML';
  const cases = [];
  let hasDefault = false;
  for (let ci = 0; ci < swStmt.cases.length; ci++) {
    const c = swStmt.cases[ci];
    const isLast = ci === swStmt.cases.length - 1;
    if (c.test == null) hasDefault = true;
    const stmtsInCase = c.consequent || [];
    if (stmtsInCase.length === 0) {
      // Empty fall-through label (`case 'a': case 'b': ...`): valid only if
      // not the last case (so it falls through to a following case body).
      if (isLast) return null;
      cases.push({
        testExpr: c.test ? { start: c.test.start, end: c.test.end } : null,
        template: null,
        fallthrough: true,
      });
      continue;
    }
    if (stmtsInCase.length > 2) return null;
    const writeTpl = getSingleHtmlWriteTemplate(
      { type: 'BlockStatement', body: [stmtsInCase[0]] },
      varName, prop);
    if (!writeTpl) return null;
    if (stmtsInCase.length === 2) {
      if (stmtsInCase[1].type !== 'BreakStatement' || stmtsInCase[1].label) return null;
    } else if (!isLast) {
      // Non-last case without `break` falls through in JS and overwrites H
      // in subsequent cases — reject rather than inserting a bogus `break`.
      return null;
    }
    cases.push({
      testExpr: c.test
        ? { start: c.test.start, end: c.test.end }
        : null,
      template: writeTpl,
      fallthrough: false,
    });
  }

  // Check optional single-declarator `var H;` / `var H = '<lit>';` immediately
  // preceding the switch.
  let rangeStart = swStmt.start;
  let defaultInitLit = null;
  if (assignIdx - 2 >= 0) {
    const declStmt = stmts[assignIdx - 2];
    if (declStmt && declStmt.type === 'VariableDeclaration' &&
        declStmt.declarations.length === 1) {
      const d = declStmt.declarations[0];
      if (d && d.id && d.id.type === 'Identifier' && d.id.name === varName &&
          isSideEffectFreeInit(d.init)) {
        rangeStart = declStmt.start;
        defaultInitLit = isPureStringLiteral(d.init);
      }
    }
  }

  if (!hasDefault) {
    if (defaultInitLit !== null) {
      cases.push({
        testExpr: null,
        template: concreteTemplate(defaultInitLit, prop),
        fallthrough: false,
      });
    } else {
      // Without a default case (or literal fallback), unmatched values leave
      // `varName` unchanged / `undefined`, which clearing `replaceChildren()`
      // would corrupt.
      return null;
    }
  }

  return {
    kind: 'switch',
    targetProp: prop,
    receiver: { start: receiverNode.start, end: receiverNode.end },
    discriminant: { start: swStmt.discriminant.start, end: swStmt.discriminant.end },
    cases,
    rangeStart,
    rangeEnd: stmts[assignIdx].end,
  };
}

function childTemplateFromExpr(exprNode, targetProp) {
  if (!exprNode) return null;
  const frags = flattenConcat(exprNode);
  if (!frags) return null;
  const parsed = parseLoopBodyFragments(frags);
  if (!parsed) return null;
  return {
    kind: 'child',
    targetProp: targetProp || 'innerHTML',
    exprNode,
    child: {
      tag: parsed.childTag,
      attrs: parsed.childAttrs,
      textExpr: parsed.textExpr
        ? { start: parsed.textExpr.start, end: parsed.textExpr.end }
        : null,
      textParts: parsed.textParts || null,
      tree: parsed.tree || null,
    },
  };
}

// getSingleHtmlWriteTemplate — match `{ varName = <lit | dynamic-html-concat> }`
// inside an IfStatement branch or SwitchCase.
function getSingleHtmlWriteTemplate(branchNode, varName, targetProp) {
  if (!branchNode) return null;
  let stmt = branchNode;
  if (branchNode.type === 'BlockStatement') {
    if (branchNode.body.length !== 1) return null;
    stmt = branchNode.body[0];
  }
  if (!stmt || stmt.type !== 'ExpressionStatement') return null;
  const e = stmt.expression;
  if (!e || e.type !== 'AssignmentExpression' || e.operator !== '=') return null;
  if (!e.left || e.left.type !== 'Identifier' || e.left.name !== varName) return null;
  if (referencesIdentifier(e.right, varName)) return null;
  const lit = isPureStringLiteral(e.right);
  if (lit !== null) return concreteTemplate(lit, targetProp);
  return childTemplateFromExpr(e.right, targetProp);
}

// getSingleStringWrite — look inside an IfStatement branch
// body and return the string literal assigned to `varName`,
// or null when the shape isn't `{ varName = <lit> }` or
// `varName = <lit>`.
function getSingleStringWrite(branchNode, varName) {
  if (!branchNode) return null;
  let stmt = branchNode;
  if (branchNode.type === 'BlockStatement') {
    if (branchNode.body.length !== 1) return null;
    stmt = branchNode.body[0];
  }
  if (!stmt || stmt.type !== 'ExpressionStatement') return null;
  const e = stmt.expression;
  if (!e || e.type !== 'AssignmentExpression' || e.operator !== '=') return null;
  if (!e.left || e.left.type !== 'Identifier' || e.left.name !== varName) return null;
  return isPureStringLiteral(e.right);
}

// concreteTemplate — build a `{kind: 'concrete'}` template
// for a literal HTML string. The consumer's emitFromTemplate
// walks the parsed tree to emit DOM calls.
function concreteTemplate(htmlString, targetProp) {
  return {
    kind: 'concrete',
    targetProp: targetProp || 'innerHTML',
    html: htmlString,
    nodes: html.parse(htmlString),
  };
}

// extractFromAccumulator — match one of several
// accumulator shapes preceding an innerHTML/outerHTML assignment.
function extractFromAccumulator(jsSource, stmts, assignIdx, varName, receiverNode, targetProp) {
  const prop = targetProp || 'innerHTML';
  if (referencesIdentifier(receiverNode, varName) ||
      referencesIdentifier(stmts.slice(assignIdx + 1), varName)) {
    return { kind: 'opaque', targetProp: prop, reason: 'accumulator variable used outside sink' };
  }

  // Try the branch shape first.
  const branch = detectBranchAccumulator(jsSource, stmts, assignIdx, varName, receiverNode, prop);
  if (branch) return branch;

  // Switch shape: `switch (x) { case ...: H = '...'; break; ... }`.
  const sw = detectSwitchAccumulator(jsSource, stmts, assignIdx, varName, receiverNode, prop);
  if (sw) return sw;

  let closeStmtIdx = -1;
  let loopStmtIdx = -1;
  let openStmtIdx = -1;

  // Optional close-accum statement immediately before the assignment.
  if (assignIdx - 1 >= 0) {
    const prev = stmts[assignIdx - 1];
    if (isAccumAssign(prev, varName)) {
      const lit = literalOfAccumAssign(prev);
      if (typeof lit === 'string' && /<\/[a-z][^>]*>/i.test(lit)) {
        closeStmtIdx = assignIdx - 1;
      }
    }
  }

  // The loop (or `.forEach(...)` accumulator call) MUST immediately precede `afterLoopIdx`.
  const afterLoopIdx = closeStmtIdx >= 0 ? closeStmtIdx : assignIdx;
  if (afterLoopIdx - 1 >= 0) {
    const cand = stmts[afterLoopIdx - 1];
    if (isLoopStatement(cand) && cand.body && cand.body.type === 'BlockStatement') {
      loopStmtIdx = afterLoopIdx - 1;
    } else {
      const feTpl = detectForEachAccumulator(
        jsSource, stmts, assignIdx, afterLoopIdx - 1, closeStmtIdx, varName, receiverNode, prop
      );
      if (feTpl) return feTpl;
    }
  }
  if (loopStmtIdx < 0) {
    return { kind: 'opaque', targetProp: prop, reason: 'no loop before innerHTML assignment' };
  }

  // Open-accum statement: single-declarator `var X = '<…>'` preceding the
  // loop (allowing non-`varName` bookkeeping `VariableDeclaration`s like
  // `var i = 0;` between open and loop, which are preserved via `betweenRange`).
  for (let i = loopStmtIdx - 1; i >= 0; i--) {
    const s = stmts[i];
    if (s.type === 'VariableDeclaration') {
      if (s.declarations.length === 1) {
        const d = s.declarations[0];
        if (d.id && d.id.type === 'Identifier' && d.id.name === varName &&
            isPureStringLiteral(d.init) !== null) {
          openStmtIdx = i;
          break;
        }
      }
      if (referencesIdentifier(s, varName)) break;
      // Non-matching bookkeeping var decl (e.g. `var i = 0;`) — preserve it.
      continue;
    }
    break;
  }
  if (openStmtIdx < 0) {
    return { kind: 'opaque', targetProp: prop, reason: 'no var declaration of accumulator' };
  }

  const openStmt = stmts[openStmtIdx];
  const loopStmt = stmts[loopStmtIdx];
  const closeStmt = closeStmtIdx >= 0 ? stmts[closeStmtIdx] : null;
  const openLit = isPureStringLiteral(openStmt.declarations[0].init);
  const closeLit = closeStmt ? literalOfAccumAssign(closeStmt) : null;

  // Resolve outer wrapper: shape A has `<tag>` + `</tag>`,
  // shape B has empty open literal and no close.
  let outer = null;
  if (openLit.length > 0) {
    const openTree = html.parse(openLit);
    let outerElem = null;
    for (const c of openTree.children) {
      if (c.type === 'element') { outerElem = c; break; }
    }
    if (outerElem == null) {
      return { kind: 'opaque', targetProp: prop, reason: 'open literal has no element' };
    }
    if (closeLit == null) {
      return { kind: 'opaque', targetProp: prop, reason: 'wrapper open without close' };
    }
    const closeMatch = closeLit.match(/<\/([a-z][a-z0-9-]*)\s*>/i);
    if (!closeMatch || closeMatch[1].toLowerCase() !== outerElem.tag) {
      return { kind: 'opaque', targetProp: prop, reason: 'wrapper tag mismatch' };
    }
    outer = {
      tag: outerElem.tag,
      attrList: outerElem.attrList || [],
    };
  } else {
    if (closeLit != null && closeLit.length > 0) {
      return { kind: 'opaque', targetProp: prop, reason: 'empty open with non-empty close' };
    }
  }

  const accumSites = [];
  if (!collectAccumAppends(loopStmt.body, varName, accumSites)) {
    return { kind: 'opaque', targetProp: prop, reason: 'unsupported accumulator usage in loop body' };
  }
  if (accumSites.length === 0) {
    return { kind: 'opaque', targetProp: prop, reason: 'no accum assign in loop body' };
  }
  for (const site of accumSites) {
    if (!site.child) {
      return { kind: 'opaque', targetProp: prop, reason: 'loop body append shape unrecognised' };
    }
  }

  const betweenRange = loopStmtIdx > openStmtIdx + 1
    ? { start: stmts[openStmtIdx + 1].start, end: stmts[loopStmtIdx - 1].end }
    : null;

  return {
    kind: 'loop',
    targetProp: prop,
    receiver: { start: receiverNode.start, end: receiverNode.end },
    outer,
    betweenRange,
    loopShape: {
      loopType: loopStmt.type,
      headerEnd: loopStmt.body.start + 1,   // position past the `{`
      bodyEnd:   loopStmt.body.end - 1,     // position of the closing `}`
      loopStart: loopStmt.start,
      loopEnd: loopStmt.end,
    },
    accumSites,
    rangeStart: openStmt.start,
    rangeEnd: stmts[assignIdx].end,
  };
}

// Parse an open/close outer HTML wrapper pair into `{ tag, tagRaw, attrList }`
// or `null` when both are empty. Returns `false` if malformed / mismatched.
function parseOuterWrapperPair(openLit, closeLit) {
  const o = openLit || '';
  const c = closeLit || '';
  if (o.length === 0 && c.length === 0) return null;
  if (o.length === 0 || c.length === 0) return false;
  const openTree = html.parse(o);
  let outerElem = null;
  for (const ch of openTree.children) {
    if (ch.type === 'element') { outerElem = ch; break; }
  }
  if (!outerElem) return false;
  if (openTree.children.length !== 1 || (outerElem.children && outerElem.children.length > 0)) {
    return false;
  }
  const closeMatch = c.trim().match(/^<\/([a-z][a-z0-9-]*)\s*>$/i);
  if (!closeMatch || closeMatch[1].toLowerCase() !== outerElem.tag) return false;
  return {
    tag: outerElem.tag,
    tagRaw: outerElem.tagRaw || outerElem.tag,
    attrList: outerElem.attrList || [],
  };
}

// Match `let h = '<ul>'; items.forEach(x => { h += '<li>' + x + '</li>'; }); h += '</ul>'; el.innerHTML = h;`
// and emit a standard `map-loop` template so dom-convert reuses `emitMapLoopBody`.
function detectForEachAccumulator(jsSource, stmts, assignIdx, feIdx, closeStmtIdx, varName, receiverNode, prop) {
  const feStmt = stmts[feIdx];
  if (!feStmt || feStmt.type !== 'ExpressionStatement') return null;
  const call = feStmt.expression;
  if (!call || call.type !== 'CallExpression') return null;
  const callee = call.callee;
  if (!callee || callee.type !== 'MemberExpression' || callee.computed ||
      !callee.property || callee.property.type !== 'Identifier' ||
      callee.property.name !== 'forEach') {
    return null;
  }
  if (!Array.isArray(call.arguments) || call.arguments.length < 1 || call.arguments.length > 2) {
    return null;
  }
  if (referencesIdentifier(callee.object, varName)) return null;
  if (call.arguments.length === 2 && referencesIdentifier(call.arguments[1], varName)) return null;
  const cb = call.arguments[0];
  if (!cb || (cb.type !== 'ArrowFunctionExpression' && cb.type !== 'FunctionExpression')) return null;
  if (cb.async || cb.generator) return null;
  for (const p of (cb.params || [])) {
    if (referencesIdentifier(p, varName)) return null;
  }

  let appendExpr = null;
  let prefixRange = null;
  if (cb.body && cb.body.type === 'BlockStatement') {
    const body = cb.body.body || [];
    if (body.length === 0) return null;
    const last = body[body.length - 1];
    if (!isAccumAssign(last, varName)) return null;
    for (let i = 0; i < body.length - 1; i++) {
      let bad = false;
      walkAll(body[i], (n) => {
        if (n.type === 'ReturnStatement') bad = true;
        if (n.type === 'Identifier' && n.name === varName) bad = true;
      });
      if (bad) return null;
    }
    appendExpr = last.expression.right;
    if (body.length > 1) {
      prefixRange = { start: body[0].start, end: last.start };
    }
  } else if (cb.body && cb.body.type === 'AssignmentExpression' &&
             cb.body.operator === '+=' &&
             cb.body.left && cb.body.left.type === 'Identifier' &&
             cb.body.left.name === varName) {
    appendExpr = cb.body.right;
  } else {
    return null;
  }
  if (!appendExpr || referencesIdentifier(appendExpr, varName)) return null;

  let openStmtIdx = -1;
  for (let i = feIdx - 1; i >= 0; i--) {
    const s = stmts[i];
    if (s.type === 'VariableDeclaration') {
      if (s.declarations.length === 1) {
        const d = s.declarations[0];
        if (d.id && d.id.type === 'Identifier' && d.id.name === varName &&
            isPureStringLiteral(d.init) !== null) {
          openStmtIdx = i;
          break;
        }
      }
      if (referencesIdentifier(s, varName)) break;
      continue;
    }
    break;
  }
  if (openStmtIdx < 0) return null;

  const openStmt = stmts[openStmtIdx];
  const openLit = isPureStringLiteral(openStmt.declarations[0].init);
  const closeLit = closeStmtIdx >= 0 ? literalOfAccumAssign(stmts[closeStmtIdx]) : '';
  const outer = parseOuterWrapperPair(openLit, closeLit);
  if (outer === false) return null;

  let nodes = null;
  let child = null;
  const pureApp = isPureStringLiteral(appendExpr);
  if (pureApp !== null) {
    nodes = html.parse(pureApp);
  } else {
    const frags = flattenConcat(appendExpr);
    if (!frags) return null;
    const parsed = parseLoopBodyFragments(frags);
    if (!parsed) return null;
    child = {
      tag: parsed.childTag,
      attrs: parsed.childAttrs,
      textExpr: parsed.textExpr ? { start: parsed.textExpr.start, end: parsed.textExpr.end } : null,
      textParts: parsed.textParts || null,
      tree: parsed.tree || null,
    };
  }

  const betweenRange = feIdx > openStmtIdx + 1
    ? { start: stmts[openStmtIdx + 1].start, end: stmts[feIdx - 1].end }
    : null;

  return {
    kind: 'map-loop',
    targetProp: prop,
    operator: '=',
    multiStmt: true,
    betweenRange,
    receiver: { start: receiverNode.start, end: receiverNode.end },
    outer,
    bodyExprNode: appendExpr,
    cbNode: cb,
    arrayExpr: { start: callee.object.start, end: callee.object.end },
    thisArgExpr: call.arguments.length === 2
      ? { start: call.arguments[1].start, end: call.arguments[1].end }
      : null,
    params: (cb.params || []).map(p => ({ start: p.start, end: p.end })),
    isArrow: cb.type === 'ArrowFunctionExpression',
    prefixRange,
    nodes,
    child,
    rangeStart: openStmt.start,
    rangeEnd: stmts[assignIdx].end,
  };
}

// Match `const out = []; [out.push('<tag>');] for (...) { out.push('<child>...'); } [out.push('</tag>');] el.innerHTML = ['<tag>' +] out.join('') [+ '</tag>'];`
// and emit a standard `loop` template so dom-convert reuses its loop-body rewriter.
function extractArrayPushLoop(jsSource, stmts, assignIdx, rhs, receiverNode, targetProp) {
  const prop = targetProp || 'innerHTML';
  let arrVar = null;
  let rhsOpenLit = '';
  let rhsCloseLit = '';

  const matchArrJoinEmpty = (n) => {
    if (!n || n.type !== 'CallExpression') return null;
    const c = n.callee;
    if (!c || c.type !== 'MemberExpression' || c.computed ||
        !c.object || c.object.type !== 'Identifier' ||
        !c.property || c.property.type !== 'Identifier' || c.property.name !== 'join') {
      return null;
    }
    if (!Array.isArray(n.arguments) || n.arguments.length !== 1) return null;
    if (isPureStringLiteral(n.arguments[0]) !== '') return null;
    return c.object.name;
  };

  if (rhs.type === 'CallExpression') {
    arrVar = matchArrJoinEmpty(rhs);
  } else if ((rhs.type === 'BinaryExpression' && rhs.operator === '+') ||
             rhs.type === 'TemplateLiteral') {
    const parts = flattenConcatNodes(rhs);
    if (!parts) return null;
    let exprIdx = -1;
    for (let i = 0; i < parts.length; i++) {
      if (parts[i].kind === 'expr') {
        if (exprIdx >= 0) return null;
        exprIdx = i;
      }
    }
    if (exprIdx < 0) return null;
    arrVar = matchArrJoinEmpty(parts[exprIdx].node);
    if (!arrVar) return null;
    for (let i = 0; i < exprIdx; i++) rhsOpenLit += parts[i].value;
    for (let i = exprIdx + 1; i < parts.length; i++) rhsCloseLit += parts[i].value;
  }
  if (!arrVar) return null;

  if (referencesIdentifier(receiverNode, arrVar) ||
      referencesIdentifier(stmts.slice(assignIdx + 1), arrVar)) {
    return null;
  }

  const getSinglePushArg = (stmt) => {
    if (!stmt || stmt.type !== 'ExpressionStatement') return null;
    const e = stmt.expression;
    if (!e || e.type !== 'CallExpression') return null;
    const c = e.callee;
    if (!c || c.type !== 'MemberExpression' || c.computed ||
        !c.object || c.object.type !== 'Identifier' || c.object.name !== arrVar ||
        !c.property || c.property.type !== 'Identifier' || c.property.name !== 'push') {
      return null;
    }
    if (!Array.isArray(e.arguments) || e.arguments.length !== 1) return null;
    return e.arguments[0];
  };

  let closePushIdx = -1;
  let pushCloseLit = '';
  if (assignIdx - 1 >= 0 && !rhsCloseLit) {
    const arg = getSinglePushArg(stmts[assignIdx - 1]);
    const lit = arg ? isPureStringLiteral(arg) : null;
    if (typeof lit === 'string' && /<\/[a-z][^>]*>/i.test(lit)) {
      closePushIdx = assignIdx - 1;
      pushCloseLit = lit;
    }
  }

  const afterLoopIdx = closePushIdx >= 0 ? closePushIdx : assignIdx;
  const loopStmtIdx = afterLoopIdx - 1;
  if (loopStmtIdx < 0) return null;
  const loopStmt = stmts[loopStmtIdx];
  if (!isLoopStatement(loopStmt) || !loopStmt.body || loopStmt.body.type !== 'BlockStatement') {
    return null;
  }

  // Optional `arrVar.push('<tag>')` immediately before the loop.
  let openPushIdx = -1;
  let pushOpenLit = '';
  let searchFrom = loopStmtIdx - 1;
  if (searchFrom >= 0 && !rhsOpenLit) {
    const arg = getSinglePushArg(stmts[searchFrom]);
    const lit = arg ? isPureStringLiteral(arg) : null;
    if (typeof lit === 'string' && lit.length > 0 && /<[a-z]/i.test(lit)) {
      openPushIdx = searchFrom;
      pushOpenLit = lit;
      searchFrom--;
    }
  }

  let openStmtIdx = -1;
  for (let i = searchFrom; i >= 0; i--) {
    const s = stmts[i];
    if (s.type === 'VariableDeclaration') {
      if (s.declarations.length === 1) {
        const d = s.declarations[0];
        if (d.id && d.id.type === 'Identifier' && d.id.name === arrVar &&
            d.init && d.init.type === 'ArrayExpression' &&
            Array.isArray(d.init.elements) && d.init.elements.length === 0) {
          openStmtIdx = i;
          break;
        }
      }
      if (referencesIdentifier(s, arrVar)) break;
      continue;
    }
    break;
  }
  if (openStmtIdx < 0) return null;

  const outer = parseOuterWrapperPair(rhsOpenLit || pushOpenLit, rhsCloseLit || pushCloseLit);
  if (outer === false) return null;

  const accumSites = [];
  if (!collectArrayPushAppends(loopStmt.body, arrVar, accumSites)) return null;
  if (accumSites.length === 0) return null;
  for (const site of accumSites) {
    if (!site.child) return null;
  }

  const betweenEndIdx = openPushIdx >= 0 ? openPushIdx - 1 : loopStmtIdx - 1;
  const betweenRange = betweenEndIdx >= openStmtIdx + 1
    ? { start: stmts[openStmtIdx + 1].start, end: stmts[betweenEndIdx].end }
    : null;

  return {
    kind: 'loop',
    targetProp: prop,
    receiver: { start: receiverNode.start, end: receiverNode.end },
    outer,
    betweenRange,
    loopShape: {
      loopType: loopStmt.type,
      headerEnd: loopStmt.body.start + 1,
      bodyEnd:   loopStmt.body.end - 1,
      loopStart: loopStmt.start,
      loopEnd: loopStmt.end,
    },
    accumSites,
    rangeStart: stmts[openStmtIdx].start,
    rangeEnd: stmts[assignIdx].end,
  };
}

function collectArrayPushAppends(rootNode, arrVar, out) {
  if (!rootNode) return true;
  const stack = [rootNode];
  while (stack.length > 0) {
    const node = stack.pop();
    if (!node) continue;
    if (node.type === 'BlockStatement') {
      const body = node.body || [];
      for (let i = body.length - 1; i >= 0; i--) stack.push(body[i]);
      continue;
    }
    if (node.type === 'IfStatement') {
      if (referencesIdentifier(node.test, arrVar)) return false;
      if (node.alternate) stack.push(node.alternate);
      if (node.consequent) stack.push(node.consequent);
      continue;
    }
    if (isLoopStatement(node)) {
      if (referencesIdentifier(node.init, arrVar) ||
          referencesIdentifier(node.test, arrVar) ||
          referencesIdentifier(node.update, arrVar) ||
          referencesIdentifier(node.left, arrVar) ||
          referencesIdentifier(node.right, arrVar)) {
        return false;
      }
      if (node.body) stack.push(node.body);
      continue;
    }
    if (node.type === 'ExpressionStatement' &&
        node.expression && node.expression.type === 'CallExpression') {
      const c = node.expression.callee;
      if (c && c.type === 'MemberExpression' && !c.computed &&
          c.object && c.object.type === 'Identifier' && c.object.name === arrVar &&
          c.property && c.property.type === 'Identifier' && c.property.name === 'push' &&
          Array.isArray(node.expression.arguments) && node.expression.arguments.length === 1) {
        const arg = node.expression.arguments[0];
        if (referencesIdentifier(arg, arrVar)) return false;
        const frags = flattenConcat(arg);
        const parsed = frags ? parseLoopBodyFragments(frags) : null;
        out.push({
          start: node.start,
          end: node.end,
          exprNode: arg,
          child: parsed ? {
            tag: parsed.childTag,
            attrs: parsed.childAttrs,
            textExpr: parsed.textExpr
              ? { start: parsed.textExpr.start, end: parsed.textExpr.end }
              : null,
            textParts: parsed.textParts || null,
            tree: parsed.tree || null,
          } : null,
        });
        continue;
      }
    }
    if (referencesIdentifier(node, arrVar)) return false;
  }
  return true;
}

// Iterative O(1)-stack walk collecting every `varName += <concat>` statement
// inside `rootNode`. Returns `false` if `varName` is used in an unsupported
// way (e.g. reassigned with `=`, read in a condition, or inside try/switch).
function collectAccumAppends(rootNode, varName, out) {
  if (!rootNode) return true;
  const stack = [rootNode];
  while (stack.length > 0) {
    const node = stack.pop();
    if (!node) continue;
    if (node.type === 'BlockStatement') {
      const body = node.body || [];
      for (let i = body.length - 1; i >= 0; i--) stack.push(body[i]);
      continue;
    }
    if (node.type === 'IfStatement') {
      if (referencesIdentifier(node.test, varName)) return false;
      if (node.alternate) stack.push(node.alternate);
      if (node.consequent) stack.push(node.consequent);
      continue;
    }
    if (isLoopStatement(node)) {
      if (referencesIdentifier(node.init, varName) ||
          referencesIdentifier(node.test, varName) ||
          referencesIdentifier(node.update, varName) ||
          referencesIdentifier(node.left, varName) ||
          referencesIdentifier(node.right, varName)) {
        return false;
      }
      if (node.body) stack.push(node.body);
      continue;
    }
    if (node.type === 'ExpressionStatement' && isAccumAssign(node, varName)) {
      if (referencesIdentifier(node.expression.right, varName)) return false;
      const frags = flattenConcat(node.expression.right);
      const parsed = frags ? parseLoopBodyFragments(frags) : null;
      out.push({
        start: node.start,
        end: node.end,
        exprNode: node.expression.right,
        child: parsed ? {
          tag: parsed.childTag,
          attrs: parsed.childAttrs,
          textExpr: parsed.textExpr
            ? { start: parsed.textExpr.start, end: parsed.textExpr.end }
            : null,
          textParts: parsed.textParts || null,
          tree: parsed.tree || null,
        } : null,
      });
      continue;
    }
    // Any other statement touching `varName` (e.g. `H = ""`, `console.log(H)`,
    // or appends inside switch/try) aborts accumulator rewriting safely.
    if (referencesIdentifier(node, varName)) return false;
  }
  return true;
}

// --- Helpers -----------------------------------------------------------

function isLoopStatement(s) {
  return s && (
    s.type === 'ForStatement' ||
    s.type === 'WhileStatement' ||
    s.type === 'DoWhileStatement' ||
    s.type === 'ForInStatement' ||
    s.type === 'ForOfStatement'
  );
}

function isAccumAssign(stmt, varName) {
  if (!stmt || stmt.type !== 'ExpressionStatement') return false;
  const e = stmt.expression;
  if (!e || e.type !== 'AssignmentExpression') return false;
  if (e.operator !== '+=') return false;
  if (!e.left || e.left.type !== 'Identifier' || e.left.name !== varName) return false;
  return true;
}

function literalOfAccumAssign(stmt) {
  if (!isAccumAssign(stmt, stmt.expression.left.name)) return null;
  return isPureStringLiteral(stmt.expression.right);
}

// Iterative check whether an expression is guaranteed to evaluate to a JS
// string (string Literal, TemplateLiteral, or `+` where at least one side is
// guaranteed string). Prevents splitting arithmetic `(1 + 2)` or `(a + b)`
// inside `'<p>' + (1 + 2) + '</p>'` into string concatenation `"12"`.
function isGuaranteedStringExpr(root) {
  if (!root) return false;
  const stack = [root];
  while (stack.length > 0) {
    const n = stack.pop();
    if (!n) continue;
    if (n.type === 'Literal' && typeof n.value === 'string') return true;
    if (n.type === 'TemplateLiteral') return true;
    if (n.type === 'BinaryExpression' && n.operator === '+') {
      stack.push(n.right);
      stack.push(n.left);
    }
  }
  return false;
}

// Iterative O(1)-stack flatten preserving raw AST expression nodes (used by
// `extractMapLoop` to inspect `<open> + items.map(...).join('') + <close>`).
function flattenConcatNodes(root) {
  if (!root) return null;
  const out = [];
  const stack = [root];
  while (stack.length > 0) {
    const n = stack.pop();
    if (!n) continue;
    if (n.type === 'BinaryExpression' && n.operator === '+') {
      if (isGuaranteedStringExpr(n)) {
        stack.push(n.right);
        stack.push(n.left);
        continue;
      }
      out.push({ kind: 'expr', node: n });
      continue;
    }
    if (n.type === 'Literal' && typeof n.value === 'string') {
      out.push({ kind: 'lit', value: n.value });
      continue;
    }
    if (n.type === 'TemplateLiteral') {
      const quasis = n.quasis || [];
      const exprs = n.expressions || [];
      for (let i = 0; i < quasis.length; i++) {
        const q = quasis[i];
        const cooked = q && q.value ? q.value.cooked : '';
        if (cooked !== '') out.push({ kind: 'lit', value: cooked });
        if (i < exprs.length) out.push({ kind: 'expr', node: exprs[i] });
      }
      continue;
    }
    out.push({ kind: 'expr', node: n });
  }
  return out;
}

// Match `arrayExpr.map(cb, thisArg?).join('')` where `cb` returns a static or
// single-child dynamic HTML template.
function parseMapJoinCall(callNode) {
  if (!callNode || callNode.type !== 'CallExpression') return null;
  const joinCallee = callNode.callee;
  if (!joinCallee || joinCallee.type !== 'MemberExpression' || joinCallee.computed ||
      !joinCallee.property || joinCallee.property.type !== 'Identifier' ||
      joinCallee.property.name !== 'join') {
    return null;
  }
  if (!Array.isArray(callNode.arguments) || callNode.arguments.length !== 1) return null;
  if (isPureStringLiteral(callNode.arguments[0]) !== '') return null;

  const mapCall = joinCallee.object;
  if (!mapCall || mapCall.type !== 'CallExpression') return null;
  const mapCallee = mapCall.callee;
  if (!mapCallee || mapCallee.type !== 'MemberExpression' || mapCallee.computed ||
      !mapCallee.property || mapCallee.property.type !== 'Identifier' ||
      mapCallee.property.name !== 'map') {
    return null;
  }
  if (!Array.isArray(mapCall.arguments) || mapCall.arguments.length < 1 || mapCall.arguments.length > 2) {
    return null;
  }
  const cb = mapCall.arguments[0];
  if (!cb || (cb.type !== 'ArrowFunctionExpression' && cb.type !== 'FunctionExpression')) return null;
  if (cb.async || cb.generator) return null;

  let retExpr = null;
  let prefixRange = null;
  if (cb.body && cb.body.type === 'BlockStatement') {
    const body = cb.body.body || [];
    if (body.length === 0) return null;
    const last = body[body.length - 1];
    if (!last || last.type !== 'ReturnStatement' || !last.argument) return null;
    // Reject early returns inside prefix statements (would skip DOM append unevenly).
    for (let i = 0; i < body.length - 1; i++) {
      let hasReturn = false;
      walkAll(body[i], (n) => {
        if (n.type === 'ReturnStatement') hasReturn = true;
      });
      if (hasReturn) return null;
    }
    retExpr = last.argument;
    if (body.length > 1) {
      prefixRange = { start: body[0].start, end: last.start };
    }
  } else {
    retExpr = cb.body;
  }
  if (!retExpr) return null;

  let nodes = null;
  let child = null;
  const pureRet = isPureStringLiteral(retExpr);
  if (pureRet !== null) {
    nodes = html.parse(pureRet);
  } else {
    const frags = flattenConcat(retExpr);
    if (!frags) return null;
    const parsed = parseLoopBodyFragments(frags);
    if (!parsed) return null;
    child = {
      tag: parsed.childTag,
      attrs: parsed.childAttrs,
      textExpr: parsed.textExpr ? { start: parsed.textExpr.start, end: parsed.textExpr.end } : null,
      textParts: parsed.textParts || null,
      tree: parsed.tree || null,
    };
  }

  return {
    bodyExprNode: retExpr,
    cbNode: cb,
    arrayExpr: { start: mapCallee.object.start, end: mapCallee.object.end },
    thisArgExpr: mapCall.arguments.length === 2
      ? { start: mapCall.arguments[1].start, end: mapCall.arguments[1].end }
      : null,
    params: (cb.params || []).map(p => ({ start: p.start, end: p.end })),
    isArrow: cb.type === 'ArrowFunctionExpression',
    prefixRange,
    nodes,
    child,
  };
}

// Match `arrayExpr.reduce((acc, item, ...) => acc + '<tag>...</tag>', initLit)`
// where `initLit` is a concrete string literal (`''` or an opening tag like `'<ul>'`).
function parseReduceCall(callNode) {
  if (!callNode || callNode.type !== 'CallExpression') return null;
  const callee = callNode.callee;
  if (!callee || callee.type !== 'MemberExpression' || callee.computed ||
      !callee.property || callee.property.type !== 'Identifier' ||
      callee.property.name !== 'reduce') {
    return null;
  }
  if (!Array.isArray(callNode.arguments) || callNode.arguments.length !== 2) return null;
  const cb = callNode.arguments[0];
  const initLit = isPureStringLiteral(callNode.arguments[1]);
  if (initLit === null) return null;
  if (!cb || (cb.type !== 'ArrowFunctionExpression' && cb.type !== 'FunctionExpression')) return null;
  if (cb.async || cb.generator) return null;
  if (!Array.isArray(cb.params) || cb.params.length < 2) return null;
  const accParam = cb.params[0];
  if (!accParam || accParam.type !== 'Identifier') return null;
  const accName = accParam.name;

  let retExpr = null;
  let prefixRange = null;
  if (cb.body && cb.body.type === 'BlockStatement') {
    const body = cb.body.body || [];
    if (body.length === 0) return null;
    const last = body[body.length - 1];
    if (!last || last.type !== 'ReturnStatement' || !last.argument) return null;
    for (let i = 0; i < body.length - 1; i++) {
      let bad = false;
      walkAll(body[i], (n) => {
        if (n.type === 'ReturnStatement') bad = true;
        if (n.type === 'Identifier' && n.name === accName) bad = true;
      });
      if (bad) return null;
    }
    retExpr = last.argument;
    if (body.length > 1) {
      prefixRange = { start: body[0].start, end: last.start };
    }
  } else {
    retExpr = cb.body;
  }
  if (!retExpr) return null;

  const parts = flattenConcatNodes(retExpr);
  if (!parts || parts.length < 2) return null;
  // Skip any leading empty template quasi (`${acc}<li>...</li>` starts with `lit:''`).
  let startIdx = 0;
  while (startIdx < parts.length && parts[startIdx].kind === 'lit' && parts[startIdx].value === '') {
    startIdx++;
  }
  if (startIdx >= parts.length || parts[startIdx].kind !== 'expr') return null;
  const firstExpr = parts[startIdx].node;
  if (!firstExpr || firstExpr.type !== 'Identifier' || firstExpr.name !== accName) return null;

  // Remaining fragments after `acc + ...` must NOT reference `accName`.
  const restParts = parts.slice(startIdx + 1);
  if (restParts.length === 0) return null;
  for (let i = 0; i < restParts.length; i++) {
    if (restParts[i].kind === 'expr' && referencesIdentifier(restParts[i].node, accName)) {
      return null;
    }
  }

  let nodes = null;
  let child = null;
  const allLit = restParts.every(p => p.kind === 'lit');
  if (allLit) {
    nodes = html.parse(restParts.map(p => p.value).join(''));
  } else {
    const frags = restParts.map(p => (
      p.kind === 'lit'
        ? { kind: 'lit', value: p.value }
        : { kind: 'expr', start: p.node.start, end: p.node.end }
    ));
    const parsed = parseLoopBodyFragments(frags);
    if (!parsed) return null;
    child = {
      tag: parsed.childTag,
      attrs: parsed.childAttrs,
      textExpr: parsed.textExpr ? { start: parsed.textExpr.start, end: parsed.textExpr.end } : null,
      textParts: parsed.textParts || null,
      tree: parsed.tree || null,
    };
  }

  return {
    bodyExprNode: retExpr,
    cbNode: cb,
    accName,
    arrayExpr: { start: callee.object.start, end: callee.object.end },
    thisArgExpr: null,
    params: cb.params.slice(1).map(p => ({ start: p.start, end: p.end })),
    isArrow: cb.type === 'ArrowFunctionExpression',
    prefixRange,
    nodes,
    child,
    initLit,
  };
}

function extractMapLoop(jsSource, assignStmt, receiverNode, rhs, operator, targetProp) {
  if (!rhs) return null;
  const prop = targetProp || 'innerHTML';
  let mapInfo = null;
  let outer = null;

  if (rhs.type === 'CallExpression') {
    mapInfo = parseMapJoinCall(rhs) || parseReduceCall(rhs);
    if (mapInfo && mapInfo.initLit) return null; // unclosed opening tag in bare reduce
  } else if ((rhs.type === 'BinaryExpression' && rhs.operator === '+') ||
             rhs.type === 'TemplateLiteral') {
    const parts = flattenConcatNodes(rhs);
    if (!parts) return null;
    let exprIdx = -1;
    for (let i = 0; i < parts.length; i++) {
      if (parts[i].kind === 'expr') {
        if (exprIdx >= 0) return null; // more than one dynamic slot
        exprIdx = i;
      }
    }
    if (exprIdx < 0) return null;
    mapInfo = parseMapJoinCall(parts[exprIdx].node) || parseReduceCall(parts[exprIdx].node);
    if (!mapInfo) return null;

    let openLit = '';
    for (let i = 0; i < exprIdx; i++) openLit += parts[i].value;
    if (mapInfo.initLit) openLit += mapInfo.initLit;
    let closeLit = '';
    for (let i = exprIdx + 1; i < parts.length; i++) closeLit += parts[i].value;
    if (openLit.length > 0 || closeLit.length > 0) {
      if (!openLit.length || !closeLit.length) return null;
      const openTree = html.parse(openLit);
      let outerElem = null;
      for (const c of openTree.children) {
        if (c.type === 'element') { outerElem = c; break; }
      }
      if (!outerElem) return null;
      // Ensure openLit contains only a single outer start tag with no trailing sibling text/tags.
      if (openTree.children.length !== 1 || (outerElem.children && outerElem.children.length > 0)) {
        return null;
      }
      const closeMatch = closeLit.trim().match(/^<\/([a-z][a-z0-9-]*)\s*>$/i);
      if (!closeMatch || closeMatch[1].toLowerCase() !== outerElem.tag) return null;
      outer = { tag: outerElem.tag, tagRaw: outerElem.tagRaw || outerElem.tag, attrList: outerElem.attrList || [] };
    }
  }

  if (!mapInfo) return null;
  return {
    kind: 'map-loop',
    targetProp: prop,
    operator: operator || '=',
    receiver: { start: receiverNode.start, end: receiverNode.end },
    outer,
    bodyExprNode: mapInfo.bodyExprNode,
    cbNode: mapInfo.cbNode,
    accName: mapInfo.accName || null,
    arrayExpr: mapInfo.arrayExpr,
    thisArgExpr: mapInfo.thisArgExpr,
    params: mapInfo.params,
    isArrow: mapInfo.isArrow,
    prefixRange: mapInfo.prefixRange,
    nodes: mapInfo.nodes,
    child: mapInfo.child,
    rangeStart: assignStmt.start,
    rangeEnd: assignStmt.end,
  };
}

// Iterative O(1)-stack flatten of a string `+` chain OR TemplateLiteral into
// `{ kind: 'lit' | 'expr', value?, start?, end? }` fragments.
// Only splits a `BinaryExpression('+')` when that node itself is guaranteed
// to perform string concatenation (not numeric addition like `(1 + 2)`).
function flattenConcat(root) {
  if (!root || !isGuaranteedStringExpr(root)) return null;
  const out = [];
  const stack = [root];
  while (stack.length > 0) {
    const n = stack.pop();
    if (!n) continue;
    if (n.type === 'BinaryExpression' && n.operator === '+') {
      if (isGuaranteedStringExpr(n)) {
        // Right is pushed first so left is popped and emitted first.
        stack.push(n.right);
        stack.push(n.left);
        continue;
      }
      // Pure non-string `+` (e.g. `1 + 2` or `a + b`): keep atomic!
      out.push({ kind: 'expr', start: n.start, end: n.end });
      continue;
    }
    if (n.type === 'Literal' && typeof n.value === 'string') {
      out.push({ kind: 'lit', value: n.value });
      continue;
    }
    if (n.type === 'TemplateLiteral') {
      const quasis = n.quasis || [];
      const exprs = n.expressions || [];
      for (let i = 0; i < quasis.length; i++) {
        const q = quasis[i];
        const cooked = q && q.value ? q.value.cooked : '';
        if (cooked !== '') out.push({ kind: 'lit', value: cooked });
        if (i < exprs.length) {
          const e = exprs[i];
          out.push({ kind: 'expr', start: e.start, end: e.end });
        }
      }
      continue;
    }
    out.push({ kind: 'expr', start: n.start, end: n.end });
  }
  return out;
}

// Parse all complete static attributes from `s`, plus an optional dangling
// dynamic attribute at the end (`name="prefix` or `name='prefix` or `name=`).
// Supports double-quoted, single-quoted, unquoted, and boolean attributes.
// Returns `{ attrs, dangling }` or `null` if any syntax cannot be parsed
// cleanly (never silently drops an attribute).
function parseAttrsPrefix(s, allowDangling) {
  const attrs = [];
  let dangling = null;
  const n = s.length;
  let i = 0;
  while (i < n) {
    while (i < n && (s[i] === ' ' || s[i] === '\t' || s[i] === '\n' || s[i] === '\r' || s[i] === '\f')) i++;
    if (i >= n) break;
    // Self-close slash at end of tag (only allowed if nothing follows and not dangling).
    if (s[i] === '/' && !allowDangling) {
      let j = i + 1;
      while (j < n && (s[j] === ' ' || s[j] === '\t' || s[j] === '\n' || s[j] === '\r' || s[j] === '\f')) j++;
      if (j === n) break;
      return null;
    }
    // Attribute name: starts with letter/underscore/colon, continues with name chars.
    const nameStart = i;
    while (i < n && !/[\s=/>"'`<]/.test(s[i])) i++;
    if (i === nameStart) return null;
    const name = s.slice(nameStart, i).toLowerCase();
    while (i < n && (s[i] === ' ' || s[i] === '\t' || s[i] === '\n' || s[i] === '\r' || s[i] === '\f')) i++;
    if (i >= n || s[i] !== '=') {
      // Boolean attribute (e.g. `disabled`, `selected`).
      attrs.push({
        name,
        parts: [{ kind: 'literal', value: '' }],
        boolean: true,
      });
      continue;
    }
    // Consume `=`.
    i++;
    while (i < n && (s[i] === ' ' || s[i] === '\t' || s[i] === '\n' || s[i] === '\r' || s[i] === '\f')) i++;
    if (i >= n) {
      // `attr=` right before an expression (`<a href=` + url + `>`): unquoted dynamic attr.
      if (!allowDangling) return null;
      dangling = { name, quote: null, prefix: '' };
      break;
    }
    const ch = s[i];
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i++;
      const valStart = i;
      const closeIdx = s.indexOf(quote, valStart);
      if (closeIdx < 0) {
        if (!allowDangling) return null;
        dangling = { name, quote, prefix: html.decodeEntities(s.slice(valStart), true) };
        break;
      }
      attrs.push({
        name,
        parts: [{ kind: 'literal', value: html.decodeEntities(s.slice(valStart, closeIdx), true) }],
      });
      i = closeIdx + 1;
      continue;
    }
    // Unquoted attribute value.
    const valStart = i;
    while (i < n && !/[\s>"'`<]/.test(s[i])) i++;
    if (i === valStart) return null;
    if (i === n && allowDangling) {
      dangling = { name, quote: null, prefix: html.decodeEntities(s.slice(valStart, i), true) };
      break;
    }
    attrs.push({
      name,
      parts: [{ kind: 'literal', value: html.decodeEntities(s.slice(valStart, i), true) }],
    });
  }
  return { attrs, dangling };
}

// parseLoopBodyFragments — recognise the single-element shape
// `<child attrs...>text/exprs...</child>` (or void element `<img attrs...>`)
// from a flattened concat chain.
//
// Guarantees:
//   * Never drops static or dynamic attributes (supports `"..."`, `'...'`,
//     unquoted, boolean, and multiple dynamic attributes on one element).
//   * Never drops leading/trailing text or sibling tags (returns `textParts`
//     when static text surrounds or mixes with expressions; returns `null` if
//     nested tags or trailing siblings appear after `</child>`).
function parseLoopBodyFragments(rawFrags) {
  // Coalesce adjacent literal fragments so splits like `"\""` + `">"` merge.
  const frags = [];
  for (const f of rawFrags) {
    if (f.kind === 'lit' && frags.length > 0 && frags[frags.length - 1].kind === 'lit') {
      frags[frags.length - 1] = {
        kind: 'lit',
        value: frags[frags.length - 1].value + f.value,
      };
    } else {
      frags.push(f);
    }
  }
  if (frags.length < 2) return null;
  if (frags[0].kind !== 'lit') return null;

  const openingLit = frags[0].value;
  const openTagMatch = openingLit.match(/^<([a-z][a-z0-9-]*)([\s\S]*)$/i);
  if (!openTagMatch) return null;
  const childTag = openTagMatch[1].toLowerCase();
  const afterTagName = openTagMatch[2];
  // Tag name must be followed by whitespace, `>`, `/`, or end-of-fragment.
  if (afterTagName.length > 0 && !/^[\s>/]/.test(afterTagName)) return null;

  const childAttrs = [];
  const textParts = [];
  let state = 'attrs';
  let pendingAttr = null;
  let i = 1;

  // Check if the opening tag closes (`>`) inside the first literal fragment.
  // Respect quotes while scanning for `>`.
  function findTagClose(str) {
    let q = null;
    for (let k = 0; k < str.length; k++) {
      const c = str[k];
      if (q) {
        if (c === q) q = null;
      } else if (c === '"' || c === "'") {
        q = c;
      } else if (c === '>') {
        return k;
      }
    }
    return -1;
  }

  const firstGt = findTagClose(afterTagName);
  if (firstGt >= 0) {
    const attrsStr = afterTagName.slice(0, firstGt);
    const parsedAttrs = parseAttrsPrefix(attrsStr, false);
    if (!parsedAttrs) return null;
    for (const a of parsedAttrs.attrs) childAttrs.push(a);
    state = 'children';
    const afterGt = afterTagName.slice(firstGt + 1);
    if (afterGt.length > 0) {
      if (afterGt.indexOf('<') >= 0) return parseFragmentTree(rawFrags);
      textParts.push({ kind: 'literal', value: html.decodeEntities(afterGt, false) });
    }
  } else {
    const parsedAttrs = parseAttrsPrefix(afterTagName, true);
    if (!parsedAttrs || !parsedAttrs.dangling) return null;
    for (const a of parsedAttrs.attrs) childAttrs.push(a);
    pendingAttr = {
      name: parsedAttrs.dangling.name,
      quote: parsedAttrs.dangling.quote,
      parts: parsedAttrs.dangling.prefix.length > 0
        ? [{ kind: 'literal', value: parsedAttrs.dangling.prefix }]
        : [],
    };
    childAttrs.push(pendingAttr);
  }

  const closeTagRe = new RegExp('^([^<]*)</' + childTag.replace(/-/g, '\\-') + '\\s*>$', 'i');

  while (i < frags.length) {
    const f = frags[i];
    if (state === 'attrs') {
      if (!pendingAttr) return null;
      if (f.kind === 'expr') {
        pendingAttr.parts.push({ kind: 'expr', start: f.start, end: f.end });
        i++;
        continue;
      }
      if (f.kind === 'lit') {
        let afterAttr = null;
        if (pendingAttr.quote) {
          const closeIdx = f.value.indexOf(pendingAttr.quote);
          if (closeIdx < 0) {
            // Still inside the same quoted attribute value (e.g. `a` + x + `b` + y + `"`).
            if (f.value.length > 0) {
              pendingAttr.parts.push({ kind: 'literal', value: html.decodeEntities(f.value, true) });
            }
            i++;
            continue;
          }
          if (closeIdx > 0) {
            pendingAttr.parts.push({
              kind: 'literal',
              value: html.decodeEntities(f.value.slice(0, closeIdx), true),
            });
          }
          afterAttr = f.value.slice(closeIdx + 1);
        } else {
          // Unquoted dynamic attribute terminates at first whitespace or `>`.
          let endIdx = 0;
          while (endIdx < f.value.length && !/[\s>]/.test(f.value[endIdx])) endIdx++;
          if (endIdx > 0) {
            pendingAttr.parts.push({
              kind: 'literal',
              value: html.decodeEntities(f.value.slice(0, endIdx), true),
            });
          }
          afterAttr = f.value.slice(endIdx);
          if (afterAttr.length === 0) {
            i++;
            continue;
          }
        }
        delete pendingAttr.quote;
        pendingAttr = null;

        const gtIdx = findTagClose(afterAttr);
        if (gtIdx < 0) {
          // More attributes (including another dynamic attribute) before `>`.
          const more = parseAttrsPrefix(afterAttr, true);
          if (!more || !more.dangling) return null;
          for (const a of more.attrs) childAttrs.push(a);
          pendingAttr = {
            name: more.dangling.name,
            quote: more.dangling.quote,
            parts: more.dangling.prefix.length > 0
              ? [{ kind: 'literal', value: more.dangling.prefix }]
              : [],
          };
          childAttrs.push(pendingAttr);
          i++;
          continue;
        }
        const moreAttrs = afterAttr.slice(0, gtIdx);
        const rest = afterAttr.slice(gtIdx + 1);
        const parsedMore = parseAttrsPrefix(moreAttrs, false);
        if (!parsedMore) return null;
        for (const a of parsedMore.attrs) childAttrs.push(a);
        state = 'children';
        if (rest.length > 0) {
          frags[i] = { kind: 'lit', value: rest };
          continue;
        }
        // Void element closing at end of fragment list (e.g. `<img src="` + u + `">`).
        if (i === frags.length - 1 && html.VOID_ELEMENTS.has(childTag)) {
          return finalizeChildShape(childTag, childAttrs, textParts);
        }
        i++;
        continue;
      }
      return null;
    }

    if (state === 'children') {
      if (f.kind === 'expr') {
        textParts.push({ kind: 'expr', start: f.start, end: f.end });
        i++;
        continue;
      }
      if (f.kind === 'lit') {
        const m = f.value.match(closeTagRe);
        if (m) {
          if (i !== frags.length - 1) return null;
          if (m[1].length > 0) {
            textParts.push({ kind: 'literal', value: html.decodeEntities(m[1], false) });
          }
          return finalizeChildShape(childTag, childAttrs, textParts);
        }
        // Pure static text chunk before another expression (must not contain `<`).
        if (f.value.indexOf('<') < 0 && i < frags.length - 1) {
          if (f.value.length > 0) {
            textParts.push({ kind: 'literal', value: html.decodeEntities(f.value, false) });
          }
          i++;
          continue;
        }
        // Nested HTML markup inside a single root element (e.g.
        // `<div class="card"><h3>${title}</h3><a href="${u}">${label}</a></div>`):
        // delegate to HTML5-parser-backed `parseFragmentTree`.
        return parseFragmentTree(rawFrags);
      }
      return null;
    }
    i++;
  }
  return parseFragmentTree(rawFrags);
}

// parseFragmentTree — parse an arbitrary-depth dynamic HTML template
// (single-root like `<div class="card"><h3>${t}</h3></div>`, or multi-root
// siblings like `<br>Time: ${t}s` when `allowMultiRoot` is true) using the
// real HTML5 parser with unique ASCII-letter slot sentinels.
function parseFragmentTree(rawFrags, allowMultiRoot) {
  const frags = [];
  for (const f of rawFrags) {
    if (f.kind === 'lit' && frags.length > 0 && frags[frags.length - 1].kind === 'lit') {
      frags[frags.length - 1] = { kind: 'lit', value: frags[frags.length - 1].value + f.value };
    } else {
      frags.push(f);
    }
  }
  if (frags.length < 2) return null;
  let allLits = '';
  const exprs = [];
  for (const f of frags) {
    if (f.kind === 'lit') allLits += f.value;
    else if (f.kind === 'expr') exprs.push({ start: f.start, end: f.end });
  }
  if (exprs.length === 0) return null;

  let slotPrefix = 'jsanalyzetplslot';
  while (allLits.indexOf(slotPrefix) !== -1) slotPrefix += 'x';

  let joined = '';
  let exprIdx = 0;
  for (const f of frags) {
    if (f.kind === 'lit') joined += f.value;
    else joined += slotPrefix + (exprIdx++) + 'end';
  }

  const trimmed = joined.trim();
  const parsed = html.parse(allowMultiRoot ? joined : trimmed);
  if (!parsed || !Array.isArray(parsed.children) || parsed.children.length === 0) return null;

  let rootList = null;
  if (!allowMultiRoot) {
    const openM = trimmed.match(/^<([a-z][a-z0-9-]*)([\s>/]|$)/i);
    if (!openM) return null;
    if (parsed.children.length !== 1) return null;
    const rootElem = parsed.children[0];
    if (!rootElem || rootElem.type !== 'element') return null;
    if (rootElem.tag !== openM[1].toLowerCase()) return null;
    if (!html.VOID_ELEMENTS.has(rootElem.tag)) {
      const closeRe = new RegExp('</' + rootElem.tag.replace(/-/g, '\\-') + '\\s*>$', 'i');
      if (!closeRe.test(trimmed)) return null;
    }
    rootList = [rootElem];
  } else {
    // Multi-root fragment must contain at least one element tag (avoid rewriting
    // plain text concatenations that aren't HTML templates, or broken partial tags).
    if (!parsed.children.some(c => c && c.type === 'element')) return null;
    // Verify balanced open/close tags: every non-void start token in `joined`
    // must have a matching close token (reject partial fragments like `<div>` + x).
    const toks = html.tokenize(joined);
    const openStack = [];
    for (const tk of toks) {
      if (tk.type === 'start' && !html.VOID_ELEMENTS.has(tk.tagName)) {
        openStack.push(tk.tagName);
      } else if (tk.type === 'end') {
        if (openStack.length === 0 || openStack[openStack.length - 1] !== tk.tagName) return null;
        openStack.pop();
      }
    }
    if (openStack.length !== 0) return null;
    rootList = parsed.children;
  }

  const slotRe = new RegExp(slotPrefix + '(\\d+)end', 'g');
  const seenCounts = new Array(exprs.length).fill(0);
  const RAW_TEXT_TAGS = new Set(['script', 'style', 'textarea', 'title', 'xmp', 'iframe', 'noembed', 'noframes', 'plaintext']);

  const splitParts = (str) => {
    const parts = [];
    let last = 0;
    slotRe.lastIndex = 0;
    let m;
    while ((m = slotRe.exec(str)) !== null) {
      if (m.index > last) {
        parts.push({ kind: 'literal', value: str.slice(last, m.index) });
      }
      const idx = parseInt(m[1], 10);
      if (!(idx >= 0 && idx < exprs.length)) return null;
      seenCounts[idx]++;
      parts.push({ kind: 'expr', start: exprs[idx].start, end: exprs[idx].end });
      last = m.index + m[0].length;
    }
    if (last < str.length) {
      parts.push({ kind: 'literal', value: str.slice(last) });
    }
    return parts;
  };

  // Iterative O(1)-stack conversion of HTML AST into template tree(s).
  const rootOut = [];
  const stack = [];
  for (let ri = rootList.length - 1; ri >= 0; ri--) {
    stack.push({ src: rootList[ri], target: rootOut, key: null, inRawText: false });
  }
  while (stack.length > 0) {
    const frame = stack.pop();
    const n = frame.src;
    if (!n) return null;
    if (n.type === 'text') {
      const txt = String(n.value != null ? n.value : (n.text || ''));
      if (frame.inRawText) {
        if (txt.indexOf(slotPrefix) !== -1) return null;
        frame.target.push({ type: 'text', parts: [{ kind: 'literal', value: txt }] });
        continue;
      }
      const parts = splitParts(txt);
      if (!parts) return null;
      if (parts.length > 0) {
        frame.target.push({ type: 'text', parts });
      }
      continue;
    }
    if (n.type === 'comment') {
      const cText = String(n.value != null ? n.value : (n.text || ''));
      if (cText.indexOf(slotPrefix) !== -1) return null;
      frame.target.push({ type: 'comment', text: cText });
      continue;
    }
    if (n.type === 'element') {
      if (n.tag.indexOf(slotPrefix) !== -1 ||
          (n.tagRaw && n.tagRaw.indexOf(slotPrefix) !== -1)) {
        return null;
      }
      const attrs = [];
      for (const a of n.attrList || []) {
        const aName = String(a.name || '');
        const aNameRaw = String(a.nameRaw || aName);
        if (aName.indexOf(slotPrefix) !== -1 || aNameRaw.indexOf(slotPrefix) !== -1) {
          return null;
        }
        const aVal = a.value == null ? '' : String(a.value);
        const parts = splitParts(aVal);
        if (!parts) return null;
        attrs.push({
          name: aName.toLowerCase(),
          nameRaw: aNameRaw,
          parts: parts.length > 0 ? parts : [{ kind: 'literal', value: '' }],
        });
      }
      const outElem = {
        type: 'element',
        tag: n.tag,
        tagRaw: n.tagRaw || n.tag,
        attrs,
        children: [],
      };
      if (frame.key === 'out') frame.target.out = outElem;
      else frame.target.push(outElem);

      const childRawText = frame.inRawText || RAW_TEXT_TAGS.has(n.tag);
      const kids = n.children || [];
      for (let ci = kids.length - 1; ci >= 0; ci--) {
        stack.push({ src: kids[ci], target: outElem.children, key: null, inRawText: childRawText });
      }
      continue;
    }
    return null;
  }

  for (let i = 0; i < seenCounts.length; i++) {
    if (seenCounts[i] !== 1) return null;
  }
  if (rootOut.length === 0) return null;
  if (rootOut.length === 1 && rootOut[0].type === 'element') {
    return {
      childTag: rootOut[0].tag,
      childAttrs: rootOut[0].attrs,
      textExpr: null,
      textParts: null,
      tree: rootOut[0],
    };
  }
  return {
    childTag: null,
    childAttrs: [],
    textExpr: null,
    textParts: null,
    tree: null,
    treeNodes: rootOut,
  };
}

function finalizeChildShape(childTag, childAttrs, textParts) {
  for (const a of childAttrs) {
    if ('quote' in a) delete a.quote;
  }
  // Preserve `textExpr` when there is a single pure expression child for
  // full backwards compatibility with callers inspecting `child.textExpr`,
  // and attach `textParts` whenever text content is present.
  let textExpr = null;
  if (textParts.length === 1 && textParts[0].kind === 'expr') {
    textExpr = { start: textParts[0].start, end: textParts[0].end };
  }
  return {
    childTag,
    childAttrs,
    textExpr,
    textParts: textParts.length > 0 ? textParts : null,
  };
}

// extractCallArgTemplate — extract a concrete, single-child dynamic,
// map/reduce, or preceding loop/array-push/forEach accumulator HTML template
// from argument `argIndex` of a CallExpression located at `callPos`
// (used by dom-convert for `insertAdjacentHTML`, `setHTMLUnsafe`,
// `createContextualFragment`, and `document.write`/`writeln`).
function extractCallArgTemplate(jsSource, callPos, argIndex, filename, cache) {
  const ast = parseAst(jsSource, filename, cache);
  if (!ast) return null;
  let targetCall = null;
  let callStmts = null;
  let callStmtIdx = -1;
  let declPrefixRange = null;
  const matchCallInStmt = (st) => {
    if (!st) return null;
    if (st.type === 'ExpressionStatement' && st.expression) {
      if (st.expression.type === 'CallExpression' && st.expression.start === callPos) {
        return { prefix: null };
      }
      if (st.expression.type === 'AssignmentExpression' && st.expression.operator === '=' &&
          st.expression.right && st.expression.right.type === 'CallExpression' &&
          st.expression.right.start === callPos) {
        return { prefix: { start: st.start, end: st.expression.right.start } };
      }
    }
    if (st.type === 'VariableDeclaration' && Array.isArray(st.declarations) && st.declarations.length === 1) {
      const d = st.declarations[0];
      if (d && d.init && d.init.type === 'CallExpression' && d.init.start === callPos) {
        return { prefix: { start: st.start, end: d.init.start } };
      }
    }
    return null;
  };
  const stack = [{ n: ast, stmts: null, idx: -1, prefix: null }];
  while (stack.length > 0) {
    const item = stack.pop();
    const n = item.n;
    if (!n || typeof n !== 'object') continue;
    if (n.type === 'CallExpression' && n.start === callPos) {
      targetCall = n;
      callStmts = item.stmts;
      callStmtIdx = item.idx;
      declPrefixRange = item.prefix;
      break;
    }
    if (n.start != null && n.end != null && (callPos < n.start || callPos > n.end)) {
      continue;
    }
    if ((n.type === 'Program' || n.type === 'BlockStatement') && Array.isArray(n.body)) {
      for (let i = n.body.length - 1; i >= 0; i--) {
        const st = n.body[i];
        const hit = matchCallInStmt(st);
        stack.push({
          n: st,
          stmts: hit ? n.body : null,
          idx: hit ? i : -1,
          prefix: hit ? hit.prefix : null,
        });
      }
      continue;
    }
    if (n.type === 'SwitchCase' && Array.isArray(n.consequent)) {
      for (let i = n.consequent.length - 1; i >= 0; i--) {
        const st = n.consequent[i];
        const hit = matchCallInStmt(st);
        stack.push({
          n: st,
          stmts: hit ? n.consequent : null,
          idx: hit ? i : -1,
          prefix: hit ? hit.prefix : null,
        });
      }
      continue;
    }
    for (const key in n) {
      if (key === 'loc' || key === 'range') continue;
      const v = n[key];
      if (!v || typeof v !== 'object') continue;
      if (Array.isArray(v)) {
        for (let i = v.length - 1; i >= 0; i--) {
          if (v[i] && typeof v[i] === 'object') {
            const passDecl = (n.type === 'VariableDeclaration' && key === 'declarations' && item.stmts)
              ? { stmts: item.stmts, idx: item.idx, prefix: item.prefix }
              : { stmts: null, idx: -1, prefix: null };
            stack.push({ n: v[i], stmts: passDecl.stmts, idx: passDecl.idx, prefix: passDecl.prefix });
          }
        }
      } else if (v.type) {
        const passDown = (((n.type === 'ExpressionStatement' && key === 'expression') ||
            (n.type === 'AssignmentExpression' && key === 'right') ||
            (n.type === 'VariableDeclarator' && key === 'init')) && item.stmts)
          ? { stmts: item.stmts, idx: item.idx, prefix: item.prefix }
          : { stmts: null, idx: -1, prefix: null };
        stack.push({ n: v, stmts: passDown.stmts, idx: passDown.idx, prefix: passDown.prefix });
      }
    }
  }
  if (!targetCall || !Array.isArray(targetCall.arguments)) return null;
  const argNode = targetCall.arguments[argIndex];
  if (!argNode) return null;
  const pureLit = isPureStringLiteral(argNode);
  if (pureLit !== null) {
    return { kind: 'concrete', exprNode: argNode, html: pureLit, nodes: html.parse(pureLit) };
  }
  // Preceding string/forEach loop accumulator (`let h = '...'; for/forEach ...; call(h);`).
  if (argNode.type === 'Identifier' && callStmts && callStmtIdx >= 0) {
    const recvNode = (targetCall.callee && targetCall.callee.type === 'MemberExpression')
      ? targetCall.callee.object
      : targetCall.callee;
    // Make sure other call arguments don't reference the accumulator variable either.
    let usedInOtherArg = false;
    for (let ai = 0; ai < targetCall.arguments.length; ai++) {
      if (ai !== argIndex && referencesIdentifier(targetCall.arguments[ai], argNode.name)) {
        usedInOtherArg = true;
        break;
      }
    }
    if (!usedInOtherArg) {
      const accTpl = extractFromAccumulator(
        jsSource, callStmts, callStmtIdx, argNode.name, recvNode, 'call-arg'
      );
      if (accTpl && (accTpl.kind === 'loop' || accTpl.kind === 'map-loop')) {
        if (declPrefixRange) accTpl.declPrefixRange = declPrefixRange;
        return accTpl;
      }
    }
  }
  // Try `.map(...).join('')` / `.reduce(...)` and array-push `out.join('')` FIRST.
  if (argNode.type === 'CallExpression' ||
      (argNode.type === 'BinaryExpression' && argNode.operator === '+') ||
      argNode.type === 'TemplateLiteral') {
    const mapTpl = extractMapLoop(jsSource, targetCall, targetCall, argNode, '=', 'call-arg');
    if (mapTpl) return mapTpl;
    if (callStmts && callStmtIdx >= 0) {
      const recvNode = (targetCall.callee && targetCall.callee.type === 'MemberExpression')
        ? targetCall.callee.object
        : targetCall.callee;
      const arrPushTpl = extractArrayPushLoop(
        jsSource, callStmts, callStmtIdx, argNode, recvNode, 'call-arg'
      );
      if (arrPushTpl) {
        if (declPrefixRange) arrPushTpl.declPrefixRange = declPrefixRange;
        return arrPushTpl;
      }
    }
  }
  const frags = flattenConcat(argNode);
  if (frags) {
    const parsed = parseLoopBodyFragments(frags);
    if (parsed) {
      return {
        kind: 'child',
        exprNode: argNode,
        child: {
          tag: parsed.childTag,
          attrs: parsed.childAttrs,
          textExpr: parsed.textExpr
            ? { start: parsed.textExpr.start, end: parsed.textExpr.end }
            : null,
          textParts: parsed.textParts || null,
          tree: parsed.tree || null,
        },
      };
    }
  }
  return null;
}

// findAllHtmlSinkCalls — O(1)-stack AST scan locating every
// `*.insertAdjacentHTML(...)`, `*.setHTMLUnsafe(...)`, and
// `*.createContextualFragment(...)` call expression in `jsSource` (including
// inside uncalled/exported helper functions that `trace.calls` did not execute).
function findAllHtmlSinkCalls(jsSource, filename, cache) {
  const ast = parseAst(jsSource, filename, cache);
  if (!ast) return [];
  const out = [];
  const scopeStack = [new Map()];
  const stack = [{ n: ast }];
  while (stack.length > 0) {
    const item = stack.pop();
    if (item.kind === 'pop_scope') {
      scopeStack.pop();
      continue;
    }
    const n = item.n;
    if (!n || typeof n !== 'object') continue;
    if (n.type === 'VariableDeclarator' && n.id && n.id.type === 'Identifier') {
      scopeStack[scopeStack.length - 1].set(n.id.name, isPlainNonDomInit(n.init) ? 'non-dom' : 'unknown');
    } else if (n.type === 'AssignmentExpression' && n.operator === '=' &&
               n.left && n.left.type === 'Identifier') {
      for (let si = scopeStack.length - 1; si >= 0; si--) {
        if (scopeStack[si].has(n.left.name)) {
          if (!isPlainNonDomInit(n.right)) scopeStack[si].set(n.left.name, 'unknown');
          break;
        }
      }
    }
    if (n.type === 'CallExpression' && n.callee && n.callee.type === 'MemberExpression' &&
        !n.callee.computed && n.callee.property && n.callee.property.type === 'Identifier') {
      const mName = n.callee.property.name;
      if ((mName === 'insertAdjacentHTML' || mName === 'setHTMLUnsafe' || mName === 'createContextualFragment') &&
          !isKnownNonDomReceiver(n.callee.object, scopeStack)) {
        const posLit = (mName === 'insertAdjacentHTML' && Array.isArray(n.arguments) && n.arguments.length >= 2)
          ? isPureStringLiteral(n.arguments[0])
          : null;
        out.push({
          file: filename || '<input>.js',
          methodName: mName,
          pos: n.start,
          endPos: n.end,
          posLit,
          syntax: {
            kind: 'call',
            start: n.start,
            end: n.end,
            callee: { start: n.callee.start, end: n.callee.end },
            receiver: { start: n.callee.object.start, end: n.callee.object.end },
            method: mName,
            args: Array.isArray(n.arguments)
              ? n.arguments.map(a => ({ start: a.start, end: a.end }))
              : [],
          },
        });
      }
    }
    const pushesScope = n.type === 'BlockStatement' ||
      n.type === 'FunctionDeclaration' ||
      n.type === 'FunctionExpression' ||
      n.type === 'ArrowFunctionExpression';
    if (pushesScope) {
      scopeStack.push(new Map());
      if (Array.isArray(n.params)) {
        const sc = scopeStack[scopeStack.length - 1];
        for (const p of n.params) {
          if (p && p.type === 'Identifier') sc.set(p.name, 'unknown');
        }
      }
      stack.push({ kind: 'pop_scope' });
    }
    const keys = Object.keys(n);
    for (let ki = keys.length - 1; ki >= 0; ki--) {
      const key = keys[ki];
      if (key === 'loc' || key === 'range' || key === 'type' || key === 'start' || key === 'end') continue;
      const v = n[key];
      if (!v || typeof v !== 'object') continue;
      if (Array.isArray(v)) {
        for (let i = v.length - 1; i >= 0; i--) {
          if (v[i] && typeof v[i] === 'object') stack.push({ n: v[i] });
        }
      } else if (v.type) {
        stack.push({ n: v });
      }
    }
  }
  return out;
}

// extractSyntaxSpans(jsSource, filename, astCache, wantedSpans) —
// Iterative AST lookup returning exact `{ start, end }` spans for
// `CallExpression` and `AssignmentExpression` nodes matching the requested
// `wantedSpans` (Map<number, Set<number>> mapping `pos -> Set<endPos>`).
// Consumers (dom-convert.js) read these pre-extracted AST spans off the Trace
// instead of re-parsing JS source with string scanners.
function extractSyntaxSpans(jsSource, filename, astCache, wantedSpans) {
  const bySpan = Object.create(null);
  if (!wantedSpans || wantedSpans.size === 0) return bySpan;
  const ast = getAst(jsSource, filename, astCache);
  if (!ast) return bySpan;

  const stack = [ast];
  while (stack.length > 0) {
    const node = stack.pop();
    if (!node || typeof node.type !== 'string') continue;

    if ((node.type === 'CallExpression' || node.type === 'AssignmentExpression') &&
        wantedSpans.has(node.start)) {
      const endSet = wantedSpans.get(node.start);
      let matchedEnd = null;
      if (endSet.has(node.end)) {
        matchedEnd = node.end;
      } else {
        for (const reqEnd of endSet) {
          if (reqEnd === node.end + 1 && jsSource[node.end] === ';') {
            matchedEnd = reqEnd;
            break;
          }
        }
      }
      if (matchedEnd !== null) {
        const key = node.start + ':' + matchedEnd;
        if (node.type === 'CallExpression') {
          const callee = node.callee;
          const isMember = !!(callee && callee.type === 'MemberExpression' &&
            !callee.computed && callee.property && callee.property.type === 'Identifier');
          bySpan[key] = {
            kind: 'call',
            start: node.start,
            end: node.end,
            callee: callee ? { start: callee.start, end: callee.end } : null,
            receiver: isMember ? { start: callee.object.start, end: callee.object.end } : null,
            method: isMember ? callee.property.name : null,
            args: Array.isArray(node.arguments)
              ? node.arguments.map(a => ({ start: a.start, end: a.end }))
              : [],
          };
        } else {
          const isStrLit = !!(node.right && node.right.type === 'Literal' && typeof node.right.value === 'string');
          bySpan[key] = {
            kind: 'assign',
            start: node.start,
            end: node.end,
            operator: node.operator,
            left: node.left ? { start: node.left.start, end: node.left.end } : null,
            right: node.right ? { start: node.right.start, end: node.right.end } : null,
            rightIsStringLiteral: isStrLit,
            rightStringValue: isStrLit ? node.right.value : null,
          };
        }
      }
    }

    const keys = Object.keys(node);
    for (let ki = keys.length - 1; ki >= 0; ki--) {
      const key = keys[ki];
      if (key === 'type' || key === 'start' || key === 'end' ||
          key === 'loc' || key === 'range' || key === 'parent') continue;
      const child = node[key];
      if (!child) continue;
      if (Array.isArray(child)) {
        for (let ci = child.length - 1; ci >= 0; ci--) {
          const c = child[ci];
          if (c && typeof c === 'object' && typeof c.type === 'string') stack.push(c);
        }
      } else if (typeof child === 'object' && typeof child.type === 'string') {
        stack.push(child);
      }
    }
  }
  return bySpan;
}

// findAllStyleSetAttrCalls(jsSource, filename, cache) — iterative AST walker
// locating `el.setAttribute('style', ...)` and `el.setAttributeNS(ns, 'style', ...)`
// calls across the file (including uncalled/exported helper functions) so
// dom-convert can rewrite them to CSP-safe `style.setProperty` / `style.cssText`.
function findAllStyleSetAttrCalls(jsSource, filename, cache) {
  const ast = parseAst(jsSource, filename, cache);
  if (!ast) return [];
  const out = [];
  const scopeStack = [new Map()];
  const stack = [{ n: ast }];
  while (stack.length > 0) {
    const item = stack.pop();
    if (item.kind === 'pop_scope') {
      scopeStack.pop();
      continue;
    }
    const n = item.n;
    if (!n || typeof n !== 'object') continue;
    if (n.type === 'VariableDeclarator' && n.id && n.id.type === 'Identifier') {
      scopeStack[scopeStack.length - 1].set(n.id.name, isPlainNonDomInit(n.init) ? 'non-dom' : 'unknown');
    } else if (n.type === 'AssignmentExpression' && n.operator === '=' &&
               n.left && n.left.type === 'Identifier') {
      for (let si = scopeStack.length - 1; si >= 0; si--) {
        if (scopeStack[si].has(n.left.name)) {
          if (!isPlainNonDomInit(n.right)) scopeStack[si].set(n.left.name, 'unknown');
          break;
        }
      }
    }
    if (n.type === 'CallExpression' && n.callee && n.callee.type === 'MemberExpression' &&
        !n.callee.computed && n.callee.property && n.callee.property.type === 'Identifier') {
      const mName = n.callee.property.name;
      if ((mName === 'setAttribute' || mName === 'setAttributeNS') &&
          !isKnownNonDomReceiver(n.callee.object, scopeStack)) {
        const isNS = mName === 'setAttributeNS';
        const attrIdx = isNS ? 1 : 0;
        const valIdx = isNS ? 2 : 1;
        if (Array.isArray(n.arguments) && n.arguments.length > valIdx) {
          const attrLit = isPureStringLiteral(n.arguments[attrIdx]);
          if (attrLit !== null && attrLit.toLowerCase() === 'style') {
            out.push({
              file: filename || '<input>.js',
              methodName: mName,
              pos: n.start,
              endPos: n.end,
              valIdx,
              valLit: isPureStringLiteral(n.arguments[valIdx]),
              syntax: {
                kind: 'call',
                start: n.start,
                end: n.end,
                callee: { start: n.callee.start, end: n.callee.end },
                receiver: { start: n.callee.object.start, end: n.callee.object.end },
                method: mName,
                args: n.arguments.map(a => ({ start: a.start, end: a.end })),
              },
            });
          }
        }
      }
    }
    const pushesScope = n.type === 'BlockStatement' ||
      n.type === 'FunctionDeclaration' ||
      n.type === 'FunctionExpression' ||
      n.type === 'ArrowFunctionExpression';
    if (pushesScope) {
      scopeStack.push(new Map());
      if (Array.isArray(n.params)) {
        const sc = scopeStack[scopeStack.length - 1];
        for (const p of n.params) {
          if (p && p.type === 'Identifier') sc.set(p.name, 'unknown');
        }
      }
      stack.push({ kind: 'pop_scope' });
    }
    const keys = Object.keys(n);
    for (let ki = keys.length - 1; ki >= 0; ki--) {
      const key = keys[ki];
      if (key === 'loc' || key === 'range' || key === 'type' || key === 'start' || key === 'end') continue;
      const v = n[key];
      if (!v || typeof v !== 'object') continue;
      if (Array.isArray(v)) {
        for (let i = v.length - 1; i >= 0; i--) {
          if (v[i] && typeof v[i] === 'object') stack.push({ n: v[i] });
        }
      } else if (v.type) {
        stack.push({ n: v });
      }
    }
  }
  return out;
}

// TypeDB-first helper predicates for `findAllStyleElementInjections`.
// When a call site was walked by the engine (`typeInfo.walkedCallSpans`), the
// TypeDB resolution from `trace.calls` is authoritative — aliased `Document`
// receivers (`const d = document; d.createElement(tag)`) match by type, while
// shadowed plain JS objects (`const document = { createElement() {} }`) are
// rejected. Pure syntactic matching is used ONLY as an uncalled-function fallback.
function callSpanKey(node) {
  return node ? (node.start + ':' + node.end) : '';
}

function isCreateStyleElementCall(node, typeInfo, scopeStack) {
  if (!node || node.type !== 'CallExpression') return false;
  const key = callSpanKey(node);
  if (typeInfo) {
    if (typeInfo.styleCreateSpans && typeInfo.styleCreateSpans.has(key)) return true;
    if (typeInfo.walkedCallSpans && typeInfo.walkedCallSpans.has(key)) return false;
  }
  // Uncalled-function fallback: require non-shadowed `createElement("style")` on a non-plain receiver.
  const c = node.callee;
  if (!c || c.type !== 'MemberExpression' || c.computed) return false;
  if (scopeStack && isKnownNonDomReceiver(c.object, scopeStack)) return false;
  if (!c.property || c.property.type !== 'Identifier' || c.property.name !== 'createElement') return false;
  if (!Array.isArray(node.arguments) || node.arguments.length < 1) return false;
  const tagLit = isPureStringLiteral(node.arguments[0]);
  return tagLit !== null && tagLit.toLowerCase() === 'style';
}

function isCreateTextNodeCall(node, typeInfo) {
  if (!node || node.type !== 'CallExpression') return false;
  if (!Array.isArray(node.arguments) || node.arguments.length !== 1) return false;
  const key = callSpanKey(node);
  if (typeInfo) {
    if (typeInfo.textNodeCreateSpans && typeInfo.textNodeCreateSpans.has(key)) return true;
    if (typeInfo.walkedCallSpans && typeInfo.walkedCallSpans.has(key)) return false;
  }
  const c = node.callee;
  if (!c || c.type !== 'MemberExpression' || c.computed) return false;
  if (!c.property || c.property.type !== 'Identifier' || c.property.name !== 'createTextNode') return false;
  return true;
}

function isDomAppendCall(callNode, typeInfo) {
  if (!callNode || callNode.type !== 'CallExpression') return false;
  const key = callSpanKey(callNode);
  if (typeInfo) {
    if (typeInfo.domAppendSpans && typeInfo.domAppendSpans.has(key)) return true;
    if (typeInfo.walkedCallSpans && typeInfo.walkedCallSpans.has(key)) return false;
  }
  return !!(callNode.callee && callNode.callee.type === 'MemberExpression' && !callNode.callee.computed &&
    callNode.callee.property && callNode.callee.property.type === 'Identifier' &&
    (callNode.callee.property.name === 'appendChild' || callNode.callee.property.name === 'append'));
}

// findAllStyleElementInjections(jsSource, filename, cache, typeInfo?) —
// iterative AST + TypeDB finder locating self-contained `HTMLStyleElement`
// injection blocks (`const s = doc.createElement(tag); s.textContent = ...;
// parent.appendChild(s);`) whose binding `s` is used exclusively for CSS text
// injection and DOM appending, so dom-convert can replace them with CSP-safe
// Constructable Stylesheets (`new CSSStyleSheet()` + `replaceSync` +
// `adoptedStyleSheets`).
function findAllStyleElementInjections(jsSource, filename, cache, typeInfo) {
  const ast = parseAst(jsSource, filename, cache);
  if (!ast) return [];

  // Pass 1: find candidate local declarations initialized by a TypeDB-proven
  // `HTMLStyleElement` creation (or uncalled `createElement('style')` fallback)
  // along with their enclosing scope node (function/program for `var`, block/program for `let`/`const`).
  const candidates = [];
  const fnStack = [ast];
  const blockStack = [ast];
  const scopeStack = [new Map()];
  const walkStack = [{ n: ast }];
  while (walkStack.length > 0) {
    const item = walkStack.pop();
    if (item.kind === 'pop_fn') { fnStack.pop(); continue; }
    if (item.kind === 'pop_block') { blockStack.pop(); continue; }
    if (item.kind === 'pop_scope') { scopeStack.pop(); continue; }
    const n = item.n;
    if (!n || typeof n !== 'object') continue;

    if (n.type === 'VariableDeclarator' && n.id && n.id.type === 'Identifier') {
      scopeStack[scopeStack.length - 1].set(n.id.name, isPlainNonDomInit(n.init) ? 'non-dom' : 'unknown');
    } else if (n.type === 'VariableDeclaration' && Array.isArray(n.declarations)) {
      const scopeNode = n.kind === 'var'
        ? fnStack[fnStack.length - 1]
        : blockStack[blockStack.length - 1];
      for (const d of n.declarations) {
        if (d && d.id && d.id.type === 'Identifier' && isCreateStyleElementCall(d.init, typeInfo, scopeStack)) {
          candidates.push({
            varName: d.id.name,
            declIdNode: d.id,
            createNode: d.init,
            scopeNode,
          });
        }
      }
    }

    const isFn = n.type === 'FunctionDeclaration' || n.type === 'FunctionExpression' ||
      n.type === 'ArrowFunctionExpression';
    const isBlock = n.type === 'BlockStatement';
    if (isFn) { fnStack.push(n); walkStack.push({ kind: 'pop_fn' }); }
    if (isBlock) { blockStack.push(n); walkStack.push({ kind: 'pop_block' }); }
    if (isFn || isBlock) {
      scopeStack.push(new Map());
      if (Array.isArray(n.params)) {
        const sc = scopeStack[scopeStack.length - 1];
        for (const p of n.params) {
          if (p && p.type === 'Identifier') sc.set(p.name, 'unknown');
        }
      }
      walkStack.push({ kind: 'pop_scope' });
    }

    const keys = Object.keys(n);
    for (let ki = keys.length - 1; ki >= 0; ki--) {
      const key = keys[ki];
      if (key === 'loc' || key === 'range' || key === 'type' || key === 'start' || key === 'end') continue;
      const v = n[key];
      if (!v || typeof v !== 'object') continue;
      if (Array.isArray(v)) {
        for (let i = v.length - 1; i >= 0; i--) {
          if (v[i] && typeof v[i] === 'object') walkStack.push({ n: v[i] });
        }
      } else if (v.type) {
        walkStack.push({ n: v });
      }
    }
  }

  if (candidates.length === 0) return [];

  // Pass 2: for each candidate, verify EVERY reference to `varName` inside its
  // lexical scope is either the declaration, a CSS write (`s.textContent = expr`,
  // `s.innerHTML = expr`, `s.innerText = expr`, or single `s.appendChild(doc.createTextNode(expr))`),
  // or a single-arg DOM append (`parent.appendChild(s)` / `parent.append(s)`).
  const out = [];
  for (const cand of candidates) {
    const targetName = cand.varName;
    const writes = [];
    const appends = [];
    let textNodeAppends = 0;
    let valid = true;

    const st = [{ n: cand.scopeNode, parent: null, propKey: null, gp: null, gpKey: null }];
    while (st.length > 0 && valid) {
      const { n, parent, propKey, gp, gpKey } = st.pop();
      if (!n || typeof n !== 'object') continue;

      // Skip nested functions/blocks that redeclare `targetName`.
      if (n !== cand.scopeNode && (n.type === 'FunctionDeclaration' || n.type === 'FunctionExpression' ||
          n.type === 'ArrowFunctionExpression')) {
        if (n.id && n.id.type === 'Identifier' && n.id.name === targetName) continue;
        if (Array.isArray(n.params) && n.params.some(p => p && p.type === 'Identifier' && p.name === targetName)) {
          continue;
        }
      }
      if (n !== cand.scopeNode && n.type === 'BlockStatement' && Array.isArray(n.body)) {
        let shadowed = false;
        for (const stmt of n.body) {
          if (stmt && stmt.type === 'VariableDeclaration' && stmt.kind !== 'var' && Array.isArray(stmt.declarations)) {
            if (stmt.declarations.some(d => d && d.id && d.id.type === 'Identifier' && d.id.name === targetName)) {
              shadowed = true;
              break;
            }
          }
        }
        if (shadowed) continue;
      }

      if (n.type === 'Identifier' && n.name === targetName) {
        // Ignore non-computed property keys and object literal keys (`obj.s`, `{ s: 1 }`).
        if (parent && parent.type === 'MemberExpression' && propKey === 'property' && !parent.computed) {
          continue;
        }
        if (parent && parent.type === 'Property' && propKey === 'key' && !parent.computed) {
          continue;
        }
        if (n === cand.declIdNode) {
          continue;
        }
        // Allowed use 1: `s.textContent = expr` / `s.innerHTML = expr` / `s.innerText = expr`
        if (parent && parent.type === 'MemberExpression' && propKey === 'object' && !parent.computed &&
            parent.property && parent.property.type === 'Identifier') {
          const pName = parent.property.name;
          if ((pName === 'textContent' || pName === 'innerHTML' || pName === 'innerText') &&
              gp && gp.type === 'AssignmentExpression' && gp.operator === '=' && gpKey === 'left') {
            writes.push({
              kind: pName,
              start: gp.start,
              end: gp.end,
              exprStart: gp.right.start,
              exprEnd: gp.right.end,
            });
            continue;
          }
          if (pName === 'appendChild' && gp && gp.type === 'CallExpression' && gpKey === 'callee' &&
              Array.isArray(gp.arguments) && gp.arguments.length === 1 &&
              isCreateTextNodeCall(gp.arguments[0], typeInfo)) {
            textNodeAppends++;
            writes.push({
              kind: 'appendChildText',
              start: gp.start,
              end: gp.end,
              exprStart: gp.arguments[0].arguments[0].start,
              exprEnd: gp.arguments[0].arguments[0].end,
            });
            continue;
          }
        }
        // Allowed use 2: `parent.appendChild(s)` or `parent.append(s)` (TypeDB-verified when walked)
        if (parent && parent.type === 'CallExpression' && propKey === 'arguments' &&
            Array.isArray(parent.arguments) && parent.arguments.length === 1 &&
            parent.arguments[0] === n &&
            isDomAppendCall(parent, typeInfo)) {
          appends.push({
            start: parent.start,
            end: parent.end,
            parentStart: parent.callee.object.start,
            parentEnd: parent.callee.object.end,
          });
          continue;
        }
        valid = false;
        break;
      }

      const keys = Object.keys(n);
      for (let ki = keys.length - 1; ki >= 0; ki--) {
        const key = keys[ki];
        if (key === 'loc' || key === 'range' || key === 'type' || key === 'start' || key === 'end') continue;
        const v = n[key];
        if (!v || typeof v !== 'object') continue;
        if (Array.isArray(v)) {
          for (let i = v.length - 1; i >= 0; i--) {
            if (v[i] && typeof v[i] === 'object') {
              st.push({ n: v[i], parent: n, propKey: key, gp: parent, gpKey: propKey });
            }
          }
        } else if (v.type) {
          st.push({ n: v, parent: n, propKey: key, gp: parent, gpKey: propKey });
        }
      }
    }

    if (valid && writes.length > 0 && appends.length > 0 && textNodeAppends <= 1) {
      out.push({
        varName: targetName,
        createSpan: { start: cand.createNode.start, end: cand.createNode.end },
        writes,
        appends,
      });
    }
  }

  return out;
}

// --- Lexical scope analysis ------------------------------------------------
//
// analyzeScopes(ast) resolves every identifier reference of a file to its
// declaration using only the public `parse` AST. dom-convert uses it to
//   * pick temporaries that cannot collide with any name in the file,
//   * fold single-assignment constants into HTML templates,
//   * resolve calls to local helper functions that return HTML,
//   * find the free identifiers of an inline event handler body.
//
// Binding: { name, kind, scope, declCount, writes, refs, declarator, initNode,
//            fnNode, loopStmt, paramOf, paramIndex, dynamic }
//   kind: 'var' | 'let' | 'const' | 'function' | 'class' | 'param' | 'catch' |
//         'import' | 'fn-name'
//   writes: assignments other than the declarator's own initialiser.
//   dynamic: true when the binding may be touched through `with` or a direct
//            `eval`, so nothing about its value can be assumed.

const AST_SKIP_KEYS = new Set(['type', 'start', 'end', 'loc', 'range', 'parent']);

function isAstNode(v) {
  return !!v && typeof v === 'object' && typeof v.type === 'string';
}

// traverse(root, enter, leave?) — iterative pre/post-order walk. `enter` may
// return false to skip a node's children.
function traverse(root, enter, leave) {
  if (!isAstNode(root)) return;
  const stack = [{ node: root, parent: null, key: null, index: -1, phase: 0 }];
  while (stack.length > 0) {
    const fr = stack.pop();
    if (fr.phase === 1) {
      if (leave) leave(fr.node, fr.parent, fr.key, fr.index);
      continue;
    }
    const node = fr.node;
    const descend = enter(node, fr.parent, fr.key, fr.index);
    if (leave) stack.push({ node, parent: fr.parent, key: fr.key, index: fr.index, phase: 1 });
    if (descend === false) continue;
    const keys = Object.keys(node);
    for (let ki = keys.length - 1; ki >= 0; ki--) {
      const key = keys[ki];
      if (AST_SKIP_KEYS.has(key)) continue;
      const child = node[key];
      if (!child || typeof child !== 'object') continue;
      if (Array.isArray(child)) {
        for (let ci = child.length - 1; ci >= 0; ci--) {
          if (isAstNode(child[ci])) stack.push({ node: child[ci], parent: node, key, index: ci, phase: 0 });
        }
      } else if (isAstNode(child)) {
        stack.push({ node: child, parent: node, key, index: -1, phase: 0 });
      }
    }
  }
}

function isFunctionNode(n) {
  return !!n && (n.type === 'FunctionDeclaration' || n.type === 'FunctionExpression' ||
    n.type === 'ArrowFunctionExpression');
}

function collectPatternIdentifiers(pattern, out) {
  const stack = [pattern];
  while (stack.length > 0) {
    const p = stack.pop();
    if (!p) continue;
    if (p.type === 'Identifier') out.push(p);
    else if (p.type === 'ArrayPattern') { for (const e of p.elements || []) stack.push(e); }
    else if (p.type === 'ObjectPattern') { for (const pr of p.properties || []) stack.push(pr); }
    else if (p.type === 'Property') stack.push(p.value);
    else if (p.type === 'RestElement') stack.push(p.argument);
    else if (p.type === 'AssignmentPattern') stack.push(p.left);
  }
  return out;
}

function hasUseStrictDirective(body) {
  for (const st of body || []) {
    if (st.type !== 'ExpressionStatement' || !st.expression ||
        st.expression.type !== 'Literal' || typeof st.expression.value !== 'string') return false;
    if (st.expression.value === 'use strict') return true;
  }
  return false;
}

function analyzeScopes(ast) {
  const parents = new Map();
  const scopeOfNode = new Map();
  const resolved = new Map();
  const declIds = new Set();
  const allNames = new Set();
  const unresolved = new Map();
  const bindings = [];
  let hasDirectEval = false;
  let hasWith = false;

  function mkScope(parent, type, node) {
    const s = { parent, type, node, vars: new Map(), strict: false };
    if (node) scopeOfNode.set(node, s);
    return s;
  }
  function declare(scope, idNode, kind, extra) {
    declIds.add(idNode);
    let b = scope.vars.get(idNode.name);
    if (!b) {
      b = {
        name: idNode.name, kind, scope, declCount: 0, writes: 0, refs: [],
        declarator: null, initNode: null, fnNode: null, loopStmt: null,
        paramOf: null, paramIndex: -1, dynamic: false, idNode,
      };
      scope.vars.set(idNode.name, b);
      bindings.push(b);
    } else if (kind !== 'var' || b.kind !== 'var') {
      // `var x; function x(){}` and other redeclarations: not a constant.
      b.dynamic = b.dynamic || (b.kind !== kind);
    }
    b.declCount++;
    if (extra) Object.assign(b, extra);
    return b;
  }
  function functionScopeOf(scope) {
    let s = scope;
    while (s.type !== 'function' && s.parent) s = s.parent;
    return s;
  }

  // Pass 1: scopes + declarations (so hoisted names resolve), parent links.
  const root = mkScope(null, 'function', ast);
  root.strict = ast.sourceType === 'module' || hasUseStrictDirective(ast.body);
  let stack = [root];
  traverse(ast, (node, parent, key, index) => {
    parents.set(node, { parent, key, index });
    if (node.type === 'Identifier') allNames.add(node.name);
    else if (node.type === 'PrivateIdentifier' && node.name) allNames.add(node.name);
    const cur = stack[stack.length - 1];
    if (node.type === 'WithStatement') hasWith = true;
    if (node.type === 'CallExpression' && node.callee && node.callee.type === 'Identifier' &&
        node.callee.name === 'eval') hasDirectEval = true;

    if (isFunctionNode(node)) {
      if (node.type === 'FunctionDeclaration' && node.id) {
        declare(cur, node.id, 'function', { fnNode: node });
      }
      const fs = mkScope(cur, 'function', node);
      fs.strict = cur.strict || (node.body && node.body.type === 'BlockStatement' &&
        hasUseStrictDirective(node.body.body));
      if (node.type === 'FunctionExpression' && node.id) {
        declare(fs, node.id, 'fn-name', { fnNode: node });
      }
      (node.params || []).forEach((p, pi) => {
        const simple = p.type === 'Identifier' ? p
          : (p.type === 'AssignmentPattern' && p.left && p.left.type === 'Identifier' ? p.left : null);
        for (const id of collectPatternIdentifiers(p, [])) {
          declare(fs, id, 'param', {
            paramOf: node,
            paramIndex: (id === simple && p.type === 'Identifier') ? pi : -1,
          });
        }
      });
      stack.push(fs);
      return;
    }
    if (node.type === 'ClassDeclaration' && node.id) declare(cur, node.id, 'class');
    if (node.type === 'ClassDeclaration' || node.type === 'ClassExpression') {
      const cs = mkScope(cur, 'block', node);
      cs.strict = true;
      if (node.type === 'ClassExpression' && node.id) declare(cs, node.id, 'class');
      stack.push(cs);
      return;
    }
    if (node.type === 'StaticBlock') {
      stack.push(mkScope(cur, 'function', node));
      return;
    }
    if (node.type === 'BlockStatement') {
      // A function body block shares the function's scope.
      if (parent && isFunctionNode(parent) && key === 'body') return;
      stack.push(mkScope(cur, 'block', node));
      return;
    }
    if (node.type === 'ForStatement' || node.type === 'ForInStatement' ||
        node.type === 'ForOfStatement' || node.type === 'SwitchStatement') {
      stack.push(mkScope(cur, 'block', node));
      return;
    }
    if (node.type === 'CatchClause') {
      const cs = mkScope(cur, 'block', node);
      if (node.param) {
        for (const id of collectPatternIdentifiers(node.param, [])) declare(cs, id, 'catch');
      }
      stack.push(cs);
      return;
    }
    if (node.type === 'VariableDeclaration') {
      const target = node.kind === 'var' ? functionScopeOf(cur) : cur;
      const loopStmt = (parent && (parent.type === 'ForInStatement' || parent.type === 'ForOfStatement') &&
        key === 'left') ? parent : null;
      for (const d of node.declarations || []) {
        const ids = collectPatternIdentifiers(d.id, []);
        for (const id of ids) {
          const simple = d.id === id;
          const b = declare(target, id, node.kind || 'var');
          if (simple && b.declCount === 1) {
            b.declarator = d;
            b.initNode = d.init || null;
            b.loopStmt = loopStmt;
            if (isFunctionNode(d.init)) b.fnNode = d.init;
          } else {
            // Destructured or redeclared: value not statically tracked.
            b.declarator = null;
            b.initNode = null;
            b.fnNode = null;
            if (!simple) b.dynamic = true;
            if (b.declCount > 1 && d.init) b.writes++;
          }
        }
      }
      return;
    }
    if (node.type === 'ImportDeclaration') {
      for (const sp of node.specifiers || []) {
        if (sp.local && sp.local.type === 'Identifier') declare(root, sp.local, 'import');
      }
    }
  }, (node, parent, key) => {
    if (scopeOfNode.has(node) && node !== ast) stack.pop();
  });

  function lookup(scope, name) {
    for (let s = scope; s; s = s.parent) {
      const b = s.vars.get(name);
      if (b) return b;
    }
    return null;
  }

  function isWriteTarget(node) {
    // Climb through destructuring shapes to the assignment that owns them.
    let cur = node;
    for (;;) {
      const link = parents.get(cur);
      if (!link || !link.parent) return null;
      const p = link.parent;
      if (p.type === 'AssignmentExpression' && link.key === 'left') {
        return { compound: p.operator !== '=' && cur === node, node: p };
      }
      if (p.type === 'UpdateExpression') return { compound: true, node: p };
      if ((p.type === 'ForInStatement' || p.type === 'ForOfStatement') && link.key === 'left') {
        return { compound: false, node: p };
      }
      // The parser keeps assignment targets as expression nodes
      // (`[a, b] = …` has an ArrayExpression on the left), so climb through
      // both the pattern and the expression spellings.
      if (p.type === 'ArrayPattern' || p.type === 'ObjectPattern' || p.type === 'RestElement' ||
          p.type === 'ArrayExpression' || p.type === 'ObjectExpression' || p.type === 'SpreadElement' ||
          (p.type === 'AssignmentPattern' && link.key === 'left') ||
          (p.type === 'Property' && link.key === 'value')) {
        cur = p;
        continue;
      }
      return null;
    }
  }

  // Pass 2: resolve references.
  stack = [root];
  let withDepth = 0;
  traverse(ast, (node, parent, key) => {
    if (scopeOfNode.has(node) && node !== ast) stack.push(scopeOfNode.get(node));
    if (node.type === 'WithStatement') withDepth++;
    if (node.type !== 'Identifier' || declIds.has(node)) return;
    if (parent) {
      const pt = parent.type;
      if (pt === 'MemberExpression' && key === 'property' && !parent.computed) return;
      if ((pt === 'Property' || pt === 'MethodDefinition' || pt === 'PropertyDefinition') &&
          key === 'key' && !parent.computed) {
        // Shorthand `{ x }` may share one node for key and value.
        if (!(pt === 'Property' && parent.shorthand && parent.value === node)) return;
      }
      if ((pt === 'LabeledStatement' && key === 'label') ||
          pt === 'BreakStatement' || pt === 'ContinueStatement') return;
      if (pt === 'ImportSpecifier' || pt === 'ImportDefaultSpecifier' ||
          pt === 'ImportNamespaceSpecifier' || pt === 'MetaProperty') return;
      if (pt === 'ExportSpecifier' && key === 'exported') return;
      if (isFunctionNode(parent) && key === 'id') return;
      if ((pt === 'ClassDeclaration' || pt === 'ClassExpression') && key === 'id') return;
    }
    // A function declaration's own name is declared in the enclosing scope;
    // references inside resolve normally through the scope chain.
    const scope = stack[stack.length - 1];
    const b = lookup(scope, node.name);
    const w = isWriteTarget(node);
    const ref = { node, parent, key, write: !!w, read: !w || w.compound, scope };
    if (!b) {
      resolved.set(node, null);
      let list = unresolved.get(node.name);
      if (!list) { list = []; unresolved.set(node.name, list); }
      list.push(ref);
      return;
    }
    resolved.set(node, b);
    b.refs.push(ref);
    if (w) b.writes++;
    if (withDepth > 0) b.dynamic = true;
  }, (node) => {
    if (node.type === 'WithStatement') withDepth--;
    if (scopeOfNode.has(node) && node !== ast) stack.pop();
  });

  if (hasDirectEval) {
    for (const b of bindings) b.dynamic = true;
  }

  function parentOf(node) {
    const l = parents.get(node);
    return l ? l.parent : null;
  }
  function enclosingFunction(node) {
    for (let p = parentOf(node); p; p = parentOf(p)) {
      if (isFunctionNode(p) || p.type === 'StaticBlock') return p;
    }
    return null;
  }
  function scopeAt(node) {
    for (let p = node; p; p = parentOf(p)) {
      const s = scopeOfNode.get(p);
      if (s) return s;
    }
    return root;
  }

  return {
    ast,
    allNames,
    bindings,
    unresolved,
    hasWith,
    hasDirectEval,
    rootScope: root,
    resolve: (idNode) => (resolved.has(idNode) ? resolved.get(idNode) : undefined),
    isResolved: (idNode) => resolved.has(idNode),
    lookupFrom: (node, name) => lookup(scopeAt(node), name),
    link: (node) => parents.get(node) || null,
    parentOf,
    enclosingFunction,
    scopeAt,
    isStrictAt: (node) => scopeAt(node).strict,
  };
}

// True when the binding holds one value for its whole lifetime.
function isSingleAssignment(b) {
  if (!b || b.dynamic) return false;
  if (b.kind === 'const') return b.declCount === 1 && !b.loopStmt;
  if (b.kind === 'var' || b.kind === 'let') {
    return b.declCount === 1 && b.writes === 0 && !!b.declarator && !b.loopStmt;
  }
  if (b.kind === 'function') return b.declCount === 1 && b.writes === 0;
  return false;
}

// usesFunctionContext(node) — which function-bound constructs an expression
// uses, ignoring ones that belong to a nested non-arrow function.
function usesFunctionContext(root) {
  const out = { this: false, arguments: false, super: false, newTarget: false, await: false, yield: false };
  traverse(root, (node, parent, key) => {
    if (node !== root && (node.type === 'FunctionDeclaration' || node.type === 'FunctionExpression' ||
        node.type === 'StaticBlock')) return false;
    if (node !== root && node.type === 'ArrowFunctionExpression') {
      // `await`/`yield` do not cross into an arrow; this/arguments/super do.
      const inner = usesFunctionContext(node.body);
      out.this = out.this || inner.this;
      out.arguments = out.arguments || inner.arguments;
      out.super = out.super || inner.super;
      out.newTarget = out.newTarget || inner.newTarget;
      return false;
    }
    if (node.type === 'ThisExpression') out.this = true;
    else if (node.type === 'Super') out.super = true;
    else if (node.type === 'MetaProperty') out.newTarget = true;
    else if (node.type === 'AwaitExpression') out.await = true;
    else if (node.type === 'YieldExpression') out.yield = true;
    else if (node.type === 'ForOfStatement' && node.await) out.await = true;
    else if (node.type === 'Identifier' && node.name === 'arguments' &&
        !(parent && parent.type === 'MemberExpression' && key === 'property' && !parent.computed)) {
      out.arguments = true;
    }
  });
  return out;
}

const IMPURE_NODE_TYPES = new Set([
  'CallExpression', 'NewExpression', 'AssignmentExpression', 'UpdateExpression',
  'AwaitExpression', 'YieldExpression', 'TaggedTemplateExpression', 'ImportExpression',
]);

// isPureExpr(node) — evaluating the expression has no observable side effect
// (property getters are assumed to be pure). Function literals are pure to
// create, whatever their bodies do.
function isPureExpr(root) {
  if (!root) return true;
  let pure = true;
  traverse(root, (node) => {
    if (!pure) return false;
    if (isFunctionNode(node) || node.type === 'ClassExpression') return false;
    if (IMPURE_NODE_TYPES.has(node.type)) { pure = false; return false; }
    if (node.type === 'UnaryExpression' && node.operator === 'delete') { pure = false; return false; }
  });
  return pure;
}

// --- Static value inference --------------------------------------------------
//
// staticValue(node, env) answers "what can this expression evaluate to?" for
// the cases the conversion needs: fold constants into the HTML template and
// prove that an interpolated piece can never contain markup.
//
//   { values: [primitive, …] }  — the complete set of possible values
//   { plain: true, type }       — unknown value, but its string form can never
//                                 contain `<` or `&` (numbers, booleans, …)
//   null                        — nothing is known
//
// env: { scopes, mayBe?, budget }.

const MAX_STATIC_VALUES = 24;
const NUMERIC_BINARY_OPS = new Set(['-', '*', '/', '%', '**', '|', '&', '^', '<<', '>>', '>>>']);
const BOOLEAN_BINARY_OPS = new Set(['==', '!=', '===', '!==', '<', '>', '<=', '>=', 'in', 'instanceof']);
const NUMERIC_GLOBAL_CALLS = new Set(['Number', 'parseInt', 'parseFloat']);
const PLAIN_STRING_CALLS = new Set(['encodeURIComponent', 'encodeURI', 'escape']);
const PLAIN_RESULT_NUMBER_METHODS = new Set(['toFixed', 'toPrecision', 'toExponential']);
const PLAIN_PRESERVING_METHODS = new Set(['toUpperCase', 'toLowerCase', 'trim', 'trimStart',
  'trimEnd', 'toString', 'slice', 'substring', 'substr', 'charAt']);
const ARRAY_ELEMENT_CALLBACK_METHODS = new Set(['map', 'forEach', 'filter', 'some', 'every',
  'find', 'findIndex', 'findLast', 'findLastIndex', 'flatMap']);
const ARRAY_READONLY_METHODS = new Set(['map', 'forEach', 'filter', 'some', 'every', 'find',
  'findIndex', 'findLast', 'findLastIndex', 'flatMap', 'join', 'slice', 'indexOf', 'lastIndexOf',
  'includes', 'concat', 'reduce', 'reduceRight', 'keys', 'values', 'entries', 'at', 'toString']);

function isMarkupFree(v) {
  const s = typeof v === 'symbol' ? '' : String(v);
  return s.indexOf('<') < 0 && s.indexOf('&') < 0;
}

function memberName(node) {
  if (!node || node.type !== 'MemberExpression') return null;
  if (!node.computed && node.property && node.property.type === 'Identifier') return node.property.name;
  if (node.computed && node.property && node.property.type === 'Literal' &&
      typeof node.property.value === 'string') return node.property.value;
  return null;
}

// Elements of a literal array that is never mutated and never escapes, or null.
function staticArrayElements(node, env, depth) {
  if (!node || depth > 6) return null;
  if (node.type === 'ArrayExpression') {
    const out = [];
    for (const el of node.elements || []) {
      if (!el || el.type === 'SpreadElement') return null;
      out.push(el);
    }
    return out;
  }
  if (node.type !== 'Identifier') return null;
  const b = env.scopes.resolve(node);
  if (!isSingleAssignment(b) || !b.initNode || b.initNode.type !== 'ArrayExpression') return null;
  for (const ref of b.refs) {
    const p = ref.parent;
    if (!p) return null;
    if (p.type === 'MemberExpression' && ref.key === 'object') {
      const up = env.scopes.link(p);
      const gp = up && up.parent;
      // Any write through the array (`a[i] = …`, `a.length = 0`, `a[i]++`).
      if (gp && ((gp.type === 'AssignmentExpression' && up.key === 'left') ||
          gp.type === 'UpdateExpression' ||
          (gp.type === 'UnaryExpression' && gp.operator === 'delete'))) return null;
      if (gp && gp.type === 'CallExpression' && up.key === 'callee') {
        const m = memberName(p);
        if (!m || !ARRAY_READONLY_METHODS.has(m)) return null;
      }
      continue;
    }
    if ((p.type === 'ForOfStatement' || p.type === 'ForInStatement') && ref.key === 'right') continue;
    if (p.type === 'SpreadElement') continue;
    return null;
  }
  return staticArrayElements(b.initNode, env, depth + 1);
}

function unionStatic(list) {
  let values = [];
  let allPlain = true;
  let type = null;
  let first = true;
  for (const r of list) {
    if (!r) return null;
    if (r.values) {
      if (values) {
        for (const v of r.values) if (values.indexOf(v) < 0) values.push(v);
        if (values.length > MAX_STATIC_VALUES) values = null;
      }
      if (!r.values.every(isMarkupFree)) allPlain = false;
      const t = r.values.every(v => typeof v === 'number') ? 'number' : null;
      type = first ? t : (type === t ? t : null);
    } else {
      values = null;
      if (!r.plain) return null;
      type = first ? (r.type || null) : (type === r.type ? type : null);
    }
    first = false;
  }
  if (values) return { values };
  return allPlain ? { plain: true, type } : null;
}

function isPlainStatic(r) {
  if (!r) return false;
  if (r.values) return r.values.every(isMarkupFree);
  return !!r.plain;
}

function isNumericStatic(r) {
  if (!r) return false;
  if (r.values) return r.values.length > 0 && r.values.every(v => typeof v === 'number');
  return r.type === 'number';
}

function staticValue(node, env, depth) {
  depth = depth || 0;
  if (!node || depth > 12) return null;
  if (env.budget !== undefined) {
    if (env.budget <= 0) return null;
    env.budget--;
  }
  switch (node.type) {
    case 'Literal': {
      if (node.regex || (node.value && typeof node.value === 'object')) return null;
      const t = typeof node.value;
      if (t === 'string' || t === 'number' || t === 'boolean' || node.value === null) {
        return { values: [node.value] };
      }
      if (t === 'bigint') return { plain: true, type: 'bigint' };
      return null;
    }
    case 'TemplateLiteral': {
      let acc = [''];
      let plain = true;
      const quasis = node.quasis || [];
      for (let i = 0; i < quasis.length; i++) {
        const cooked = quasis[i].value ? quasis[i].value.cooked : '';
        if (cooked == null) return null;
        if (!isMarkupFree(cooked)) plain = false;
        if (acc) acc = acc.map(a => a + cooked);
        if (i < (node.expressions || []).length) {
          const r = staticValue(node.expressions[i], env, depth + 1);
          if (!r) return null;
          if (!isPlainStatic(r)) plain = false;
          if (r.values && acc && acc.length * r.values.length <= MAX_STATIC_VALUES &&
              r.values.every(v => typeof v !== 'symbol')) {
            const next = [];
            for (const a of acc) for (const v of r.values) next.push(a + String(v));
            acc = next;
          } else {
            acc = null;
          }
          if (!acc && !plain) return null;
        }
      }
      if (acc) return { values: Array.from(new Set(acc)) };
      return plain ? { plain: true, type: 'string' } : null;
    }
    case 'Identifier': {
      const b = env.scopes.resolve(node);
      if (b === undefined) return null;
      if (b === null) {
        if (node.name === 'undefined') return { values: [undefined] };
        if (node.name === 'NaN') return { values: [NaN] };
        if (node.name === 'Infinity') return { values: [Infinity] };
        return null;
      }
      if (b.dynamic) return null;
      // Loop variable over a literal array.
      if (b.loopStmt && b.loopStmt.type === 'ForOfStatement' && b.writes === 0 && b.declCount === 1) {
        const els = staticArrayElements(b.loopStmt.right, env, depth + 1);
        if (!els) return null;
        return unionStatic(els.map(e => staticValue(e, env, depth + 1)));
      }
      if (b.loopStmt && b.loopStmt.type === 'ForInStatement') return null;
      // Callback parameter of `<literal array>.map(cb)` and friends.
      if (b.kind === 'param' && b.writes === 0 && b.paramIndex >= 0 && b.paramOf) {
        const fl = env.scopes.link(b.paramOf);
        const call = fl && fl.parent;
        if (call && call.type === 'CallExpression' && fl.key === 'arguments' && fl.index === 0 &&
            call.callee && call.callee.type === 'MemberExpression' &&
            ARRAY_ELEMENT_CALLBACK_METHODS.has(memberName(call.callee))) {
          if (b.paramIndex === 1) return { plain: true, type: 'number' };
          if (b.paramIndex === 0) {
            const els = staticArrayElements(call.callee.object, env, depth + 1);
            if (!els) return null;
            return unionStatic(els.map(e => staticValue(e, env, depth + 1)));
          }
        }
        return null;
      }
      if (isSingleAssignment(b) && b.kind !== 'function') {
        if (!b.initNode) {
          return (b.kind === 'var' || b.kind === 'let') ? { values: [undefined] } : null;
        }
        // A `var` read textually before its initialiser in the same function
        // still holds `undefined`.
        if (b.kind === 'var' && node.start < b.declarator.end &&
            env.scopes.enclosingFunction(node) === env.scopes.enclosingFunction(b.declarator)) {
          return null;
        }
        const r = staticValue(b.initNode, env, depth + 1);
        if (r) return r;
        // The engine's value set for a top-level binding assigned exactly once.
        if (env.mayBe && b.scope === env.scopes.rootScope &&
            Object.prototype.hasOwnProperty.call(env.mayBe, b.name)) {
          const mv = env.mayBe[b.name];
          const tainted = mv && mv.labels && (mv.labels.size > 0 || mv.labels.length > 0);
          if (mv && !tainted && mv.kind === 'concrete' && isPrimitiveValue(mv.value)) {
            return { values: [mv.value] };
          }
          if (mv && !tainted && mv.kind === 'oneOf' && Array.isArray(mv.values) &&
              mv.values.length <= MAX_STATIC_VALUES && mv.values.every(isPrimitiveValue)) {
            return { values: mv.values.slice() };
          }
        }
        return null;
      }
      // Counter-style variable: every write keeps it numeric.
      if ((b.kind === 'var' || b.kind === 'let') && b.declCount === 1 && b.declarator &&
          isNumericBinding(b, env, depth + 1)) {
        return { plain: true, type: 'number' };
      }
      return null;
    }
    case 'MemberExpression': {
      const name = memberName(node);
      if (name === 'length' && !node.optional) return { plain: true, type: 'number' };
      if (node.computed) {
        const els = staticArrayElements(node.object, env, depth + 1);
        if (els) {
          const rs = els.map(e => staticValue(e, env, depth + 1));
          rs.push({ values: [undefined] });
          return unionStatic(rs);
        }
      }
      return null;
    }
    case 'UnaryExpression': {
      if (node.operator === '-' || node.operator === '+' || node.operator === '~') {
        const r = staticValue(node.argument, env, depth + 1);
        if (r && r.values && r.values.length === 1 && typeof r.values[0] !== 'bigint' &&
            typeof r.values[0] !== 'symbol') {
          const v = r.values[0];
          return { values: [node.operator === '-' ? -v : (node.operator === '+' ? +v : ~v)] };
        }
        return { plain: true, type: 'number' };
      }
      if (node.operator === '!') return { plain: true, type: 'boolean' };
      if (node.operator === 'typeof') return { plain: true, type: 'string' };
      if (node.operator === 'void') return { values: [undefined] };
      return null;
    }
    case 'UpdateExpression':
      return { plain: true, type: 'number' };
    case 'BinaryExpression': {
      if (NUMERIC_BINARY_OPS.has(node.operator)) return { plain: true, type: 'number' };
      if (BOOLEAN_BINARY_OPS.has(node.operator)) return { plain: true, type: 'boolean' };
      if (node.operator === '+') {
        const l = staticValue(node.left, env, depth + 1);
        const r = staticValue(node.right, env, depth + 1);
        if (!l || !r) return null;
        if (l.values && r.values && l.values.length * r.values.length <= MAX_STATIC_VALUES) {
          const out = [];
          for (const a of l.values) {
            for (const b2 of r.values) {
              if (typeof a === 'symbol' || typeof b2 === 'symbol') return null;
              const v = a + b2;
              if (out.indexOf(v) < 0) out.push(v);
            }
          }
          return { values: out };
        }
        if (isNumericStatic(l) && isNumericStatic(r)) return { plain: true, type: 'number' };
        if (isPlainStatic(l) && isPlainStatic(r)) return { plain: true, type: 'string' };
        return null;
      }
      return null;
    }
    case 'ConditionalExpression':
      return unionStatic([
        staticValue(node.consequent, env, depth + 1),
        staticValue(node.alternate, env, depth + 1),
      ]);
    case 'LogicalExpression':
      return unionStatic([
        staticValue(node.left, env, depth + 1),
        staticValue(node.right, env, depth + 1),
      ]);
    case 'SequenceExpression': {
      const ex = node.expressions || [];
      return ex.length ? staticValue(ex[ex.length - 1], env, depth + 1) : null;
    }
    case 'CallExpression': {
      const callee = node.callee;
      if (!callee || node.optional) return null;
      if (callee.type === 'Identifier' && env.scopes.resolve(callee) === null) {
        if (NUMERIC_GLOBAL_CALLS.has(callee.name)) return { plain: true, type: 'number' };
        if (PLAIN_STRING_CALLS.has(callee.name)) return { plain: true, type: 'string' };
        if (callee.name === 'String' && node.arguments.length === 1) {
          const r = staticValue(node.arguments[0], env, depth + 1);
          if (r && r.values) return { values: r.values.map(v => String(v)) };
          return isPlainStatic(r) ? { plain: true, type: 'string' } : null;
        }
        if (callee.name === 'Boolean') return { plain: true, type: 'boolean' };
        return null;
      }
      if (callee.type === 'MemberExpression') {
        const m = memberName(callee);
        const obj = callee.object;
        if (obj && obj.type === 'Identifier' && env.scopes.resolve(obj) === null) {
          if (obj.name === 'Math') return { plain: true, type: 'number' };
          if (obj.name === 'Date' && m === 'now') return { plain: true, type: 'number' };
          if (obj.name === 'Number' && (m === 'parseInt' || m === 'parseFloat')) {
            return { plain: true, type: 'number' };
          }
        }
        if (m && PLAIN_RESULT_NUMBER_METHODS.has(m)) {
          return isNumericStatic(staticValue(obj, env, depth + 1)) ? { plain: true, type: 'string' } : null;
        }
        if (m && PLAIN_PRESERVING_METHODS.has(m)) {
          return isPlainStatic(staticValue(obj, env, depth + 1)) ? { plain: true, type: 'string' } : null;
        }
      }
      return null;
    }
    default:
      return null;
  }
}

function isPrimitiveValue(v) {
  return v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean';
}

function isNumericBinding(b, env, depth) {
  if (depth > 8 || b.dynamic) return false;
  if (b.loopStmt) return false;
  if (b.initNode) {
    if (b._numericBusy) return true;
    b._numericBusy = true;
    const r = staticValue(b.initNode, env, depth + 1);
    b._numericBusy = false;
    if (!isNumericStatic(r)) return false;
  } else {
    return false;
  }
  for (const ref of b.refs) {
    if (!ref.write) continue;
    const p = ref.parent;
    if (!p) return false;
    if (p.type === 'UpdateExpression') continue;
    if (p.type === 'AssignmentExpression' && ref.key === 'left') {
      if (NUMERIC_BINARY_OPS.has(p.operator.slice(0, -1))) continue;
      if (p.operator === '=' || p.operator === '+=') {
        if (b._numericBusy) return false;
        b._numericBusy = true;
        const r = staticValue(p.right, env, depth + 1);
        b._numericBusy = false;
        if (isNumericStatic(r)) continue;
      }
      return false;
    }
    return false;
  }
  return true;
}

module.exports = {
  extractTemplate,
  extractCallArgTemplate,
  findAllAssignments,
  findAllHtmlSinkCalls,
  findAllStyleSetAttrCalls,
  findAllStyleElementInjections,
  extractSyntaxSpans,
  extractFromAccumulator,
  parseAst,
  traverse,
  analyzeScopes,
  isSingleAssignment,
  isFunctionNode,
  usesFunctionContext,
  isPureExpr,
  staticValue,
  isPlainStatic,
  isMarkupFree,
  memberName,
  isPureStringLiteral,
  isGuaranteedStringExpr,
  referencesIdentifier,
};
