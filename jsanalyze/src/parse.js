// parse.js — self-contained iterative ECMAScript parser
//
// Uses our self-contained iterative lexer (`src/lex.js`) and a
// hand-written iterative parser on top. The parser never recurses:
// expressions go through a Pratt-style algorithm with explicit
// operand and operator stacks, and statements are driven by an
// explicit work stack of parse-state tasks.
//
// The output is an ESTree-compatible AST with exact `start`/`end`/`loc`
// spans so both the IR builder and HTML-template extractor share a
// single parser with zero external parser dependencies.

'use strict';

const { createTokenizer } = require('./lex.js');

// --- Lexer adapter -----------------------------------------------------
//
// Wraps `src/lex.js` with a peek/advance/peek2 stream interface so the
// parser can look ahead by one token. Strictly iterative.

function createLexer(source, filename) {
  const iter = createTokenizer(source, filename);
  const state = {
    source,
    filename,
    current: null,    // peeked token
    lookahead: null,  // one-token lookahead buffer (null if not yet fetched)
    prev: null,       // most recently consumed token
  };
  function advance() {
    state.prev = state.current;
    // If we had a lookahead token buffered, promote it; otherwise
    // pull a fresh one from the tokenizer. Tokenizer exceptions
    // propagate: a failure means the source contains invalid
    // lexical structure (unterminated string, bad escape, etc.);
    // parse.js converts this into a visible error at the
    // parseModule boundary where the caller sees it in
    // `trace.warnings`. No silent recovery.
    if (state.lookahead) {
      state.current = state.lookahead;
      state.lookahead = null;
    } else {
      state.current = iter.getToken();
    }
    return state.prev;
  }
  // Return the token AFTER `current` without consuming either.
  // Used by contextual-keyword disambiguation (e.g. deciding
  // whether `let` at statement position is a declaration keyword
  // or a plain identifier reference).
  function peek2() {
    if (!state.lookahead) {
      state.lookahead = iter.getToken();
    }
    return state.lookahead;
  }
  function hasLineBreakBetween(a, b) {
    if (!a || !b) return false;
    if (a.loc && b.loc) return a.loc.end.line !== b.loc.start.line;
    if (typeof a.end === 'number' && typeof b.start === 'number' && b.start >= a.end) {
      return /[\r\n\u2028\u2029]/.test(source.slice(a.end, b.start));
    }
    return false;
  }
  // Re-lex the current `/` or `/=` token as a RegExp literal.
  // The standalone lexer sets `exprAllowed = false` after
  // contextual keywords like `await`, which turns `await /re/g`
  // into division unless primary position re-lexes it with
  // `exprAllowed = true`.
  function relexRegExp() {
    const t = state.current;
    if (!t || (t.type.label !== '/' && t.type.label !== '/=')) return t;
    iter.pos = t.start;
    if (t.loc && t.loc.start) {
      iter.curLine = t.loc.start.line;
      iter.lineStart = t.start - t.loc.start.column;
    }
    iter.exprAllowed = true;
    state.lookahead = null;
    state.current = iter.getToken();
    return state.current;
  }
  // Prime with the first token.
  advance();
  return {
    state,
    peek()  { return state.current; },
    peek2,
    advance,
    eof()   { return !state.current || state.current.type.label === 'eof'; },
    hasNewlineBefore()      { return hasLineBreakBetween(state.prev, state.current); },
    hasNewlineBeforePeek2() { return hasLineBreakBetween(state.current, peek2()); },
    relexRegExp,
    inAsync: 0,
    inGenerator: 0,
    filename,
    source,
  };
}

// --- ESTree node factories --------------------------------------------
//
// Produce plain objects matching the subset of ESTree the IR builder
// consumes. `loc` and `range`-style `start`/`end` are populated so
// downstream location reporting works.

function mkProgram(body, sourceType) {
  const loc = body.length > 0
    ? { start: body[0].loc ? body[0].loc.start : { line: 1, column: 0 },
        end:   body[body.length - 1].loc ? body[body.length - 1].loc.end : { line: 1, column: 0 } }
    : { start: { line: 1, column: 0 }, end: { line: 1, column: 0 } };
  return {
    type: 'Program',
    body,
    sourceType: sourceType || 'script',
    loc,
    start: body.length > 0 ? body[0].start : 0,
    end:   body.length > 0 ? body[body.length - 1].end : 0,
  };
}

function mkLiteral(value, raw, tok) {
  return {
    type: 'Literal',
    value,
    raw,
    loc: tok && tok.loc ? { start: tok.loc.start, end: tok.loc.end } : null,
    start: tok ? tok.start : 0,
    end:   tok ? tok.end   : 0,
  };
}

function nodeOuterStart(node) {
  if (!node) return 0;
  return node._outerStart != null ? node._outerStart : (node.start || 0);
}

function nodeOuterEnd(node) {
  if (!node) return 0;
  return node._outerEnd != null ? node._outerEnd : (node.end || 0);
}

function nodeOuterStartLoc(node) {
  if (!node) return null;
  return node._outerStartLoc || (node.loc && node.loc.start) || null;
}

function nodeOuterEndLoc(node) {
  if (!node) return null;
  return node._outerEndLoc || (node.loc && node.loc.end) || null;
}

function mkUnary(operator, argument, prefix, tok) {
  const endLoc = nodeOuterEndLoc(argument);
  return {
    type: 'UnaryExpression',
    operator,
    prefix: prefix !== false,
    argument,
    loc: tok && tok.loc && endLoc
      ? { start: tok.loc.start, end: endLoc }
      : null,
    start: tok ? tok.start : 0,
    end:   nodeOuterEnd(argument),
  };
}

function mkUpdate(operator, argument, prefix, tok) {
  const startLoc = prefix ? (tok && tok.loc ? tok.loc.start : null) : nodeOuterStartLoc(argument);
  const endLoc = prefix ? nodeOuterEndLoc(argument) : (tok && tok.loc ? tok.loc.end : null);
  return {
    type: 'UpdateExpression',
    operator,
    prefix: !!prefix,
    argument,
    loc: startLoc && endLoc
      ? { start: startLoc, end: endLoc }
      : null,
    start: prefix ? (tok ? tok.start : 0) : nodeOuterStart(argument),
    end:   prefix ? nodeOuterEnd(argument) : (tok ? tok.end : 0),
  };
}

function mkMember(object, property, computed, endTok) {
  const startLoc = nodeOuterStartLoc(object);
  const endLoc = (endTok && endTok.loc && endTok.loc.end) || nodeOuterEndLoc(property);
  return {
    type: 'MemberExpression',
    object,
    property,
    computed: !!computed,
    optional: false,
    loc: startLoc && endLoc
      ? { start: startLoc, end: endLoc }
      : null,
    start: nodeOuterStart(object),
    end:   endTok ? endTok.end : nodeOuterEnd(property),
  };
}

function mkCall(callee, args, endPos) {
  const startLoc = nodeOuterStartLoc(callee);
  const endLoc = nodeOuterEndLoc(callee);
  return {
    type: 'CallExpression',
    callee,
    arguments: args,
    optional: false,
    loc: startLoc
      ? { start: startLoc, end: endLoc || startLoc }
      : null,
    start: nodeOuterStart(callee),
    end:   endPos || nodeOuterEnd(callee),
  };
}

function mkAssign(operator, left, right) {
  const startLoc = nodeOuterStartLoc(left);
  const endLoc = nodeOuterEndLoc(right);
  return {
    type: 'AssignmentExpression',
    operator,
    left,
    right,
    loc: startLoc && endLoc
      ? { start: startLoc, end: endLoc }
      : null,
    start: nodeOuterStart(left),
    end:   nodeOuterEnd(right),
  };
}

function mkConditional(test, consequent, alternate) {
  const startLoc = nodeOuterStartLoc(test);
  const endLoc = nodeOuterEndLoc(alternate);
  return {
    type: 'ConditionalExpression',
    test,
    consequent,
    alternate,
    loc: startLoc && endLoc
      ? { start: startLoc, end: endLoc }
      : null,
    start: nodeOuterStart(test),
    end:   nodeOuterEnd(alternate),
  };
}

function mkVariableDeclaration(kind, declarations, startTok, semiTok) {
  const last = declarations[declarations.length - 1];
  const endNode = semiTok || last;
  return {
    type: 'VariableDeclaration',
    kind,
    declarations,
    loc: startTok && startTok.loc && endNode && endNode.loc
      ? { start: startTok.loc.start, end: endNode.loc.end }
      : null,
    start: startTok ? startTok.start : 0,
    end:   endNode ? endNode.end : 0,
  };
}

function mkVariableDeclarator(id, init) {
  const endLoc = init ? nodeOuterEndLoc(init) : (id.loc && id.loc.end);
  return {
    type: 'VariableDeclarator',
    id,
    init,
    loc: id.loc && endLoc
      ? { start: id.loc.start, end: endLoc }
      : null,
    start: id.start || 0,
    end:   init ? nodeOuterEnd(init) : (id.end || 0),
  };
}

function mkExpressionStatement(expression, semiTok) {
  const startLoc = nodeOuterStartLoc(expression);
  const endLoc = (semiTok && semiTok.loc ? semiTok.loc.end : nodeOuterEndLoc(expression));
  return {
    type: 'ExpressionStatement',
    expression,
    loc: startLoc && endLoc
      ? { start: startLoc, end: endLoc }
      : null,
    start: nodeOuterStart(expression),
    end:   semiTok ? semiTok.end : nodeOuterEnd(expression),
  };
}

function mkWhileStatement(test, body, startTok) {
  return {
    type: 'WhileStatement',
    test,
    body,
    loc: startTok && startTok.loc && body && body.loc
      ? { start: startTok.loc.start, end: body.loc.end }
      : null,
    start: startTok ? startTok.start : 0,
    end:   body ? body.end : 0,
  };
}

function mkDoWhileStatement(body, test, startTok, endTok) {
  const endNode = endTok || test || body;
  return {
    type: 'DoWhileStatement',
    body,
    test,
    loc: startTok && startTok.loc && endNode && endNode.loc
      ? { start: startTok.loc.start, end: endNode.loc.end }
      : null,
    start: startTok ? startTok.start : 0,
    end:   endNode ? endNode.end : 0,
  };
}

function mkForStatement(init, test, update, body, startTok) {
  return {
    type: 'ForStatement',
    init,
    test,
    update,
    body,
    loc: startTok && startTok.loc && body && body.loc
      ? { start: startTok.loc.start, end: body.loc.end }
      : null,
    start: startTok ? startTok.start : 0,
    end:   body ? body.end : 0,
  };
}

// `for (LEFT of RIGHT) BODY` / `for (LEFT in RIGHT) BODY`.
// `left` is a VariableDeclaration (the declaring form) or an
// arbitrary assignment target (the bare form).
function mkForInOfStatement(isOf, left, right, body, startTok, isAwait) {
  return {
    type: isOf ? 'ForOfStatement' : 'ForInStatement',
    left,
    right,
    body,
    await: !!(isOf && isAwait),
    loc: startTok && startTok.loc && body && body.loc
      ? { start: startTok.loc.start, end: body.loc.end }
      : null,
    start: startTok ? startTok.start : 0,
    end:   body ? body.end : 0,
  };
}

function mkTryStatement(block, handler, finalizer, startTok) {
  return {
    type: 'TryStatement',
    block,
    handler,
    finalizer,
    loc: startTok && startTok.loc
      ? { start: startTok.loc.start,
          end: (finalizer || handler || block || {loc:null}).loc
            ? (finalizer || handler || block).loc.end
            : startTok.loc.end }
      : null,
    start: startTok ? startTok.start : 0,
    end:   (finalizer || handler || block)
      ? (finalizer || handler || block).end
      : 0,
  };
}

function mkCatchClause(param, body, startTok) {
  return {
    type: 'CatchClause',
    param,
    body,
    loc: startTok && startTok.loc && body && body.loc
      ? { start: startTok.loc.start, end: body.loc.end }
      : null,
    start: startTok ? startTok.start : 0,
    end:   body ? body.end : 0,
  };
}

function mkThrowStatement(argument, startTok) {
  const endLoc = argument ? nodeOuterEndLoc(argument) : (startTok && startTok.loc ? startTok.loc.end : null);
  return {
    type: 'ThrowStatement',
    argument,
    loc: startTok && startTok.loc
      ? { start: startTok.loc.start, end: endLoc || startTok.loc.end }
      : null,
    start: startTok ? startTok.start : 0,
    end:   argument ? nodeOuterEnd(argument) : (startTok ? startTok.end : 0),
  };
}

function mkBreakStatement(label, startTok) {
  return {
    type: 'BreakStatement',
    label: label ? mkIdentifier(label, startTok) : null,
    loc: startTok && startTok.loc
      ? { start: startTok.loc.start, end: startTok.loc.end }
      : null,
    start: startTok ? startTok.start : 0,
    end:   startTok ? startTok.end : 0,
  };
}

function mkContinueStatement(label, startTok) {
  return {
    type: 'ContinueStatement',
    label: label ? mkIdentifier(label, startTok) : null,
    loc: startTok && startTok.loc
      ? { start: startTok.loc.start, end: startTok.loc.end }
      : null,
    start: startTok ? startTok.start : 0,
    end:   startTok ? startTok.end : 0,
  };
}

function mkBlockStatement(body, startTok, endTok) {
  return {
    type: 'BlockStatement',
    body,
    loc: startTok && endTok && startTok.loc && endTok.loc
      ? { start: startTok.loc.start, end: endTok.loc.end }
      : null,
    start: startTok ? startTok.start : 0,
    end:   endTok ? endTok.end : 0,
  };
}

function mkIfStatement(test, consequent, alternate, startTok) {
  const endNode = alternate || consequent;
  return {
    type: 'IfStatement',
    test,
    consequent,
    alternate,
    loc: startTok && startTok.loc && endNode && endNode.loc
      ? { start: startTok.loc.start, end: endNode.loc.end }
      : null,
    start: startTok ? startTok.start : 0,
    end:   endNode ? endNode.end : 0,
  };
}

function mkReturnStatement(argument, startTok, endTok) {
  const endLoc = (endTok && endTok.loc ? endTok.loc.end : null) ||
    (argument ? nodeOuterEndLoc(argument) : null) ||
    (startTok && startTok.loc ? startTok.loc.end : null);
  return {
    type: 'ReturnStatement',
    argument,
    loc: startTok && startTok.loc
      ? { start: startTok.loc.start, end: endLoc || startTok.loc.end }
      : null,
    start: startTok ? startTok.start : 0,
    end:   endTok ? endTok.end : (argument ? nodeOuterEnd(argument) : (startTok ? startTok.end : 0)),
  };
}

function mkEmptyStatement(tok) {
  return {
    type: 'EmptyStatement',
    loc: tok && tok.loc ? { start: tok.loc.start, end: tok.loc.end } : null,
    start: tok ? tok.start : 0,
    end:   tok ? tok.end   : 0,
  };
}

// Unimplemented markers — produced when the parser encounters a
// construct it doesn't yet model. They carry the original token
// label and a source range so the IR builder can emit an Opaque
// instruction with an `unimplemented` assumption at the right
// location. The parser skips forward past the construct so
// analysis of the surrounding code continues.
function mkUnimplementedStatement(kind, startTok, endTok) {
  return {
    type: 'UnimplementedStatement',
    kind,
    loc: startTok && startTok.loc
      ? { start: startTok.loc.start, end: endTok && endTok.loc ? endTok.loc.end : startTok.loc.end }
      : null,
    start: startTok ? startTok.start : 0,
    end:   endTok ? endTok.end : (startTok ? startTok.end : 0),
  };
}

function mkUnimplementedExpression(kind, startTok, endTok) {
  return {
    type: 'UnimplementedExpression',
    kind,
    loc: startTok && startTok.loc
      ? { start: startTok.loc.start, end: endTok && endTok.loc ? endTok.loc.end : startTok.loc.end }
      : null,
    start: startTok ? startTok.start : 0,
    end:   endTok ? endTok.end : (startTok ? startTok.end : 0),
  };
}

function mkFunctionDeclaration(id, params, body, isAsync, isGenerator, startTok) {
  return {
    type: 'FunctionDeclaration',
    id,
    params,
    body,
    async: !!isAsync,
    generator: !!isGenerator,
    loc: startTok && startTok.loc && body && body.loc
      ? { start: startTok.loc.start, end: body.loc.end }
      : null,
    start: startTok ? startTok.start : 0,
    end:   body ? body.end : 0,
  };
}

function mkFunctionExpr(params, body, isArrow, isAsync, startTok) {
  return {
    type: isArrow ? 'ArrowFunctionExpression' : 'FunctionExpression',
    id: null,
    params,
    body,
    async: !!isAsync,
    generator: false,
    expression: isArrow && body.type !== 'BlockStatement',
    loc: startTok && startTok.loc && body.loc
      ? { start: startTok.loc.start, end: body.loc.end }
      : null,
    start: startTok ? startTok.start : 0,
    end:   body ? body.end : 0,
  };
}

function mkNew(callee, args, startTokOrPos, endTokOrPos) {
  const startPos = typeof startTokOrPos === 'number'
    ? startTokOrPos
    : (startTokOrPos ? startTokOrPos.start : 0);
  const endPos = typeof endTokOrPos === 'number'
    ? endTokOrPos
    : (endTokOrPos ? endTokOrPos.end : (callee ? callee.end : 0));
  const startLoc = (startTokOrPos && typeof startTokOrPos === 'object' && startTokOrPos.loc)
    ? startTokOrPos.loc.start
    : (callee && callee.loc ? callee.loc.start : null);
  const endLoc = (endTokOrPos && typeof endTokOrPos === 'object' && endTokOrPos.loc)
    ? endTokOrPos.loc.end
    : (callee && callee.loc ? callee.loc.end : startLoc);
  return {
    type: 'NewExpression',
    callee,
    arguments: args,
    loc: startLoc && endLoc ? { start: startLoc, end: endLoc } : null,
    start: startPos || 0,
    end:   endPos   || 0,
  };
}

function mkLabeledStatement(label, body, startTok) {
  return {
    type: 'LabeledStatement',
    label,
    body,
    loc: startTok && startTok.loc && body && body.loc
      ? { start: startTok.loc.start, end: body.loc.end }
      : null,
    start: startTok ? startTok.start : 0,
    end:   body ? body.end : (startTok ? startTok.end : 0),
  };
}

function mkBinary(type, operator, left, right) {
  const startLoc = nodeOuterStartLoc(left);
  const endLoc = nodeOuterEndLoc(right);
  return {
    type,
    operator,
    left,
    right,
    loc: startLoc && endLoc
      ? { start: startLoc, end: endLoc }
      : null,
    start: nodeOuterStart(left),
    end:   nodeOuterEnd(right),
  };
}

function mkIdentifier(name, tok) {
  return {
    type: 'Identifier',
    name,
    loc: tok && tok.loc ? { start: tok.loc.start, end: tok.loc.end } : null,
    start: tok ? tok.start : 0,
    end:   tok ? tok.end   : 0,
  };
}

function mkThisExpression(tok) {
  return {
    type: 'ThisExpression',
    loc: tok && tok.loc ? { start: tok.loc.start, end: tok.loc.end } : null,
    start: tok ? tok.start : 0,
    end:   tok ? tok.end   : 0,
  };
}

// Prefix unary operators consumed before a primary expression.
// These form a loop so `!!x`, `-+x`, `typeof !x` all parse
// iteratively. `new` is handled here too since it's a prefix that
// eventually wraps a call-like suffix.
const UNARY_PREFIX = new Set(['!', '~', '+', '-', 'typeof', 'void', 'delete']);

function formatLiteralRaw(v) {
  if (typeof v === 'bigint') return v.toString() + 'n';
  if (typeof v === 'string') return JSON.stringify(v);
  return String(v);
}

// Unified iterative expression parser (Principle 2 — zero JS call-stack
// growth across arbitrarily deep nesting of `()`, `[]`, `{}`, `` `${}` ``,
// `f()`, `a[i]`, `a => b => c`, `a ? b : c`, `a = b = c`, `a + b * c`).
//
// `rootMode` is one of:
//   'comma'   — Expression (CommaExpression)
//   'assign'  — AssignmentExpression (default for parseExpression)
//   'binary'  — BinaryExpression / LogicalExpression
//   'operand' — Unary/Update/New/Postfix operand
//   'primary' — PrimaryExpression
function runExprMachine(lexer, rootMode) {
  const outerNoIn = noIn;
  const outerInAsync = lexer.inAsync;
  const outerInGen = lexer.inGenerator;
  const frames = [];

  // Control state of the iterative machine:
  //   mode !== null  → dispatch a new expression of `mode`
  //   hasVal === true → deliver `val` to the top frame on `frames`
  let mode = rootMode;
  let hasVal = false;
  let val = null;

  function deliver(node) {
    val = node;
    hasVal = true;
    mode = null;
  }

  function startMode(m) {
    mode = m;
    hasVal = false;
    val = null;
  }

  function startArrowAfterFatArrow(params, startTok) {
    let isAsync = false;
    let arrowStart = startTok;
    if (frames.length > 0 && frames[frames.length - 1].kind === 'mark_async') {
      const af = frames.pop();
      isAsync = true;
      arrowStart = af.startTok;
    }
    const next = lexer.peek();
    if (next && next.type.label === '{') {
      const block = parseClassMethodBody(lexer, isAsync, false);
      const node = mkArrowFunctionExpression(params, block, false, arrowStart);
      node.async = isAsync;
      deliver(node);
      return;
    }
    frames.push({
      kind: 'arrow_expr',
      params,
      startTok: arrowStart,
      isAsync,
      savedInAsync: lexer.inAsync,
      savedInGen: lexer.inGenerator,
    });
    lexer.inAsync = isAsync ? 1 : 0;
    lexer.inGenerator = 0;
    startMode('assign');
  }

  function stepParenNext(frame) {
    if (lexer.eof()) throw parseError(lexer, 'unterminated `(`');
    if (lexer.peek().type.label === '...') {
      const restTok = lexer.advance();
      frame.items.push(mkRestElement(parseBindingTarget(lexer), restTok));
      if (lexer.peek() && lexer.peek().type.label === ',') {
        lexer.advance();
        if (lexer.peek() && lexer.peek().type.label === ')') {
          finishParen(frame);
          return;
        }
        stepParenNext(frame);
        return;
      }
      finishParen(frame);
      return;
    }
    startMode('assign');
  }

  function finishParen(frame) {
    const closeTok = lexer.peek();
    expect(lexer, ')');
    noIn = frame.savedNoIn;
    frames.pop();
    if (!lexer.hasNewlineBefore() && lexer.peek() && lexer.peek().type.label === '=>') {
      lexer.advance();
      startArrowAfterFatArrow(frame.items.map(toBindingPattern), frame.startTok);
      return;
    }
    for (const it of frame.items) {
      if (it.type === 'RestElement') {
        throw parseError(lexer, 'rest element outside a parameter list');
      }
    }
    const inner = frame.items.length === 1
      ? frame.items[0]
      : mkSequenceExpression(frame.items);
    if (inner && frame.startTok) {
      Object.defineProperty(inner, '_paren', {
        value: true, configurable: true, writable: true,
      });
      Object.defineProperty(inner, '_outerStart', {
        value: frame.startTok.start, configurable: true, writable: true,
      });
      if (frame.startTok.loc && frame.startTok.loc.start) {
        Object.defineProperty(inner, '_outerStartLoc', {
          value: frame.startTok.loc.start, configurable: true, writable: true,
        });
      }
    }
    if (inner && closeTok) {
      Object.defineProperty(inner, '_outerEnd', {
        value: closeTok.end, configurable: true, writable: true,
      });
      if (closeTok.loc && closeTok.loc.end) {
        Object.defineProperty(inner, '_outerEndLoc', {
          value: closeTok.loc.end, configurable: true, writable: true,
        });
      }
    }
    deliver(inner);
  }

  function stepCallArgsNext(frame) {
    if (lexer.eof()) throw parseError(lexer, 'unterminated call argument list');
    if (lexer.peek().type.label === ')') {
      finishCallArgs(frame);
      return;
    }
    if (lexer.peek().type.label === '...') {
      frame.spreadTok = lexer.advance();
    } else {
      frame.spreadTok = null;
    }
    startMode('assign');
  }

  function finishCallArgs(frame) {
    const closeTok = lexer.peek();
    expect(lexer, ')');
    noIn = frame.savedNoIn;
    frames.pop();
    const opFrame = frames[frames.length - 1];
    if (frame.optional) {
      const call = mkCall(opFrame.base, frame.args, closeTok ? closeTok.end : opFrame.base.end);
      call.optional = true;
      opFrame.base = call;
    } else {
      const claimed = opFrame.pendingNew.length > 0 ? opFrame.pendingNew.pop() : null;
      opFrame.base = claimed
        ? mkNew(opFrame.base, frame.args, claimed.tok, closeTok || opFrame.base)
        : mkCall(opFrame.base, frame.args, closeTok ? closeTok.end : opFrame.base.end);
    }
    runOperandPostfix(opFrame);
  }

  function stepArrayNext(frame) {
    while (!lexer.eof() && lexer.peek().type.label !== ']') {
      if (lexer.peek().type.label === ',') {
        frame.elements.push(null);
        lexer.advance();
        continue;
      }
      if (lexer.peek().type.label === '...') {
        frame.spreadTok = lexer.advance();
      } else {
        frame.spreadTok = null;
      }
      startMode('assign');
      return;
    }
    const endTok = lexer.peek();
    expect(lexer, ']');
    noIn = frame.savedNoIn;
    frames.pop();
    deliver(mkArrayExpression(frame.elements, frame.startTok, endTok));
  }

  function stepObjectNext(frame) {
    while (!lexer.eof() && lexer.peek().type.label !== '}') {
      const t = lexer.peek();
      // Spread: `...expr`
      if (t.type.label === '...') {
        frame.propMeta = { kind: 'spread', tok: lexer.advance() };
        startMode('assign');
        return;
      }
      // Check optional `async` / `*` / `get` / `set` method modifiers.
      let isAsync = false;
      let isGenerator = false;
      let modStartTok = t;
      if (t.type.label === 'name' && t.value === 'async' && !lexer.hasNewlineBeforePeek2()) {
        const n2 = lexer.peek2();
        if (n2 && n2.type.label !== ':' && n2.type.label !== ',' &&
            n2.type.label !== '}' && n2.type.label !== '(' &&
            n2.type.label !== '=' && n2.type.label !== 'eof') {
          lexer.advance();
          isAsync = true;
        }
      }
      if (lexer.peek() && lexer.peek().type.label === '*') {
        lexer.advance();
        isGenerator = true;
      }
      const cur = lexer.peek();
      if (!cur || lexer.eof()) break;

      // Getter / setter: `get foo() {}`, `get [k]() {}`, `get default() {}`, `get "a"() {}`.
      if (!isAsync && !isGenerator && cur.type.label === 'name' &&
          (cur.value === 'get' || cur.value === 'set') &&
          !lexer.hasNewlineBeforePeek2()) {
        const next = lexer.peek2();
        if (next && next.type.label !== ':' && next.type.label !== ',' &&
            next.type.label !== '}' && next.type.label !== '(' &&
            next.type.label !== '=' && next.type.label !== 'eof') {
          const kindName = cur.value;
          if (next.type.label === '[') {
            lexer.advance(); // consume `get`/`set`
            const openTok = lexer.advance(); // consume `[`
            frame.propMeta = { kind: 'accessor_computed_key', accessorKind: kindName, tok: modStartTok, openTok };
            startMode('assign');
            return;
          }
          if (next.type.label === 'name' || next.type.label === 'string' ||
              next.type.label === 'num' || next.type.keyword) {
            lexer.advance(); // consume `get`/`set`
            const nameTok2 = lexer.advance();
            expect(lexer, '(');
            const params = parseParamList(lexer);
            expect(lexer, ')');
            const body = parseClassMethodBody(lexer, false, false);
            const propKey = String(nameTok2.value != null ? nameTok2.value : nameTok2.type.label);
            const mangledName = '__' + kindName + '_' + propKey + '__';
            const fnExpr = mkFunctionExpression(null, params, body, false, false, nameTok2);
            frame.properties.push(mkProperty(
              mkIdentifier(mangledName, nameTok2), fnExpr, 'init', false, false, true, modStartTok));
            if (lexer.peek() && lexer.peek().type.label === ',') lexer.advance();
            continue;
          }
        }
      }

      // Computed key: `[expr]: value`, `[expr]() {}`, `*[expr]() {}`, `async [expr]() {}`.
      if (cur.type.label === '[') {
        lexer.advance();
        frame.propMeta = { kind: 'computed_key', tok: modStartTok, isAsync, isGenerator };
        startMode('assign');
        return;
      }

      // String / number / BigInt literal key.
      if (cur.type.label === 'string' || cur.type.label === 'num') {
        lexer.advance();
        const key = mkLiteral(cur.value, formatLiteralRaw(cur.value), cur);
        if (isAsync || isGenerator || (lexer.peek() && lexer.peek().type.label === '(')) {
          expect(lexer, '(');
          const params = parseParamList(lexer);
          expect(lexer, ')');
          const body = parseClassMethodBody(lexer, isAsync, isGenerator);
          const fnExpr = mkFunctionExpression(null, params, body, isAsync, isGenerator, cur);
          frame.properties.push(mkProperty(key, fnExpr, 'init', false, false, true, modStartTok));
          if (lexer.peek() && lexer.peek().type.label === ',') lexer.advance();
          continue;
        }
        expect(lexer, ':');
        frame.propMeta = { kind: 'prop_val', key, shorthand: false, computed: false, tok: cur };
        startMode('assign');
        return;
      }

      // Identifier or reserved-word key (`extends: 'X'`, `default: 1`, shorthand `{ a }`,
      // cover-initialized `{ a = 1 }`, method `{ m() {} }`, `{ async m() {} }`, `{ *g() {} }`).
      if (cur.type.label === 'name' || cur.type.keyword) {
        lexer.advance();
        const propName = String(cur.value != null ? cur.value : cur.type.label);
        if (isAsync || isGenerator || (lexer.peek() && lexer.peek().type.label === '(')) {
          expect(lexer, '(');
          const params = parseParamList(lexer);
          expect(lexer, ')');
          const body = parseClassMethodBody(lexer, isAsync, isGenerator);
          const fnExpr = mkFunctionExpression(null, params, body, isAsync, isGenerator, cur);
          frame.properties.push(mkProperty(
            mkIdentifier(propName, cur), fnExpr, 'init', false, false, true, modStartTok));
          if (lexer.peek() && lexer.peek().type.label === ',') lexer.advance();
          continue;
        }
        if (lexer.peek() && lexer.peek().type.label === ':') {
          lexer.advance();
          frame.propMeta = {
            kind: 'prop_val',
            key: mkIdentifier(propName, cur),
            shorthand: false,
            computed: false,
            tok: cur,
          };
          startMode('assign');
          return;
        }
        // Cover-initialized shorthand property: `({ a = 1 }) => a`.
        if (lexer.peek() && lexer.peek().type.label === '=') {
          lexer.advance();
          const ident = mkIdentifier(propName, cur);
          frame.propMeta = { kind: 'cover_init', ident, tok: cur };
          startMode('assign');
          return;
        }
        // Plain shorthand: `{ name }`.
        const ident = mkIdentifier(propName, cur);
        frame.properties.push(mkProperty(ident, ident, 'init', true, false, false, cur));
        if (lexer.peek() && lexer.peek().type.label === ',') lexer.advance();
        continue;
      }

      throw parseError(lexer, 'unexpected token in object literal: `' + cur.type.label + '`');
    }
    const endTok = lexer.peek();
    expect(lexer, '}');
    noIn = frame.savedNoIn;
    frames.pop();
    deliver(mkObjectExpression(frame.properties, frame.startTok, endTok));
  }

  function stepTemplateNext(frame) {
    while (true) {
      const t = lexer.peek();
      if (!t || lexer.eof()) throw parseError(lexer, 'unterminated template literal');
      if (t.type.label === '`') {
        if (frame.quasis.length === 0) {
          frame.quasis.push(mkTemplateElement('', true, t));
        } else {
          frame.quasis[frame.quasis.length - 1].tail = true;
        }
        const endTok = lexer.advance();
        noIn = frame.savedNoIn;
        frames.pop();
        deliver(mkTemplateLiteral(frame.quasis, frame.expressions, frame.startTok, endTok));
        return;
      }
      if (t.type.label === 'template') {
        lexer.advance();
        frame.quasis.push(mkTemplateElement(t.value || '', false, t, t.raw != null ? t.raw : (t.value || '')));
        continue;
      }
      if (t.type.label === '${') {
        lexer.advance();
        startMode('comma');
        return;
      }
      throw parseError(lexer, 'unexpected token in template literal: `' + t.type.label + '`');
    }
  }

  function runOperandPostfix(frame) {
    let base = frame.base;
    while (true) {
      const t = lexer.peek();
      if (!t || lexer.eof()) break;
      const label = t.type.label;
      if (label === '.') {
        lexer.advance();
        const nameTok = lexer.peek();
        if (!nameTok || (nameTok.type.label !== 'name' &&
                         nameTok.type.label !== 'privateId' &&
                         !nameTok.type.keyword)) {
          throw parseError(lexer, 'expected property name after `.`');
        }
        lexer.advance();
        const baseName = nameTok.value || nameTok.type.label;
        const propName = nameTok.type.label === 'privateId' ? '#' + baseName : baseName;
        base = mkMember(base, mkIdentifier(propName, nameTok), false);
        frame.base = base;
        continue;
      }
      if (label === '[') {
        lexer.advance();
        frame.base = base;
        frames.push({ kind: 'computed_member', optional: false, savedNoIn: noIn });
        noIn = false;
        startMode('comma');
        return;
      }
      if (label === '(') {
        lexer.advance();
        frame.base = base;
        if (lexer.peek() && lexer.peek().type.label === ')') {
          const closeTok = lexer.advance();
          const claimed = frame.pendingNew.length > 0 ? frame.pendingNew.pop() : null;
          base = claimed
            ? mkNew(base, [], claimed.tok, closeTok)
            : mkCall(base, [], closeTok.end);
          frame.base = base;
          continue;
        }
        const callFrame = { kind: 'call_args', optional: false, args: [], spreadTok: null, savedNoIn: noIn };
        frames.push(callFrame);
        noIn = false;
        stepCallArgsNext(callFrame);
        return;
      }
      if (label === '`') {
        frame.base = base;
        frames.push({ kind: 'tagged_template', tagTok: t });
        const tplTok = lexer.advance();
        const tplFrame = { kind: 'template', startTok: tplTok, quasis: [], expressions: [], savedNoIn: noIn };
        frames.push(tplFrame);
        noIn = false;
        stepTemplateNext(tplFrame);
        return;
      }
      // Postfix `++` / `--`: per spec `[no LineTerminator here]`.
      if (label === '++/--' && !lexer.hasNewlineBefore()) {
        base = mkUpdate(t.value, base, false, t);
        frame.base = base;
        lexer.advance();
        continue;
      }
      if (label === '?.') {
        lexer.advance();
        const after = lexer.peek();
        if (!after || lexer.eof()) throw parseError(lexer, 'unexpected end after `?.`');
        if (after.type.label === '[') {
          lexer.advance();
          frame.base = base;
          frames.push({ kind: 'computed_member', optional: true, savedNoIn: noIn });
          noIn = false;
          startMode('comma');
          return;
        }
        if (after.type.label === '(') {
          lexer.advance();
          frame.base = base;
          if (lexer.peek() && lexer.peek().type.label === ')') {
            const closeTok = lexer.advance();
            base = mkCall(base, [], closeTok.end);
            base.optional = true;
            frame.base = base;
            continue;
          }
          const callFrame = { kind: 'call_args', optional: true, args: [], spreadTok: null, savedNoIn: noIn };
          frames.push(callFrame);
          noIn = false;
          stepCallArgsNext(callFrame);
          return;
        }
        if (after.type.label !== 'name' && after.type.label !== 'privateId' && !after.type.keyword) {
          throw parseError(lexer, 'expected property name after `?.`');
        }
        lexer.advance();
        const propName = after.type.label === 'privateId'
          ? '#' + (after.value || '')
          : (after.value || after.type.label);
        base = mkMember(base, mkIdentifier(propName, after), false);
        base.optional = true;
        frame.base = base;
        continue;
      }
      break;
    }

    // Argument-less `new Date` forms.
    while (frame.pendingNew.length > 0) {
      const p = frame.pendingNew.pop();
      base = mkNew(base, [], p.tok, base);
    }
    // Apply prefix unary/update/await operators innermost-first.
    while (frame.prefixes.length > 0) {
      const p = frame.prefixes.pop();
      if (p.kind === 'unary') {
        base = mkUnary(p.op, base, true, p.tok);
      } else if (p.kind === 'update_prefix') {
        base = mkUpdate(p.op, base, true, p.tok);
      } else if (p.kind === 'await') {
        base = {
          type: 'AwaitExpression',
          argument: base,
          loc: p.tok && p.tok.loc && base && base.loc
            ? { start: p.tok.loc.start, end: base.loc.end }
            : (p.tok && p.tok.loc ? { start: p.tok.loc.start, end: p.tok.loc.end } : null),
          start: p.tok ? p.tok.start : 0,
          end: base ? base.end : (p.tok ? p.tok.end : 0),
        };
      }
    }
    frames.pop();
    deliver(base);
  }

  try {
    while (true) {
      if (mode !== null) {
        const curMode = mode;
        mode = null;
        if (curMode === 'comma') {
          frames.push({ kind: 'comma', items: [] });
          startMode('assign');
          continue;
        }
        if (curMode === 'assign') {
          const t = lexer.peek();
          if (t && t.type.label === 'name' && t.value === 'yield') {
            if (isYieldOperandStart(lexer)) {
              lexer.advance();
              let delegate = false;
              if (lexer.peek() && lexer.peek().type.label === '*') {
                lexer.advance();
                delegate = true;
              }
              frames.push({ kind: 'yield', tok: t, delegate });
              startMode('assign');
              continue;
            }
            if (lexer.inGenerator > 0) {
              lexer.advance();
              deliver(mkYieldExpression(null, t, false));
              continue;
            }
          }
          frames.push({ kind: 'assign', innerFrames: [], pendingTests: 0 });
          startMode('binary');
          continue;
        }
        if (curMode === 'binary') {
          frames.push({ kind: 'binary', output: [], ops: [] });
          startMode('operand');
          continue;
        }
        if (curMode === 'operand') {
          const prefixes = [];
          const pendingNew = [];
          let metaPrimary = null;
          while (true) {
            const t = lexer.peek();
            if (!t || lexer.eof()) break;
            if (t.type.label === 'new') {
              lexer.advance();
              const afterNew = lexer.peek();
              if (afterNew && afterNew.type.label === '.') {
                lexer.advance();
                const metaTok = lexer.peek();
                if (metaTok && metaTok.type.label === 'name') lexer.advance();
                metaPrimary = {
                  type: 'MetaProperty',
                  meta: mkIdentifier('new', t),
                  property: mkIdentifier((metaTok && metaTok.value) || 'target', metaTok || t),
                  loc: t.loc && metaTok && metaTok.loc
                    ? { start: t.loc.start, end: metaTok.loc.end }
                    : (t.loc ? { start: t.loc.start, end: t.loc.end } : null),
                  start: t.start,
                  end: metaTok ? metaTok.end : t.end,
                };
                break;
              }
              pendingNew.push({ tok: t });
              continue;
            }
            if (t.type.label === 'name' && t.value === 'await' && isAwaitOperandStart(lexer)) {
              prefixes.push({ kind: 'await', tok: t });
              lexer.advance();
              continue;
            }
            const isLiteralToken =
              t.type.label === 'string' || t.type.label === 'num' ||
              t.type.label === 'regexp' || t.type.label === 'template';
            if (!isLiteralToken &&
                (UNARY_PREFIX.has(t.type.label) || UNARY_PREFIX.has(t.value))) {
              const op = t.type.label === 'name' ? t.value : (t.value || t.type.label);
              const realOp = (op === '+/-') ? t.value : op;
              prefixes.push({ kind: 'unary', op: realOp, tok: t });
              lexer.advance();
              continue;
            }
            if (t.type.label === '++/--') {
              prefixes.push({ kind: 'update_prefix', op: t.value, tok: t });
              lexer.advance();
              continue;
            }
            break;
          }
          frames.push({ kind: 'operand', prefixes, pendingNew, base: null });
          if (metaPrimary) {
            deliver(metaPrimary);
          } else {
            startMode('primary');
          }
          continue;
        }
        if (curMode === 'primary') {
          let t = lexer.peek();
          if (!t || lexer.eof()) throw parseError(lexer, 'unexpected end of input');
          if (t.type.label === '/' || t.type.label === '/=') {
            t = lexer.relexRegExp();
          }
          const label = t.type.label;
          if (label === 'num') {
            lexer.advance();
            deliver(mkLiteral(t.value, formatLiteralRaw(t.value), t));
            continue;
          }
          if (label === 'string') {
            lexer.advance();
            deliver(mkLiteral(t.value, JSON.stringify(t.value), t));
            continue;
          }
          if (label === 'regexp') {
            lexer.advance();
            const v = t.value;
            const raw = '/' + (v && v.pattern) + '/' + (v && v.flags || '');
            deliver(mkLiteral(v, raw, t));
            continue;
          }
          if (label === 'true') { lexer.advance(); deliver(mkLiteral(true, 'true', t)); continue; }
          if (label === 'false') { lexer.advance(); deliver(mkLiteral(false, 'false', t)); continue; }
          if (label === 'null') { lexer.advance(); deliver(mkLiteral(null, 'null', t)); continue; }
          if (label === 'this') { lexer.advance(); deliver(mkThisExpression(t)); continue; }
          if (label === 'super') {
            lexer.advance();
            deliver({ type: 'Super', loc: t.loc ? { start: t.loc.start, end: t.loc.end } : null, start: t.start, end: t.end });
            continue;
          }
          // Dynamic `import(url)` or `import.meta`.
          if (label === 'import' && lexer.peek2() &&
              (lexer.peek2().type.label === '(' || lexer.peek2().type.label === '.')) {
            lexer.advance();
            if (lexer.peek() && lexer.peek().type.label === '.') {
              lexer.advance();
              const propTok = lexer.peek();
              if (propTok && propTok.type.label === 'name') lexer.advance();
              deliver({
                type: 'MetaProperty',
                meta: mkIdentifier('import', t),
                property: mkIdentifier((propTok && propTok.value) || 'meta', propTok || t),
                loc: t.loc && propTok && propTok.loc
                  ? { start: t.loc.start, end: propTok.loc.end }
                  : (t.loc ? { start: t.loc.start, end: t.loc.end } : null),
                start: t.start,
                end: propTok ? propTok.end : t.end,
              });
              continue;
            }
            deliver(mkIdentifier('import', t));
            continue;
          }
          // ES2022 private brand check `#field in obj`:
          if (label === 'privateId') {
            lexer.advance();
            deliver({
              type: 'PrivateIdentifier',
              name: '#' + (t.value || ''),
              loc: t.loc ? { start: t.loc.start, end: t.loc.end } : null,
              start: t.start,
              end: t.end,
            });
            continue;
          }
          if (label === 'name' && t.value === 'async' && isAsyncFunctionStart(lexer)) {
            lexer.advance();
            frames.push({ kind: 'mark_async', startTok: t });
            startMode('primary');
            continue;
          }
          if (label === 'name') {
            const next = lexer.peek2();
            if (!lexer.hasNewlineBeforePeek2() && next && next.type.label === '=>') {
              lexer.advance();
              lexer.advance();
              startArrowAfterFatArrow([mkIdentifier(t.value, t)], t);
              continue;
            }
            lexer.advance();
            deliver(mkIdentifier(t.value, t));
            continue;
          }
          if (label === 'function') {
            let isAsync = false;
            let fnStart = t;
            if (frames.length > 0 && frames[frames.length - 1].kind === 'mark_async') {
              const af = frames.pop();
              isAsync = true;
              fnStart = af.startTok;
            }
            lexer.advance();
            let isGenerator = false;
            if (lexer.peek() && lexer.peek().type.label === '*') {
              lexer.advance();
              isGenerator = true;
            }
            let id = null;
            if (lexer.peek() && lexer.peek().type.label === 'name') {
              const idTok = lexer.advance();
              id = mkIdentifier(idTok.value, idTok);
            }
            expect(lexer, '(');
            const params = parseParamList(lexer);
            expect(lexer, ')');
            const body = parseClassMethodBody(lexer, isAsync, isGenerator);
            deliver(mkFunctionExpression(id, params, body, isAsync, isGenerator, fnStart));
            continue;
          }
          if (label === 'class') {
            lexer.advance();
            let id = null;
            const nameTok = lexer.peek();
            if (nameTok && nameTok.type.label === 'name') {
              lexer.advance();
              id = mkIdentifier(nameTok.value, nameTok);
            }
            if (lexer.peek() && lexer.peek().type.label === 'extends') {
              lexer.advance();
              frames.push({ kind: 'class_extends', startTok: t, id, savedNoIn: noIn });
              noIn = false;
              startMode('operand');
              continue;
            }
            const body = parseClassBody(lexer);
            const node = mkClassDeclaration(id, null, body, t);
            node.type = 'ClassExpression';
            deliver(node);
            continue;
          }
          if (label === '(') {
            lexer.advance();
            if (lexer.peek() && lexer.peek().type.label === ')') {
              lexer.advance();
              if (!lexer.hasNewlineBefore() && lexer.peek() && lexer.peek().type.label === '=>') {
                lexer.advance();
                startArrowAfterFatArrow([], t);
                continue;
              }
              throw parseError(lexer, '`()` is not a valid expression');
            }
            const parenFrame = { kind: 'paren', startTok: t, items: [], savedNoIn: noIn };
            frames.push(parenFrame);
            noIn = false;
            stepParenNext(parenFrame);
            continue;
          }
          if (label === '[') {
            lexer.advance();
            const arrFrame = { kind: 'array', startTok: t, elements: [], spreadTok: null, savedNoIn: noIn };
            frames.push(arrFrame);
            noIn = false;
            stepArrayNext(arrFrame);
            continue;
          }
          if (label === '{') {
            lexer.advance();
            const objFrame = { kind: 'object', startTok: t, properties: [], propMeta: null, savedNoIn: noIn };
            frames.push(objFrame);
            noIn = false;
            stepObjectNext(objFrame);
            continue;
          }
          if (label === '`') {
            lexer.advance();
            const tplFrame = { kind: 'template', startTok: t, quasis: [], expressions: [], savedNoIn: noIn };
            frames.push(tplFrame);
            noIn = false;
            stepTemplateNext(tplFrame);
            continue;
          }
          // Unknown primary -> UnimplementedExpression.
          const startTok = lexer.advance();
          let endTok = startTok;
          if (startTok.type.label === '[' || startTok.type.label === '{') {
            const opener = startTok.type.label;
            const closer = opener === '[' ? ']' : '}';
            let depth = 1;
            while (!lexer.eof() && depth > 0) {
              const t2 = lexer.advance();
              endTok = t2;
              if (t2.type.label === opener) depth++;
              else if (t2.type.label === closer) depth--;
            }
          }
          deliver(mkUnimplementedExpression(label, startTok, endTok));
          continue;
        }
      }

      if (hasVal) {
        if (frames.length === 0) return val;
        const curVal = val;
        hasVal = false;
        val = null;
        const frame = frames[frames.length - 1];

        switch (frame.kind) {
          case 'mark_async': {
            frames.pop();
            if (curVal && (curVal.type === 'FunctionExpression' ||
                           curVal.type === 'ArrowFunctionExpression')) {
              curVal.async = true;
            }
            deliver(curVal);
            break;
          }
          case 'arrow_expr': {
            frames.pop();
            lexer.inAsync = frame.savedInAsync;
            lexer.inGenerator = frame.savedInGen;
            const node = mkArrowFunctionExpression(frame.params, curVal, true, frame.startTok);
            node.async = frame.isAsync;
            deliver(node);
            break;
          }
          case 'class_extends': {
            frames.pop();
            noIn = frame.savedNoIn;
            const body = parseClassBody(lexer);
            const node = mkClassDeclaration(frame.id, curVal, body, frame.startTok);
            node.type = 'ClassExpression';
            deliver(node);
            break;
          }
          case 'computed_member': {
            const closeTok = expect(lexer, ']');
            noIn = frame.savedNoIn;
            frames.pop();
            const opFrame = frames[frames.length - 1];
            const mem = mkMember(opFrame.base, curVal, true, closeTok);
            if (frame.optional) mem.optional = true;
            opFrame.base = mem;
            runOperandPostfix(opFrame);
            break;
          }
          case 'tagged_template': {
            frames.pop();
            const opFrame = frames[frames.length - 1];
            const strings = mkArrayExpression(
              (curVal.quasis || []).map(q => mkLiteral(
                q.value ? q.value.cooked : '',
                JSON.stringify(q.value ? q.value.cooked : ''), frame.tagTok)),
              frame.tagTok, frame.tagTok);
            strings._templateRaw = (curVal.quasis || []).map(q =>
              q.value && q.value.raw != null ? q.value.raw : (q.value ? q.value.cooked : ''));
            opFrame.base = mkCall(opFrame.base, [strings].concat(curVal.expressions || []), curVal.end);
            runOperandPostfix(opFrame);
            break;
          }
          case 'call_args': {
            frame.args.push(frame.spreadTok ? mkSpreadElement(curVal, frame.spreadTok) : curVal);
            frame.spreadTok = null;
            if (lexer.peek() && lexer.peek().type.label === ',') {
              lexer.advance();
              if (lexer.peek() && lexer.peek().type.label === ')') {
                finishCallArgs(frame);
              } else {
                stepCallArgsNext(frame);
              }
            } else {
              finishCallArgs(frame);
            }
            break;
          }
          case 'paren': {
            frame.items.push(curVal);
            if (lexer.peek() && lexer.peek().type.label === ',') {
              lexer.advance();
              if (lexer.peek() && lexer.peek().type.label === ')') {
                finishParen(frame);
              } else {
                stepParenNext(frame);
              }
            } else {
              finishParen(frame);
            }
            break;
          }
          case 'array': {
            frame.elements.push(frame.spreadTok ? mkSpreadElement(curVal, frame.spreadTok) : curVal);
            frame.spreadTok = null;
            if (lexer.peek() && lexer.peek().type.label === ',') lexer.advance();
            stepArrayNext(frame);
            break;
          }
          case 'object': {
            const pm = frame.propMeta;
            frame.propMeta = null;
            if (pm.kind === 'spread') {
              frame.properties.push(mkSpreadElement(curVal, pm.tok));
              if (lexer.peek() && lexer.peek().type.label === ',') lexer.advance();
              stepObjectNext(frame);
            } else if (pm.kind === 'accessor_computed_key') {
              expect(lexer, ']');
              expect(lexer, '(');
              const params = parseParamList(lexer);
              expect(lexer, ')');
              const body = parseClassMethodBody(lexer, false, false);
              const fnExpr = mkFunctionExpression(null, params, body, false, false, pm.openTok);
              frame.properties.push(mkProperty(
                curVal, fnExpr, pm.accessorKind, false, true, false, pm.tok));
              if (lexer.peek() && lexer.peek().type.label === ',') lexer.advance();
              stepObjectNext(frame);
            } else if (pm.kind === 'computed_key') {
              expect(lexer, ']');
              if (pm.isAsync || pm.isGenerator || (lexer.peek() && lexer.peek().type.label === '(')) {
                expect(lexer, '(');
                const params = parseParamList(lexer);
                expect(lexer, ')');
                const body = parseClassMethodBody(lexer, pm.isAsync, pm.isGenerator);
                const fnExpr = mkFunctionExpression(null, params, body, pm.isAsync, pm.isGenerator, pm.tok);
                frame.properties.push(mkProperty(curVal, fnExpr, 'init', false, true, true, pm.tok));
                if (lexer.peek() && lexer.peek().type.label === ',') lexer.advance();
                stepObjectNext(frame);
              } else {
                expect(lexer, ':');
                frame.propMeta = { kind: 'prop_val', key: curVal, shorthand: false, computed: true, tok: pm.tok };
                startMode('assign');
              }
            } else if (pm.kind === 'prop_val') {
              frame.properties.push(mkProperty(pm.key, curVal, 'init', pm.shorthand, pm.computed, false, pm.tok));
              if (lexer.peek() && lexer.peek().type.label === ',') lexer.advance();
              stepObjectNext(frame);
            } else if (pm.kind === 'cover_init') {
              frame.properties.push(mkProperty(
                pm.ident, mkAssignmentPattern(pm.ident, curVal), 'init', true, false, false, pm.tok));
              if (lexer.peek() && lexer.peek().type.label === ',') lexer.advance();
              stepObjectNext(frame);
            }
            break;
          }
          case 'template': {
            frame.expressions.push(curVal);
            expect(lexer, '}');
            stepTemplateNext(frame);
            break;
          }
          case 'operand': {
            frame.base = curVal;
            runOperandPostfix(frame);
            break;
          }
          case 'binary': {
            frame.output.push(curVal);
            const t = lexer.peek();
            const opStr = tokenAsBinOp(t);
            if (opStr) {
              const info = BINOP_PRECEDENCE[opStr];
              const prec = info.prec;
              const rightAssoc = RIGHT_ASSOC.has(opStr);
              while (frame.ops.length > 0) {
                const top = frame.ops[frame.ops.length - 1];
                const shouldReduce = rightAssoc ? top.prec > prec : top.prec >= prec;
                if (!shouldReduce) break;
                frame.ops.pop();
                const right = frame.output.pop();
                const left = frame.output.pop();
                frame.output.push(mkBinary(top.nodeType, top.op, left, right));
              }
              frame.ops.push({ op: opStr, prec, nodeType: info.nodeType, rightAssoc });
              lexer.advance();
              startMode('operand');
            } else {
              while (frame.ops.length > 0) {
                const top = frame.ops.pop();
                const right = frame.output.pop();
                const left = frame.output.pop();
                frame.output.push(mkBinary(top.nodeType, top.op, left, right));
              }
              if (frame.output.length !== 1) {
                throw parseError(lexer, 'internal: expression parser left ' + frame.output.length + ' operands');
              }
              frames.pop();
              deliver(frame.output[0]);
            }
            break;
          }
          case 'yield': {
            frames.pop();
            deliver(mkYieldExpression(curVal, frame.tok, frame.delegate));
            break;
          }
          case 'assign': {
            let value = curVal;
            const t = lexer.peek();
            if (t && !lexer.eof()) {
              const label = t.type.label;
              const isNonAssignToken =
                label === 'name' || label === 'string' || label === 'num' ||
                label === 'regexp' || label === 'template';
              if (!isNonAssignToken && (ASSIGN_OPS.has(label) || ASSIGN_OPS.has(t.value))) {
                const op = t.value || label;
                frame.innerFrames.push({ kind: 'assign', op, lhs: value });
                lexer.advance();
                // RHS of `=` can itself start with `yield` (`a = yield b`).
                const nt = lexer.peek();
                if (nt && nt.type.label === 'name' && nt.value === 'yield' &&
                    (isYieldOperandStart(lexer) || lexer.inGenerator > 0)) {
                  startMode('assign');
                } else {
                  startMode('binary');
                }
                break;
              }
              if (label === '?') {
                frame.innerFrames.push({ kind: 'ternary-test', test: value });
                frame.pendingTests++;
                lexer.advance();
                const nt = lexer.peek();
                if (nt && nt.type.label === 'name' && nt.value === 'yield' &&
                    (isYieldOperandStart(lexer) || lexer.inGenerator > 0)) {
                  startMode('assign');
                } else {
                  startMode('binary');
                }
                break;
              }
              if (label === ':' && frame.pendingTests > 0) {
                while (frame.innerFrames.length > 0 &&
                       frame.innerFrames[frame.innerFrames.length - 1].kind !== 'ternary-test') {
                  const top = frame.innerFrames.pop();
                  if (top.kind === 'assign') {
                    value = mkAssign(top.op, top.lhs, value);
                  } else if (top.kind === 'ternary-alt') {
                    value = mkConditional(top.test, top.consequent, value);
                  }
                }
                const testFrame = frame.innerFrames.pop();
                frame.pendingTests--;
                frame.innerFrames.push({ kind: 'ternary-alt', test: testFrame.test, consequent: value });
                lexer.advance();
                const nt = lexer.peek();
                if (nt && nt.type.label === 'name' && nt.value === 'yield' &&
                    (isYieldOperandStart(lexer) || lexer.inGenerator > 0)) {
                  startMode('assign');
                } else {
                  startMode('binary');
                }
                break;
              }
            }
            while (frame.innerFrames.length > 0) {
              const top = frame.innerFrames[frame.innerFrames.length - 1];
              if (top.kind === 'assign') {
                frame.innerFrames.pop();
                value = mkAssign(top.op, top.lhs, value);
                continue;
              }
              if (top.kind === 'ternary-alt') {
                frame.innerFrames.pop();
                value = mkConditional(top.test, top.consequent, value);
                continue;
              }
              if (top.kind === 'ternary-test') {
                throw parseError(lexer, 'ternary conditional missing `:`');
              }
              break;
            }
            frames.pop();
            deliver(value);
            break;
          }
          case 'comma': {
            frame.items.push(curVal);
            if (lexer.peek() && lexer.peek().type.label === ',') {
              lexer.advance();
              startMode('assign');
            } else {
              frames.pop();
              deliver(frame.items.length === 1 ? frame.items[0] : mkSequenceExpression(frame.items));
            }
            break;
          }
          default:
            throw parseError(lexer, 'internal: unknown expression frame ' + frame.kind);
        }
      }
    }
  } finally {
    noIn = outerNoIn;
    lexer.inAsync = outerInAsync;
    lexer.inGenerator = outerInGen;
  }
}

// toBindingPattern — reinterpret an expression parsed under the
// parenthesised cover grammar as a binding pattern, so
// `({a: x = 1, ...rest}) => …` yields real ObjectPattern /
// AssignmentPattern / RestElement nodes.
//
// Rewrites node types in place, driven by an explicit work stack
// rather than recursion: a pattern can nest arbitrarily deep
// (`([[[[x]]]]) => 0`), and nothing in this parser is allowed to
// grow the JavaScript call stack with the input.
function toBindingPattern(node) {
  const stack = [node];
  while (stack.length > 0) {
    const n = stack.pop();
    if (!n || typeof n !== 'object') continue;
    if (n.type === 'ArrayExpression') {
      n.type = 'ArrayPattern';
      for (const el of n.elements || []) if (el) stack.push(el);
      continue;
    }
    if (n.type === 'ObjectExpression') {
      n.type = 'ObjectPattern';
      for (const pr of n.properties || []) {
        if (!pr) continue;
        if (pr.type === 'SpreadElement') { stack.push(pr); continue; }
        if (pr.value) stack.push(pr.value);
      }
      continue;
    }
    if (n.type === 'SpreadElement') {
      n.type = 'RestElement';
      if (n.argument) stack.push(n.argument);
      continue;
    }
    if (n.type === 'RestElement') {
      if (n.argument) stack.push(n.argument);
      continue;
    }
    // `(a = 1) => …`: an assignment in parameter position is a
    // default value. Only the target side is a pattern.
    if (n.type === 'AssignmentExpression' && n.operator === '=') {
      n.type = 'AssignmentPattern';
      if (n.left) stack.push(n.left);
      continue;
    }
    if (n.type === 'AssignmentPattern') {
      if (n.left) stack.push(n.left);
      continue;
    }
    // Identifier / MemberExpression need no rewriting.
  }
  return node;
}

function mkTemplateLiteral(quasis, expressions, startTok, endTok) {
  const last = endTok || quasis[quasis.length - 1];
  return {
    type: 'TemplateLiteral',
    quasis,
    expressions,
    loc: startTok && startTok.loc
      ? { start: startTok.loc.start,
          end: last && last.loc ? last.loc.end : startTok.loc.end }
      : null,
    start: startTok ? startTok.start : 0,
    end:   last ? last.end : 0,
  };
}

function mkTemplateElement(cooked, tail, tok, raw) {
  return {
    type: 'TemplateElement',
    value: { cooked, raw: raw != null ? raw : cooked },
    tail: !!tail,
    loc: tok && tok.loc ? { start: tok.loc.start, end: tok.loc.end } : null,
    start: tok ? tok.start : 0,
    end:   tok ? tok.end : 0,
  };
}

// parseClassBody — parses `{ member* }` where each member is:
//   constructor ( params ) { body }
//   method_name ( params ) { body }
//   static method_name ( params ) { body }
//   get name ( ) { body }            (unimplemented — opaque)
//   set name ( v ) { body }          (unimplemented — opaque)
//   fieldName = expr ;               (field init — unimplemented)
//   #privateName                     (private — unimplemented)
function parseClassBody(lexer) {
  const openTok = lexer.peek();
  expect(lexer, '{');
  const members = [];
  while (!lexer.eof() && lexer.peek().type.label !== '}') {
    // Skip stray semicolons (empty members are legal).
    if (lexer.peek().type.label === ';') {
      lexer.advance();
      continue;
    }
    const m = parseClassMember(lexer);
    if (m) members.push(m);
  }
  expect(lexer, '}');
  return mkClassBody(members, openTok);
}

function parseClassMethodBody(lexer, isAsync, isGenerator) {
  const savedAsync = lexer.inAsync;
  const savedGen = lexer.inGenerator;
  lexer.inAsync = isAsync ? 1 : 0;
  lexer.inGenerator = isGenerator ? 1 : 0;
  try {
    return parseStatement(lexer);
  } finally {
    lexer.inAsync = savedAsync;
    lexer.inGenerator = savedGen;
  }
}

function parseClassMember(lexer) {
  const startTok = lexer.peek();
  if (!startTok || lexer.eof()) return null;
  let isStatic = false;
  let isAsync = false;
  let isGenerator = false;

  // `static` prefix or ES2022 `static { ... }` initialization block.
  // `static` is a member name (NOT a modifier) when followed by
  // `(`, `=`, `;`, or `}` (`static() {}`, `static = 1;`, `static;`).
  if (startTok.type.label === 'name' && startTok.value === 'static') {
    const next = lexer.peek2();
    if (next && next.type.label === '{') {
      lexer.advance(); // consume `static`
      const block = parseClassMethodBody(lexer, false, false);
      return mkStaticBlock(block && block.body ? block.body : [], startTok, block);
    }
    if (next && next.type.label !== '(' && next.type.label !== '=' &&
        next.type.label !== ';' && next.type.label !== '}' &&
        next.type.label !== 'eof') {
      lexer.advance();
      isStatic = true;
    }
  }

  // `async` modifier: `async m() {}`, `async *m() {}`, `async [k]() {}`.
  // Per spec `[no LineTerminator here]` after `async`; and if followed
  // by `(`, `=`, `;`, or `}`, `async` is the member's own name.
  if (lexer.peek() && lexer.peek().type.label === 'name' &&
      lexer.peek().value === 'async' && !lexer.hasNewlineBeforePeek2()) {
    const next = lexer.peek2();
    if (next && next.type.label !== '(' && next.type.label !== '=' &&
        next.type.label !== ';' && next.type.label !== '}' &&
        next.type.label !== 'eof') {
      lexer.advance();
      isAsync = true;
    }
  }

  // Generator modifier: `*m() {}`, `*[k]() {}`, `async *m() {}`.
  if (lexer.peek() && lexer.peek().type.label === '*') {
    lexer.advance();
    isGenerator = true;
  }

  // Private member: lex.js tokenises `#name` as a single
  // `privateId` token with value = the bare name. We prefix
  // it with `#` and treat it as a normal identifier for all
  // subsequent stages — GetProp / SetProp on `#foo` are
  // indistinguishable from other property accesses at the IR
  // level, which is what we need for taint tracking.
  const t = lexer.peek();
  if (!t || lexer.eof()) return null;
  let privatePrefix = '';
  if (t.type.label === 'privateId') {
    // Leave the token for parseClassMember's name-consumption
    // branch below; the memberName will use the '#' prefix.
    privatePrefix = '#';
  }
  // Getter / setter: `get name() { body }`, `set name(v) { body }`,
  // including `get #x()`, `get default()`, `get [k]()`, `get "a"()`.
  // Stored on the instance under a mangled key `__get_<name>__`
  // or `__set_<name>__` so the method body is walked and accessors
  // dispatch properly at property read/write time.
  if (!privatePrefix && !isAsync && !isGenerator &&
      t.type.label === 'name' && (t.value === 'get' || t.value === 'set') &&
      !lexer.hasNewlineBeforePeek2()) {
    const next = lexer.peek2();
    if (next && next.type.label !== '(' && next.type.label !== '=' &&
        next.type.label !== ';' && next.type.label !== '}' &&
        next.type.label !== 'eof') {
      const accessorKind = t.value;
      if (next.type.label === '[') {
        lexer.advance(); // consume `get`/`set`
        const openTok = lexer.advance(); // consume `[`
        const keyExpr = withInAllowed(() => parseExpression(lexer));
        expect(lexer, ']');
        expect(lexer, '(');
        const params = parseParamList(lexer);
        expect(lexer, ')');
        const body = parseClassMethodBody(lexer, false, false);
        return mkMethodDefinition(
          keyExpr,
          mkFunctionExpression(null, params, body, false, false, openTok),
          accessorKind, isStatic, openTok, true);
      }
      if (next.type.label === 'name' || next.type.label === 'privateId' ||
          next.type.label === 'string' || next.type.label === 'num' ||
          next.type.keyword) {
        lexer.advance();
        const nameTok = lexer.advance();
        expect(lexer, '(');
        const params = parseParamList(lexer);
        expect(lexer, ')');
        const body = parseClassMethodBody(lexer, false, false);
        const rawProp = (nameTok.type.label === 'privateId' ? '#' : '') +
          String(nameTok.value != null ? nameTok.value : nameTok.type.label);
        const mangledName = '__' + accessorKind + '_' + rawProp + '__';
        return mkMethodDefinition(
          mkIdentifier(mangledName, nameTok),
          mkFunctionExpression(null, params, body, false, false, nameTok),
          'method',
          isStatic, nameTok);
      }
    }
  }
  // Computed member name: `[Symbol.iterator]() { … }` or computed
  // field `[k] = 1;` / `[k];`.
  if (lexer.peek() && lexer.peek().type.label === '[') {
    const openTok = lexer.advance();
    const keyExpr = withInAllowed(() => parseExpression(lexer));
    expect(lexer, ']');
    if (lexer.peek() && lexer.peek().type.label === '(') {
      lexer.advance();
      const params = parseParamList(lexer);
      expect(lexer, ')');
      const body = parseClassMethodBody(lexer, isAsync, isGenerator);
      return mkMethodDefinition(
        keyExpr,
        mkFunctionExpression(null, params, body, isAsync, isGenerator, openTok),
        'method', isStatic, openTok, true);
    }
    let init = null;
    if (lexer.peek() && lexer.peek().type.label === '=') {
      lexer.advance();
      init = parseExpression(lexer);
    }
    if (lexer.peek() && lexer.peek().type.label === ';') lexer.advance();
    return mkFieldDefinition(keyExpr, init, isStatic, openTok, true);
  }
  const memberTok = lexer.peek();
  // Reserved words are legal member names — `delete(t) {}`,
  // `new()`, `class` — and d3 ships exactly that. Skipping the
  // token desynchronised the class body and lost every member
  // after it.
  if (memberTok.type.label !== 'name' &&
      memberTok.type.label !== 'privateId' &&
      memberTok.type.label !== 'string' &&
      memberTok.type.label !== 'num' &&
      !memberTok.type.keyword) {
    lexer.advance();
    return null;
  }
  const nameTok = lexer.advance();
  const memberName = privatePrefix +
    String(nameTok.value != null ? nameTok.value : nameTok.type.label);
  const afterName = lexer.peek();
  // Method: `name ( params ) { body }` (or `#name (...)` for
  // private methods).
  if (afterName && afterName.type.label === '(') {
    lexer.advance();
    const params = parseParamList(lexer);
    expect(lexer, ')');
    const body = parseClassMethodBody(lexer, isAsync, isGenerator);
    return mkMethodDefinition(
      mkIdentifier(memberName, nameTok),
      mkFunctionExpression(null, params, body, isAsync, isGenerator, nameTok),
      memberName === 'constructor' && !isStatic ? 'constructor' : 'method',
      isStatic, nameTok);
  }
  // Field: `name = expr ;` or `name ;` (or `#name = expr ;`).
  let init = null;
  if (afterName && afterName.type.label === '=') {
    lexer.advance();
    init = parseExpression(lexer);
  }
  if (lexer.peek() && lexer.peek().type.label === ';') lexer.advance();
  return mkFieldDefinition(
    mkIdentifier(memberName, nameTok),
    init, isStatic, nameTok, false);
}

function skipBalanced(lexer, open, close) {
  expect(lexer, open);
  let depth = 1;
  while (!lexer.eof() && depth > 0) {
    const t = lexer.advance();
    if (t.type.label === open) depth++;
    else if (t.type.label === close) depth--;
  }
}

function mkClassDeclaration(id, superClass, body, tok) {
  return {
    type: 'ClassDeclaration',
    id,
    superClass,
    body,
    loc: tok && tok.loc && body && body.loc
      ? { start: tok.loc.start, end: body.loc.end }
      : null,
    start: tok ? tok.start : 0,
    end:   body ? body.end : 0,
  };
}

function mkClassBody(members, tok) {
  return {
    type: 'ClassBody',
    body: members,
    loc: tok && tok.loc ? { start: tok.loc.start, end: tok.loc.end } : null,
    start: tok ? tok.start : 0,
    end:   tok ? tok.end : 0,
  };
}

function mkStaticBlock(body, tok, endNode) {
  return {
    type: 'StaticBlock',
    body,
    loc: tok && tok.loc && endNode && endNode.loc
      ? { start: tok.loc.start, end: endNode.loc.end }
      : (tok && tok.loc ? { start: tok.loc.start, end: tok.loc.end } : null),
    start: tok ? tok.start : 0,
    end:   endNode ? endNode.end : (tok ? tok.end : 0),
  };
}

function mkMethodDefinition(key, value, kind, isStatic, tok, computed) {
  return {
    type: 'MethodDefinition',
    key,
    value,                         // FunctionExpression
    kind,                          // 'method' | 'constructor' | 'get' | 'set'
    static: !!isStatic,
    computed: !!computed,
    loc: tok && tok.loc && value && value.loc
      ? { start: tok.loc.start, end: value.loc.end }
      : null,
    start: tok ? tok.start : 0,
    end:   value ? value.end : 0,
  };
}

function mkFieldDefinition(key, value, isStatic, tok, computed) {
  return {
    type: 'PropertyDefinition',
    key,
    value,                         // Expression or null
    static: !!isStatic,
    computed: !!computed,
    loc: tok && tok.loc ? { start: tok.loc.start, end: (value && value.loc ? value.loc.end : tok.loc.end) } : null,
    start: tok ? tok.start : 0,
    end:   value ? value.end : (tok ? tok.end : 0),
  };
}

function mkFunctionExpression(id, params, body, isAsync, isGenerator, tok) {
  return {
    type: 'FunctionExpression',
    id,
    params,
    body,
    async: !!isAsync,
    generator: !!isGenerator,
    loc: tok && tok.loc && body && body.loc
      ? { start: tok.loc.start, end: body.loc.end }
      : null,
    start: tok ? tok.start : 0,
    end:   body ? body.end : 0,
  };
}

function parseArrowBody(lexer, params, startTok) {
  const t = lexer.peek();
  if (t && t.type.label === '{') {
    // Block-body arrow: parse a BlockStatement. We reuse the
    // statement parser's block-body machinery by invoking
    // parseStatement on the `{` token.
    //
    // parseStatement drives its own task loop; it returns a
    // BlockStatement node.
    const block = parseStatement(lexer);
    return mkArrowFunctionExpression(params, block, false, startTok);
  }
  // Expression-body arrow: parse an AssignmentExpression
  // (matches the ES grammar for concise arrow bodies).
  const body = parseExpression(lexer);
  return mkArrowFunctionExpression(params, body, true, startTok);
}

// exprToArrowParams — convert an expression parsed inside
// `(...)` into an arrow-function parameter list. The grammar
// requires each element to be either an Identifier,
// AssignmentPattern (for defaults), RestElement, or a
// destructuring pattern. We support the identifier case
// precisely; other shapes raise an error. Destructuring and
// default-params land in later Wave 5 sub-waves.
//
// The input is a SequenceExpression (for `(a, b)`), a single
// Identifier (for `(a)`), or something else (error).
function exprToArrowParams(expr) {
  if (!expr) return [];
  if (expr.type === 'Identifier') return [expr];
  if (expr.type === 'SequenceExpression') {
    const out = [];
    for (const e of expr.expressions) {
      if (e.type !== 'Identifier') {
        throw new Error('arrow parameter must be an identifier (got ' + e.type + ')');
      }
      out.push(e);
    }
    return out;
  }
  throw new Error('arrow parameter list must be identifiers (got ' + expr.type + ')');
}

function mkSpreadElement(argument, tok) {
  const endLoc = nodeOuterEndLoc(argument);
  return {
    type: 'SpreadElement',
    argument,
    loc: tok && tok.loc && endLoc
      ? { start: tok.loc.start, end: endLoc }
      : null,
    start: tok ? tok.start : 0,
    end:   argument ? nodeOuterEnd(argument) : 0,
  };
}

function mkArrayExpression(elements, startTok, endTok) {
  return {
    type: 'ArrayExpression',
    elements,
    loc: startTok && startTok.loc && endTok && endTok.loc
      ? { start: startTok.loc.start, end: endTok.loc.end }
      : null,
    start: startTok ? startTok.start : 0,
    end:   endTok ? endTok.end : 0,
  };
}

function mkObjectExpression(properties, startTok, endTok) {
  return {
    type: 'ObjectExpression',
    properties,
    loc: startTok && startTok.loc && endTok && endTok.loc
      ? { start: startTok.loc.start, end: endTok.loc.end }
      : null,
    start: startTok ? startTok.start : 0,
    end:   endTok ? endTok.end : 0,
  };
}

function mkProperty(key, value, kind, shorthand, computed, method, tok) {
  const endLoc = nodeOuterEndLoc(value);
  return {
    type: 'Property',
    key,
    value,
    kind: kind || 'init',
    shorthand: !!shorthand,
    computed: !!computed,
    method: !!method,
    loc: tok && tok.loc && endLoc
      ? { start: tok.loc.start, end: endLoc }
      : null,
    start: tok ? tok.start : 0,
    end:   value ? nodeOuterEnd(value) : 0,
  };
}

function mkObjectPattern(properties, startTok) {
  const last = properties[properties.length - 1];
  return {
    type: 'ObjectPattern',
    properties,
    loc: startTok && startTok.loc
      ? { start: startTok.loc.start,
          end: (last && last.loc ? last.loc.end : startTok.loc.end) }
      : null,
    start: startTok ? startTok.start : 0,
    end:   last ? last.end : (startTok ? startTok.end : 0),
  };
}

function mkObjectPatternProperty(key, value, shorthand, tok, computed) {
  return {
    type: 'Property',
    key,
    value,
    kind: 'init',
    shorthand,
    computed: !!computed,
    method: false,
    loc: tok && tok.loc ? { start: tok.loc.start, end: (value.loc || tok.loc).end } : null,
    start: tok ? tok.start : 0,
    end:   value ? value.end : 0,
  };
}

function mkArrayPattern(elements, startTok) {
  const last = elements[elements.length - 1];
  return {
    type: 'ArrayPattern',
    elements,
    loc: startTok && startTok.loc
      ? { start: startTok.loc.start,
          end: (last && last.loc ? last.loc.end : startTok.loc.end) }
      : null,
    start: startTok ? startTok.start : 0,
    end:   last ? last.end : (startTok ? startTok.end : 0),
  };
}

function mkRestElement(argument, tok) {
  return {
    type: 'RestElement',
    argument,
    loc: tok && tok.loc && argument && argument.loc
      ? { start: tok.loc.start, end: argument.loc.end }
      : null,
    start: tok ? tok.start : 0,
    end:   argument ? argument.end : 0,
  };
}

function mkAssignmentPattern(left, right) {
  const endLoc = nodeOuterEndLoc(right);
  return {
    type: 'AssignmentPattern',
    left,
    right,
    loc: left && left.loc && endLoc
      ? { start: left.loc.start, end: endLoc }
      : null,
    start: left ? left.start : 0,
    end:   right ? nodeOuterEnd(right) : 0,
  };
}

// `yield x`. Modelled as an expression that EVALUATES its
// operand (so the operand's reads and sinks are analysed) but
// whose own value is supplied by the generator's consumer.
function mkYieldExpression(argument, tok, delegate) {
  const endLoc = argument ? nodeOuterEndLoc(argument) : (tok && tok.loc ? tok.loc.end : null);
  return {
    type: 'YieldExpression',
    argument: argument || null,
    delegate: !!delegate,
    loc: tok && tok.loc
      ? { start: tok.loc.start, end: endLoc || tok.loc.end }
      : null,
    start: tok ? tok.start : 0,
    end:   argument ? nodeOuterEnd(argument) : (tok ? tok.end : 0),
  };
}

// True when `async` here introduces a function rather than
// being an ordinary identifier named `async`.
//
// `async function` is unambiguous. The arrow forms are not:
// `async (1)` is a CALL to a function named `async`, while
// `async (a) => …` is an async arrow, and the two only diverge
// at the `=>` after the closing paren. One token of lookahead
// cannot see that far, so we run a throwaway tokenizer over the
// remaining source and skip balanced parens. Tokenizing (rather
// than scanning characters) is what keeps a `)` inside a string,
// comment or regex from being miscounted.
function isAsyncFunctionStart(lexer) {
  if (lexer.hasNewlineBeforePeek2()) return false;
  const n = lexer.peek2();
  if (!n) return false;
  if (n.type.label === 'function') return true;
  if (n.type.label !== '(' && n.type.label !== 'name') return false;
  return arrowFollows(lexer.source, n.start);
}

// Scan from `offset` — positioned at either `(` or a parameter
// name — and report whether the parameter list is followed by
// `=>` (with no LineTerminator before `=>`).
//
// No error handling here on purpose: a lexical error in the
// remaining source is a real error the main tokenizer will hit
// moments later, and swallowing it would turn a broken file
// into a silently mis-parsed one. It propagates to the
// parseModule boundary like any other lexical failure.
function arrowFollows(source, offset) {
  if (typeof source !== 'string') return false;
  const iter = createTokenizer(source.slice(offset));
  let depth = 0;
  let seen = 0;
  let prevTok = null;
  while (true) {
    const tok = iter.getToken();
    seen++;
    const l = tok.type.label;
    if (l === 'eof') return false;
    if (l === '(') { depth++; prevTok = tok; continue; }
    if (l === ')') {
      depth--;
      if (depth === 0) {
        const next = iter.getToken();
        if (next.type.label !== '=>') return false;
        if (tok.loc && next.loc && tok.loc.end.line !== next.loc.start.line) return false;
        return true;
      }
      if (depth < 0) return false;
      prevTok = tok;
      continue;
    }
    // Bare single-parameter form: `async x => …`. Exactly one
    // identifier may precede the arrow, with no newline before `=>`.
    if (depth === 0) {
      if (l === '=>') {
        if (prevTok && prevTok.loc && tok.loc &&
            prevTok.loc.end.line !== tok.loc.start.line) {
          return false;
        }
        return true;
      }
      if (seen === 1 && l === 'name') { prevTok = tok; continue; }
      return false;
    }
    prevTok = tok;
  }
}

// True when the token after `yield` can begin an operand. A
// bare `yield` (`yield;`, `yield)`, `yield}`, or `yield\n expr`)
// has none, and a variable actually NAMED `yield` in sloppy-mode
// code must keep working as an identifier.
function isYieldOperandStart(lexer) {
  if (lexer.hasNewlineBeforePeek2()) return false;
  const n = lexer.peek2();
  if (!n) return false;
  const l = n.type.label;
  if (l === ';' || l === ')' || l === '}' || l === ']' || l === ',' ||
      l === 'eof' || l === ':') return false;
  if (l === '=' || l === '.' || l === '++/--' || l === '?') return false;
  // Inside a generator function, `*` starts `yield* expr`, `/` starts
  // `yield /re/`, and unary `+`/`-` starts `yield -1`. Outside a
  // generator, binary operators mean `yield` is a plain identifier.
  if (lexer.inGenerator === 0) {
    if (tokenAsBinOp(n)) return false;
  }
  return true;
}

// True when `await` starts an AwaitExpression rather than being a
// regular identifier or function call `await(x)` in non-async code.
function isAwaitOperandStart(lexer) {
  const n = lexer.peek2();
  if (!n) return false;
  const l = n.type.label;
  if (l === ';' || l === ')' || l === '}' || l === ']' || l === ',' ||
      l === 'eof' || l === ':' || l === '=' || l === '.' ||
      l === '++/--' || l === '?') {
    return false;
  }
  // Inside an async function, `await` is always a keyword — `await(x)`
  // means `await (x)` and `await /re/` means awaiting a RegExp literal.
  if (lexer.inAsync > 0) return true;
  // Outside an async function (script / top-level): `await(x)` is a
  // function call to an identifier named `await`, and binary ops or
  // newlines treat `await` as a plain variable. Top-level `await expr`
  // (e.g. `await fetch(...)`) is still recognised when followed on the
  // same line by a non-call expression starter.
  if (l === '(') return false;
  if (lexer.hasNewlineBeforePeek2()) return false;
  if (tokenAsBinOp(n)) return false;
  return true;
}

function mkSequenceExpression(expressions) {
  const first = expressions[0];
  const last = expressions[expressions.length - 1];
  const startLoc = nodeOuterStartLoc(first);
  const endLoc = nodeOuterEndLoc(last);
  return {
    type: 'SequenceExpression',
    expressions,
    loc: startLoc && endLoc
      ? { start: startLoc, end: endLoc }
      : null,
    start: first ? nodeOuterStart(first) : 0,
    end:   last ? nodeOuterEnd(last) : 0,
  };
}

function mkArrowFunctionExpression(params, body, expression, startTok) {
  const endLoc = nodeOuterEndLoc(body);
  return {
    type: 'ArrowFunctionExpression',
    params,
    body,
    expression,                    // true iff body is a plain expression (not a block)
    async: false,
    generator: false,
    id: null,                      // arrows are anonymous
    loc: startTok && startTok.loc && endLoc
      ? { start: startTok.loc.start, end: endLoc }
      : null,
    start: startTok ? startTok.start : 0,
    end:   body ? nodeOuterEnd(body) : 0,
  };
}

function parsePrimary(lexer) {
  return runExprMachine(lexer, 'primary');
}

function expect(lexer, label) {
  const t = lexer.peek();
  if (!t || t.type.label !== label) {
    throw parseError(lexer, 'expected `' + label + '` but got `' + (t ? t.type.label : 'eof') + '`');
  }
  lexer.advance();
  return t;
}

function parseError(lexer, msg) {
  const t = lexer.peek();
  const prefix = lexer.filename ? lexer.filename + ': ' : '';
  const locStr = t && t.loc
    ? ('(' + t.loc.start.line + ':' + t.loc.start.column + ')')
    : '';
  return new Error(prefix + 'parse error: ' + msg + ' ' + locStr);
}

// --- Parse entry points -----------------------------------------------
//
// parseModule: full source → Program node. The current implementation
// handles the subset covered by docs/IR.md; any construct the parser
// doesn't yet recognise raises a syntax error that the caller
// handles (wrapping in a partial trace).

function parseModule(source, filename, options) {
  const opts = options || {};
  // createLexer() advances once to prime the token stream, so
  // a tokenizer error on the first character surfaces here. Both
  // createLexer and parseTopLevel propagate exceptions upward;
  // the boundary handler in index.js wraps them into a partial
  // trace warning so the consumer always sees what went wrong.
  const lexer = createLexer(source, filename);
  const body = parseTopLevel(lexer);
  const program = mkProgram(body, opts.sourceType || 'script');
  program._jsanalyzeFilename = filename;
  return program;
}

// Top-level: parse statements until EOF. Each statement is parsed
// by a dedicated function; none of them recurse into themselves.
// Block statements and function bodies are handled by explicit
// work stacks in parseStatement.
function parseTopLevel(lexer) {
  const stmts = [];
  while (!lexer.eof()) {
    const stmt = parseStatement(lexer);
    if (stmt) stmts.push(stmt);
    // Skip stray semicolons between statements.
    while (!lexer.eof() && lexer.peek().type.label === ';') lexer.advance();
  }
  return stmts;
}

// --- Operator precedence table ---------------------------------------
//
// Matches ECMAScript's binary operator precedence levels. Higher
// number = binds tighter. Logical operators produce LogicalExpression
// nodes; arithmetic / comparison produce BinaryExpression. The
// parser dispatches on the `nodeType` field to choose between them.
//
// Null-prototype map prevents identifiers like `constructor`,
// `toString`, or `valueOf` from matching `Object.prototype` keys.

const BINOP_PRECEDENCE = Object.freeze(Object.assign(Object.create(null), {
  '||':   { prec: 3, nodeType: 'LogicalExpression' },
  '??':   { prec: 3, nodeType: 'LogicalExpression' },
  '&&':   { prec: 4, nodeType: 'LogicalExpression' },
  '|':    { prec: 5, nodeType: 'BinaryExpression' },
  '^':    { prec: 6, nodeType: 'BinaryExpression' },
  '&':    { prec: 7, nodeType: 'BinaryExpression' },
  '==':   { prec: 8, nodeType: 'BinaryExpression' },
  '!=':   { prec: 8, nodeType: 'BinaryExpression' },
  '===':  { prec: 8, nodeType: 'BinaryExpression' },
  '!==':  { prec: 8, nodeType: 'BinaryExpression' },
  '<':    { prec: 9, nodeType: 'BinaryExpression' },
  '<=':   { prec: 9, nodeType: 'BinaryExpression' },
  '>':    { prec: 9, nodeType: 'BinaryExpression' },
  '>=':   { prec: 9, nodeType: 'BinaryExpression' },
  'in':   { prec: 9, nodeType: 'BinaryExpression' },
  'instanceof': { prec: 9, nodeType: 'BinaryExpression' },
  '<<':   { prec: 10, nodeType: 'BinaryExpression' },
  '>>':   { prec: 10, nodeType: 'BinaryExpression' },
  '>>>':  { prec: 10, nodeType: 'BinaryExpression' },
  '+':    { prec: 11, nodeType: 'BinaryExpression' },
  '-':    { prec: 11, nodeType: 'BinaryExpression' },
  '*':    { prec: 12, nodeType: 'BinaryExpression' },
  '/':    { prec: 12, nodeType: 'BinaryExpression' },
  '%':    { prec: 12, nodeType: 'BinaryExpression' },
  '**':   { prec: 13, nodeType: 'BinaryExpression' },  // right-associative
}));

// `**` is the only right-associative binary operator.
const RIGHT_ASSOC = new Set(['**']);

// Map lexer token labels to operator strings. The lexer exposes most
// operators via the `value` field, but keywords like `in` /
// `instanceof` have distinct labels. Rejects identifiers and
// literals immediately so `"+"`, `"="`, `constructor`, or `toString`
// are never misread as binary operators.
function tokenAsBinOp(t) {
  if (!t) return null;
  const label = t.type.label;
  if (label === 'name' || label === 'string' || label === 'num' ||
      label === 'regexp' || label === 'template' || label === 'privateId' ||
      label === 'eof') {
    return null;
  }
  // `for (c in a)`: inside the init slot `in` is not an operator,
  // it is the loop keyword. Swallowing it here parsed the header
  // as `for (<c in a>` and then demanded a `;`.
  if (label === 'in') return noIn ? null : 'in';
  if (label === 'instanceof') return 'instanceof';
  // Binary operators use the symbol itself as the label (or `value` as fallback).
  if (BINOP_PRECEDENCE[label]) return label;
  if (typeof t.value === 'string' && BINOP_PRECEDENCE[t.value]) return t.value;
  return null;
}

// Assignment operators recognised at the outermost layer of an
// expression. These are right-associative with respect to each
// other, so `a = b = c` parses as `a = (b = c)`.
const ASSIGN_OPS = new Set([
  '=', '+=', '-=', '*=', '/=', '%=', '**=',
  '<<=', '>>=', '>>>=', '&=', '|=', '^=',
  '&&=', '||=', '??=',
]);

// parseExpression — AssignmentExpression. Commas are NOT
// consumed here, because in most positions a comma is a
// separator (call arguments, array elements, declarator lists)
// rather than the comma operator.
function parseExpression(lexer) {
  return runExprMachine(lexer, 'assign');
}

// parseCommaExpression — the grammar's `Expression`: one or more
// assignment expressions joined by the comma OPERATOR. This is
// what belongs inside `if (…)`, `while (…)`, a `for` header's
// slots, and after `return` / `throw`.
function parseCommaExpression(lexer) {
  return runExprMachine(lexer, 'comma');
}

// The `for` header's init slot forbids the `in` operator, so
// that `for (c in a)` reads as a for-in loop rather than as a
// C-style loop whose init is the relational expression `c in a`.
// The flag is scoped to the init slot and cleared inside any
// bracketing, matching the grammar's [In] parameter.
let noIn = false;

function withNoIn(fn) {
  const saved = noIn;
  noIn = true;
  try { return fn(); } finally { noIn = saved; }
}

function withInAllowed(fn) {
  const saved = noIn;
  noIn = false;
  try { return fn(); } finally { noIn = saved; }
}

function parseAssignment(lexer) {
  return runExprMachine(lexer, 'assign');
}

function parseConditional(lexer) {
  return runExprMachine(lexer, 'assign');
}

function parseBinary(lexer) {
  return runExprMachine(lexer, 'binary');
}

// parseStatement — iterative statement parser.
//
// Two stacks:
//   tasks[]   — pending work items driving the parse
//   outputs[] — completed AST nodes waiting to be assembled
//
// Each task is a small record like `{ kind, ...context }`. The
// loop pops a task, runs the corresponding stepper, and may push
// follow-up tasks. Nested blocks, if-bodies, and function bodies
// produce more tasks rather than more call-stack frames.
//
// The entry point pushes a single `parse_stmt` task and drains
// the loop. When the loop terminates the outputs stack holds
// exactly one node — the parsed statement.
// `let` is a contextual keyword: at statement-start position it
// introduces a VariableDeclaration when followed by an Identifier,
// `[`, or `{`. Any other follow-up (`let + 1`, `let.foo`, `let[0]`
// in an expression context, `let()`, etc.) means `let` is a
// plain identifier reference. We peek two tokens to decide.
//
// This conservative rule matches ES6 grammar exactly: the only
// ambiguity is at the first token of a statement, and only when
// the second token is an Identifier or a destructuring opener.
// The `[` case for destructuring is what makes `let [a,b] = x`
// a declaration rather than a computed member access. We handle
// it the same way the spec does — treat `let [`as a declaration.
// (The engine's destructuring lowering is not yet implemented;
// it raises an unimplemented assumption at IR-build time.)
function isLetDeclarationStart(lexer) {
  const next = lexer.peek2();
  if (!next) return false;
  const lbl = next.type.label;
  if (lbl === 'name') return true;     // `let foo = ...`
  if (lbl === '[')    return true;     // `let [a, b] = ...`
  if (lbl === '{')    return true;     // `let {a, b} = ...`
  return false;
}

// ES2026 Explicit Resource Management: `using x = ...` (no LineTerminator
// between `using` and binding identifier; excludes `using = ...`, `using(...)`,
// `using.foo`, `using of ...`, `using in ...`).
function isUsingDeclarationStart(lexer) {
  if (lexer.hasNewlineBeforePeek2()) return false;
  const next = lexer.peek2();
  if (!next || next.type.label !== 'name') return false;
  if (next.value === 'in' || next.value === 'of') return false;
  return true;
}

function parseStatement(lexer) {
  const tasks = [{ kind: 'parse_stmt' }];
  const outputs = [];
  // The `for` header's no-in restriction covers the header
  // EXPRESSION only. A function body written inside that header
  // — `for (var f = function () { if ("x" in o) …; }; …)`, and
  // minified code does this — is ordinary statement context
  // where `in` is an operator again. Without this reset the
  // restriction leaked into the body and rejected the operator.
  const savedNoIn = noIn;
  const savedInAsync = lexer.inAsync;
  const savedInGen = lexer.inGenerator;
  noIn = false;
  try {

  while (tasks.length > 0) {
    const task = tasks.pop();
    switch (task.kind) {
      case 'parse_stmt':
        beginStatement(lexer, tasks, outputs);
        break;
      case 'finish_if':
        finishIf(lexer, task, tasks, outputs);
        break;
      case 'finish_if_else':
        finishIfElse(task, outputs);
        break;
      case 'finish_while':
        finishWhile(task, outputs);
        break;
      case 'finish_do_while':
        finishDoWhile(lexer, task, tasks, outputs);
        break;
      case 'finish_do_while_test':
        finishDoWhileTest(task, outputs);
        break;
      case 'finish_for':
        finishFor(task, outputs);
        break;
      case 'finish_for_in_of':
        finishForInOf(task, outputs);
        break;
      case 'finish_try_body':
        finishTryBody(lexer, task, tasks, outputs);
        break;
      case 'finish_try_catch':
        finishTryCatch(lexer, task, tasks, outputs);
        break;
      case 'finish_try_finally':
        finishTryFinally(task, outputs);
        break;
      case 'finish_with':
        finishWith(task, outputs);
        break;
      case 'finish_labeled':
        outputs.push(mkLabeledStatement(task.label, outputs.pop(), task.startTok));
        break;
      case 'switch_cases':
        switchCasesStep(lexer, task, tasks, outputs);
        break;
      case 'switch_case_body':
        switchCaseBodyStep(lexer, task, tasks, outputs);
        break;
      case 'collect_switch_stmt':
        collectSwitchStmt(task, tasks, outputs);
        break;
      case 'finish_switch_case':
        task.sw.cases.push(mkSwitchCase(task.test, task.consequent, task.startTok, task.colonTok));
        break;
      case 'block_body':
        blockBodyStep(lexer, task, tasks, outputs);
        break;
      case 'collect_block_stmt':
        collectBlockStmt(task, tasks, outputs);
        break;
      case 'finish_block':
        finishBlock(task, outputs);
        break;
      case 'restore_fn_flags':
        lexer.inAsync = task.savedInAsync;
        lexer.inGenerator = task.savedInGen;
        break;
      case 'finish_func_decl':
        finishFuncDecl(task, outputs);
        break;
      case 'finish_export_named': {
        const decl = outputs.pop();
        outputs.push(mkExportNamedDeclaration(decl, [], null, task.startTok, decl));
        break;
      }
      case 'finish_export_default': {
        const decl = outputs.pop();
        outputs.push(mkExportDefaultDeclaration(decl, task.startTok, decl));
        break;
      }
      default:
        throw new Error('parse: unknown task kind ' + task.kind);
    }
  }

  if (outputs.length !== 1) {
    throw parseError(lexer, 'internal: statement parser left ' + outputs.length + ' outputs');
  }
  return outputs[0];
  } finally {
    noIn = savedNoIn;
    lexer.inAsync = savedInAsync;
    lexer.inGenerator = savedInGen;
  }
}

// --- Statement dispatch ----------------------------------------------

function beginStatement(lexer, tasks, outputs) {
  if (lexer.eof()) {
    throw parseError(lexer, 'unexpected end of input in statement');
  }
  const t = lexer.peek();
  const label = t.type.label;

  if (label === ';') {
    lexer.advance();
    outputs.push(mkEmptyStatement(t));
    return;
  }
  if (label === '{') {
    lexer.advance();
    // Finish task reads the accumulated body and builds the node.
    // block_body loops over statements until `}`.
    tasks.push({ kind: 'finish_block', startTok: t, body: [] });
    tasks.push({ kind: 'block_body' });
    return;
  }
  if (label === 'var' || label === 'const' ||
      (label === 'name' && t.value === 'let' && isLetDeclarationStart(lexer)) ||
      (label === 'name' && t.value === 'using' && isUsingDeclarationStart(lexer))) {
    const kind = label === 'var' ? 'var'
      : label === 'const' ? 'const'
      : t.value === 'using' ? 'using'
      : 'let';
    lexer.advance();
    parseVarDeclarations(lexer, kind, t, outputs);
    return;
  }
  if (label === 'name' && t.value === 'await' &&
      !lexer.hasNewlineBeforePeek2() &&
      lexer.peek2() && lexer.peek2().type.label === 'name' &&
      lexer.peek2().value === 'using') {
    lexer.advance(); // consume `await`
    if (isUsingDeclarationStart(lexer)) {
      lexer.advance(); // consume `using`
      parseVarDeclarations(lexer, 'await using', t, outputs);
      return;
    }
    // Fallback: expression statement `await using(...)` / `await using;`
    const argExpr = parseCommaExpression(lexer);
    const semiTok = (lexer.peek() && lexer.peek().type.label === ';') ? lexer.advance() : null;
    outputs.push(mkExpressionStatement({
      type: 'AwaitExpression',
      argument: argExpr,
      loc: t.loc && argExpr && argExpr.loc ? { start: t.loc.start, end: argExpr.loc.end } : null,
      start: t.start,
      end: argExpr ? argExpr.end : t.end,
    }, semiTok));
    return;
  }
  if (label === 'if') {
    lexer.advance();
    expect(lexer, '(');
    const test = parseCommaExpression(lexer);
    expect(lexer, ')');
    tasks.push({ kind: 'finish_if', startTok: t, test });
    tasks.push({ kind: 'parse_stmt' });
    return;
  }
  if (label === 'return') {
    lexer.advance();
    const n = lexer.peek();
    // Per spec `[no LineTerminator here]` after `return`.
    if (!n || lexer.eof() || lexer.hasNewlineBefore() ||
        n.type.label === ';' || n.type.label === '}') {
      if (n && n.type.label === ';') lexer.advance();
      outputs.push(mkReturnStatement(null, t, n));
      return;
    }
    const arg = parseCommaExpression(lexer);
    if (lexer.peek() && lexer.peek().type.label === ';') lexer.advance();
    outputs.push(mkReturnStatement(arg, t, null));
    return;
  }
  if (label === 'name' && t.value === 'async' &&
      !lexer.hasNewlineBeforePeek2() &&
      lexer.peek2() && lexer.peek2().type.label === 'function') {
    // `async function f() { … }` in statement position. The
    // async marker is kept on the node: an async function's
    // return value is its promise's RESOLUTION value, which is
    // what `.then(cb)` hands the callback.
    lexer.advance();
    const fnTok = lexer.advance(); // consume `function`
    let isGenerator = false;
    if (lexer.peek() && lexer.peek().type.label === '*') {
      lexer.advance();
      isGenerator = true;
    }
    const nameTok = lexer.peek();
    let id = null;
    if (nameTok && nameTok.type.label === 'name') {
      lexer.advance();
      id = mkIdentifier(nameTok.value, nameTok);
    }
    expect(lexer, '(');
    const params = parseParamList(lexer);
    expect(lexer, ')');
    tasks.push({ kind: 'finish_func_decl', startTok: t, id, params, isAsync: true, isGenerator });
    tasks.push({ kind: 'restore_fn_flags', savedInAsync: lexer.inAsync, savedInGen: lexer.inGenerator });
    lexer.inAsync = 1;
    lexer.inGenerator = isGenerator ? 1 : 0;
    tasks.push({ kind: 'parse_stmt' });
    return;
  }
  if (label === 'function') {
    lexer.advance();
    // `function*` — a generator. The `*` was an unconditional
    // parse error, which failed the ENTIRE file: one generator
    // anywhere and every sink in that file disappeared. We parse
    // it as an ordinary function so the body is walked; `yield`
    // is handled below.
    let isGenerator = false;
    if (lexer.peek() && lexer.peek().type.label === '*') {
      lexer.advance();
      isGenerator = true;
    }
    const nameTok = lexer.peek();
    let id = null;
    if (nameTok && nameTok.type.label === 'name') {
      lexer.advance();
      id = mkIdentifier(nameTok.value, nameTok);
    }
    expect(lexer, '(');
    const params = parseParamList(lexer);
    expect(lexer, ')');
    tasks.push({ kind: 'finish_func_decl', startTok: t, id, params, isAsync: false, isGenerator });
    tasks.push({ kind: 'restore_fn_flags', savedInAsync: lexer.inAsync, savedInGen: lexer.inGenerator });
    lexer.inAsync = 0;
    lexer.inGenerator = isGenerator ? 1 : 0;
    tasks.push({ kind: 'parse_stmt' });
    return;
  }

  // --- while loop ---
  if (label === 'while') {
    lexer.advance();
    expect(lexer, '(');
    const test = parseCommaExpression(lexer);
    expect(lexer, ')');
    tasks.push({ kind: 'finish_while', startTok: t, test });
    tasks.push({ kind: 'parse_stmt' });
    return;
  }
  // --- do-while loop ---
  if (label === 'do') {
    lexer.advance();
    tasks.push({ kind: 'finish_do_while', startTok: t });
    tasks.push({ kind: 'parse_stmt' });
    return;
  }
  // --- for / for-in / for-of loop ---
  if (label === 'for') {
    lexer.advance();
    // `for await (… of …)` — async iteration. Preserve `await: true` on
    // the ForOfStatement so IR lowering and transfer unwrap awaited items
    // and consult `Symbol.asyncIterator` first.
    let isForAwait = false;
    if (lexer.peek() && lexer.peek().type.label === 'name' &&
        lexer.peek().value === 'await') {
      lexer.advance();
      isForAwait = true;
    }
    expect(lexer, '(');
    // Parse the init slot. It may be:
    //   * empty (just `;`)
    //   * a VariableDeclaration (`var/let/const i = 0`)
    //   * an Expression
    let init = null;
    const initTok = lexer.peek();
    if (initTok && initTok.type.label === ';') {
      // empty init
    } else if (initTok && (initTok.type.label === 'var' ||
               initTok.type.label === 'const' ||
               (initTok.type.label === 'name' && initTok.value === 'let' &&
                isLetDeclarationStart(lexer)))) {
      const kind = initTok.type.label === 'var' ? 'var'
        : initTok.type.label === 'const' ? 'const'
        : 'let';
      lexer.advance();
      // Parse a single declarator list (no trailing ';' — we'll
      // consume it below ourselves).
      const declBuf = [];
      parseVarDeclarationsInFor(lexer, kind, initTok, declBuf);
      init = declBuf[0] || null;
    } else {
      // No-in restriction: `for (c in a)` must leave `in` for
      // the header to consume. Without it the expression parser
      // ate `c in a` as a relational expression and the header
      // then demanded a `;`, so every bare-identifier for-in —
      // `for (c in obj)`, the shape minifiers emit — failed.
      init = withNoIn(() => parseCommaExpression(lexer));
    }
    // for-in / for-of. Either keyword follows the loop's binding
    // target rather than a `;`, so we branch here on what the
    // lexer actually produced.
    //
    // `init` is currently either a VariableDeclaration (whose
    // single declarator IS the binding target) or an expression
    // (an assignment target, `for (x of xs)`). Both shapes go
    // straight into the ESTree node; the IR builder handles them.
    const afterInit = lexer.peek();
    if (afterInit && (afterInit.type.label === 'in' ||
        (afterInit.type.label === 'name' && afterInit.value === 'of'))) {
      const isOf = afterInit.type.label !== 'in';
      lexer.advance();
      // The iterated expression is comma-level: minifiers write
      // `for (d in b = b || {}, a)` to fold a preceding statement
      // into the header.
      const right = parseCommaExpression(lexer);
      expect(lexer, ')');
      tasks.push({ kind: 'finish_for_in_of', startTok: t, left: init, right, isOf, isAwait: isForAwait });
      tasks.push({ kind: 'parse_stmt' });
      return;
    }
    expect(lexer, ';');
    let test = null;
    if (lexer.peek() && lexer.peek().type.label !== ';') {
      test = parseCommaExpression(lexer);
    }
    expect(lexer, ';');
    let update = null;
    if (lexer.peek() && lexer.peek().type.label !== ')') {
      update = parseCommaExpression(lexer);
    }
    expect(lexer, ')');
    tasks.push({ kind: 'finish_for', startTok: t, init, test, update });
    tasks.push({ kind: 'parse_stmt' });
    return;
  }
  // --- class declaration ---
  if (label === 'class') {
    lexer.advance();
    const nameTok = lexer.peek();
    let id = null;
    if (nameTok && nameTok.type.label === 'name') {
      lexer.advance();
      id = mkIdentifier(nameTok.value, nameTok);
    }
    let superClass = null;
    if (lexer.peek() && lexer.peek().type.label === 'extends') {
      lexer.advance();
      superClass = runExprMachine(lexer, 'operand');
    }
    const body = parseClassBody(lexer);
    outputs.push(mkClassDeclaration(id, superClass, body, t));
    return;
  }
  // --- switch statement (iterative via task stack) ---
  if (label === 'switch') {
    lexer.advance();
    expect(lexer, '(');
    const disc = parseCommaExpression(lexer);
    expect(lexer, ')');
    expect(lexer, '{');
    tasks.push({ kind: 'switch_cases', sw: { startTok: t, disc, cases: [] } });
    return;
  }
  // --- with statement ---
  if (label === 'with') {
    lexer.advance();
    expect(lexer, '(');
    const obj = parseExpression(lexer);
    expect(lexer, ')');
    tasks.push({ kind: 'finish_with', startTok: t, obj });
    tasks.push({ kind: 'parse_stmt' });
    return;
  }
  // --- try / catch / finally ---
  if (label === 'try') {
    lexer.advance();
    tasks.push({ kind: 'finish_try_body', startTok: t });
    tasks.push({ kind: 'parse_stmt' });
    return;
  }
  // --- throw ---
  if (label === 'throw') {
    lexer.advance();
    const arg = parseCommaExpression(lexer);
    if (lexer.peek() && lexer.peek().type.label === ';') lexer.advance();
    outputs.push(mkThrowStatement(arg, t));
    return;
  }
  // --- break / continue ---
  if (label === 'break' || label === 'continue') {
    lexer.advance();
    const next = lexer.peek();
    let labelName = null;
    // Per spec `[no LineTerminator here]` before optional label.
    if (next && next.type.label === 'name' && !lexer.hasNewlineBefore()) {
      labelName = next.value;
      lexer.advance();
    }
    if (lexer.peek() && lexer.peek().type.label === ';') lexer.advance();
    outputs.push(label === 'break'
      ? mkBreakStatement(labelName, t)
      : mkContinueStatement(labelName, t));
    return;
  }

  // --- labeled statement (`label: stmt`) ---
  if (label === 'name' && lexer.peek2() && lexer.peek2().type.label === ':') {
    lexer.advance(); // consume label name
    lexer.advance(); // consume `:`
    tasks.push({ kind: 'finish_labeled', label: mkIdentifier(t.value, t), startTok: t });
    tasks.push({ kind: 'parse_stmt' });
    return;
  }

  // --- ES module export declarations ---
  if (label === 'export') {
    const startTok = t;
    const n2 = lexer.peek2();
    if (n2) {
      const nl = n2.type.label;
      if (nl === 'function' || nl === 'class' || nl === 'var' || nl === 'const' ||
          (nl === 'name' && (n2.value === 'let' || n2.value === 'async'))) {
        lexer.advance(); // consume `export`
        tasks.push({ kind: 'finish_export_named', startTok });
        tasks.push({ kind: 'parse_stmt' });
        return;
      }
      if (nl === 'default') {
        lexer.advance(); // consume `export`
        lexer.advance(); // consume `default`
        const after = lexer.peek();
        if (after && after.type.label === 'function') {
          const p2 = lexer.peek2();
          if (p2 && p2.type.label === 'name') {
            tasks.push({ kind: 'finish_export_default', startTok });
            tasks.push({ kind: 'parse_stmt' });
            return;
          }
        } else if (after && after.type.label === 'class') {
          const p2 = lexer.peek2();
          if (p2 && p2.type.label === 'name') {
            tasks.push({ kind: 'finish_export_default', startTok });
            tasks.push({ kind: 'parse_stmt' });
            return;
          }
        }
        const expr = parseExpression(lexer);
        if (lexer.peek() && lexer.peek().type.label === ';') lexer.advance();
        outputs.push(mkExportDefaultDeclaration(expr, startTok, expr));
        return;
      }
      if (nl === '*') {
        const node = parseExportAllDeclaration(lexer, startTok);
        if (node) { outputs.push(node); return; }
      }
      if (nl === '{') {
        const node = parseExportSpecifierList(lexer, startTok);
        if (node) { outputs.push(node); return; }
      }
    }
  }

  // Dynamic `import(url)` or `import.meta` at statement start: parse
  // as an ExpressionStatement rather than an ImportDeclaration.
  if (label === 'import' && lexer.peek2() &&
      (lexer.peek2().type.label === '(' || lexer.peek2().type.label === '.')) {
    const expr = parseCommaExpression(lexer);
    const semiTok = (lexer.peek() && lexer.peek().type.label === ';') ? lexer.advance() : null;
    outputs.push(mkExpressionStatement(expr, semiTok));
    return;
  }

  // --- ES module import declarations ---
  if (label === 'import') {
    const node = parseImportDeclaration(lexer, t);
    if (node) {
      outputs.push(node);
      return;
    }
  }

  // Keywords not yet implemented: skip to the next `;`, newline
  // statement boundary, or enclosing `}`, then emit a marker node.
  if (isUnhandledStatementKeyword(label)) {
    const startTok = t;
    const endTok = skipToNextStatementBoundary(lexer);
    outputs.push(mkUnimplementedStatement(label, startTok, endTok));
    return;
  }

  // Expression statement — fall-through. The expression parser
  // propagates errors; unknown primaries become
  // UnimplementedExpression markers inside parsePrimary rather
  // than via exception-and-recover here.
  // Comma-level: a minifier folds a run of statements into one
  // `a(), b(), c();`. Stopping at the first comma left the rest
  // of the line unconsumed and the parse derailed — this is what
  // `do t%2&&(r+=n), t=f(t/2); while (t)` tripped over.
  const expr = parseCommaExpression(lexer);
  const semiTok = (lexer.peek() && lexer.peek().type.label === ';') ? lexer.advance() : null;
  outputs.push(mkExpressionStatement(expr, semiTok));
}

// Keywords that introduce statement constructs we haven't
// implemented yet. Each becomes an UnimplementedStatement marker
// until the corresponding transfer function is written.
const UNHANDLED_STATEMENT_KEYWORDS = new Set([
  'import', 'export',
]);

function isUnhandledStatementKeyword(label) {
  return UNHANDLED_STATEMENT_KEYWORDS.has(label);
}

const IMPORT_EXPORT_CONTINUATION_PREV = new Set([
  'import', 'export', 'default', 'from', 'as', ',', '*',
]);
const IMPORT_EXPORT_CONTINUATION_NEXT = new Set([
  'from', 'as', ',', 'with', 'assert',
]);

// Advance past tokens until we reach a semicolon, a newline
// statement boundary, or a balanced `}` that closes the enclosing
// scope. This keeps the parser's cursor at a resumable position
// after an unimplemented construct without swallowing subsequent
// statements in the file.
function skipToNextStatementBoundary(lexer) {
  let depth = 0;
  let last = lexer.peek();
  let consumed = 0;
  while (!lexer.eof()) {
    const t = lexer.peek();
    const label = t.type.label;
    if (depth === 0 && consumed > 0 && lexer.hasNewlineBefore()) {
      const prevKey = last && (last.type.label === 'name' ? last.value : last.type.label);
      const curKey = label === 'name' ? t.value : label;
      if (!IMPORT_EXPORT_CONTINUATION_PREV.has(prevKey) &&
          !IMPORT_EXPORT_CONTINUATION_NEXT.has(curKey)) {
        return last;
      }
    }
    if (label === '(' || label === '[' || label === '{') {
      depth++;
      last = lexer.advance();
      consumed++;
      continue;
    }
    if (label === ')' || label === ']' || label === '}') {
      if (depth === 0) return last;
      depth--;
      last = lexer.advance();
      consumed++;
      continue;
    }
    if (depth === 0 && label === ';') {
      last = lexer.advance();
      return last;
    }
    last = lexer.advance();
    consumed++;
  }
  return last;
}

function mkModuleSpanLoc(startTok, endObj) {
  if (!startTok || !startTok.loc) return null;
  const endLoc = (endObj && endObj.loc && endObj.loc.end) ? endObj.loc.end : startTok.loc.end;
  return { start: startTok.loc.start, end: endLoc };
}

function mkImportDeclaration(specifiers, source, startTok, endObj) {
  return {
    type: 'ImportDeclaration',
    specifiers,
    source,
    loc: mkModuleSpanLoc(startTok, endObj),
    start: startTok ? startTok.start : 0,
    end: (endObj && endObj.end != null) ? endObj.end : (startTok ? startTok.end : 0),
  };
}

function mkExportNamedDeclaration(declaration, specifiers, source, startTok, endObj) {
  return {
    type: 'ExportNamedDeclaration',
    declaration: declaration || null,
    specifiers: specifiers || [],
    source: source || null,
    loc: mkModuleSpanLoc(startTok, endObj),
    start: startTok ? startTok.start : 0,
    end: (endObj && endObj.end != null) ? endObj.end : (startTok ? startTok.end : 0),
  };
}

function mkExportDefaultDeclaration(declaration, startTok, endObj) {
  return {
    type: 'ExportDefaultDeclaration',
    declaration,
    loc: mkModuleSpanLoc(startTok, endObj),
    start: startTok ? startTok.start : 0,
    end: (endObj && endObj.end != null) ? endObj.end : (startTok ? startTok.end : 0),
  };
}

function mkExportAllDeclaration(source, exported, startTok, endObj) {
  return {
    type: 'ExportAllDeclaration',
    source,
    exported: exported || null,
    loc: mkModuleSpanLoc(startTok, endObj),
    start: startTok ? startTok.start : 0,
    end: (endObj && endObj.end != null) ? endObj.end : (startTok ? startTok.end : 0),
  };
}

function readModuleExportName(lexer) {
  const t = lexer.peek();
  if (!t) return null;
  if (t.type.label === 'string') {
    lexer.advance();
    return { name: String(t.value), tok: t };
  }
  if (t.type.label === 'name' || t.type.keyword) {
    lexer.advance();
    return { name: t.value != null ? String(t.value) : String(t.type.label), tok: t };
  }
  return null;
}

function skipOptionalImportAttributes(lexer) {
  const t = lexer.peek();
  if (!t) return null;
  const isAttrKw = (t.type.label === 'with') || (t.type.label === 'name' && t.value === 'assert');
  if (!isAttrKw) return null;
  const n2 = lexer.peek2();
  if (!n2 || n2.type.label !== '{') return null;
  lexer.advance(); // consume `with` / `assert`
  let depth = 0;
  let last = null;
  while (!lexer.eof()) {
    const cur = lexer.advance();
    last = cur;
    if (cur.type.label === '{') depth++;
    else if (cur.type.label === '}') {
      depth--;
      if (depth === 0) break;
    }
  }
  return last;
}

function parseImportDeclaration(lexer, startTok) {
  lexer.advance(); // consume `import`
  const specifiers = [];
  const next = lexer.peek();
  if (!next) return null;

  // Side-effect import: `import './poly.js';`
  if (next.type.label === 'string') {
    const srcTok = lexer.advance();
    let endObj = srcTok;
    const attrEnd = skipOptionalImportAttributes(lexer);
    if (attrEnd) endObj = attrEnd;
    if (lexer.peek() && lexer.peek().type.label === ';') endObj = lexer.advance();
    return mkImportDeclaration(specifiers, mkLiteral(srcTok.value, srcTok), startTok, endObj);
  }

  // Optional default binding: `import def ...`
  if (next.type.label === 'name') {
    const defTok = lexer.advance();
    specifiers.push({
      type: 'ImportDefaultSpecifier',
      local: mkIdentifier(defTok.value, defTok),
    });
    if (lexer.peek() && lexer.peek().type.label === ',') {
      lexer.advance();
    }
  }

  // Optional namespace or named bindings.
  const cur = lexer.peek();
  if (cur && cur.type.label === '*') {
    lexer.advance(); // `*`
    const asTok = lexer.peek();
    if (asTok && asTok.type.label === 'name' && asTok.value === 'as') {
      lexer.advance();
    }
    const local = readModuleExportName(lexer);
    if (local) {
      specifiers.push({
        type: 'ImportNamespaceSpecifier',
        local: mkIdentifier(local.name, local.tok),
      });
    }
  } else if (cur && cur.type.label === '{') {
    lexer.advance(); // `{`
    while (!lexer.eof()) {
      const p = lexer.peek();
      if (!p || p.type.label === '}') {
        if (p) lexer.advance();
        break;
      }
      const imp = readModuleExportName(lexer);
      if (!imp) break;
      let loc = imp;
      const maybeAs = lexer.peek();
      if (maybeAs && maybeAs.type.label === 'name' && maybeAs.value === 'as') {
        lexer.advance();
        const aliased = readModuleExportName(lexer);
        if (aliased) loc = aliased;
      }
      specifiers.push({
        type: 'ImportSpecifier',
        imported: mkIdentifier(imp.name, imp.tok),
        local: mkIdentifier(loc.name, loc.tok),
      });
      if (lexer.peek() && lexer.peek().type.label === ',') {
        lexer.advance();
      }
    }
  }

  const fromTok = lexer.peek();
  if (fromTok && fromTok.type.label === 'name' && fromTok.value === 'from') {
    lexer.advance();
  }
  const srcTok = lexer.peek();
  if (!srcTok || srcTok.type.label !== 'string') {
    const endTok = skipToNextStatementBoundary(lexer);
    return mkUnimplementedStatement('import', startTok, endTok);
  }
  lexer.advance();
  let endObj = srcTok;
  const attrEnd = skipOptionalImportAttributes(lexer);
  if (attrEnd) endObj = attrEnd;
  if (lexer.peek() && lexer.peek().type.label === ';') endObj = lexer.advance();
  return mkImportDeclaration(specifiers, mkLiteral(srcTok.value, srcTok), startTok, endObj);
}

function parseExportAllDeclaration(lexer, startTok) {
  lexer.advance(); // `export`
  lexer.advance(); // `*`
  let exported = null;
  const maybeAs = lexer.peek();
  if (maybeAs && maybeAs.type.label === 'name' && maybeAs.value === 'as') {
    lexer.advance();
    const nm = readModuleExportName(lexer);
    if (nm) exported = mkIdentifier(nm.name, nm.tok);
  }
  const fromTok = lexer.peek();
  if (fromTok && fromTok.type.label === 'name' && fromTok.value === 'from') {
    lexer.advance();
  }
  const srcTok = lexer.peek();
  if (!srcTok || srcTok.type.label !== 'string') {
    const endTok = skipToNextStatementBoundary(lexer);
    return mkUnimplementedStatement('export', startTok, endTok);
  }
  lexer.advance();
  let endObj = srcTok;
  const attrEnd = skipOptionalImportAttributes(lexer);
  if (attrEnd) endObj = attrEnd;
  if (lexer.peek() && lexer.peek().type.label === ';') endObj = lexer.advance();
  return mkExportAllDeclaration(mkLiteral(srcTok.value, srcTok), exported, startTok, endObj);
}

function parseExportSpecifierList(lexer, startTok) {
  lexer.advance(); // `export`
  lexer.advance(); // `{`
  const specifiers = [];
  let endObj = startTok;
  while (!lexer.eof()) {
    const p = lexer.peek();
    if (!p || p.type.label === '}') {
      if (p) endObj = lexer.advance();
      break;
    }
    const loc = readModuleExportName(lexer);
    if (!loc) break;
    let exp = loc;
    const maybeAs = lexer.peek();
    if (maybeAs && maybeAs.type.label === 'name' && maybeAs.value === 'as') {
      lexer.advance();
      const aliased = readModuleExportName(lexer);
      if (aliased) exp = aliased;
    }
    specifiers.push({
      type: 'ExportSpecifier',
      local: mkIdentifier(loc.name, loc.tok),
      exported: mkIdentifier(exp.name, exp.tok),
    });
    if (lexer.peek() && lexer.peek().type.label === ',') {
      lexer.advance();
    }
  }
  let source = null;
  const fromTok = lexer.peek();
  if (fromTok && fromTok.type.label === 'name' && fromTok.value === 'from') {
    lexer.advance();
    const srcTok = lexer.peek();
    if (srcTok && srcTok.type.label === 'string') {
      lexer.advance();
      source = mkLiteral(srcTok.value, srcTok);
      endObj = srcTok;
      const attrEnd = skipOptionalImportAttributes(lexer);
      if (attrEnd) endObj = attrEnd;
    }
  }
  if (lexer.peek() && lexer.peek().type.label === ';') endObj = lexer.advance();
  return mkExportNamedDeclaration(null, specifiers, source, startTok, endObj);
}

function parseVarDeclarations(lexer, kind, startTok, outputs) {
  const decls = [];
  while (true) {
    const target = parseBindingTarget(lexer);
    let init = null;
    const next = lexer.peek();
    if (next && next.type.label === '=') {
      lexer.advance();
      init = parseExpression(lexer);
    }
    decls.push(mkVariableDeclarator(target, init));
    if (lexer.peek() && lexer.peek().type.label === ',') {
      lexer.advance();
      continue;
    }
    break;
  }
  const semiTok = (lexer.peek() && lexer.peek().type.label === ';') ? lexer.advance() : null;
  outputs.push(mkVariableDeclaration(kind, decls, startTok, semiTok));
}

function parseParamList(lexer) {
  const params = [];
  if (lexer.peek() && lexer.peek().type.label === ')') return params;
  while (!lexer.eof()) {
    // `...rest`
    if (lexer.peek() && lexer.peek().type.label === '...') {
      const restTok = lexer.advance();
      const target = parseBindingTarget(lexer);
      params.push(mkRestElement(target, restTok));
      // Rest must be the last param.
      break;
    }
    const target = parseBindingTarget(lexer);
    // Default value: `x = 1`
    if (lexer.peek() && lexer.peek().type.label === '=') {
      lexer.advance();
      const def = parseExpression(lexer);
      params.push(mkAssignmentPattern(target, def));
    } else {
      params.push(target);
    }
    if (lexer.peek() && lexer.peek().type.label === ',') {
      lexer.advance();
      // Trailing comma in a parameter list: `function f(a, b,)`.
      if (lexer.peek() && lexer.peek().type.label === ')') break;
      continue;
    }
    break;
  }
  return params;
}

// parseBindingTarget — iterative parser for Identifier, ObjectPattern,
// and ArrayPattern (supports arbitrary nesting depth, computed keys
// `{ [k]: v = def }`, rest elements, holes, and EOF guards).
function parseBindingTarget(lexer) {
  const frames = [];
  let needTarget = true;
  let val = null;

  function stepFrame(frame) {
    if (frame.kind === 'obj_pat') {
      while (!lexer.eof() && lexer.peek().type.label !== '}') {
        const cur = lexer.peek();
        if (cur.type.label === '...') {
          frame.waiting = { kind: 'rest', tok: lexer.advance() };
          needTarget = true;
          return;
        }
        // Computed property key in destructuring: `const { [k]: v = d } = o`.
        if (cur.type.label === '[') {
          const openTok = lexer.advance();
          const keyExpr = withInAllowed(() => parseExpression(lexer));
          expect(lexer, ']');
          expect(lexer, ':');
          frame.waiting = { kind: 'prop', key: keyExpr, shorthand: false, computed: true, tok: openTok };
          needTarget = true;
          return;
        }
        if (cur.type.label !== 'name' && cur.type.label !== 'string' &&
            cur.type.label !== 'num' && !cur.type.keyword) {
          throw parseError(lexer, 'expected property name in destructuring pattern');
        }
        lexer.advance();
        const keyName = String(cur.value != null ? cur.value : cur.type.label);
        const key = mkIdentifier(keyName, cur);
        if (lexer.peek() && lexer.peek().type.label === ':') {
          lexer.advance();
          frame.waiting = { kind: 'prop', key, shorthand: false, computed: false, tok: cur };
          needTarget = true;
          return;
        }
        let propVal = mkIdentifier(keyName, cur);
        if (lexer.peek() && lexer.peek().type.label === '=') {
          lexer.advance();
          const def = parseExpression(lexer);
          propVal = mkAssignmentPattern(propVal, def);
        }
        frame.properties.push(mkObjectPatternProperty(key, propVal, true, cur, false));
        if (lexer.peek() && lexer.peek().type.label === ',') lexer.advance();
      }
      expect(lexer, '}');
      frames.pop();
      val = mkObjectPattern(frame.properties, frame.startTok);
      needTarget = false;
      return;
    }
    // arr_pat
    while (!lexer.eof() && lexer.peek().type.label !== ']') {
      const cur = lexer.peek();
      if (cur.type.label === ',') {
        frame.elements.push(null);
        lexer.advance();
        continue;
      }
      if (cur.type.label === '...') {
        frame.waiting = { kind: 'rest', tok: lexer.advance() };
        needTarget = true;
        return;
      }
      frame.waiting = { kind: 'elem' };
      needTarget = true;
      return;
    }
    expect(lexer, ']');
    frames.pop();
    val = mkArrayPattern(frame.elements, frame.startTok);
    needTarget = false;
  }

  while (true) {
    if (needTarget) {
      needTarget = false;
      const t = lexer.peek();
      if (!t || lexer.eof()) throw parseError(lexer, 'expected binding target');
      if (t.type.label === 'name') {
        lexer.advance();
        val = mkIdentifier(t.value, t);
      } else if (t.type.label === '{') {
        const f = { kind: 'obj_pat', startTok: lexer.advance(), properties: [], waiting: null };
        frames.push(f);
        stepFrame(f);
        continue;
      } else if (t.type.label === '[') {
        const f = { kind: 'arr_pat', startTok: lexer.advance(), elements: [], waiting: null };
        frames.push(f);
        stepFrame(f);
        continue;
      } else {
        throw parseError(lexer, 'expected binding target, got `' + t.type.label + '`');
      }
    }

    if (frames.length === 0) return val;
    const frame = frames[frames.length - 1];
    const w = frame.waiting;
    frame.waiting = null;
    if (frame.kind === 'obj_pat') {
      if (w.kind === 'rest') {
        frame.properties.push(mkRestElement(val, w.tok));
        if (lexer.peek() && lexer.peek().type.label === ',') lexer.advance();
      } else if (w.kind === 'prop') {
        let propVal = val;
        if (lexer.peek() && lexer.peek().type.label === '=') {
          lexer.advance();
          const def = parseExpression(lexer);
          propVal = mkAssignmentPattern(propVal, def);
        }
        frame.properties.push(mkObjectPatternProperty(w.key, propVal, w.shorthand, w.tok, w.computed));
        if (lexer.peek() && lexer.peek().type.label === ',') lexer.advance();
      }
      stepFrame(frame);
    } else {
      if (w.kind === 'rest') {
        frame.elements.push(mkRestElement(val, w.tok));
        expect(lexer, ']');
        frames.pop();
        val = mkArrayPattern(frame.elements, frame.startTok);
      } else {
        let elem = val;
        if (lexer.peek() && lexer.peek().type.label === '=') {
          lexer.advance();
          const def = parseExpression(lexer);
          elem = mkAssignmentPattern(elem, def);
        }
        frame.elements.push(elem);
        if (lexer.peek() && lexer.peek().type.label === ',') lexer.advance();
        stepFrame(frame);
      }
    }
  }
}

// block_body re-runs itself after each inner statement until `}`.
// The finish_block task (already on the stack, below every
// block_body we push) collects statements into its body array via
// collect_block_stmt — a little shim task that moves the most
// recent output into the finish_block's pending body.
function blockBodyStep(lexer, task, tasks, outputs) {
  // Skip stray semicolons between statements.
  while (lexer.peek() && lexer.peek().type.label === ';') lexer.advance();
  if (lexer.eof() || lexer.peek().type.label === '}') {
    if (lexer.peek() && lexer.peek().type.label === '}') {
      const endTok = lexer.advance();
      for (let i = tasks.length - 1; i >= 0; i--) {
        if (tasks[i].kind === 'finish_block') {
          tasks[i].endTok = endTok;
          break;
        }
      }
    }
    return;
  }
  // Schedule: parse_stmt → collect_block_stmt → block_body (loops).
  tasks.push({ kind: 'block_body' });
  tasks.push({ kind: 'collect_block_stmt' });
  tasks.push({ kind: 'parse_stmt' });
}

function collectBlockStmt(task, tasks, outputs) {
  const stmt = outputs.pop();
  for (let i = tasks.length - 1; i >= 0; i--) {
    if (tasks[i].kind === 'finish_block') {
      tasks[i].body.push(stmt);
      return;
    }
  }
  throw new Error('parse: collect_block_stmt with no finish_block on stack');
}

function finishBlock(task, outputs) {
  outputs.push(mkBlockStatement(task.body, task.startTok, task.endTok || task.startTok));
}

function finishIf(lexer, task, tasks, outputs) {
  const consequent = outputs.pop();
  if (lexer.peek() && lexer.peek().type.label === 'else') {
    lexer.advance();
    tasks.push({ kind: 'finish_if_else', startTok: task.startTok, test: task.test, consequent });
    tasks.push({ kind: 'parse_stmt' });
    return;
  }
  outputs.push(mkIfStatement(task.test, consequent, null, task.startTok));
}

function finishIfElse(task, outputs) {
  const alternate = outputs.pop();
  outputs.push(mkIfStatement(task.test, task.consequent, alternate, task.startTok));
}

function finishWhile(task, outputs) {
  const body = outputs.pop();
  outputs.push(mkWhileStatement(task.test, body, task.startTok));
}

function finishDoWhile(lexer, task, tasks, outputs) {
  // The body has just been parsed — it's at the top of outputs.
  const body = outputs.pop();
  // Now expect `while (test);`.
  expect(lexer, 'while');
  expect(lexer, '(');
  const test = parseCommaExpression(lexer);
  const closeParen = expect(lexer, ')');
  const semiTok = (lexer.peek() && lexer.peek().type.label === ';') ? lexer.advance() : null;
  outputs.push(mkDoWhileStatement(body, test, task.startTok, semiTok || closeParen));
}

function finishDoWhileTest(task, outputs) {
  // Unused hook placeholder kept for symmetry with tasks added in
  // the parser dispatch; the actual do-while parsing completes in
  // finishDoWhile above.
  outputs;
}

function finishFor(task, outputs) {
  const body = outputs.pop();
  outputs.push(mkForStatement(task.init, task.test, task.update, body, task.startTok));
}

// --- try / catch / finally parsing -------------------------------------
//
// Grammar:
//   TryStatement:
//     try Block Catch
//     try Block Finally
//     try Block Catch Finally
//   Catch:
//     catch/CatchParameter/ Block
//     catch Block                    // ES2019 optional-catch-binding
//
// We use three tasks that run sequentially over the outputs
// stack so the parser stays iterative: finish_try_body,
// finish_try_catch, finish_try_finally.

function finishTryBody(lexer, task, tasks, outputs) {
  // Body block is at outputs top.
  const block = outputs.pop();
  const next = lexer.peek();
  let hasCatch = false;
  let hasFinally = false;
  let catchStartTok = null;
  let catchParam = null;
  if (next && next.type.label === 'catch') {
    hasCatch = true;
    catchStartTok = next;
    lexer.advance();
    // Optional catch-binding: `catch /e/`, `catch /{a, b}/`,
    // `catch /[x, y]/`, or bare `catch` (ES2019 optional-
    // catch-binding). The param accepts any BindingTarget
    // (identifier or destructuring pattern).
    if (lexer.peek() && lexer.peek().type.label === '(') {
      lexer.advance();
      catchParam = parseBindingTarget(lexer);
      expect(lexer, ')');
    }
  }
  const afterCatch = hasCatch ? lexer.peek() : next;
  if (afterCatch && afterCatch.type.label === 'finally') {
    hasFinally = true;
  }
  if (hasCatch) {
    // Parse the catch body, then return via finish_try_catch.
    tasks.push({
      kind: 'finish_try_catch',
      startTok: task.startTok,
      block,
      catchStartTok,
      catchParam,
    });
    tasks.push({ kind: 'parse_stmt' });
    return;
  }
  // No catch — must have finally.
  if (hasFinally) {
    lexer.advance();  // consume 'finally'
    tasks.push({
      kind: 'finish_try_finally',
      startTok: task.startTok,
      block,
      handler: null,
    });
    tasks.push({ kind: 'parse_stmt' });
    return;
  }
  // Neither catch nor finally — parse error.
  throw parseError(lexer, 'expected `catch` or `finally` after `try` block');
}

function finishTryCatch(lexer, task, tasks, outputs) {
  const catchBody = outputs.pop();
  const handler = mkCatchClause(task.catchParam, catchBody, task.catchStartTok);
  // Check for finally.
  if (lexer.peek() && lexer.peek().type.label === 'finally') {
    lexer.advance();
    tasks.push({
      kind: 'finish_try_finally',
      startTok: task.startTok,
      block: task.block,
      handler,
    });
    tasks.push({ kind: 'parse_stmt' });
    return;
  }
  // catch only, no finally.
  outputs.push(mkTryStatement(task.block, handler, null, task.startTok));
}

function finishTryFinally(task, outputs) {
  const finalizer = outputs.pop();
  outputs.push(mkTryStatement(task.block, task.handler, finalizer, task.startTok));
}

function finishWith(task, outputs) {
  const body = outputs.pop();
  outputs.push(mkWithStatement(task.obj, body, task.startTok));
}

// Iterative switch-case tasks (handles arbitrarily deep nested switches
// without growing the JS call stack and guards against EOF).
function switchCasesStep(lexer, task, tasks, outputs) {
  while (!lexer.eof() && lexer.peek().type.label !== '}') {
    const startTok = lexer.peek();
    let test = null;
    if (startTok.type.label === 'case') {
      lexer.advance();
      test = parseCommaExpression(lexer);
    } else if (startTok.type.label === 'default') {
      lexer.advance();
    } else {
      throw parseError(lexer, 'expected `case`, `default`, or `}` in switch');
    }
    const colonTok = expect(lexer, ':');
    tasks.push({ kind: 'switch_cases', sw: task.sw });
    tasks.push({ kind: 'finish_switch_case', sw: task.sw, test, startTok, colonTok, consequent: [] });
    tasks.push({ kind: 'switch_case_body' });
    return;
  }
  const closeTok = expect(lexer, '}');
  outputs.push(mkSwitchStatement(task.sw.disc, task.sw.cases, task.sw.startTok, closeTok));
}

function switchCaseBodyStep(lexer, task, tasks, outputs) {
  if (lexer.eof()) return;
  const lbl = lexer.peek().type.label;
  if (lbl === 'case' || lbl === 'default' || lbl === '}') return;
  tasks.push({ kind: 'switch_case_body' });
  tasks.push({ kind: 'collect_switch_stmt' });
  tasks.push({ kind: 'parse_stmt' });
}

function collectSwitchStmt(task, tasks, outputs) {
  const stmt = outputs.pop();
  for (let i = tasks.length - 1; i >= 0; i--) {
    if (tasks[i].kind === 'finish_switch_case') {
      tasks[i].consequent.push(stmt);
      return;
    }
  }
  throw new Error('parse: collect_switch_stmt with no finish_switch_case on stack');
}

function mkSwitchStatement(disc, cases, startTok, endTok) {
  const endNode = endTok || startTok;
  return {
    type: 'SwitchStatement',
    discriminant: disc,
    cases,
    loc: startTok && startTok.loc && endNode && endNode.loc
      ? { start: startTok.loc.start, end: endNode.loc.end }
      : null,
    start: startTok ? startTok.start : 0,
    end:   endNode ? endNode.end : 0,
  };
}

function mkSwitchCase(test, consequent, startTok, colonTok) {
  const last = consequent && consequent.length > 0 ? consequent[consequent.length - 1] : (colonTok || startTok);
  return {
    type: 'SwitchCase',
    test,
    consequent,
    loc: startTok && startTok.loc && last && last.loc
      ? { start: startTok.loc.start, end: last.loc.end }
      : null,
    start: startTok ? startTok.start : 0,
    end:   last ? last.end : 0,
  };
}

function mkWithStatement(object, body, startTok) {
  return {
    type: 'WithStatement',
    object,
    body,
    loc: startTok && startTok.loc && body && body.loc
      ? { start: startTok.loc.start, end: body.loc.end }
      : null,
    start: startTok ? startTok.start : 0,
    end:   body ? body.end : 0,
  };
}

// parseVarDeclarationsInFor — like parseVarDeclarations but does
// NOT consume a trailing `;` because the for-loop header handles
// it explicitly.
function parseVarDeclarationsInFor(lexer, kind, kindTok, outputs) {
  const decls = [];
  while (true) {
    const target = parseBindingTarget(lexer);
    let init = null;
    const next = lexer.peek();
    if (next && next.type.label === '=') {
      lexer.advance();
      // Declarator initialisers in a `for` header carry the same
      // no-in restriction as the bare-expression form.
      init = withNoIn(() => parseExpression(lexer));
    }
    decls.push(mkVariableDeclarator(target, init));
    if (lexer.peek() && lexer.peek().type.label === ',') {
      lexer.advance();
      continue;
    }
    break;
  }
  outputs.push(mkVariableDeclaration(kind, decls, kindTok));
}

function finishForInOf(task, outputs) {
  const body = outputs.pop();
  outputs.push(mkForInOfStatement(
    task.isOf, task.left, task.right, body, task.startTok, !!task.isAwait));
}

function finishFuncDecl(task, outputs) {
  const body = outputs.pop();
  if (!body || body.type !== 'BlockStatement') {
    throw new Error('parse: function body must be a block statement');
  }
  outputs.push(mkFunctionDeclaration(task.id, task.params, body,
    !!task.isAsync, !!task.isGenerator, task.startTok));
}

// --- Location helper (public) -----------------------------------------

function locFromNode(node, filename) {
  if (!node || !node.loc) return { file: filename, line: 0, col: 0, pos: 0 };
  return {
    file: filename,
    line: node.loc.start.line,
    col: node.loc.start.column,
    pos: node.start || 0,
    endPos: node.end || 0,
  };
}

function parseAuto(source, filename) {
  return { ast: parseModule(source, filename), sourceType: 'script' };
}

module.exports = {
  parseModule,
  parseAuto,
  locFromNode,
  // Internals exposed for tests in later phases.
  _internals: {
    createLexer,
    mkProgram,
    mkLiteral,
    mkIdentifier,
    mkBinary,
    parsePrimary,
    parseExpression,
  },
};
