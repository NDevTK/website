// parse.js — self-contained iterative ECMAScript parser
//
// Uses our self-contained iterative lexer (`src/lex.js`) and a
// hand-written iterative parser on top. The parser never recurses:
// statements, expressions, binding patterns, function bodies and
// class bodies are all driven by ONE explicit stack of frames, so
// the JavaScript call stack stays flat no matter how deeply the
// input nests — including functions inside expressions inside
// functions.
//
// The output is an ESTree-compatible AST with exact `start`/`end`/`loc`
// spans so both the IR builder and HTML-template extractor share a
// single parser with zero external parser dependencies.
//
// Shape notes (deliberate, consumed by `src/ir.js`):
//   * no ChainExpression wrapper: `optional: true` sits on the link that
//     carries the `?.`, and a parenthesised sub-expression is marked with
//     the non-enumerable `_paren` property;
//   * a tagged template is a CallExpression whose first argument is an
//     ArrayExpression of the cooked strings carrying `_templateRaw`;
//   * `import(x)` is a CallExpression with callee Identifier `import`;
//   * private names are Identifiers named `#x` (PrivateIdentifier only
//     for the `#x in obj` brand check);
//   * the left side of an assignment stays an Array/ObjectExpression
//     (validated here, converted to a pattern by the IR builder).

'use strict';

const { createTokenizer, PUNCT_TYPES } = require('./lex.js');

// --- Span helpers -----------------------------------------------------
//
// A parenthesised expression keeps its own span (ESTree has no
// parenthesis node) but its parent must cover the parentheses. The
// paren span lives in the non-enumerable `_paren` property; these
// helpers return the OUTER boundary of a node, and work unchanged on
// tokens (which never carry `_paren`).

function sPos(n) { const p = n._paren; return p ? p.start : n.start; }
function ePos(n) { const p = n._paren; return p ? p.end : n.end; }
function sLoc(n) { const p = n._paren; return p ? p.startLoc : n.loc.start; }
function eLoc(n) { const p = n._paren; return p ? p.endLoc : n.loc.end; }

// Stamp `node` with the span from the start of `s` to the end of `e`
// (each a token or a node).
function span(node, s, e) {
  node.loc = { start: sLoc(s), end: eLoc(e) };
  node.start = sPos(s);
  node.end = ePos(e);
  return node;
}

function setParen(node, openTok, closeTok) {
  const p = {
    start: openTok.start, end: closeTok.end,
    startLoc: openTok.loc.start, endLoc: closeTok.loc.end,
  };
  if (node._paren) node._paren = p;
  else Object.defineProperty(node, '_paren', { value: p, configurable: true, writable: true });
}

// --- ESTree node factories --------------------------------------------
//
// Produce plain objects matching the subset of ESTree the IR builder
// consumes. `loc` and `range`-style `start`/`end` are populated so
// downstream location reporting works.

function mkLiteral(value, raw, tok) {
  return span({ type: 'Literal', value, raw }, tok, tok);
}

function mkIdentifier(name, tok) {
  return span({ type: 'Identifier', name }, tok, tok);
}

function mkUnary(operator, argument, tok) {
  return span({ type: 'UnaryExpression', operator, prefix: true, argument }, tok, argument);
}

function mkUpdate(operator, argument, prefix, tok) {
  const node = { type: 'UpdateExpression', operator, prefix: !!prefix, argument };
  return prefix ? span(node, tok, argument) : span(node, argument, tok);
}

function mkMember(object, property, computed, endRef) {
  return span({
    type: 'MemberExpression', object, property, computed: !!computed, optional: false,
  }, object, endRef);
}

function mkCall(callee, args, endRef) {
  return span({ type: 'CallExpression', callee, arguments: args, optional: false }, callee, endRef);
}

function mkNew(callee, args, newTok, endRef) {
  return span({ type: 'NewExpression', callee, arguments: args }, newTok, endRef || callee);
}

function mkAssign(operator, left, right) {
  return span({ type: 'AssignmentExpression', operator, left, right }, left, right);
}

function mkConditional(test, consequent, alternate) {
  return span({ type: 'ConditionalExpression', test, consequent, alternate }, test, alternate);
}

function mkBinary(type, operator, left, right) {
  return span({ type, operator, left, right }, left, right);
}

function mkSequenceExpression(expressions) {
  return span({ type: 'SequenceExpression', expressions },
    expressions[0], expressions[expressions.length - 1]);
}

function mkSpreadElement(argument, tok) {
  return span({ type: 'SpreadElement', argument }, tok, argument);
}

function mkRestElement(argument, tok) {
  return span({ type: 'RestElement', argument }, tok, argument);
}

function mkAssignmentPattern(left, right) {
  return span({ type: 'AssignmentPattern', left, right }, left, right);
}

function mkProperty(key, value, kind, shorthand, computed, method, startRef) {
  return span({
    type: 'Property',
    key,
    value,
    kind: kind || 'init',
    shorthand: !!shorthand,
    computed: !!computed,
    method: !!method,
  }, startRef, value);
}

function mkFunction(type, id, params, body, isAsync, isGenerator, startRef) {
  return span({
    type, id, params, body, async: !!isAsync, generator: !!isGenerator,
  }, startRef, body);
}

function mkArrowFunctionExpression(params, body, expression, isAsync, startRef) {
  return span({
    type: 'ArrowFunctionExpression',
    params,
    body,
    expression,                    // true iff body is a plain expression (not a block)
    async: !!isAsync,
    generator: false,
    id: null,                      // arrows are anonymous
  }, startRef, body);
}

// `yield x`. Modelled as an expression that EVALUATES its
// operand (so the operand's reads and sinks are analysed) but
// whose own value is supplied by the generator's consumer.
function mkYieldExpression(argument, tok, delegate, endRef) {
  return span({
    type: 'YieldExpression', argument: argument || null, delegate: !!delegate,
  }, tok, argument || endRef);
}

function mkVariableDeclarator(id, init) {
  return span({ type: 'VariableDeclarator', id, init }, id, init || id);
}

function mkMethodDefinition(key, value, kind, isStatic, startRef, computed) {
  return span({
    type: 'MethodDefinition',
    key,
    value,                         // FunctionExpression
    kind,                          // 'method' | 'constructor' | 'get' | 'set'
    static: !!isStatic,
    computed: !!computed,
  }, startRef, value);
}

function mkFieldDefinition(key, value, isStatic, startRef, computed, endRef) {
  return span({
    type: 'PropertyDefinition',
    key,
    value,                         // Expression or null
    static: !!isStatic,
    computed: !!computed,
  }, startRef, endRef);
}

function mkTemplateElement(tok) {
  return span({
    type: 'TemplateElement',
    value: { cooked: tok.value, raw: tok.raw },
    tail: tok.tail,
  }, tok, tok);
}

// --- Token classification ---------------------------------------------

// Prefix unary operators (by token label, never by token VALUE: the
// private name `#typeof` has the value `typeof` and is not an operator).
const UNARY_PREFIX = new Set(['!', '~', '+', '-', 'typeof', 'void', 'delete']);

// Operator precedence, matching ECMAScript's binary operator levels.
// Higher number = binds tighter. Logical operators produce
// LogicalExpression nodes; arithmetic / comparison produce
// BinaryExpression. Keyed by token label, so identifiers (`name`) and
// literals (`string`, `num`) can never be misread as operators, and
// the null prototype keeps `constructor` / `toString` out.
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
const RELATIONAL_PREC = 9;

// Assignment operators. Right-associative with respect to each
// other, so `a = b = c` parses as `a = (b = c)`.
const ASSIGN_OPS = new Set([
  '=', '+=', '-=', '*=', '/=', '%=', '**=',
  '<<=', '>>=', '>>>=', '&=', '|=', '^=',
  '&&=', '||=', '??=',
]);

// Tokens that can begin an expression. `/` and `/=` count: where an
// operand is expected they open a RegExp literal.
const STARTS_EXPR = new Set([
  'name', 'num', 'string', 'privateId', '(', '[', '{', '`', '/', '/=',
  '!', '~', '+', '-', '++/--',
  'this', 'super', 'null', 'true', 'false', 'new', 'function', 'class',
  'typeof', 'void', 'delete', 'import',
]);

// What a statement position admits besides plain statements.
const DECL_ALL = 2;   // StatementListItem: every declaration
const DECL_FN = 1;    // `if` / label body: Annex B plain function declaration
const DECL_NONE = 0;  // loop / `with` body: statements only

// Start requests for the machine (see `parse`).
const M_NONE = 0;
const M_STMT = 1;     // Statement / StatementListItem (per `modeArg`)
const M_EXPR = 2;     // Expression (comma-separated)
const M_ASSIGN = 3;   // AssignmentExpression
const M_PATTERN = 4;  // BindingIdentifier | BindingPattern
const M_LHS = 5;      // LeftHandSideExpression (class heritage)
const M_BLOCK = 6;    // `{ StatementList }`

// --- The parser --------------------------------------------------------
//
// One loop, one stack. A FRAME is a suspended construct waiting for a
// sub-result: `{ h: handler, …state }`. Each step either issues a start
// request (`mode`), which dispatches on the current token and usually
// pushes a frame, or holds a finished node in `val`, which is handed to
// the handler of the top frame. Handlers never call the machine back,
// so nesting depth lives on `frames`, never on the JavaScript stack.
//
// Division vs RegExp and block-`}` vs template-`}` are decided here,
// by grammar position, and requested from the lexer explicitly:
// `rescanRegExp` only where a primary expression starts, and
// `readTemplateSpan` only inside a template literal.
//
// Syntax errors are values too. `fail` records the FIRST error and
// freezes the token stream on an inert token; the step that was running
// finishes on well-formed (if meaningless) data and the machine stops
// before the next one. `parse` therefore does not throw on bad input — it
// returns `{ program, error, tokens }` — which is what lets the module
// pre-scan (`createTokenStream`), which runs outside the engine's
// boundary handlers, use the real grammar. `parseModule` raises the
// recorded error at the API boundary. (The one exception is a RegExp
// pattern the host engine cannot compile, which the lexer raises
// directly; the pre-scan does not compile patterns.)
//
// Rule for code in here: after a call that may fail (`fail`,
// `unexpected`, `expect`, `semicolon`, the target checks …) either
// return straight away, or touch only values that are valid tokens /
// nodes regardless; and every loop in a step starts with `if (error)`.
const DEAD_TYPE = Object.freeze({ label: '(error)', keyword: undefined });
const EOF_TYPE = Object.freeze({ label: 'eof', keyword: undefined });

function parse(source, filename, options) {
  const opts = options || {};
  const sourceType = opts.sourceType || 'script';
  const isModule = sourceType === 'module';
  const src = String(source == null ? '' : source);
  const tz = createTokenizer(src, filename, {
    module: isModule,
    compileRegExp: opts.compileRegExp !== false,
  });
  // When set, every token is appended as the grammar consumes it.
  const sink = opts.tokens ? [] : null;

  let error = null;

  // ---- token stream: current token + up to two tokens of lookahead ----
  //
  // Lookahead is only ever requested while the current token is an
  // identifier or keyword, so the tokens it reads are read in the same
  // lexical mode the parser would have asked for anyway.
  let cur = null;
  let la1 = null;
  let la2 = null;
  let last = null;   // most recently consumed token

  function fail(msg, at) {
    if (error !== null) return;
    const p = at == null ? cur.start : (typeof at === 'number' ? at : sPos(at));
    error = tz.errorAt(msg, p);
    const loc = { line: error.loc.line, column: error.loc.column };
    cur = la1 = la2 = {
      type: DEAD_TYPE, value: undefined, start: p, end: p, loc: { start: loc, end: loc }, nl: false,
    };
    if (last === null) last = cur;
  }
  // A token straight from the lexer; a malformed one becomes the error.
  function lexed(t) {
    if (t.type.label !== 'invalid') return t;
    if (cur === null) cur = t;
    fail(t.value.msg, t.value.pos);
    return cur;
  }
  cur = lexed(tz.next());
  last = cur;

  function next() {
    last = cur;
    if (error !== null) return last;
    if (sink !== null) sink.push(last);
    if (la1 !== null) {
      cur = la1;
      la1 = la2;
      la2 = null;
    } else {
      cur = lexed(tz.next());
    }
    return last;
  }
  function peek2() {
    if (la1 === null) {
      const t = lexed(tz.next());
      if (error !== null) return cur;
      la1 = t;
    }
    return la1;
  }
  function peek3() {
    peek2();
    if (la2 === null) {
      const t = lexed(tz.next());
      if (error !== null) return cur;
      la2 = t;
    }
    return la2;
  }
  function is(label) { return cur.type.label === label; }
  function isName(value) { return cur.type.label === 'name' && cur.value === value; }
  function eat(label) { return cur.type.label === label ? next() : null; }

  function describe(t) {
    const l = t.type.label;
    if (l === 'eof') return 'end of input';
    if (l === 'name') return 'identifier `' + t.value + '`';
    if (l === 'privateId') return '`#' + t.value + '`';
    if (l === 'string') return 'string';
    if (l === 'num') return 'number';
    return '`' + (typeof t.value === 'string' ? t.value : l) + '`';
  }
  function unexpected(t) {
    const tok = t || cur;
    fail(tok.type.label === 'eof' ? 'Unexpected end of input' : 'Unexpected token ' + describe(tok), tok.start);
  }
  // Always returns a token (the inert one after a failure).
  function expect(label) {
    if (cur.type.label !== label) {
      fail('Expected `' + label + '` but found ' + describe(cur));
    }
    return next();
  }
  function expectName(value) {
    if (!isName(value)) fail('Expected `' + value + '` but found ' + describe(cur));
    return next();
  }
  // End of a statement: an explicit `;`, or automatic semicolon
  // insertion — which applies only before `}`, at the end of the input,
  // or when a line break precedes the offending token. Returns the `;`
  // token or null.
  function semicolon() {
    if (cur.type.label === ';') return next();
    if (cur.nl || cur.type.label === '}' || cur.type.label === 'eof') return null;
    unexpected();
    return null;
  }

  // ---- machine registers ----
  const NOVAL = {};
  const frames = [];
  let mode = M_NONE;
  let modeArg = 0;
  let val = NOVAL;

  // ---- grammar context ----
  let noIn = false;         // the [~In] parameter: `in` is not an operator (for-init)
  let inAsync = false;      // [+Await]
  let inGenerator = false;  // [+Yield]
  let inFunction = false;   // inside any function / class element body
  let noReturn = false;     // directly inside a class static block
  let classDepth = 0;       // enclosing class bodies (private names need one)

  // Shorthand-with-initialiser properties (`{ a = 1 }`) are only legal
  // if the object literal turns out to be a pattern. Each one is
  // recorded here and removed when a pattern claims it; anything left
  // at the end of the parse is a syntax error.
  const coverInits = new Set();
  // Array literals written with a comma after a final spread element
  // (`[...a,]`): fine as an array, never as a pattern.
  const restCommas = new Set();

  // `break` / `continue` targets of the function being parsed.
  let labels = [];       // { name, loop, fresh } — `fresh` until its statement starts
  let breakDepth = 0;    // enclosing loops and switches
  let loopDepth = 0;     // enclosing loops

  function top() { return frames[frames.length - 1]; }

  // ====================================================================
  // Assignment targets and parameter lists (cover grammars)
  // ====================================================================

  function inOptionalChain(node) {
    let n = node;
    while (n && (n.type === 'MemberExpression' || n.type === 'CallExpression')) {
      if (n.optional) return true;
      const inner = n.type === 'MemberExpression' ? n.object : n.callee;
      if (!inner || inner._paren) return false;
      n = inner;
    }
    return false;
  }

  function isTaggedTemplateCall(node) {
    const a0 = node.arguments[0];
    return !!(a0 && a0._templateRaw);
  }

  // Simple assignment target. A plain call is admitted because engines
  // accept `f() = 1` in sloppy code and fail only when it runs.
  function isSimpleTarget(node, allowCall) {
    if (node.type === 'Identifier') return true;
    if (node.type === 'MemberExpression') return !inOptionalChain(node);
    if (allowCall && node.type === 'CallExpression') {
      return !inOptionalChain(node) && !isTaggedTemplateCall(node) &&
        node.callee.type !== 'Super' &&
        !(node.callee.type === 'Identifier' && node.callee.name === 'import' && !node.callee._paren);
    }
    return false;
  }

  function checkSimpleTarget(node, what) {
    if (!isSimpleTarget(node, true)) fail('Invalid ' + what, node);
  }

  // Validate `root` — an unparenthesised array / object literal — as a
  // destructuring assignment pattern. The tree is left as parsed.
  function checkAssignmentPattern(root) {
    const stack = [root];
    while (stack.length > 0) {
      const n = stack.pop();
      const isArray = n.type === 'ArrayExpression';
      const items = isArray ? n.elements : n.properties;
      for (let i = 0; i < items.length; i++) {
        let el = items[i];
        if (el === null) continue;
        if (el.type === 'SpreadElement') {
          if (i !== items.length - 1 || restCommas.has(n)) return fail('Rest element must be last', el);
          el = el.argument;
          if (!isArray && !isSimpleTarget(el, false)) return fail('Invalid rest target', el);
        } else if (!isArray) {
          if (el.method || el.kind !== 'init') return fail('Invalid destructuring target', el);
          el = el.value;
          if (el.type === 'AssignmentPattern') {       // `{ a = 1 }`
            coverInits.delete(items[i]);
            continue;
          }
        }
        // `target = default`: the target was validated when the
        // assignment itself was parsed.
        if (el.type === 'AssignmentExpression' && el.operator === '=' && !el._paren) continue;
        if (isSimpleTarget(el, false)) continue;
        if (!el._paren && (el.type === 'ArrayExpression' || el.type === 'ObjectExpression')) {
          stack.push(el);
          continue;
        }
        return fail('Invalid destructuring target', el);
      }
    }
  }

  function checkAssignTarget(node, op) {
    // The sloppy-mode tolerance for call targets predates the logical
    // assignment operators and does not extend to them.
    if (isSimpleTarget(node, op !== '&&=' && op !== '||=' && op !== '??=')) return;
    if (op === '=' && !node._paren &&
        (node.type === 'ArrayExpression' || node.type === 'ObjectExpression')) {
      checkAssignmentPattern(node);
      return;
    }
    fail('Invalid assignment target', node);
  }

  // toParams — reinterpret expressions parsed under the parenthesised
  // cover grammar as formal parameters, so `({a: x = 1, ...rest}) => …`
  // yields real ObjectPattern / AssignmentPattern / RestElement nodes.
  //
  // Rewrites node types in place, driven by an explicit work stack
  // rather than recursion: a pattern can nest arbitrarily deep
  // (`([[[[x]]]]) => 0`).
  function toParams(items) {
    const stack = [];
    for (let i = items.length - 1; i >= 0; i--) stack.push(items[i]);
    while (stack.length > 0) {
      const n = stack.pop();
      if (n._paren) {
        fail('Invalid parenthesised parameter', n);
        return items;
      }
      switch (n.type) {
        case 'Identifier':
        case 'ObjectPattern':
        case 'ArrayPattern':
          break;
        case 'ArrayExpression':
          n.type = 'ArrayPattern';
          for (let i = n.elements.length - 1; i >= 0; i--) {
            const el = n.elements[i];
            if (el === null) continue;
            if (el.type === 'SpreadElement' && (i !== n.elements.length - 1 || restCommas.has(n))) {
              fail('Rest element must be last', el);
              return items;
            }
            stack.push(el);
          }
          break;
        case 'ObjectExpression':
          n.type = 'ObjectPattern';
          for (let i = n.properties.length - 1; i >= 0; i--) {
            const pr = n.properties[i];
            if (pr.type === 'SpreadElement') {
              if (i !== n.properties.length - 1) {
                fail('Rest element must be last', pr);
                return items;
              }
              stack.push(pr);
              continue;
            }
            if (pr.method || pr.kind !== 'init') {
              fail('Invalid parameter', pr);
              return items;
            }
            coverInits.delete(pr);
            stack.push(pr.value);
          }
          break;
        case 'SpreadElement':
          n.type = 'RestElement';
          stack.push(n.argument);
          break;
        case 'RestElement':
          stack.push(n.argument);
          break;
        // `(a = 1) => …`: an assignment in parameter position is a
        // default value. Only the target side is a pattern.
        case 'AssignmentExpression':
          if (n.operator !== '=') {
            fail('Invalid parameter', n);
            return items;
          }
          n.type = 'AssignmentPattern';
          stack.push(n.left);
          break;
        case 'AssignmentPattern':
          stack.push(n.left);
          break;
        default:
          fail('Invalid parameter', n);
          return items;
      }
    }
    return items;
  }

  // ====================================================================
  // Contextual keywords
  // ====================================================================

  // `let` at the start of a StatementListItem (or `for` init) introduces
  // a declaration when followed by a binding: an identifier, `[` or `{`.
  // Anything else (`let = 1`, `let.x`, `let(…)`, `let in o`) is the
  // identifier `let`.
  function isLetDeclarationStart() {
    const l = peek2().type.label;
    return l === 'name' || l === '[' || l === '{';
  }

  // ES2026 Explicit Resource Management: `using x = …` (no
  // LineTerminator between `using` and the binding identifier;
  // `using of` is left to the `for (using of …)` reading).
  function isUsingBinding(n) {
    return n.type.label === 'name' && !n.nl && n.value !== 'of';
  }

  // Whether `await` (the current token) is the unary operator.
  //
  // Inside an async function and at the top level of a module it always
  // is. Inside any other function it never is. That leaves the top
  // level of a script — where this analyser is routinely handed ES
  // modules without being told — so there `await` is read as the
  // operator when an operand follows on the same line and the reading
  // as an identifier (`await(x)`, `await + 1`) is not also plausible.
  function awaitIsOperator() {
    if (inAsync) return true;
    if (inFunction) return false;
    if (isModule) return true;
    const n = peek2();
    if (n.nl) return false;
    const l = n.type.label;
    if (l === '(' || l === '+' || l === '-' || l === '/' || l === '/=' || l === '++/--' || l === '`') {
      return false;
    }
    if (l === 'name' && n.value === 'of') return false;   // `for (await of xs)`
    return STARTS_EXPR.has(l);
  }

  function isKeyStart(t, allowPrivate) {
    const l = t.type.label;
    return l === 'name' || l === 'string' || l === 'num' || l === '[' ||
      (allowPrivate && l === 'privateId') || !!t.type.keyword;
  }

  // ====================================================================
  // Expressions
  // ====================================================================

  // An arrow function is an AssignmentExpression: it may only begin
  // where one begins — the first operand of an expression, with no
  // unary operator or `new` in front — and nothing can be applied to
  // it afterwards. In frame terms: [assign, binary, operand] are on top
  // and all still empty.
  function arrowPositionOk(at) {
    const n = frames.length;
    const op = n >= 3 ? frames[n - 1] : null;
    if (op === null || op.h !== onOperand || op.prefixes !== null || op.news !== null ||
        frames[n - 2].h !== onBinary || frames[n - 2].out !== null ||
        frames[n - 3].h !== onAssign) {
      fail('Unexpected `=>`: an arrow function is not allowed here', at);
      return false;
    }
    return true;
  }

  // Function boundaries: `await` / `yield` status and the set of
  // `break` / `continue` targets start afresh inside, and are restored
  // from the frame afterwards.
  function enterFunction(f, isAsync, isGenerator) {
    f.sAsync = inAsync;
    f.sGen = inGenerator;
    f.sFn = inFunction;
    f.sLabels = labels;
    f.sBreak = breakDepth;
    f.sLoop = loopDepth;
    f.sNoReturn = noReturn;
    noReturn = false;
    inAsync = isAsync;
    inGenerator = isGenerator;
    inFunction = true;
    labels = [];
    breakDepth = 0;
    loopDepth = 0;
  }
  function leaveFunction(f) {
    inAsync = f.sAsync;
    inGenerator = f.sGen;
    inFunction = f.sFn;
    labels = f.sLabels;
    breakDepth = f.sBreak;
    loopDepth = f.sLoop;
    noReturn = f.sNoReturn;
  }

  // The `=>` has been consumed. Replaces the (empty) expression frames
  // with the arrow, so its result goes straight to whoever asked for
  // the AssignmentExpression: `() => {}` followed by `(`, `.`, `+`,
  // `?` or `=` is not a continuation of the arrow.
  function startArrowBody(params, startRef, isAsync) {
    frames.length -= 3;
    const f = {
      h: onArrow, params, startRef, isAsync, sNoIn: noIn, block: false,
      sAsync: false, sGen: false, sFn: false, sLabels: null, sBreak: 0, sLoop: 0, sNoReturn: false,
    };
    frames.push(f);
    enterFunction(f, isAsync, false);
    if (cur.type.label === '{') {
      f.block = true;
      noIn = false;
      mode = M_BLOCK;
    } else {
      mode = M_ASSIGN;   // ConciseBody inherits the [In] parameter
    }
  }
  function onArrow(f, body) {
    frames.pop();
    leaveFunction(f);
    noIn = f.sNoIn;
    val = mkArrowFunctionExpression(f.params, body, !f.block, f.isAsync, f.startRef);
  }

  function startExpression() {
    frames.push({ h: onComma, items: null });
    startAssign();
  }
  function onComma(f, v) {
    if (cur.type.label === ',') {
      if (f.items === null) f.items = [v];
      else f.items.push(v);
      next();
      mode = M_ASSIGN;
      return;
    }
    frames.pop();
    if (f.items === null) {
      val = v;
    } else {
      f.items.push(v);
      val = mkSequenceExpression(f.items);
    }
  }

  function startAssign() {
    if (inGenerator && cur.type.label === 'name' && cur.value === 'yield') {
      const tok = next();
      // `yield` takes an operand only if one starts on the same line.
      if (cur.nl || (cur.type.label !== '*' && !STARTS_EXPR.has(cur.type.label))) {
        val = mkYieldExpression(null, tok, false, tok);
        return;
      }
      const delegate = eat('*') !== null;
      frames.push({ h: onYield, tok, delegate });
      mode = M_ASSIGN;
      return;
    }
    frames.push({ h: onAssign, st: 0, left: null, op: null, cons: null, sNoIn: false });
    frames.push({ h: onBinary, out: null, ops: null });
    startOperand(false);
  }
  function onYield(f, v) {
    frames.pop();
    val = mkYieldExpression(v, f.tok, f.delegate, null);
  }
  function onAssign(f, v) {
    switch (f.st) {
      case 0: {
        const l = cur.type.label;
        if (ASSIGN_OPS.has(l)) {
          checkAssignTarget(v, l);
          f.left = v;
          f.op = l;
          f.st = 1;
          next();
          mode = M_ASSIGN;
          return;
        }
        if (l === '?') {
          f.left = v;
          f.st = 2;
          // The consequent of `?:` is always parsed [+In].
          f.sNoIn = noIn;
          noIn = false;
          next();
          mode = M_ASSIGN;
          return;
        }
        frames.pop();
        val = v;
        return;
      }
      case 1:
        frames.pop();
        val = mkAssign(f.op, f.left, v);
        return;
      case 2:
        if (cur.type.label !== ':') {
          return fail('Expected `:` in conditional expression but found ' + describe(cur));
        }
        next();
        noIn = f.sNoIn;
        f.cons = v;
        f.st = 3;
        mode = M_ASSIGN;
        return;
      default:
        frames.pop();
        val = mkConditional(f.left, f.cons, v);
    }
  }

  // `??` cannot be combined with `||` / `&&` without parentheses.
  function isUnparenLogical(node, coalesce) {
    return node.type === 'LogicalExpression' && !node._paren &&
      (node.operator === '??') === coalesce;
  }
  function reduceBinary(f) {
    const o = f.ops.pop();
    const right = f.out.pop();
    const left = f.out.pop();
    if (o.info.nodeType === 'LogicalExpression') {
      const mixed = o.op === '??'
        ? (isUnparenLogical(left, false) || isUnparenLogical(right, false))
        : (isUnparenLogical(left, true) || isUnparenLogical(right, true));
      if (mixed) fail('`??` cannot be mixed with `||` or `&&` without parentheses', o.tok);
    }
    f.out.push(mkBinary(o.info.nodeType, o.op, left, right));
  }
  function onBinary(f, v) {
    const t = cur;
    const l = t.type.label;
    const info = (l === 'in' && noIn) ? undefined : BINOP_PRECEDENCE[l];
    if (v.type === 'PrivateIdentifier') {
      // `#x in obj`: only as the left operand of a relational `in`.
      const topOp = f.ops !== null && f.ops.length > 0 ? f.ops[f.ops.length - 1] : null;
      if (l !== 'in' || info === undefined || (topOp !== null && topOp.info.prec >= RELATIONAL_PREC)) {
        return fail('Unexpected private name `' + v.name + '`', v);
      }
    }
    if (info === undefined) {
      if (f.out === null) {
        frames.pop();
        val = v;
        return;
      }
      f.out.push(v);
      while (f.ops.length > 0) reduceBinary(f);
      frames.pop();
      val = f.out[0];
      return;
    }
    if (l === '**' && !v._paren &&
        (v.type === 'UnaryExpression' || v.type === 'AwaitExpression')) {
      return fail('Unary operator used immediately before `**`; parenthesise the operand', t);
    }
    if (f.out === null) {
      f.out = [v];
      f.ops = [];
    } else {
      f.out.push(v);
      const prec = info.prec;
      const rightAssoc = l === '**';
      while (f.ops.length > 0) {
        const topPrec = f.ops[f.ops.length - 1].info.prec;
        if (rightAssoc ? topPrec <= prec : topPrec < prec) break;
        reduceBinary(f);
      }
    }
    f.ops.push({ op: l, info, tok: t });
    next();
    startOperand(false);
  }

  // Unary / update / `new` / `await` prefixes, then a primary, then the
  // postfix chain. Prefixes are collected in a list and applied
  // innermost-first once the operand is complete, so `!!x`, `-+x`,
  // `typeof !x` and `new new X` nest without recursion.
  //
  // `lhsOnly` restricts this to a LeftHandSideExpression (class
  // heritage): no unary prefix, no postfix update.
  function startOperand(lhsOnly) {
    let prefixes = null;
    let news = null;
    let meta = null;
    for (;;) {
      if (error !== null) return;
      const t = cur;
      const l = t.type.label;
      if (l === 'new') {
        next();
        if (cur.type.label === '.') {
          next();
          if (!isName('target')) return fail('The only valid meta property for `new` is `new.target`');
          const propTok = next();
          meta = span({
            type: 'MetaProperty',
            meta: mkIdentifier('new', t),
            property: mkIdentifier('target', propTok),
          }, t, propTok);
          break;
        }
        if (news === null) news = [];
        news.push(t);
        continue;
      }
      // After `new` only another `new` or a primary may follow.
      if (news !== null || lhsOnly) break;
      if (UNARY_PREFIX.has(l)) {
        if (prefixes === null) prefixes = [];
        prefixes.push({ kind: 'unary', op: l, tok: t });
        next();
        continue;
      }
      if (l === '++/--') {
        if (prefixes === null) prefixes = [];
        prefixes.push({ kind: 'update', op: t.value, tok: t });
        next();
        continue;
      }
      if (l === 'name' && t.value === 'await' && awaitIsOperator()) {
        if (prefixes === null) prefixes = [];
        prefixes.push({ kind: 'await', op: 'await', tok: t });
        next();
        continue;
      }
      break;
    }
    frames.push({
      h: onOperand, prefixes, news, base: null, chain: false, lhsOnly,
      asyncIdent: null, asyncTok: null,
    });
    if (meta !== null) val = meta;
    else startPrimary();
  }
  function onOperand(f, v) {
    f.base = v;
    postfix(f);
  }

  function finishCall(f, callee, args, closeTok, optional) {
    if (optional) {
      const call = mkCall(callee, args, closeTok);
      call.optional = true;
      return call;
    }
    if (f.news !== null && f.news.length > 0) {
      return mkNew(callee, args, f.news.pop(), closeTok);
    }
    return mkCall(callee, args, closeTok);
  }

  function memberName(t) {
    const l = t.type.label;
    if (l !== 'name' && l !== 'privateId' && !t.type.keyword) {
      fail('Expected a property name but found ' + describe(t), t.start);
    } else if (l === 'privateId' && classDepth === 0) {
      fail('Private name `#' + t.value + '` is not valid outside a class body', t.start);
    }
    next();
    return mkIdentifier(l === 'privateId' ? '#' + t.value : String(t.value), t);
  }

  function pushArgs(f, optional, asyncTok) {
    const af = {
      h: onArg, args: [], spread: null, optional, sNoIn: noIn,
      asyncTok, restComma: null,
    };
    frames.push(af);
    noIn = false;
    if (cur.type.label === '...') af.spread = next();
    mode = M_ASSIGN;
  }

  function postfix(f) {
    let base = f.base;
    for (;;) {
      if (error !== null) return;
      const t = cur;
      const l = t.type.label;
      if (l === '.') {
        next();
        const prop = memberName(cur);
        base = mkMember(base, prop, false, prop);
        continue;
      }
      if (l === '(') {
        // `async (…)` may still turn out to be an arrow's parameter list.
        const asyncTok = (f.asyncIdent !== null && base === f.asyncIdent && !t.nl)
          ? f.asyncTok : null;
        next();
        if (cur.type.label === ')') {
          const closeTok = next();
          if (asyncTok !== null && cur.type.label === '=>' && !cur.nl) {
            if (!arrowPositionOk(cur)) return;
            next();
            startArrowBody([], asyncTok, true);
            return;
          }
          base = finishCall(f, base, [], closeTok, false);
          continue;
        }
        f.base = base;
        pushArgs(f, false, asyncTok);
        return;
      }
      if (l === '[') {
        next();
        f.base = base;
        frames.push({ h: onIndex, optional: false, sNoIn: noIn });
        noIn = false;
        mode = M_EXPR;
        return;
      }
      if (l === '`') {
        if (f.chain) return fail('A tagged template cannot be used in an optional chain');
        f.base = base;
        frames.push({ h: onTagged });
        startTemplate(true);
        return;
      }
      if (l === '?.') {
        if (f.news !== null && f.news.length > 0) {
          return fail('Optional chaining cannot appear in the callee of `new`');
        }
        next();
        f.chain = true;
        const al = cur.type.label;
        if (al === '(') {
          next();
          if (cur.type.label === ')') {
            base = finishCall(f, base, [], next(), true);
            continue;
          }
          f.base = base;
          pushArgs(f, true, null);
          return;
        }
        if (al === '[') {
          next();
          f.base = base;
          frames.push({ h: onIndex, optional: true, sNoIn: noIn });
          noIn = false;
          mode = M_EXPR;
          return;
        }
        if (al === '`') return fail('A tagged template cannot be used in an optional chain');
        const prop = memberName(cur);
        base = mkMember(base, prop, false, prop);
        base.optional = true;
        continue;
      }
      // Postfix `++` / `--`: per spec `[no LineTerminator here]`, and
      // nothing further can be applied to the result.
      if (l === '++/--' && !t.nl && !f.lhsOnly) {
        if (f.news !== null) {
          while (f.news.length > 0) base = mkNew(base, [], f.news.pop(), null);
        }
        checkSimpleTarget(base, 'operand of postfix `' + t.value + '`');
        base = mkUpdate(t.value, base, false, t);
        next();
      }
      break;
    }

    // Argument-less `new Date` forms.
    if (f.news !== null) {
      while (f.news.length > 0) base = mkNew(base, [], f.news.pop(), null);
    }
    // Apply prefix unary/update/await operators innermost-first.
    if (f.prefixes !== null) {
      while (f.prefixes.length > 0) {
        const p = f.prefixes.pop();
        if (p.kind === 'unary') {
          base = mkUnary(p.op, base, p.tok);
        } else if (p.kind === 'update') {
          checkSimpleTarget(base, 'operand of prefix `' + p.op + '`');
          base = mkUpdate(p.op, base, true, p.tok);
        } else {
          base = span({ type: 'AwaitExpression', argument: base }, p.tok, base);
        }
      }
    }
    frames.pop();
    val = base;
  }

  function onIndex(f, v) {
    const closeTok = expect(']');
    noIn = f.sNoIn;
    frames.pop();
    const op = top();
    const mem = mkMember(op.base, v, true, closeTok);
    if (f.optional) mem.optional = true;
    op.base = mem;
    postfix(op);
  }

  function onArg(f, v) {
    f.args.push(f.spread !== null ? mkSpreadElement(v, f.spread) : v);
    const wasSpread = f.spread !== null;
    f.spread = null;
    if (cur.type.label === ',') {
      const commaTok = next();
      if (cur.type.label !== ')') {
        if (cur.type.label === '...') f.spread = next();
        mode = M_ASSIGN;
        return;
      }
      if (wasSpread) f.restComma = commaTok;
    } else if (cur.type.label !== ')') {
      return fail('Expected `,` or `)` in argument list but found ' + describe(cur));
    }
    const closeTok = next();
    noIn = f.sNoIn;
    frames.pop();
    const op = top();
    if (f.asyncTok !== null && cur.type.label === '=>' && !cur.nl) {
      if (!arrowPositionOk(cur)) return;
      if (f.restComma !== null) return fail('A rest parameter must be last', f.restComma);
      next();
      const params = toParams(f.args);
      if (error !== null) return;
      startArrowBody(params, f.asyncTok, true);
      return;
    }
    op.base = finishCall(op, op.base, f.args, closeTok, f.optional);
    postfix(op);
  }

  // A tagged template is lowered to a call: `` tag`a${x}b` `` becomes
  // tag(["a", "b"], x), the strings array carrying the raw strings.
  function onTagged(f, tpl) {
    frames.pop();
    const op = top();
    const strings = span({
      type: 'ArrayExpression',
      elements: tpl.quasis.map(q => {
        const cooked = q.value.cooked === null ? undefined : q.value.cooked;
        return mkLiteral(cooked, cooked === undefined ? 'undefined' : JSON.stringify(cooked), q);
      }),
    }, tpl, tpl);
    strings._templateRaw = tpl.quasis.map(q => q.value.raw);
    op.base = mkCall(op.base, [strings].concat(tpl.expressions), tpl);
    postfix(op);
  }

  // The current token is the opening `` ` ``.
  function startTemplate(tagged) {
    const f = {
      h: onTemplate, openTok: cur, quasis: [], expressions: [], tagged, sNoIn: noIn,
    };
    frames.push(f);
    noIn = false;
    readQuasi(f);
  }
  // Reads the template characters after the current token (the opening
  // `` ` `` or the `}` closing a substitution).
  function readQuasi(f) {
    if (error !== null) return;
    const q = lexed(tz.readTemplateSpan(cur));
    if (error !== null) return;
    // An invalid escape is only legal in a tagged template (ES2018).
    if (q.invalidEscape !== null && !f.tagged) return fail(q.invalidEscape.msg, q.invalidEscape.pos);
    if (sink !== null) {
      // Recorded the way a standalone token stream would spell it:
      // delimiter, characters, then `${` or the closing backtick.
      const closeType = PUNCT_TYPES[q.tail ? '`' : '${'];
      sink.push(cur, q, {
        type: closeType, value: closeType.label, start: q.end, end: q.closeEnd,
        loc: { start: q.loc.end, end: q.closeEndLoc }, nl: false,
      });
    }
    la1 = null;
    la2 = null;
    last = cur;
    cur = lexed(tz.next());
    f.quasis.push(mkTemplateElement(q));
    if (!q.tail) {
      mode = M_EXPR;
      return;
    }
    frames.pop();
    noIn = f.sNoIn;
    val = {
      type: 'TemplateLiteral',
      quasis: f.quasis,
      expressions: f.expressions,
      loc: { start: f.openTok.loc.start, end: q.closeEndLoc },
      start: f.openTok.start,
      end: q.closeEnd,
    };
  }
  function onTemplate(f, v) {
    f.expressions.push(v);
    if (cur.type.label !== '}') {
      return fail('Expected `}` to close the template substitution but found ' + describe(cur));
    }
    readQuasi(f);
  }

  function startPrimary() {
    let t = cur;
    let l = t.type.label;
    // An operand is expected, so `/` opens a RegExp literal.
    if (l === '/' || l === '/=') {
      la1 = null;
      la2 = null;
      const re = lexed(tz.rescanRegExp(t));
      if (error !== null) return;
      t = cur = re;
      l = 'regexp';
    }
    switch (l) {
      case 'name': {
        const op = top();
        if (t.value === 'async') {
          const n = peek2();
          if (!n.nl) {
            const nl = n.type.label;
            if (nl === 'function') {
              next();
              startFunction('FunctionExpression', t, true, false);
              return;
            }
            if (nl === 'name') {            // `async x => …`
              if (!arrowPositionOk(t)) return;
              next();
              const paramTok = next();
              if (cur.type.label !== '=>' || cur.nl) return unexpected();
              next();
              startArrowBody([mkIdentifier(paramTok.value, paramTok)], t, true);
              return;
            }
            if (nl === '(') {               // `async (…)`: call or arrow, decided at `)`
              next();
              op.asyncIdent = mkIdentifier(t.value, t);
              op.asyncTok = t;
              val = op.asyncIdent;
              return;
            }
          }
        }
        const n = peek2();
        if (n.type.label === '=>' && !n.nl) {
          if (!arrowPositionOk(n)) return;
          next();
          next();
          startArrowBody([mkIdentifier(t.value, t)], t, false);
          return;
        }
        if (inGenerator && t.value === 'yield') return fail('`yield` is not allowed here');
        next();
        val = mkIdentifier(t.value, t);
        return;
      }
      case 'num': {
        next();
        const node = mkLiteral(t.value, src.slice(t.start, t.end), t);
        if (typeof t.value === 'bigint') node.bigint = String(t.value);
        val = node;
        return;
      }
      case 'string':
        next();
        val = mkLiteral(t.value, src.slice(t.start, t.end), t);
        return;
      case 'regexp': {
        next();
        const node = mkLiteral(t.value, src.slice(t.start, t.end), t);
        node.regex = { pattern: t.value.pattern, flags: t.value.flags };
        val = node;
        return;
      }
      case 'true': next(); val = mkLiteral(true, 'true', t); return;
      case 'false': next(); val = mkLiteral(false, 'false', t); return;
      case 'null': next(); val = mkLiteral(null, 'null', t); return;
      case 'this': next(); val = span({ type: 'ThisExpression' }, t, t); return;
      case 'super': {
        next();
        const nl = cur.type.label;
        if (nl !== '(' && nl !== '.' && nl !== '[') return fail('`super` must be followed by `(`, `.` or `[`');
        val = span({ type: 'Super' }, t, t);
        return;
      }
      case 'import': {
        // Dynamic `import(url)` or `import.meta`.
        next();
        if (cur.type.label === '.') {
          next();
          if (!isName('meta')) return fail('The only valid meta property for `import` is `import.meta`');
          const propTok = next();
          val = span({
            type: 'MetaProperty',
            meta: mkIdentifier('import', t),
            property: mkIdentifier('meta', propTok),
          }, t, propTok);
          return;
        }
        if (cur.type.label !== '(') return unexpected();
        val = mkIdentifier('import', t);
        return;
      }
      // ES2022 private brand check `#field in obj`.
      case 'privateId': {
        const op = top();
        if (op.prefixes !== null || op.news !== null || classDepth === 0) return unexpected();
        next();
        val = span({ type: 'PrivateIdentifier', name: '#' + t.value }, t, t);
        return;
      }
      case 'function':
        startFunction('FunctionExpression', null, true, false);
        return;
      case 'class':
        startClass(true, false);
        return;
      case '(': {
        const openTok = next();
        if (cur.type.label === ')') {
          next();
          if (cur.type.label !== '=>' || cur.nl) {
            return fail('`()` is only valid as an arrow function parameter list', openTok);
          }
          if (!arrowPositionOk(cur)) return;
          next();
          startArrowBody([], openTok, false);
          return;
        }
        const f = { h: onParen, openTok, items: [], sNoIn: noIn, trailingComma: null, rest: null };
        frames.push(f);
        noIn = false;
        parenNext(f);
        return;
      }
      case '[': {
        const f = { h: onArray, openTok: next(), elements: [], spread: null, restComma: false, sNoIn: noIn };
        frames.push(f);
        noIn = false;
        arrayNext(f);
        return;
      }
      case '{': {
        const f = {
          h: onObject, openTok: next(), properties: [], st: 0, pm: null, sNoIn: noIn,
        };
        frames.push(f);
        noIn = false;
        objectNext(f);
        return;
      }
      case '`':
        startTemplate(false);
        return;
      default:
        unexpected();
    }
  }

  // ---- parenthesised expression / arrow parameter list ----
  function parenNext(f) {
    if (cur.type.label === '...') {
      // Only an arrow parameter list can contain a rest element.
      f.rest = next();
      mode = M_PATTERN;
      return;
    }
    mode = M_ASSIGN;
  }
  function onParen(f, v) {
    if (f.rest !== null) {
      f.items.push(mkRestElement(v, f.rest));
      if (cur.type.label !== ')') return fail('A rest parameter must be last');
    } else {
      f.items.push(v);
      if (cur.type.label === ',') {
        const commaTok = next();
        if (cur.type.label !== ')') {
          parenNext(f);
          return;
        }
        f.trailingComma = commaTok;
      } else if (cur.type.label !== ')') {
        return fail('Expected `,` or `)` but found ' + describe(cur));
      }
    }
    const closeTok = next();
    noIn = f.sNoIn;
    frames.pop();
    if (cur.type.label === '=>' && !cur.nl) {
      if (!arrowPositionOk(cur)) return;
      next();
      const params = toParams(f.items);
      if (error !== null) return;
      startArrowBody(params, f.openTok, false);
      return;
    }
    if (f.rest !== null) return fail('Unexpected rest element outside a parameter list', f.rest);
    if (f.trailingComma !== null) {
      return fail('Unexpected trailing comma in parenthesised expression', f.trailingComma);
    }
    const inner = f.items.length === 1 ? f.items[0] : mkSequenceExpression(f.items);
    setParen(inner, f.openTok, closeTok);
    val = inner;
  }

  // ---- array literal ----
  function arrayNext(f) {
    for (;;) {
      if (error !== null) return;
      const l = cur.type.label;
      if (l === ']') {
        const closeTok = next();
        noIn = f.sNoIn;
        frames.pop();
        const node = span({ type: 'ArrayExpression', elements: f.elements }, f.openTok, closeTok);
        if (f.restComma) restCommas.add(node);
        val = node;
        return;
      }
      if (l === ',') {          // elision
        f.elements.push(null);
        next();
        continue;
      }
      if (l === '...') f.spread = next();
      mode = M_ASSIGN;
      return;
    }
  }
  function onArray(f, v) {
    const wasSpread = f.spread !== null;
    f.elements.push(wasSpread ? mkSpreadElement(v, f.spread) : v);
    f.spread = null;
    if (cur.type.label === ',') {
      next();
      f.restComma = wasSpread && cur.type.label === ']';
    } else if (cur.type.label !== ']') {
      return fail('Expected `,` or `]` in array literal but found ' + describe(cur));
    }
    arrayNext(f);
  }

  // ---- object literal ----
  function objectSeparator() {
    if (cur.type.label === ',') next();
    else if (cur.type.label !== '}') fail('Expected `,` or `}` in object literal but found ' + describe(cur));
  }
  function objectNext(f) {
    for (;;) {
      if (error !== null) return;
      if (cur.type.label === '}') {
        const closeTok = next();
        noIn = f.sNoIn;
        frames.pop();
        val = span({ type: 'ObjectExpression', properties: f.properties }, f.openTok, closeTok);
        return;
      }
      // Spread: `...expr`
      if (cur.type.label === '...') {
        f.pm = { tok: next() };
        f.st = 1;
        mode = M_ASSIGN;
        return;
      }
      // Optional `async` / `*` / `get` / `set` method modifiers. Each
      // word is a modifier only when a property name follows it;
      // otherwise it is the property's own name (`{ get: 1, async }`).
      const modStartTok = cur;
      let isAsync = false;
      let isGenerator = false;
      let kindName = null;
      if (isName('async')) {
        const n = peek2();
        if (!n.nl && (isKeyStart(n, false) || n.type.label === '*')) {
          next();
          isAsync = true;
        }
      }
      if (cur.type.label === '*') {
        next();
        isGenerator = true;
      }
      // Getter / setter: `get foo() {}`, `get [k]() {}`, `get default() {}`, `get "a"() {}`.
      // No line-break restriction applies after `get` / `set`.
      if (!isAsync && !isGenerator && (isName('get') || isName('set')) &&
          isKeyStart(peek2(), false)) {
        kindName = next().value;
      }
      const pm = { tok: modStartTok, isAsync, isGenerator, kindName, key: null, keyTok: null, computed: false };
      // Computed key: `[expr]: value`, `[expr]() {}`, `*[expr]() {}`, `get [expr]() {}`.
      if (cur.type.label === '[') {
        pm.keyTok = next();
        pm.computed = true;
        f.pm = pm;
        f.st = 2;
        mode = M_ASSIGN;
        return;
      }
      const keyTok = cur;
      const kl = keyTok.type.label;
      if (kl === 'string' || kl === 'num') {
        next();
        pm.key = mkLiteral(keyTok.value, src.slice(keyTok.start, keyTok.end), keyTok);
      } else if (kl === 'name' || keyTok.type.keyword) {
        next();
        pm.key = mkIdentifier(keyTok.value, keyTok);
      } else {
        return unexpected();
      }
      pm.keyTok = keyTok;
      if (!objectAfterKey(f, pm)) return;
    }
  }
  // The property key has been read. Returns true when the property was
  // completed inline and the caller should go on to the next one.
  function objectAfterKey(f, pm) {
    f.pm = pm;
    if (pm.kindName !== null || pm.isAsync || pm.isGenerator || cur.type.label === '(') {
      if (cur.type.label !== '(') {
        unexpected();
        return false;
      }
      f.st = 3;
      pushFunction('FunctionExpression', null, cur, pm.isAsync, pm.isGenerator);
      return false;
    }
    if (cur.type.label === ':') {
      next();
      f.st = 4;
      mode = M_ASSIGN;
      return false;
    }
    // Shorthand `{ name }` / cover-initialised `{ name = 1 }`: the name
    // must be an identifier, not a reserved word or a literal.
    if (pm.computed || pm.keyTok.type.label !== 'name') {
      unexpected();
      return false;
    }
    if (cur.type.label === '=') {
      next();
      f.st = 5;
      mode = M_ASSIGN;
      return false;
    }
    f.properties.push(mkProperty(pm.key, pm.key, 'init', true, false, false, pm.keyTok));
    objectSeparator();
    return true;
  }
  function onObject(f, v) {
    const pm = f.pm;
    switch (f.st) {
      case 1:   // spread argument
        f.properties.push(mkSpreadElement(v, pm.tok));
        break;
      case 2:   // computed key
        expect(']');
        pm.key = v;
        if (!objectAfterKey(f, pm)) return;
        objectNext(f);
        return;
      case 3: { // method / accessor function
        if (pm.kindName !== null) {
          const kindName = pm.kindName;
          const nParams = v.params.length;
          if (kindName === 'get' ? nParams !== 0 : (nParams !== 1 || v.params[0].type === 'RestElement')) {
            return fail(kindName === 'get' ? 'A getter must have no parameters'
              : 'A setter must have exactly one parameter', v);
          }
          // Plain ESTree: the accessor keeps its own key and carries
          // `kind: 'get' | 'set'`; the IR decides how accessors are stored.
          // A statically named accessor is keyed by an Identifier carrying
          // the name, whatever its spelling (`get "a b"() {}`).
          const key = pm.computed ? pm.key : mkIdentifier(String(pm.keyTok.value), pm.keyTok);
          f.properties.push(mkProperty(key, v, kindName, false, pm.computed, false, pm.tok));
        } else {
          f.properties.push(mkProperty(pm.key, v, 'init', false, pm.computed, true, pm.tok));
        }
        break;
      }
      case 4:   // `key: value`
        f.properties.push(mkProperty(pm.key, v, 'init', false, pm.computed, false, pm.tok));
        break;
      default: { // cover-initialised shorthand: `({ a = 1 }) => a`, `({ a = 1 } = o)`
        const prop = mkProperty(pm.key, mkAssignmentPattern(pm.key, v), 'init', true, false, false, pm.keyTok);
        coverInits.add(prop);
        f.properties.push(prop);
      }
    }
    f.pm = null;
    objectSeparator();
    objectNext(f);
  }

  // ====================================================================
  // Functions
  // ====================================================================

  // The current token is `function`. `asyncTok` is the already
  // consumed `async`, if any.
  function startFunction(type, asyncTok, isExpression, nameOptional) {
    const fnTok = next();
    const isGenerator = eat('*') !== null;
    let id = null;
    if (cur.type.label === 'name') {
      const idTok = next();
      id = mkIdentifier(idTok.value, idTok);
    } else if (!isExpression && !nameOptional) {
      return fail('Expected a function name but found ' + describe(cur));
    }
    pushFunction(type, id, asyncTok || fnTok, asyncTok !== null, isGenerator);
  }

  // The current token must be the `(` opening the parameter list.
  // Parameters and body are parsed on the shared frame stack; the
  // finished function node is delivered to the frame below.
  function pushFunction(type, id, startRef, isAsync, isGenerator) {
    const f = {
      h: onFunction, st: 0, type, id, startRef, isAsync, isGenerator,
      params: [], rest: null, target: null, sNoIn: noIn,
      sAsync: false, sGen: false, sFn: false, sLabels: null, sBreak: 0, sLoop: 0, sNoReturn: false,
    };
    expect('(');
    frames.push(f);
    enterFunction(f, isAsync, isGenerator);
    noIn = false;
    functionParamNext(f);
  }
  function functionParamNext(f) {
    if (cur.type.label === ')') {
      next();
      f.st = 2;
      mode = M_BLOCK;
      return;
    }
    if (cur.type.label === '...') f.rest = next();
    f.st = 0;
    mode = M_PATTERN;
  }
  function onFunction(f, v) {
    if (f.st === 2) {
      frames.pop();
      leaveFunction(f);
      noIn = f.sNoIn;
      val = mkFunction(f.type, f.id, f.params, v, f.isAsync, f.isGenerator, f.startRef);
      return;
    }
    if (f.st === 0) {
      if (f.rest !== null) {
        f.params.push(mkRestElement(v, f.rest));
        if (cur.type.label !== ')') return fail('A rest parameter must be last');
      } else if (cur.type.label === '=') {   // default value: `x = 1`
        next();
        f.target = v;
        f.st = 1;
        mode = M_ASSIGN;
        return;
      } else {
        f.params.push(v);
      }
    } else {
      f.params.push(mkAssignmentPattern(f.target, v));
    }
    if (cur.type.label === ',') {
      next();     // also covers a trailing comma: `function f(a, b,)`
    } else if (cur.type.label !== ')') {
      return fail('Expected `,` or `)` in parameter list but found ' + describe(cur));
    }
    functionParamNext(f);
  }

  // ====================================================================
  // Classes
  // ====================================================================

  // The current token is `class`.
  function startClass(isExpression, nameOptional) {
    const classTok = next();
    let id = null;
    if (cur.type.label === 'name') {
      const idTok = next();
      id = mkIdentifier(idTok.value, idTok);
    } else if (!isExpression && !nameOptional) {
      return fail('Expected a class name but found ' + describe(cur));
    }
    const f = {
      h: onClass, st: 0, classTok, id, superClass: null,
      type: (isExpression || id === null) ? 'ClassExpression' : 'ClassDeclaration',
      openTok: null, members: [], m: null, sNoIn: noIn,
      sAsync: false, sGen: false, sFn: false, sLabels: null, sBreak: 0, sLoop: 0, sNoReturn: false,
    };
    frames.push(f);
    if (cur.type.label === 'extends') {
      next();
      f.st = 1;
      mode = M_LHS;
      return;
    }
    classOpen(f);
  }
  function classOpen(f) {
    f.openTok = expect('{');
    noIn = false;
    classDepth++;
    classNext(f);
  }
  // Class element bodies other than methods (field initialisers, static
  // blocks) are function-like boundaries too.
  function classEnterInit(f) {
    enterFunction(f, false, false);
  }
  function classLeaveInit(f) {
    leaveFunction(f);
  }
  function classNext(f) {
    for (;;) {
      if (error !== null) return;
      if (cur.type.label === ';') {   // empty members are legal
        next();
        continue;
      }
      if (cur.type.label === '}') {
        const closeTok = next();
        noIn = f.sNoIn;
        classDepth--;
        frames.pop();
        const body = span({ type: 'ClassBody', body: f.members }, f.openTok, closeTok);
        val = span({
          type: f.type, id: f.id, superClass: f.superClass, body,
        }, f.classTok, closeTok);
        return;
      }
      const startTok = cur;
      const m = {
        startTok, isStatic: false, isAsync: false, isGenerator: false,
        accessorKind: null, computed: false, key: null, nameTok: null,
      };
      // `static`, `async`, `get` and `set` are modifiers only when a
      // member name follows; otherwise the word is the member's own
      // name (`static() {}`, `get = 1;`, `async;`).
      if (isName('static')) {
        const n = peek2();
        // ES2022 `static { ... }` initialization block.
        if (n.type.label === '{') {
          next();
          f.m = m;
          f.st = 5;
          classEnterInit(f);
          noReturn = true;
          mode = M_BLOCK;
          return;
        }
        if (isKeyStart(n, true) || n.type.label === '*') {
          next();
          m.isStatic = true;
        }
      }
      // Per spec `[no LineTerminator here]` after `async`.
      if (isName('async')) {
        const n = peek2();
        if (!n.nl && (isKeyStart(n, true) || n.type.label === '*')) {
          next();
          m.isAsync = true;
        }
      }
      if (cur.type.label === '*') {
        next();
        m.isGenerator = true;
      }
      // Getter / setter: `get name() { body }`, `set name(v) { body }`,
      // including `get #x()`, `get default()`, `get [k]()`, `get "a"()`.
      // A line break after `get` / `set` does not end the member.
      if (!m.isAsync && !m.isGenerator && (isName('get') || isName('set')) &&
          isKeyStart(peek2(), true)) {
        m.accessorKind = next().value;
      }
      // Computed member name: `[Symbol.iterator]() { … }` or computed
      // field `[k] = 1;` / `[k];`.
      if (cur.type.label === '[') {
        m.nameTok = next();
        m.computed = true;
        f.m = m;
        f.st = 2;
        mode = M_ASSIGN;
        return;
      }
      // Reserved words are legal member names — `delete(t) {}`,
      // `new()`, `class` — and d3 ships exactly that.
      const nameTok = cur;
      const nl = nameTok.type.label;
      if (nl !== 'name' && nl !== 'privateId' && nl !== 'string' && nl !== 'num' &&
          !nameTok.type.keyword) {
        return unexpected();
      }
      next();
      m.nameTok = nameTok;
      if (!classAfterKey(f, m)) return;
    }
  }
  // The member name has been read. Returns true when the member was
  // completed inline (a field without initialiser).
  function classAfterKey(f, m) {
    f.m = m;
    if (cur.type.label === '(') {
      f.st = 3;
      pushFunction('FunctionExpression', null, cur, m.isAsync, m.isGenerator);
      return false;
    }
    if (m.isAsync || m.isGenerator || m.accessorKind !== null) {
      unexpected();
      return false;
    }
    // Field: `name = expr ;` or `name ;` (or `#name = expr ;`).
    if (cur.type.label === '=') {
      next();
      f.st = 4;
      classEnterInit(f);
      mode = M_ASSIGN;
      return false;
    }
    classField(f, m, null);
    return true;
  }
  // Private members: lex.js tokenises `#name` as a single `privateId`
  // token with value = the bare name. We prefix it with `#` and treat
  // it as a normal identifier for all subsequent stages.
  function classMemberName(nameTok) {
    return (nameTok.type.label === 'privateId' ? '#' : '') + String(nameTok.value);
  }
  function classField(f, m, init) {
    const endRef = semicolon() || init || last;
    const key = m.computed ? m.key : mkIdentifier(classMemberName(m.nameTok), m.nameTok);
    f.members.push(mkFieldDefinition(key, init, m.isStatic, m.startTok, m.computed, endRef));
  }
  function onClass(f, v) {
    const m = f.m;
    switch (f.st) {
      case 1:   // heritage
        f.superClass = v;
        classOpen(f);
        return;
      case 2:   // computed key
        expect(']');
        m.key = v;
        if (!classAfterKey(f, m)) return;
        break;
      case 3: { // method / accessor function
        const accessorKind = m.accessorKind;
        if (accessorKind !== null) {
          const nParams = v.params.length;
          if (accessorKind === 'get' ? nParams !== 0 : (nParams !== 1 || v.params[0].type === 'RestElement')) {
            return fail(accessorKind === 'get' ? 'A getter must have no parameters'
              : 'A setter must have exactly one parameter', v);
          }
        }
        if (m.computed) {
          f.members.push(mkMethodDefinition(
            m.key, v, accessorKind !== null ? accessorKind : 'method', m.isStatic, m.startTok, true));
        } else if (accessorKind !== null) {
          // Produced as a MethodDefinition of kind 'get' / 'set' under the
          // property's own name (ESTree); the IR decides how accessors
          // are stored.
          f.members.push(mkMethodDefinition(
            mkIdentifier(classMemberName(m.nameTok), m.nameTok), v, accessorKind, m.isStatic, m.startTok));
        } else {
          const name = classMemberName(m.nameTok);
          f.members.push(mkMethodDefinition(
            mkIdentifier(name, m.nameTok), v,
            name === 'constructor' && !m.isStatic ? 'constructor' : 'method',
            m.isStatic, m.startTok));
        }
        break;
      }
      case 4:   // field initialiser
        classLeaveInit(f);
        classField(f, m, v);
        break;
      default:  // static block
        classLeaveInit(f);
        f.members.push(span({ type: 'StaticBlock', body: v.body }, m.startTok, v));
    }
    f.m = null;
    classNext(f);
  }

  // ====================================================================
  // Binding patterns
  // ====================================================================

  // Identifier, ObjectPattern or ArrayPattern (arbitrary nesting,
  // computed keys `{ [k]: v = def }`, rest elements, holes).
  function startPattern() {
    const t = cur;
    const l = t.type.label;
    if (l === 'name') {
      next();
      val = mkIdentifier(t.value, t);
      return;
    }
    if (l === '{') {
      const f = {
        h: onObjectPattern, openTok: next(), properties: [], st: 0,
        key: null, keyTok: null, computed: false, target: null, sNoIn: noIn,
      };
      frames.push(f);
      noIn = false;
      objectPatternNext(f);
      return;
    }
    if (l === '[') {
      const f = {
        h: onArrayPattern, openTok: next(), elements: [], st: 0, target: null, rest: null, sNoIn: noIn,
      };
      frames.push(f);
      noIn = false;
      arrayPatternNext(f);
      return;
    }
    fail('Expected a binding name or pattern but found ' + describe(t));
  }

  function patternProperty(f, value, shorthand) {
    f.properties.push(span({
      type: 'Property',
      key: f.key,
      value,
      kind: 'init',
      shorthand,
      computed: f.computed,
      method: false,
    }, f.keyTok, value));
    if (cur.type.label === ',') next();
    else if (cur.type.label !== '}') fail('Expected `,` or `}` in object pattern but found ' + describe(cur));
  }
  function objectPatternNext(f) {
    for (;;) {
      if (error !== null) return;
      const t = cur;
      const l = t.type.label;
      if (l === '}') {
        const closeTok = next();
        noIn = f.sNoIn;
        frames.pop();
        val = span({ type: 'ObjectPattern', properties: f.properties }, f.openTok, closeTok);
        return;
      }
      if (l === '...') {
        f.keyTok = next();
        f.st = 1;
        mode = M_PATTERN;
        return;
      }
      // Computed property key in destructuring: `const { [k]: v = d } = o`.
      if (l === '[') {
        f.keyTok = next();
        f.computed = true;
        f.st = 2;
        mode = M_ASSIGN;
        return;
      }
      if (l !== 'name' && l !== 'string' && l !== 'num' && !t.type.keyword) {
        return fail('Expected a property name in object pattern but found ' + describe(t));
      }
      next();
      f.keyTok = t;
      f.computed = false;
      f.key = mkIdentifier(String(t.value), t);
      if (cur.type.label === ':') {
        next();
        f.st = 3;
        mode = M_PATTERN;
        return;
      }
      // Shorthand `{ a }` / `{ a = 1 }` binds the name itself.
      if (l !== 'name') return unexpected();
      const target = mkIdentifier(t.value, t);
      if (cur.type.label === '=') {
        next();
        f.target = target;
        f.st = 4;
        mode = M_ASSIGN;
        return;
      }
      patternProperty(f, target, true);
    }
  }
  function onObjectPattern(f, v) {
    switch (f.st) {
      case 1:   // rest
        f.properties.push(mkRestElement(v, f.keyTok));
        if (cur.type.label !== '}') return fail('A rest element must be last in an object pattern');
        break;
      case 2:   // computed key
        expect(']');
        expect(':');
        f.key = v;
        f.st = 3;
        mode = M_PATTERN;
        return;
      case 3:   // `key: target`
        if (cur.type.label === '=') {
          next();
          f.target = v;
          f.st = 5;
          mode = M_ASSIGN;
          return;
        }
        patternProperty(f, v, false);
        break;
      case 4:   // `a = default`
        patternProperty(f, mkAssignmentPattern(f.target, v), true);
        break;
      default:  // `key: target = default`
        patternProperty(f, mkAssignmentPattern(f.target, v), false);
    }
    objectPatternNext(f);
  }

  function arrayPatternNext(f) {
    for (;;) {
      if (error !== null) return;
      const l = cur.type.label;
      if (l === ']') {
        const closeTok = next();
        noIn = f.sNoIn;
        frames.pop();
        val = span({ type: 'ArrayPattern', elements: f.elements }, f.openTok, closeTok);
        return;
      }
      if (l === ',') {
        f.elements.push(null);
        next();
        continue;
      }
      if (l === '...') f.rest = next();
      f.st = 0;
      mode = M_PATTERN;
      return;
    }
  }
  function onArrayPattern(f, v) {
    if (f.st === 0) {
      if (f.rest !== null) {
        f.elements.push(mkRestElement(v, f.rest));
        f.rest = null;
        if (cur.type.label !== ']') return fail('A rest element must be last in an array pattern');
        arrayPatternNext(f);
        return;
      }
      if (cur.type.label === '=') {
        next();
        f.target = v;
        f.st = 1;
        mode = M_ASSIGN;
        return;
      }
      f.elements.push(v);
    } else {
      f.elements.push(mkAssignmentPattern(f.target, v));
    }
    if (cur.type.label === ',') next();
    else if (cur.type.label !== ']') return fail('Expected `,` or `]` in array pattern but found ' + describe(cur));
    arrayPatternNext(f);
  }

  // ====================================================================
  // Statements
  // ====================================================================

  function startBlock() {
    if (cur.type.label !== '{') return fail('Expected `{` but found ' + describe(cur));
    const f = { h: onBlock, openTok: next(), body: [] };
    frames.push(f);
    blockNext(f);
  }
  function blockNext(f) {
    if (cur.type.label === '}') {
      const closeTok = next();
      frames.pop();
      val = span({ type: 'BlockStatement', body: f.body }, f.openTok, closeTok);
      return;
    }
    mode = M_STMT;
    modeArg = DECL_ALL;
  }
  function onBlock(f, v) {
    f.body.push(v);
    blockNext(f);
  }

  function startStatement(declCtx) {
    const t = cur;
    const l = t.type.label;
    // A label names a loop only if the statement it (transitively)
    // labels is one. Decided here, when that statement starts.
    if (labels.length > 0 && labels[labels.length - 1].fresh &&
        !(l === 'name' && peek2().type.label === ':')) {
      const isLoop = l === 'for' || l === 'while' || l === 'do';
      for (let i = labels.length - 1; i >= 0 && labels[i].fresh; i--) {
        labels[i].fresh = false;
        labels[i].loop = isLoop;
      }
    }
    switch (l) {
      case ';':
        next();
        val = span({ type: 'EmptyStatement' }, t, t);
        return;
      case '{':
        startBlock();
        return;
      case 'var':
        next();
        startVarDeclaration('var', t, false);
        return;
      case 'const':
        if (declCtx !== DECL_ALL) {
          return fail('A lexical declaration is not allowed in a single-statement context');
        }
        next();
        startVarDeclaration('const', t, false);
        return;
      case 'name': {
        const v = t.value;
        if (v === 'let') {
          if (declCtx === DECL_ALL) {
            if (isLetDeclarationStart()) {
              next();
              startVarDeclaration('let', t, false);
              return;
            }
          } else if (peek2().type.label === '[') {
            return fail('A lexical declaration is not allowed in a single-statement context');
          }
        } else if (v === 'using') {
          if (declCtx === DECL_ALL && isUsingBinding(peek2())) {
            next();
            startVarDeclaration('using', t, false);
            return;
          }
        } else if (v === 'await') {
          if (declCtx === DECL_ALL && (inAsync || !inFunction)) {
            const n = peek2();
            if (n.type.label === 'name' && n.value === 'using' && !n.nl && isUsingBinding(peek3())) {
              next();
              next();
              startVarDeclaration('await using', t, false);
              return;
            }
          }
        } else if (v === 'async') {
          // `async function f() { … }` in statement position.
          const n = peek2();
          if (n.type.label === 'function' && !n.nl) {
            if (declCtx !== DECL_ALL) {
              return fail('An async function declaration is not allowed in a single-statement context');
            }
            next();
            startFunction('FunctionDeclaration', t, false, false);
            return;
          }
        }
        // Labeled statement (`label: stmt`).
        if (peek2().type.label === ':') {
          for (let i = 0; i < labels.length; i++) {
            if (labels[i].name === v) return fail('Label `' + v + '` is already declared');
          }
          next();
          next();
          labels.push({ name: v, loop: false, fresh: true });
          frames.push({ h: onLabeled, label: mkIdentifier(v, t) });
          mode = M_STMT;
          modeArg = DECL_FN;
          return;
        }
        break;
      }
      case 'function': {
        if (declCtx === DECL_NONE) {
          return fail('A function declaration is not allowed in a single-statement context');
        }
        if (declCtx === DECL_FN && peek2().type.label === '*') {
          return fail('A generator declaration is not allowed in a single-statement context');
        }
        startFunction('FunctionDeclaration', null, false, false);
        return;
      }
      case 'class':
        if (declCtx !== DECL_ALL) {
          return fail('A class declaration is not allowed in a single-statement context');
        }
        startClass(false, false);
        return;
      case 'if':
        next();
        expect('(');
        frames.push({ h: onIf, st: 0, startTok: t, test: null, consequent: null });
        mode = M_EXPR;
        return;
      case 'for':
        startFor(t);
        return;
      case 'while':
        next();
        expect('(');
        frames.push({ h: onWhile, st: 0, startTok: t, test: null });
        mode = M_EXPR;
        return;
      case 'do':
        next();
        frames.push({ h: onDoWhile, st: 0, startTok: t, body: null });
        loopDepth++;
        breakDepth++;
        mode = M_STMT;
        modeArg = DECL_NONE;
        return;
      case 'return': {
        if (noReturn) return fail('`return` is not allowed in a class static block');
        next();
        // Per spec `[no LineTerminator here]` after `return`.
        const nl = cur.type.label;
        if (nl === ';' || nl === '}' || nl === 'eof' || cur.nl) {
          const semiTok = eat(';');
          val = span({ type: 'ReturnStatement', argument: null }, t, semiTok || t);
          return;
        }
        frames.push({ h: onReturnOrThrow, type: 'ReturnStatement', startTok: t });
        mode = M_EXPR;
        return;
      }
      case 'throw':
        next();
        if (cur.nl) return fail('A line break is not allowed between `throw` and its operand');
        frames.push({ h: onReturnOrThrow, type: 'ThrowStatement', startTok: t });
        mode = M_EXPR;
        return;
      case 'break':
      case 'continue': {
        next();
        let label = null;
        // Per spec `[no LineTerminator here]` before optional label.
        if (cur.type.label === 'name' && !cur.nl) {
          const labelTok = next();
          label = mkIdentifier(labelTok.value, labelTok);
          let target = null;
          for (let i = labels.length - 1; i >= 0 && target === null; i--) {
            if (labels[i].name === label.name) target = labels[i];
          }
          if (target === null) return fail('Undefined label `' + label.name + '`', label);
          if (l === 'continue' && !target.loop && !target.fresh) {
            return fail('`continue` must target a loop label', label);
          }
        } else if (l === 'break' ? breakDepth === 0 : loopDepth === 0) {
          return fail('Illegal `' + l + '` statement: not inside a ' +
            (l === 'break' ? 'loop or switch' : 'loop'), t);
        }
        const semiTok = semicolon();
        val = span({
          type: l === 'break' ? 'BreakStatement' : 'ContinueStatement', label,
        }, t, semiTok || label || t);
        return;
      }
      case 'try':
        next();
        frames.push({ h: onTry, st: 0, startTok: t, block: null, catchTok: null, param: null, handler: null });
        mode = M_BLOCK;
        return;
      case 'switch':
        next();
        expect('(');
        frames.push({ h: onSwitch, st: 0, startTok: t, discriminant: null, cases: [], current: null, sawDefault: false });
        mode = M_EXPR;
        return;
      case 'with':
        next();
        expect('(');
        frames.push({ h: onWith, st: 0, startTok: t, object: null });
        mode = M_EXPR;
        return;
      case 'debugger': {
        next();
        const semiTok = semicolon();
        val = span({ type: 'DebuggerStatement' }, t, semiTok || t);
        return;
      }
      case 'import': {
        // Dynamic `import(url)` or `import.meta` at statement start is an
        // expression statement, not an ImportDeclaration.
        const nl = peek2().type.label;
        if (nl === '(' || nl === '.') break;
        next();
        val = parseImportDeclaration(t);
        return;
      }
      case 'export':
        startExport(next());
        return;
      default:
        break;
    }
    // Expression statement — comma-level: a minifier folds a run of
    // statements into one `a(), b(), c();`.
    frames.push({ h: onExpressionStatement });
    startExpression();
  }

  function onExpressionStatement(f, v) {
    const semiTok = semicolon();
    frames.pop();
    val = span({ type: 'ExpressionStatement', expression: v }, v, semiTok || v);
  }
  function onLabeled(f, body) {
    frames.pop();
    labels.pop();
    val = span({ type: 'LabeledStatement', label: f.label, body }, f.label, body);
  }
  function onReturnOrThrow(f, argument) {
    const semiTok = semicolon();
    frames.pop();
    val = span({ type: f.type, argument }, f.startTok, semiTok || argument);
  }
  function onIf(f, v) {
    if (f.st === 0) {
      expect(')');
      f.test = v;
      f.st = 1;
      mode = M_STMT;
      modeArg = DECL_FN;
      return;
    }
    if (f.st === 1) {
      if (cur.type.label === 'else') {
        next();
        f.consequent = v;
        f.st = 2;
        mode = M_STMT;
        modeArg = DECL_FN;
        return;
      }
      frames.pop();
      val = span({ type: 'IfStatement', test: f.test, consequent: v, alternate: null }, f.startTok, v);
      return;
    }
    frames.pop();
    val = span({
      type: 'IfStatement', test: f.test, consequent: f.consequent, alternate: v,
    }, f.startTok, v);
  }
  function onWhile(f, v) {
    if (f.st === 0) {
      expect(')');
      f.test = v;
      f.st = 1;
      loopDepth++;
      breakDepth++;
      mode = M_STMT;
      modeArg = DECL_NONE;
      return;
    }
    loopDepth--;
    breakDepth--;
    frames.pop();
    val = span({ type: 'WhileStatement', test: f.test, body: v }, f.startTok, v);
  }
  function onDoWhile(f, v) {
    if (f.st === 0) {
      loopDepth--;
      breakDepth--;
      f.body = v;
      expect('while');
      expect('(');
      f.st = 1;
      mode = M_EXPR;
      return;
    }
    const closeTok = expect(')');
    // The `;` after `do … while (…)` is always optional.
    const semiTok = eat(';');
    frames.pop();
    val = span({ type: 'DoWhileStatement', body: f.body, test: v }, f.startTok, semiTok || closeTok);
  }
  function onWith(f, v) {
    if (f.st === 0) {
      expect(')');
      f.object = v;
      f.st = 1;
      mode = M_STMT;
      modeArg = DECL_NONE;
      return;
    }
    frames.pop();
    val = span({ type: 'WithStatement', object: f.object, body: v }, f.startTok, v);
  }

  // --- try / catch / finally -------------------------------------------
  //
  //   try Block Catch | try Block Finally | try Block Catch Finally
  //   Catch: `catch` [ `(` CatchParameter `)` ] Block   (binding optional, ES2019)
  function onTry(f, v) {
    switch (f.st) {
      case 0:
        f.block = v;
        if (cur.type.label === 'catch') {
          f.catchTok = next();
          if (cur.type.label === '(') {
            next();
            f.st = 1;
            mode = M_PATTERN;
            return;
          }
          f.st = 2;
          mode = M_BLOCK;
          return;
        }
        if (cur.type.label !== 'finally') {
          return fail('Expected `catch` or `finally` after `try` block but found ' + describe(cur));
        }
        next();
        f.st = 3;
        mode = M_BLOCK;
        return;
      case 1:
        expect(')');
        f.param = v;
        f.st = 2;
        mode = M_BLOCK;
        return;
      case 2:
        f.handler = span({ type: 'CatchClause', param: f.param, body: v }, f.catchTok, v);
        if (cur.type.label === 'finally') {
          next();
          f.st = 3;
          mode = M_BLOCK;
          return;
        }
        frames.pop();
        val = span({
          type: 'TryStatement', block: f.block, handler: f.handler, finalizer: null,
        }, f.startTok, f.handler);
        return;
      default:
        frames.pop();
        val = span({
          type: 'TryStatement', block: f.block, handler: f.handler, finalizer: v,
        }, f.startTok, v);
    }
  }

  // --- switch -----------------------------------------------------------
  function switchCloseCase(f) {
    const c = f.current;
    if (c === null) return;
    f.current = null;
    const n = c.consequent.length;
    f.cases.push(span({
      type: 'SwitchCase', test: c.test, consequent: c.consequent,
    }, c.startTok, n > 0 ? c.consequent[n - 1] : c.colonTok));
  }
  function switchNext(f) {
    for (;;) {
      if (error !== null) return;
      const t = cur;
      const l = t.type.label;
      if (l === '}') {
        switchCloseCase(f);
        const closeTok = next();
        breakDepth--;
        frames.pop();
        val = span({
          type: 'SwitchStatement', discriminant: f.discriminant, cases: f.cases,
        }, f.startTok, closeTok);
        return;
      }
      if (l === 'case') {
        switchCloseCase(f);
        next();
        f.current = { startTok: t, test: null, colonTok: null, consequent: [] };
        f.st = 1;
        mode = M_EXPR;
        return;
      }
      if (l === 'default') {
        switchCloseCase(f);
        if (f.sawDefault) return fail('More than one `default` clause in switch statement');
        f.sawDefault = true;
        next();
        f.current = { startTok: t, test: null, colonTok: expect(':'), consequent: [] };
        continue;
      }
      if (f.current === null) {
        return fail('Expected `case`, `default` or `}` in switch but found ' + describe(t));
      }
      f.st = 2;
      mode = M_STMT;
      modeArg = DECL_ALL;
      return;
    }
  }
  function onSwitch(f, v) {
    if (f.st === 0) {
      expect(')');
      expect('{');
      f.discriminant = v;
      breakDepth++;
    } else if (f.st === 1) {
      f.current.test = v;
      f.current.colonTok = expect(':');
    } else {
      f.current.consequent.push(v);
    }
    switchNext(f);
  }

  // --- variable declarations --------------------------------------------
  //
  // The keyword(s) have been consumed. In a `for` head (`inFor`) the
  // declaration is delivered without its terminator and unvalidated:
  // the loop knows whether initialisers are required.
  function startVarDeclaration(kind, startTok, inFor) {
    frames.push({ h: onVar, st: 0, kind, startTok, inFor, declarations: [], id: null });
    mode = M_PATTERN;
  }
  function checkDeclarators(kind, declarations) {
    for (const d of declarations) {
      if (d.init !== null) continue;
      if (kind !== 'var' && kind !== 'let') return fail('Missing initializer in `' + kind + '` declaration', d);
      if (d.id.type !== 'Identifier') return fail('Missing initializer in destructuring declaration', d);
    }
  }
  function onVar(f, v) {
    let init = null;
    if (f.st === 0) {
      f.id = v;
      if (cur.type.label === '=') {
        next();
        f.st = 1;
        mode = M_ASSIGN;
        return;
      }
    } else {
      init = v;
    }
    f.declarations.push(mkVariableDeclarator(f.id, init));
    if (cur.type.label === ',') {
      next();
      f.st = 0;
      mode = M_PATTERN;
      return;
    }
    frames.pop();
    const node = { type: 'VariableDeclaration', kind: f.kind, declarations: f.declarations };
    const lastDeclarator = f.declarations[f.declarations.length - 1];
    if (f.inFor) {
      val = span(node, f.startTok, lastDeclarator);
      return;
    }
    checkDeclarators(f.kind, f.declarations);
    val = span(node, f.startTok, semicolon() || lastDeclarator);
  }

  // --- for / for-in / for-of ----------------------------------------------
  function startFor(startTok) {
    next();
    // `for await (… of …)` — async iteration. `await: true` is kept on
    // the ForOfStatement.
    const isAwait = isName('await');
    if (isAwait) {
      if (inFunction && !inAsync) return fail('`for await` is only valid in an async function');
      next();
    }
    expect('(');
    const f = {
      h: onFor, st: 0, startTok, isAwait, init: null, test: null, update: null,
      left: null, right: null, isOf: false,
    };
    frames.push(f);
    const t = cur;
    const l = t.type.label;
    if (l === ';') {
      if (isAwait) return unexpected();
      next();
      forTest(f);
      return;
    }
    // The init slot forbids the `in` operator, so that `for (c in a)`
    // reads as a for-in loop. The flag is cleared again inside any
    // bracketing construct, matching the grammar's [In] parameter.
    noIn = true;
    if (l === 'var' || l === 'const') {
      next();
      startVarDeclaration(l, t, true);
      return;
    }
    if (l === 'name') {
      if (t.value === 'let' && isLetDeclarationStart()) {
        next();
        startVarDeclaration('let', t, true);
        return;
      }
      if (t.value === 'using' && isUsingBinding(peek2())) {
        next();
        startVarDeclaration('using', t, true);
        return;
      }
      if (t.value === 'await' && (inAsync || !inFunction)) {
        const n = peek2();
        if (n.type.label === 'name' && n.value === 'using' && !n.nl && isUsingBinding(peek3())) {
          next();
          next();
          startVarDeclaration('await using', t, true);
          return;
        }
      }
    }
    f.st = 1;
    mode = M_EXPR;
  }
  function forTest(f) {
    if (cur.type.label === ';') {
      next();
      forUpdate(f);
      return;
    }
    f.st = 3;
    mode = M_EXPR;
  }
  function forUpdate(f) {
    if (cur.type.label === ')') {
      next();
      f.st = 5;
      loopDepth++;
      breakDepth++;
      mode = M_STMT;
      modeArg = DECL_NONE;
      return;
    }
    f.st = 4;
    mode = M_EXPR;
  }
  function onFor(f, v) {
    switch (f.st) {
      case 0:     // init: declaration
      case 1: {   // init: expression
        noIn = false;
        const isDecl = f.st === 0;
        const isOf = isName('of');
        if (isOf || cur.type.label === 'in') {
          if (isDecl) {
            if (v.declarations.length !== 1) {
              return fail('A for-' + (isOf ? 'of' : 'in') + ' loop takes exactly one binding', v);
            }
            const d = v.declarations[0];
            // Annex B: `for (var x = 1 in o)` is legal in sloppy code.
            if (d.init !== null && (isOf || v.kind !== 'var' || d.id.type !== 'Identifier')) {
              return fail('A for-' + (isOf ? 'of' : 'in') + ' loop binding cannot have an initializer', d);
            }
          } else {
            checkAssignTarget(v, '=');
          }
          if (f.isAwait && !isOf) return fail('`for await` requires `of`');
          next();
          f.left = v;
          f.isOf = isOf;
          f.st = 2;
          // The iterated expression of for-in is comma-level: minifiers
          // write `for (d in b = b || {}, a)`. For-of takes a single
          // AssignmentExpression.
          mode = isOf ? M_ASSIGN : M_EXPR;
          return;
        }
        if (f.isAwait) return fail('`for await` requires `of`');
        if (isDecl) checkDeclarators(v.kind, v.declarations);
        f.init = v;
        expect(';');
        forTest(f);
        return;
      }
      case 2:
        expect(')');
        f.right = v;
        f.st = 6;
        loopDepth++;
        breakDepth++;
        mode = M_STMT;
        modeArg = DECL_NONE;
        return;
      case 3:
        f.test = v;
        expect(';');
        forUpdate(f);
        return;
      case 4:
        f.update = v;
        expect(')');
        f.st = 5;
        loopDepth++;
        breakDepth++;
        mode = M_STMT;
        modeArg = DECL_NONE;
        return;
      case 5:
        loopDepth--;
        breakDepth--;
        frames.pop();
        val = span({
          type: 'ForStatement', init: f.init, test: f.test, update: f.update, body: v,
        }, f.startTok, v);
        return;
      default:
        loopDepth--;
        breakDepth--;
        frames.pop();
        // `for (LEFT of RIGHT) BODY` / `for (LEFT in RIGHT) BODY`.
        // `left` is a VariableDeclaration (the declaring form) or an
        // arbitrary assignment target (the bare form).
        val = span({
          type: f.isOf ? 'ForOfStatement' : 'ForInStatement',
          left: f.left,
          right: f.right,
          body: v,
          await: f.isOf && f.isAwait,
        }, f.startTok, v);
    }
  }

  // --- ES module import / export declarations ----------------------------

  function stringLiteral() {
    if (cur.type.label !== 'string') fail('Expected a string literal but found ' + describe(cur));
    const t = next();
    return mkLiteral(t.value, src.slice(t.start, t.end), t);
  }

  // ModuleExportName: an identifier name (reserved words included) or a
  // string literal. Kept as an Identifier node either way.
  function moduleExportName() {
    const t = cur;
    const l = t.type.label;
    if (l !== 'name' && l !== 'string' && !t.type.keyword) {
      fail('Expected an import/export name but found ' + describe(t));
    }
    next();
    return mkIdentifier(String(t.value), t);
  }
  function bindingName() {
    if (cur.type.label !== 'name') fail('Expected a binding name but found ' + describe(cur));
    const t = next();
    return mkIdentifier(t.value, t);
  }

  // Import attributes: `with { type: "json" }` (and the older `assert`).
  function importAttributes() {
    const attributes = [];
    const isWith = cur.type.label === 'with';
    if (!isWith && !(isName('assert') && !cur.nl && peek2().type.label === '{')) return attributes;
    next();
    expect('{');
    while (cur.type.label !== '}') {
      if (error !== null) return attributes;
      const kt = cur;
      const kl = kt.type.label;
      let key;
      if (kl === 'string') {
        key = stringLiteral();
      } else if (kl === 'name' || kt.type.keyword) {
        key = mkIdentifier(next().value, kt);
      } else {
        unexpected();
        return attributes;
      }
      expect(':');
      const value = stringLiteral();
      attributes.push(span({ type: 'ImportAttribute', key, value }, key, value));
      if (cur.type.label !== ',') break;
      next();
    }
    expect('}');
    return attributes;
  }

  // The `import` keyword (`startTok`) has been consumed.
  function parseImportDeclaration(startTok) {
    const specifiers = [];
    if (cur.type.label !== 'string') {
      let needMore = true;
      // Optional default binding: `import def ...`
      if (cur.type.label === 'name') {
        const local = bindingName();
        specifiers.push(span({ type: 'ImportDefaultSpecifier', local }, local, local));
        needMore = eat(',') !== null;
      }
      if (needMore) {
        if (cur.type.label === '*') {
          const starTok = next();
          expectName('as');
          const local = bindingName();
          specifiers.push(span({ type: 'ImportNamespaceSpecifier', local }, starTok, local));
        } else if (cur.type.label === '{') {
          next();
          while (cur.type.label !== '}') {
            if (error !== null) break;
            const importedTok = cur;
            const imported = moduleExportName();
            let local;
            if (isName('as')) {
              next();
              local = bindingName();
            } else {
              if (importedTok.type.label !== 'name') {
                fail('Expected `as` after import name but found ' + describe(cur));
              }
              local = mkIdentifier(importedTok.value, importedTok);
            }
            specifiers.push(span({ type: 'ImportSpecifier', imported, local }, imported, local));
            if (cur.type.label !== ',') break;
            next();
          }
          expect('}');
        } else {
          unexpected();
        }
      }
      expectName('from');
    }
    const source = stringLiteral();
    const attributes = importAttributes();
    const endRef = last;
    return span({
      type: 'ImportDeclaration', specifiers, source, attributes,
    }, startTok, semicolon() || endRef);
  }

  // The `export` keyword (`startTok`) has been consumed.
  function startExport(startTok) {
    const t = cur;
    const l = t.type.label;
    if (l === 'default') {
      next();
      const f = { h: onExportDefault, startTok, isExpression: false };
      frames.push(f);
      // `export default function …` / `class …` is a declaration (its
      // name, when present, is bound in the module) and takes no `;`.
      if (cur.type.label === 'function') {
        const named = peek2().type.label === 'name' ||
          (la1.type.label === '*' && peek3().type.label === 'name');
        startFunction(named ? 'FunctionDeclaration' : 'FunctionExpression', null, false, true);
        return;
      }
      if (isName('async') && peek2().type.label === 'function' && !la1.nl) {
        const asyncTok = next();
        const n = peek2().type.label;
        const named = n === 'name' || (n === '*' && peek3().type.label === 'name');
        startFunction(named ? 'FunctionDeclaration' : 'FunctionExpression', asyncTok, false, true);
        return;
      }
      if (cur.type.label === 'class') {
        startClass(false, true);
        return;
      }
      f.isExpression = true;
      mode = M_ASSIGN;
      return;
    }
    if (l === '*') {
      next();
      let exported = null;
      if (isName('as')) {
        next();
        exported = moduleExportName();
      }
      expectName('from');
      const source = stringLiteral();
      const attributes = importAttributes();
      const endRef = last;
      val = span({
        type: 'ExportAllDeclaration', source, exported, attributes,
      }, startTok, semicolon() || endRef);
      return;
    }
    if (l === '{') {
      next();
      const specifiers = [];
      while (cur.type.label !== '}') {
        if (error !== null) return;
        const local = moduleExportName();
        let exported = local;
        if (isName('as')) {
          next();
          exported = moduleExportName();
        } else {
          exported = mkIdentifier(local.name, local);
        }
        specifiers.push(span({ type: 'ExportSpecifier', local, exported }, local, exported));
        if (cur.type.label !== ',') break;
        next();
      }
      expect('}');
      let source = null;
      let attributes = [];
      if (isName('from')) {
        next();
        source = stringLiteral();
        attributes = importAttributes();
      }
      const endRef = last;
      val = span({
        type: 'ExportNamedDeclaration', declaration: null, specifiers, source, attributes,
      }, startTok, semicolon() || endRef);
      return;
    }
    const isDeclaration = l === 'var' || l === 'const' || l === 'function' || l === 'class' ||
      (l === 'name' && (t.value === 'let' || t.value === 'async' || t.value === 'using' || t.value === 'await'));
    if (!isDeclaration) return unexpected();
    frames.push({ h: onExportNamed, startTok });
    mode = M_STMT;
    modeArg = DECL_ALL;
  }
  function onExportDefault(f, v) {
    frames.pop();
    const endRef = f.isExpression ? (semicolon() || v) : v;
    val = span({ type: 'ExportDefaultDeclaration', declaration: v }, f.startTok, endRef);
  }
  function onExportNamed(f, v) {
    if (v.type !== 'VariableDeclaration' && v.type !== 'FunctionDeclaration' &&
        v.type !== 'ClassDeclaration') {
      return fail('Expected a declaration after `export`', v);
    }
    frames.pop();
    val = span({
      type: 'ExportNamedDeclaration', declaration: v, specifiers: [], source: null, attributes: [],
    }, f.startTok, v);
  }

  // ====================================================================
  // Program & the machine
  // ====================================================================

  const body = [];
  function onProgram(f, v) {
    body.push(v);
  }
  frames.push({ h: onProgram });

  for (;;) {
    if (error !== null) break;
    if (mode !== M_NONE) {
      const m = mode;
      mode = M_NONE;
      switch (m) {
        case M_STMT: startStatement(modeArg); break;
        case M_EXPR: startExpression(); break;
        case M_ASSIGN: startAssign(); break;
        case M_PATTERN: startPattern(); break;
        case M_LHS: startOperand(true); break;
        default: startBlock();
      }
      continue;
    }
    if (val !== NOVAL) {
      const v = val;
      val = NOVAL;
      const f = frames[frames.length - 1];
      f.h(f, v);
      if (frames.length > 1 || mode !== M_NONE || val !== NOVAL) continue;
    }
    // Between top-level statements.
    if (frames.length !== 1) {
      fail('internal: parser stalled in `' + top().h.name + '`');
      break;
    }
    if (cur.type.label === 'eof') break;
    mode = M_STMT;
    modeArg = DECL_ALL;
  }

  if (error === null && coverInits.size > 0) {
    let first = null;
    for (const p of coverInits) {
      if (first === null || p.start < first.start) first = p;
    }
    fail('Shorthand property with an initializer is only valid in a destructuring pattern', first);
  }

  if (error !== null) return { program: null, error, tokens: sink };
  if (sink !== null) sink.push(cur);
  const program = {
    type: 'Program',
    body,
    sourceType,
    loc: { start: { line: 1, column: 0 }, end: cur.loc.end },
    start: 0,
    end: src.length,
  };
  program._jsanalyzeFilename = filename;
  return { program, error: null, tokens: sink };
}

// --- Parse entry points -----------------------------------------------

// parseModule: full source → Program node. A source that is not a
// valid program raises a SyntaxError (`file: message (line:col)`, with
// `pos` / `loc` / `file` properties) that the caller handles.
function parseModule(source, filename, options) {
  const result = parse(source, filename, options);
  if (result.error !== null) throw result.error;
  return result.program;
}

// createTokenStream: the tokens of `source` exactly as the grammar
// reads them — RegExp literals and template spans included — for
// consumers that scan a file without building a tree. Never throws: if
// the source does not parse, the stream simply ends where the parser
// stopped, and `error` holds the reason.
function createTokenStream(source, filename, options) {
  const result = parse(source, filename, Object.assign({}, options, {
    tokens: true,
    compileRegExp: false,
  }));
  const tokens = result.tokens;
  const end = String(source == null ? '' : source).length;
  const eofLoc = tokens.length > 0 ? tokens[tokens.length - 1].loc.end : { line: 1, column: 0 };
  const eof = tokens.length > 0 && tokens[tokens.length - 1].type.label === 'eof'
    ? tokens[tokens.length - 1]
    : { type: EOF_TYPE, value: undefined, start: end, end, loc: { start: eofLoc, end: eofLoc }, nl: false };
  let i = 0;
  return {
    error: result.error,
    getToken() { return i < tokens.length ? tokens[i++] : eof; },
  };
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
  createTokenStream,
};
