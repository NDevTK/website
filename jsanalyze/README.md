# jsanalyze

A self-contained, whole-program static analysis library for JavaScript and
browser HTML/DOM projects, built from first principles for **path-sensitive
precision**, **explicit soundness tracking**, and **strictly iterative
execution that never overflows the call stack**.

`jsanalyze` ships its own iterative ECMAScript lexer and ESTree parser (zero
external JS parser dependencies), lowers code into typed SSA IR, runs a
path-sensitive abstract-interpretation fixpoint backed by vendored Z3 WASM,
and returns a single consumer-agnostic `Trace`.

The modules under `consumers/` are **reference example usages** layered
strictly over the public `src/index.js` API — they demonstrate how to build
taint/PoC reporting, Content-Security-Policy derivation, network endpoint
tracing, and safe DOM source-to-source conversion without ever touching engine
internals.

---

## Architecture

```
Source (JS / HTML / CSS / multi-file project)
  │
  ▼
src/lex.js + src/parse.js        Self-contained iterative ES2025 lexer & parser
  │                               (exact byte spans; zero external parser deps)
  ▼
src/ir.js                        Typed SSA IR + CFG (single-file & multi-file
  │                               script/ES-module projects)
  ▼
src/worklist.js                  Iterative B4 multi-variant fixpoint + 5-layer
  │  ↔ src/transfer.js            reachability cascade + C3 k-CFA summary cache
  │    ├── transfer/operators.js  (modular transfer semantics; zero recursion)
  │    ├── transfer/selectors.js
  │    ├── transfer/builtins.js
  │    └── transfer/construct.js
  │  ↔ src/domain.js              Relational lattice, symbolic heap, DOM cells
  │  ↔ src/default-typedb.js      Declarative sources, sinks & semantic effects
  │  ↔ src/smt.js + src/z3.js     Structural SMT AST + Z3 WASM refutation &
  │                               witness synthesis (`Solver`/`Model.release()`)
  ▼
Trace (public contract from src/index.js)
  ├── taintFlows                  Reachable source→sink flows + SMT formulas
  ├── calls                       Call sites + `resolved.effect` semantic facts
  ├── domMutations                Element property writes & `setAttribute*`
  ├── innerHtmlAssignments        Evaluated `innerHTML`/`outerHTML` writes
  ├── htmlResources               Static HTML & CSS resource/inline inventory
  ├── assumptions                 Explicit ledger of every approximation
  ├── solveWitness(formula, opts) Engine-owned Z3 witness solver
  └── getRewriteData()            Lazy, cached AST spans & HTML templates
  │
  ▼
consumers/  (example usages — import ONLY `../src/index.js`)
  ├── taint-report.js (+ poc-oracle.js)  Exploit PoC synthesis & reproducers
  ├── csp-derive.js                      Minimal Content-Security-Policy
  ├── fetch-trace.js                     Network request & parameter discovery
  └── dom-convert.js                     Unsafe HTML/sink → safe DOM rewriter
```

---

## Design Principles

1. **Zero external JS parser dependencies.** Lexing (`src/lex.js`) and parsing
   (`src/parse.js`) are both hand-written and strictly iterative — no
   recursive-descent parser, no `acorn`, no call-stack crashes on deeply nested
   expressions. Every AST node carries exact `{ start, end, loc }` spans shared
   across IR lowering and lazy rewrite extraction.

2. **Strictly iterative & catch-free engine.** All walkers, worklists, SMT AST
   rewriters, and HTML tokenizers use explicit heap stacks. Only three explicit
   boundary `catch` handlers exist in `src/index.js` (parse boundary, module
   walk boundary, per-callback fixpoint boundary), each recording an
   `Assumption`. Enforced automatically by `test/no-caps.test.js`.

3. **Whole-program fixpoint across entry points.** Module top-level code plus
   registered callbacks (`addEventListener`, `on*`, timers, `Promise.then`,
   `MutationObserver`, `BroadcastChannel`, `MessageChannel`, exported
   functions) are walked to fixpoint. Cross-handler state propagates through
   module globals, selective `ClosureCell` boxing, symbolic `ite` heap joins,
   and DOM-identity cells (`getElementById("x").dataset`, `setAttribute` /
   `getAttribute`).

4. **Consumer-agnostic semantic effects.** `src/default-typedb.js` declares
   sources, sinks, sanitizers, return types, and **semantic effects**
   (`network-request`, `resource-load`, `code-eval`, `html-write`,
   `dom-attr-write`, `css-rule-write`, `trusted-types-policy`) projected onto
   `trace.calls[].resolved.effect`. The engine never embeds consumer-specific
   buckets and never relies on bare identifier name matching — shadowed locals
   (`function fetch()`, `function eval()`, `function setTimeout()`) and plain
   JS objects with DOM-named methods (`{ setAttribute(){}, innerHTML: '' }`)
   produce zero false positives.

5. **Structural SMT AST & Z3 WASM refutation.** `src/smt.js` provides a
   canonical iterative SMT-LIB AST parser, serializer, bottom-up rewriter,
   concrete evaluator, and catch-free JS string codecs. `src/z3.js` solves
   standard string/int/bool theories plus exact JS operators (`js.toLowerCase`,
   `js.toUpperCase`, `js.trim*`, `js.urlProtocol`/`urlOrigin`/`urlHostname`/
   `urlHost`, `js.atob`, `js.decodeURI*`, `js.encodeURI*`,
   `js.jsonStringifyInner`) natively in both Layer 5 branch refutation and
   witness synthesis (`trace.solveWitness()`), releasing Z3 C++ `Solver` and
   `Model` handles explicitly.

6. **Single precision axis: `options.accept`.** Every approximation raises an
   `Assumption` record with a reason code and source location. Trade-offs are
   controlled uniformly via the `accept` set (e.g. adding `'smt-skipped'` for
   fast mode, removing `'summary-reused'` for full context sensitivity).

7. **Lazy source-rewrite metadata.** `analyze()` does not pay for AST template
   or rewrite-span extraction unless a source-rewriting consumer explicitly
   calls `trace.getRewriteData()`.

---

## Core Library API (`jsanalyze/src/index.js`)

```js
const {
  analyze,          // (input, options?) => Promise<Trace>
  parse,            // (source, filename?) => ESTree Program
  query,            // Helper queries over a Trace (taintFlows, calls, ...)
  resetCache,       // Hard-reset Z3 solver cache & shared instance
  AssumptionTracker,
  REASONS,
  DEFAULT_ACCEPT,
  // Engine utilities exposed through the single public entry point:
  smt,              // Canonical SMT AST constructors, parsers, rewriters & codecs
  z3,               // checkPathSat, getModelWithStatus, solveWitness, refuteTrace
  html,             // HTML tokenizer, parser & source-preserving serializer
  defaultTypeDB,    // Default browser/DOM TypeDB
} = require('./jsanalyze/src/index.js');
```

### Analyzing a single file or HTML document

```js
const { analyze, query } = require('./jsanalyze/src/index.js');

const trace = await analyze(
  'const h = location.hash.slice(1); document.getElementById("out").innerHTML = h;'
);

for (const flow of query.taintFlows(trace)) {
  console.log(
    flow.sink.targetType + '.' + flow.sink.prop,
    '<-',
    flow.source.map(s => s.label).join(', ')
  );
}
```

### Analyzing a multi-file project

```js
const trace = await analyze(
  {
    'index.html': '<!doctype html><div id="out"></div><script src="store.js"></script><script src="app.js"></script>',
    'store.js':   'var items = []; function add(x) { items.push(x); }',
    'app.js':     'add(location.hash); document.getElementById("out").innerHTML = items.join("");',
  },
  { project: ['store.js', 'app.js'] }
);
```

HTML files in multi-file inputs are tokenized once by the engine: inline
`<script>` blocks, `on*` handlers, `javascript:` URLs, and `<iframe srcdoc>`
documents are analyzed automatically, DOM `id`/`class`/`name` tags narrow
`getElementById`/`querySelector` element types, and static HTML/CSS origins
populate `trace.htmlResources`.

### Writing your own consumer

Because every semantic fact lives on `Trace`, building a custom analysis tool
is just a short pass over `analyze()`:

```js
const { analyze } = require('./jsanalyze/src/index.js');

async function findDynamicCodeExecution(files) {
  const trace = await analyze(files);
  return trace.calls
    .filter(c => c.resolved && c.resolved.effect && c.resolved.effect.kind === 'code-eval')
    .map(c => ({
      form: c.resolved.effect.form,
      site: c.site,
      arg0: c.args[0],
    }));
}
```

---

## Example Usages (`consumers/`)

Everything in `jsanalyze/consumers/` is a reference consumer built strictly on
top of `../src/index.js` (verified by `test/architecture-boundary.test.js`).
Each accepts either raw source/files or a precomputed `{ trace }` so one
`analyze()` call can drive all of them together.

### 1. Taint Report & PoC Synthesis (`consumers/taint-report.js`)

Combines `trace.taintFlows` with declarative exploit shapes from
`defaultTypeDB.exploits`, solves attacker inputs through `z3` /
`trace.solveWitness()`, verifies rendered HTML/JS execution via
`consumers/poc-oracle.js`, and emits runnable browser reproducers (including
cross-handler `prerequisites`):

```js
const taintReport = require('./jsanalyze/consumers/taint-report.js');

const report = await taintReport.analyze(
  'const h = location.hash.slice(1); if (h.startsWith("go:")) document.body.innerHTML = h.slice(3);',
  { contextUrl: 'https://victim.example/app' }
);

for (const flow of report.flows) {
  if (flow.poc && flow.poc.verdict === 'synthesised') {
    console.log(flow.poc.reproducer);
  }
}
```

### 2. CSP Derivation (`consumers/csp-derive.js`)

Derives a minimal Content-Security-Policy purely from `trace.calls`
(`resolved.effect`), `trace.domMutations`, `trace.innerHtmlAssignments`, and
`trace.htmlResources` — with zero HTML re-tokenization:

```js
const csp = require('./jsanalyze/consumers/csp-derive.js');

const policy = await csp.derive({
  'index.html': '<script src="https://cdn.example/app.js"></script>',
  'app.js':     'fetch("https://api.example/v1/user");',
});
// policy['script-src']  -> ["'self'", "https://cdn.example"]
// policy['connect-src'] -> ["'self'", "https://api.example"]
```

You can also pass `{ trace }` with `null` input (`await csp.derive(null, { trace })`).

### 3. Network Endpoint Discovery (`consumers/fetch-trace.js`)

Extracts HTTP/WebSocket/EventSource/Beacon/XHR endpoints, methods, headers,
body fields, query parameter keys, and URL taint labels from
`network-request` semantic effects and `Headers`/`FormData`/`URLSearchParams`
`.entries` snapshots:

```js
const fetchTrace = require('./jsanalyze/consumers/fetch-trace.js');

const requests = await fetchTrace.trace(
  'const h = new Headers({ Authorization: "Bearer tok" }); fetch("https://api.example/items?page=1", { method: "POST", headers: h });'
);
```

### 4. Safe DOM Rewriter (`consumers/dom-convert.js`)

Rewrites inline HTML handlers/styles/scripts (`convertHtmlMarkup`) and unsafe
JS DOM sinks (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `setHTMLUnsafe`,
`createContextualFragment`, `document.write`/`writeln`, tainted navigation,
dynamic `eval`/`Function`/string timers, unsafe `setAttribute*`) into safe
`createElement` / `createElementNS` / `createTextNode` / `__safeNav` code
using lazy engine-extracted spans and templates from `trace.getRewriteData()`:

```js
const { convertProject } = require('./jsanalyze/consumers/dom-convert.js');

const rewritten = await convertProject({
  'app.js': 'document.body.innerHTML = "<p>" + location.hash + "</p>";',
});
```

---

## Layout

```
jsanalyze/
├── src/
│   ├── lex.js                 Self-contained iterative ES2025 lexer
│   ├── parse.js               Self-contained iterative ESTree parser
│   ├── ir.js                  Typed SSA IR + multi-file project builder
│   ├── domain.js              Abstract domain (Value, State, heap, widening)
│   ├── transfer.js            Core IR instruction transfer & interproc dispatch
│   ├── transfer/
│   │   ├── operators.js       JS/abstract/SMT binary & string/array operators
│   │   ├── selectors.js       CSS selector TypeDB resolver, regex & MIME helpers
│   │   ├── builtins.js        JS & Web-API builtin method/global models
│   │   └── construct.js       `new` & Web-API constructor models
│   ├── worklist.js            Iterative B4 multi-variant fixpoint & 5-layer cascade
│   ├── typedb.js              TypeDB schema & lookup helpers
│   ├── default-typedb.js      Browser/DOM TypeDB with semantic `effect` descriptors
│   ├── smt.js                 Structural SMT-LIB AST, rewriters, evaluator & codecs
│   ├── z3.js                  Z3 WASM driver, Layer 5 refutation & `solveWitness`
│   ├── html.js                HTML tokenizer, parser & serializer
│   ├── html-templates.js      Lazy AST span & HTML accumulator template extractor
│   ├── assumptions.js         Assumption tracker, reason codes & DEFAULT_ACCEPT
│   ├── query.js               Public query helpers over Trace
│   └── index.js               Single public entry point (`analyze`, `parse`, ...)
├── consumers/                 Reference example usages (import only `../src/index.js`)
│   ├── taint-report.js        Taint report + Z3 PoC synthesis & reproducers
│   ├── poc-oracle.js          HTML & JS execution context oracle
│   ├── csp-derive.js          Content-Security-Policy derivation
│   ├── fetch-trace.js         Network endpoint & header/query discovery
│   └── dom-convert.js         Safe DOM / CSP source-to-source converter
├── vendor/
│   ├── async-mutex/           Vendored runtime dependency for z3-solver
│   └── z3-solver/             Vendored Z3 4.16 WASM
├── scripts/
│   └── build-bundle.js        Bundles src/ + consumers/ into browser-bundle.js
├── browser-bundle.js          Self-contained browser IIFE (`globalThis.Jsanalyze`)
├── test/
│   ├── run.js                 Zero-dependency test runner (70 suites, 1,080+ tests)
│   ├── no-caps.test.js        Enforces catch-free, cap-free engine invariants
│   ├── architecture-boundary.test.js  Enforces D11.1 boundary & zero-acorn rules
│   └── *.test.js              Unit, integration, precision & browser-bridge E2E tests
└── docs/
    ├── API.md
    ├── DESIGN-DECISIONS.md
    ├── IR.md
    ├── ABSTRACT-DOMAIN.md
    └── ASSUMPTIONS.md
```

---

## Browser Bundle & Web UI

`jsanalyze/scripts/build-bundle.js` bundles every module under `src/` (including
`src/transfer/`) and `consumers/` into `jsanalyze/browser-bundle.js`, exposing
`globalThis.Jsanalyze` (with `Jsanalyze.consumers` for convenience).

The browser UI under `analyzer/` loads only:
1. `analyzer/jsanalyze-z3-browser.js` (Z3 WASM bootstrap)
2. `jsanalyze/browser-bundle.js` (`globalThis.Jsanalyze`)
3. `analyzer/jsanalyze-bridge.js`

No external JS parser script is required.

---

## Development & Testing

```sh
# Run the full test suite (70 test files, 1,080+ tests; no npm install required)
node jsanalyze/test/run.js

# Rebuild the browser bundle after editing src/ or consumers/
node jsanalyze/scripts/build-bundle.js
```

See `docs/DESIGN-DECISIONS.md` for detailed architectural rationale.
