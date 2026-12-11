# Public API

This document defines the **stable public interface** that
consumers depend on. Internal types, IR nodes, worklist state,
and solver details are NOT public — consumers may only reference
types defined here.

## Entry point

### `analyze(input, options?) → Promise<Trace>`

Parses the input, lowers it to IR, runs the worklist fixpoint,
and returns a `Trace` object. The analysis is fully deterministic
given a fixed input, TypeDB, and precision setting.

**Parameters.**

- `input: string | { [filename: string]: string }`
  - Bare string: analysed as a single file. It is HTML (named
    `<input>.html`: its inline scripts, event-handler attributes,
    `javascript:` URLs and `srcdoc` documents are analysed) when it
    starts with markup, and a top-level script (`<input>.js`)
    otherwise. "Starts with markup" means: after an optional BOM,
    white space and `<!-- … -->` comments, the next character is `<`
    followed by a letter, `!`, `/` or `?` — something no JavaScript
    program can begin with. Text that is only `<!--` comments, or whose
    comment is followed by something else, is a script (`<!--` starts
    a single-line comment in a classic script). Pass
    `options.inputType` to decide explicitly, e.g. for HTML that
    starts with plain text.
  - Object: analysed as a multi-file project. Keys are filenames,
    values are source strings. Evaluation order is supplied
    explicitly via `options.project: string[]`; when absent the
    engine walks files in dictionary-key order. The project files
    share one top-level scope — mirroring how a browser evaluates
    multiple `<script src="…">` tags into a single global.

- `options?: AnalyzeOptions`

### `AnalyzeOptions`

```ts
type AnalyzeOptions = {
  // How to read a bare-string `input`: 'html' or 'js'. Omitted: decided
  // from the text (see `input` above). Ignored for an object input,
  // where the file name decides (`.html` / `.htm` files are HTML).
  inputType?: 'html' | 'js';

  // Explicit file evaluation order for a multi-file input.
  // Must be a subset of the input object's keys. The engine
  // concatenates these files' top-level statements into a
  // single project module whose scope is shared, matching how
  // `<script src="…">` tags evaluate in a browser. Files in
  // the input but NOT in `project` are walked independently
  // after the shared project module.
  project?: string[];

  // Custom TypeDB. Overrides the default browser TypeDB
  // (see `src/default-typedb.js` for the canonical schema).
  typeDB?: TypeDB;

  // Soft cap per SMT call in milliseconds. Exceeded calls
  // return 'unknown' and raise an `unsolvable-math` assumption.
  // Default: 5000. Plumbed through to z3.checkPathSat on every
  // Layer 5 invocation and to the post-pass refutation.
  smtTimeoutMs?: number;

  // PRESCRIPTIVE assumption-acceptance set. Declares which
  // assumption reason codes the consumer tolerates.
  // `accept` is the SINGLE axis for every precision /
  // performance / soundness trade-off — there's no parallel
  // `precision: 'fast' | 'precise' | 'exact'` option.
  //
  // Omitting the option gives the default accept set, which
  // includes every reason code EXCEPT `'smt-skipped'`:
  // that default corresponds to what legacy engines called
  // "precise mode" — engine runs Z3, takes loop-widening
  // and summary-reuse shortcuts, and accepts every
  // theoretical-floor reason.
  //
  // Passing an explicit `accept: [...]` gives fine-grained
  // strict mode. Any assumption raised with a reason NOT in
  // the set is copied into `trace.rejectedAssumptions` and
  // sets `trace.partial = true`. Rejection is prescriptive
  // for performance shortcuts (the engine does NOT take
  // them) and advisory for theoretical-floor reasons (the
  // engine can't conjure bytes it doesn't have).
  //
  // Common recipes:
  //
  //   * Fast mode: add 'smt-skipped' to the accept set so
  //     the engine skips Z3 at branch decisions and the
  //     post-pass refutation. Consumer gets faster analysis
  //     at the cost of keeping infeasible taint flows.
  //
  //   * Exact mode: remove 'summary-reused' from the accept
  //     set so every call site walks the callee body
  //     fresh. O(calls × body) cost; full context
  //     sensitivity.
  //
  //   * Strict mode: remove 'opaque-call' /
  //     'external-module' / 'unimplemented' / 'heap-escape'
  //     so the engine flags every imprecise spot as a
  //     rejected assumption on the trace.
  //
  // Class 4 (performance shortcuts) default membership:
  //
  //     loop-widening         IN  (engine widens by default)
  //     summary-reused        IN  (engine caches by default)
  //     smt-skipped           OUT (engine runs Z3 by default)
  //
  // Defaults favor precision over speed. Consumers that
  // want speed opt in to 'smt-skipped'; consumers that want
  // maximum precision opt out of 'loop-widening' /
  // 'summary-reused'.
  accept?: AssumptionReason[];

  // Enable taint tracking. When false, the analyser skips
  // source/sink classification but still produces the call
  // graph, string literals, and value sets. Default: true.
  taint?: boolean;

  // Opt-in external script / ES module fetching. Default `false`
  // (core analysis is strictly offline unless opted in).
  //   * `true` → fetch `http:` / `https:` `<script src>` and static ES
  //     `import` / `export ... from` URLs using `globalThis.fetch`.
  //   * object → `{ baseUrl?, allowOrigins?, fetch?, timeoutMs?, headers?, credentials? }`
  //     where `allowOrigins` may be `'same-origin'` or `string[]`.
  // Any unresolved, disallowed, or failed external script raises a
  // `REASONS.EXTERNAL_MODULE` soundness assumption and is recorded
  // in `trace.htmlResources.scripts`.
  fetchExternal?: boolean | {
    baseUrl?: string;
    allowOrigins?: 'same-origin' | string[];
    fetch?: typeof fetch;
    timeoutMs?: number;
    headers?: Record<string, string>;
    credentials?: 'omit' | 'same-origin' | 'include';
  };

  // Optional custom loader for external `<script src>` and ES module
  // specifiers (invoked before `fetchExternal`). Return JS source text,
  // `{ source, url? }`, or `null` to fall through.
  loadExternal?: (specifier: string, info: {
    fromFile: string | null;
    kind: 'html-script' | 'es-import';
    isModule: boolean;
    resolvedUrl: string | null;
    integrity: string | null;
    crossorigin: string | null;
  }) => Promise<string | { source: string; url?: string } | null> | string | { source: string; url?: string } | null;

  // Base page URL used for resolving relative external scripts when
  // `fetchExternal` is enabled and for PoC synthesis in `taint-report`.
  contextUrl?: string;

  // Streaming watchers. Invoked during the walk rather than
  // after. Use for long-running analyses where incremental
  // feedback matters.
  //
  //   onCall       — fired for every user-function call walked
  //                  interprocedurally. The callback receives
  //                  (callee, argValues, thisValue, state, loc,
  //                  instr). May return an override { value,
  //                  state } to short-circuit the walk.
  //   onFinding    — fired with each TaintFlow as it is emitted.
  //   onAssumption — fired with each Assumption as it is raised.
  watchers?: {
    onCall?: (callee, argValues, thisValue, state, loc, instr) =>
      void | { value: Value, state?: State };
    onFinding?: (flow: TaintFlow) => void;
    onAssumption?: (a: Assumption) => void;
  };

  // Called once per entry of `trace.warnings` when analysis
  // finishes. The library itself never writes to the console: a
  // parse or walk error is reported as a warning, a soundness
  // assumption and `trace.partial === true`. Pass
  // `logger: w => console.error(w.message)` to have them printed.
  logger?: (warning: { severity: string; message: string; file: string; stack?: string }) => void;
};
```

### What gets analysed: entry points

Besides top-level code and the callbacks it registers (event
listeners, timers, promise reactions, inline `on*` attributes), the
engine walks code that only the program's environment can call:

- every `export` of a root module (a module no other analysed module
  imports) — functions, arrows, the methods of an exported object
  literal, and for an exported class one instance (constructor run
  with unknown arguments) with each prototype and static method;
- every function the program stores on the global object
  (`window.render = r`, `globalThis.App = { show() {…} }`), as long as
  nothing analysed calls it.

Their parameters are unknown and untainted; each one raises an
`external-module` soundness assumption naming the entry point (see
`docs/ASSUMPTIONS.md`). A top-level function that is merely declared
and never called, exported or published is not walked.

## Trace

The `Trace` is pure data, JSON-serialisable, and versioned. Every
field is a stable contract.

```ts
type Trace = {
  schemaVersion: '2';
  files: { [filename: string]: string };

  // Every call site observed during the walk. Arguments are
  // resolved to their abstract `Value`.
  calls: CallInfo[];

  // Taint flows from sources to sinks, with accumulated path
  // conditions. Flows whose path condition Z3 proved UNSAT at
  // branch-decision time (Layer 5) are never emitted and do
  // not appear here. Flows refuted by the post-pass are moved
  // to `refutedFlows`.
  taintFlows: TaintFlow[];

  // Flows that the Z3 post-pass refutation moved out of
  // `taintFlows`. Present only when the post-pass found at
  // least one refutable flow (when the consumer has
  // accepted 'smt-skipped' Z3 never runs and this field is
  // never populated). Consumers that want to audit which
  // flows were dropped inspect this list; consumers that
  // only want surviving flows ignore it.
  refutedFlows?: TaintFlow[];

  // Tainted values handed to code OUTSIDE the analysis: an
  // argument (or `this`) of an unresolved / external callee, or a
  // property of an object of unknown origin. These are not
  // findings — the receiving code was not analysed, so nothing is
  // known about what it does with the value — but each marks a
  // place where a real flow may continue unseen. Deduplicated per
  // (site, role, argument index). See `query.taintEscapes`.
  taintEscapes: TaintEscape[];

  // Assumptions that were raised during the walk AND whose
  // reason code was NOT in `options.accept`. Empty when the
  // consumer didn't pass an accept set or when every raised
  // assumption's reason was in it. Presence sets
  // `partial = true`.
  rejectedAssumptions: Assumption[];

  // Wave 12b: DOM mutations — method calls and property
  // writes on DOM-typed receivers. Consumers that rewrite or
  // inventory DOM code read from here.
  domMutations: DomMutation[];

  // Assignments to innerHTML / outerHTML / document.write.
  innerHtmlAssignments: InnerHtmlAssignment[];

  // String literals observed in specific contexts (e.g. assigned
  // to script.src, passed to fetch).
  stringLiterals: LiteralObservation[];

  // Value sets per top-level binding name.
  mayBe: { [name: string]: ValueSet };

  // Final value of every top-level SSA register, keyed by IR
  // register name (`%r6`), NOT by source variable name. This is a
  // low-level view for IR-aware tooling. For "what can variable
  // `x` hold?" use `mayBe` / `query.valueSetOf(trace, 'x')`, which
  // are keyed by source name.
  bindings: { [register: string]: Value };

  // Call graph from observed calls.
  callGraph: {
    nodes: CallGraphNode[];
    edges: CallGraphEdge[];
  };

  // Reachability map: for every block in the program, the
  // analyser's verdict.
  reachability: Map<Location, 'reachable' | 'unreachable' | 'unknown'>;

  // Every assumption raised during analysis.
  assumptions: Assumption[];

  // For every SMT source symbol that had property reads, its
  // child symbols keyed by the parent symbol's name. Lets a
  // consumer rebuild the object an attacker must deliver from
  // a flat Z3 witness:
  //   { 'ev.data_1.action': 'run', 'ev.data_1.payload': 'x' }
  // becomes { action: 'run', payload: 'x' }.
  sourceSchema: {
    [parentSymName: string]: Array<{ name: string; prop: string }>;
  };

  // Provenance for every SMT symbol minted during the walk.
  //
  // A Z3 witness is a flat symbol -> value map, and a path
  // condition can name symbols the flow's own sources do not
  // cover: a guard on state another handler wrote pulls that
  // handler's input into the formula. This table is how a
  // consumer turns such a symbol back into "deliver this value
  // via postMessage to the handler registered at line N" — it is
  // what `flow.poc.prerequisites` is built from.
  symbolTable: {
    [symName: string]: {
      name: string;
      label: string | null;          // taint source label
      delivery: string | null;       // TypeDB delivery code
      discriminator: string | null;  // e.g. 'MessageEvent.data'
      typeName?: string | null;
      prop?: string | null;
      scope: 'page' | 'call';
      parent?: string;               // set on child (field) symbols
      fnId: string | null;           // IR function that read it
      handlerContext: object | null; // { event, registrationSite, calleeName }
      location: Location | null;
    };
  };

  // Partial-walk notices (analysis errors, timeouts, parser
  // recovery points).
  warnings: Warning[];

  // True iff the analyser hit a hard error that cut a walk
  // short. A partial trace still contains everything the
  // analyser learned before the cut.
  partial: boolean;
};
```

## Value

The abstract value shape consumers see. This is a **projection**
of the internal `Value` type, flattened and serialised for query
consumption. Internal refinements like `Interval` or `StrPattern`
are surfaced through dedicated helper queries.

```ts
type Value =
  | { kind: 'concrete';  value: Primitive;           typeName?: string; provenance: Source[]; }
  | { kind: 'oneOf';     values: Primitive[];        typeName?: string; provenance: Source[]; }
  | { kind: 'interval';  lo: number; hi: number;     typeName?: string; provenance: Source[]; }
  | { kind: 'strPattern'; pattern: StringPattern;    typeName?: string; provenance: Source[]; }
  | { kind: 'object';    props: Record<string, Value>; typeName?: string; provenance: Source[]; }
  | { kind: 'array';     elems: Value[];              typeName?: string; provenance: Source[]; }
  | { kind: 'closure';   name?: string; params: number; bodyRef: FunctionRef; provenance: Source[]; }
  | { kind: 'opaque';    assumptionIds: number[];     typeName?: string; provenance: Source[]; };

type Primitive = string | number | boolean | bigint | null;

type StringPattern = {
  prefix?: string;
  suffix?: string;
  contains?: string[];
  exactLength?: number;
};

// Wave 12 — innerHTML / outerHTML / insertAdjacentHTML
// assignment observation. Every write to a property the
// TypeDB classifies as an 'html' sink is recorded here,
// regardless of whether the value is tainted.
//
// When the assigned value is a concrete string, the trace
// EAGERLY parses it via the vendored HTML parser
// (src/html.js) and attaches:
//   * `concrete`     — the raw string source
//   * `parsedHtml`   — the parsed HTML fragment tree
//   * `htmlTokens`   — the flat token stream for source-
//                      preserving rewrites (dom-convert
//                      mutates these in place and calls
//                      html.serializeTokens to re-emit)
//
// Non-concrete values (loop-built strings, tainted opaque,
// OneOf unions) get `parsedHtml = null` / `htmlTokens = null`
// / `concrete = null`. Consumers detect this and fall back
// to runtime-guarded rewrites (wrapping the tainted value in
// a `__safeNav`-style filter).
type InnerHtmlAssignment = {
  kind: 'innerHTML' | 'outerHTML' | 'insertAdjacentHTML';
  targetType: string;                // receiver's TypeDB typeName
  value: Value;                      // the assigned Value
  location: Location;
  labels: string[];                  // taint labels on value
  concrete: string | null;           // raw string when concrete
  parsedHtml: HtmlNode | null;       // parsed fragment when concrete
  htmlTokens: HtmlToken[] | null;    // flat token stream when concrete

  // Structured shape template for the assignment. The
  // engine walks the JS AST at the innerHTML site and tries
  // to recognise a known accumulator / branch / loop /
  // template pattern. When a pattern matches, `template` is
  // non-null and carries the recognised shape so consumers
  // can emit a precise source rewrite without re-parsing
  // the JS. When no pattern matches, `template` is an
  // `{ kind: 'opaque', reason }` record (or null) and the
  // consumer leaves the site alone.
  //
  // Template shapes (extracted on demand by consumers/html-templates.js
  // over the public `parse` + `html` APIs; not computed by core `analyze()`):
  //
  //   kind: 'concrete' — fully static literal string; the
  //     template carries the parsed HTML tree.
  //   kind: 'append'   — `innerHTML =` or `+=` with a concat
  //     or TemplateLiteral RHS; the `operator` field
  //     distinguishes the two so consumers know whether to
  //     clear existing children.
  //   kind: 'branch'   — if/else, ternary, else-if chain, or
  //     nested ternary. Consequent/alternate are themselves
  //     templates (recursive).
  //   kind: 'switch'   — switch/case accumulator. Each case
  //     carries its own template.
  //   kind: 'loop'     — for/while/do-while/for-in/for-of
  //     accumulator, including branch-in-loop. Each
  //     accumulator-append site is a separate accumSite.
  //   kind: 'opaque'   — engine couldn't recognise the shape.
  template: HtmlTemplate | null;
};

type HtmlNode =
  | { type: 'fragment'; children: HtmlNode[]; loc: { start, end } }
  | { type: 'element'; tag: string; tagRaw: string;
      attrs: Record<string, string>;
      attrList: HtmlAttr[];          // ordered, with original casing
      children: HtmlNode[]; loc }
  | { type: 'text'; value: string; loc }
  | { type: 'comment'; value: string; loc }
  | { type: 'doctype'; value: string; loc };

type HtmlAttr = {
  name: string;                      // lowercase
  nameRaw: string;                   // original casing
  value: string;                     // entity-decoded
  quoted: '"' | "'" | null;          // original quoting style
};

// Wave 12b — DOM mutation observation. Every method call
// whose receiver has a DOM-chain typeName, and every property
// write on a DOM-chain receiver (except innerHTML/outerHTML/
// insertAdjacentHTML, which have their own innerHtmlAssignments
// channel), appears as one DomMutation record.
//
// Consumers filter by `kind` to find specific API use:
// `'setAttribute'`, `'appendChild'`, `'addEventListener'`,
// `'style.setProperty'`, `'classList.add'`, etc. The
// `target` field is the receiver Value, so consumers can
// check its `typeName` to narrow to (say) HTMLIFrameElement.
type DomMutation = {
  kind: string;            // method name or property name
  category: 'method' | 'property-set';
  targetType: string;      // receiver's TypeDB typeName
  target: Value;           // receiver Value
  args: Value[];           // method args or [value] for property-set
  site: Location;
  pathFormula: Formula | null;   // path condition at the mutation site
};

type Formula = {
  expr: string;            // SMT-LIB v2 expression
  isBool?: boolean;
  incompatible?: boolean;
  // ... see src/smt.js for the full shape
};
```

Every `Value` carries `provenance` — the list of source locations
where it got its current shape.

## Assumption

```ts
type Assumption = {
  id: number;
  location: Location;
  reason: AssumptionReason;
  details: string;
  affects: Path | null;
  severity: 'soundness' | 'precision';
  chain: number[];  // upstream assumption ids
};

type AssumptionReason =
  // Theoretical floor: unknowable at analysis time
  | 'network'
  | 'attacker-input'
  | 'persistent-state'
  | 'dom-state'
  | 'ui-interaction'
  | 'environmental'
  | 'runtime-time'
  | 'pseudorandom'
  | 'cryptographic-random'
  | 'unsolvable-math'
  // Environmental: can be narrowed with more input
  | 'opaque-call'
  | 'external-module'
  | 'code-from-data'
  // Engineering gaps: can be eliminated by more code
  | 'unimplemented'
  | 'heap-escape'
  // Performance shortcuts: rejecting these via `options.accept`
  // makes the engine take the precise path instead of the
  // shortcut. See docs/ASSUMPTIONS.md § Class 4.
  | 'loop-widening'
  | 'summary-reused'
  | 'smt-skipped';

type Location = {
  file: string;
  line: number;  // 1-based
  col: number;   // 1-based
  pos: number;   // byte offset into the file
  endPos?: number;
};

type Path = string; // dotted path like "user.name" or "results[0].url"
```

See `docs/ASSUMPTIONS.md` for the catalogue of reason codes.

## Query namespace

All query functions are **pure functions over a Trace**. They
never re-walk the source and are safe to call multiple times.

### `query.calls(trace, filter?) → CallInfo[]`

Every call site matching the filter.

```ts
type CallInfo = {
  callee: { text: string; resolved?: FunctionRef };
  args: Value[];
  thisArg?: Value;
  site: Location;
  reachability: 'reachable' | 'unreachable' | 'unknown';
  pathConditions: string[];
};

type CallsFilter = {
  targets?: string[];                     // callee name prefixes
  reached?: boolean;                      // only reachable calls
  argType?: { index: number; type: string };  // arg type filter
  site?: (loc: Location) => boolean;     // arbitrary site filter
};
```

### `query.taintFlows(trace, filter?) → TaintFlow[]`

Every observed taint flow.

```ts
type TaintFlow = {
  id: number;
  source: { label: string; location: Location }[];
  sink:   { kind: string; prop: string; location: Location;
            targetType?: string; elementTag?: string };
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  pathConditions: string[];
  pathFormula:  Formula | null;   // SMT reachability formula
  valueFormula: Formula | null;   // SMT formula for the value at the sink
  assumptionIds: number[];

  // Attached by consumers/taint-report.js via synthesisePocs.
  // Absent when PoC synthesis wasn't run on this trace.
  poc?: {
    verdict: 'synthesised' | 'trivial' | 'infeasible'
           | 'unsolvable' | 'no-constraint';
    payload: string | null;
    attempt: string | null;            // exploit shape that matched
    bindings: { [sourceLabel: string]: string | number | boolean } | null;
    witness:  { [symName:     string]: string | number | boolean } | null;
    note:    string | null;
  };
};

type TaintFlowsFilter = {
  severity?: 'info' | 'low' | 'medium' | 'high' | 'critical';
  source?: string;
  sinkKind?: string;
};
```

### `query.taintEscapes(trace, filter?) → TaintEscape[]`

Tainted values that left the analysed code. `$("#out").html(location.hash)`
with `$` loaded from an external `<script src>` produces no `TaintFlow`
— the analysis cannot see what `html` does — but it does produce a
`TaintEscape`: the report is not clean, it is incomplete at a named
place.

```ts
type TaintEscape = {
  id: number;
  // Same shape as TaintFlow.source.
  source: { label: string; location: Location; delivery?: string | null }[];
  callee: string;          // best-effort name: `render`, `<expr>.html`
  expression: string | null; // source text of the call / assignment
  role: 'argument' | 'receiver' | 'property';
  argIndex: number | null; // for role 'argument'
  site: Location;          // the call / assignment
  reason: 'opaque-call' | 'external-module' | 'heap-escape';
  assumptionId: number | null;   // the soundness assumption raised at the site
  assumptionIds: number[];       // that one plus the value's own chain
  pathFormula: Formula | null;   // reachability of the site (not refuted by the post-pass)
};

type TaintEscapesFilter = {
  source?: string;                       // label
  reason?: string | string[];
  role?: 'argument' | 'receiver' | 'property';
  callee?: string | ((name: string) => boolean);
};
```

An escape is recorded when a value carrying taint labels (directly, or
through the fields of an object) is

- passed as an argument to a callee that is not analysable — an
  unknown global, a function imported from a module that was not
  provided, a value returned by such a function;
- the `this` object of such a call;
- passed to `new X(...)` for an unresolved constructor `X`;
- assigned to a property of an object of unknown origin.

It is NOT recorded for untainted values, for calls into analysed user
functions, for TypeDB-described APIs (`console.log(x)`,
`encodeURIComponent(x)` — those are modelled, sink or not), or for
built-in prototype members that merely lack a model (the result keeps
the taint and the flow continues).

`consumers/taint-report.js` surfaces them as `report.escapes` /
`report.counts.escapes`, separate from `report.flows`; no PoC is
synthesised for an escape.

### `query.innerHtmlAssignments(trace) → InnerHtmlAssignment[]`

Every `el.innerHTML = …`, `el.outerHTML = …`, `document.write(…)`
site, resolved to a `Value`.

### `query.stringLiterals(trace, filter?) → LiteralObservation[]`

String literals observed in specific contexts — e.g. assigned to
`script.src`, passed as the first arg of `fetch`.

### `query.valueSetOf(trace, path) → Value`

The set of values a named binding or path takes across the
program.

### `query.callGraph(trace) → { nodes, edges }`

Call graph computed from observed calls.

### `query.assumptions(trace, filter?) → Assumption[]`

Every assumption raised during analysis, optionally filtered.

```ts
type AssumptionsFilter = {
  reason?: AssumptionReason[];
  severity?: 'soundness' | 'precision';
  file?: string;
  affectsPath?: Path;
};
```

### `query.reachability(trace, location) → 'reachable' | 'unreachable' | 'unknown'`

The analyser's verdict on a specific source location.

### `query.pathTo(trace, finding) → Path`

The ordered list of IR instructions from source to sink for a
given taint flow, with each step's abstract state.

## TypeDB

The TypeDB is pure data that drives source, sink, sanitiser, and
type resolution. See `src/default-typedb.js` for the canonical
schema as used by the default browser TypeDB. It is
consumer-replaceable via `options.typeDB`.

```ts
type TypeDB = {
  types: { [typeName: string]: TypeDescriptor };
  roots: { [globalName: string]: string };   // global → typeName
  tagMap?: { [lowercaseTag: string]: string };
  eventMap?: { [eventName: string]: string };
};
```

### Method descriptor fields (excerpt)

A method/property descriptor on a type can carry:

```ts
type MethodDescriptor = {
  returnType?: string;           // static return type

  // Label propagation.
  preservesLabelsFromReceiver?: boolean;
  preservesLabelsFromArg?: number;

  // Source / sink classification.
  source?: string;               // label attached to return value
  sink?: string;                 // 'html' | 'code' | 'navigation' | ...
  sanitizer?: boolean;

  // SMT operation name — when the receiver / args carry
  // formulas, the engine derives the return formula by
  // dispatching on this name. Known ops: 'slice', 'substring',
  // 'substr', 'charAt', 'concat', 'replace', 'replaceAll',
  // 'indexOf', 'includes', 'startsWith', 'endsWith',
  // 'toLowerCase', 'toUpperCase', 'length', 'identity'.
  // Prefix 'unmodelled:' marks a known-op-we-cant-translate so
  // the engine raises `unsolvable-math` instead of silently
  // dropping the formula. See `src/transfer.js#applySmtCallOp`.
  smtOp?: string;

  // Write-effect summary — declares heap fields this method
  // mutates. When the receiver / args are concrete objects,
  // the engine applies the writes to the caller's heap so
  // downstream reads see the post-mutation value. Without
  // `writes`, mutations through opaque methods raise
  // `heap-escape` at the write site and subsequent reads
  // return stale values.
  writes?: Array<{
    target: 'self' | `arg:${number}`;
    field:  string;
    source?: string;        // label to attach to the new value
    taintFromArg?: number;  // copy labels from this argument
  }>;

  // DOM identity — when two evaluations of this access path
  // denote the SAME element, so writes through one are visible
  // to reads through the other. Elements reached through a path
  // with no `domIdentity` (or whose key argument isn't a
  // compile-time string) stay untracked: the write raises
  // `heap-escape` and the read stays opaque, as before.
  //
  //   'arg:N'     — keyed by the concrete value of argument N
  //                 (`getElementById("out")`).
  //   'singleton' — one element per document (`document.body`).
  //   'derived'   — a sub-object of the receiver (`el.dataset`);
  //                 identity is the receiver's plus this name.
  domIdentity?: `arg:${number}` | 'singleton' | 'derived';

  // Named accessors over that state. `prefix` namespaces the
  // stored key so `setAttribute("id", v)` cannot collide with a
  // write to the `id` property.
  domStateWrite?: { nameArg: number; valueArg: number; prefix?: string };
  domStateRead?:  { nameArg: number; prefix?: string };

  // Sanitizer facts (DESIGN-DECISIONS §D22). `sanitizes` lists the
  // fact tokens the RESULT carries — what the function proves about
  // its output, e.g. '@encodeURIComponent' (its output alphabet) or
  // '@markup' (sanitizer-produced safe markup) — or 'all' for a
  // numeric / boolean cast. It does not name sinks: whether the
  // facts are sufficient is decided per HTML / URL / code context.
  sanitizes?: string[] | 'all';

  // How facts of the receiver survive a string method. Absent means
  // the result carries none (default drop).
  //   'identity'  — every fact still holds (`toString`, `trim*`)
  //   'case'      — case mapping only
  //   'substring' — a contiguous part (`slice`, `substr`, `charAt`):
  //                 character-absence facts survive, URL-prefix and
  //                 whole-value facts do not
  facts?: 'identity' | 'case' | 'substring';

  // This method (possibly) changes what a later read of the source
  // carrying these labels returns (`history.pushState` → ['url'],
  // `localStorage.setItem` → ['storage']). §D24.
  invalidatesSource?: string[];

  // Argument positions whose object this builtin mutates
  // (`Object.assign(target, …)` → [0]): branch facts about fields of
  // an opaque object passed there do not survive the call. §D24.
  mutatesArgs?: number[];
};
```

Top-level TypeDB entries used by the guard / sanitizer layer:

```ts
type TypeDB = {
  // …
  // Labels an UNRESOLVABLE callee may have rewritten.
  sourceInvalidation?: { byOpaqueCall: string[] };
  // Message-origin trust (§D23). Equality with the page's own origin
  // is always a trust proof; equality with a concrete origin literal
  // or allowlist member only when `trustConcreteOrigins` is true.
  originChecks?: {
    label: string;                 // source label of message data
    originDelivery: string;        // delivery of the sender-origin source
    selfOrigin: Array<{ type: string; prop: string }>;
    trustConcreteOrigins?: boolean;  // default false
  };
  // Elements whose `html`-class property is raw text, and the fact
  // class a value needs there (`HTMLScriptElement: 'code'`).
  rawTextElementSinks?: { [typeName: string]: string };
};
```

## Consumer: DOM conversion (`consumers/dom-convert.js`)

Rewrites a project so it runs under a strict Content-Security-Policy
without changing what the pages do. The module header describes every
rewrite; this section is the contract callers program against.

```ts
convertProjectDetailed(files, options?) → Promise<{ files: FileMap; diagnostics: ConvertDiagnostic[] }>
convertProject(files, options?)         → Promise<FileMap>   // same map; `.diagnostics` is a
                                                              // non-enumerable property on it
convertJsFileDetailed(source, trace, filename?, options?) → { code: string; diagnostics: ConvertDiagnostic[] }
convertJsFile(source, trace, filename?, options?)         → string
convertHtmlMarkup(html, pagePath) → { html, handlers, early, extractedScripts, extractedStyles, diagnostics }
  // handlers / early: { name, relName, content } | null. `early` is the load/error
  // recorder (`<page>.handlers.early.js`) emitted when an element has onload/onerror.

type FileMap = { [path: string]: string };   // only files that changed or were generated

type ConvertOptions = AnalyzeOptions & {
  // Called once per diagnostic, in addition to the returned list.
  onDiagnostic?: (d: ConvertDiagnostic) => void;

  // Schemes accepted for UNTRUSTED URLs besides http: and https:
  // (e.g. ['mailto:', 'tel:', 'sms:', 'blob:']). javascript:, vbscript:
  // and data: are never accepted. Widening the list means the converted
  // code no longer re-analyses with zero URL flows, because the analyzer
  // itself only accepts an http(s) check as a navigation guard.
  untrustedUrlSchemes?: string[];
};

// convertJsFile only: facts the project-level entry point derives itself.
type ConvertJsOptions = ConvertOptions & {
  reservedNames?: Set<string>;                              // identifiers of the project's other scripts
  pageElements?: { ids: { [id: string]: { tag: string; ns: string | null } } };
  scriptKind?: 'classic' | 'module' | 'defer' | 'async';    // how the page loads this file
};

type ConvertDiagnostic = {
  kind: 'converted'           // rewritten; detail.how tells how
      | 'text-coerced'        // an untrusted value is inserted as text, not parsed as markup
      | 'sanitized-fallback'  // a trusted value of unknown content is parsed at run time by the
                              // sanitizing fragment helper (scripts, on* attributes,
                              // script-scheme URLs and srcdoc removed)
      | 'url-guarded'         // a dynamic URL is only used when its scheme is allowed
      | 'blocked'             // a construct was removed (dynamic inline handler, eval, string
                              // timer, srcdoc, script-scheme URL, inert <script> in a string)
      | 'unconverted';        // a recognised HTML / code / navigation sink left unchanged
  code: string;               // stable machine-readable reason, e.g. 'html-sink',
                              // 'runtime-fragment', 'untrusted-text', 'inline-handler',
                              // 'write-after-parsing', 'receiver-not-dom', 'library-html-call'
  file: string;               // the file the site is in (as converted)
  line: number;               // 1-based
  col: number;                // 1-based
  start: number;              // offsets into that file's source
  end: number;
  message: string;            // human-readable; for 'unconverted' it states the reason
  detail?: {
    sink?: string;            // 'innerHTML', 'insertAdjacentHTML', 'document.write', 'eval', …
    how?: string;             // 'static-dom' | 'dom' | 'dom-with-runtime-fragments' |
                              // 'runtime-fragment' | 'runtime-fragment-escaped' | 'accumulator-<kind>'
    reason?: string;          // why a structural conversion was not possible
    expression?: string;      // source text of the interpolated piece
    attribute?: string;
    assumedContext?: string;  // receiver element type assumed for untrusted table markup
    [key: string]: unknown;
  };
};
```

`text-coerced`, `sanitized-fallback`, `url-guarded` and `blocked` are the
deliberate behaviour changes; everything else the converter emits is meant
to be observably equivalent to the original. `unconverted` is the list of
sites a caller still has to review: nothing recognised is skipped
silently. For a project with nothing to convert `files` is `{}` and
`diagnostics` is `[]`.

## Stability

- **Versioned.** `Trace.schemaVersion === '2'`. The current
  version is `'2'`; the legacy engine was `'1'`. Consumers check
  the version and migrate on major bumps.

- **Additive changes allowed.** Adding new fields to `Trace`,
  new query functions, or new `AssumptionReason` variants is a
  minor version bump and doesn't break consumers.

- **Breaking changes forbidden without a version bump.**
  Changing an existing field's semantics, removing a query, or
  repurposing an assumption reason code requires a major bump.

- **Internal types are not public.** Anything not in this
  document is an implementation detail that may change without
  notice.
