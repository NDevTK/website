// ecmascript-semantics.test.js — comprehensive tests for core & modern
// ECMAScript semantics (precise try/catch/finally, await rejections,
// custom Symbol.iterator/Symbol.asyncIterator, for await..of, two-way
// generators, ToPrimitive/ToPropertyKey, private scoping & #x in obj,
// new.target, super[key], object-literal super, property descriptors &
// Object.freeze/seal, Proxy traps & revocable, Reflect.*, dynamic import,
// import.meta, with(obj), TypedArray/ArrayBuffer/DataView, tagged template
// .raw & String.raw, ES2025 Iterator Helpers & RegExp.escape, ES2026 using).

'use strict';

const { assert, assertEqual } = require('./run.js');
const { analyze } = require('../src/index.js');

const tests = [
  {
    name: 'ECMA: precise try/catch/finally — mid-try throw state, dead post-throw & dead catch pruning, nested finally propagation',
    async fn() {
      // 1. Mid-try definite throw preserves mid-try assignment and prunes post-throw code.
      const r1 = await analyze([
        'function fail(msg) { throw new Error(msg); }',
        'let x = "before";',
        'try {',
        '  x = "mid";',
        '  fail(location.hash);',
        '  x = "after";',
        '  document.getElementById("dead").innerHTML = location.search;',
        '} catch (e) {',
        '  if (x === "mid") document.getElementById("hit").innerHTML = e.message;',
        '}',
        'if (x !== "mid") document.getElementById("bad").innerHTML = location.hash;',
      ].join('\n'));
      assertEqual(r1.taintFlows.length, 1, 'only catch hit with x==="mid" should fire, got ' + r1.taintFlows.length);
      assertEqual(r1.taintFlows[0].sink.location.line, 9);

      // 2. Pure non-throwing helper prunes dead catch block completely.
      const r2 = await analyze([
        'function safe(n) { return n + 1; }',
        'let out = "clean";',
        'try {',
        '  const v = safe(41);',
        '  if (v === 42) out = "ok";',
        '} catch (e) {',
        '  out = location.hash;',
        '}',
        'document.body.innerHTML = out;',
      ].join('\n'));
      assertEqual(r2.taintFlows.length, 0, 'provably non-throwing try must prune dead catch');

      // 3. Nested try/finally runs cleanup and rethrows definite callee throw to outer catch, skipping post-finally dead code.
      const r3 = await analyze([
        'function boom(v) { throw new TypeError(v); }',
        'let cleaned = false;',
        'try {',
        '  try {',
        '    boom(location.hash);',
        '    document.getElementById("dead1").innerHTML = location.search;',
        '  } finally {',
        '    cleaned = true;',
        '  }',
        '  document.getElementById("dead2").innerHTML = location.search;',
        '} catch (e) {',
        '  if (cleaned) document.getElementById("outer").innerHTML = e.message;',
        '}',
      ].join('\n'));
      assertEqual(r3.taintFlows.length, 1, 'definite throw through finally reaches outer catch only');
      assertEqual(r3.taintFlows[0].sink.location.line, 12);

      // 4. Concrete JSON.parse / decodeURIComponent / atob: valid folds cleanly, invalid definitely throws.
      const r4 = await analyze([
        'let a = "safe";',
        'try {',
        '  JSON.parse("{invalid");',
        '  a = location.hash;',
        '} catch (e) {}',
        'document.getElementById("a").innerHTML = a;',
        'let b = "safe";',
        'try {',
        '  const parsed = JSON.parse(\'{"ok":"clean","arr":[1,2]}\');',
        '  if (parsed.ok === "clean" && parsed.arr[1] === 2) b = "fine";',
        '} catch (e) {',
        '  b = location.hash;',
        '}',
        'document.getElementById("b").innerHTML = b;',
        'let c = "safe";',
        'try {',
        '  decodeURIComponent("%ZZ");',
        '  c = location.hash;',
        '} catch (e) {}',
        'document.getElementById("c").innerHTML = c;',
      ].join('\n'));
      assertEqual(r4.taintFlows.length, 0, 'concrete JSON.parse/decodeURIComponent fold & definite-throw prune dead branches');
    },
  },

  {
    name: 'ECMA: await rejections in try/catch and Promise executor/then/catch/finally throw-to-rejection semantics',
    async fn() {
      // 1. await Promise.reject routes to catch and prunes statements after await.
      const r1 = await analyze([
        'async function run() {',
        '  let step = "init";',
        '  try {',
        '    step = "before-await";',
        '    await Promise.reject(location.hash);',
        '    document.getElementById("dead").innerHTML = location.search;',
        '  } catch (e) {',
        '    if (step === "before-await") document.getElementById("caught").innerHTML = e;',
        '  }',
        '}',
        'run();',
      ].join('\n'));
      assertEqual(r1.taintFlows.length, 1);
      assertEqual(r1.taintFlows[0].sink.location.line, 8);

      // 2. Synchronous throw inside new Promise executor and inside .then() converts to rejection.
      const r2 = await analyze([
        'new Promise(() => { throw location.hash; }).catch(e => {',
        '  document.getElementById("a").innerHTML = e;',
        '});',
        'Promise.resolve(location.hash)',
        '  .then(v => { throw new Error(v); })',
        '  .catch(e => { document.getElementById("b").innerHTML = e.message; });',
        'Promise.resolve("safe").catch(() => {',
        '  document.getElementById("dead").innerHTML = location.hash;',
        '});',
      ].join('\n'));
      assertEqual(r2.taintFlows.length, 2, 'executor throw + then throw caught; resolved .catch pruned');
      assertEqual(r2.taintFlows[0].sink.location.line, 2);
      assertEqual(r2.taintFlows[1].sink.location.line, 6);
    },
  },

  {
    name: 'ECMA: computed class [Symbol.iterator] & accessors, custom iterables in for..of / spread / Array.from, and infinite iterator termination',
    async fn() {
      const r1 = await analyze([
        'const KEY = "val";',
        'class Bag {',
        '  constructor(x) { this._items = ["safe", x]; this._v = x; }',
        '  get [KEY]() { return this._v; }',
        '  [Symbol.iterator]() {',
        '    let i = 0;',
        '    const arr = this._items;',
        '    return {',
        '      next() {',
        '        if (i < arr.length) return { value: arr[i++], done: false };',
        '        return { value: undefined, done: true };',
        '      }',
        '    };',
        '  }',
        '}',
        'const bag = new Bag(location.hash);',
        'const arr1 = [...bag];',
        'const arr2 = Array.from(bag);',
        'const out = [];',
        'for (const item of bag) out.push(item);',
        'document.getElementById("s1").innerHTML = arr1[0];',
        'document.getElementById("h1").innerHTML = arr1[1];',
        'document.getElementById("h2").innerHTML = arr2[1];',
        'document.getElementById("h3").innerHTML = out[1];',
        'document.getElementById("h4").innerHTML = bag.val;',
      ].join('\n'));
      assertEqual(r1.taintFlows.length, 4, 'spread, Array.from, for..of, and computed getter each find exact taint');
      assertEqual(r1.taintFlows.map(f => f.sink.location.line).join(','), '22,23,24,25');

      // Infinite custom iterator must terminate cleanly via program-derived threshold widening.
      const rInf = await analyze([
        'const inf = {',
        '  [Symbol.iterator]() {',
        '    let i = 0;',
        '    return { next() { return { value: i++ === 0 ? location.hash : "x", done: false }; } };',
        '  }',
        '};',
        'for (const v of inf) { document.body.innerHTML = v; break; }',
      ].join('\n'));
      assertEqual(rInf.partial, false, 'infinite custom iterator terminates cleanly');
      assert(rInf.taintFlows.length >= 1, 'tainted item from infinite iterator still detected');
    },
  },

  {
    name: 'ECMA: for await..of over [Symbol.asyncIterator] and Promise arrays',
    async fn() {
      const r = await analyze([
        'const stream = {',
        '  [Symbol.asyncIterator]() {',
        '    let idx = 0;',
        '    const chunks = ["clean", location.hash];',
        '    return {',
        '      async next() {',
        '        if (idx < chunks.length) return { value: chunks[idx++], done: false };',
        '        return { value: undefined, done: true };',
        '      }',
        '    };',
        '  }',
        '};',
        'async function consume() {',
        '  const seen = [];',
        '  for await (const chunk of stream) seen.push(chunk);',
        '  document.getElementById("s").innerHTML = seen[0];',
        '  document.getElementById("h").innerHTML = seen[1];',
        '  const ps = [Promise.resolve("ok"), Promise.resolve(location.search)];',
        '  const vals = [];',
        '  for await (const p of ps) vals.push(p);',
        '  document.getElementById("s2").innerHTML = vals[0];',
        '  document.getElementById("h2").innerHTML = vals[1];',
        '}',
        'consume();',
      ].join('\n'));
      assertEqual(r.taintFlows.length, 2, 'for await..of tracks exact elements for asyncIterator and Promise arrays');
      assertEqual(r.taintFlows.map(f => f.sink.location.line).join(','), '17,22');
    },
  },

  {
    name: 'ECMA: generators — exact step cursor, return value, two-way next(arg), return(v), throw(e), yield* custom iterable',
    async fn() {
      const r = await analyze([
        'function* echo() {',
        '  const first = yield "safe";',
        '  yield first;',
        '  return "done-val";',
        '}',
        'const g = echo();',
        'const a = g.next();',
        'const b = g.next(location.hash);',
        'const c = g.next();',
        'if (!a.done && !b.done && c.done && c.value === "done-val") {',
        '  document.getElementById("s").innerHTML = a.value;',
        '  document.getElementById("h").innerHTML = b.value;',
        '}',
        'function* catcher() {',
        '  try { yield "init"; } catch (e) { yield e; }',
        '}',
        'const gc = catcher();',
        'gc.next();',
        'const caught = gc.throw(location.search);',
        'document.getElementById("h2").innerHTML = caught.value;',
      ].join('\n'));
      assertEqual(r.taintFlows.length, 2, 'two-way next(arg) and generator.throw(e) both tracked cleanly');
      assertEqual(r.taintFlows.map(f => f.sink.location.line).join(','), '12,20');
    },
  },

  {
    name: 'ECMA: ToPrimitive ([Symbol.toPrimitive], toString/valueOf), ToPropertyKey, String/Number/BigInt + string',
    async fn() {
      const r = await analyze([
        'const smart = {',
        '  [Symbol.toPrimitive](hint) {',
        '    if (hint === "string") return location.hash;',
        '    if (hint === "number") return 42;',
        '    return "default-safe";',
        '  }',
        '};',
        'document.getElementById("s1").innerHTML = "" + smart;',
        'document.getElementById("h1").innerHTML = `${smart}`;',
        'document.getElementById("h2").innerHTML = String(smart);',
        'if (+smart !== 42 || Number(smart) !== 42) {',
        '  document.getElementById("dead").innerHTML = location.hash;',
        '}',
        'const customKey = { toString() { return "innerHTML"; } };',
        'document.getElementById("h3")[customKey] = location.hash;',
        'const valOfFirst = { valueOf() { return "safe"; }, toString() { return location.hash; } };',
        'document.getElementById("s2").innerHTML = "" + valOfFirst;',
        'document.getElementById("h4").innerHTML = `${valOfFirst}`;',
        'if ((1n + "px") !== "1px") document.getElementById("dead2").innerHTML = location.hash;',
      ].join('\n'));
      assertEqual(r.taintFlows.length, 4, 'template vs + vs String vs ToPropertyKey distinguish exact hints');
      assertEqual(r.taintFlows.map(f => f.sink.location.line).join(','), '9,10,15,18');
    },
  },

  {
    name: 'ECMA: class private scoping, #x in obj brand check, new.target, static inheritance, instanceof, super[key], object-literal super',
    async fn() {
      const r = await analyze([
        'class Base {',
        '  #secret = "safe";',
        '  constructor() {',
        '    if (new.target === Sub) this.#secret = location.hash;',
        '  }',
        '  static hasBase(o) { return #secret in o; }',
        '  readBase() { return this.#secret; }',
        '  greet() { return "hi"; }',
        '}',
        'class Sub extends Base {',
        '  #secret = "sub-safe";',
        '  static hasSub(o) { return #secret in o; }',
        '  readSub() { return this.#secret; }',
        '  callParent(m) { return super[m](); }',
        '}',
        'const base = new Base();',
        'const sub = new Sub();',
        'if (Base.hasBase(sub) && Sub.hasBase(sub) && !Sub.hasSub(base) && Sub.hasSub(sub) &&',
        '    sub instanceof Base && !(base instanceof Sub) &&',
        '    Object.keys(sub).length === 0 && sub.callParent("greet") === "hi") {',
        '  document.getElementById("s1").innerHTML = base.readBase();',
        '  document.getElementById("s2").innerHTML = sub.readSub();',
        '  document.getElementById("h1").innerHTML = sub.readBase();',
        '}',
        'const proto = { getHtml() { return location.search; } };',
        'const obj = { __proto__: proto, render() { return super.getHtml(); } };',
        'document.getElementById("h2").innerHTML = obj.render();',
      ].join('\n'));
      assertEqual(r.taintFlows.length, 2, 'private isolation, #in, new.target, super[k], and object-literal super exact');
      assertEqual(r.taintFlows.map(f => f.sink.location.line).join(','), '23,27');
    },
  },

  {
    name: 'ECMA: property descriptors (enumerable/writable), Object.freeze/seal/preventExtensions/create(p,props)/getOwnPropertyDescriptor/Symbols',
    async fn() {
      const r = await analyze([
        'const o = { visible: "safe" };',
        'Object.defineProperty(o, "hidden", { value: location.hash });',
        'o.hidden = "clean";',
        'const copy = { ...o };',
        'document.getElementById("s1").innerHTML = copy.hidden;',
        'const keys = Object.keys(o);',
        'const names = Object.getOwnPropertyNames(o);',
        'if (keys.length === 1 && names.length === 2) {',
        '  document.getElementById("h1").innerHTML = o.hidden;',
        '}',
        'const f = Object.freeze({ x: "safe" });',
        'f.x = location.hash;',
        'delete f.x;',
        'document.getElementById("s2").innerHTML = f.x;',
        'const c = Object.create(null, { k: { value: location.search, enumerable: true } });',
        'const d = Object.getOwnPropertyDescriptor(c, "k");',
        'if (d.enumerable === true && d.writable === false && Object.isFrozen(f) && Object.isSealed(f) && !Object.isExtensible(f)) {',
        '  document.getElementById("h2").innerHTML = d.value;',
        '}',
      ].join('\n'));
      assertEqual(r.taintFlows.length, 2, 'non-enumerable hidden from spread/keys, non-writable & frozen immutable');
      assertEqual(r.taintFlows.map(f => f.sink.location.line).join(','), '9,18');
    },
  },

  {
    name: 'ECMA: Proxy traps (apply, construct, has, deleteProperty, ownKeys, getPrototypeOf), Proxy.revocable().revoke(), and Reflect.*',
    async fn() {
      const r = await analyze([
        'const pFn = new Proxy(() => "safe", { apply(t, thisArg, args) { return args[0]; } });',
        'document.getElementById("h1").innerHTML = pFn(location.hash);',
        'class C { constructor() { this.v = "safe"; } }',
        'const PC = new Proxy(C, { construct(T, args) { return { v: args[0] }; } });',
        'document.getElementById("h2").innerHTML = new PC(location.hash).v;',
        'const target = { a: location.hash };',
        'const proxy = new Proxy(target, {',
        '  has(t, k) { return k === "yes"; },',
        '  deleteProperty(t, k) { t.removed = k; return true; },',
        '  ownKeys() { return ["x", "y"]; },',
        '});',
        'if (("yes" in proxy) && !("a" in proxy) && Reflect.has(proxy, "yes")) {',
        '  delete proxy.a;',
        '  if (target.removed === "a" && Reflect.ownKeys(proxy)[0] === "x") {',
        '    document.getElementById("h3").innerHTML = target.a;',
        '  }',
        '}',
        'const { proxy: rp, revoke } = Proxy.revocable({ v: location.hash }, {});',
        'revoke();',
        'let res = "safe";',
        'try {',
        '  res = rp.v;',
        '  document.getElementById("dead").innerHTML = location.search;',
        '} catch (e) {',
        '  res = "caught-revoked";',
        '}',
        'document.getElementById("s").innerHTML = res;',
      ].join('\n'));
      assertEqual(r.taintFlows.length, 3, 'apply, construct, has, deleteProperty, ownKeys, and revoked TypeError');
      assertEqual(r.taintFlows.map(f => f.sink.location.line).join(','), '2,5,15');
    },
  },

  {
    name: 'ECMA: dynamic import(), import.meta.url, with(obj), TypedArray/ArrayBuffer, String.raw, parseInt, RegExp.escape',
    async fn() {
      const r = await analyze({
        'dep.mjs': 'export const payload = location.hash; export const safe = "ok";',
        'entry.mjs': [
          'async function main() {',
          '  const mod = await import("./dep.mjs");',
          '  document.getElementById("h1").innerHTML = mod.payload;',
          '  document.getElementById("s1").innerHTML = mod.safe;',
          '  const scope = { val: mod.payload, out: "clean" };',
          '  with (scope) {',
          '    document.getElementById("h2").innerHTML = val;',
          '    out = mod.payload;',
          '  }',
          '  document.getElementById("h3").innerHTML = scope.out;',
          '  const ab = new ArrayBuffer(8);',
          '  const ta = new Uint8Array(ab);',
          '  ta.set([7, 8, 9], 2);',
          '  const sub = ta.subarray(2, 4);',
          '  if (import.meta.url === "entry.mjs" && ArrayBuffer.isView(ta) && sub[0] === 7 && sub[1] === 8 &&',
          '      String.raw`a\\nb` === "a\\\\nb" && parseInt("ff", 16) === 255 && RegExp.escape(".+") === "\\\\.\\\\+") {',
          '    document.getElementById("h4").innerHTML = mod.payload;',
          '  }',
          '  import(location.search);',
          '}',
          'main();',
        ].join('\n'),
      });
      assertEqual(r.taintFlows.length, 5, 'dynamic import, with(obj), import.meta, TypedArray, String.raw, RegExp.escape');
      assertEqual(r.taintFlows.map(f => f.sink.location.line).join(','), '3,7,10,17,19');
    },
  },

  {
    name: 'ECMA: ES2025 Iterator Helpers (Iterator.from, map, filter, take, drop, flatMap, reduce, toArray) & ES2026 using / await using',
    async fn() {
      const r1 = await analyze([
        'const arr = Iterator.from(["skip", "safe", location.hash, "extra"])',
        '  .drop(1)',
        '  .take(2)',
        '  .filter(x => x !== "safe")',
        '  .map(x => "<b>" + x + "</b>")',
        '  .toArray();',
        'document.getElementById("h1").innerHTML = arr[0];',
        'const sum = Iterator.from([1, 2, 3]).flatMap(x => [x, x * 10]).reduce((a, b) => a + b, 0);',
        'if (sum !== 66) document.getElementById("dead").innerHTML = location.hash;',
      ].join('\n'));
      assertEqual(r1.taintFlows.length, 1, 'ES2025 Iterator helper chain preserves exact elements and folds reduce');
      assertEqual(r1.taintFlows[0].sink.location.line, 7);

      const r2 = await analyze([
        'const order = [];',
        '{',
        '  using a = {',
        '    [Symbol.dispose]() { order.push("a"); }',
        '  };',
        '  using b = {',
        '    payload: location.hash,',
        '    [Symbol.dispose]() { order.push("b"); document.getElementById("h1").innerHTML = this.payload; }',
        '  };',
        '}',
        'if (order[0] !== "b" || order[1] !== "a") {',
        '  document.getElementById("dead").innerHTML = location.search;',
        '}',
        'async function asyncScope() {',
        '  await using res = {',
        '    data: location.search,',
        '    async [Symbol.asyncDispose]() { document.getElementById("h2").innerHTML = this.data; }',
        '  };',
        '}',
        'asyncScope();',
      ].join('\n'));
      assertEqual(r2.taintFlows.length, 2, 'using & await using dispose in LIFO order on scope exit');
      assertEqual(r2.taintFlows.map(f => f.sink.location.line).join(','), '8,17');
    },
  },

  {
    name: 'ECMA: optional chaining (?.prop, ?.[k], ?.()) short-circuits entire chain while parenthesized (a?.b).c breaks chain and throws',
    async fn() {
      const r = await analyze([
        'const empty = undefined;',
        'let sideEffect = "safe";',
        'function mark() { sideEffect = location.hash; return "x"; }',
        'const v1 = empty?.a.b(mark()).c;',
        'const v2 = empty?.[mark()];',
        'const fn = null;',
        'const v3 = fn?.(mark());',
        'if (v1 === undefined && v2 === undefined && v3 === undefined) {',
        '  document.getElementById("s1").innerHTML = sideEffect;',
        '}',
        'let threw = false;',
        'try {',
        '  (empty?.a).b;',
        '  document.getElementById("dead").innerHTML = location.hash;',
        '} catch (e) {',
        '  threw = true;',
        '}',
        'const live = { inner: { get(x) { return x; } } };',
        'if (threw) {',
        '  document.getElementById("h1").innerHTML = live?.inner.get(location.hash);',
        '}',
      ].join('\n'));
      assertEqual(r.taintFlows.length, 1, 'optional chain short-circuits without side effects; (empty?.a).b throws; live chain returns taint');
      assertEqual(r.taintFlows[0].sink.location.line, 20);
    },
  },
];

module.exports = { tests };
