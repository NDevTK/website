'use strict';

const { assert, assertEqual } = require('./run.js');
const { analyze } = require('../src/index.js');
const taintReport = require('../consumers/taint-report.js');

const tests = [
  {
    name: 'M15: interprocedural throw -> catch(e) propagates thrown Error cells across call chains and async rejections without leaking across catches',
    async fn() {
      // 1. Direct callee throw with full PoC synthesis
      const rep1 = await taintReport.analyze([
        'function parseInput(s) { throw new Error(s); }',
        'try {',
        '  parseInput(location.hash.slice(1));',
        '} catch (e) {',
        '  document.body.innerHTML = e.message;',
        '}',
      ].join('\n'), { contextUrl: 'https://example.com/' });
      assertEqual(rep1.flows.length, 1, 'callee throw -> catch(e) -> e.message should find 1 flow');
      assertEqual(rep1.flows[0].poc.verdict, 'synthesised', 'interproc throw should synthesize PoC');

      // 2. Multi-hop call chain: a() -> b() -> throw TypeError with cause
      const tr2 = await analyze([
        'function inner(x) { throw new TypeError("fail", { cause: x }); }',
        'function outer(x) { inner(x); }',
        'try { outer(location.hash.slice(1)); } catch (e) { document.body.innerHTML = e.cause; }',
      ].join('\n'));
      assertEqual(tr2.taintFlows.length, 1, 'multi-hop a() -> b() -> throw should propagate e.cause');

      // 3. Async function throwing new Error(tainted) caught by .catch(e => e.message)
      const tr3 = await analyze([
        'async function load() { throw new Error(location.hash.slice(1)); }',
        'load().catch(e => { document.body.innerHTML = e.message; });',
      ].join('\n'));
      assertEqual(tr3.taintFlows.length, 1, 'async throw new Error(h) should preserve heap cell for .catch(e => e.message)');

      // 4. Isolation: cleared on first catch so second unrelated try/catch stays clean
      const tr4 = await analyze([
        'function bad() { throw new Error(location.hash.slice(1)); }',
        'function safe() { return "ok"; }',
        'try { bad(); } catch (e) {}',
        'try { safe(); } catch (e2) { document.body.innerHTML = e2; }',
      ].join('\n'));
      assertEqual(tr4.taintFlows.length, 0, 'caught throw must NOT leak into subsequent unrelated catch block');
    },
  },

  {
    name: 'M15: Reflect.construct supports sinks (Function), builtin ctors (Error), and user classes',
    async fn() {
      const rep = await taintReport.analyze([
        'const h = location.hash.slice(1);',
        'Reflect.construct(Function, [h]);',
        'const err = Reflect.construct(Error, [h]);',
        'document.body.innerHTML = err.message;',
        'class Box { constructor(v) { this.val = v; } }',
        'const b = Reflect.construct(Box, [h]);',
        'document.body.innerHTML = b.val;',
      ].join('\n'), { contextUrl: 'https://example.com/' });
      assertEqual(rep.flows.length, 3, 'Reflect.construct should detect Function, Error.message, and Box.val flows, got ' + rep.flows.length);
      const fnFlow = rep.flows.find(f => f.sink.kind === 'code');
      assert(fnFlow && fnFlow.poc && fnFlow.poc.verdict === 'synthesised',
        'Reflect.construct(Function, [h]) should synthesize code PoC');
    },
  },

  {
    name: 'M15: CustomEvent + EventTarget.dispatchEvent routes tainted detail to matching listeners only',
    async fn() {
      const code = [
        'const h = location.hash.slice(1);',
        'window.addEventListener("toast", ev => { document.getElementById("a").innerHTML = ev.detail; });',
        'window.addEventListener("other", ev => { document.getElementById("b").innerHTML = ev.detail; });',
        'window.dispatchEvent(new CustomEvent("toast", { detail: h }));',
      ].join('\n');
      const rep = await taintReport.analyze(code, { contextUrl: 'https://example.com/' });
      assertEqual(rep.flows.length, 1, 'only matching "toast" listener should fire, got ' + rep.flows.length);
      assertEqual(rep.flows[0].poc.verdict, 'synthesised', 'CustomEvent dispatch should synthesize PoC');

      // Direct CustomEvent.detail property read without dispatchEvent
      const tr2 = await analyze('const ev = new CustomEvent("x", { detail: location.hash.slice(1) }); document.body.innerHTML = ev.detail;');
      assertEqual(tr2.taintFlows.length, 1, 'new CustomEvent(...).detail should preserve taint');
    },
  },

  {
    name: 'M15: CSSStyleSheet (styleSheets/adoptedStyleSheets/new CSSStyleSheet) and document.execCommand("insertHTML")',
    async fn() {
      const code = [
        'const h = location.hash.slice(1);',
        'document.styleSheets[0].insertRule(h);',
        'const sheet = new CSSStyleSheet();',
        'sheet.replaceSync(h);',
        'document.body.attachShadow({ mode: "open" }).adoptedStyleSheets[0].replace(h);',
        'document.execCommand("insertHTML", false, h);',
        'document.execCommand("bold", false, h);',
      ].join('\n');
      const rep = await taintReport.analyze(code, { contextUrl: 'https://example.com/' });
      assertEqual(rep.flows.length, 4,
        '3 CSSStyleSheet sinks + 1 execCommand(insertHTML) should fire (not bold), got ' + rep.flows.length);
      const cssFlows = rep.flows.filter(f => f.sink.kind === 'css');
      const htmlFlows = rep.flows.filter(f => f.sink.kind === 'html');
      assertEqual(cssFlows.length, 3, '3 CSSStyleSheet flows');
      assertEqual(htmlFlows.length, 1, '1 execCommand(insertHTML) flow');
      for (const f of rep.flows) {
        assertEqual(f.poc.verdict, 'synthesised', 'all 4 sinks should synthesize PoCs: ' + f.sink.prop);
      }
    },
  },

  {
    name: 'M15: sound str.replace_all reduction synthesizes PoCs through replaceAll and finds filter bypasses',
    async fn() {
      // 1. Benign replaceAll("bad", "good") -> synthesizes img-onerror
      const r1 = await taintReport.analyze(
        'document.body.innerHTML = location.hash.slice(1).replaceAll("bad", "good");',
        { contextUrl: 'https://example.com/' }
      );
      assertEqual(r1.flows.length, 1, 'replaceAll bad->good finds 1 flow');
      assertEqual(r1.flows[0].poc.verdict, 'synthesised', 'replaceAll bad->good synthesizes PoC');
      assertEqual(r1.flows[0].poc.attempt, 'img-onerror', 'picks img-onerror');

      // 2. Partial sanitizer replaceAll("<", "") in BODY context: without `<`
      //    no element can be created, so `" onerror="alert(1)` is inert text.
      //    The HTML context oracle must refuse to claim a PoC.
      const r2 = await taintReport.analyze(
        'document.body.innerHTML = location.hash.slice(1).replaceAll("<", "");',
        { contextUrl: 'https://example.com/' }
      );
      assertEqual(r2.flows.length, 1, 'replaceAll < -> "" finds 1 flow');
      assertEqual(r2.flows[0].poc.verdict, 'unsolvable', 'body-context `<`-stripped sink has no executing PoC');
      assert(/HTML context/.test(r2.flows[0].poc.note || ''),
        'note must explain HTML context oracle rejection: ' + r2.flows[0].poc.note);

      // 2b. Same sanitizer inside a quoted attribute IS exploitable via attribute breakout.
      const r2b = await taintReport.analyze(
        'document.body.innerHTML = \'<img src="\' + location.hash.slice(1).replaceAll("<", "") + \'">\';',
        { contextUrl: 'https://example.com/' }
      );
      assertEqual(r2b.flows[0].poc.verdict, 'synthesised', 'attribute-context bypass must synthesize');
      assertEqual(r2b.flows[0].poc.attempt, 'attr-breakout',
        'must skip <tag> payloads and pick attr-breakout, got ' + r2b.flows[0].poc.attempt);
      const w2 = r2b.flows[0].poc.bindings.url || '';
      assert(!w2.includes('<'), 'synthesized witness must not contain stripped "<", got: ' + w2);

      // 3. Stripping both `<` and `"` blocks all 4 HTML attempts — must NOT falsely synthesize
      const r3 = await taintReport.analyze(
        'document.body.innerHTML = location.hash.slice(1).replaceAll("<", "").replaceAll("\\"", "");',
        { contextUrl: 'https://example.com/' }
      );
      assertEqual(r3.flows.length, 1, 'double replaceAll still reports taint flow');
      assert(r3.flows[0].poc.verdict !== 'synthesised',
        'must not falsely synthesize when both < and " are stripped, got ' + JSON.stringify(r3.flows[0].poc));
    },
  },
];

module.exports = { tests };
