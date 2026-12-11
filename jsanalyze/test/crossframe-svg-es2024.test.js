'use strict';

const { assert, assertEqual } = require('./run.js');
const { analyze, parse } = require('../src/index.js');
const taintReport = require('../consumers/taint-report.js');
const domConvert = require('../consumers/dom-convert.js');

const tests = [
  {
    name: 'M14: cross-frame contentWindow/contentDocument, window.open(), and DOM traversal sinks',
    async fn() {
      const code = [
        'const h = location.hash.slice(1);',
        'const fr = document.querySelector("iframe");',
        'fr.contentWindow.eval(h);',
        'fr.contentDocument.body.innerHTML = h;',
        'fr.contentWindow.location.href = h;',
        'window.open().document.write(h);',
        'open().eval(h);',
        'const obj = document.createElement("object");',
        'obj.contentDocument.write(h);',
        'const el = document.getElementById("root");',
        'el.ownerDocument.writeln(h);',
        'el.parentElement.innerHTML = h;',
        'el.attachShadow({ mode: "open" }).host.innerHTML = h;',
        'document.currentScript.textContent = h;',
      ].join('\n');
      const trace = await analyze(code);
      const props = trace.taintFlows.map(f => f.sink.targetType + '.' + f.sink.prop);
      assert(props.filter(p => p === 'Window.eval.arg0').length >= 2,
        'iframe.contentWindow.eval and open().eval should both fire: ' + JSON.stringify(props));
      assert(props.filter(p => p === 'HTMLElement.innerHTML').length >= 3,
        'contentDocument.body, parentElement, and shadowRoot.host innerHTML should all fire: ' + JSON.stringify(props));
      assert(props.includes('Location.href'), 'iframe.contentWindow.location.href should fire: ' + JSON.stringify(props));
      assert(props.filter(p => p === 'Document.write.arg0').length >= 2,
        'window.open().document.write and object.contentDocument.write should fire: ' + JSON.stringify(props));
      assert(props.includes('Document.writeln.arg0'), 'el.ownerDocument.writeln should fire: ' + JSON.stringify(props));
      assert(props.includes('HTMLScriptElement.textContent'), 'document.currentScript.textContent should fire: ' + JSON.stringify(props));
    },
  },

  {
    name: 'M14: SVG createElementNS, setAttribute/setAttributeNS xlink:href, getElementsByTagNameNS, and meta.content PoC',
    async fn() {
      const code = [
        'const h = location.hash.slice(1);',
        'const svgScript = document.createElementNS("http://www.w3.org/2000/svg", "script");',
        'svgScript.textContent = h;',
        'const svgA = document.createElementNS("http://www.w3.org/2000/svg", "a");',
        'svgA.setAttribute("xlink:href", h);',
        'svgA.setAttributeNS("http://www.w3.org/1999/xlink", "xlink:href", h);',
        'document.getElementsByTagNameNS("http://www.w3.org/2000/svg", "a")[0].href = h;',
        'const meta = document.createElement("meta");',
        'meta.httpEquiv = "refresh";',
        'meta.content = h;',
      ].join('\n');
      const rep = await taintReport.analyze(code, { contextUrl: 'https://example.com/' });
      const props = rep.flows.map(f => f.sink.targetType + '.' + f.sink.prop);
      assert(props.includes('HTMLScriptElement.textContent'),
        'createElementNS svg script.textContent should fire: ' + JSON.stringify(props));
      assert(props.some(p => p.includes('setAttribute(xlink:href)')),
        'svg a.setAttribute("xlink:href") should fire: ' + JSON.stringify(props));
      assert(props.some(p => p.includes('setAttributeNS(xlink:href)')),
        'svg a.setAttributeNS(ns, "xlink:href") should fire: ' + JSON.stringify(props));
      assert(props.includes('HTMLAnchorElement.href'),
        'getElementsByTagNameNS("...", "a")[0].href should fire: ' + JSON.stringify(props));
      const metaFlow = rep.flows.find(f => f.sink.targetType === 'HTMLMetaElement' && f.sink.prop === 'content');
      assert(metaFlow && metaFlow.poc && metaFlow.poc.verdict === 'synthesised',
        'meta.content should synthesize PoC: ' + JSON.stringify(metaFlow && metaFlow.poc));
      assert(metaFlow.poc.payload.includes('0;url=javascript:alert(1)'),
        'meta.content PoC should synthesize refresh javascript: payload, got: ' + metaFlow.poc.payload);
    },
  },

  {
    name: 'M14: CSS injection sinks (style.textContent & el.style.cssText) synthesize actionable CSS PoCs',
    async fn() {
      const code = [
        'const h = location.hash.slice(1);',
        'const st = document.createElement("style");',
        'st.textContent = h;',
        'document.body.style.cssText = h;',
      ].join('\n');
      const rep = await taintReport.analyze(code, { contextUrl: 'https://example.com/' });
      assertEqual(rep.flows.length, 2, 'should find 2 CSS flows');
      for (const f of rep.flows) {
        assertEqual(f.sink.kind, 'css', 'sink kind is css');
        assertEqual(f.poc.verdict, 'synthesised', 'CSS sink should synthesize PoC, got: ' + JSON.stringify(f.poc));
        assert(f.poc.reproducer.includes('attacker.invalid'), 'CSS PoC includes exfil payload');
      }
    },
  },

  {
    name: 'M14: Error / TypeError / AggregateError (.message, .cause, .toString(), bare call) & WeakRef.deref()',
    async fn() {
      const code = [
        'const h = location.hash.slice(1);',
        'const e1 = new Error(h);',
        'document.body.innerHTML = e1.message;',
        'const e2 = TypeError("bad", { cause: h });',
        'document.body.innerHTML = e2.cause;',
        'const e3 = Error(h);',
        'document.body.innerHTML = e3.toString();',
        'const e4 = new AggregateError([h], "many");',
        'document.body.innerHTML = e4.errors[0];',
        'const wr = new WeakRef({ payload: h });',
        'document.body.innerHTML = wr.deref().payload;',
      ].join('\n');
      const trace = await analyze(code);
      assertEqual(trace.taintFlows.length, 5,
        'all 5 Error/WeakRef flows should reach innerHTML, got ' + trace.taintFlows.length);
    },
  },

  {
    name: 'M14: Promise.withResolvers() propagates resolution & rejection in both registration orders and via await',
    async fn() {
      const code = [
        'const h = location.hash.slice(1);',
        // 1. resolve before then
        'const d1 = Promise.withResolvers();',
        'd1.resolve(h);',
        'd1.promise.then(v => { document.getElementById("a").innerHTML = v; });',
        // 2. then before resolve (deferred waiter)
        'const d2 = Promise.withResolvers();',
        'd2.promise.then(v => { document.getElementById("b").innerHTML = v; });',
        'd2.resolve(h);',
        // 3. catch before reject (deferred rejection waiter)
        'const d3 = Promise.withResolvers();',
        'd3.promise.catch(e => { document.getElementById("c").innerHTML = e; });',
        'd3.reject(h);',
        // 4. await resolved promise
        '(async () => {',
        '  const d4 = Promise.withResolvers();',
        '  d4.resolve(h);',
        '  document.getElementById("d").innerHTML = await d4.promise;',
        '})();',
      ].join('\n');
      const trace = await analyze(code);
      assertEqual(trace.taintFlows.length, 4,
        'all 4 Promise.withResolvers() patterns should reach innerHTML, got ' + trace.taintFlows.length);
    },
  },

  {
    name: 'M14: dom-convert handles parenthesized LHS assignments, setAttributeNS, srcdoc, script.textContent, setHTMLUnsafe, and createContextualFragment',
    async fn() {
      const code = [
        'const h = location.hash.slice(1);',
        'document.querySelector("a").href = h;',
        'document.querySelector("a").setAttributeNS("http://www.w3.org/1999/xlink", "xlink:href", h);',
        'document.querySelector("a").setAttributeNS(null, "onclick", h);',
        'document.querySelector("iframe").srcdoc = h;',
        'const s = document.createElement("script");',
        's.textContent = h;',
        'document.body.setHTMLUnsafe("<div class=\\"card\\">" + h + "</div>");',
        'const frag = document.createRange().createContextualFragment("<span>" + h + "</span>");',
      ].join('\n');
      const conv = await domConvert.convertProject({ 'app.js': code });
      const out = conv['app.js'];
      assert(out, 'converted output produced');
      parse(out);

      // Parenthesized LHS assignment MUST wrap `h` in __safeNav and keep `document.querySelector("a").href=__u`.
      assert(out.includes('__safeNav(h)') && out.includes('document.querySelector("a").href=__u'),
        'querySelector("a").href assignment should wrap RHS cleanly, got:\n' + out);
      assert(!out.includes('__safeNav("a")'), 'must NOT corrupt querySelector("a") call:\n' + out);

      // setAttributeNS URL wrapped + event handler blocked.
      assert(out.includes('.setAttributeNS("http://www.w3.org/1999/xlink", "xlink:href",__u)'),
        'setAttributeNS xlink:href should wrap in __safeNav:\n' + out);
      assert(out.includes('/* [blocked: unsafe setAttributeNS event handler] */'),
        'setAttributeNS onclick should be blocked:\n' + out);

      // srcdoc & script.textContent blocked.
      assert(out.includes('/* [blocked: unsafe dynamic srcdoc] */'),
        'tainted iframe.srcdoc should be blocked:\n' + out);
      assert(out.includes('/* [blocked: unsafe dynamic script body] */'),
        'tainted script.textContent should be blocked:\n' + out);

      // setHTMLUnsafe & createContextualFragment rewritten to safe DOM APIs.
      // Built detached, committed with a single replaceChildren(fragment).
      assert(!out.includes('setHTMLUnsafe(') && out.includes('document.body.replaceChildren(__f);'),
        'setHTMLUnsafe template should convert to DOM builder:\n' + out);
      assert(!out.includes('createContextualFragment(') && out.includes('createElement("span")'),
        'createContextualFragment template should convert to DocumentFragment IIFE:\n' + out);
    },
  },
];

module.exports = { tests };
