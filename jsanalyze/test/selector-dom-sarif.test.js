'use strict';

const acorn = require('../vendor/acorn.js');
const { assert, assertEqual } = require('./run.js');
const { analyze } = require('../src/index.js');
const domConvert = require('../consumers/dom-convert.js');
const cspDerive = require('../consumers/csp-derive.js');
const taintReport = require('../consumers/taint-report.js');

const tests = [
  {
    name: 'M13: querySelector narrows element type from CSS selector (a, iframe, form, script, combinators)',
    async fn() {
      const code = [
        'const h = location.hash.slice(1);',
        'document.querySelector("a").href = h;',
        'document.querySelector("#main > iframe.embed[data-x=\'a > b\']").src = h;',
        'document.querySelector("div.card iframe#preview").srcdoc = h;',
        'document.querySelector("form.login").action = h;',
        'document.querySelector("script[async]").src = h;',
      ].join('\n');
      const trace = await analyze(code);
      const props = trace.taintFlows.map(f => f.sink.targetType + '.' + f.sink.prop);
      assert(props.includes('HTMLAnchorElement.href'), 'querySelector("a").href detected, got ' + JSON.stringify(props));
      assert(props.includes('HTMLIFrameElement.src'), 'querySelector("#main > iframe.embed").src detected, got ' + JSON.stringify(props));
      assert(props.includes('HTMLIFrameElement.srcdoc'), 'querySelector("iframe").srcdoc detected, got ' + JSON.stringify(props));
      assert(props.includes('HTMLFormElement.action'), 'querySelector("form.login").action detected, got ' + JSON.stringify(props));
      assert(props.includes('HTMLScriptElement.src'), 'querySelector("script[async]").src detected, got ' + JSON.stringify(props));
    },
  },

  {
    name: 'M13: comma-separated and :is()/:where() selectors fan out to all matching element types',
    async fn() {
      const code = [
        'const h = location.hash.slice(1);',
        'const el = document.querySelector("a.cta, iframe[title=\'a, b\']");',
        'el.href = h;',
        'el.src = h;',
        'const el2 = document.querySelector("#nav :is(a.link, form.search)");',
        'el2.action = h;',
      ].join('\n');
      const trace = await analyze(code);
      const props = trace.taintFlows.map(f => f.sink.targetType + '.' + f.sink.prop);
      assert(props.includes('HTMLAnchorElement.href'), 'comma selector should include HTMLAnchorElement.href: ' + JSON.stringify(props));
      assert(props.includes('HTMLIFrameElement.src'), 'comma selector should include HTMLIFrameElement.src: ' + JSON.stringify(props));
      assert(props.includes('HTMLFormElement.action'), ':is() selector should include HTMLFormElement.action: ' + JSON.stringify(props));
    },
  },

  {
    name: 'M13: querySelectorAll & getElementsByTagName propagate innerType through [0], item(), forEach, for..of, spread, Array.from',
    async fn() {
      const code = [
        'const h = location.hash.slice(1);',
        'document.querySelectorAll("a.nav")[0].href = h;',
        'document.querySelectorAll("iframe").item(0).srcdoc = h;',
        'document.querySelectorAll("form").forEach(f => { f.action = h; });',
        'for (const s of document.getElementsByTagName("SCRIPT")) { s.src = h; }',
        'const arr = [...document.querySelectorAll("a")];',
        'arr[0].href = h;',
        'const arr2 = Array.from(document.querySelectorAll("iframe"));',
        'arr2[0].src = h;',
      ].join('\n');
      const trace = await analyze(code);
      const props = trace.taintFlows.map(f => f.sink.targetType + '.' + f.sink.prop);
      assert(props.filter(p => p === 'HTMLAnchorElement.href').length >= 2,
        'querySelectorAll("a")[0] and [...querySelectorAll("a")][0] should both hit HTMLAnchorElement.href: ' + JSON.stringify(props));
      assert(props.includes('HTMLIFrameElement.srcdoc'),
        'querySelectorAll("iframe").item(0).srcdoc should hit: ' + JSON.stringify(props));
      assert(props.includes('HTMLFormElement.action'),
        'querySelectorAll("form").forEach should hit HTMLFormElement.action: ' + JSON.stringify(props));
      assert(props.includes('HTMLScriptElement.src'),
        'for..of getElementsByTagName("SCRIPT") should hit HTMLScriptElement.src: ' + JSON.stringify(props));
      assert(props.includes('HTMLIFrameElement.src'),
        'Array.from(querySelectorAll("iframe"))[0].src should hit: ' + JSON.stringify(props));
    },
  },

  {
    name: 'M13: el.closest(selector) and document.implementation.createHTMLDocument() preserve types and detect sinks',
    async fn() {
      const code = [
        'const h = location.hash.slice(1);',
        'const root = document.getElementById("root");',
        'root.closest("form.checkout").action = h;',
        'const doc = document.implementation.createHTMLDocument("preview");',
        'doc.body.innerHTML = h;',
      ].join('\n');
      const trace = await analyze(code);
      const props = trace.taintFlows.map(f => f.sink.targetType + '.' + f.sink.prop);
      assert(props.includes('HTMLFormElement.action'), 'el.closest("form.checkout").action detected: ' + JSON.stringify(props));
      assert(props.includes('HTMLElement.innerHTML'), 'createHTMLDocument().body.innerHTML detected: ' + JSON.stringify(props));
    },
  },

  {
    name: 'M13: dom-convert blocks indirect & aliased eval/Function/setTimeout and csp-derive flags report-unsafe-eval',
    async fn() {
      const code = [
        'const h = location.hash.slice(1);',
        '(0, eval)(h);',
        'const run = eval;',
        'run(h);',
        'const Fn = Function;',
        'Fn(h);',
        'const timer = setTimeout;',
        'timer(h, 10);',
      ].join('\n');
      const conv = await domConvert.convertProject({ 'app.js': code });
      const out = conv['app.js'];
      assert(out, 'converted code present');
      acorn.parse(out, { ecmaVersion: 'latest' });
      const blockedCount = (out.match(/\/\* \[blocked:/g) || []).length;
      assertEqual(blockedCount, 4, 'all 4 indirect/aliased eval/Function/setTimeout calls should be blocked, got:\n' + out);

      const csp = await cspDerive.derive('(0, eval)(location.hash);');
      assertEqual(csp['report-unsafe-eval'], true, 'indirect (0, eval) must set report-unsafe-eval in CSP');
    },
  },

  {
    name: 'M13: dom-convert converts dynamic document.write / document.writeln HTML templates and bare expressions',
    async fn() {
      const code = [
        'const h = location.hash.slice(1);',
        'document.write("<div class=\\"msg\\">" + h + "</div>");',
        'document.writeln(h);',
      ].join('\n');
      const conv = await domConvert.convertProject({ 'app.js': code });
      const out = conv['app.js'];
      assert(out, 'converted code present');
      acorn.parse(out, { ecmaVersion: 'latest' });
      assert(!out.includes('document.write('), 'document.write should be converted:\n' + out);
      assert(!out.includes('document.writeln('), 'document.writeln should be converted:\n' + out);
      assert(out.includes('createDocumentFragment') && out.includes('createElement("div")'),
        'HTML template document.write should use DocumentFragment DOM builder:\n' + out);
      assert(out.includes('document.createTextNode(String('),
        'bare dynamic document.writeln should convert to createTextNode:\n' + out);
    },
  },

  {
    name: 'M13: selector-typed querySelector("a").href synthesizes actionable javascript: URL PoC',
    async fn() {
      const rep = await taintReport.analyze('document.querySelector("nav > a.cta").href = location.hash.slice(1);', {
        contextUrl: 'https://app.example.com/',
      });
      assertEqual(rep.flows.length, 1, 'should find 1 anchor href flow');
      assertEqual(rep.flows[0].poc.verdict, 'synthesised', 'should synthesize PoC');
      assert(rep.flows[0].poc.reproducer.includes('javascript:'),
        'anchor href PoC should synthesize javascript: URI, got:\n' + rep.flows[0].poc.reproducer);
    },
  },
];

module.exports = { tests };
