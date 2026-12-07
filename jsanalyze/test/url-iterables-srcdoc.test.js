'use strict';

const { assert, assertEqual } = require('./run.js');
const { analyze } = require('../src/index.js');
const taintReport = require('../consumers/taint-report.js');
const fetchTrace = require('../consumers/fetch-trace.js');
const cspDerive = require('../consumers/csp-derive.js');

const tests = [
  {
    name: 'M16: fetch(new URL(...)), 2-arg new URL(rel, base), Request(new URL(...)), and Worker(new URL(...)) resolve exact URLs & CSP origins',
    async fn() {
      const code = [
        'fetch(new URL("https://api2.example.com/v2/items?a=1&b=2"));',
        'fetch(new URL("/v3/data?k=9", "https://rel.example.com"));',
        'fetch(new Request(new URL("https://req-url.example.com/submit"), { method: "POST" }));',
        'new Worker(new URL("https://workers.example.com/w.js"));',
      ].join('\n');
      const fetches = await fetchTrace.trace(code);
      const urls = fetches.map(f => f.url);
      assert(urls.includes('https://api2.example.com/v2/items?a=1&b=2'),
        '1-arg new URL should resolve in fetch-trace, got ' + JSON.stringify(urls));
      assert(urls.includes('https://rel.example.com/v3/data?k=9'),
        '2-arg new URL(rel, base) should resolve in fetch-trace, got ' + JSON.stringify(urls));
      assert(urls.includes('https://req-url.example.com/submit'),
        'Request(new URL(...)) should resolve in fetch-trace, got ' + JSON.stringify(urls));
      const f1 = fetches.find(f => f.url === 'https://api2.example.com/v2/items?a=1&b=2');
      assert(f1 && f1.queryKeys.includes('a') && f1.queryKeys.includes('b'),
        'queryKeys extracted from new URL: ' + JSON.stringify(f1 && f1.queryKeys));

      const csp = await cspDerive.derive(code);
      assert(csp['connect-src'].includes('https://api2.example.com') &&
             csp['connect-src'].includes('https://rel.example.com') &&
             csp['connect-src'].includes('https://req-url.example.com'),
        'CSP connect-src should include all 3 URL origins: ' + JSON.stringify(csp['connect-src']));
      assert(!csp['connect-src'].includes('*'),
        'CSP connect-src must not add spurious wildcard for concrete URL objects: ' + JSON.stringify(csp['connect-src']));
      assert(csp['worker-src'].includes('https://workers.example.com'),
        'CSP worker-src should include Worker(new URL(...)) origin: ' + JSON.stringify(csp['worker-src']));
    },
  },

  {
    name: 'M16: for..of pair destructuring and .forEach on URLSearchParams, FormData, and Headers',
    async fn() {
      const code = [
        'const p = new URLSearchParams(location.search);',
        'for (const [k, v] of p) { document.getElementById("a").innerHTML = v; }',
        'p.forEach((v, k) => { document.getElementById("b").innerHTML = v; });',
        'const u = new URL(location.href);',
        'for (const [k, v] of u.searchParams) { document.getElementById("c").innerHTML = v; }',
        'u.searchParams.forEach((v, k) => { document.getElementById("d").innerHTML = v; });',
        'const fd = new FormData(document.querySelector("form"));',
        'for (const [k, v] of fd) { document.getElementById("e").innerHTML = v; }',
        'fd.forEach((v, k) => { document.getElementById("f").innerHTML = v; });',
        'fetch("/api").then(r => { for (const [k, v] of r.headers) { document.getElementById("g").innerHTML = v; } });',
      ].join('\n');
      const trace = await analyze(code);
      assertEqual(trace.taintFlows.length, 7,
        'all 7 URLSearchParams/FormData/Headers for..of and forEach flows should fire, got ' + trace.taintFlows.length);
    },
  },

  {
    name: 'M16: static <iframe srcdoc="..."> scripts and inline event handlers are extracted and attributed to the host HTML',
    async fn() {
      const htmlDoc = [
        '<!DOCTYPE html>',
        '<html>',
        '<body>',
        '  <iframe srcdoc="<script>document.body.innerHTML = location.hash.slice(1);</script>"></iframe>',
        '  <iframe srcdoc="<img src=x onerror=&quot;eval(location.hash.slice(1))&quot;>"></iframe>',
        '</body>',
        '</html>',
      ].join('\n');
      const rep = await taintReport.analyze({ 'page.html': htmlDoc }, { contextUrl: 'https://example.com/' });
      const props = rep.flows.map(f => f.sink.prop);
      assert(props.includes('innerHTML'), 'srcdoc <script> innerHTML detected: ' + JSON.stringify(props));
      assert(props.includes('eval.arg0'), 'srcdoc inline onerror eval detected: ' + JSON.stringify(props));
      for (const f of rep.flows) {
        assertEqual(f.sink.location.file, 'page.html', 'srcdoc finding attributed back to page.html');
        assertEqual(f.poc.verdict, 'synthesised', 'srcdoc flow synthesizes PoC');
      }
    },
  },

  {
    name: 'M16: live new URL("https://safe.example.com/") searchParams iteration stays clean (zero false positives)',
    async fn() {
      const code = [
        'const u = new URL("https://safe.example.com/api");',
        'u.searchParams.set("lang", "en");',
        'for (const [k, v] of u.searchParams) { document.body.innerHTML = v; }',
        'u.searchParams.forEach((v, k) => { document.body.innerHTML = v; });',
      ].join('\n');
      const trace = await analyze(code);
      assertEqual(trace.taintFlows.length, 0,
        'static safe URL searchParams iteration must not produce false positives, got ' + trace.taintFlows.length);
    },
  },
];

module.exports = { tests };
