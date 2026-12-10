// m34-realworld-hardening.test.js — Regression coverage for real-world
// audit fixes:
//   1. Opaque-callee closure walking (AMD `require([...], fn)`, `$(fn)`)
//   2. `dom-convert` __safeNav helper only prepended when actually emitted
//   3. `parse.js` balanced spans for nested parenthesized BinaryExpressions
//   4. Multi-root dynamic `innerHTML +=` conversion (`<br>Time: ` + t + ...)
//   5. Blob `OneOf` + `application/*+json` MIME precision
//   6. Worklist scalability: sequential `if (el)` chains, sequential `||`
//      fallback chains (preserving B4 cross-variable correlation), sequential
//      `for` loops with dead function-scoped `var`s, mutual recursion with
//      local heap allocations, and stable site-keyed assumption IDs
//   7. End-to-end realistic multi-file web app (taint PoC + Z3 refutation +
//      CSP + fetch-trace + V8-valid dom-convert)

'use strict';

const vm = require('vm');
const { analyze, parse } = require('../src/index.js');
const domConvert = require('../consumers/dom-convert.js');
const taintReport = require('../consumers/taint-report.js');
const cspDerive = require('../consumers/csp-derive.js');
const fetchTrace = require('../consumers/fetch-trace.js');
const { assert, assertEqual } = require('./run.js');

const tests = [
  {
    name: 'M34: opaque-callee closure args (AMD require / jQuery ready) are walked without false-positive params',
    fn: async () => {
      const vuln = `
        require(['vs/editor/editor.main'], function (monaco) {
          var q = location.hash.slice(1);
          document.getElementById('out').innerHTML = q;
        });
      `;
      const r1 = await taintReport.analyze(vuln, { contextUrl: 'https://app.example/' });
      assertEqual(r1.flows.length, 1, 'sink inside AMD require callback must be found');
      assertEqual(r1.flows[0].poc.verdict, 'synthesised', 'PoC synthesised inside AMD callback');

      // Unknown param passed by opaque loader must NOT be treated as attacker-tainted.
      const clean = `
        onReady(function (cfg) {
          console.log(cfg.name);
          document.getElementById('out').innerHTML = cfg.label;
        });
      `;
      const r2 = await taintReport.analyze(clean);
      assertEqual(r2.flows.length, 0, 'unlabelled opaque callback param must not false-positive');
    },
  },
  {
    name: 'M34: dom-convert only prepends __safeNav helper when it actually emits a __safeNav rewrite',
    fn: async () => {
      const cleanWithMention = [
        '// Documentation note: __safeNav guards dangerous URL schemes.',
        'var msg = "Mention of __safeNav in a plain string literal";',
        'console.log(msg);',
      ].join('\n');
      const out = await domConvert.convertProject({ 'app.js': cleanWithMention });
      assert(!out['app.js'], 'clean file mentioning __safeNav must not be rewritten or have helper prepended');
    },
  },
  {
    name: 'M34: nested parenthesized binary expressions & multi-root innerHTML += convert to valid V8 JS',
    fn: async () => {
      const src = `
        function report(urls, timeElapsed) {
          document.getElementById('nums').innerHTML +=
            "<br>Time elapsed: " + timeElapsed + "s, tested " +
            (((urls.length - 2) / timeElapsed) | 0) + " URLs/sec";
        }
      `;
      const out = await domConvert.convertProject({ 'v.js': src });
      const converted = out['v.js'];
      assert(converted && converted.indexOf('innerHTML') < 0, 'innerHTML += converted: ' + converted);
      assert(converted.indexOf('createElement("br")') >= 0, 'leading <br> preserved: ' + converted);
      assert(converted.indexOf('((urls.length - 2) / timeElapsed) | 0') >= 0,
        'parenthesized binary expression preserved cleanly: ' + converted);
      // Must parse in both jsanalyze.parse() AND V8 vm.Script!
      parse(converted, 'v.js');
      new vm.Script(converted, { filename: 'v.js' });
    },
  },
  {
    name: 'M34: Blob OneOf inert MIME types (including application/*+json) suppress false positives while keeping HTML Blob XSS',
    fn: async () => {
      const safeDownload = `
        function download(content, mime) {
          var blob = new Blob([content], { type: mime || 'text/plain' });
          var a = document.createElement('a');
          a.href = URL.createObjectURL(blob);
          a.download = 'report.json';
          a.click();
        }
        download(location.hash, 'application/sarif+json');
        download(location.hash, 'application/json');
        download(location.hash);
      `;
      const rSafe = await taintReport.analyze(safeDownload);
      assertEqual(rSafe.flows.length, 0, 'inert text/plain + application/*+json Blob downloads must emit 0 flows');

      const unsafeDownload = `
        function download(content, mime) {
          var blob = new Blob([content], { type: mime || 'text/plain' });
          var a = document.createElement('a');
          a.href = URL.createObjectURL(blob);
          a.click();
        }
        download(location.hash, cond ? 'text/html' : 'text/plain');
      `;
      const rUnsafe = await taintReport.analyze(unsafeDownload);
      assert(rUnsafe.flows.length >= 1, 'OneOf containing text/html Blob must still report XSS');
    },
  },
  {
    name: 'M34: worklist scalability — sequential if-chains, || fallbacks, loops, and mutual recursion stay linear while preserving B4 correlation',
    fn: async () => {
      // 25 sequential `if (el_i) el_i.addEventListener(...)` diamonds (2^25 naive)
      const ifs = [];
      for (let i = 0; i < 25; i++) {
        ifs.push(`var b${i} = document.getElementById('b${i}'); if (b${i}) { b${i}.addEventListener('click', function () { console.log(${i}); }); }`);
      }
      // 20 sequential `x_i = obj.p_i || fallback` assignments (2^20 naive)
      const fallbacks = ['var obj = getCfg();'];
      for (let i = 0; i < 20; i++) {
        fallbacks.push(`var f${i} = obj.p${i} || {}; var s${i} = obj.s${i} || '';`);
      }
      // 4 sequential loops with dead function-scoped `var`s + array.push
      const loops = `
        function runLoops(items) {
          var out = [];
          for (var i = 0; i < items.length; i++) {
            if (items[i].a) { var dead1 = document.createElement('span'); var dead2 = document.createElement('div'); }
            if (items[i].b) { out.push(items[i].b); }
          }
          for (var j = 0; j < items.length; j++) {
            if (items[j].c) { var dead3 = document.createElement('p'); }
          }
          return out;
        }
        runLoops(getItems());
      `;
      // Mutual recursion allocating fresh local objects each step
      const mutRec = `
        function a(x) { var tmp = {}; if (cond()) b(x); }
        function b(x) { var tmp2 = {}; a(x); }
        a(false);
      `;
      const t0 = Date.now();
      const tr = await analyze(ifs.join('\n') + '\n' + fallbacks.join('\n') + '\n' + loops + '\n' + mutRec);
      const elapsed = Date.now() - t0;
      assert(elapsed < 5000, 'scalability stress program must finish well under 5s, took ' + elapsed + 'ms');
      assertEqual(tr.partial, false, 'analysis completed without partial flag');

      // B4 cross-variable correlation must remain 100% intact!
      const b4 = `
        var x, y;
        if (cond()) { x = 1; y = location.hash; }
        else        { x = 2; y = "safe"; }
        if (x === 2) { document.body.innerHTML = y; }
      `;
      const rB4 = await taintReport.analyze(b4);
      assertEqual(rB4.flows.length, 0, 'B4 cross-variable correlation must still refute x===2 => y==="safe"');
    },
  },
  {
    name: 'M34: E2E realistic multi-file web app (taint PoC, Z3 refutation, CSP, fetch-trace, V8-valid dom-convert)',
    fn: async () => {
      const files = {
        'index.html': `<!DOCTYPE html>
<html>
<head><title>App</title></head>
<body>
  <div id="banner"></div>
  <div id="safe"></div>
  <script src="app.js"></script>
</body>
</html>`,
        'app.js': `
          require(['ui/boot'], function () {
            fetch('https://api.example.com/v1/items', { method: 'POST' });

            var params = new URLSearchParams(location.search);
            var tab = params.get('tab');
            if (tab === 'home' || tab === 'about') {
              document.getElementById('safe').innerHTML = '<b>' + tab + '</b>';
            }

            var msg = location.hash.slice(1);
            if (msg.startsWith('hi:')) {
              document.getElementById('banner').innerHTML = msg;
            }
          });
        `,
      };
      const trace = await analyze(files);
      const rep = await taintReport.analyze(files, { trace, contextUrl: 'https://app.example/index.html' });
      const csp = await cspDerive.derive(files, { trace });
      const fetches = await fetchTrace.trace(files, { trace });
      const converted = await domConvert.convertProject(files, { trace });

      // 1. Exactly 1 exploitable flow (banner innerHTML from location.hash);
      //    any flow for the allowlisted `tab === 'home' || tab === 'about'` sink
      //    must be Z3-proven infeasible across all XSS exploit attempts!
      const exploitable = rep.flows.filter(f => f.poc && f.poc.verdict === 'synthesised');
      const infeasible = rep.flows.filter(f => f.poc && f.poc.verdict === 'infeasible');
      assertEqual(exploitable.length, 1, 'exact 1 exploitable flow');
      assertEqual(exploitable.length + infeasible.length, rep.flows.length,
        'every non-exploitable flow must be proven infeasible by Z3');
      assert(exploitable[0].poc.bindings.url && exploitable[0].poc.bindings.url.indexOf('#hi:') >= 0,
        'PoC satisfies msg.startsWith("hi:") guard: ' + JSON.stringify(exploitable[0].poc.bindings));
      assert(exploitable[0].poc.exploitUrl && exploitable[0].poc.exploitUrl.indexOf('https://app.example/') === 0,
        'PoC builds full exploitUrl: ' + exploitable[0].poc.exploitUrl);

      // 2. Fetch trace & CSP connect-src capture api.example.com
      assertEqual(fetches.length, 1, 'fetch request traced inside AMD callback');
      assertEqual(fetches[0].method, 'POST', 'fetch method captured');
      assert(csp['connect-src'].indexOf('https://api.example.com') >= 0,
        'CSP connect-src includes api.example.com: ' + JSON.stringify(csp['connect-src']));

      // 3. Converted JS parses cleanly in both jsanalyze.parse and V8
      assert(converted['app.js'], 'app.js converted');
      assert(converted['app.js'].indexOf('createElement("b")') >= 0, 'safe innerHTML template converted to DOM API');
      parse(converted['app.js'], 'app.js');
      new vm.Script(converted['app.js'], { filename: 'app.js' });
    },
  },
];

module.exports = { tests };
