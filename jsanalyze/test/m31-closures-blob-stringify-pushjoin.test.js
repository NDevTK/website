'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const acorn = require('../vendor/acorn.js');
const { assert, assertEqual } = require('./run.js');
const { analyze } = require('../src/index.js');
const taintReport = require('../consumers/taint-report.js');
const domConvert = require('../consumers/dom-convert.js');
const cspDerive = require('../consumers/csp-derive.js');
const Oracle = require('../consumers/poc-oracle.js');

const CTX = { contextUrl: 'https://example.com/' };

const tests = [
  {
    name: 'M31: Selective ClosureCell boxing tracks outer mutations across functions, escaped closures, ES modules, and bare-let cross-handler state machines',
    async fn() {
      // 1. Direct nested function mutating outer let
      const r1 = await taintReport.analyze(`
        let buf = '';
        function append(x) { buf += x; }
        append(location.hash.slice(1));
        document.body.innerHTML = buf;
      `, CTX);
      assertEqual(r1.flows.length, 1, 'direct closure mutation emits 1 flow');
      assertEqual(r1.flows[0].poc.verdict, 'synthesised', 'direct closure mutation synthesizes PoC');
      assertEqual(r1.flows[0].poc.bindings.url, '#<img src=x onerror=alert(1)>');

      // 2. Escaped sibling closures sharing a mutable cell
      const r2 = await taintReport.analyze(`
        function makeBox() {
          let val = '';
          return {
            set(v) { val = v; },
            get() { return val; },
          };
        }
        const box = makeBox();
        box.set(location.hash.slice(1));
        document.body.innerHTML = box.get();
      `, CTX);
      assertEqual(r2.flows.length, 1, 'escaped sibling closures emit 1 flow');
      assertEqual(r2.flows[0].poc.verdict, 'synthesised');
      assertEqual(r2.flows[0].poc.bindings.url, '#<img src=x onerror=alert(1)>');

      // 3. Bare `let` cross-handler postMessage state machine synthesizes prerequisite + payload
      const r3 = await taintReport.analyze(`
        (function () {
          let active = false;
          window.addEventListener('message', (a) => {
            if (a.data === 'flip') active = true;
          });
          window.addEventListener('message', (b) => {
            if (active && b.data.code) eval(b.data.code);
          });
        })();
      `, CTX);
      assertEqual(r3.flows.length, 1, 'bare let cross-handler state machine emits 1 flow');
      assertEqual(r3.flows[0].poc.verdict, 'synthesised');
      assertEqual(r3.flows[0].poc.prerequisites.length, 1, 'synthesizes 1 prerequisite');
      assertEqual(r3.flows[0].poc.prerequisites[0].value, 'flip');
      assertEqual(r3.flows[0].poc.bindings.postMessage.code, 'alert(1)');

      // 4. Counter ++ & safe overwrite prune dead branches / clear taint
      const r4 = await analyze(`
        let n = 0;
        function inc() { n++; }
        inc();
        inc();
        if (n !== 2) document.body.innerHTML = location.hash;

        let h = location.hash.slice(1);
        function clear() { h = 'safe'; }
        clear();
        document.body.innerHTML = h;
      `, { filename: 'safe-box.js' });
      assertEqual(r4.taintFlows.length, 0, 'exact boxed counter and safe overwrite yield 0 flows');

      // 5. ES module live binding mutation across files
      const r5 = await taintReport.analyze({
        'store.js': 'export let out = ""; export function add(s) { out += s; }',
        'app.js': 'import { out, add } from "./store.js"; add(location.hash.slice(1)); document.body.innerHTML = out;',
      }, CTX);
      assertEqual(r5.flows.length, 1, 'ES module live binding mutation emits 1 flow');
      assertEqual(r5.flows[0].poc.verdict, 'synthesised');
      assertEqual(r5.flows[0].poc.bindings.url, '#<img src=x onerror=alert(1)>');
    },
  },
  {
    name: 'M31: Opaque/JSON array iteration (forEach/map/reduce/flatMap), synchronous URLSearchParams.forEach, and replace(pat, cb) soundness',
    async fn() {
      // 1. JSON.parse(h).forEach mutating outer let -> real JSON array PoC!
      const r1 = await taintReport.analyze(`
        const items = JSON.parse(location.hash.slice(1));
        let h = '<ul>';
        items.forEach((x) => { h += '<li>' + x.name + '</li>'; });
        h += '</ul>';
        document.body.innerHTML = h;
      `, CTX);
      assertEqual(r1.flows.length, 1, 'JSON.parse.forEach outer mutation emits 1 flow');
      assertEqual(r1.flows[0].poc.verdict, 'synthesised');
      const parsed1 = JSON.parse(r1.flows[0].poc.bindings.url.slice(1));
      assert(Array.isArray(parsed1) && parsed1[0] && parsed1[0].name.includes('alert(1)'),
        'JSON.parse.forEach synthesizes valid JSON array PoC: ' + r1.flows[0].poc.bindings.url);

      // 2. JSON.parse(h).map(...).join('') -> real JSON array PoC!
      const r2 = await taintReport.analyze(`
        const items = JSON.parse(location.hash.slice(1));
        document.body.innerHTML = items.map(x => '<li>' + x.title + '</li>').join('');
      `, CTX);
      assertEqual(r2.flows.length, 1);
      assertEqual(r2.flows[0].poc.verdict, 'synthesised');
      const parsed2 = JSON.parse(r2.flows[0].poc.bindings.url.slice(1));
      assert(Array.isArray(parsed2) && parsed2[0] && parsed2[0].title.includes('alert(1)'),
        'JSON.parse.map.join synthesizes valid JSON array PoC: ' + r2.flows[0].poc.bindings.url);

      // 3. JSON.parse(h).map(x => Number(x.id)).join(',') -> sanitized (0 flows!)
      const r3 = await analyze(`
        const items = JSON.parse(location.hash.slice(1));
        document.body.innerHTML = items.map(x => Number(x.id)).join(',');
      `, { filename: 'map-safe.js' });
      assertEqual(r3.taintFlows.length, 0, 'JSON.parse.map returning Number() yields 0 flows');

      // 4. Synchronous URLSearchParams.forEach mutating outer let
      const r4 = await taintReport.analyze(`
        const p = new URLSearchParams(location.search);
        let acc = '';
        p.forEach((v) => { acc += v; });
        document.body.innerHTML = acc;
      `, CTX);
      assertEqual(r4.flows.length, 1, 'URLSearchParams.forEach outer mutation emits 1 flow');

      // 5. String.prototype.replace(pat, callback) returning tainted value & Array.prototype.flatMap
      const r5 = await taintReport.analyze(`
        const s = 'safe'.replace(/safe/g, () => location.hash.slice(1));
        const xs = [s].flatMap((v) => [v]);
        document.body.innerHTML = xs[0];
      `, CTX);
      assertEqual(r5.flows.length, 1, 'replace(pat, cb) returning tainted + flatMap emits 1 flow');
    },
  },
  {
    name: 'M31: Blob/File/URL.createObjectURL MIME soundness, blob: prefix axioms, Blob.text/slice, and CSP blob: derivation',
    async fn() {
      // 1. text/plain Blob -> a.href (safe download: 0 flows) vs script.src (executes JS: 1 flow!)
      const rSafeDl = await analyze(`
        const h = location.hash.slice(1);
        document.createElement('a').href = URL.createObjectURL(new Blob([h], { type: 'text/plain' }));
        document.createElement('iframe').src = URL.createObjectURL(new Blob([h], { type: 'application/json' }));
        document.createElement('script').src = URL.createObjectURL(new Blob([h], { type: 'image/png' }));
        document.createElement('script').src = URL.createObjectURL(new Blob([h], { type: 'text/csv' }));
      `, { filename: 'blob-safe.js' });
      assertEqual(rSafeDl.taintFlows.length, 0, 'inert Blob downloads and Fetch-blocked script MIMEs yield 0 flows');

      const rPlainScript = await taintReport.analyze(`
        const b = new Blob([location.hash.slice(1)], { type: 'text/plain' });
        const s = document.createElement('script');
        s.src = URL.createObjectURL(b);
      `, CTX);
      assertEqual(rPlainScript.flows.length, 1, 'text/plain Blob -> script.src MUST report 1 flow');
      assertEqual(rPlainScript.flows[0].poc.verdict, 'synthesised');
      assertEqual(rPlainScript.flows[0].poc.bindings.url, '#alert(1)');

      // 2. image/svg+xml Blob -> iframe.src synthesizes valid XML SVG payload
      const rSvg = await taintReport.analyze(`
        const f = document.createElement('iframe');
        f.src = URL.createObjectURL(new Blob([location.hash.slice(1)], { type: 'image/svg+xml' }));
      `, CTX);
      assertEqual(rSvg.flows.length, 1);
      assertEqual(rSvg.flows[0].poc.verdict, 'synthesised');
      assert(rSvg.flows[0].poc.bindings.url.includes('http://www.w3.org/2000/svg') &&
        rSvg.flows[0].poc.bindings.url.includes('onload="alert(1)"'),
        'SVG Blob PoC should be valid XML SVG: ' + rSvg.flows[0].poc.bindings.url);

      // 3. blob: URL prefix axioms: startsWith('blob:') preserves clean content formula; startsWith('https:') is pruned
      const rPref = await taintReport.analyze(`
        const u = URL.createObjectURL(new Blob([location.hash.slice(1)], { type: 'text/html' }));
        if (u.startsWith('https:')) location.href = u;
        if (u.startsWith('blob:')) document.createElement('iframe').src = u;
      `, CTX);
      assertEqual(rPref.flows.length, 1, 'https: branch pruned, blob: branch survives');
      assertEqual(rPref.flows[0].poc.verdict, 'synthesised');
      assertEqual(rPref.flows[0].poc.bindings.url, '#<script>alert(1)</script>',
        'startsWith("blob:") must NOT pollute Blob content formula');

      // 4. Blob.text() preserves url source on tainted Blob and yields 0 flows on static Blob; Blob.slice preserves MIME/content
      const rTextSlice = await taintReport.analyze(`
        async function run() {
          const safe = new Blob(['static text'], { type: 'text/plain' });
          document.body.innerHTML = await safe.text();
          const evil = new Blob([location.hash.slice(1)], { type: 'text/html' });
          document.getElementById('a').innerHTML = await evil.text();
          document.createElement('iframe').src = URL.createObjectURL(evil.slice(0, 100));
        }
        run();
      `, CTX);
      assertEqual(rTextSlice.flows.length, 2, 'only tainted Blob.text() and Blob.slice() emit flows');
      assertEqual(rTextSlice.flows[0].poc.bindings.url, '#<img src=x onerror=alert(1)>');
      assertEqual(rTextSlice.flows[1].poc.bindings.url, '#<script>alert(1)</script>');

      // 5. CSP derivation emits `blob:` instead of `*` for URL.createObjectURL
      const policy = await cspDerive.derive(`
        const s = document.createElement('script');
        s.src = URL.createObjectURL(new Blob(['console.log(1)'], { type: 'text/javascript' }));
      `);
      assert(policy['script-src'].includes('blob:') && !policy['script-src'].includes('*'),
        'CSP script-src should include blob: without wildcard *: ' + JSON.stringify(policy['script-src']));
    },
  },
  {
    name: 'M31: JSON.stringify exact SMT, split().join() escaper precision, and object rest + spread __restOmit__ soundness',
    async fn() {
      // 1. JSON.stringify into double-quoted eval -> unsolvable; into single-quoted eval -> bypass; into <script> -> </script> breakout!
      const rEvalSafe = await taintReport.analyze(
        'eval("var x = " + JSON.stringify(location.hash.slice(1)));',
        CTX
      );
      assertEqual(rEvalSafe.flows.length, 1);
      assertEqual(rEvalSafe.flows[0].poc.verdict, 'unsolvable', 'JSON.stringify in double-quoted eval is provably unsolvable');

      const rEvalSq = await taintReport.analyze(
        "eval(\"var x = '\" + JSON.stringify(location.hash.slice(1)) + \"'\");",
        CTX
      );
      assertEqual(rEvalSq.flows.length, 1);
      assertEqual(rEvalSq.flows[0].poc.verdict, 'synthesised', 'JSON.stringify inside single-quoted eval is bypassable');
      const renderedSq = "var x = '" + JSON.stringify(rEvalSq.flows[0].poc.bindings.url.slice(1)) + "'";
      assert(Oracle.jsCodePocExecutes(renderedSq), 'rendered single-quoted JSON.stringify eval executes alert(1): ' + renderedSq);

      const rScriptTag = await taintReport.analyze(
        'document.write("<script>var u = " + JSON.stringify(location.hash.slice(1)) + ";</script>");',
        CTX
      );
      assertEqual(rScriptTag.flows.length, 1);
      assertEqual(rScriptTag.flows[0].poc.verdict, 'synthesised');
      const renderedHtml = '<script>var u = ' + JSON.stringify(rScriptTag.flows[0].poc.bindings.url.slice(1)) + ';</script>';
      assert(Oracle.htmlPocExecutes(renderedHtml, 'html-document-write'),
        'rendered <script> JSON.stringify PoC must execute via </script> breakout: ' + renderedHtml);

      // 2. split("<").join("&lt;").split(">").join("&gt;") inert in HTML body, bypassable in double-quoted attr
      const rSplitBody = await taintReport.analyze(`
        const esc = location.hash.slice(1).split('<').join('&lt;').split('>').join('&gt;');
        document.body.innerHTML = '<div>' + esc + '</div>';
      `, CTX);
      assertEqual(rSplitBody.flows.length, 1);
      assertEqual(rSplitBody.flows[0].poc.verdict, 'unsolvable', 'split/join < > escaper in HTML body is unsolvable');

      const rSplitAttr = await taintReport.analyze(`
        const esc = location.hash.slice(1).split('<').join('&lt;').split('>').join('&gt;');
        document.body.innerHTML = '<img title="' + esc + '">';
      `, CTX);
      assertEqual(rSplitAttr.flows.length, 1);
      assertEqual(rSplitAttr.flows[0].poc.verdict, 'synthesised', 'split/join < > escaper in attribute is bypassable via "');

      // 3. Object rest destructuring + spread preserves __restOmit__ while keeping remaining JSON keys
      const rRest = await taintReport.analyze(`
        const { safe, ...rest } = JSON.parse(location.hash.slice(1));
        const copy = { ...rest };
        document.getElementById('a').innerHTML = copy.safe;
        document.getElementById('b').innerHTML = copy.bio;
      `, CTX);
      assertEqual(rRest.flows.length, 1, 'omitted key safe yields 0 flows; remaining key bio yields 1 flow');
      assertEqual(rRest.flows[0].poc.verdict, 'synthesised');
      const pRest = JSON.parse(rRest.flows[0].poc.bindings.url.slice(1));
      assert(typeof pRest.bio === 'string' && pRest.bio.includes('alert(1)'), 'bio PoC synthesized');
    },
  },
  {
    name: 'M31: Array push + join("") and .forEach HTML accumulators convert safely without wiping dynamic lists',
    async fn() {
      const cases = [
        ['array-push with outer push + branch-in-loop + __safeNav', `
          const items = JSON.parse(location.hash.slice(1));
          const out = [];
          out.push('<ul class="feed">');
          for (const x of items) {
            if (x.href) {
              out.push('<li><a href="' + x.href + '">' + x.title + '</a></li>');
            } else {
              out.push('<li><span>' + x.title + '</span></li>');
            }
          }
          out.push('</ul>');
          document.getElementById('list').innerHTML = out.join('');
        `, [/createElement\("ul"\)/, /for \(const x of items\)/, /__safeNav/, /createElement\("span"\)/]],
        ['array-push with concat outer tbody', `
          const items = JSON.parse(location.hash.slice(1));
          const out = [];
          for (let i = 0; i < items.length; i++) {
            out.push('<tr><td>' + items[i].id + '</td></tr>');
          }
          document.getElementById('tbl').innerHTML = '<tbody>' + out.join('') + '</tbody>';
        `, [/createElement\("tbody"\)/, /createElement\("tr"\)/, /createElement\("td"\)/]],
        ['forEach accumulator with outer wrapper + nested card + blocked onclick', `
          const items = JSON.parse(location.hash.slice(1));
          let h = '<ul class="cards">';
          items.forEach((x) => {
            h += '<li><b>' + x.name + '</b><a href="' + x.url + '" onclick="evil()">Go</a></li>';
          });
          h += '</ul>';
          document.getElementById('list').innerHTML = h;
        `, [/items\.forEach/, /createElement\("ul"\)/, /createElement\("b"\)/, /__safeNav/, /blocked: unsafe attribute "onclick"/]],
      ];

      for (const [label, code, patterns] of cases) {
        const out = await domConvert.convertProject({ 'app.js': code });
        const converted = out['app.js'];
        assert(converted, label + ' must produce converted output');
        assert(!/\.innerHTML\b/.test(converted), label + ' must eliminate innerHTML: ' + converted);
        for (const re of patterns) {
          assert(re.test(converted), label + ' missing ' + re + ' in:\n' + converted);
        }
        acorn.parse(converted, { ecmaVersion: 2022, sourceType: 'script' });
        const post = await analyze(converted, { filename: 'app.js' });
        assertEqual(post.taintFlows.length, 0, label + ' converted output must have 0 taint flows');
      }

      // Regression guard for B4 multi-variant innerHtmlAssignments merge:
      // an unrecognized loop push pattern MUST NOT collapse to empty `replaceChildren()`.
      const unrec = `
        const items = JSON.parse(location.hash.slice(1));
        const out = [];
        for (const x of items) { out.push(x.rawHtml); }
        document.getElementById('raw').innerHTML = out.join('');
      `;
      const outUnrec = await domConvert.convertProject({ 'app.js': unrec });
      assert(!outUnrec['app.js'] || !outUnrec['app.js'].includes('replaceChildren()'),
        'unrecognized dynamic out.join("") must NEVER be wiped to empty replaceChildren()');
    },
  },
  {
    name: 'M31: browser-bundle + jsanalyze-bridge E2E on blob-closures-stringify demo preset and Copy <meta> Tag UI wiring',
    async fn() {
      const rootDir = path.resolve(__dirname, '../..');
      const bundleSrc = fs.readFileSync(path.join(rootDir, 'jsanalyze/browser-bundle.js'), 'utf8');
      const bridgeSrc = fs.readFileSync(path.join(rootDir, 'analyzer/jsanalyze-bridge.js'), 'utf8');
      const monacoSrc = fs.readFileSync(path.join(rootDir, 'analyzer/monaco-init.js'), 'utf8');
      const htmlSrc = fs.readFileSync(path.join(rootDir, 'analyzer/index.html'), 'utf8');
      const z3Node = require('../vendor/z3-solver/node.js');

      assert(htmlSrc.includes('value="blob-closures-stringify"'), 'index.html lists blob-closures-stringify preset');
      assert(monacoSrc.includes('Copy <meta> Tag'), 'monaco-init.js renders Copy <meta> Tag button');
      assert(monacoSrc.includes('require-trusted-types-for'), 'monaco-init.js displays require-trusted-types-for directive');

      const startMarker = 'var DEMO_PRESETS = {';
      const endMarker = '\n    var editor =';
      const sIdx = monacoSrc.indexOf(startMarker);
      const eIdx = monacoSrc.indexOf(endMarker, sIdx);
      const presetsObj = vm.runInNewContext(
        '(function(){ var defaultInput = ""; ' + monacoSrc.slice(sIdx, eIdx) + ' return DEMO_PRESETS; })()'
      );
      const preset = presetsObj['blob-closures-stringify'];
      assert(preset && preset.files && preset.files['app.js'], 'blob-closures-stringify preset exists');

      const sandbox = {
        console,
        setTimeout, clearTimeout,
        URL, URLSearchParams, TextEncoder, TextDecoder,
        Uint8Array, ArrayBuffer, Int32Array, DataView,
        Promise, Map, Set, WeakMap, WeakSet, Symbol, Proxy, Reflect,
        Math, Date, RegExp, JSON, Object, Array, String, Number, Boolean, Error, TypeError, RangeError, SyntaxError,
        parseInt, parseFloat, isNaN, isFinite, encodeURI, decodeURI, encodeURIComponent, decodeURIComponent,
        btoa: (s) => Buffer.from(String(s), 'binary').toString('base64'),
        atob: (s) => Buffer.from(String(s), 'base64').toString('binary'),
        acorn,
        __htmldomZ3Init: () => z3Node.init(),
      };
      sandbox.globalThis = sandbox;
      sandbox.window = sandbox;
      sandbox.self = sandbox;
      vm.createContext(sandbox);
      vm.runInContext(bundleSrc, sandbox, { filename: 'browser-bundle.js' });
      vm.runInContext(bridgeSrc, sandbox, { filename: 'jsanalyze-bridge.js' });

      const res = await sandbox.__runAllConsumers(preset.files, {
        contextUrl: 'https://example.com/',
        mode: 'precise',
      });
      assertEqual(res.partial, false, 'preset completes without partial warnings');
      // 6 findings: script.src text/plain Blob (synthesised), iframe.src SVG Blob (synthesised),
      // bare-let armed cross-handler eval (synthesised with prereq), eval(JSON.stringify) (unsolvable),
      // document.write <script> JSON.stringify (synthesised), split/join HTML body (unsolvable).
      // Safe text/plain Blob -> a.href yields 0 findings!
      assertEqual(res.taint.findings.length, 6,
        'blob-closures-stringify preset should report 6 flows, got ' + res.taint.findings.length);
      const synthesised = res.taint.findings.filter(f => f.poc && f.poc.verdict === 'synthesised');
      const unsolvable = res.taint.findings.filter(f => f.poc && f.poc.verdict === 'unsolvable');
      assertEqual(synthesised.length, 4, '4 flows should have synthesised PoCs');
      assertEqual(unsolvable.length, 2, '2 flows (eval JSON.stringify + split/join body) should be unsolvable');
      assert(res.csp && Array.isArray(res.csp['script-src']) && res.csp['script-src'].includes('blob:'),
        'CSP script-src derives blob: from URL.createObjectURL: ' + JSON.stringify(res.csp && res.csp['script-src']));
      const converted = res.convertedFiles && res.convertedFiles['app.js'];
      assert(converted &&
        converted.includes('__safeNav') &&
        converted.includes('createElement("section")') &&
        converted.includes('cards.forEach(') &&
        converted.includes('for (const it of items)'),
        'both array-push+join and forEach accumulators converted safely');
      acorn.parse(converted, { ecmaVersion: 2022, sourceType: 'script' });
    },
  },
];

module.exports = { tests };
