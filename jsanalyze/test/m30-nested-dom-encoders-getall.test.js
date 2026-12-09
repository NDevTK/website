'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const acorn = require('../vendor/acorn.js');
const { assert, assertEqual } = require('./run.js');
const { analyze } = require('../src/index.js');
const taintReport = require('../consumers/taint-report.js');
const domConvert = require('../consumers/dom-convert.js');
const Oracle = require('../consumers/poc-oracle.js');

const CTX = { contextUrl: 'https://example.com/' };

const tests = [
  {
    name: 'M30: Arbitrary-depth nested HTML templates convert safely across innerHTML, map+join, reduce, and insertAdjacentHTML (including SVG)',
    async fn() {
      const cases = [
        ['nested card innerHTML', `
          const user = JSON.parse(location.hash.slice(1));
          document.getElementById('card').innerHTML =
            '<div class="card"><h3>' + user.name + '</h3><a href="' + user.url + '" onclick="evil()">Profile</a><p>' + user.bio + '</p></div>';
        `, [/createElement\("div"\)/, /createElement\("h3"\)/, /createElement\("a"\)/, /__safeNav/, /blocked: unsafe attribute "onclick"/]],
        ['nested map+join list with link', `
          const items = JSON.parse(location.hash.slice(1));
          document.getElementById('list').innerHTML =
            '<ul>' + items.map(x => '<li class="row"><span class="tag">' + x.tag + '</span><a href="' + x.href + '">' + x.label + '</a></li>').join('') + '</ul>';
        `, [/items\.forEach/, /createElement\("li"\)/, /createElement\("span"\)/, /createElement\("a"\)/, /__safeNav/]],
        ['nested reduce table rows', `
          const rows = JSON.parse(location.hash.slice(1));
          document.getElementById('tbl').innerHTML =
            '<tbody>' + rows.reduce((acc, r) => acc + '<tr><td>' + r.id + '</td><td><b>' + r.title + '</b></td></tr>', '') + '</tbody>';
        `, [/rows\.forEach/, /createElement\("tbody"\)/, /createElement\("tr"\)/, /createElement\("td"\)/, /createElement\("b"\)/]],
        ['nested SVG inside insertAdjacentHTML', `
          const pts = JSON.parse(location.hash.slice(1));
          document.getElementById('chart').insertAdjacentHTML(
            'beforeend',
            '<svg viewBox="0 0 100 100"><g><circle cx="' + pts.x + '" cy="' + pts.y + '" r="5"></circle></g></svg>'
          );
        `, [/createElementNS\("http:\/\/www\.w3\.org\/2000\/svg", "svg"\)/, /"viewBox"/, /createElementNS\("http:\/\/www\.w3\.org\/2000\/svg", "circle"\)/]],
      ];

      for (const [label, code, patterns] of cases) {
        const out = await domConvert.convertProject({ 'app.js': code });
        const converted = out['app.js'];
        assert(converted, label + ' must produce converted output');
        assert(!/\.(innerHTML|insertAdjacentHTML)\b/.test(converted),
          label + ' must eliminate raw HTML sink: ' + converted);
        for (const re of patterns) {
          assert(re.test(converted), label + ' missing expected pattern ' + re + ' in:\n' + converted);
        }
        acorn.parse(converted, { ecmaVersion: 2022, sourceType: 'script' });
        const post = await analyze(converted, { filename: 'app.js' });
        assertEqual(post.taintFlows.length, 0, label + ' converted output must have 0 taint flows');
      }
    },
  },
  {
    name: 'M30: encodeURIComponent and encodeURI exact SMT modeling distinguishes safe double-quoted/template slots from single-quoted bypasses',
    async fn() {
      // 1. Double-quoted eval with encodeURIComponent -> provably inert (unsolvable)
      const r1 = await taintReport.analyze(
        'eval("var x = \\"" + encodeURIComponent(location.hash.slice(1)) + "\\"");',
        CTX
      );
      assertEqual(r1.flows.length, 1, 'double-quoted eval emits 1 candidate flow');
      assertEqual(r1.flows[0].poc.verdict, 'unsolvable', 'double-quoted encodeURIComponent must be proven unsolvable');

      // 2. Template-literal eval with encodeURIComponent -> provably inert (unsolvable)
      const r2 = await taintReport.analyze(
        'eval("var x = `" + encodeURIComponent(location.hash.slice(1)) + "`");',
        CTX
      );
      assertEqual(r2.flows.length, 1, 'template eval emits 1 candidate flow');
      assertEqual(r2.flows[0].poc.verdict, 'unsolvable', 'template encodeURIComponent must be proven unsolvable');

      // 3. Single-quoted eval with encodeURIComponent -> bypassable via '-alert(1)-'!
      const r3 = await taintReport.analyze(
        "eval(\"var x = '\" + encodeURIComponent(location.hash.slice(1)) + \"'\");",
        CTX
      );
      assertEqual(r3.flows.length, 1, 'single-quoted eval emits 1 flow');
      assertEqual(r3.flows[0].poc.verdict, 'synthesised', 'single-quoted encodeURIComponent must synthesize bypass PoC');
      const h3 = r3.flows[0].poc.bindings.url;
      assert(h3 && h3.startsWith('#'), 'bypass hash starts with #: ' + h3);
      const rendered3 = "var x = '" + encodeURIComponent(h3.slice(1)) + "'";
      assert(Oracle.jsCodePocExecutes(rendered3),
        'rendered single-quoted eval with real encodeURIComponent must execute alert(1): ' + rendered3);

      // 4. Single-quoted JS inside auto-firing onerror with encodeURIComponent -> bypassable!
      const r4 = await taintReport.analyze(
        'document.body.innerHTML = "<img src=x onerror=\\"go(\'" + encodeURIComponent(location.hash.slice(1)) + "\')\\">";',
        CTX
      );
      assertEqual(r4.flows.length, 1, 'single-quoted onerror encodeURIComponent must report 1 flow');
      assertEqual(r4.flows[0].poc.verdict, 'synthesised', 'single-quoted onerror encodeURIComponent must synthesize PoC');
      const h4 = r4.flows[0].poc.bindings.url;
      const rendered4 = '<img src=x onerror="go(\'' + encodeURIComponent(h4.slice(1)) + '\')">';
      assert(Oracle.htmlPocExecutes(rendered4, 'html-innerHTML'),
        'rendered onerror HTML with real encodeURIComponent must execute alert(1): ' + rendered4);

      // 5. Double-quoted JS inside auto-firing onerror with encodeURIComponent -> inert!
      const r5 = await taintReport.analyze(
        "document.body.innerHTML = '<img src=x onerror=\\'go(\"' + encodeURIComponent(location.hash.slice(1)) + '\")\\'>';",
        CTX
      );
      assertEqual(r5.flows.length, 1, 'double-quoted onerror emits 1 candidate flow');
      assertEqual(r5.flows[0].poc.verdict, 'unsolvable', 'double-quoted onerror encodeURIComponent must be unsolvable');

      // 6. encodeURI into location.href -> #javascript:alert(1) with valid hash prefix!
      const r6 = await taintReport.analyze(
        'location.href = encodeURI(location.hash.slice(1));',
        CTX
      );
      assertEqual(r6.flows.length, 1, 'encodeURI -> location.href emits 1 flow');
      assertEqual(r6.flows[0].poc.verdict, 'synthesised', 'encodeURI -> location.href synthesizes PoC');
      assertEqual(r6.flows[0].poc.bindings.url, '#javascript:alert(1)', 'encodeURI PoC preserves # prefix');
      assertEqual(r6.flows[0].poc.exploitUrl, 'https://example.com/#javascript:alert(1)', 'exploitUrl populated');

      // 7. Safe encodeURIComponent in <a href="/q=..."> and concrete folding -> 0 flows
      const r7 = await analyze(`
        const h = location.hash.slice(1);
        document.body.innerHTML = '<a href="/q=' + encodeURIComponent(h) + '">Go</a>';
        location.href = encodeURIComponent(h);
        if (encodeURIComponent("a b") !== "a%20b" || encodeURI("https://a.test/x y") !== "https://a.test/x%20y") {
          document.body.innerHTML = h;
        }
      `, { filename: 'safe-enc.js' });
      assertEqual(r7.taintFlows.length, 0, 'safe encodeURIComponent uses and concrete folding must yield 0 flows');
    },
  },
  {
    name: 'M30: URLSearchParams.getAll(name) targets exact query param, concrete URLSearchParams.toString/has and String.padStart/padEnd/repeat fold cleanly',
    async fn() {
      const r1 = await taintReport.analyze(`
        const p = new URLSearchParams(location.search);
        document.body.innerHTML = p.getAll('q')[0];
      `, CTX);
      assertEqual(r1.flows.length, 1, 'getAll("q")[0] emits 1 flow');
      assertEqual(r1.flows[0].poc.verdict, 'synthesised', 'getAll("q")[0] synthesizes PoC');
      assert(r1.flows[0].poc.bindings['url:q'] && r1.flows[0].poc.bindings['url:q'].includes('alert(1)'),
        'binding targets url:q: ' + JSON.stringify(r1.flows[0].poc.bindings));
      assert(r1.flows[0].poc.exploitUrl && r1.flows[0].poc.exploitUrl.includes('?q='),
        'exploitUrl targets ?q=: ' + r1.flows[0].poc.exploitUrl);

      const rConcrete = await analyze(`
        const p = new URLSearchParams('a=1&b=2');
        if (p.toString() !== 'a=1&b=2' || !p.has('a') || p.has('z') || p.getAll('z').length !== 0) {
          document.body.innerHTML = location.hash;
        }
        if ('7'.padStart(3, '0') !== '007' || 'x'.padEnd(3, '.') !== 'x..' || 'ab'.repeat(3) !== 'ababab') {
          document.body.innerHTML = location.hash;
        }
      `, { filename: 'concrete-sp.js' });
      assertEqual(rConcrete.taintFlows.length, 0, 'concrete URLSearchParams and String pad/repeat must prune dead branch');
    },
  },
  {
    name: 'M30: document.referrer PoC synthesizes https:// referrer URL and cites synthesized value in reproducer',
    async fn() {
      const r = await taintReport.analyze(`
        if (document.referrer.includes('trusted.example')) {
          document.body.innerHTML = document.referrer;
        }
      `, CTX);
      assertEqual(r.flows.length, 1, 'document.referrer flow reported');
      assertEqual(r.flows[0].poc.verdict, 'synthesised', 'document.referrer PoC synthesised');
      const refVal = r.flows[0].poc.bindings.referrer;
      assert(typeof refVal === 'string' && refVal.startsWith('https://') && refVal.includes('trusted.example'),
        'referrer witness should start with https:// and include trusted.example: ' + refVal);
      assert(r.flows[0].poc.reproducer && r.flows[0].poc.reproducer.includes('Referrer-Policy: unsafe-url') &&
        r.flows[0].poc.reproducer.includes('trusted.example'),
        'reproducer should cite synthesized referrer value and Referrer-Policy guidance');
    },
  },
  {
    name: 'M30: browser-bundle + jsanalyze-bridge E2E on nested-dom-encoders demo preset and Copy Exploit URL UI wiring',
    async fn() {
      const rootDir = path.resolve(__dirname, '../..');
      const bundleSrc = fs.readFileSync(path.join(rootDir, 'jsanalyze/browser-bundle.js'), 'utf8');
      const bridgeSrc = fs.readFileSync(path.join(rootDir, 'analyzer/jsanalyze-bridge.js'), 'utf8');
      const monacoSrc = fs.readFileSync(path.join(rootDir, 'analyzer/monaco-init.js'), 'utf8');
      const htmlSrc = fs.readFileSync(path.join(rootDir, 'analyzer/index.html'), 'utf8');
      const z3Node = require('../vendor/z3-solver/node.js');

      assert(htmlSrc.includes('value="nested-dom-encoders"'), 'index.html lists nested-dom-encoders preset');
      assert(monacoSrc.includes('Copy Exploit URL'), 'monaco-init.js renders Copy Exploit URL button');
      assert(bridgeSrc.includes('exploitUrl:'), 'jsanalyze-bridge.js forwards exploitUrl');

      const startMarker = 'var DEMO_PRESETS = {';
      const endMarker = '\n    var editor =';
      const sIdx = monacoSrc.indexOf(startMarker);
      const eIdx = monacoSrc.indexOf(endMarker, sIdx);
      const presetsObj = vm.runInNewContext(
        '(function(){ var defaultInput = ""; ' + monacoSrc.slice(sIdx, eIdx) + ' return DEMO_PRESETS; })()'
      );
      const preset = presetsObj['nested-dom-encoders'];
      assert(preset && preset.files && preset.files['app.js'], 'nested-dom-encoders preset exists');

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
      // 4 findings: single-quoted eval (synthesised), double-quoted eval (unsolvable),
      // encodeURI location.href (synthesised), URLSearchParams.getAll('tag')[0] (synthesised).
      // Safe <a href="/search?q=..."> yields 0 findings!
      assertEqual(res.taint.findings.length, 4,
        'nested-dom-encoders preset should find 4 flows, got ' + res.taint.findings.length);
      const synthesised = res.taint.findings.filter(f => f.poc && f.poc.verdict === 'synthesised');
      const unsolvable = res.taint.findings.filter(f => f.poc && f.poc.verdict === 'unsolvable');
      assertEqual(synthesised.length, 3, '3 flows should have synthesised PoCs');
      assertEqual(unsolvable.length, 1, '1 flow (double-quoted encodeURIComponent eval) should be unsolvable');
      for (const f of synthesised) {
        assert(typeof f.poc.exploitUrl === 'string' && f.poc.exploitUrl.startsWith('https://example.com/'),
          'every synthesised URL-delivered finding exposes exploitUrl: ' + JSON.stringify(f.poc));
      }
      const converted = res.convertedFiles && res.convertedFiles['app.js'];
      assert(converted &&
        converted.includes('createElement("div")') &&
        converted.includes('createElement("h3")') &&
        converted.includes('items.forEach(') &&
        converted.includes('__safeNav'),
        'nested card & nested map+join list both converted to safe DOM API');
      acorn.parse(converted, { ecmaVersion: 2022, sourceType: 'script' });
    },
  },
];

module.exports = { tests };
