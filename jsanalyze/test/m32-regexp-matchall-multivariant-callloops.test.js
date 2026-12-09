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
const fetchTrace = require('../consumers/fetch-trace.js');

const CTX = { contextUrl: 'https://example.com/' };

const tests = [
  {
    name: 'M32: Multi-variant B4 trace.calls and trace.domMutations joining preserves all branched CSP origins and fetch endpoints',
    async fn() {
      // 1. Branched fetch() URLs -> CSP connect-src includes BOTH origins; fetch-trace exposes both via OneOf
      const codeFetch = `
        let url = 'https://api-a.example/v1/items?page=1';
        if (location.hash === '#b') url = 'https://api-b.example/v2/items?cursor=9';
        fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ user: 'alice', tags: ['x', 'y'] }),
        });
      `;
      const policyFetch = await cspDerive.derive(codeFetch);
      assert(policyFetch['connect-src'].includes('https://api-a.example'),
        'connect-src must include branch A origin: ' + JSON.stringify(policyFetch['connect-src']));
      assert(policyFetch['connect-src'].includes('https://api-b.example'),
        'connect-src must include branch B origin: ' + JSON.stringify(policyFetch['connect-src']));

      const sites = await fetchTrace.trace(codeFetch);
      assertEqual(sites.length, 1, 'merged single fetch call site');
      assert(sites[0].urlPattern &&
        sites[0].urlPattern.includes('https://api-a.example/v1/items?page=1') &&
        sites[0].urlPattern.includes('https://api-b.example/v2/items?cursor=9'),
        'fetch-trace urlPattern retains both branched URLs: ' + sites[0].urlPattern);
      assertEqual(sites[0].body, '{"user":"alice","tags":["x","y"]}',
        'concrete JSON.stringify object/array body folded cleanly for fetch-trace / Copy cURL');
      assert(sites[0].queryKeys.includes('page') && sites[0].queryKeys.includes('cursor'),
        'queryKeys collected from both branched URLs: ' + JSON.stringify(sites[0].queryKeys));

      // 2. Branched DOM script.src assignment -> CSP script-src includes BOTH origins
      const codeDom = `
        let src = 'https://cdn1.example/a.js';
        if (location.search === '?v=2') src = 'https://cdn2.example/b.js';
        const s = document.createElement('script');
        s.src = src;
      `;
      const policyDom = await cspDerive.derive(codeDom);
      assert(policyDom['script-src'].includes('https://cdn1.example') &&
        policyDom['script-src'].includes('https://cdn2.example'),
        'script-src must include BOTH branched script origins: ' + JSON.stringify(policyDom['script-src']));
    },
  },
  {
    name: 'M32: Dynamic new RegExp(pattern, flags) / RegExp(...) supports anchored sanitizers, protocol guards, capture-group PoCs, and escapers',
    async fn() {
      // 1. Anchored safe allowlist via `new RegExp` & bare `RegExp` -> 0 flows
      const rSafe = await analyze(`
        const h = location.hash.slice(1);
        if (new RegExp('^[a-z0-9_-]+$', 'i').test(h)) document.body.innerHTML = h;
        if (RegExp('^\\\\d+$').test(h)) eval(h);
        const esc = h.replace(new RegExp('[<>"\\x27]', 'g'), '');
        document.body.innerHTML = '<div>' + esc + '</div>';
      `, { filename: 'dyn-re-safe.js' });
      assertEqual(rSafe.taintFlows.length, 0, 'dynamic new RegExp anchored guards and char-class escaper yield 0 flows');

      // 2. Anchored protocol guard via `new RegExp('^https?://', 'i')` proves javascript: infeasible
      const rProto = await taintReport.analyze(`
        const u = location.hash.slice(1);
        if (new RegExp('^https?://', 'i').test(u)) location.href = u;
      `, CTX);
      assertEqual(rProto.flows.length, 1);
      assertEqual(rProto.flows[0].poc.verdict, 'infeasible', 'new RegExp("^https?://", "i") proves javascript: infeasible');

      // 3. Dynamic capture group via `new RegExp('user=([^&]+)').exec(h)` -> exact PoC
      const rCap = await taintReport.analyze(`
        const m = new RegExp('user=([^&]+)').exec(location.hash.slice(1));
        if (m) document.body.innerHTML = m[1];
      `, CTX);
      assertEqual(rCap.flows.length, 1);
      assertEqual(rCap.flows[0].poc.verdict, 'synthesised');
      assert(rCap.flows[0].poc.bindings.url &&
        rCap.flows[0].poc.bindings.url.startsWith('#user=') &&
        rCap.flows[0].poc.bindings.url.includes('alert(1)'),
        'new RegExp capture PoC starts with #user=: ' + rCap.flows[0].poc.bindings.url);
    },
  },
  {
    name: 'M32: String.prototype.matchAll models concrete folding, symbolic capture PoCs, named groups, and safe digit/word classes',
    async fn() {
      // 1. Symbolic matchAll capture group -> exact `#v=<img ...>` PoC
      const r1 = await taintReport.analyze(`
        for (const m of location.hash.slice(1).matchAll(/v=([^&]+)/g)) {
          document.body.innerHTML = m[1];
        }
      `, CTX);
      assertEqual(r1.flows.length, 1);
      assertEqual(r1.flows[0].poc.verdict, 'synthesised');
      assert(r1.flows[0].poc.bindings.url &&
        r1.flows[0].poc.bindings.url.startsWith('#v=') &&
        r1.flows[0].poc.bindings.url.includes('alert(1)'),
        'matchAll capture PoC starts with #v=: ' + r1.flows[0].poc.bindings.url);

      // 2. Named capture group + safe digit class + concrete folding
      const rSafe = await analyze(`
        for (const m of location.hash.slice(1).matchAll(/id=(\\d+)/g)) {
          document.body.innerHTML = m[1];
        }
        const pairs = Array.from('a=1&b=2'.matchAll(/([a-z])=(\\d)/g));
        if (pairs.length !== 2 || pairs[1][1] !== 'b' || pairs[1][2] !== '2') {
          document.body.innerHTML = location.hash;
        }
      `, { filename: 'matchall-safe.js' });
      assertEqual(rSafe.taintFlows.length, 0, 'matchAll safe \\d+ class and concrete folding yield 0 flows');
    },
  },
  {
    name: 'M32: Relative-path new URL("/items/" + x, safeBase) is scheme-safe while arbitrary/protocol-relative inputs stay flagged',
    async fn() {
      const rSafe = await analyze(`
        const h = location.hash.slice(1);
        const u1 = new URL('/items/' + h, location.origin);
        location.href = u1.href;
        const u2 = new URL('?q=' + h, 'https://example.com/search');
        document.createElement('a').href = u2.href;
        const u3 = new URL('https://example.com/p/' + h);
        window.open(u3.href);
      `, { filename: 'rel-url-safe.js' });
      assertEqual(rSafe.taintFlows.length, 0, 'safe relative-path and https-prefix new URL() yield 0 flows');

      // Direct untrusted input or bare leading `/` (can become `//evil`) stays flagged!
      const rUnsafe = await taintReport.analyze(`
        const h = location.hash.slice(1);
        location.href = new URL(h, location.origin).href;
      `, CTX);
      assertEqual(rUnsafe.flows.length, 1, 'unconstrained new URL(h, location.origin).href must still flag');
      assertEqual(rUnsafe.flows[0].poc.verdict, 'synthesised');
    },
  },
  {
    name: 'M32: Call-sink loop, array-push+join, and forEach accumulators convert safely across insertAdjacentHTML, setHTMLUnsafe, and document.write',
    async fn() {
      const cases = [
        ['insertAdjacentHTML loop accumulator', `
          const items = JSON.parse(location.hash.slice(1));
          let h = '<ul class="rows">';
          for (const x of items) {
            h += '<li><a href="' + x.url + '">' + x.name + '</a></li>';
          }
          h += '</ul>';
          document.getElementById('list').insertAdjacentHTML('beforeend', h);
        `, [/createDocumentFragment\(\)/, /createElement\("ul"\)/, /for \(const x of items\)/, /__safeNav/, /appendChild\(__f\)/]],
        ['document.write loop accumulator', `
          const items = JSON.parse(location.hash.slice(1));
          let h = '<ul>';
          for (const x of items) {
            h += '<li>' + x.name + '</li>';
          }
          h += '</ul>';
          document.write(h);
        `, [/createDocumentFragment\(\)/, /createElement\("ul"\)/, /for \(const x of items\)/, /document\.body\.appendChild\(__f\)/]],
        ['setHTMLUnsafe array-push+join accumulator', `
          const items = JSON.parse(location.hash.slice(1));
          const out = [];
          for (const x of items) {
            out.push('<p>' + x.text + '</p>');
          }
          document.getElementById('host').setHTMLUnsafe(out.join(''));
        `, [/replaceChildren\(\)/, /for \(const x of items\)/, /createElement\("p"\)/]],
        ['insertAdjacentHTML forEach accumulator', `
          const items = JSON.parse(location.hash.slice(1));
          let h = '<section>';
          items.forEach((x) => {
            h += '<span>' + x.label + '</span>';
          });
          h += '</section>';
          document.getElementById('box').insertAdjacentHTML('afterbegin', h);
        `, [/createElement\("section"\)/, /items\.forEach/, /insertBefore\(__f,/]],
      ];

      for (const [label, code, patterns] of cases) {
        const out = await domConvert.convertProject({ 'app.js': code });
        const converted = out['app.js'];
        assert(converted, label + ' must produce converted output');
        assert(!/\b(insertAdjacentHTML|setHTMLUnsafe|document\.write)\b/.test(converted),
          label + ' must eliminate unsafe HTML call sink:\n' + converted);
        for (const re of patterns) {
          assert(re.test(converted), label + ' missing ' + re + ' in:\n' + converted);
        }
        acorn.parse(converted, { ecmaVersion: 2022, sourceType: 'script' });
        const post = await analyze(converted, { filename: 'app.js' });
        assertEqual(post.taintFlows.length, 0, label + ' converted output must have 0 taint flows');
      }
    },
  },
  {
    name: 'M32: browser-bundle + jsanalyze-bridge E2E on regexp-matchall-call-loops demo preset and SARIF/cURL upgrades',
    async fn() {
      const rootDir = path.resolve(__dirname, '../..');
      const bundleSrc = fs.readFileSync(path.join(rootDir, 'jsanalyze/browser-bundle.js'), 'utf8');
      const bridgeSrc = fs.readFileSync(path.join(rootDir, 'analyzer/jsanalyze-bridge.js'), 'utf8');
      const monacoSrc = fs.readFileSync(path.join(rootDir, 'analyzer/monaco-init.js'), 'utf8');
      const htmlSrc = fs.readFileSync(path.join(rootDir, 'analyzer/index.html'), 'utf8');
      const z3Node = require('../vendor/z3-solver/node.js');

      assert(htmlSrc.includes('value="regexp-matchall-call-loops"'), 'index.html lists regexp-matchall-call-loops preset');
      assert(monacoSrc.includes('exploitUrl: (f.poc && f.poc.exploitUrl)'), 'monaco-init.js includes exploitUrl in SARIF properties');

      const startMarker = 'var DEMO_PRESETS = {';
      const endMarker = '\n    var editor =';
      const sIdx = monacoSrc.indexOf(startMarker);
      const eIdx = monacoSrc.indexOf(endMarker, sIdx);
      const presetsObj = vm.runInNewContext(
        '(function(){ var defaultInput = ""; ' + monacoSrc.slice(sIdx, eIdx) + ' return DEMO_PRESETS; })()'
      );
      const preset = presetsObj['regexp-matchall-call-loops'];
      assert(preset && preset.files && preset.files['app.js'], 'regexp-matchall-call-loops preset exists');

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
      // Exactly 2 findings: new RegExp('user=([^&]+)') and matchAll(/v=([^&]+)/g).
      // Safe new RegExp slug, relative new URL('/items/' + h, location.origin), and matchAll(\d+) yield 0!
      assertEqual(res.taint.findings.length, 2,
        'regexp-matchall-call-loops preset should report 2 findings, got ' + res.taint.findings.length);
      for (const f of res.taint.findings) {
        assertEqual(f.poc && f.poc.verdict, 'synthesised', 'every finding in preset has synthesised PoC');
      }
      assert(res.csp &&
        res.csp['connect-src'].includes('https://api-primary.example') &&
        res.csp['connect-src'].includes('https://api-canary.example'),
        'CSP connect-src includes BOTH branched fetch origins: ' + JSON.stringify(res.csp && res.csp['connect-src']));
      assert(res.fetches && res.fetches.length === 1 &&
        res.fetches[0].body === '{"user":"alice","role":"viewer"}',
        'fetch-trace folds concrete JSON.stringify request body: ' + JSON.stringify(res.fetches));
      const converted = res.convertedFiles && res.convertedFiles['app.js'];
      assert(converted &&
        !/\.(insertAdjacentHTML|setHTMLUnsafe)\(/.test(converted) &&
        converted.includes('__safeNav') &&
        converted.includes('for (const r of rows)') &&
        converted.includes('for (const it of items)'),
        'both insertAdjacentHTML loop and setHTMLUnsafe array-push loop converted cleanly');
      acorn.parse(converted, { ecmaVersion: 2022, sourceType: 'script' });
    },
  },
];

module.exports = { tests };
