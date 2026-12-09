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
    name: 'M33: HTMLScriptElement & HTMLStyleElement child-insertion sinks (appendChild/append/replaceChildren) catch createTextNode XSS while keeping div safe',
    async fn() {
      // 1. script.appendChild(document.createTextNode(h)) -> executes JS!
      const r1 = await taintReport.analyze(`
        const s = document.createElement('script');
        s.appendChild(document.createTextNode(location.hash.slice(1)));
        document.head.appendChild(s);
      `, CTX);
      assertEqual(r1.flows.length, 1, 'script.appendChild(createTextNode(h)) must report 1 flow');
      assertEqual(r1.flows[0].poc.verdict, 'synthesised');
      assertEqual(r1.flows[0].poc.bindings.url, '#alert(1)');

      // 2. script.append(h) -> executes JS; style.appendChild(createTextNode(h)) -> CSS injection
      const r2 = await taintReport.analyze(`
        document.createElement('script').append(location.hash.slice(1));
        const st = document.createElement('style');
        st.appendChild(document.createTextNode(location.hash.slice(1)));
      `, CTX);
      assertEqual(r2.flows.length, 2, 'script.append + style.appendChild report 2 flows');
      assertEqual(r2.flows[0].sink.exploit, 'js-expression');
      assertEqual(r2.flows[1].sink.exploit, 'css-injection');

      // 3. Safe div.appendChild(document.createTextNode(h)) -> 0 flows
      const rSafe = await analyze(`
        const d = document.createElement('div');
        d.appendChild(document.createTextNode(location.hash.slice(1)));
        d.append(location.hash.slice(1));
        document.body.appendChild(d);
      `, { filename: 'safe-textnode.js' });
      assertEqual(rSafe.taintFlows.length, 0, 'div.appendChild(createTextNode) and div.append yield 0 flows');
    },
  },
  {
    name: 'M33: DOM div.textContent -> div.innerHTML HTML-text escaper is proven inert in body text but catches attribute-context quote breakout XSS',
    async fn() {
      // 1. Safe in HTML body Data state (`< > &` escaped) -> unsolvable
      const rBody = await taintReport.analyze(`
        function escHtml(s) {
          const d = document.createElement('div');
          d.textContent = s;
          return d.innerHTML;
        }
        document.body.innerHTML = '<div>' + escHtml(location.hash.slice(1)) + '</div>';
      `, CTX);
      assertEqual(rBody.flows.length, 1);
      assertEqual(rBody.flows[0].poc.verdict, 'unsolvable', 'div.textContent->innerHTML in body text is unsolvable');

      // 2. Exploitable in double-quoted HTML attribute (`"` is NOT escaped by textContent->innerHTML!)
      const rAttr = await taintReport.analyze(`
        function escHtml(s) {
          const d = document.createElement('div');
          d.textContent = s;
          return d.innerHTML;
        }
        document.body.innerHTML = '<img title="' + escHtml(location.hash.slice(1)) + '">';
      `, CTX);
      assertEqual(rAttr.flows.length, 1);
      assertEqual(rAttr.flows[0].poc.verdict, 'synthesised', 'div.textContent->innerHTML in attr must synthesize quote breakout');
      const rawH = rAttr.flows[0].poc.bindings.url.slice(1);
      const rendered = '<img title="' + rawH.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;') + '">';
      assert(Oracle.htmlPocExecutes(rendered, 'html-innerHTML'),
        'rendered DOM-escaped attribute PoC must execute alert(1): ' + rendered);

      // 3. Concrete folding on static textContent -> innerHTML
      const rConc = await analyze(`
        const d = document.createElement('div');
        d.textContent = 'a<b>&c';
        if (d.innerHTML !== 'a&lt;b&gt;&amp;c') document.body.innerHTML = location.hash;
      `, { filename: 'conc-dom-esc.js' });
      assertEqual(rConc.taintFlows.length, 0, 'concrete textContent -> innerHTML folds and prunes dead branch');
    },
  },
  {
    name: 'M33: Repeated Opaque/Object property refinements, concrete String.prototype folding, DOMParser SVG/XML, Object.groupBy, Map.groupBy & Proxy.revocable',
    async fn() {
      // 1. Repeated `d.prop` reads after allowlist / regex / startsWith guard -> 0 flows
      const rRef = await analyze(`
        const d = JSON.parse(location.hash.slice(1));
        if (['home', 'about'].includes(d.tab)) document.body.innerHTML = d.tab;
        if (/^[a-z0-9_]+$/.test(d.slug)) document.body.innerHTML = d.slug;
        if (d.url.startsWith('https://')) location.href = d.url;
        if ('  AbC  '.trim().toLowerCase() !== 'abc' || 'hello'.slice(1, 4) !== 'ell' || !'foo bar'.includes('bar')) {
          document.body.innerHTML = location.hash;
        }
      `, { filename: 'prop-ref-conc-str.js' });
      assertEqual(rRef.taintFlows.length, 0, 'repeated refined property reads and concrete String methods yield 0 flows');

      // 2. DOMParser.parseFromString with image/svg+xml synthesizes valid XML SVG payload
      const rDomSvg = await taintReport.analyze(`
        new DOMParser().parseFromString(location.hash.slice(1), 'image/svg+xml');
      `, CTX);
      assertEqual(rDomSvg.flows.length, 1);
      assertEqual(rDomSvg.flows[0].sink.exploit, 'svg-xml');
      assertEqual(rDomSvg.flows[0].poc.verdict, 'synthesised');
      assert(rDomSvg.flows[0].poc.bindings.url.includes('http://www.w3.org/2000/svg'),
        'DOMParser SVG PoC should be valid SVG XML: ' + rDomSvg.flows[0].poc.bindings.url);

      // 3. ES2024 Object.groupBy, Map.groupBy, and Proxy.revocable preserve exact formulas
      const rGrp = await taintReport.analyze(`
        const items = [{ k: 'a', v: location.hash.slice(1) }];
        const og = Object.groupBy(items, (x) => x.k);
        document.getElementById('o').innerHTML = og.a[0].v;
        const mg = Map.groupBy(items, (x) => x.k);
        document.getElementById('m').innerHTML = mg.get('a')[0].v;
        const { proxy } = Proxy.revocable({ x: location.hash.slice(1) }, {});
        document.getElementById('p').innerHTML = proxy.x;
      `, CTX);
      assertEqual(rGrp.flows.length, 3, 'Object.groupBy, Map.groupBy, and Proxy.revocable emit 3 flows');
      for (const f of rGrp.flows) {
        assertEqual(f.poc.verdict, 'synthesised');
        assertEqual(f.poc.bindings.url, '#<img src=x onerror=alert(1)>');
      }
    },
  },
  {
    name: 'M33: dom-convert supports dynamic ternary/if/switch HTML branches and createContextualFragment loop accumulators',
    async fn() {
      const cases = [
        ['direct dynamic ternary innerHTML', `
          const u = JSON.parse(location.hash.slice(1));
          document.getElementById('o').innerHTML = u.url
            ? '<a href="' + u.url + '">' + u.name + '</a>'
            : '<i>empty</i>';
        `, [/if \(u\.url\)/, /__safeNav/, /createElement\("a"\)/, /createElement\("i"\)/]],
        ['if/else dynamic HTML accumulator', `
          const u = JSON.parse(location.hash.slice(1));
          let h;
          if (u.admin) {
            h = '<b class="admin">' + u.name + '</b>';
          } else {
            h = '<span>' + u.name + '</span>';
          }
          document.getElementById('badge').innerHTML = h;
        `, [/if \(u\.admin\)/, /createElement\("b"\)/, /createElement\("span"\)/]],
        ['switch dynamic HTML accumulator', `
          const u = JSON.parse(location.hash.slice(1));
          let h = '';
          switch (u.kind) {
            case 'link':
              h = '<a href="' + u.href + '">' + u.text + '</a>';
              break;
            default:
              h = '<p>' + u.text + '</p>';
          }
          document.getElementById('out').innerHTML = h;
        `, [/switch \(u\.kind\)/, /__safeNav/, /createElement\("p"\)/]],
        ['createContextualFragment loop accumulator', `
          const items = JSON.parse(location.hash.slice(1));
          let h = '<ul>';
          for (const x of items) {
            h += '<li>' + x.name + '</li>';
          }
          h += '</ul>';
          const frag = document.createRange().createContextualFragment(h);
          document.body.appendChild(frag);
        `, [/createDocumentFragment\(\)/, /createElement\("ul"\)/, /for \(const x of items\)/, /const frag = __f;/]],
      ];

      for (const [label, code, patterns] of cases) {
        const out = await domConvert.convertProject({ 'app.js': code });
        const converted = out['app.js'];
        assert(converted, label + ' must produce converted output');
        assert(!/\.(innerHTML|createContextualFragment)\b/.test(converted),
          label + ' must eliminate raw HTML sink:\n' + converted);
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
    name: 'M33: All curated analyzer DEMO_PRESETS complete cleanly E2E through browser-bundle + jsanalyze-bridge with valid converted JS',
    async fn() {
      const rootDir = path.resolve(__dirname, '../..');
      const bundleSrc = fs.readFileSync(path.join(rootDir, 'jsanalyze/browser-bundle.js'), 'utf8');
      const bridgeSrc = fs.readFileSync(path.join(rootDir, 'analyzer/jsanalyze-bridge.js'), 'utf8');
      const monacoSrc = fs.readFileSync(path.join(rootDir, 'analyzer/monaco-init.js'), 'utf8');
      const htmlSrc = fs.readFileSync(path.join(rootDir, 'analyzer/index.html'), 'utf8');
      const z3Node = require('../vendor/z3-solver/node.js');

      const sIdx = monacoSrc.indexOf('var DEMO_PRESETS = {');
      const eIdx = monacoSrc.indexOf('\n    var editor =', sIdx);
      assert(sIdx >= 0 && eIdx > sIdx, 'locate DEMO_PRESETS');
      const presetsObj = vm.runInNewContext(
        '(function(){ var defaultInput = ""; ' + monacoSrc.slice(sIdx, eIdx) + ' return DEMO_PRESETS; })()'
      );
      const presetKeys = Object.keys(presetsObj).filter(k => k !== 'default');
      assert(presetKeys.length >= 13, 'expected at least 13 named demo presets, got ' + presetKeys.length);

      for (const k of presetKeys) {
        assert(htmlSrc.includes('value="' + k + '"'), 'analyzer/index.html must expose option for preset ' + k);
      }

      const sandbox = {
        console, setTimeout, clearTimeout,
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

      for (const key of presetKeys) {
        const res = await sandbox.__runAllConsumers(presetsObj[key].files, {
          contextUrl: 'https://example.com/',
          mode: 'precise',
        });
        assertEqual(res.partial, false, 'preset `' + key + '` must complete without partial warnings');
        assert(res.taint && Array.isArray(res.taint.findings) && res.taint.findings.length >= 1,
          'preset `' + key + '` should report at least 1 finding');
        for (const fn of Object.keys(res.convertedFiles || {})) {
          if (!fn.endsWith('.js')) continue;
          let parsed = false;
          try { acorn.parse(res.convertedFiles[fn], { ecmaVersion: 2022, sourceType: 'module' }); parsed = true; }
          catch (_) {
            acorn.parse(res.convertedFiles[fn], { ecmaVersion: 2022, sourceType: 'script' });
            parsed = true;
          }
          assert(parsed, 'preset `' + key + '` converted JS `' + fn + '` must parse cleanly');
        }
      }
    },
  },
];

module.exports = { tests };
