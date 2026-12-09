'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const acorn = require('../vendor/acorn.js');
const { assert, assertEqual } = require('./run.js');
const { analyze } = require('../src/index.js');
const taintReport = require('../consumers/taint-report.js');
const domConvert = require('../consumers/dom-convert.js');

const CTX = { contextUrl: 'https://example.com/' };

const tests = [
  {
    name: 'M29: Object.assign and object spread with opaque/JSON-decoded source soundly override defaults while post-spread static keys win',
    async fn() {
      // 1. Object.assign({ role: 'user' }, JSON.parse(h)) -> overrides role to 'admin'
      const r1 = await taintReport.analyze(`
        const cfg = Object.assign({ role: 'user' }, JSON.parse(location.hash.slice(1)));
        if (cfg.role === 'admin') {
          document.body.innerHTML = cfg.bio;
        }
      `, CTX);
      assertEqual(r1.flows.length, 1, 'Object.assign JSON override should report 1 flow');
      assertEqual(r1.flows[0].poc.verdict, 'synthesised', 'Object.assign JSON override should synthesize PoC');
      const h1 = r1.flows[0].poc.bindings.url;
      assert(h1 && h1.startsWith('#'), 'hash PoC starts with #: ' + h1);
      const parsed1 = JSON.parse(h1.slice(1));
      assertEqual(parsed1.role, 'admin', 'PoC JSON overrides default role to admin');
      assert(typeof parsed1.bio === 'string' && parsed1.bio.includes('alert(1)'), 'PoC JSON carries XSS bio');

      // 2. { role: 'user', ...JSON.parse(h) } -> same soundness for object spread
      const r2 = await taintReport.analyze(`
        const cfg = { role: 'user', ...JSON.parse(location.hash.slice(1)) };
        if (cfg.role === 'admin') {
          document.body.innerHTML = cfg.bio;
        }
      `, CTX);
      assertEqual(r2.flows.length, 1, 'spread JSON override should report 1 flow');
      assertEqual(r2.flows[0].poc.verdict, 'synthesised', 'spread JSON override should synthesize PoC');
      const parsed2 = JSON.parse(r2.flows[0].poc.bindings.url.slice(1));
      assertEqual(parsed2.role, 'admin', 'spread PoC overrides role to admin');

      // 3. Post-spread static key wins per JS property evaluation order
      const r3 = await taintReport.analyze(`
        const cfg = { ...JSON.parse(location.hash.slice(1)), role: 'user' };
        if (cfg.role === 'admin') {
          document.body.innerHTML = cfg.bio;
        }
      `, CTX);
      assertEqual(r3.flows.length, 0, 'post-spread static role: "user" must make role === "admin" unreachable');

      // 4. Dictionary allowlist polluted by opaque spread must NOT suppress XSS
      const r4 = await taintReport.analyze(`
        const ok = { home: 1, ...JSON.parse(location.hash.slice(1)) };
        const k = location.search.slice(1);
        if (Object.hasOwn(ok, k)) {
          document.body.innerHTML = k;
        }
      `, CTX);
      assertEqual(r4.flows.length, 1, 'opaque spread into allowlist dict must disable static allowlist refinement');
    },
  },
  {
    name: 'M29: Numeric sanitizers (Number.parseInt/parseFloat, Math.*, BigInt) and 32-bit bitwise coercions sanitize safely while preserving concrete folding',
    async fn() {
      const rSafe = await analyze(`
        const h = location.hash.slice(1);
        document.body.innerHTML = Number.parseInt(h, 10);
        document.body.innerHTML = Number.parseFloat(h);
        document.body.innerHTML = Math.floor(h);
        document.body.innerHTML = Math.max(0, h);
        document.body.innerHTML = Math.min(100, h);
        document.body.innerHTML = BigInt(h);
        document.body.innerHTML = h | 0;
        document.body.innerHTML = h >>> 0;
        document.body.innerHTML = ~~h;
        document.body.innerHTML = h & 255;
        document.body.innerHTML = h ^ 1;
        document.body.innerHTML = h << 1;
        document.body.innerHTML = h >> 1;
      `, { filename: 'num.js' });
      assertEqual(rSafe.taintFlows.length, 0, 'numeric sanitizers and 32-bit bitwise ops must produce 0 flows');

      // Concrete Math.* / Number.* folding preserves dead-branch pruning
      const rFold = await analyze(`
        if (Math.floor(3.9) !== 3 || Number.parseInt("42", 10) !== 42) {
          document.body.innerHTML = location.hash;
        }
      `, { filename: 'fold.js' });
      assertEqual(rFold.taintFlows.length, 0, 'concrete Math.floor / Number.parseInt folding must prune impossible branch');
    },
  },
  {
    name: 'M29: postMessage same-origin guards suppress FPs while buggy origin checks synthesize valid https:// attacker origins',
    async fn() {
      // 1. Direct same-origin equality
      const r1 = await analyze(`
        window.addEventListener('message', (ev) => {
          if (ev.origin === location.origin) {
            document.body.innerHTML = ev.data;
          }
        });
      `, { filename: 'pm1.js' });
      assertEqual(r1.taintFlows.length, 0, 'ev.origin === location.origin must suppress postMessage taint');

      // 2. Early return with pre-read ev.data and window.origin / self.origin / JSON.parse(ev.data)
      const r2 = await analyze(`
        window.addEventListener('message', (ev) => {
          const d = JSON.parse(ev.data);
          if (ev.origin !== window.origin) return;
          document.body.innerHTML = d.html;
        });
      `, { filename: 'pm2.js' });
      assertEqual(r2.taintFlows.length, 0, 'pre-read JSON.parse(ev.data) + if (ev.origin !== window.origin) return must suppress taint');

      // 3. Buggy endsWith / includes / startsWith origin checks MUST still report and synthesize real https:// origin
      for (const [label, cond] of [
        ['endsWith', 'ev.origin.endsWith("trusted.example")'],
        ['includes', 'ev.origin.includes("trusted.example")'],
        ['startsWith', 'ev.origin.startsWith("https://trusted.example")'],
      ]) {
        const rb = await taintReport.analyze(`
          window.addEventListener('message', (ev) => {
            if (${cond}) {
              document.body.innerHTML = ev.data;
            }
          });
        `, CTX);
        assertEqual(rb.flows.length, 1, 'buggy ' + label + ' origin guard must report 1 flow');
        assertEqual(rb.flows[0].poc.verdict, 'synthesised', 'buggy ' + label + ' must synthesize PoC');
        const originDeliv = (rb.flows[0].poc.deliveries || []).find(d => d.delivery === 'postMessage:origin');
        assert(originDeliv && typeof originDeliv.value === 'string', label + ' PoC should include postMessage:origin');
        assert(originDeliv.value.startsWith('https://'),
          label + ' attacker origin should start with https:// (got ' + originDeliv.value + ')');
      }
    },
  },
  {
    name: 'M29: insertAdjacentHTML, setHTMLUnsafe, createContextualFragment, and document.write convert .map(...).join("") and .reduce(...) safely',
    async fn() {
      const cases = [
        ['insertAdjacentHTML map+join', `
          const list = document.getElementById('list');
          const items = location.hash.slice(1).split(',');
          list.insertAdjacentHTML('beforeend', items.map(x => '<li class="row">' + x + '</li>').join(''));
        `, /list\.appendChild\(__f\)/],
        ['insertAdjacentHTML outer+reduce+href', `
          const box = document.getElementById('box');
          const links = location.hash.slice(1).split(',');
          box.insertAdjacentHTML('afterbegin', '<ul>' + links.reduce((a, u) => a + '<a href="' + u + '">' + u + '</a>', '') + '</ul>');
        `, /__safeNav/],
        ['setHTMLUnsafe map+join', `
          const panel = document.getElementById('panel');
          const rows = location.hash.slice(1).split(',');
          panel.setHTMLUnsafe(rows.map(r => '<p>' + r + '</p>').join(''));
        `, /panel\.replaceChildren\(\)/],
        ['createContextualFragment reduce', `
          const host = document.getElementById('host');
          const items = location.hash.slice(1).split(',');
          const frag = document.createRange().createContextualFragment(items.reduce((acc, x) => acc + '<span>' + x + '</span>', ''));
          host.appendChild(frag);
        `, /createDocumentFragment/],
        ['document.write map+join', `
          const items = location.hash.slice(1).split(',');
          document.write('<ul>' + items.map(x => '<li>' + x + '</li>').join('') + '</ul>');
        `, /document\.body\.appendChild\(__f\)/],
      ];
      for (const [label, code, expectedRe] of cases) {
        const out = await domConvert.convertProject({ 'app.js': code });
        const converted = out['app.js'];
        assert(expectedRe.test(converted), label + ' should emit expected safe DOM pattern: ' + converted);
        assert(!/\b(insertAdjacentHTML|setHTMLUnsafe|createContextualFragment|document\.write)\b/.test(converted),
          label + ' should eliminate unsafe HTML sink');
        acorn.parse(converted, { ecmaVersion: 2022, sourceType: 'script' });
        const post = await analyze(converted, { filename: 'app.js' });
        assertEqual(post.taintFlows.length, 0, label + ' converted output must have 0 taint flows');
      }
    },
  },
  {
    name: 'M29: RegExp.exec and String.match capture-group SMT synthesis, named groups, safe classes, UNSAT refutation, and JSON.parse composition',
    async fn() {
      // 1. Multi-group exec with path guard on cap1 and sink on cap2
      const r1 = await taintReport.analyze(`
        const m = /user=([a-z0-9_]+)&bio=(.+)/.exec(location.hash.slice(1));
        if (m && m[1] === 'admin') document.body.innerHTML = m[2];
      `, CTX);
      assertEqual(r1.flows.length, 1, 'exec cap1 guard + cap2 sink -> 1 flow');
      assertEqual(r1.flows[0].poc.verdict, 'synthesised', 'exec PoC synthesised');
      const h1 = r1.flows[0].poc.bindings.url;
      const m1 = /user=([a-z0-9_]+)&bio=(.+)/.exec(h1.slice(1));
      assert(m1 && m1[1] === 'admin' && m1[2].includes('alert(1)'),
        'synthesized hash must actually match regex with cap1=admin and XSS cap2: ' + h1);

      // 2. Named capture groups + literal alternation
      const r2 = await taintReport.analyze(`
        const m = location.hash.slice(1).match(/^(?<role>admin|guest):(?<msg>.+)$/);
        if (m && m.groups.role === 'admin') document.body.innerHTML = m.groups.msg;
      `, CTX);
      assertEqual(r2.flows.length, 1, 'named group match -> 1 flow');
      assertEqual(r2.flows[0].poc.verdict, 'synthesised', 'named group PoC synthesised');
      const m2 = /^(?<role>admin|guest):(?<msg>.+)$/.exec(r2.flows[0].poc.bindings.url.slice(1));
      assert(m2 && m2.groups.role === 'admin' && m2.groups.msg.includes('alert(1)'),
        'named group PoC must match regex: ' + r2.flows[0].poc.bindings.url);

      // 3. Contradicting literal alternation -> Z3 infeasible
      const r3 = await taintReport.analyze(`
        const m = location.hash.slice(1).match(/^(?<role>admin|guest):(?<msg>.+)$/);
        if (m && m.groups.role === 'root') document.body.innerHTML = m.groups.msg;
      `, CTX);
      assertEqual(r3.flows.length, 1, 'contradicting alternation emits 1 candidate flow');
      assertEqual(r3.flows[0].poc.verdict, 'infeasible', 'role === "root" vs (admin|guest) must be proven infeasible');

      // 4. Unanchored location.search.match(/q=([^&]+)/) preserves leading '?'
      const r4 = await taintReport.analyze(`
        const m = location.search.match(/q=([^&]+)/);
        if (m) document.body.innerHTML = m[1];
      `, CTX);
      assertEqual(r4.flows.length, 1, 'unanchored search match -> 1 flow');
      assertEqual(r4.flows[0].poc.verdict, 'synthesised', 'unanchored search match PoC synthesised');
      assert(r4.flows[0].poc.bindings.url.startsWith('?q='),
        'unanchored location.search PoC must start with ?q=: ' + r4.flows[0].poc.bindings.url);

      // 5. Safe numeric/word capture groups produce 0 flows
      const r5 = await analyze(`
        const m1 = /id=(\\d+)/.exec(location.hash.slice(1));
        if (m1) { document.body.innerHTML = m1[1]; eval(m1[1]); }
        const m2 = /user=([a-z0-9_]+)/.exec(location.hash.slice(1));
        if (m2) { document.body.innerHTML = m2[1]; location.href = m2[1]; }
      `, { filename: 'safe-re.js' });
      assertEqual(r5.taintFlows.length, 0, 'safe digit/word capture groups must produce 0 flows');

      // 6. Composed RegExp.exec + JSON.parse
      const r6 = await taintReport.analyze(`
        const m = /data=(.+)/.exec(location.hash.slice(1));
        if (m) {
          const o = JSON.parse(m[1]);
          if (o.cmd === 'show') document.body.innerHTML = o.html;
        }
      `, CTX);
      assertEqual(r6.flows.length, 1, 'composed regex + JSON.parse -> 1 flow');
      assertEqual(r6.flows[0].poc.verdict, 'synthesised', 'composed regex + JSON.parse PoC synthesised');
      const m6 = /data=(.+)/.exec(r6.flows[0].poc.bindings.url.slice(1));
      assert(m6, 'composed PoC matches /data=(.+)/');
      const j6 = JSON.parse(m6[1]);
      assertEqual(j6.cmd, 'show', 'composed JSON cmd === show');
      assert(j6.html.includes('alert(1)'), 'composed JSON html carries XSS');

      // 7. Else branch of `if (m)` remains soundly reachable
      const r7 = await taintReport.analyze(`
        const m = /id=(\\d+)/.exec(location.hash.slice(1));
        if (m) {
          document.body.innerHTML = m[1];
        } else {
          document.body.innerHTML = location.hash.slice(1);
        }
      `, CTX);
      assertEqual(r7.flows.length, 1, 'else branch of if (m) must remain reachable and report 1 flow');
      assertEqual(r7.flows[0].poc.verdict, 'synthesised', 'else branch flow PoC synthesised');
    },
  },
  {
    name: 'M29: browser-bundle + jsanalyze-bridge E2E on postmessage-json-regex demo preset',
    async fn() {
      const rootDir = path.resolve(__dirname, '../..');
      const bundleSrc = fs.readFileSync(path.join(rootDir, 'jsanalyze/browser-bundle.js'), 'utf8');
      const bridgeSrc = fs.readFileSync(path.join(rootDir, 'analyzer/jsanalyze-bridge.js'), 'utf8');
      const monacoSrc = fs.readFileSync(path.join(rootDir, 'analyzer/monaco-init.js'), 'utf8');
      const htmlSrc = fs.readFileSync(path.join(rootDir, 'analyzer/index.html'), 'utf8');
      const z3Node = require('../vendor/z3-solver/node.js');

      assert(htmlSrc.includes('value="postmessage-json-regex"'), 'index.html lists postmessage-json-regex preset');
      assert(monacoSrc.includes("' PoC'"), 'monaco-init.js shows PoC count on status pill');

      const startMarker = 'var DEMO_PRESETS = {';
      const endMarker = '\n    var editor =';
      const sIdx = monacoSrc.indexOf(startMarker);
      const eIdx = monacoSrc.indexOf(endMarker, sIdx);
      assert(sIdx >= 0 && eIdx > sIdx, 'locate DEMO_PRESETS in monaco-init.js');
      const presetsObj = vm.runInNewContext(
        '(function(){ var defaultInput = ""; ' + monacoSrc.slice(sIdx, eIdx) + ' return DEMO_PRESETS; })()'
      );
      const preset = presetsObj['postmessage-json-regex'];
      assert(preset && preset.files && preset.files['app.js'], 'postmessage-json-regex preset exists');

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
      assertEqual(res.partial, false, 'preset analysis completes cleanly without partial flag');
      assertEqual(res.taint.findings.length, 3,
        'preset should report exactly 3 true findings (endsWith origin, Object.assign JSON, RegExp capture), got ' +
        res.taint.findings.length);
      for (const f of res.taint.findings) {
        assertEqual(f.poc && f.poc.verdict, 'synthesised', 'every true finding in preset has synthesised PoC');
      }
      const convertedApp = res.convertedFiles && res.convertedFiles['app.js'];
      assert(convertedApp &&
        !convertedApp.includes('.insertAdjacentHTML(') &&
        convertedApp.includes('items.forEach(') &&
        convertedApp.includes('createDocumentFragment()'),
        'insertAdjacentHTML map+join in preset converted to safe DOM API');
      acorn.parse(convertedApp, { ecmaVersion: 2022, sourceType: 'script' });
    },
  },
];

module.exports = { tests };
