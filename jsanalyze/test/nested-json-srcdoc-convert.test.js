'use strict';

const fs = require('fs');
const path = require('path');
const { assert, assertEqual } = require('./run.js');
const taintReport = require('../consumers/taint-report.js');
const domConvert = require('../consumers/dom-convert.js');

const tests = [
  {
    name: 'M22: deep nested postMessage object PoC reconstructs arbitrary property depth alongside truthiness guards',
    async fn() {
      const code = `
        window.addEventListener('message', function (ev) {
          if (ev.data.payload && ev.data.meta.type === 'render') {
            document.body.innerHTML = ev.data.payload.user.bio;
          }
        });
      `;
      const rep = await taintReport.analyze(code, { contextUrl: 'https://example.com/' });
      assertEqual(rep.flows.length, 1, 'should find 1 nested postMessage flow');
      assertEqual(rep.flows[0].poc.verdict, 'synthesised', 'nested postMessage PoC should synthesize');
      const pm = rep.flows[0].poc.bindings.postMessage;
      assert(pm && typeof pm === 'object', 'postMessage binding should be an object: ' + JSON.stringify(pm));
      assertEqual(pm.meta && pm.meta.type, 'render', 'nested meta.type must equal "render"');
      assert(
        pm.payload && pm.payload.user && String(pm.payload.user.bio).includes('<img'),
        'nested payload.user.bio must carry XSS payload: ' + JSON.stringify(pm)
      );
    },
  },
  {
    name: 'M22: deep nested JSON.parse(location.hash.slice(1)) reconstructs multi-level JSON object PoC',
    async fn() {
      const code = `
        const cfg = JSON.parse(location.hash.slice(1));
        if (cfg.auth.role === 'admin') {
          document.body.innerHTML = cfg.ui.banner.html;
        }
      `;
      const rep = await taintReport.analyze(code, { contextUrl: 'https://example.com/' });
      assertEqual(rep.flows.length, 1, 'should find 1 nested JSON hash flow');
      assertEqual(rep.flows[0].poc.verdict, 'synthesised', 'nested JSON hash PoC should synthesize');
      const frag = rep.flows[0].poc.bindings.url;
      assert(typeof frag === 'string' && frag.startsWith('#'), 'url binding should start with #: ' + frag);
      const parsed = JSON.parse(frag.slice(1));
      assertEqual(parsed.auth && parsed.auth.role, 'admin', 'parsed.auth.role must equal admin');
      assert(
        parsed.ui && parsed.ui.banner && String(parsed.ui.banner.html).includes('<img'),
        'parsed.ui.banner.html must carry XSS payload: ' + JSON.stringify(parsed)
      );
    },
  },
  {
    name: 'M22: nested JSON arrays and composed JSON.parse(atob(...)) materialize real JS Arrays',
    async fn() {
      const arrCode = `
        const cfg = JSON.parse(location.hash.slice(1));
        document.body.innerHTML = cfg.items[0].html;
      `;
      const arrRep = await taintReport.analyze(arrCode, { contextUrl: 'https://example.com/' });
      assertEqual(arrRep.flows.length, 1);
      assertEqual(arrRep.flows[0].poc.verdict, 'synthesised');
      const parsedArr = JSON.parse(arrRep.flows[0].poc.bindings.url.slice(1));
      assert(Array.isArray(parsedArr.items), 'cfg.items should materialize as a real JS Array: ' + JSON.stringify(parsedArr));
      assert(parsedArr.items[0] && String(parsedArr.items[0].html).includes('<img'), 'cfg.items[0].html must carry XSS payload');

      const b64Code = `
        const token = JSON.parse(atob(location.hash.slice(1)));
        if (token.claims.scope === 'write') {
          document.body.innerHTML = token.claims.entries[1].note;
        }
      `;
      const b64Rep = await taintReport.analyze(b64Code, { contextUrl: 'https://example.com/' });
      assertEqual(b64Rep.flows.length, 1);
      assertEqual(b64Rep.flows[0].poc.verdict, 'synthesised');
      const decoded = Buffer.from(b64Rep.flows[0].poc.bindings.url.slice(1), 'base64').toString('latin1');
      const parsedB64 = JSON.parse(decoded);
      assertEqual(parsedB64.claims && parsedB64.claims.scope, 'write');
      assert(Array.isArray(parsedB64.claims.entries), 'claims.entries should materialize as a real JS Array');
      assert(
        parsedB64.claims.entries[1] && String(parsedB64.claims.entries[1].note).includes('<img'),
        'claims.entries[1].note must carry XSS payload: ' + JSON.stringify(parsedB64)
      );
    },
  },
  {
    name: 'M22: deep nested JSON.parse(localStorage.getItem("app_state")) preserves storageKey and nested JSON',
    async fn() {
      const code = `
        const st = JSON.parse(localStorage.getItem('app_state'));
        if (st.prefs.enabled === 'yes') {
          document.body.innerHTML = st.prefs.theme.banner;
        }
      `;
      const rep = await taintReport.analyze(code, { contextUrl: 'https://example.com/' });
      assertEqual(rep.flows.length, 1);
      assertEqual(rep.flows[0].poc.verdict, 'synthesised');
      const deliv = rep.flows[0].poc.deliveries.find(d => d.storageKey === 'app_state');
      assert(deliv, 'delivery should preserve storageKey app_state: ' + JSON.stringify(rep.flows[0].poc.deliveries));
      const parsed = JSON.parse(deliv.value);
      assertEqual(parsed.prefs && parsed.prefs.enabled, 'yes');
      assert(
        parsed.prefs && parsed.prefs.theme && String(parsed.prefs.theme.banner).includes('<img'),
        'parsed.prefs.theme.banner must carry XSS payload'
      );
    },
  },
  {
    name: 'M22: dom-convert blocks dynamic and static setAttribute("srcdoc") and setAttributeNS(null, "srcdoc")',
    async fn() {
      const project = {
        'index.html': '<!DOCTYPE html><html><body><iframe id="f"></iframe><script src="app.js"></script></body></html>',
        'app.js': [
          'const f = document.getElementById("f");',
          'f.setAttribute("srcdoc", location.hash.slice(1));',
          'f.setAttributeNS(null, "srcdoc", location.search);',
          'f.setAttribute("srcdoc", "<script>alert(1)<\\/script>");',
        ].join('\n'),
      };
      const out = await domConvert.convertProject(project);
      assert(out['app.js'], 'app.js should be rewritten');
      assert(!out['app.js'].includes('setAttribute('), 'all setAttribute("srcdoc") calls must be blocked: ' + out['app.js']);
      assert(!out['app.js'].includes('setAttributeNS('), 'setAttributeNS("srcdoc") call must be blocked: ' + out['app.js']);
      assert(out['app.js'].includes('/* [blocked:'), 'rewritten code must contain block comment');
    },
  },
  {
    name: 'M22: analyzer/monaco-init.js emits native Monaco model markers and has zero DOM innerHTML writes',
    async fn() {
      const src = fs.readFileSync(path.join(__dirname, '../../analyzer/monaco-init.js'), 'utf8');
      assert(src.includes("monaco.editor.setModelMarkers(model, 'jsanalyze'"), 'should publish Monaco model markers');
      assert(src.includes('overviewRuler:'), 'should publish Monaco overview ruler ticks');
      // Verify zero `.innerHTML =` outside string literals inside demo presets:
      const domInnerHtmlWrites = src.match(/\b(?:container|modalBody|el|div|panel)\w*\.innerHTML\s*=/g);
      assertEqual(domInnerHtmlWrites, null, 'analyzer UI must not assign DOM .innerHTML directly');
    },
  },
];

module.exports = { tests };
