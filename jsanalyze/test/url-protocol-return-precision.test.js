'use strict';

const fs = require('fs');
const path = require('path');
const { assert, assertEqual } = require('./run.js');
const { analyze } = require('../src/index.js');
const taintReport = require('../consumers/taint-report.js');
const domConvert = require('../consumers/dom-convert.js');

const tests = [
  {
    name: 'M25: URL.protocol https:/http: allowlist refines both u.href and raw input for navigation sinks without hiding innerHTML XSS',
    async fn() {
      const safeHref = `
        const raw = location.hash.slice(1);
        const u = new URL(raw, location.href);
        if (u.protocol === 'https:' || u.protocol === 'http:') {
          location.href = u.href;
        }
      `;
      const tHref = await analyze(safeHref);
      assertEqual(tHref.taintFlows.length, 0, 'https:/http: allowlist on u.href must produce 0 navigation flows');

      const safeRaw = `
        const raw = location.hash.slice(1);
        const u = new URL(raw, location.href);
        if (u.protocol === 'https:' || u.protocol === 'http:') {
          location.href = raw;
        }
      `;
      const tRaw = await analyze(safeRaw);
      assertEqual(tRaw.taintFlows.length, 0, 'https:/http: allowlist must also refine raw URL input for navigation');

      // URL protocol allowlist does NOT prevent HTML injection into innerHTML!
      const unsafeHtml = `
        const raw = location.hash.slice(1);
        const u = new URL(raw, location.href);
        if (u.protocol === 'https:' || u.protocol === 'http:') {
          document.body.innerHTML = raw;
        }
      `;
      const rHtml = await taintReport.analyze(unsafeHtml, { contextUrl: 'https://example.com/' });
      assertEqual(rHtml.flows.length, 1, 'https: protocol check must NOT suppress innerHTML XSS');
      assertEqual(rHtml.flows[0].poc.verdict, 'synthesised', 'https: innerHTML XSS should still synthesize PoC');
    },
  },
  {
    name: 'M25: dom-convert __safeNav self-verification (converted navigation passes analyzer with 0 flows)',
    async fn() {
      const input = `
        const dest = location.hash.slice(1);
        location.href = dest;
      `;
      const before = await analyze(input);
      assertEqual(before.taintFlows.length, 1, 'unconverted navigation must report 1 taint flow');

      const conv = await domConvert.convertProject({ 'app.js': input });
      assert(typeof conv['app.js'] === 'string', 'dom-convert must rewrite app.js');
      assert(conv['app.js'].includes('function __safeNav'), 'dom-convert must emit __safeNav helper');

      const after = await analyze(conv['app.js']);
      assertEqual(after.taintFlows.length, 0, 'converted __safeNav code must pass jsanalyze with 0 taint flows');
    },
  },
  {
    name: 'M25: exact per-return-site returnValue eliminates guard-clause return pollution in helper functions',
    async fn() {
      const safeHelper = `
        function cleanId(s) {
          if (/^[a-z0-9_-]+$/i.test(s)) return s;
          return '';
        }
        document.body.innerHTML = cleanId(location.hash.slice(1));
      `;
      const tSafe = await analyze(safeHelper);
      assertEqual(tSafe.taintFlows.length, 0, 'cleanId guard-clause helper must produce 0 flows');

      const buggyHelper = `
        function badClean(s) {
          if (/^[a-z0-9_-]+$/i.test(s)) return '';
          return s;
        }
        document.body.innerHTML = badClean(location.hash.slice(1));
      `;
      const tBuggy = await analyze(buggyHelper);
      assertEqual(tBuggy.taintFlows.length, 1, 'inverted guard helper returning unsanitized s must still report');
    },
  },
  {
    name: 'M25: buggy URL protocol guards synthesize exact data:/javascript: SMT bypass PoCs',
    async fn() {
      // Classic blocklist bug: blocking only javascript: forgets data:
      const blocklist = `
        const raw = location.hash.slice(1);
        const u = new URL(raw, location.href);
        if (u.protocol !== 'javascript:') {
          location.href = u.href;
        }
      `;
      const rBlock = await taintReport.analyze(blocklist, { contextUrl: 'https://example.com/' });
      assertEqual(rBlock.flows.length, 1);
      assertEqual(rBlock.flows[0].poc.verdict, 'synthesised', 'javascript: blocklist must synthesize data: bypass');
      const blockVal = rBlock.flows[0].poc.bindings.url.slice(1);
      assert(blockVal.startsWith('data:'), 'blocklist bypass must use data: scheme: ' + blockVal);

      // Buggy allowlist accidentally includes javascript:
      const leakyAllowlist = `
        const raw = location.hash.slice(1);
        const u = new URL(raw, location.href);
        if (u.protocol === 'https:' || u.protocol === 'javascript:') {
          location.href = u.href;
        }
      `;
      const rLeaky = await taintReport.analyze(leakyAllowlist, { contextUrl: 'https://example.com/' });
      assertEqual(rLeaky.flows.length, 1);
      assertEqual(rLeaky.flows[0].poc.verdict, 'synthesised', 'https: || javascript: must synthesize javascript: PoC');
      const leakyVal = rLeaky.flows[0].poc.bindings.url.slice(1);
      assert(leakyVal.startsWith('javascript:'), 'leaky allowlist PoC must use javascript: scheme: ' + leakyVal);
    },
  },
  {
    name: 'M25: global String(x) preserves exact SMT formulas and compound regex || refines cleanly',
    async fn() {
      const strWrap = `
        const s = String(location.hash.slice(1));
        if (s.startsWith('go:')) document.body.innerHTML = s.slice(3);
      `;
      const rStr = await taintReport.analyze(strWrap, { contextUrl: 'https://example.com/' });
      assertEqual(rStr.flows.length, 1);
      assertEqual(rStr.flows[0].poc.verdict, 'synthesised');
      const frag = rStr.flows[0].poc.bindings.url.slice(1);
      assert(frag.startsWith('go:'), 'String(x) must preserve prefix formula: ' + frag);
      assert(frag.slice(3).includes('<img'), 'String(x) PoC must inject XSS after go:');

      const compoundOr = `
        const s = location.hash.slice(1);
        if (/^\\d+$/.test(s) || /^[a-z]+$/.test(s)) {
          document.body.innerHTML = s;
        }
      `;
      const tOr = await analyze(compoundOr);
      assertEqual(tOr.taintFlows.length, 0, 'compound regex || of safe classes must produce 0 flows');
    },
  },
  {
    name: 'M25: /analyzer/ wires security-guards demo, Next Finding button, and F8 shortcut',
    async fn() {
      const htmlPath = path.resolve(__dirname, '../../analyzer/index.html');
      const initPath = path.resolve(__dirname, '../../analyzer/monaco-init.js');
      const html = fs.readFileSync(htmlPath, 'utf8');
      const init = fs.readFileSync(initPath, 'utf8');
      assert(html.includes('value="security-guards"'), 'index.html must include security-guards demo option');
      assert(html.includes('id="nextFindingBtn"'), 'index.html must include nextFindingBtn toolbar control');
      assert(init.includes("'security-guards':"), 'monaco-init.js must define security-guards DEMO_PRESETS entry');
      assert(init.includes('function jumpToNextFinding('), 'monaco-init.js must define jumpToNextFinding');
      assert(init.includes("ev.key === 'F8'"), 'monaco-init.js must bind F8 / Shift+F8 keyboard shortcut');
    },
  },
];

module.exports = { tests };
