'use strict';

const { assert, assertEqual } = require('./run.js');
const { analyze } = require('../src/index.js');
const taintReport = require('../consumers/taint-report.js');
const csp = require('../consumers/csp-derive.js');

const tests = [
  {
    name: 'M23: complete HTML escapers (chained regex & char-class map) suppress HTML FPs while catching nav sinks and buggy escapers',
    async fn() {
      const fullChain = `
        const s = location.hash
          .replace(/&/g, '&amp;')
          .replace(/</g, '&lt;')
          .replace(/>/g, '&gt;')
          .replace(/"/g, '&quot;')
          .replace(/'/g, '&#39;');
        document.body.innerHTML = s;
      `;
      const tFull = await analyze(fullChain);
      assertEqual(tFull.taintFlows.length, 0, 'complete 4-char HTML escaper must yield 0 innerHTML flows');

      const fnEscaper = `
        const map = { '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&#39;' };
        const s = location.hash.replace(/[<>&"']/g, c => map[c]);
        document.body.innerHTML = s;
      `;
      const tFn = await analyze(fnEscaper);
      assertEqual(tFn.taintFlows.length, 0, 'complete char-class function HTML escaper must yield 0 innerHTML flows');

      // HTML escaping does NOT sanitize javascript: navigation sinks!
      const navAfterEsc = `
        const map = { '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&#39;' };
        const s = location.hash.slice(1).replace(/[<>&"']/g, c => map[c]);
        location.href = s;
      `;
      const rNav = await taintReport.analyze(navAfterEsc, { contextUrl: 'https://example.com/' });
      assertEqual(rNav.flows.length, 1, 'HTML escaper must NOT suppress navigation sink');
      assertEqual(rNav.flows[0].poc.verdict, 'synthesised');

      // Buggy escaper forgetting quotes is still reported!
      const buggyFn = `
        const map = { '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '"', "'": '&#39;' };
        const s = location.hash.replace(/[<>&"']/g, c => map[c]);
        document.body.innerHTML = s;
      `;
      const tBuggy = await analyze(buggyFn);
      assertEqual(tBuggy.taintFlows.length, 1, 'buggy escaper returning raw quote must still be reported');

      // Single non-global replace("<", "&lt;") is bypassable with two "<" characters!
      const singleRep = `document.body.innerHTML = location.hash.replace('<', '&lt;');`;
      const rSingle = await taintReport.analyze(singleRep, { contextUrl: 'https://example.com/' });
      assertEqual(rSingle.flows.length, 1);
      assertEqual(rSingle.flows[0].poc.verdict, 'synthesised');
      const frag = rSingle.flows[0].poc.bindings.url;
      assert(frag.replace('<', '&lt;').includes('<img'), 'single-replace bypass must survive .replace("<", "&lt;")');
    },
  },
  {
    name: 'M23: partial HTML escaper (< and > only) proves tag-injection UNSAT and falls back to attribute-breakout payload',
    async fn() {
      const partialCode = `
        const s = location.hash.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
        document.body.innerHTML = s;
      `;
      const rep = await taintReport.analyze(partialCode, { contextUrl: 'https://example.com/' });
      assertEqual(rep.flows.length, 1);
      // Body context: with `<` escaped no element can be created → no executing PoC.
      assertEqual(rep.flows[0].poc.verdict, 'unsolvable');
      assert(/HTML context/.test(rep.flows[0].poc.note || ''), 'note must cite HTML context oracle');

      const attrCode = `
        const s = location.hash.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
        document.body.innerHTML = '<div title="' + s + '"></div>';
      `;
      const repAttr = await taintReport.analyze(attrCode, { contextUrl: 'https://example.com/' });
      assertEqual(repAttr.flows[0].poc.verdict, 'synthesised');
      assert(
        !String(repAttr.flows[0].poc.payload).includes('<'),
        'tag payloads containing < must be proven UNSAT; payload must be attribute breakout: ' + repAttr.flows[0].poc.payload
      );
      assert(
        String(repAttr.flows[0].poc.payload).includes('"'),
        'partial escaper should synthesize quote-based attribute breakout payload'
      );
    },
  },
  {
    name: 'M23: fetch().then(r => r.json()) and async/await r.json() synthesize nested JSON network response PoCs',
    async fn() {
      const thenCode = `
        fetch('https://api.example.com/u')
          .then(r => r.json())
          .then(d => {
            if (d.role === 'admin') document.body.innerHTML = d.user.bio;
          });
      `;
      const rThen = await taintReport.analyze(thenCode, { contextUrl: 'https://example.com/' });
      assertEqual(rThen.flows.length, 1);
      assertEqual(rThen.flows[0].poc.verdict, 'synthesised');
      const parsedThen = JSON.parse(rThen.flows[0].poc.bindings.network);
      assertEqual(parsedThen.role, 'admin');
      assert(String(parsedThen.user && parsedThen.user.bio).includes('<img'), 'then JSON PoC must target d.user.bio');

      const awaitCode = `
        async function load() {
          const r = await fetch('https://api.example.com/u');
          const d = await r.json();
          if (d.role === 'admin') document.body.innerHTML = d.user.bio;
        }
        load();
      `;
      const rAwait = await taintReport.analyze(awaitCode, { contextUrl: 'https://example.com/' });
      assertEqual(rAwait.flows.length, 1);
      assertEqual(rAwait.flows[0].poc.verdict, 'synthesised');
      const parsedAwait = JSON.parse(rAwait.flows[0].poc.bindings.network);
      assertEqual(parsedAwait.role, 'admin');
      assert(String(parsedAwait.user && parsedAwait.user.bio).includes('<img'), 'await JSON PoC must target d.user.bio');
    },
  },
  {
    name: 'M23: destructuring default values preserve exact SMT formulas for URLSearchParams and JSON.parse',
    async fn() {
      const spCode = `
        const { q = 'hi' } = Object.fromEntries(new URLSearchParams(location.search));
        document.body.innerHTML = q;
      `;
      const rSp = await taintReport.analyze(spCode, { contextUrl: 'https://example.com/' });
      assertEqual(rSp.flows.length, 1);
      assertEqual(rSp.flows[0].poc.verdict, 'synthesised');
      assert(rSp.flows[0].poc.bindings['url:q'], 'should bind exact url:q param: ' + JSON.stringify(rSp.flows[0].poc.bindings));
      assert(!('url' in rSp.flows[0].poc.bindings), 'should not emit duplicate generic url binding');

      const jsonCode = `
        const { html = 'ok' } = JSON.parse(location.hash.slice(1));
        document.body.innerHTML = html;
      `;
      const rJson = await taintReport.analyze(jsonCode, { contextUrl: 'https://example.com/' });
      assertEqual(rJson.flows.length, 1);
      assertEqual(rJson.flows[0].poc.verdict, 'synthesised');
      const parsed = JSON.parse(rJson.flows[0].poc.bindings.url.slice(1));
      assert(String(parsed.html).includes('<img'), 'destructured JSON default must still synthesize JSON PoC');
    },
  },
  {
    name: 'M23: CEGAR string normalizers solve guarded trim/toLowerCase/toUpperCase/atob and prove impossible guards infeasible',
    async fn() {
      const trimCode = `
        const s = location.hash.slice(1).trim();
        if (s.startsWith('go:')) document.body.innerHTML = s.slice(3);
      `;
      const rTrim = await taintReport.analyze(trimCode, { contextUrl: 'https://example.com/' });
      assertEqual(rTrim.flows.length, 1);
      assertEqual(rTrim.flows[0].poc.verdict, 'synthesised');
      const trimFrag = rTrim.flows[0].poc.bindings.url.slice(1);
      assert(trimFrag.trim().startsWith('go:'), 'trim PoC must satisfy startsWith("go:")');
      assert(trimFrag.trim().slice(3).includes('<img'), 'trim PoC must deliver XSS');

      const lowerCode = `
        const s = location.hash.slice(1);
        if (s.toLowerCase().startsWith('go:')) document.body.innerHTML = s.slice(3);
      `;
      const rLower = await taintReport.analyze(lowerCode, { contextUrl: 'https://example.com/' });
      assertEqual(rLower.flows.length, 1);
      assertEqual(rLower.flows[0].poc.verdict, 'synthesised');
      const lowerFrag = rLower.flows[0].poc.bindings.url.slice(1);
      assert(lowerFrag.toLowerCase().startsWith('go:'), 'toLowerCase PoC must satisfy guard: ' + lowerFrag);
      assert(lowerFrag.slice(3).includes('<img'), 'toLowerCase PoC must deliver XSS');

      const upperCode = `
        const s = location.hash.slice(1);
        if (s.toUpperCase().startsWith('GO:')) document.body.innerHTML = s.slice(3);
      `;
      const rUpper = await taintReport.analyze(upperCode, { contextUrl: 'https://example.com/' });
      assertEqual(rUpper.flows.length, 1);
      assertEqual(rUpper.flows[0].poc.verdict, 'synthesised');
      const upperFrag = rUpper.flows[0].poc.bindings.url.slice(1);
      assert(upperFrag.toUpperCase().startsWith('GO:'), 'toUpperCase PoC must satisfy guard: ' + upperFrag);
      assert(upperFrag.slice(3).includes('<img'), 'toUpperCase PoC must deliver XSS');

      const impLower = `
        const s = location.hash.slice(1);
        if (s.toLowerCase() === 'ADMIN') document.body.innerHTML = s;
      `;
      // Engine Layer 5 refutes the impossible branch natively (0 flows).
      const rImpLower = await taintReport.analyze(impLower, { contextUrl: 'https://example.com/' });
      assertEqual(rImpLower.flows.length, 0, 'Layer 5 must refute impossible toLowerCase() === "ADMIN" branch');

      // Reachable normalizer allowlist (`s.toLowerCase() === 'admin'`) keeps the
      // flow, and PoC synthesis proves XSS infeasible (`verdict: 'infeasible'`).
      const safeLower = `
        const s = location.hash.slice(1);
        if (s.toLowerCase() === 'admin') document.body.innerHTML = s;
      `;
      const rSafeLower = await taintReport.analyze(safeLower, { contextUrl: 'https://example.com/' });
      assertEqual(rSafeLower.flows.length, 1);
      assertEqual(rSafeLower.flows[0].poc.verdict, 'infeasible', 'toLowerCase() === "admin" must prove XSS infeasible');

      const impTrim = `
        const s = location.hash.slice(1);
        if (s.trim().startsWith(' ')) document.body.innerHTML = s;
      `;
      const rImpTrim = await taintReport.analyze(impTrim, { contextUrl: 'https://example.com/' });
      assertEqual(rImpTrim.flows.length, 0, 'Layer 5 must refute impossible trim().startsWith(" ") branch');

      const atobGuard = `
        const d = atob(location.hash.slice(1));
        if (d.startsWith('go:')) document.body.innerHTML = d.slice(3);
      `;
      const rAtob = await taintReport.analyze(atobGuard, { contextUrl: 'https://example.com/' });
      assertEqual(rAtob.flows.length, 1);
      assertEqual(rAtob.flows[0].poc.verdict, 'synthesised');
      const dec = Buffer.from(rAtob.flows[0].poc.bindings.url.slice(1), 'base64').toString('latin1');
      assert(dec.startsWith('go:'), 'guarded atob PoC must start with go:');
      assert(dec.slice(3).includes('<img'), 'guarded atob PoC must deliver XSS');
    },
  },
  {
    name: 'M23: csp-derive extracts all importScripts(...) URLs into script-src',
    async fn() {
      const res = await csp.derive(`
        importScripts('https://cdn1.example.com/a.js', 'https://cdn2.example.com/b.js');
      `);
      assert(res['script-src'].includes('https://cdn1.example.com'), 'should include cdn1 in script-src');
      assert(res['script-src'].includes('https://cdn2.example.com'), 'should include cdn2 in script-src');
    },
  },
];

module.exports = { tests };
