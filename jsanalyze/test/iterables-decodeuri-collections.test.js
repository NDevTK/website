'use strict';

const assert = require('assert');
const { analyze } = require('../src/index.js');
const taintReport = require('../consumers/taint-report.js');
const { assertEqual } = require('./run.js');

const tests = [
  {
    name: 'Object.fromEntries(new URLSearchParams(location.search)) attributes exact ?q= PoCs and preserves concrete overrides',
    fn: async () => {
      const code = `
        const params = new URLSearchParams(location.search);
        params.set('safe', 'hello');
        const obj = Object.fromEntries(params);
        document.getElementById('a').innerHTML = obj.safe;
        document.getElementById('b').innerHTML = obj.q;
        document.getElementById('c').innerHTML = obj['term'];
      `;
      const report = await taintReport.analyze(code, { contextUrl: 'https://example.com/' });
      const htmlFlows = report.flows.filter(f => f.sink.prop === 'innerHTML');
      assertEqual(htmlFlows.length, 2, 'only obj.q and obj["term"] should be reported (obj.safe is concrete)');
      const paramsFound = new Set();
      for (const f of htmlFlows) {
        assert(f.poc && f.poc.verdict === 'synthesised', 'PoC should synthesize for ' + f.sink.prop);
        for (const d of f.poc.deliveries) {
          if (d.queryParam) paramsFound.add(d.queryParam);
        }
        assert(f.poc.reproducer && f.poc.reproducer.includes('?'), 'reproducer should contain query string');
      }
      assert(paramsFound.has('q'), 'should attribute queryParam q');
      assert(paramsFound.has('term'), 'should attribute queryParam term');
    },
  },
  {
    name: 'Object.fromEntries(FormData) eliminates FPs on safe FormData and preserves exact formulas on tainted FormData',
    fn: async () => {
      const safeCode = `
        const fd = new FormData();
        fd.append('title', 'Welcome');
        const obj = Object.fromEntries(fd);
        document.body.innerHTML = obj.title;
      `;
      const safeTrace = await analyze(safeCode);
      assertEqual(safeTrace.taintFlows.length, 0, 'safe FormData through Object.fromEntries must have 0 flows');

      const taintedCode = `
        const fd = new FormData();
        fd.append('msg', location.hash.slice(1));
        const obj = Object.fromEntries(fd);
        document.body.innerHTML = obj.msg;
      `;
      const report = await taintReport.analyze(taintedCode, { contextUrl: 'https://example.com/' });
      assertEqual(report.flows.length, 1, 'tainted FormData field should flow to innerHTML');
      assertEqual(report.flows[0].poc.verdict, 'synthesised', 'exact formula should survive FormData -> Object.fromEntries');
      assert(
        report.flows[0].poc.bindings.url && report.flows[0].poc.bindings.url.startsWith('#'),
        'PoC should bind fragment starting with #'
      );

      const formCode = `
        const form = document.querySelector('form');
        const obj = Object.fromEntries(new FormData(form));
        document.body.innerHTML = obj.bio;
      `;
      const formTrace = await analyze(formCode);
      assert(formTrace.taintFlows.length >= 1, 'FormData(form) through Object.fromEntries should stay tainted');
    },
  },
  {
    name: 'Spread [...params] / [...fd] and Array.from(params / fd) preserve pair taint and avoid FPs on concrete entries',
    fn: async () => {
      const code = `
        const safeFd = new FormData();
        safeFd.append('k', 'plain');
        const safePairs = [...safeFd];
        document.getElementById('s1').innerHTML = safePairs[0][1];
        const safeArr = Array.from(safeFd);
        document.getElementById('s2').innerHTML = safeArr[0][1];

        const p = new URLSearchParams(location.search);
        const pairs1 = [...p];
        document.getElementById('t1').innerHTML = pairs1[0][1];
        const pairs2 = Array.from(p);
        document.getElementById('t2').innerHTML = pairs2[0][1];
      `;
      const trace = await analyze(code);
      const htmlFlows = trace.taintFlows.filter(f => f.sink.prop === 'innerHTML');
      assertEqual(htmlFlows.length, 2, 'only URLSearchParams spread & Array.from should flow (safe FormData = 0 FPs)');
    },
  },
  {
    name: 'HTMLCollection named property, bracket, and namedItem() access narrow to innerType',
    fn: async () => {
      const code = `
        const h = location.hash;
        document.forms['login'].action = h;
        document.forms.signup.action = h;
        document.forms.namedItem('reset').action = h;
        document.images['hero'].src = h;
        document.images.logo.src = h;
        document.images.namedItem('avatar').src = h;
      `;
      const trace = await analyze(code);
      const actionFlows = trace.taintFlows.filter(f => f.sink.kind === 'url' && f.sink.prop === 'action');
      assertEqual(actionFlows.length, 3, 'all 3 named HTMLFormElement accesses should hit url/action sink');
      const imgFlows = trace.taintFlows.filter(f => f.sink.prop === 'src');
      assertEqual(imgFlows.length, 0, 'named HTMLImageElement.src accesses must not trigger XSS flows');
    },
  },
  {
    name: 'decodeURIComponent & decodeURI concrete evaluation plus guarded %3C and raw-< SMT PoC synthesis',
    fn: async () => {
      // Concrete evaluation: decodeURIComponent / decodeURI preserve exact ECMA-262 behavior.
      const concreteCode = `
        const a = decodeURIComponent('%3Cimg%3E');
        const b = decodeURI('a%20b%26c');
        if (a === '<img>' && b === 'a b%26c') {
          document.body.innerHTML = location.hash;
        }
        const bad = decodeURIComponent('%ZZ');
        document.getElementById('safe').innerHTML = bad;
      `;
      const cTrace = await analyze(concreteCode);
      assertEqual(cTrace.taintFlows.length, 1, 'concrete decodeURIComponent/decodeURI branch should stay reachable and bad %ZZ must not crash');

      // Guard requiring percent-encoded %3C in raw fragment:
      const pctCode = `
        const raw = location.hash.slice(1);
        if (raw.includes('%3C')) {
          document.body.innerHTML = decodeURIComponent(raw);
        }
      `;
      const pctRep = await taintReport.analyze(pctCode, { contextUrl: 'https://example.com/' });
      assertEqual(pctRep.flows.length, 1, 'guarded %3C decodeURIComponent flow should be found');
      assertEqual(pctRep.flows[0].poc.verdict, 'synthesised', 'guarded %3C decodeURIComponent PoC should synthesize');
      const pctFrag = pctRep.flows[0].poc.bindings.url.slice(1);
      assert(pctFrag.includes('%3C'), 'synthesized raw fragment must satisfy %3C guard: ' + pctFrag);
      assert(decodeURIComponent(pctFrag).includes('<img'), 'decoded fragment must carry XSS payload');

      // Guard requiring raw unescaped '<' in fragment (raw fallback):
      const rawCode = `
        const raw = location.hash.slice(1);
        if (raw.startsWith('<')) {
          document.body.innerHTML = decodeURIComponent(raw);
        }
      `;
      const rawRep = await taintReport.analyze(rawCode, { contextUrl: 'https://example.com/' });
      assertEqual(rawRep.flows.length, 1, 'guarded raw-< decodeURIComponent flow should be found');
      assertEqual(rawRep.flows[0].poc.verdict, 'synthesised', 'guarded raw-< decodeURIComponent PoC should synthesize');
      const rawFrag = rawRep.flows[0].poc.bindings.url.slice(1);
      assert(rawFrag.startsWith('<'), 'synthesized raw fragment must start with <: ' + rawFrag);
      assert(decodeURIComponent(rawFrag).includes('<img'), 'decoded raw fragment must carry XSS payload');
    },
  },
  {
    name: 'Composed JSON.parse(decodeURIComponent(...)) and atob(decodeURIComponent(...)) SMT PoCs execute end-to-end',
    fn: async () => {
      const jsonUriCode = `
        const obj = JSON.parse(decodeURIComponent(location.hash.slice(1)));
        if (obj.mode === 'rich') {
          document.body.innerHTML = obj.html;
        }
      `;
      const jsonRep = await taintReport.analyze(jsonUriCode, { contextUrl: 'https://example.com/' });
      assertEqual(jsonRep.flows.length, 1, 'JSON.parse(decodeURIComponent(...)) flow should be found');
      assertEqual(jsonRep.flows[0].poc.verdict, 'synthesised', 'JSON.parse(decodeURIComponent(...)) PoC should synthesize');
      const jFrag = jsonRep.flows[0].poc.bindings.url.slice(1);
      const parsed = JSON.parse(decodeURIComponent(jFrag));
      assertEqual(parsed.mode, 'rich', 'decoded JSON must satisfy mode === "rich"');
      assert(String(parsed.html).includes('<img'), 'decoded JSON html must carry XSS payload');

      const nestedCode = `
        const out = atob(decodeURIComponent(location.hash.slice(1)));
        document.body.innerHTML = out;
      `;
      const nestedRep = await taintReport.analyze(nestedCode, { contextUrl: 'https://example.com/' });
      assertEqual(nestedRep.flows.length, 1, 'atob(decodeURIComponent(...)) flow should be found');
      assertEqual(nestedRep.flows[0].poc.verdict, 'synthesised', 'atob(decodeURIComponent(...)) PoC should synthesize');
      const nFrag = nestedRep.flows[0].poc.bindings.url.slice(1);
      const decoded = Buffer.from(decodeURIComponent(nFrag), 'base64').toString('latin1');
      assert(decoded.includes('<img'), 'double-decoded atob(decodeURIComponent(frag)) must carry XSS payload');

      const revCode = `
        const out = decodeURIComponent(atob(location.hash.slice(1)));
        document.body.innerHTML = out;
      `;
      const revRep = await taintReport.analyze(revCode, { contextUrl: 'https://example.com/' });
      assertEqual(revRep.flows.length, 1, 'decodeURIComponent(atob(...)) flow should be found');
      assertEqual(revRep.flows[0].poc.verdict, 'synthesised', 'decodeURIComponent(atob(...)) PoC should synthesize');
      const rFrag = revRep.flows[0].poc.bindings.url.slice(1);
      const revDecoded = decodeURIComponent(Buffer.from(rFrag, 'base64').toString('latin1'));
      assert(revDecoded.includes('<img'), 'decodeURIComponent(atob(frag)) must carry XSS payload');
    },
  },
  {
    name: 'Live new URLSearchParams(init) handles concrete query strings and object literals without false positives',
    fn: async () => {
      const code = `
        const empty = new URLSearchParams();
        empty.set('k', 'plain');
        document.getElementById('a').innerHTML = empty.get('k');

        const parsed = new URLSearchParams('?a=hello&b=world');
        document.getElementById('b').innerHTML = parsed.get('a');

        const mixed = new URLSearchParams({ safe: 'ok', evil: location.hash.slice(1) });
        document.getElementById('c').innerHTML = mixed.get('safe');
        document.getElementById('d').innerHTML = mixed.get('evil');
      `;
      const trace = await analyze(code);
      assertEqual(trace.taintFlows.length, 1, 'only mixed.get("evil") should produce a taint flow');
    },
  },
];

module.exports = { tests };
