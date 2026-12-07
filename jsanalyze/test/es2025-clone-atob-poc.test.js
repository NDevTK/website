'use strict';

const { assert, assertEqual } = require('./run.js');
const { analyze } = require('../src/index.js');
const taintReport = require('../consumers/taint-report.js');
const fetchTrace = require('../consumers/fetch-trace.js');
const cspDerive = require('../consumers/csp-derive.js');

const tests = [
  {
    name: 'M18: ES2025 Promise.try propagates both fulfilled values and synchronously thrown rejections',
    async fn() {
      const code = [
        'Promise.try(() => location.hash.slice(1)).then(v => { document.getElementById("ok").innerHTML = v; });',
        'Promise.try(() => { throw new Error(location.hash.slice(1)); }).catch(e => { document.getElementById("err").innerHTML = e.message; });',
        'Promise.try((a, b) => a + b, "safe:", "ok").then(v => { document.getElementById("safe").innerHTML = v; });',
      ].join('\n');
      const rep = await taintReport.analyze(code, { contextUrl: 'https://example.com/' });
      assertEqual(rep.flows.length, 2, 'Promise.try resolve + throw-catch should report exactly 2 flows, got ' + rep.flows.length);
      for (const f of rep.flows) {
        assertEqual(f.poc.verdict, 'synthesised');
        assert(f.poc.reproducer.includes('https://example.com/#<img src=x onerror=alert(1)>'),
          'browser-exact # prefix in Promise.try PoC: ' + f.poc.reproducer);
      }
    },
  },

  {
    name: 'M18: deep cycle-safe structuredClone eliminates FPs on safe fields and prevents aliasing mutations',
    async fn() {
      const code = [
        'const orig = { a: "safe", nested: { b: location.hash.slice(1), ok: "clean" } };',
        'const clone = structuredClone(orig);',
        'clone.a = location.hash.slice(1);',
        'document.getElementById("origA").innerHTML = orig.a;',
        'document.getElementById("cloneOk").innerHTML = clone.nested.ok;',
        'document.getElementById("cloneB").innerHTML = clone.nested.b;',
      ].join('\n');
      const rep = await taintReport.analyze(code, { contextUrl: 'https://example.com/' });
      assertEqual(rep.flows.length, 1, 'only clone.nested.b should report a flow (orig.a and clone.nested.ok stay clean), got ' + rep.flows.length);
      assertEqual(rep.flows[0].poc.verdict, 'synthesised');
      assert(rep.flows[0].poc.reproducer.includes('https://example.com/#<img src=x onerror=alert(1)>'),
        'structuredClone preserves exact SMT formula: ' + rep.flows[0].poc.reproducer);
    },
  },

  {
    name: 'M18: ES2022/ES2023 Array.at, toReversed, with, toSpliced, and Promise.allSettled stay exact without FPs',
    async fn() {
      const code = [
        'const a = ["safe", location.hash.slice(1)];',
        'document.getElementById("s1").innerHTML = a.at(0);',
        'document.getElementById("v1").innerHTML = a.at(-1);',
        'document.getElementById("s2").innerHTML = a.toReversed()[1];',
        'document.getElementById("v2").innerHTML = a.toReversed()[0];',
        'document.getElementById("s3").innerHTML = a.with(1, "clean")[1];',
        'document.getElementById("v3").innerHTML = a.with(0, location.hash.slice(1))[0];',
        'document.getElementById("s4").innerHTML = a.toSpliced(1, 1, "clean")[1];',
        'Promise.allSettled([Promise.resolve("safe"), Promise.resolve(location.hash.slice(1))]).then(res => {',
        '  document.getElementById("s5").innerHTML = res[0].value;',
        '  document.getElementById("v4").innerHTML = res[1].value;',
        '});',
      ].join('\n');
      const trace = await analyze(code);
      assertEqual(trace.taintFlows.length, 4,
        'exact 4 tainted elements should fire with 0 FPs on safe elements, got ' + trace.taintFlows.length);
    },
  },

  {
    name: 'M18: WHATWG URL.parse & URL.canParse resolve live URLs for PoCs, fetch-trace, and CSP',
    async fn() {
      const code = [
        'const u = URL.parse(location.href);',
        'if (u) document.body.innerHTML = u.searchParams.get("q");',
        'const safe = URL.parse("/v2/data?x=1", "https://parsed.example.com");',
        'if (safe) {',
        '  document.getElementById("safe").innerHTML = safe.pathname;',
        '  fetch(safe);',
        '}',
      ].join('\n');
      const rep = await taintReport.analyze(code, { contextUrl: 'https://example.com/' });
      assertEqual(rep.flows.length, 1, 'only tainted URL.parse(location.href) should report a flow');
      assertEqual(rep.flows[0].poc.verdict, 'synthesised');
      assert(rep.flows[0].poc.reproducer.includes('?q='),
        'URL.parse searchParams PoC delivers via ?q= parameter: ' + rep.flows[0].poc.reproducer);

      const fetches = await fetchTrace.trace(code);
      assert(fetches.some(f => f.url === 'https://parsed.example.com/v2/data?x=1'),
        'URL.parse(rel, base) resolves exact URL in fetch-trace: ' + JSON.stringify(fetches.map(f => f.url)));
      const csp = await cspDerive.derive(code);
      assert(csp['connect-src'].includes('https://parsed.example.com') && !csp['connect-src'].includes('*'),
        'URL.parse resolves exact CSP origin without wildcard: ' + JSON.stringify(csp['connect-src']));
    },
  },

  {
    name: 'M18: two-step SMT Base64 solver synthesizes real browser-executable PoCs for direct, guarded, and nested atob()',
    async fn() {
      // 1. Concrete safe atob() has zero flows.
      const safeRep = await taintReport.analyze('document.body.innerHTML = atob("aGVsbG8=");');
      assertEqual(safeRep.flows.length, 0, 'concrete atob("aGVsbG8=") is clean');

      // 2. Direct atob(location.hash.slice(1)) produces exact Base64 PoC with browser # prefix.
      const r1 = await taintReport.analyze(
        'document.body.innerHTML = atob(location.hash.slice(1));',
        { contextUrl: 'https://example.com/' }
      );
      assertEqual(r1.flows.length, 1);
      assertEqual(r1.flows[0].poc.verdict, 'synthesised');
      const m1 = r1.flows[0].poc.reproducer.match(/https:\/\/example\.com\/#([^"]+)/);
      assert(m1, 'direct atob PoC has # fragment: ' + r1.flows[0].poc.reproducer);
      assertEqual(Buffer.from(m1[1], 'base64').toString('latin1'), '<img src=x onerror=alert(1)>',
        'direct atob PoC Base64-decodes to exact XSS payload');

      // 3. Guarded prefix + wrapper: `if (raw.startsWith("b64:")) el.innerHTML = "<div>" + atob(raw.slice(4)) + "</div>"`
      const r2 = await taintReport.analyze(
        'const raw = location.hash.slice(1); if (raw.startsWith("b64:")) { document.body.innerHTML = "<div>" + atob(raw.slice(4)) + "</div>"; }',
        { contextUrl: 'https://example.com/' }
      );
      assertEqual(r2.flows.length, 1);
      assertEqual(r2.flows[0].poc.verdict, 'synthesised');
      const m2 = r2.flows[0].poc.reproducer.match(/https:\/\/example\.com\/#([^"]+)/);
      assert(m2 && m2[1].startsWith('b64:'),
        'guarded atob PoC satisfies b64: prefix cleanly after #: ' + r2.flows[0].poc.reproducer);
      assert(Buffer.from(m2[1].slice(4), 'base64').toString('latin1').includes('<img src=x onerror=alert(1)>'),
        'guarded atob PoC decodes to XSS payload');

      // 4. Nested atob(atob(location.hash.slice(1))) produces double-Base64 PoC!
      const r3 = await taintReport.analyze(
        'document.body.innerHTML = atob(atob(location.hash.slice(1)));',
        { contextUrl: 'https://example.com/' }
      );
      assertEqual(r3.flows.length, 1);
      assertEqual(r3.flows[0].poc.verdict, 'synthesised');
      const m3 = r3.flows[0].poc.reproducer.match(/https:\/\/example\.com\/#([^"]+)/);
      assert(m3, 'nested atob PoC has # fragment');
      const once = Buffer.from(m3[1], 'base64').toString('latin1');
      const twice = Buffer.from(once, 'base64').toString('latin1');
      assertEqual(twice, '<img src=x onerror=alert(1)>',
        'nested atob(atob(...)) PoC double-decodes to exact XSS payload');
    },
  },
];

module.exports = { tests };
