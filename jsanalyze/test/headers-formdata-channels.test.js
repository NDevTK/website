'use strict';

const { assert, assertEqual } = require('./run.js');
const { analyze } = require('../src/index.js');
const taintReport = require('../consumers/taint-report.js');
const fetchTrace = require('../consumers/fetch-trace.js');
const cspDerive = require('../consumers/csp-derive.js');

const tests = [
  {
    name: 'M17: live Headers (object/array init, case-insensitive get/set/append/delete, zero FPs, fetch-trace extraction)',
    async fn() {
      const code = [
        'const h = new Headers({ "X-Api-Key": "secret-123", "Accept": "application/json" });',
        'h.set("Authorization", "Bearer tok");',
        'h.append("x-api-key", "extra");',
        'document.getElementById("safe").innerHTML = h.get("accept");',
        'h.set("X-User", location.hash.slice(1));',
        'document.getElementById("vuln").innerHTML = h.get("x-user");',
        'h.delete("X-User");',
        'document.getElementById("afterDel").innerHTML = h.get("x-user") || "clean";',
        'fetch("https://hdr.example.com/v1", { method: "POST", headers: h, body: "{}" });',
      ].join('\n');
      const rep = await taintReport.analyze(code, { contextUrl: 'https://example.com/' });
      assertEqual(rep.flows.length, 1, 'only live tainted h.get("x-user") should report a flow, got ' + rep.flows.length);
      assertEqual(rep.flows[0].poc.verdict, 'synthesised', 'tainted Headers value preserves exact SMT formula');
      assert(rep.flows[0].poc.reproducer && rep.flows[0].poc.reproducer.includes('#'),
        'Headers PoC preserves location.hash delivery: ' + JSON.stringify(rep.flows[0].poc));

      const fetches = await fetchTrace.trace(code);
      assertEqual(fetches.length, 1);
      assert(fetches[0].headers, 'fetch-trace extracts live Headers');
      assertEqual(fetches[0].headers['Authorization'], 'Bearer tok');
      assertEqual(fetches[0].headers['Accept'], 'application/json');
      assertEqual(fetches[0].headers['X-Api-Key'], 'secret-123, extra');
    },
  },

  {
    name: 'M17: live FormData (zero FPs on static keys, exact taint on dynamic key, fetch-trace bodyFields)',
    async fn() {
      const code = [
        'const fd = new FormData();',
        'fd.append("role", "viewer");',
        'fd.set("bio", location.hash.slice(1));',
        'document.getElementById("safe").innerHTML = fd.get("role");',
        'document.getElementById("vuln").innerHTML = fd.get("bio");',
        'const safeFd = new FormData();',
        'safeFd.append("ok", "hello");',
        'for (const [k, v] of safeFd) { document.getElementById("loopSafe").innerHTML = v; }',
        'safeFd.forEach((v) => { document.getElementById("feSafe").innerHTML = v; });',
        'fetch("https://upload.example.com/profile", { method: "POST", body: fd });',
      ].join('\n');
      const rep = await taintReport.analyze(code, { contextUrl: 'https://example.com/' });
      assertEqual(rep.flows.length, 1, 'only tainted FormData key should report a flow, got ' + rep.flows.length);
      assertEqual(rep.flows[0].poc.verdict, 'synthesised', 'tainted FormData value preserves exact SMT formula');

      const fetches = await fetchTrace.trace(code);
      assertEqual(fetches.length, 1);
      assert(fetches[0].bodyFields, 'fetch-trace extracts FormData bodyFields');
      assertEqual(fetches[0].bodyFields.role, 'viewer');
      assert(String(fetches[0].bodyFields.bio).includes('tainted'),
        'tainted FormData field labeled in bodyFields: ' + JSON.stringify(fetches[0].bodyFields));
    },
  },

  {
    name: 'M17: XMLHttpRequest per-instance setRequestHeader & send correlation + dynamic strPattern urlPattern/queryKeys',
    async fn() {
      const code = [
        'const x1 = new XMLHttpRequest();',
        'x1.open("POST", "https://xhr1.example.com/submit");',
        'x1.setRequestHeader("Authorization", "Bearer a1");',
        'x1.setRequestHeader("Content-Type", "application/json");',
        'x1.send("{\\"a\\":1}");',
        'const x2 = new XMLHttpRequest();',
        'x2.open("PUT", "https://xhr2.example.com/other");',
        'x2.setRequestHeader("X-Custom", "only-x2");',
        'x2.send("raw-body");',
        'const id = location.hash.slice(1);',
        'fetch("https://dyn.example.com/items?id=" + id + "&page=2");',
      ].join('\n');
      const fetches = await fetchTrace.trace(code);
      const r1 = fetches.find(f => f.url === 'https://xhr1.example.com/submit');
      const r2 = fetches.find(f => f.url === 'https://xhr2.example.com/other');
      const dyn = fetches.find(f => f.api === 'fetch');
      assert(r1 && r2 && dyn, 'all 3 network calls discovered');
      assertEqual(r1.method, 'POST');
      assertEqual(r1.headers['Authorization'], 'Bearer a1');
      assertEqual(r1.headers['Content-Type'], 'application/json');
      assert(!r1.headers['X-Custom'], 'x1 headers must not leak from x2');
      assertEqual(r1.body, '{"a":1}');
      assertEqual(r2.method, 'PUT');
      assertEqual(r2.headers['X-Custom'], 'only-x2');
      assert(!r2.headers['Authorization'], 'x2 headers must not leak from x1');
      assertEqual(r2.body, 'raw-body');
      assertEqual(dyn.url, null, 'dynamic fetch keeps url === null');
      assertEqual(dyn.urlPattern, 'https://dyn.example.com/items?id=<*>&page=2');
      assert(dyn.queryKeys.includes('id') && dyn.queryKeys.includes('page'),
        'dynamic strPattern URL extracts queryKeys: ' + JSON.stringify(dyn.queryKeys));
    },
  },

  {
    name: 'M17: csp-derive scans external .css files, @import rules, CSSStyleSheet APIs, setAttributeNS, and iframe srcdoc HTML',
    async fn() {
      const files = {
        'index.html': [
          '<!DOCTYPE html><html><head>',
          '<style>@import "https://fonts.example.com/css2"; body { background: url(https://bg.example.com/p.png); }</style>',
          '</head><body>',
          '<iframe srcdoc="<img src=\'https://inner-img.example.com/a.jpg\'>"></iframe>',
          '<script src="app.js"></script>',
          '</body></html>',
        ].join('\n'),
        'theme.css': [
          '@import url("https://theme-cdn.example.com/base.css");',
          '@font-face { src: url("https://font-cdn.example.com/inter.woff2"); }',
          '.hero { background-image: url("https://img-cdn.example.com/hero.webp"); }',
        ].join('\n'),
        'app.js': [
          'const sheet = new CSSStyleSheet();',
          'sheet.replaceSync(".x { background: url(https://sheet.example.com/bg.png); }");',
          'const svgImg = document.createElementNS("http://www.w3.org/2000/svg", "image");',
          'svgImg.setAttributeNS("http://www.w3.org/1999/xlink", "href", "https://svg.example.com/icon.svg");',
        ].join('\n'),
      };
      const csp = await cspDerive.derive(files);
      assert(csp['style-src'].includes('https://fonts.example.com'),
        '@import in <style> feeds style-src: ' + JSON.stringify(csp['style-src']));
      assert(csp['style-src'].includes('https://theme-cdn.example.com'),
        '@import in external .css feeds style-src: ' + JSON.stringify(csp['style-src']));
      assert(csp['font-src'].includes('https://font-cdn.example.com'),
        'font url() in external .css feeds font-src: ' + JSON.stringify(csp['font-src']));
      assert(csp['img-src'].includes('https://img-cdn.example.com') &&
             csp['img-src'].includes('https://bg.example.com') &&
             csp['img-src'].includes('https://inner-img.example.com') &&
             csp['img-src'].includes('https://sheet.example.com'),
        'img-src includes CSS file, inline style, srcdoc img, and CSSStyleSheet url(): ' + JSON.stringify(csp['img-src']));
      assert(!csp['img-src'].includes('https://theme-cdn.example.com'),
        '@import url() must NOT leak into img-src: ' + JSON.stringify(csp['img-src']));
      assertEqual(csp['report-unsafe-inline'], true);
      assertEqual(csp.partial, false, 'external .css files must not trigger JS parse errors or partial=true');
    },
  },

  {
    name: 'M17: csp-derive locks exact origins on static-prefix dynamic URLs while keeping * for attacker-controlled hosts',
    async fn() {
      const lockedCode = [
        'const id = location.hash.slice(1);',
        'fetch("https://locked.example.com/users/" + id);',
        'fetch("/api/profile/" + id);',
      ].join('\n');
      const lockedCsp = await cspDerive.derive(lockedCode);
      assert(lockedCsp['connect-src'].includes('https://locked.example.com'),
        'locked dynamic URL prefix resolves exact origin: ' + JSON.stringify(lockedCsp['connect-src']));
      assert(!lockedCsp['connect-src'].includes('*'),
        'origin-locked prefix and /api/ path must NOT emit wildcard *: ' + JSON.stringify(lockedCsp['connect-src']));

      const unlockedCode = [
        'const host = location.hash.slice(1);',
        'fetch("https://" + host + "/users");',
      ].join('\n');
      const unlockedCsp = await cspDerive.derive(unlockedCode);
      assert(unlockedCsp['connect-src'].includes('*'),
        'attacker-controlled host prefix MUST still emit *: ' + JSON.stringify(unlockedCsp['connect-src']));
    },
  },

  {
    name: 'M17: in-page MessageChannel and BroadcastChannel propagate exact source formulas to peer listeners',
    async fn() {
      const mcCode = [
        'const mc = new MessageChannel();',
        'mc.port2.onmessage = (ev) => { document.getElementById("a").innerHTML = ev.data; };',
        'mc.port1.postMessage(location.hash.slice(1));',
      ].join('\n');
      const mcRep = await taintReport.analyze(mcCode, { contextUrl: 'https://example.com/' });
      const hashFlow = mcRep.flows.find(f =>
        f.poc && f.poc.verdict === 'synthesised' &&
        f.poc.reproducer && f.poc.reproducer.includes('#')
      );
      assert(hashFlow,
        'MessageChannel port1.postMessage(location.hash) synthesizes direct URL fragment PoC: ' +
        JSON.stringify(mcRep.flows.map(f => f.poc)));

      const bcCode = [
        'const tx = new BroadcastChannel("sync-bus");',
        'const rx = new BroadcastChannel("sync-bus");',
        'tx.postMessage(location.hash.slice(1));',
        'rx.addEventListener("message", (ev) => { document.getElementById("b").innerHTML = ev.data; });',
      ].join('\n');
      const bcRep = await taintReport.analyze(bcCode, { contextUrl: 'https://example.com/' });
      const bcHashFlow = bcRep.flows.find(f =>
        f.poc && f.poc.verdict === 'synthesised' &&
        f.poc.reproducer && f.poc.reproducer.includes('#')
      );
      assert(bcHashFlow,
        'BroadcastChannel cross-instance postMessage(location.hash) synthesizes direct URL fragment PoC: ' +
        JSON.stringify(bcRep.flows.map(f => f.poc)));
    },
  },
];

module.exports = { tests };
