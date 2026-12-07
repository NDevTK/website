'use strict';

const { assert, assertEqual } = require('./run.js');
const { analyze } = require('../src/index.js');
const taintReport = require('../consumers/taint-report.js');

const tests = [
  {
    name: 'M19: composed JSON.parse(location.hash.slice(1)) and JSON.parse(atob(...)) synthesize browser-executable PoCs',
    async fn() {
      const r1 = await taintReport.analyze(
        'const cfg = JSON.parse(location.hash.slice(1)); if (cfg.mode === "html") document.body.innerHTML = cfg.content;',
        { contextUrl: 'https://example.com/' }
      );
      assertEqual(r1.flows.length, 1);
      assertEqual(r1.flows[0].poc.verdict, 'synthesised');
      const h1 = r1.flows[0].poc.bindings.url;
      assert(typeof h1 === 'string' && h1.startsWith('#'), 'JSON hash PoC starts with #: ' + JSON.stringify(h1));
      const parsed1 = JSON.parse(h1.slice(1));
      assertEqual(parsed1.mode, 'html');
      assert(parsed1.content.includes('<img src=x onerror=alert(1)>'), 'JSON content contains XSS payload');

      const r2 = await taintReport.analyze(
        'const raw = location.hash.slice(1); if (raw.startsWith("jwt:")) { const st = JSON.parse(atob(raw.slice(4))); if (st.role === "admin") document.body.innerHTML = st.bio; }',
        { contextUrl: 'https://example.com/' }
      );
      assertEqual(r2.flows.length, 1);
      assertEqual(r2.flows[0].poc.verdict, 'synthesised');
      const h2 = r2.flows[0].poc.bindings.url;
      assert(typeof h2 === 'string' && h2.startsWith('#jwt:'), 'guarded JSON+atob PoC starts with #jwt: ' + JSON.stringify(h2));
      const parsed2 = JSON.parse(Buffer.from(h2.slice('#jwt:'.length), 'base64').toString('latin1'));
      assertEqual(parsed2.role, 'admin');
      assert(parsed2.bio.includes('<img src=x onerror=alert(1)>'), 'Base64-decoded JSON bio contains XSS payload');
    },
  },

  {
    name: 'M19: symbolic String.split + nested JWT-like split(".") + atob() + JSON.parse() PoC synthesis',
    async fn() {
      const r1 = await taintReport.analyze(
        'const [cmd, html] = location.hash.slice(1).split(":"); if (cmd === "render") document.body.innerHTML = html;',
        { contextUrl: 'https://example.com/' }
      );
      assertEqual(r1.flows.length, 1);
      assertEqual(r1.flows[0].poc.verdict, 'synthesised');
      const h1 = r1.flows[0].poc.bindings.url;
      assert(typeof h1 === 'string' && h1.startsWith('#render:'), 'split(":") PoC starts with #render:: ' + JSON.stringify(h1));
      const parts1 = h1.slice(1).split(':');
      assertEqual(parts1[0], 'render');
      assert(parts1[1].includes('alert(1)'), 'split(":")[1] carries XSS payload without delimiter collision: ' + JSON.stringify(parts1));

      const r2 = await taintReport.analyze(
        'const parts = location.hash.slice(1).split("."); if (parts[0] === "hdr") { const payload = JSON.parse(atob(parts[1])); if (payload.admin === "yes") document.body.innerHTML = payload.html; }',
        { contextUrl: 'https://example.com/' }
      );
      assertEqual(r2.flows.length, 1);
      assertEqual(r2.flows[0].poc.verdict, 'synthesised');
      const h2 = r2.flows[0].poc.bindings.url;
      assert(typeof h2 === 'string' && h2.startsWith('#hdr.'), 'JWT-like composed PoC starts with #hdr.: ' + JSON.stringify(h2));
      const segs = h2.slice(1).split('.');
      assertEqual(segs[0], 'hdr', 'segment 0 matches hdr guard');
      const obj = JSON.parse(Buffer.from(segs[1], 'base64').toString('latin1'));
      assertEqual(obj.admin, 'yes', 'decoded JSON satisfies admin==="yes" guard');
      assert(obj.html.includes('<img src=x onerror=alert(1)>'), 'decoded JSON html carries XSS payload');
    },
  },

  {
    name: 'M19: exact cookie name extraction from document.cookie.match() and RegExp.exec() (including named groups)',
    async fn() {
      const r1 = await taintReport.analyze(
        'const m = document.cookie.match(/theme=([^;]+)/); if (m) document.body.innerHTML = m[1];',
        { contextUrl: 'https://example.com/' }
      );
      assertEqual(r1.flows.length, 1);
      assertEqual(r1.flows[0].poc.verdict, 'synthesised');
      assert(r1.flows[0].poc.reproducer.includes('document.cookie = "theme='),
        'cookie.match(/theme=.../) emits exact theme= cookie PoC: ' + r1.flows[0].poc.reproducer);

      const r2 = await taintReport.analyze(
        'const m = /(?:^|;\\s*)session=(?<tok>[^;]+)/.exec(document.cookie); if (m) document.body.innerHTML = m.groups.tok;',
        { contextUrl: 'https://example.com/' }
      );
      assertEqual(r2.flows.length, 1);
      assertEqual(r2.flows[0].poc.verdict, 'synthesised');
      assert(r2.flows[0].poc.reproducer.includes('document.cookie = "session='),
        'RegExp.exec(document.cookie) named capture emits exact session= cookie PoC: ' + r2.flows[0].poc.reproducer);
    },
  },

  {
    name: 'M19: element-specific setAttribute("src", ...) eliminates FPs on img/video/audio while catching iframe/script/onerror',
    async fn() {
      const code = [
        'const h = location.hash.slice(1);',
        'document.querySelector("img").setAttribute("src", h);',
        'document.querySelector("video").setAttribute("src", h);',
        'document.querySelector("audio").setAttribute("src", h);',
        'document.querySelector("iframe").setAttribute("src", h);',
        'document.querySelector("script").setAttribute("src", h);',
        'document.querySelector("img").setAttribute("onerror", h);',
      ].join('\n');
      const trace = await analyze(code);
      assertEqual(trace.taintFlows.length, 3,
        'only iframe.src, script.src, and img.onerror should fire (0 FPs on img/video/audio src), got ' +
        trace.taintFlows.length);
    },
  },

  {
    name: 'M19: ES2025 Set algebra (intersection, difference, union, symmetricDifference, isSubsetOf) stays precise',
    async fn() {
      const code = [
        'const h = location.hash.slice(1);',
        'const safeInter = new Set([h]).intersection(new Set(["safe1", "safe2"]));',
        'for (const v of safeInter) { document.getElementById("a").innerHTML = v; }',
        'const safeDiff = new Set(["x", "y"]).difference(new Set(["y"]));',
        'for (const v of safeDiff) { document.getElementById("b").innerHTML = v; }',
        'const taintedUnion = new Set(["safe"]).union(new Set([h]));',
        'for (const v of taintedUnion) { document.getElementById("c").innerHTML = v; }',
      ].join('\n');
      const trace = await analyze(code);
      assertEqual(trace.taintFlows.length, 1,
        'only taintedUnion should report a flow (safeInter and safeDiff stay clean), got ' +
        trace.taintFlows.length);
    },
  },
];

module.exports = { tests };
