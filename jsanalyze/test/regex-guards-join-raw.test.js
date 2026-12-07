'use strict';

const { assert, assertEqual } = require('./run.js');
const { analyze } = require('../src/index.js');
const taintReport = require('../consumers/taint-report.js');

const tests = [
  {
    name: 'M24: RegExp.prototype.test anchored protocol guards prove javascript: infeasible while missing ^ synthesizes comment bypass',
    async fn() {
      const anchored = `
        const u = location.hash.slice(1);
        if (/^https:\\/\\//.test(u)) location.href = u;
      `;
      const r1 = await taintReport.analyze(anchored, { contextUrl: 'https://example.com/' });
      assertEqual(r1.flows.length, 1);
      assertEqual(r1.flows[0].poc.verdict, 'infeasible', '/^https:\\/\\// must prove javascript: infeasible');

      const anchoredCi = `
        const u = location.hash.slice(1);
        if (/^https?:\\/\\//i.test(u)) location.href = u;
      `;
      const r2 = await taintReport.analyze(anchoredCi, { contextUrl: 'https://example.com/' });
      assertEqual(r2.flows.length, 1);
      assertEqual(r2.flows[0].poc.verdict, 'infeasible', '/^https?:\\/\\//i must prove javascript: infeasible');

      // Classic security bug: developer forgot leading `^` anchor!
      const missingAnchor = `
        const u = location.hash.slice(1);
        if (/https:\\/\\//.test(u)) location.href = u;
      `;
      const r3 = await taintReport.analyze(missingAnchor, { contextUrl: 'https://example.com/' });
      assertEqual(r3.flows.length, 1);
      assertEqual(r3.flows[0].poc.verdict, 'synthesised', 'missing ^ anchor must synthesize real bypass PoC');
      const urlVal = r3.flows[0].poc.bindings.url.slice(1);
      assert(urlVal.startsWith('javascript:alert(1)//'), 'bypass must execute javascript: comment URL: ' + urlVal);
      assert(/https:\/\//.test(urlVal), 'bypass must satisfy /https:\\/\\//.test(urlVal): ' + urlVal);
    },
  },
  {
    name: 'M24: anchored single-line validation regexes refine sanitizedFor cleanly while preserving else & multiline m bypasses',
    async fn() {
      const okBranch = `
        const s = location.hash.slice(1);
        if (/^[a-z0-9_-]+$/i.test(s)) {
          document.body.innerHTML = s;
          location.href = s;
        }
      `;
      const tOk = await analyze(okBranch);
      assertEqual(tOk.taintFlows.length, 0, 'anchored /^[a-z0-9_-]+$/i must sanitize html and navigation on true branch');

      const earlyReturn = `
        const s = location.hash.slice(1);
        if (!/^[a-z0-9_-]+$/i.test(s)) return;
        document.body.innerHTML = s;
      `;
      const tEarly = await analyze(earlyReturn);
      assertEqual(tEarly.taintFlows.length, 0, 'early-return !/^[a-z0-9_-]+$/i guard must refine fall-through');

      const digitsCode = `
        const id = location.hash.slice(1);
        if (/^\\d+$/.test(id)) eval('fn_' + id + '()');
      `;
      const tDigits = await analyze(digitsCode);
      assertEqual(tDigits.taintFlows.length, 0, 'digits-only /^\\d+$/ must sanitize code sink');

      // Multiline `m` flag allows newline bypass (`abc\n<img...>`) — MUST STILL REPORT!
      const multiBypass = `
        const s = location.hash.slice(1);
        if (/^[a-z0-9_-]+$/im.test(s)) document.body.innerHTML = s;
      `;
      const tMulti = await analyze(multiBypass);
      assertEqual(tMulti.taintFlows.length, 1, 'multiline m flag regex must NOT suppress XSS finding');

      // Else branch MUST stay unsanitized!
      const elseBranch = `
        const s = location.hash.slice(1);
        if (/^[a-z0-9_-]+$/i.test(s)) {
          document.getElementById('a').innerHTML = s;
        } else {
          document.getElementById('b').innerHTML = s;
        }
      `;
      const tElse = await analyze(elseBranch);
      assertEqual(tElse.taintFlows.length, 1, 'only the else branch should report a flow');
    },
  },
  {
    name: 'M24: prefix regex /^go:/, negated class /^[^<>]+$/, and negated /<|>/ synthesize exact constraint-satisfying PoCs',
    async fn() {
      const prefCode = `
        const s = location.hash.slice(1);
        if (/^go:/.test(s)) document.body.innerHTML = s.slice(3);
      `;
      const rPref = await taintReport.analyze(prefCode, { contextUrl: 'https://example.com/' });
      assertEqual(rPref.flows.length, 1);
      assertEqual(rPref.flows[0].poc.verdict, 'synthesised');
      const pFrag = rPref.flows[0].poc.bindings.url.slice(1);
      assert(/^go:/.test(pFrag), 'prefix PoC must match /^go:/: ' + pFrag);
      assert(pFrag.slice(3).includes('<img'), 'prefix PoC must deliver XSS');

      const negClassCode = `
        const s = location.hash.slice(1);
        if (/^[^<>]+$/.test(s)) document.body.innerHTML = '<a title="' + s + '">x</a>';
      `;
      const rNegClass = await taintReport.analyze(negClassCode, { contextUrl: 'https://example.com/' });
      assertEqual(rNegClass.flows.length, 1);
      assertEqual(rNegClass.flows[0].poc.verdict, 'synthesised');
      const ncFrag = rNegClass.flows[0].poc.bindings.url.slice(1);
      assert(/^[^<>]+$/.test(ncFrag), 'negated-class PoC must contain no < or >: ' + ncFrag);
      assert(ncFrag.includes('"'), 'negated-class PoC should synthesize attribute breakout');

      const negAltCode = `
        const s = location.hash.slice(1);
        if (/<|>/.test(s)) return;
        document.body.innerHTML = '<a title="' + s + '">x</a>';
      `;
      const rNegAlt = await taintReport.analyze(negAltCode, { contextUrl: 'https://example.com/' });
      assertEqual(rNegAlt.flows.length, 1);
      assertEqual(rNegAlt.flows[0].poc.verdict, 'synthesised');
      const naFrag = rNegAlt.flows[0].poc.bindings.url.slice(1);
      assert(!/<|>/.test(naFrag), 'negated /<|>/ PoC must contain no < or >: ' + naFrag);
      assert(naFrag.includes('"'), 'negated /<|>/ PoC should synthesize attribute breakout');

      // Body context: a `<`/`>`-free value is plain text → no executing PoC.
      const bodyCode = `
        const s = location.hash.slice(1);
        if (/^[^<>]+$/.test(s)) document.body.innerHTML = s;
      `;
      const rBody = await taintReport.analyze(bodyCode, { contextUrl: 'https://example.com/' });
      assertEqual(rBody.flows.length, 1);
      assert(rBody.flows[0].poc.verdict !== 'synthesised',
        'body-context <>-free value must not claim a PoC: ' + JSON.stringify(rBody.flows[0].poc.bindings));
    },
  },
  {
    name: 'M24: Array.prototype.join, String.raw, and TextEncoder/TextDecoder preserve exact SMT formulas without FPs',
    async fn() {
      const joinCode = `
        const arr = ['<b>', location.hash.slice(1), '</b>'];
        document.body.innerHTML = arr.join('');
      `;
      const rJoin = await taintReport.analyze(joinCode, { contextUrl: 'https://example.com/' });
      assertEqual(rJoin.flows.length, 1);
      assertEqual(rJoin.flows[0].poc.verdict, 'synthesised');
      assert(rJoin.flows[0].poc.bindings.url.startsWith('#'), 'Array.join PoC must keep exact # fragment binding');

      const rawTainted = 'document.body.innerHTML = String.raw`<div>${location.hash.slice(1)}</div>`;';
      const rRaw = await taintReport.analyze(rawTainted, { contextUrl: 'https://example.com/' });
      assertEqual(rRaw.flows.length, 1);
      assertEqual(rRaw.flows[0].poc.verdict, 'synthesised');
      assert(rRaw.flows[0].poc.bindings.url.startsWith('#'), 'String.raw PoC must keep exact # fragment binding');

      const rawSafe = 'document.body.innerHTML = String.raw`<div>safe</div>`;';
      const tRawSafe = await analyze(rawSafe);
      assertEqual(tRawSafe.taintFlows.length, 0, 'safe String.raw template must have 0 flows');

      const codecCode = `
        const enc = new TextEncoder().encode(location.hash.slice(1));
        const dec = new TextDecoder().decode(enc);
        document.body.innerHTML = dec;
      `;
      const rCodec = await taintReport.analyze(codecCode, { contextUrl: 'https://example.com/' });
      assertEqual(rCodec.flows.length, 1);
      assertEqual(rCodec.flows[0].poc.verdict, 'synthesised');
      assert(rCodec.flows[0].poc.bindings.url.startsWith('#'), 'TextEncoder/TextDecoder PoC must keep exact # fragment binding');
    },
  },
];

module.exports = { tests };
