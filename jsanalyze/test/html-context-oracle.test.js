'use strict';

const { assert, assertEqual } = require('./run.js');
const taintReport = require('../consumers/taint-report.js');
const Oracle = require('../consumers/poc-oracle.js');

const CTX = { contextUrl: 'https://example.com/' };

async function poc(code) {
  const r = await taintReport.analyze(code, CTX);
  assertEqual(r.flows.length, 1, 'expected exactly 1 flow for: ' + code);
  return r.flows[0].poc;
}

const tests = [
  {
    name: 'M26: segment-alphabet NFA soundly proves tag payloads impossible through escapers & guards',
    fn() {
      const val = '(str.++ (str.++ "<div>" (str.replace_all |x| "<" "&lt;")) "</div>")';
      assert(Oracle.segmentAlphabetForbidsPayload(val, '<img src=x onerror=alert(1)>', 'contains', null),
        '<img> cannot occur: only literal < are followed by div / /div');
      assert(!Oracle.segmentAlphabetForbidsPayload(val, '" onerror="alert(1)', 'contains', null),
        'quote payload can occur inside escaped segment');
      assert(!Oracle.segmentAlphabetForbidsPayload(val, '<div>', 'contains', null),
        'literal <div> itself occurs');
      assert(!Oracle.segmentAlphabetForbidsPayload(val, 'v></div', 'contains', null),
        'payload straddling literal + opaque boundary must be allowed');

      // Replacement re-introduces the forbidden char → NOT forbidden.
      const reintro = '(str.replace_all (str.replace_all |x| "<" "") "a" "<")';
      assert(!Oracle.segmentAlphabetForbidsPayload(reintro, '<img>', 'contains', null),
        'outer replacement introducing < must cancel the earlier elimination');

      // Path guard `(not (str.contains T "<"))` forbids < in T.
      const path = '(and (not (str.contains |t| "<")) (str.prefixof "#" |h|))';
      assert(Oracle.segmentAlphabetForbidsPayload('(str.++ "x" |t|)', '<svg>', 'contains', path),
        'path non-occurrence guard must forbid < in t');

      // Anchored modes.
      assert(Oracle.segmentAlphabetForbidsPayload('(str.++ "https://" |u|)', 'javascript:', 'prefixof', null),
        'prefixof must respect the literal https:// prefix');
      assert(!Oracle.segmentAlphabetForbidsPayload('(str.++ "https://" |u|)', 'https://evil', 'equals', null));
    },
  },
  {
    name: 'M26: concrete SMT evaluator + HTML execution oracle classify contexts correctly',
    fn() {
      const v = Oracle.evalSmtString(
        '(str.++ "<b>" (str.replace_all (str.substr |h| 1 (- (str.len |h|) 1)) "<" "&lt;"))',
        { h: '#a<b' });
      assertEqual(v, '<b>a&lt;b');
      assertEqual(Oracle.evalSmtString('(str.++ "a" |missing|)', {}), null, 'missing symbol must skip oracle');

      const ex = (h, k) => Oracle.htmlPocExecutes(h, k || 'html-innerHTML');
      assert(ex('<img src=x onerror=alert(1)>'), 'img onerror fires');
      assert(ex('<svg onload=alert(1)>'), 'svg onload fires');
      assert(ex('<div tabindex=1 autofocus onfocus="alert(1)"></div>'), 'autofocus onfocus fires');
      assert(ex('<iframe srcdoc="<script>alert(1)</script>"></iframe>'), 'srcdoc scripts execute');
      assert(!ex('<div>" onerror="alert(1)</div>'), 'quote payload in body text is inert');
      assert(!ex('<div title="<img src=x onerror=alert(1)>"></div>'), 'tag inside quoted attribute is inert');
      assert(!ex('<div title="" onerror="alert(1)"></div>'), 'div onerror never fires');
      assert(!ex('<textarea><img src=x onerror=alert(1)></textarea>'), 'textarea RCDATA is inert');
      assert(!ex('<!-- <img src=x onerror=alert(1)> -->'), 'comment is inert');
      assert(!ex('<script>alert(1)</script>'), 'innerHTML <script> never executes');
      assert(ex('<script>alert(1)</script>', 'html-document-write'), 'document.write <script> executes');
      assert(!ex('<a href="#" onclick="alert(1)">x</a>'), 'interaction-only handlers are not auto-firing');
    },
  },
  {
    name: 'M26: body-context escapers no longer produce false attribute-breakout PoCs (and finish fast)',
    async fn() {
      const t0 = Date.now();
      const p = await poc(`
        const h = location.hash.slice(1);
        document.body.innerHTML = '<div>' + h.replace(/</g, '&lt;') + '</div>';
      `);
      const dt = Date.now() - t0;
      assertEqual(p.verdict, 'unsolvable', 'escaped body text has no executing PoC');
      assert(/HTML context/.test(p.note), 'note must cite HTML context oracle: ' + p.note);
      assert(dt < 15000, 'escaper PoC search must not burn Z3 timeouts (took ' + dt + 'ms)');
    },
  },
  {
    name: 'M26: context-correct breakout PoCs for attribute, img src, and textarea contexts',
    async fn() {
      const attr = await poc(`
        const h = location.hash.slice(1);
        document.body.innerHTML = '<div title="' + h.replace(/</g, '&lt;') + '"></div>';
      `);
      assertEqual(attr.verdict, 'synthesised');
      assertEqual(attr.attempt, 'attr-autofocus', '<div> needs autofocus/onfocus, not onerror');

      const img = await poc(`
        const h = location.hash.slice(1);
        document.body.innerHTML = '<img src="' + h.replace(/</g, '&lt;') + '">';
      `);
      assertEqual(img.verdict, 'synthesised');
      assertEqual(img.attempt, 'attr-breakout', '<img src> breakout uses onerror');

      const rawAttr = await poc(`
        const h = location.hash.slice(1);
        document.body.innerHTML = '<div title="' + h + '"></div>';
      `);
      assertEqual(rawAttr.verdict, 'synthesised');
      assertEqual(rawAttr.attempt, 'attr-close-tag', 'unescaped attribute must close the tag first');
      assert(rawAttr.bindings.url.includes('"><img'), 'PoC must break out of the quoted attribute');

      const ta = await poc(`
        const h = location.hash.slice(1);
        document.body.innerHTML = '<textarea>' + h + '</textarea>';
      `);
      assertEqual(ta.verdict, 'synthesised');
      assertEqual(ta.attempt, 'textarea-breakout');
      assert(ta.bindings.url.includes('</textarea><img'), 'PoC must close the textarea');
    },
  },
];

module.exports = { tests };
