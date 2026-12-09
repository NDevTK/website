'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const acorn = require('../vendor/acorn.js');
const { assert, assertEqual } = require('./run.js');
const { analyze } = require('../src/index.js');
const query = require('../src/query.js');
const taintReport = require('../consumers/taint-report.js');
const Oracle = require('../consumers/poc-oracle.js');
const cspDerive = require('../consumers/csp-derive.js');
const domConvert = require('../consumers/dom-convert.js');
const DEFAULT_TYPEDB = require('../src/default-typedb.js');

const CTX = { contextUrl: 'https://example.com/' };

async function singlePoc(code) {
  const r = await taintReport.analyze(code, CTX);
  assertEqual(r.flows.length, 1, 'expected exactly 1 flow for: ' + code);
  return r.flows[0].poc;
}

const tests = [
  {
    name: 'M27: HTML oracle rejects src-less img onerror, recognizes indexOf guards, and prioritizes context-matching attempts',
    fn() {
      // <img onerror> without src/srcset never fires an error event.
      assert(!Oracle.htmlPocExecutes('<img title="" onerror="alert(1)">', 'html-innerHTML'),
        'img without src/srcset must not count as auto-firing onerror');
      assert(Oracle.htmlPocExecutes('<img src=x onerror="alert(1)">', 'html-innerHTML'),
        'img with src still fires onerror');
      assert(Oracle.htmlPocExecutes('<iframe src="javascript:alert(1)"></iframe>', 'html-innerHTML'),
        'iframe javascript: src fires');

      // indexOf('<') === -1 path guard must prune <img...> via NFA.
      const idxPath = '(= (str.indexof |t| "<" 0) (- 1))';
      assert(Oracle.segmentAlphabetForbidsPayload('(str.++ "<div>" |t|)', '<img src=x onerror=alert(1)>', 'contains', idxPath),
        'indexOf("<") === -1 must prune tag-injection payloads');
      assert(!Oracle.segmentAlphabetForbidsPayload('(str.++ "<div title=\\"" |t|)', '" autofocus onfocus="alert(1)', 'contains', idxPath),
        'indexOf("<") === -1 must still allow attribute breakout payloads');

      // Context classifier + attempt prioritizer.
      const styleExpr = '(str.++ (str.++ "<style>" |x|) "</style>")';
      const styleCtx = Oracle.classifyHtmlContexts(styleExpr);
      assert(styleCtx.some(c => c.kind === 'raw' && c.tag === 'style'), 'detects raw-style context');
      const orderedStyle = Oracle.prioritizeHtmlAttempts(DEFAULT_TYPEDB.exploits['html-innerHTML'].attempts, styleExpr);
      assertEqual(orderedStyle[0].name, 'style-breakout', 'style-breakout should be prioritized first in <style>');

      const iframeAttrExpr = '(str.++ (str.++ "<iframe src=""" |x|) """></iframe>")';
      const iframeCtx = Oracle.classifyHtmlContexts(iframeAttrExpr);
      assert(iframeCtx.some(c => c.kind === 'attr' && c.quoted === '"' && c.isJsUrlAttr),
        'detects double-quoted URL attr on <iframe>');
      const orderedIframe = Oracle.prioritizeHtmlAttempts(DEFAULT_TYPEDB.exploits['html-innerHTML'].attempts, iframeAttrExpr);
      const jsIdx = orderedIframe.findIndex(a => a.name === 'iframe-js-url');
      const bodyIdx = orderedIframe.findIndex(a => a.name === 'img-onerror');
      assert(jsIdx >= 0 && jsIdx < bodyIdx, 'iframe-js-url should outrank body img-onerror inside <iframe src="...">');

      // Sound body-only inertness check: < forbidden in body is inert, while tag-name/attr slots are NOT.
      assert(Oracle.htmlSlotsProvablyInert('(str.++ "<div>" |t| "</div>")', idxPath, 'html-innerHTML'),
        'body slot with < forbidden is provably inert');
      assert(!Oracle.htmlSlotsProvablyInert('(str.++ "<" |t| " onerror=alert(1)>")', idxPath, 'html-innerHTML'),
        'tag-name slot after literal < must NOT be marked inert');
      assert(!Oracle.htmlSlotsProvablyInert('(str.++ "<div title=""" |t| """></div>")', idxPath, 'html-innerHTML'),
        'attribute slot with < forbidden must NOT be marked inert (quote breakout still works)');
    },
  },

  {
    name: 'M27: single-replace bypass, indexOf guards, style/noscript breakouts, and src-less img / iframe-src PoCs',
    async fn() {
      // Single-replace bypass stays fast and deterministic.
      const t0 = Date.now();
      const single = await singlePoc(`
        document.body.innerHTML = location.hash.slice(1).replace('<', '&lt;');
      `);
      assertEqual(single.verdict, 'synthesised');
      assertEqual(single.attempt, 'img-onerror');
      assert(single.bindings.url.includes('#<<img'), 'single-replace PoC must prepend decoy <: ' + single.bindings.url);
      assert(Date.now() - t0 < 10000, 'single-replace must solve fast');

      // indexOf('<') === -1: body unsolvable fast; attr synthesises attr-autofocus fast.
      const t1 = Date.now();
      const idxBody = await singlePoc(`
        const h = location.hash.slice(1);
        if (h.indexOf('<') === -1) document.body.innerHTML = '<div>' + h + '</div>';
      `);
      assertEqual(idxBody.verdict, 'unsolvable', 'indexOf("<") === -1 in body has no executing PoC');
      assert(Date.now() - t1 < 10000, 'indexOf body guard must not time out');

      const idxAttr = await singlePoc(`
        const h = location.hash.slice(1);
        if (h.indexOf('<') === -1) document.body.innerHTML = '<div title="' + h + '"></div>';
      `);
      assertEqual(idxAttr.verdict, 'synthesised');
      assertEqual(idxAttr.attempt, 'attr-autofocus');

      // <style> and <noscript> breakouts.
      const stylePoc = await singlePoc(`
        document.body.innerHTML = '<style>' + location.hash.slice(1) + '</style>';
      `);
      assertEqual(stylePoc.verdict, 'synthesised');
      assertEqual(stylePoc.attempt, 'style-breakout');

      const noscriptPoc = await singlePoc(`
        document.body.innerHTML = '<noscript>' + location.hash.slice(1) + '</noscript>';
      `);
      assertEqual(noscriptPoc.verdict, 'synthesised');
      assertEqual(noscriptPoc.attempt, 'noscript-breakout');

      // <img title="..."> without src must NOT use attr-breakout (onerror won't fire without src).
      const imgNoSrc = await singlePoc(`
        const h = location.hash.slice(1).replace(/</g, '&lt;');
        document.body.innerHTML = '<img title="' + h + '">';
      `);
      assertEqual(imgNoSrc.verdict, 'synthesised');
      assertEqual(imgNoSrc.attempt, 'attr-autofocus');

      // <iframe src="..."> with <, >, " escaped still executes via javascript: URL.
      const iframeJs = await singlePoc(`
        const h = location.hash.slice(1).replace(/[<>"']/g, '');
        document.body.innerHTML = '<iframe src="' + h + '"></iframe>';
      `);
      assertEqual(iframeJs.verdict, 'synthesised');
      assertEqual(iframeJs.attempt, 'iframe-js-url');
      assert(iframeJs.payload.includes('javascript:alert(1)'));
    },
  },

  {
    name: 'M27: exact SMT formulas for char-class regex escapers (partial and complete)',
    async fn() {
      // Partial strip /[<>]/g in body -> exact formula proves no <img PoC exists.
      const stripBody = await singlePoc(`
        const h = location.hash.slice(1).replace(/[<>]/g, '');
        document.body.innerHTML = '<div>' + h + '</div>';
      `);
      assertEqual(stripBody.verdict, 'unsolvable', 'stripping /[<>]/g leaves body inert');

      // Partial map escaper /[<>&]/g in double-quoted attribute -> attr-autofocus PoC.
      const mapAttr = await singlePoc(`
        const m = { '<': '&lt;', '>': '&gt;', '&': '&amp;' };
        const h = location.hash.slice(1).replace(/[<>&]/g, c => m[c]);
        document.body.innerHTML = '<div title="' + h + '"></div>';
      `);
      assertEqual(mapAttr.verdict, 'synthesised');
      assertEqual(mapAttr.attempt, 'attr-autofocus');

      // Complete 5-char HTML escaper into URL sink still produces exact javascript-url PoC.
      const urlSink = await singlePoc(`
        const m = { '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&#39;' };
        const h = location.hash.slice(1).replace(/[<>&"']/g, c => m[c]);
        location.href = h;
      `);
      assertEqual(urlSink.verdict, 'synthesised');
      assertEqual(urlSink.attempt, 'javascript-url');
      assert(urlSink.bindings.url.includes('#javascript:alert(1)'));
    },
  },

  {
    name: 'M27: Array.includes/indexOf, Set.has, Map.has allowlists and anchored regex alternation',
    async fn() {
      const safeCases = [
        `const p = location.hash.slice(1); if (['home', 'about'].includes(p)) document.body.innerHTML = p;`,
        `const p = location.hash.slice(1); if (['home', 'about'].indexOf(p) !== -1) document.body.innerHTML = p;`,
        `const p = location.hash.slice(1); if (['home', 'about'].indexOf(p) >= 0) document.body.innerHTML = p;`,
        `const t = location.hash.slice(1); const s = new Set(['light', 'dark']); if (s.has(t)) document.body.innerHTML = t;`,
        `const p = location.hash.slice(1); const m = new Map([['home', 1], ['about', 2]]); if (m.has(p)) document.body.innerHTML = p;`,
        `const m = location.hash.slice(1); if (/^(?:go|run)$/.test(m)) document.body.innerHTML = m;`,
      ];
      for (const code of safeCases) {
        const trace = await analyze(code);
        assert(!trace.partial, 'analysis must not fail on: ' + code);
        assertEqual(trace.taintFlows.length, 0, 'safe allowlist must yield 0 flows: ' + code);
      }

      // Unsafe allowlist containing HTML payload must NOT be suppressed.
      const unsafeArr = await analyze(`
        const p = location.hash.slice(1);
        if (['home', '<img src=x onerror=alert(1)>'].includes(p)) {
          document.body.innerHTML = p;
        }
      `);
      assertEqual(unsafeArr.taintFlows.length, 1, 'allowlist containing <img...> must still report flow');

      // Anchored literal alternation regex into unsafe sink still works (regression for SMT.mkEq crash).
      const regexSafe = await analyze(`
        const mode = location.hash.slice(1);
        if (/^(?:go|run)$/.test(mode)) location.href = 'https://example.com/' + mode;
      `);
      assert(!regexSafe.partial, 'anchored regex alternation must not crash worklist');
      assertEqual(regexSafe.taintFlows.length, 0, 'safe anchored regex into https URL must yield 0 flows');
    },
  },

  {
    name: 'M27: URL.protocol collection/regex allowlists, URL.origin WHATWG axioms, and concrete URL.searchParams',
    async fn() {
      const safeUrlCases = [
        `const u = new URL(location.hash.slice(1), location.href); if (['http:', 'https:'].includes(u.protocol)) location.href = u.href;`,
        `const u = new URL(location.hash.slice(1), location.href); if (new Set(['http:', 'https:']).has(u.protocol)) location.href = u.href;`,
        `const u = new URL(location.hash.slice(1), location.href); if (['http:', 'https:'].indexOf(u.protocol) >= 0) location.href = u.href;`,
        `const u = new URL(location.hash.slice(1), location.href); if (/^https?:$/.test(u.protocol)) location.href = u.href;`,
        `const u = new URL(location.hash.slice(1), location.href); if (u.origin === 'https://trusted.example') location.href = u.href;`,
        `const u = new URL(location.hash.slice(1), location.href); if (u.origin === location.origin) location.href = u.href;`,
      ];
      for (const code of safeUrlCases) {
        const trace = await analyze(code);
        assert(!trace.partial, 'URL check must not fail: ' + code);
        assertEqual(trace.taintFlows.length, 0, 'safe URL check must yield 0 flows: ' + code);
      }

      // Buggy protocol allowlist including javascript: must synthesize javascript:alert(1).
      const badProto = await singlePoc(`
        const u = new URL(location.hash.slice(1), location.href);
        if (['https:', 'javascript:'].includes(u.protocol)) location.href = u.href;
      `);
      assertEqual(badProto.verdict, 'synthesised');
      assert(badProto.bindings.url.includes('#javascript:alert(1)'));

      // Buggy origin denylist must synthesize javascript:alert(1) without bogus URL.origin binding.
      const badOrig = await singlePoc(`
        const u = new URL(location.hash.slice(1), location.href);
        if (u.origin !== 'https://evil.com') location.href = u.href;
      `);
      assertEqual(badOrig.verdict, 'synthesised');
      assert(badOrig.bindings.url.includes('#javascript:alert(1)'));
      assert(!('URL.origin' in badOrig.bindings), 'must not invent spurious URL.origin binding');

      // Concrete new URL(...).searchParams.get(...) resolves concretely.
      const concreteSp = await analyze(`
        const u = new URL('https://example.com/?a=1&b=hello');
        const val = u.searchParams.get('b');
      `);
      assertEqual(query.asConcrete(query.valueSetOf(concreteSp, 'val')), 'hello',
        'concrete URL.searchParams.get("b") must equal "hello"');
    },
  },

  {
    name: 'M27: Trusted Types policy modeling and CSP trusted-types directive derivation',
    async fn() {
      // Safe Trusted Types policies (DOMPurify + complete escaper) -> 0 flows.
      const safeDomPurify = await analyze(`
        const p = trustedTypes.createPolicy('app-html', { createHTML: s => DOMPurify.sanitize(s) });
        document.body.innerHTML = p.createHTML(location.hash.slice(1));
      `);
      assertEqual(safeDomPurify.taintFlows.length, 0, 'DOMPurify Trusted Types policy must be safe');

      const safeEsc = await analyze(`
        const m = { '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&#39;' };
        const p = trustedTypes.createPolicy('esc', { createHTML: s => s.replace(/[<>&"']/g, c => m[c]) });
        const out = p.createHTML(location.hash.slice(1));
        if (trustedTypes.isHTML(out)) document.body.innerHTML = out;
      `);
      assertEqual(safeEsc.taintFlows.length, 0, '5-char escaper Trusted Types policy must be safe');

      // Buggy partial-escaper createHTML inside attribute -> attr-autofocus PoC.
      const buggyHtml = await singlePoc(`
        const p = trustedTypes.createPolicy('weak', {
          createHTML: s => '<div title="' + s.replace(/[<>]/g, '') + '"></div>'
        });
        document.body.innerHTML = p.createHTML(location.hash.slice(1));
      `);
      assertEqual(buggyHtml.verdict, 'synthesised');
      assertEqual(buggyHtml.attempt, 'attr-autofocus');

      // Pass-through createScriptURL -> script.src synthesises executable script URL PoC.
      const buggyScriptUrl = await singlePoc(`
        const p = trustedTypes.createPolicy('passthrough', { createScriptURL: s => s });
        const sc = document.createElement('script');
        sc.src = p.createScriptURL(location.hash.slice(1));
      `);
      assertEqual(buggyScriptUrl.verdict, 'synthesised');
      assert(buggyScriptUrl.payload.includes('alert(1)'), 'scriptURL PoC must include alert(1)');

      // CSP derivation emits trusted-types when createPolicy is called, and omits it otherwise.
      const cspWith = await cspDerive.derive(`
        const a = trustedTypes.createPolicy('app-html', { createHTML: s => s });
        const b = trustedTypes.createPolicy('legacy', { createScriptURL: s => s });
      `);
      assert(Array.isArray(cspWith['trusted-types']) &&
        cspWith['trusted-types'].includes('app-html') &&
        cspWith['trusted-types'].includes('legacy'),
        'CSP must list created Trusted Types policy names');
      assert(cspDerive.format(cspWith).includes('trusted-types app-html legacy'),
        'formatted CSP header must include trusted-types directive');

      const cspWithout = await cspDerive.derive(`document.body.textContent = 'hi';`);
      assert(!cspWithout['trusted-types'], 'CSP must omit trusted-types when no policy is created');
    },
  },

  {
    name: 'M27: .map(...).join("") HTML template extraction, safe DOM conversion, and zero-taint self-verification',
    async fn() {
      const cases = [
        {
          label: 'wrapped ul + arrow',
          code: `
            function render(items) {
              document.getElementById('list').innerHTML = '<ul>' + items.map(it => '<li>' + it.name + '</li>').join('') + '</ul>';
            }
            render([{ name: location.hash }]);
          `,
          expect: ['createElement("ul")', '.forEach(', 'createElement("li")', 'createTextNode(it.name)'],
        },
        {
          label: 'template literal + safeNav href',
          code: `
            function render(items) {
              document.getElementById('nav').innerHTML = \`<nav>\${items.map(it => \`<a href="\${it.href}">\${it.title}</a>\`).join('')}</nav>\`;
            }
            render([{ href: location.hash, title: location.search }]);
          `,
          expect: ['createElement("nav")', '.forEach(', '__safeNav'],
        },
        {
          label: 'multi-statement function with thisArg',
          code: `
            function render(items, ctx) {
              document.body.innerHTML = items.map(function (it) {
                const label = it.label;
                return '<span class="chip">' + label + '</span>';
              }, ctx).join('');
            }
            render([{ label: location.hash }], {});
          `,
          expect: ['.forEach(function(it)', '}, ctx);', 'createElement("span")'],
        },
        {
          label: 'outerHTML map-join uses DocumentFragment + replaceWith',
          code: `
            function replaceList(items) {
              document.getElementById('slot').outerHTML = items.map(it => '<p>' + it + '</p>').join('');
            }
            replaceList([location.hash]);
          `,
          expect: ['createDocumentFragment()', '.forEach(', 'replaceChild('],
        },
        {
          label: 'braceless if single-statement map-join wraps in block',
          code: `
            function maybeRender(items) {
              if (items.length) document.body.innerHTML = items.map(it => '<div>' + it + '</div>').join('');
            }
            maybeRender([location.hash]);
          `,
          expect: ['if (items.length) {', '.forEach(', 'createElement("div")'],
        },
      ];

      for (const c of cases) {
        const res = await domConvert.convertProject({ 'app.js': c.code });
        const out = res['app.js'];
        assert(out && !out.includes('.innerHTML') && !out.includes('.outerHTML'),
          c.label + ': must remove unsafe innerHTML/outerHTML, got:\n' + out);
        for (const snippet of c.expect) {
          assert(out.includes(snippet), c.label + ': converted output must include ' + snippet + ', got:\n' + out);
        }
        // Must be valid JS syntax.
        acorn.parse(out, { ecmaVersion: 'latest' });
        // Self-verify converted code has 0 taint flows.
        const postTrace = await analyze(out);
        assert(!postTrace.partial, c.label + ': post-convert analysis must succeed');
        assertEqual(postTrace.taintFlows.length, 0,
          c.label + ': converted code must have 0 taint flows, got ' + postTrace.taintFlows.length);
      }
    },
  },

  {
    name: 'M27: /analyzer/ bridge and UI wire trusted-types preset, Z3-refuted drawer, PoC Ready filter, and CSP trusted-types',
    async fn() {
      const repoRoot = path.resolve(__dirname, '..', '..');
      const indexHtml = fs.readFileSync(path.join(repoRoot, 'analyzer', 'index.html'), 'utf8');
      const monacoInit = fs.readFileSync(path.join(repoRoot, 'analyzer', 'monaco-init.js'), 'utf8');
      const bundleSrc = fs.readFileSync(path.join(repoRoot, 'jsanalyze', 'browser-bundle.js'), 'utf8');
      const bridgeSrc = fs.readFileSync(path.join(repoRoot, 'analyzer', 'jsanalyze-bridge.js'), 'utf8');

      // Syntax + UI wiring checks.
      acorn.parse(monacoInit, { ecmaVersion: 'latest' });
      assert(indexHtml.includes('value="trusted-types"'), 'index.html must include trusted-types demo option');
      assert(monacoInit.includes("'trusted-types':"), 'monaco-init.js must define trusted-types preset');
      assert(monacoInit.includes('PoC Ready ('), 'monaco-init.js must include PoC Ready filter pill');
      assert(monacoInit.includes('refuted by Z3'), 'monaco-init.js must include Z3-refuted toggle pill');
      assert(monacoInit.includes("'trusted-types'"), 'monaco-init.js CSP rendering must include trusted-types');

      // Extract DEMO_PRESETS['trusted-types'] and run end-to-end through browser-bundle + jsanalyze-bridge.
      const defLine = monacoInit.split('\n').find(l => l.includes('var defaultInput = '));
      const pStart = monacoInit.indexOf('var DEMO_PRESETS = {');
      const pEnd = monacoInit.indexOf('\n    var editor =', pStart);
      const presets = vm.runInNewContext(defLine + '\n' + monacoInit.slice(pStart, pEnd) + '\nDEMO_PRESETS;');
      assert(presets['trusted-types'], 'trusted-types preset extracted from monaco-init.js');

      const z3Solver = require('../vendor/z3-solver/node.js');
      const sandbox = {
        console,
        setTimeout, clearTimeout,
        URL, URLSearchParams, TextEncoder, TextDecoder,
        Uint8Array, ArrayBuffer, Int32Array, DataView,
        Promise, Map, Set, WeakMap, WeakSet, Symbol, Proxy, Reflect,
        Math, Date, RegExp, JSON, Object, Array, String, Number, Boolean, Error, TypeError, RangeError, SyntaxError,
        parseInt, parseFloat, isNaN, isFinite, encodeURI, decodeURI, encodeURIComponent, decodeURIComponent,
        acorn,
        __htmldomZ3Init: () => z3Solver.init(),
      };
      sandbox.globalThis = sandbox;
      sandbox.window = sandbox;
      sandbox.self = sandbox;
      vm.createContext(sandbox);
      vm.runInContext(bundleSrc, sandbox, { filename: 'browser-bundle.js' });
      vm.runInContext(bridgeSrc, sandbox, { filename: 'jsanalyze-bridge.js' });

      const res = await sandbox.__runAllConsumers(presets['trusted-types'].files);
      assert(!res.partial, 'trusted-types preset must complete without partial warnings');
      assertEqual(res.taint.findings.length, 1,
        'trusted-types preset should report exactly 1 finding (partial-escaper policy)');
      assertEqual(res.taint.findings[0].poc.verdict, 'synthesised');
      assertEqual(res.taint.findings[0].poc.attempt, 'attr-autofocus');
      assert(Array.isArray(res.taint.refuted) && typeof res.taint.refutedCount === 'number',
        'bridge must expose refuted array and refutedCount');
      assert(res.csp && Array.isArray(res.csp['trusted-types']) &&
        res.csp['trusted-types'].includes('app-html') &&
        res.csp['trusted-types'].includes('legacy-card'),
        'CSP must include app-html and legacy-card trusted-types policies');
      assert(res.convertedFiles['app.js'] &&
        res.convertedFiles['app.js'].includes('.forEach(') &&
        res.convertedFiles['app.js'].includes('createElement("li")'),
        'app.js map-join loop must convert safely to forEach + createElement("li")');
    },
  },
];

module.exports = { tests };
