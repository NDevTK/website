'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const acorn = require('../vendor/acorn.js');
const { assert, assertEqual } = require('./run.js');
const { analyze } = require('../src/index.js');
const taintReport = require('../consumers/taint-report.js');
const Oracle = require('../consumers/poc-oracle.js');
const domConvert = require('../consumers/dom-convert.js');

const CTX = { contextUrl: 'https://example.com/' };

async function singlePoc(code) {
  const r = await taintReport.analyze(code, CTX);
  assertEqual(r.flows.length, 1, 'expected exactly 1 flow for: ' + code);
  return { flow: r.flows[0], poc: r.flows[0].poc };
}

const tests = [
  {
    name: 'M28: Acorn JS code execution oracle distinguishes real alert(1) calls from inert strings, comments, syntax errors, and uninvoked functions',
    fn() {
      assert(Oracle.jsCodePocExecutes('alert(1)'), 'direct alert(1)');
      assert(Oracle.jsCodePocExecutes('const x = "";alert(1);//";'), 'double-quoted breakout');
      assert(Oracle.jsCodePocExecutes("greet('');alert(1);//')"), 'single-quoted call breakout');
      assert(Oracle.jsCodePocExecutes('log(alert(1))'), 'call argument alert(1)');
      assert(Oracle.jsCodePocExecutes('const s = `hi ${alert(1)}`;'), 'template interpolation');
      assert(Oracle.jsCodePocExecutes('(function(){ window.alert(1); })()'), 'IIFE alert(1)');
      assert(Oracle.jsCodePocExecutes('return alert(1);', { allowReturn: true }), 'Function body return');

      assert(!Oracle.jsCodePocExecutes('const x = ";alert(1);";'), 'trapped in double-quoted string');
      assert(!Oracle.jsCodePocExecutes("greet(';alert(1);')"), 'trapped in single-quoted string');
      assert(!Oracle.jsCodePocExecutes('// alert(1)'), 'trapped in line comment');
      assert(!Oracle.jsCodePocExecutes('/* alert(1) */'), 'trapped in block comment');
      assert(!Oracle.jsCodePocExecutes('function unused() { alert(1); }'), 'uninvoked function declaration');
      assert(!Oracle.jsCodePocExecutes('log(;alert(1);)'), 'syntax error never executes');
      assert(!Oracle.jsCodePocExecutes('var s = "\\\\\\";alert(1);//";'), 'triple-backslash escaped quote stays inert');
    },
  },

  {
    name: 'M28: JS code context-aware PoC synthesis breaks out of quotes, templates, comments, calls, and incomplete backslash escapers',
    async fn() {
      const cases = [
        ['dquote', `eval('const x = "' + location.hash.slice(1) + '";');`, 'dquote-breakout', false],
        ['squote-call', `setTimeout("greet('" + location.hash.slice(1) + "')", 10);`, 'squote-call-breakout', false],
        ['call-arg', 'eval(`log(${location.hash.slice(1)})`);', 'arg-alert', false],
        ['template', 'eval("const s = `hi " + location.hash.slice(1) + "`;");', 'tpl-interp-breakout', false],
        ['line-comment', `eval('// ' + location.hash.slice(1));`, 'comment-line-breakout', false],
        ['block-comment', `eval('/* ' + location.hash.slice(1) + ' */');`, 'comment-block-breakout', false],
        ['forgot-backslash', `const h = location.hash.slice(1).replace(/"/g, '\\\\"'); eval('var s = "' + h + '";');`, 'dquote-bs-bypass', false],
        ['wrong-escape-order', `const h = location.hash.slice(1).replace(/"/g, '\\\\"').replace(/\\\\/g, '\\\\\\\\'); eval('var s = "' + h + '";');`, 'dquote-bs-bypass', false],
        ['function-return', `new Function('x', 'return ' + location.hash.slice(1))();`, 'arg-alert', true],
      ];
      for (const [label, code, expectedAttempt, allowReturn] of cases) {
        const { flow, poc } = await singlePoc(code);
        assertEqual(poc.verdict, 'synthesised', label + ' must synthesise PoC');
        assertEqual(poc.attempt, expectedAttempt, label + ' attempt mismatch');
        const concrete = Oracle.evalSmtString(flow.valueFormula.expr, poc.witness);
        assert(Oracle.jsCodePocExecutes(concrete, { allowReturn }),
          label + ' concrete JS must parse and call alert(1): ' + concrete);
      }

      // Proper backslash-before-quote escaper must prove unsolvable in milliseconds.
      const t0 = Date.now();
      const { poc: safePoc } = await singlePoc(
        `const h = location.hash.slice(1).replace(/\\\\/g, '\\\\\\\\').replace(/"/g, '\\\\"'); eval('var s = "' + h + '";');`
      );
      assertEqual(safePoc.verdict, 'unsolvable', 'proper \\\\ then " escaper has no executing PoC');
      assert(/JS context oracle/.test(safePoc.note), 'note must cite JS context oracle: ' + safePoc.note);
      assert(Date.now() - t0 < 5000, 'proper escaper must short-circuit without Z3 timeouts');
    },
  },

  {
    name: 'M28: Object dictionary allowlists (hasOwn, hasOwnProperty, in, OK[k]), else-branch soundness, and startsWith URL refinement',
    async fn() {
      const safeCases = [
        `const OK = { home: 1, about: 1 }; const k = location.hash.slice(1); if (Object.hasOwn(OK, k)) document.body.innerHTML = k;`,
        `const OK = { home: 1, about: 1 }; const k = location.hash.slice(1); if (OK.hasOwnProperty(k)) document.body.innerHTML = k;`,
        `const OK = { home: 1, about: 1 }; const k = location.hash.slice(1); if (Object.prototype.hasOwnProperty.call(OK, k)) document.body.innerHTML = k;`,
        `const OK = { home: 1, about: 1 }; const k = location.hash.slice(1); if (k in OK) document.body.innerHTML = k;`,
        `const OK = Object.create(null); OK.home = 1; OK.about = 1; const k = location.hash.slice(1); if (k in OK) document.body.innerHTML = k;`,
        `const OK = { home: true, about: true }; const k = location.hash.slice(1); if (OK[k]) document.body.innerHTML = k;`,
        `const OK = { home: true, '<img src=x onerror=alert(1)>': false }; const k = location.hash.slice(1); if (OK[k] === true) document.body.innerHTML = k;`,
        `const PROTOS = { 'http:': true, 'https:': true }; const u = new URL(location.hash.slice(1), location.href); if (PROTOS[u.protocol]) location.href = u.href;`,
        `const u = location.hash.slice(1); if (u.startsWith('https://') || u.startsWith('http://')) location.href = u;`,
        `const u = location.hash.slice(1); if (u.startsWith('/') && !u.startsWith('//')) location.href = u;`,
      ];
      for (const code of safeCases) {
        const trace = await analyze(code);
        assert(!trace.partial, 'safe allowlist must not fail: ' + code);
        assertEqual(trace.taintFlows.length, 0, 'safe allowlist must yield 0 flows: ' + code);
      }

      // Soundness checks: unsafe keys, else-branch on OK[k], non-zero startsWith position, and startsWith('https://') on HTML sink MUST still report.
      const unsafeCases = [
        `const OK = { home: true, '<img src=x onerror=alert(1)>': true }; const k = location.hash.slice(1); if (OK[k]) document.body.innerHTML = k;`,
        `const OK = { home: true, about: true }; const k = location.hash.slice(1); if (OK[k]) {} else { document.body.innerHTML = k; }`,
        `const PROTOS = { 'https:': true, 'javascript:': true }; const u = new URL(location.hash.slice(1), location.href); if (PROTOS[u.protocol]) location.href = u.href;`,
        `const u = location.hash.slice(1); if (u.startsWith('https://')) document.body.innerHTML = u;`,
        `const u = location.hash.slice(1); if (u.startsWith('https://', 1)) location.href = u;`,
      ];
      for (const code of unsafeCases) {
        const trace = await analyze(code);
        assertEqual(trace.taintFlows.length, 1, 'unsafe case must still report flow: ' + code);
      }
    },
  },

  {
    name: 'M28: URL.hostname / URL.host WHATWG axioms synthesize real javascript://host/%0aalert(1) bypasses',
    async fn() {
      const { poc: hostExact } = await singlePoc(
        `const u = new URL(location.hash.slice(1), location.href); if (u.hostname === 'trusted.example') location.href = u.href;`
      );
      assertEqual(hostExact.verdict, 'synthesised');
      assertEqual(hostExact.attempt, 'javascript-url-authority');
      const u1 = new URL(hostExact.bindings.url.slice(1), 'https://example.com/');
      assertEqual(u1.protocol, 'javascript:', 'exact hostname bypass must use javascript: protocol');
      assertEqual(u1.hostname, 'trusted.example', 'exact hostname bypass must satisfy u.hostname === trusted.example');
      assert(hostExact.payload.endsWith('/%0aalert(1)'), 'bypass must include /%0aalert(1)');

      const { poc: hostSuffix } = await singlePoc(
        `const u = new URL(location.hash.slice(1), location.href); if (u.hostname.endsWith('.trusted.example')) location.href = u.href;`
      );
      assertEqual(hostSuffix.verdict, 'synthesised');
      const u2 = new URL(hostSuffix.bindings.url.slice(1), 'https://example.com/');
      assertEqual(u2.protocol, 'javascript:');
      assert(u2.hostname.endsWith('.trusted.example'), 'suffix hostname bypass must end with .trusted.example');

      const { poc: hostPort } = await singlePoc(
        `const u = new URL(location.hash.slice(1), location.href); if (u.host === 'trusted.example:8080') location.href = u.href;`
      );
      assertEqual(hostPort.verdict, 'synthesised');
      const u3 = new URL(hostPort.bindings.url.slice(1), 'https://example.com/');
      assertEqual(u3.protocol, 'javascript:');
      assertEqual(u3.host, 'trusted.example:8080');

      // Combining hostname with protocol === 'https:' is genuinely safe (0 flows).
      const safeTrace = await analyze(
        `const u = new URL(location.hash.slice(1), location.href); if (u.hostname === 'trusted.example' && u.protocol === 'https:') location.href = u.href;`
      );
      assertEqual(safeTrace.taintFlows.length, 0);

      // Combining hostname with protocol !== 'javascript:' proves infeasible (data: has empty hostname).
      const { poc: infPoc } = await singlePoc(
        `const u = new URL(location.hash.slice(1), location.href); if (u.hostname === 'trusted.example' && u.protocol !== 'javascript:') location.href = u.href;`
      );
      assertEqual(infPoc.verdict, 'infeasible');
    },
  },

  {
    name: 'M28: DOM converter emits SVG/MathML createElementNS with case-preserving attributes and converts Array.reduce() HTML loops',
    async fn() {
      const svgCode = `document.body.innerHTML = '<svg viewBox="0 0 10 10"><linearGradient gradientUnits="userSpaceOnUse"><stop offset="0%"/></linearGradient><circle cx="5" cy="5" r="4"/><foreignObject><div>hi</div></foreignObject><script>alert(1)</script><a xlink:href="javascript:alert(1)">x</a></svg>';`;
      const svgOut = (await domConvert.convertProject({ 'svg.js': svgCode }))['svg.js'];
      acorn.parse(svgOut, { ecmaVersion: 'latest' });
      assert(svgOut.includes('createElementNS("http://www.w3.org/2000/svg", "svg")'), 'svg uses SVG_NS');
      assert(svgOut.includes('setAttribute("viewBox", "0 0 10 10")'), 'viewBox preserves camelCase');
      assert(svgOut.includes('createElementNS("http://www.w3.org/2000/svg", "linearGradient")'), 'linearGradient preserves case + SVG_NS');
      assert(svgOut.includes('setAttribute("gradientUnits", "userSpaceOnUse")'), 'gradientUnits preserves camelCase');
      assert(svgOut.includes('createElementNS("http://www.w3.org/2000/svg", "foreignObject")'), 'foreignObject uses SVG_NS');
      assert(svgOut.includes('document.createElement("div")'), 'children of foreignObject switch back to HTML namespace');
      assert(svgOut.includes('[inert script removed]'), 'SVG <script> stays blocked');
      assert(svgOut.includes('blocked: unsafe URL attribute "xlink:href"'), 'SVG javascript: xlink:href stays blocked');

      const mathOut = (await domConvert.convertProject({
        'math.js': `document.body.innerHTML = '<math><mfrac><mi>a</mi><mi>b</mi></mfrac></math>';`,
      }))['math.js'];
      assert(mathOut.includes('createElementNS("http://www.w3.org/1998/Math/MathML", "math")'), 'MathML uses MATHML_NS');

      const reduceCases = [
        {
          label: 'SVG outer + map-join circles',
          code: `function plot(pts) { document.body.innerHTML = '<svg viewBox="0 0 100 100">' + pts.map(p => '<circle cx="' + p.x + '" cy="' + p.y + '" r="3"></circle>').join('') + '</svg>'; } plot([{ x: location.hash, y: location.search }]);`,
          expect: ['createElementNS("http://www.w3.org/2000/svg", "svg")', 'createElementNS("http://www.w3.org/2000/svg", "circle")', '.forEach('],
        },
        {
          label: 'reduce bare arrow',
          code: `function r(xs) { document.body.innerHTML = xs.reduce((acc, x) => acc + '<li>' + x + '</li>', ''); } r([location.hash]);`,
          expect: ['.forEach((x) => {', 'createElement("li")', 'createTextNode(x)'],
        },
        {
          label: 'reduce init opening tag',
          code: `function r(xs) { document.body.innerHTML = xs.reduce((acc, x) => acc + '<li>' + x + '</li>', '<ul class="list">') + '</ul>'; } r([location.hash]);`,
          expect: ['createElement("ul")', 'setAttribute("class", "list")', '.forEach((x) => {'],
        },
        {
          label: 'reduce wrapped template + safeNav',
          code: 'function r(xs) { document.body.innerHTML = `<ul>${xs.reduce((acc, x) => `${acc}<a href="${x.u}">${x.t}</a>`, "")}</ul>`; } r([{ u: location.hash, t: location.search }]);',
          expect: ['__safeNav', 'createElement("ul")', 'createElement("a")'],
        },
        {
          label: 'reduce multi-stmt function + outerHTML',
          code: `function r(xs) { document.getElementById('slot').outerHTML = xs.reduce(function(acc, x) { const lbl = x.name; return acc + '<p>' + lbl + '</p>'; }, ''); } r([{ name: location.hash }]);`,
          expect: ['createDocumentFragment()', '.forEach(function(x)', 'replaceChild('],
        },
      ];
      for (const c of reduceCases) {
        const out = (await domConvert.convertProject({ 'r.js': c.code }))['r.js'];
        assert(out && !/\.innerHTML\b|\.outerHTML\b/.test(out), c.label + ' must remove innerHTML/outerHTML');
        for (const s of c.expect) {
          assert(out.includes(s), c.label + ' missing ' + s + ' in:\n' + out);
        }
        acorn.parse(out, { ecmaVersion: 'latest' });
        const post = await analyze(out);
        assert(!post.partial && post.taintFlows.length === 0,
          c.label + ' post-convert must have 0 taint flows');
      }
    },
  },

  {
    name: 'M28: /analyzer/ wires finding search filter and eval-and-svg demo end-to-end through browser-bundle + bridge',
    async fn() {
      const repoRoot = path.resolve(__dirname, '..', '..');
      const indexHtml = fs.readFileSync(path.join(repoRoot, 'analyzer', 'index.html'), 'utf8');
      const monacoInit = fs.readFileSync(path.join(repoRoot, 'analyzer', 'monaco-init.js'), 'utf8');
      const bundleSrc = fs.readFileSync(path.join(repoRoot, 'jsanalyze', 'browser-bundle.js'), 'utf8');
      const bridgeSrc = fs.readFileSync(path.join(repoRoot, 'analyzer', 'jsanalyze-bridge.js'), 'utf8');

      acorn.parse(monacoInit, { ecmaVersion: 'latest' });
      assert(indexHtml.includes('value="eval-and-svg"'), 'index.html includes eval-and-svg option');
      assert(indexHtml.includes('.finding-search'), 'index.html styles finding-search');
      assert(monacoInit.includes("'eval-and-svg':"), 'monaco-init.js defines eval-and-svg preset');
      assert(monacoInit.includes('Filter findings'), 'monaco-init.js renders finding search input');

      const defLine = monacoInit.split('\n').find(l => l.includes('var defaultInput = '));
      const pStart = monacoInit.indexOf('var DEMO_PRESETS = {');
      const pEnd = monacoInit.indexOf('\n    var editor =', pStart);
      const presets = vm.runInNewContext(defLine + '\n' + monacoInit.slice(pStart, pEnd) + '\nDEMO_PRESETS;');
      assert(presets['eval-and-svg'], 'eval-and-svg preset extracted');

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

      const res = await sandbox.__runAllConsumers(presets['eval-and-svg'].files);
      assert(!res.partial, 'eval-and-svg preset completes without partial warnings');
      // Expect 4 findings: 3 eval calls (2 synthesised + 1 unsolvable proper escaper) + 1 URL.hostname bypass.
      // Safe Object.hasOwn/ALLOWED[raw]/startsWith("https://") must produce 0 findings!
      assertEqual(res.taint.findings.length, 4,
        'eval-and-svg should find exactly 4 flows (got ' + res.taint.findings.length + ')');
      const attempts = res.taint.findings.map(f => f.poc && (f.poc.attempt || f.poc.verdict));
      assert(attempts.includes('dquote-breakout'), 'includes dquote-breakout: ' + JSON.stringify(attempts));
      assert(attempts.includes('dquote-bs-bypass'), 'includes dquote-bs-bypass: ' + JSON.stringify(attempts));
      assert(attempts.includes('unsolvable'), 'includes unsolvable proper escaper: ' + JSON.stringify(attempts));
      assert(attempts.includes('javascript-url-authority'), 'includes javascript-url-authority bypass: ' + JSON.stringify(attempts));
      assert(res.convertedFiles['eval-demo.js'] &&
        res.convertedFiles['eval-demo.js'].includes('createElementNS("http://www.w3.org/2000/svg", "svg")') &&
        res.convertedFiles['eval-demo.js'].includes('createElementNS("http://www.w3.org/2000/svg", "circle")') &&
        res.convertedFiles['eval-demo.js'].includes('createElement("li")'),
        'eval-demo.js must convert both SVG circles (createElementNS) and Array.reduce list');
    },
  },
];

module.exports = { tests };
