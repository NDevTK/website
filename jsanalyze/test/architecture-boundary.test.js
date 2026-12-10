// architecture-boundary.test.js — D11.1 engine/consumer boundary invariants,
// TypeDB-driven name-matching false-positive guards, pure-Trace consumer
// contracts, and engine-level Layer 5 custom `js.*` refutation tests.

'use strict';

const fs = require('fs');
const path = require('path');
const api = require('../src/index.js');
const { analyze } = api;
const taintReport = require('../consumers/taint-report.js');
const fetchTrace = require('../consumers/fetch-trace.js');
const csp = require('../consumers/csp-derive.js');
const domConvert = require('../consumers/dom-convert.js');
const { assert, assertEqual } = require('./run.js');

const CONSUMERS_DIR = path.join(__dirname, '..', 'consumers');

const tests = [
  {
    name: 'boundary: public entry point exposes clean engine namespaces',
    fn() {
      assertEqual(typeof api.analyze, 'function');
      assertEqual(typeof api.parse, 'function');
      assert(api.query && typeof api.query === 'object');
      assert(api.smt && typeof api.smt.parseSmtExpr === 'function');
      assert(api.smt && typeof api.smt.serializeSmtAst === 'function');
      assert(api.smt && typeof api.smt.rewriteSmtAst === 'function');
      assert(api.smt && typeof api.smt.extractStaticPrefix === 'function');
      assert(api.smt && typeof api.smt.extractConcatPattern === 'function');
      assert(api.smt && typeof api.smt.evalSmtString === 'function');
      assert(api.z3 && typeof api.z3.checkPathSat === 'function');
      assert(api.z3 && typeof api.z3.getModelWithStatus === 'function');
      assert(api.z3 && typeof api.z3.solveWitness === 'function');
      assert(api.html && typeof api.html.tokenize === 'function');
      assert(api.defaultTypeDB && typeof api.defaultTypeDB === 'object');
      assertEqual(typeof api.resetCache, 'function');
      assertEqual(typeof api.AssumptionTracker, 'function');
      assert(api.REASONS && typeof api.REASONS === 'object');
      assert(api.DEFAULT_ACCEPT instanceof Set);
    },
  },
  {
    name: 'boundary: root package entry, semantic effects, query.effects(), and consumer-free src/',
    async fn() {
      const rootPkg = require('..');
      assertEqual(rootPkg.analyze, api.analyze, 'require("./jsanalyze") must re-export src/index.js');
      assertEqual(typeof rootPkg.query.effects, 'function', 'query.effects() must be exported');

      const tdbSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'default-typedb.js'), 'utf8');
      assert(!/^\s*(?:network|csp|domConvert):\s*\{/m.test(tdbSrc),
        'default-typedb.js must use consumer-agnostic semantic `effect:` descriptors');

      const transferDir = path.join(__dirname, '..', 'src', 'transfer');
      for (const sub of ['operators.js', 'selectors.js', 'sinks.js', 'builtins.js', 'construct.js']) {
        assert(fs.existsSync(path.join(transferDir, sub)),
          'expected modular src/transfer/' + sub);
      }
      const builtinsDir = path.join(transferDir, 'builtins');
      for (const sub of ['core.js', 'array.js', 'object.js', 'collections.js', 'web.js', 'string-regexp.js']) {
        assert(fs.existsSync(path.join(builtinsDir, sub)),
          'expected modular src/transfer/builtins/' + sub);
      }

      // AST-first SMT formulas carry structural `.ast` nodes directly.
      const f = api.smt.mkConcat(api.smt.mkSym('x', 'String'), api.smt.mkConst('!'));
      assert(f.ast && f.ast.op === 'str.++' && f.ast.args.length === 2, 'SMT formulas must be AST-first');
      assertEqual(api.smt.astOf(f), f.ast, 'astOf(formula) must return formula.ast in O(1)');
      assertEqual(f.expr, '(str.++ |x| "!")', 'lazy .expr must serialize canonical SMT-LIB');

      const trace = await analyze('fetch("https://api.example/x"); eval(location.hash); document.body.innerHTML = "<b>hi</b>";');
      assertEqual(typeof trace.solveWitness, 'function', 'Trace must expose trace.solveWitness()');
      assertEqual(trace.getRewriteData, undefined, 'core Trace must stay free of dom-convert rewrite plumbing');
      assertEqual(trace.htmlSites, undefined, 'core Trace must not carry dom-convert htmlSites');
      assertEqual(trace.htmlCallSites, undefined, 'core Trace must not carry dom-convert htmlCallSites');

      const netCalls = rootPkg.query.effects(trace, 'network-request');
      assertEqual(netCalls.length, 1, 'query.effects(trace, "network-request") must find fetch');
      const evalCalls = rootPkg.query.effects(trace, { kind: 'code-eval', form: 'eval' });
      assertEqual(evalCalls.length, 1, 'query.effects(trace, { kind, form }) must find eval');
      const typedCalls = rootPkg.query.calls(trace, { effect: 'code-eval', excludeUserClosures: true });
      assertEqual(typedCalls.length, 1, 'query.calls supports semantic effect filters');
    },
  },
  {
    name: 'boundary: consumers import only ../src/index.js (no internal engine modules or duplicate parsers)',
    fn() {
      const files = fs.readdirSync(CONSUMERS_DIR).filter(f => f.endsWith('.js'));
      assert(files.length >= 5, 'expected consumer files');
      for (const f of files) {
        const src = fs.readFileSync(path.join(CONSUMERS_DIR, f), 'utf8');
        const reqs = src.match(/require\(['"]\.\.\/src\/[^'"]+['"]\)/g) || [];
        for (const r of reqs) {
          assertEqual(r, "require('../src/index.js')",
            f + ' must only import ../src/index.js, found ' + r);
        }
        assert(!/\bfunction\s+parseSmtStrConcatPattern\b/.test(src),
          f + ' must not duplicate SMT parser parseSmtStrConcatPattern');
        assert(!/\bfunction\s+parseTerm\b/.test(src),
          f + ' must not duplicate SMT parser parseTerm');
        assert(!/\bfunction\s+solveWith(?:UrlProtocolAxioms|StringNormalizers|DecoderReduction)\b/.test(src),
          f + ' must not duplicate engine Z3 custom-op solver reductions');
      }

      const dcSrc = fs.readFileSync(path.join(CONSUMERS_DIR, 'dom-convert.js'), 'utf8');
      assert(!/\bsplitTopLevelCall\b/.test(dcSrc),
        'dom-convert.js must use AST syntax spans via ./html-templates.js, not splitTopLevelCall');
      assert(!/\bsplitTopLevelAssign\b/.test(dcSrc),
        'dom-convert.js must use AST syntax spans via ./html-templates.js, not splitTopLevelAssign');
      assert(!fs.existsSync(path.join(__dirname, '..', 'src', 'html-templates.js')),
        'html-templates.js is consumer-side DOM-rewriting logic and must live in consumers/, not src/');

      const cspSrc = fs.readFileSync(path.join(CONSUMERS_DIR, 'csp-derive.js'), 'utf8');
      assert(!/\bHTML\.tokenize\b/.test(cspSrc),
        'csp-derive.js must read trace.htmlResources instead of re-tokenizing HTML');
      assert(!/\bcollectHtmlInputFiles\b/.test(cspSrc),
        'csp-derive.js must not re-scan raw input HTML files');

      const ftSrc = fs.readFileSync(path.join(CONSUMERS_DIR, 'fetch-trace.js'), 'utf8');
      assert(!/['"]h:['"]/.test(ftSrc) && !/['"]f:['"]/.test(ftSrc),
        'fetch-trace.js must read clean .entries snapshots, not internal h:/f: heap keys');
    },
  },
  {
    name: 'boundary: zero acorn dependency across engine, consumers, analyzer, and vendor',
    fn() {
      const vendorDir = path.join(__dirname, '..', 'vendor');
      const vendorFiles = fs.readdirSync(vendorDir);
      for (const vf of vendorFiles) {
        assert(!/acorn/i.test(vf), 'vendored acorn file must be removed: ' + vf);
      }
      const srcDir = path.join(__dirname, '..', 'src');
      const walkJs = (dir, prefix) => {
        const res = [];
        const stack = [{ dir, prefix: prefix || '' }];
        while (stack.length > 0) {
          const cur = stack.pop();
          for (const f of fs.readdirSync(cur.dir).sort()) {
            const full = path.join(cur.dir, f);
            const st = fs.statSync(full);
            if (st.isDirectory()) stack.push({ dir: full, prefix: cur.prefix + f + '/' });
            else if (f.endsWith('.js')) res.push({ rel: cur.prefix + f, full });
          }
        }
        return res;
      };
      for (const f of walkJs(srcDir, 'src/')) {
        const s = fs.readFileSync(f.full, 'utf8');
        assert(!/\bacorn\b/i.test(s), f.rel + ' must not reference acorn');
      }
      for (const f of fs.readdirSync(CONSUMERS_DIR).filter(x => x.endsWith('.js'))) {
        const s = fs.readFileSync(path.join(CONSUMERS_DIR, f), 'utf8');
        assert(!/\bacorn\b/i.test(s), 'consumers/' + f + ' must not reference acorn');
      }
      const analyzerDir = path.join(__dirname, '..', '..', 'analyzer');
      for (const f of fs.readdirSync(analyzerDir).filter(x => x.endsWith('.js'))) {
        const s = fs.readFileSync(path.join(analyzerDir, f), 'utf8');
        assert(!/\bacorn\b/i.test(s), 'analyzer/' + f + ' must not reference acorn');
      }
    },
  },
  {
    name: 'no-FP: shadowed globals (fetch, Request, eval, setTimeout, Worker, importScripts) produce zero false positives',
    async fn() {
      const code = `
        function fetch(u) { return u; }
        function Request(u) { this.url = u; }
        function eval(x) { return x; }
        function setTimeout(fn, ms) { return 1; }
        function Worker(u) { this.u = u; }
        function importScripts(u) { return u; }

        fetch('https://fake-fetch.example/api');
        new Request('https://fake-req.example/api');
        eval(location.hash);
        setTimeout(location.hash, 10);
        new Worker('https://fake-worker.example/w.js');
        importScripts('https://fake-script.example/s.js');
      `;
      const tr = await taintReport.analyze(code);
      assertEqual(tr.flows.length, 0, 'shadowed eval/setTimeout must produce 0 taint flows');

      const ft = await fetchTrace.trace(code);
      assertEqual(ft.length, 0, 'shadowed fetch/Request must produce 0 network requests');

      const policy = await csp.derive(code);
      assertEqual(policy['report-unsafe-eval'], false, 'shadowed eval/setTimeout must not flag unsafe-eval');
      assert(!policy['connect-src'].includes('https://fake-fetch.example'), 'shadowed fetch must not pollute connect-src');
      assert(!policy['connect-src'].includes('https://fake-req.example'), 'shadowed Request must not pollute connect-src');
      assert(!policy['worker-src'].includes('https://fake-worker.example'), 'shadowed Worker must not pollute worker-src');
      assert(!policy['script-src'].includes('https://fake-script.example'), 'shadowed importScripts must not pollute script-src');

      const conv = await domConvert.convertProject({ 'app.js': code });
      assertEqual(conv['app.js'], undefined, 'dom-convert must leave shadowed eval/setTimeout untouched');
    },
  },
  {
    name: 'no-FP: plain JS objects with DOM/network method names produce zero false positives',
    async fn() {
      const code = `
        const store = {
          setAttribute(k, v) { this[k] = v; },
          setAttributeNS(ns, k, v) { this[k] = v; },
          insertAdjacentHTML(p, s) { this.buf = s; },
          setHTMLUnsafe(s) { this.buf = s; },
          createContextualFragment(s) { return s; },
          write(s) { this.buf = s; },
          writeln(s) { this.buf = s; },
          open(m, u) { this.url = u; },
          send(b) { this.body = b; },
          sendBeacon(u, b) { this.url = u; },
        };
        store.setAttribute('onclick', location.hash);
        store.setAttributeNS(null, 'href', location.hash);
        store.insertAdjacentHTML('beforeend', '<b>' + location.hash + '</b>');
        store.setHTMLUnsafe('<i>hi</i>');
        store.createContextualFragment('<span>hi</span>');
        store.write('<b>hi</b>');
        store.writeln(location.hash);
        store.open('POST', 'https://fake-xhr.example/x');
        store.send('data');
        store.sendBeacon('https://fake-beacon.example/b', 'x');

        function uncalledHelper() {
          const localPlain = {
            insertAdjacentHTML(p, s) {},
            setHTMLUnsafe(s) {},
            innerHTML: '',
          };
          localPlain.insertAdjacentHTML('beforeend', '<b>nope</b>');
          localPlain.setHTMLUnsafe('<i>nope</i>');
          localPlain.innerHTML = '<p>nope</p>';
        }
      `;
      const tr = await taintReport.analyze(code);
      assertEqual(tr.flows.length, 0, 'plain-object methods must produce 0 taint flows');

      const ft = await fetchTrace.trace(code);
      assertEqual(ft.length, 0, 'plain-object open/send/sendBeacon must produce 0 requests');

      const policy = await csp.derive(code);
      assertEqual(policy['report-unsafe-inline'], false, 'plain-object HTML methods must not flag unsafe-inline');
      assert(!policy['connect-src'].includes('https://fake-xhr.example'), 'plain-object open must not pollute connect-src');
      assert(!policy['connect-src'].includes('https://fake-beacon.example'), 'plain-object sendBeacon must not pollute connect-src');

      const conv = await domConvert.convertProject({ 'app.js': code });
      assertEqual(conv['app.js'], undefined, 'dom-convert must leave plain-object methods untouched');
    },
  },
  {
    name: 'positive: genuine DOM/Web APIs and unannotated helper DOM params still resolve and convert cleanly',
    async fn() {
      const code = `
        fetch('https://real-api.example/v1');
        new Worker('https://real-worker.example/w.js');
        document.body.setHTMLUnsafe('<b>hello</b>');
        const frag = document.createRange().createContextualFragment('<i>world</i>');
        document.write('<span>doc</span>');
        function renderParam(el) {
          el.insertAdjacentHTML('beforeend', '<em>param</em>');
        }
      `;
      const ft = await fetchTrace.trace(code);
      assertEqual(ft.length, 1);
      assertEqual(ft[0].url, 'https://real-api.example/v1');

      const policy = await csp.derive(code);
      assert(policy['connect-src'].includes('https://real-api.example'));
      assert(policy['worker-src'].includes('https://real-worker.example'));

      const conv = await domConvert.convertProject({ 'app.js': code });
      const out = conv['app.js'];
      assert(typeof out === 'string', 'dom-convert must rewrite genuine DOM sinks');
      assert(!out.includes('setHTMLUnsafe'), 'setHTMLUnsafe must be converted');
      assert(!out.includes('createContextualFragment'), 'createContextualFragment must be converted');
      assert(!out.includes('document.write'), 'document.write must be converted');
      assert(!out.includes('insertAdjacentHTML'), 'unannotated param insertAdjacentHTML must be converted');
    },
  },
  {
    name: 'engine Layer 5: refutes impossible custom js.* branches across all consumers without false refutations',
    async fn() {
      const deadCode = `
        const s = location.hash.slice(1);
        if (s.toLowerCase() === 'ADMIN') {
          fetch('https://dead-branch.example/secret');
          document.body.innerHTML = s;
        }
        if (s.toUpperCase() === 'admin') {
          document.body.innerHTML = s;
        }
        if (s.trim().startsWith(' ')) {
          document.body.innerHTML = s;
        }
        if (s.trimEnd().endsWith('\\t')) {
          document.body.innerHTML = s;
        }
        if (encodeURIComponent(s) === '<script>') {
          document.body.innerHTML = s;
        }
        if (s.startsWith('javascript:') && new URL(s).protocol === 'https:') {
          location.href = s;
        }
      `;
      const trace = await analyze(deadCode);
      assertEqual(trace.taintFlows.length, 0, 'all 6 impossible js.* branches must be refuted at Layer 5');

      const ft = await fetchTrace.trace(deadCode, { trace });
      assertEqual(ft.length, 0, 'fetch inside refuted js.toLowerCase branch must be pruned');

      const policy = await csp.derive(deadCode, { trace });
      assert(!policy['connect-src'].includes('https://dead-branch.example'),
        'dead branch origin must not leak into CSP');

      // Soundness check: mixed-case satisfiable conjunction MUST NOT be falsely refuted.
      const liveCode = `
        if (location.hash.startsWith('#A') && location.hash.slice(1).toLowerCase() === 'a') {
          document.body.innerHTML = location.hash;
        }
      `;
      const liveTrace = await analyze(liveCode);
      assertEqual(liveTrace.taintFlows.length, 1,
        'satisfiable mixed-case guard must NOT be falsely refuted');
    },
  },
  {
    name: 'pure-Trace contract: csp.derive(null, { trace }) derives full HTML & CSS CSP from trace.htmlResources',
    async fn() {
      const files = {
        'index.html': `<!doctype html>
          <html>
            <head>
              <base href="https://base.example/">
              <link rel="stylesheet" href="https://styles.example/app.css">
              <link rel="preload" as="font" href="https://fonts.example/f.woff2">
              <script src="https://scripts.example/app.js"></script>
              <style>body { background: url(https://css-img.example/bg.png); }</style>
            </head>
            <body>
              <img src="https://img.example/a.png">
              <iframe src="https://frame.example/f"></iframe>
              <form action="https://form.example/submit"></form>
              <button onclick="doIt()">Click</button>
            </body>
          </html>`,
        'extra.css': '@import url("https://imported-css.example/reset.css"); .icon { background: url("https://ext-img.example/i.svg"); }',
      };
      const trace = await analyze(files);
      assert(trace.htmlResources && trace.htmlResources.hasInlineHandler, 'trace.htmlResources must capture inline handler');
      assert(trace.htmlResources.hasInlineStyle, 'trace.htmlResources must capture inline style');

      // Pass `null` as input — csp.derive MUST derive everything strictly from `trace`.
      const policy = await csp.derive(null, { trace });
      assert(policy['script-src'].includes('https://scripts.example'));
      assert(policy['style-src'].includes('https://styles.example'));
      assert(policy['style-src'].includes('https://imported-css.example'));
      assert(policy['font-src'].includes('https://fonts.example'));
      assert(policy['img-src'].includes('https://img.example'));
      assert(policy['img-src'].includes('https://css-img.example'));
      assert(policy['img-src'].includes('https://ext-img.example'));
      assert(policy['frame-src'].includes('https://frame.example'));
      assert(policy['form-action'].includes('https://form.example'));
      assert(policy['base-uri'].includes('https://base.example'));
      assertEqual(policy['report-unsafe-inline'], true);
    },
  },
];

module.exports = { tests };
