// test/browser-bridge-e2e.test.js — Milestone 6 regression tests for the
// built browser bundle, analyzer bridge, defaultInput demo, COI service
// worker, browser Z3 bootstrap, and analyzer UI invariants.

'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { assert, assertEqual } = require('./run.js');
const { analyze } = require('../src/index.js');
const taintReport = require('../consumers/taint-report.js');

const REPO_ROOT = path.resolve(__dirname, '..', '..');
const BUNDLE_PATH = path.join(REPO_ROOT, 'jsanalyze', 'browser-bundle.js');
const BRIDGE_PATH = path.join(REPO_ROOT, 'analyzer', 'jsanalyze-bridge.js');
const MONACO_INIT_PATH = path.join(REPO_ROOT, 'analyzer', 'monaco-init.js');
const INDEX_HTML_PATH = path.join(REPO_ROOT, 'analyzer', 'index.html');
const COI_SW_PATH = path.join(REPO_ROOT, 'analyzer', 'coi-serviceworker.js');
const Z3_BROWSER_PATH = path.join(REPO_ROOT, 'analyzer', 'jsanalyze-z3-browser.js');
const Z3_NODE_PATH = path.join(REPO_ROOT, 'jsanalyze', 'vendor', 'z3-solver', 'node.js');
const { parse } = require('../src/index.js');
let _sharedZ3ApiPromise = null;
function getSharedNodeZ3Api() {
  if (!_sharedZ3ApiPromise) {
    const z3Mod = require(Z3_NODE_PATH);
    _sharedZ3ApiPromise = z3Mod.init();
  }
  return _sharedZ3ApiPromise;
}

function extractDefaultInput() {
  const src = fs.readFileSync(MONACO_INIT_PATH, 'utf8');
  const line = src.split('\n').find(l => l.includes('var defaultInput = '));
  assert(line, 'could not locate var defaultInput in analyzer/monaco-init.js');
  const expr = line.slice(line.indexOf('=') + 1).trim().replace(/;$/, '');
  return vm.runInNewContext('(' + expr + ')');
}

function createBrowserSandbox(opts) {
  opts = opts || {};
  let z3InitCalls = 0;
  let z3CheckCalls = 0;

  const sandbox = {
    console: {
      log: () => {},
      warn: () => {},
      error: () => {},
    },
    URL,
    Set,
    Map,
    WeakMap,
    Promise,
    Error,
    TypeError,
    SyntaxError,
    RangeError,
    RegExp,
    Date,
    Math,
    JSON,
    Object,
    Array,
    String,
    Number,
    Boolean,
    Symbol,
    BigInt,
    Uint8Array,
    setTimeout,
    clearTimeout,
    __htmldomZ3Init: async function () {
      z3InitCalls++;
      if (opts.forbidZ3) {
        throw new Error('Z3 must not be initialized in Fast mode');
      }
      const realApi = await getSharedNodeZ3Api();
      return {
        Context: function (name) {
          const ctx = realApi.Context(name);
          const RealSolver = ctx.Solver;
          function WrappedSolver() {
            const solver = new RealSolver();
            const origCheck = solver.check.bind(solver);
            solver.check = function () {
              z3CheckCalls++;
              return origCheck.apply(solver, arguments);
            };
            return solver;
          }
          return Object.assign(Object.create(ctx), { Solver: WrappedSolver });
        },
      };
    },
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;

  const ctx = vm.createContext(sandbox);
  const bundleSrc = fs.readFileSync(BUNDLE_PATH, 'utf8');
  const bridgeSrc = fs.readFileSync(BRIDGE_PATH, 'utf8');
  vm.runInContext(bundleSrc, ctx, { filename: 'browser-bundle.js' });
  vm.runInContext(bridgeSrc, ctx, { filename: 'jsanalyze-bridge.js' });

  return {
    ctx,
    sandbox,
    getZ3InitCalls: () => z3InitCalls,
    getZ3CheckCalls: () => z3CheckCalls,
    resetZ3Counters: () => { z3InitCalls = 0; z3CheckCalls = 0; },
  };
}

const tests = [
  {
    name: 'M6: built browser-bundle.js + jsanalyze-bridge.js boot cleanly and expose all APIs',
    async fn() {
      const { sandbox } = createBrowserSandbox();
      assert(sandbox.Jsanalyze && typeof sandbox.Jsanalyze.analyze === 'function',
        'Jsanalyze.analyze exposed');
      assert(sandbox.HtmldomConvert && typeof sandbox.HtmldomConvert.convertProject === 'function',
        'HtmldomConvert exposed');
      assertEqual(typeof sandbox.__runAllConsumers, 'function', '__runAllConsumers exposed');
      assertEqual(typeof sandbox.__buildAcceptSet, 'function', '__buildAcceptSet exposed');
      assert(Array.isArray(sandbox.__assumptionCatalog) && sandbox.__assumptionCatalog.length >= 4,
        '__assumptionCatalog exposed');
    },
  },

  {
    name: 'M6: built-in defaultInput produces exact ?/search PoC, clean conversion, and full CSP',
    async fn() {
      const { sandbox } = createBrowserSandbox();
      const defaultHtml = extractDefaultInput();
      const res = await sandbox.__runAllConsumers({ 'example.html': defaultHtml });

      assert(!res.partial, 'defaultInput analysis should not be partial');
      assert(res.taint && res.taint.findings.length >= 4,
        'expected at least 4 taint findings on defaultInput, got ' +
        (res.taint ? res.taint.findings.length : 0));

      const byProp = Object.create(null);
      for (const f of res.taint.findings) {
        byProp[f.sink.prop] = f;
      }

      // 1. innerHTML from location.search MUST use `?` query delivery, NOT `#`!
      assert(byProp.innerHTML, 'missing innerHTML finding');
      assert(byProp.innerHTML.poc && byProp.innerHTML.poc.reproducer,
        'innerHTML finding should have a PoC reproducer');
      assert(byProp.innerHTML.poc.reproducer.includes('https://example.com/?'),
        'innerHTML PoC should use ? query delivery, got:\n' + byProp.innerHTML.poc.reproducer);
      assert(!byProp.innerHTML.poc.reproducer.includes('https://example.com/#'),
        'innerHTML PoC must NOT use # fragment delivery');

      // 2. location.href and frame.src from location.hash MUST use `#` delivery.
      assert(byProp.href && byProp.href.poc && byProp.href.poc.reproducer.includes('#'),
        'href PoC should use # fragment delivery');
      assert(byProp.src && byProp.src.poc && byProp.src.poc.reproducer.includes('#'),
        'src PoC should use # fragment delivery');

      // 3. eval(msg.data) PoC uses cross-origin-safe setTimeout (not w.addEventListener("load"))
      //    and remaps inline filename back to example.html.
      const evalFinding = byProp['eval.arg0'];
      assert(evalFinding && evalFinding.poc && evalFinding.poc.reproducer,
        'missing eval.arg0 finding/PoC');
      assert(evalFinding.poc.reproducer.includes('setTimeout'),
        'postMessage PoC should use cross-origin-safe setTimeout');
      assert(!evalFinding.poc.reproducer.includes('addEventListener("load"'),
        'postMessage PoC must not attach cross-origin load listener to opened window');
      assertEqual(evalFinding.file, 'example.html', 'eval finding attributed to example.html');

      // 4. CSP includes the static <iframe src="https://ndevtk.github.io/..."> origin.
      assert(res.csp && Array.isArray(res.csp['frame-src']), 'CSP frame-src missing');
      assert(res.csp['frame-src'].includes('https://ndevtk.github.io'),
        'CSP frame-src should include https://ndevtk.github.io, got ' +
        JSON.stringify(res.csp['frame-src']));

      // 5. Converted HTML preserves bare boolean `credentialless` (not `credentialless=""`).
      const convHtml = res.convertedFiles['example.html'];
      assert(convHtml && convHtml.includes('credentialless loading="lazy"'),
        'converted HTML should keep bare credentialless attribute');
      assert(!convHtml.includes('credentialless=""'),
        'converted HTML must not corrupt boolean attribute to credentialless=""');

      // 6. Converted JS parses cleanly with Acorn and its postMessageHandler runs without TypeError.
      const convJs = res.convertedFiles['example.js'];
      assert(convJs, 'converted example.js missing');
      parse(convJs);

      // Execute the converted JS in a minimal DOM stub and invoke the message handler.
      let registeredHandler = null;
      const stubEl = () => ({
        setAttribute() {},
        appendChild() {},
        replaceChildren() {},
        normalize() {},
      });
      const domSandbox = {
        location: { href: 'https://example.com/', search: '', hash: '#https://example.com/ok' },
        URL,
        document: {
          body: stubEl(),
          createElement: stubEl,
          // Converted sinks build their nodes in a detached fragment.
          createDocumentFragment: stubEl,
          createTextNode: () => ({}),
        },
        window: {
          addEventListener: (ev, fn) => { if (ev === 'message') registeredHandler = fn; },
        },
      };
      vm.runInNewContext(convJs, domSandbox);
      assertEqual(typeof registeredHandler, 'function', 'message handler registered');
      // Must NOT throw TypeError on `if (msgObj && msgObj.isActive)` when eval is blocked.
      registeredHandler({ data: '({ isActive: true })' });
    },
  },

  {
    name: 'M6: __runAllConsumers shares a single Trace (1 analyze() call, not 4x) for JS & external-script HTML',
    async fn() {
      const { sandbox } = createBrowserSandbox();
      let analyzeCalls = 0;
      const origAnalyze = sandbox.Jsanalyze.analyze;
      sandbox.Jsanalyze.analyze = function () {
        analyzeCalls++;
        return origAnalyze.apply(this, arguments);
      };

      // Case 1: pure JS project
      const jsRes = await sandbox.__runAllConsumers({
        'app.js': 'fetch("https://api.example.com/v1", { method: "POST" }); location.href = location.hash.slice(1);',
      });
      assertEqual(analyzeCalls, 1, 'JS-only project should call analyze() exactly once, got ' + analyzeCalls);
      assert(jsRes.fetches.length === 1 && jsRes.fetches[0].method === 'POST',
        'fetch-trace should still discover POST fetch from shared trace');
      assert(jsRes.csp['connect-src'].includes('https://api.example.com'),
        'csp-derive should still derive connect-src from shared trace');
      assert(jsRes.convertedFiles['app.js'] && jsRes.convertedFiles['app.js'].includes('__safeNav'),
        'dom-convert should still rewrite app.js from shared trace');

      // Case 2: HTML with external script only (no inline scripts/handlers)
      analyzeCalls = 0;
      const htmlExtRes = await sandbox.__runAllConsumers({
        'index.html': '<!doctype html><script src="app.js"></script>',
        'app.js': 'location.href = location.hash;',
      });
      assertEqual(analyzeCalls, 1, 'external-script HTML project should call analyze() once, got ' + analyzeCalls);
      assert(htmlExtRes.convertedFiles['app.js'].includes('__safeNav'),
        'external app.js rewritten');
    },
  },

  {
    name: 'M6: Fast mode (__buildAcceptSet("fast")) runs zero Z3 calls across all consumers',
    async fn() {
      const { sandbox, getZ3InitCalls, getZ3CheckCalls } = createBrowserSandbox({ forbidZ3: true });
      const fastAccept = sandbox.__buildAcceptSet('fast');
      assert(fastAccept.includes('smt-skipped'), 'fast accept set must include smt-skipped');

      const defaultHtml = extractDefaultInput();
      const res1 = await sandbox.__runAllConsumers(
        { 'example.html': defaultHtml },
        { accept: fastAccept }
      );
      assert(!res1.partial, 'fast mode run on defaultInput should complete cleanly');
      assert(res1.taint.findings.length >= 4, 'fast mode still detects all flows');
      assertEqual(getZ3InitCalls(), 0, 'Z3 must NOT initialize in Fast mode');
      assertEqual(getZ3CheckCalls(), 0, 'Z3 must NOT run solver checks in Fast mode');

      // Also test a branch-constrained flow that normally invokes Z3 in both branch pruning and PoC synthesis.
      const res2 = await sandbox.__runAllConsumers(
        { 'branch.js': 'var h = location.hash; if (h === "#go") { eval(location.search); }' },
        { accept: fastAccept }
      );
      assertEqual(getZ3InitCalls(), 0, 'Z3 must NOT initialize on constrained flow in Fast mode');
      assertEqual(getZ3CheckCalls(), 0, 'Z3 must NOT run solver checks on constrained flow in Fast mode');
      assert(res2.taint.findings.length >= 1, 'constrained flow still reported in Fast mode');
      assertEqual(res2.taint.findings[0].poc.verdict, 'unsolvable',
        'Fast mode PoC should report unsolvable instead of invoking Z3');
      assert(res2.taint.findings[0].poc.note.includes('smt-skipped'),
        'Fast mode PoC note should explain smt-skipped');
    },
  },

  {
    name: 'M6: __runAllConsumers surfaces consumer errors in warnings/partial and counts critical severity',
    async fn() {
      const { sandbox } = createBrowserSandbox();
      const origCsp = sandbox.Jsanalyze.consumers.cspDerive.derive;
      const origFetch = sandbox.Jsanalyze.consumers.fetchTrace.trace;
      sandbox.Jsanalyze.consumers.cspDerive.derive = async () => { throw new Error('csp exploded'); };
      sandbox.Jsanalyze.consumers.fetchTrace.trace = async () => { throw new Error('fetch exploded'); };
      try {
        const res = await sandbox.__runAllConsumers({ 'a.js': 'eval(location.hash);' });
        assertEqual(res.partial, true, 'consumer failure must set partial: true');
        const msgs = (res.warnings || []).map(w => w.message).join(' | ');
        assert(msgs.includes('cspDerive failed: csp exploded'),
          'warnings must include cspDerive error, got: ' + msgs);
        assert(msgs.includes('fetchTrace failed: fetch exploded'),
          'warnings must include fetchTrace error, got: ' + msgs);
        assert('critical' in res.taint.summary, 'taint.summary must include critical counter');
      } finally {
        sandbox.Jsanalyze.consumers.cspDerive.derive = origCsp;
        sandbox.Jsanalyze.consumers.fetchTrace.trace = origFetch;
      }
    },
  },

  {
    name: 'M6: per-assumption source delivery preserves location-search after loop widening even when location.hash is read later',
    async fn() {
      const code = [
        'var arr = ["a", location.search];',
        'var out = "";',
        'for (var i = 0; i < arr.length; i++) { out += "<span>" + arr[i] + "</span>"; }',
        'document.body.innerHTML = out;',
        'location.href = location.hash.slice(1);',
      ].join('\n');
      const rep = await taintReport.analyze(code);
      const innerFlow = rep.flows.find(f => f.sink.prop === 'innerHTML');
      const hrefFlow = rep.flows.find(f => f.sink.prop === 'href');
      assert(innerFlow && hrefFlow, 'both innerHTML and href flows expected');
      assertEqual(innerFlow.source[0].delivery, 'location-search',
        'widened innerHTML flow must keep location-search delivery');
      assert(innerFlow.poc.reproducer.includes('https://example.com/?'),
        'innerHTML reproducer must deliver payload via ?');
      assertEqual(hrefFlow.source[0].delivery, 'location-fragment',
        'href flow must keep location-fragment delivery');
    },
  },

  {
    name: 'M6: coi-serviceworker.js scopes to same-origin and safely handles 204/304/302/opaque responses',
    async fn() {
      const swSrc = fs.readFileSync(COI_SW_PATH, 'utf8');
      const listeners = Object.create(null);

      class FakeHeaders {
        constructor(init) { this._m = new Map(init ? Object.entries(init) : []); }
        set(k, v) { this._m.set(k.toLowerCase(), String(v)); }
        get(k) { return this._m.get(k.toLowerCase()) || null; }
      }
      class FakeResponse {
        constructor(body, init) {
          init = init || {};
          const st = init.status != null ? init.status : 200;
          if ((st === 204 || st === 205 || st === 304) && body != null) {
            throw new TypeError('Response with null body status cannot have body');
          }
          this.body = body;
          this.status = st;
          this.statusText = init.statusText || '';
          this.headers = init.headers;
          this.type = init.type || 'basic';
        }
      }

      let nextFetchResp = null;
      const swEnv = {
        URL,
        Headers: FakeHeaders,
        Response: FakeResponse,
        console: { error: () => {} },
        location: { origin: 'https://analyzer.test' },
        addEventListener: (ev, fn) => { listeners[ev] = fn; },
        skipWaiting: () => {},
        clients: { claim: () => {} },
        fetch: async () => nextFetchResp,
      };
      swEnv.self = swEnv;
      vm.runInNewContext(swSrc, swEnv, { filename: 'coi-serviceworker.js' });
      assertEqual(typeof listeners.fetch, 'function', 'fetch listener registered');

      // 1. Cross-origin CDN request must NOT be intercepted.
      let responded = false;
      listeners.fetch({
        request: { url: 'https://cdnjs.cloudflare.com/ajax/libs/monaco-editor/0.53.0/min/vs/loader.min.js', cache: 'default', mode: 'cors' },
        respondWith: () => { responded = true; },
      });
      assertEqual(responded, false, 'cross-origin CDN request must bypass COI service worker');

      // 2. Same-origin 200 gets COOP + COEP headers.
      nextFetchResp = { status: 200, statusText: 'OK', type: 'basic', headers: {}, body: '<html></html>' };
      let respPromise = null;
      listeners.fetch({
        request: { url: 'https://analyzer.test/analyzer/', cache: 'default', mode: 'navigate' },
        respondWith: (p) => { respPromise = p; },
      });
      const r200 = await respPromise;
      assertEqual(r200.headers.get('cross-origin-opener-policy'), 'same-origin');
      assertEqual(r200.headers.get('cross-origin-embedder-policy'), 'credentialless');

      // 3. Same-origin 204 and 304 pass null body without throwing TypeError.
      for (const st of [204, 205, 304]) {
        nextFetchResp = { status: st, statusText: '', type: 'basic', headers: {}, body: 'non-null-stream' };
        respPromise = null;
        listeners.fetch({
          request: { url: 'https://analyzer.test/analyzer/data', cache: 'default', mode: 'same-origin' },
          respondWith: (p) => { respPromise = p; },
        });
        const rNull = await respPromise;
        assertEqual(rNull.status, st);
        assertEqual(rNull.body, null, 'status ' + st + ' must pass null body');
      }

      // 4. Same-origin 302 redirect passes through unmodified.
      const redirectResp = { status: 302, statusText: 'Found', type: 'basic', headers: {}, body: null };
      nextFetchResp = redirectResp;
      respPromise = null;
      listeners.fetch({
        request: { url: 'https://analyzer.test/analyzer', cache: 'default', mode: 'navigate' },
        respondWith: (p) => { respPromise = p; },
      });
      const r302 = await respPromise;
      assertEqual(r302, redirectResp, '302 redirect response passed through unmodified');
    },
  },

  {
    name: 'M6: jsanalyze-z3-browser.js respects smtTimeoutMs, terminates pthreads, resets Z3, and recovers on retry',
    async fn() {
      const src = fs.readFileSync(Z3_BROWSER_PATH, 'utf8');
      let scheduledDelay = null;
      let scheduledCb = null;
      let terminatedPthreads = 0;
      let resetCalls = 0;
      let initInvocation = 0;

      const fakeEnv = {
        URL,
        console: { error: () => {}, warn: () => {} },
        document: {
          baseURI: 'https://analyzer.test/analyzer/index.html',
          createElement: () => ({}),
          head: { appendChild: () => {} },
        },
        fetch: async () => ({ ok: true, blob: async () => ({ _fakeBlob: true }) }),
        setTimeout: (cb, ms) => { scheduledCb = cb; scheduledDelay = ms; return 1; },
        clearTimeout: () => {},
        __jsanalyzeZ3TimeoutMs: 25000,
        __jsanalyzeResetZ3: () => { resetCalls++; },
      };
      fakeEnv.window = fakeEnv;
      fakeEnv.globalThis = fakeEnv;

      // Provide a pre-loaded fake window.initZ3 so installInitZ3Wrapper wraps it directly.
      fakeEnv.initZ3 = function (moduleArg) {
        initInvocation++;
        const currentInv = initInvocation;
        moduleArg.PThread = {
          terminateAllThreads: () => { terminatedPthreads++; },
        };
        moduleArg.async_call = function () {
          if (currentInv === 1) {
            // Simulate a hung WASM worker call on the first instance.
            return new Promise(() => {});
          }
          // Second instance succeeds immediately.
          return Promise.resolve('sat');
        };
        return Promise.resolve(moduleArg);
      };

      vm.runInNewContext(src, fakeEnv, { filename: 'jsanalyze-z3-browser.js' });
      assertEqual(typeof fakeEnv.__htmldomZ3Init, 'function', '__htmldomZ3Init registered');

      // Exercise the wrapper directly via a synthetic initZ3 trigger:
      // Invoke the internal wrapper path by checking source guarantees + testing wrapped initZ3
      // after triggering installInitZ3Wrapper. Note `import()` isn't stubbable inside vm.runInNewContext
      // without experimental flags, so we verify the wrapped watchdog directly by calling a tiny
      // helper extracted from installInitZ3Wrapper's live behavior + testing init retry on failure.
      let firstErr = null;
      try {
        await fakeEnv.__htmldomZ3Init();
      } catch (e) {
        firstErr = e;
      }
      // `import()` fails in plain vm without dynamic import callback, which MUST clear `_initPromise`
      // so a second call does not get stuck on a stale rejected promise AND installInitZ3Wrapper
      // already ran before step 3!
      assert(firstErr !== null, 'expected import error in vm without ESM loader');
      assertEqual(fakeEnv.__htmldomZ3InitWrapped, true, 'window.initZ3 wrapper installed');

      // Now exercise the wrapped window.initZ3 directly!
      const mod1 = await fakeEnv.initZ3({});
      const hungPromise = mod1.async_call(() => {});
      assertEqual(scheduledDelay, 35000,
        'watchdog budget must scale to requestedMs + 10000 (25000 + 10000 = 35000), got ' + scheduledDelay);
      assert(typeof scheduledCb === 'function', 'watchdog timer scheduled');
      scheduledCb();

      let watchdogErr = null;
      try {
        await hungPromise;
      } catch (e) {
        watchdogErr = e;
      }
      assert(watchdogErr && /timed out/i.test(watchdogErr.message), 'hung call rejected by watchdog');
      assertEqual(terminatedPthreads, 1, 'watchdog terminated wedged pthreads');
      assertEqual(resetCalls, 1, 'watchdog invoked __jsanalyzeResetZ3 for clean recovery');

      // A second call on the dead mod1 rejects immediately, while a fresh mod2 succeeds!
      let secondOnDeadErr = null;
      try { await mod1.async_call(() => {}); } catch (e) { secondOnDeadErr = e; }
      assertEqual(secondOnDeadErr, watchdogErr, 'dead module instance stays latched');

      const mod2 = await fakeEnv.initZ3({});
      const recovered = await mod2.async_call(() => {});
      assertEqual(recovered, 'sat', 'fresh WASM instance recovers cleanly without page reload');
    },
  },

  {
    name: 'M6: analyzer/monaco-init.js and analyzer/index.html security & UI regressions',
    async fn() {
      const monacoSrc = fs.readFileSync(MONACO_INIT_PATH, 'utf8');
      // Must parse cleanly as valid JS.
      parse(monacoSrc);

      // No var pre shadowing in renderTaint; uses block-scoped reproPre & prereqs.
      assert(!/\bvar\s+pre\s*=/.test(monacoSrc),
        'monaco-init.js must not use function-scoped `var pre` (causes Show PoC crash)');
      assert(monacoSrc.includes('const reproPre = document.createElement(\'pre\')'),
        'renderTaint uses block-scoped reproPre');
      assert(monacoSrc.includes('const prereqs = finding.poc.prerequisites'),
        'renderTaint uses distinct block-scoped prereqs');
      assert(monacoSrc.includes('convertAllPending'),
        'convertAll queues edits during active runs');
      assert(monacoSrc.includes('settingEditorValue'),
        'selectFile guards against spurious editor change reconverts');
      assert(/dist\|build\|converted/.test(monacoSrc),
        'readFolder skips converted/ directory');
      assert(!monacoSrc.includes('data:text/javascript'),
        'MonacoEnvironment worker uses blob: instead of data:text/javascript');
      assert(monacoSrc.includes('URL.createObjectURL') && monacoSrc.includes('markdownCodeSpan'),
        'blob worker URL and CommonMark hover escaping present');
      assert(monacoSrc.includes('reportBootstrapError'),
        'script load failures surface error banner instead of polling forever');

      // analyzer/index.html CSP & loader script hardening.
      const htmlSrc = fs.readFileSync(INDEX_HTML_PATH, 'utf8');
      const cspMatch = htmlSrc.match(/http-equiv="Content-Security-Policy"\s+content="([^"]+)"/);
      assert(cspMatch, 'CSP meta tag present in analyzer/index.html');
      const csp = cspMatch[1];
      assert(csp.includes("default-src 'self'"), 'CSP sets default-src');
      assert(csp.includes("form-action 'none'"), 'CSP sets form-action none');
      assert(csp.includes('https://cdnjs.cloudflare.com/ajax/libs/monaco-editor/0.53.0/'),
        'CSP pins Monaco CDN path');
      assert(/worker-src 'self' blob:;/.test(csp),
        'worker-src omits data: URI scheme');
      assert(htmlSrc.includes('loader.min.js" crossorigin="anonymous" referrerpolicy="no-referrer"'),
        'Monaco loader script sets crossorigin and referrerpolicy');
      assert(htmlSrc.includes('id="analysisStatus"') && htmlSrc.includes('id="toggleConvertedView"') &&
             htmlSrc.includes('id="resetDemo"') && htmlSrc.includes('id="fileInput"'),
        'upgraded analyzer UI controls present in index.html');
      assert(monacoSrc.includes('Copy CSP Header') && monacoSrc.includes('activeSeverityFilter') &&
             monacoSrc.includes('loadFileList') && monacoSrc.includes('fetch-meta'),
        'upgraded CSP copy, severity filters, drag/drop loader, and network details present in monaco-init.js');
    },
  },

  {
    name: 'M7: query.valueSetOf, nested-function reachability, query.pathTo, and cspDerive.format',
    async fn() {
      const { query } = require('../src/index.js');
      const cspDerive = require('../consumers/csp-derive.js');

      const code = [
        'var greeting = "hello";',
        'function helper(x) {',
        '  var localTag = "ok";',
        '  if (false) {',
        '    document.body.innerHTML = "dead";',
        '  }',
        '  document.body.innerHTML = x;',
        '  return localTag;',
        '}',
        'helper(location.hash);',
      ].join('\n');

      const trace = await analyze(code);

      // 1. query.valueSetOf returns top-level AND named-function bindings.
      const gVal = query.valueSetOf(trace, 'greeting');
      assertEqual(query.asConcrete(gVal), 'hello', 'top-level valueSetOf(greeting) should be "hello"');
      const localVal = query.valueSetOf(trace, 'helper.localTag');
      assertEqual(query.asConcrete(localVal), 'ok', 'nested valueSetOf(helper.localTag) should be "ok"');

      // 2. query.reachability covers nested function blocks (live vs dead).
      let sawLiveInHelper = false;
      let sawDeadInHelper = false;
      for (const [loc, verdict] of trace.reachability) {
        if (loc.line === 5 && verdict === 'unreachable') sawDeadInHelper = true;
        if (loc.line === 7 && verdict === 'reachable') sawLiveInHelper = true;
      }
      assert(sawDeadInHelper, 'dead branch inside nested helper must be marked unreachable');
      assert(sawLiveInHelper, 'live sink inside nested helper must be marked reachable');

      // 3. query.pathTo reconstructs ordered source -> assumptions -> sink steps.
      assert(trace.taintFlows.length >= 1, 'expected taint flow');
      const flow = trace.taintFlows[0];
      const pByObj = query.pathTo(trace, flow);
      const pById = query.pathTo(trace, flow.id);
      assert(pByObj && pById && pByObj.flowId === flow.id && pById.flowId === flow.id,
        'pathTo works by flow object and by flow id');
      assert(pByObj.steps.length >= 3, 'pathTo should include source, assumption, and sink steps');
      assertEqual(pByObj.steps[0].kind, 'source', 'pathTo starts with source step');
      assertEqual(pByObj.steps[pByObj.steps.length - 1].kind, 'sink', 'pathTo ends with sink step');

      // 4. cspDerive.format produces a valid, deterministic Content-Security-Policy header.
      const policy = await cspDerive.derive({
        'index.html': '<iframe src="https://ndevtk.github.io/app/"></iframe><script>fetch("https://api.example.com/v1");</script>',
      });
      const header = cspDerive.format(policy);
      assert(header.includes("default-src 'self'"), 'formatted CSP includes default-src');
      assert(header.includes('connect-src') && header.includes('https://api.example.com'),
        'formatted CSP includes connect-src origin');
      assert(header.includes('frame-src') && header.includes('https://ndevtk.github.io'),
        'formatted CSP includes frame-src origin');
      assert(!header.includes('report-unsafe'), 'formatted CSP omits internal report-* keys');
    },
  },

  {
    name: 'M10: all curated DEMO_PRESETS run cleanly through __runAllConsumers with provenance paths and PoCs',
    async fn() {
      const monacoSrc = fs.readFileSync(MONACO_INIT_PATH, 'utf8');
      const defLine = monacoSrc.split('\n').find(l => l.includes('var defaultInput = '));
      const pStart = monacoSrc.indexOf('var DEMO_PRESETS = {');
      const pEnd = monacoSrc.indexOf('\n    var editor =', pStart);
      assert(pStart > 0 && pEnd > pStart, 'DEMO_PRESETS declaration found in monaco-init.js');
      const presets = vm.runInNewContext(defLine + '\n' + monacoSrc.slice(pStart, pEnd) + '\nDEMO_PRESETS;');

      const { sandbox } = createBrowserSandbox();

      // 1. json-postmessage: JSON.parse(ev.data) + JSON.parse(localStorage.getItem)
      const jsonRes = await sandbox.__runAllConsumers(presets['json-postmessage'].files);
      assert(!jsonRes.partial, 'json-postmessage preset should complete cleanly');
      assert(jsonRes.taint.findings.length >= 3, 'json-postmessage should find >=3 flows');
      const lsFlow = jsonRes.taint.findings.find(f => f.sources.includes('storage'));
      assert(lsFlow && lsFlow.poc && lsFlow.poc.reproducer.includes('localStorage.setItem("widget_cfg"'),
        'localStorage JSON PoC should set widget_cfg key');
      assert(lsFlow.path && Array.isArray(lsFlow.path.steps) && lsFlow.path.steps.length >= 3,
        'findings attach ordered provenance path steps');

      // 2. urlsearchparams: multi-param ?mode=html&q=... + Map + insertAdjacentHTML rewrite
      const uspRes = await sandbox.__runAllConsumers(presets['urlsearchparams'].files);
      assert(!uspRes.partial, 'urlsearchparams preset should complete cleanly');
      assert(uspRes.taint.findings.length >= 1, 'urlsearchparams should find insertAdjacentHTML flow');
      const uspRepro = uspRes.taint.findings[0].poc.reproducer;
      assert(uspRepro.includes('mode=html') && uspRepro.includes('q='),
        'urlsearchparams PoC should combine mode=html and q= params, got:\n' + uspRepro);
      assert(uspRes.convertedFiles['search.js'] && uspRes.convertedFiles['search.js'].includes('createDocumentFragment'),
        'urlsearchparams insertAdjacentHTML should be converted to DocumentFragment');

      // 3. state-machine: cross-handler prerequisite ("flip") + DOM dataset channel
      const smRes = await sandbox.__runAllConsumers(presets['state-machine'].files);
      assert(!smRes.partial, 'state-machine preset should complete cleanly');
      const evalFlow = smRes.taint.findings.find(f => f.sink.prop === 'eval.arg0');
      assert(evalFlow && evalFlow.poc && evalFlow.poc.prerequisites.length === 1,
        'state-machine eval flow should carry 1 prerequisite');
      assertEqual(evalFlow.poc.prerequisites[0].value, 'flip', 'prerequisite value should be "flip"');
      assert(smRes.taint.findings.some(f => f.sink.prop === 'innerHTML'),
        'state-machine DOM dataset channel should find innerHTML flow');

      // 4. network-csp: cross-file <script src="api.js"> + inline onclick + fetch/WebSocket/CSP
      const netRes = await sandbox.__runAllConsumers(presets['network-csp'].files);
      assert(!netRes.partial, 'network-csp preset should complete cleanly');
      const crossFileFlow = netRes.taint.findings.find(f => f.file === 'api.js' && f.sink.prop === 'innerHTML');
      assert(crossFileFlow && crossFileFlow.poc && crossFileFlow.poc.verdict === 'synthesised',
        'network-csp inline onclick -> api.js openPreview should synthesize innerHTML PoC');
      assert(netRes.fetches.length >= 2, 'network-csp should trace fetch and WebSocket');
      assert(netRes.csp['connect-src'].includes('https://api.example.com') &&
             netRes.csp['connect-src'].includes('wss://stream.example.com') &&
             netRes.csp['frame-src'].includes('https://ndevtk.github.io'),
        'network-csp CSP should include fetch, WebSocket, and iframe origins');
      assert(netRes.convertedFiles['api.js'] && netRes.convertedFiles['api.js'].includes('createElement("div")'),
        'network-csp external api.js should be converted to safe DOM APIs');
    },
  },

  {
    name: 'M10: HTML <script src> links local classic scripts in subdirectories and deduplicates options.project',
    async fn() {
      const files = {
        'pages/view.html': '<script src="../shared/sink.js?v=2"></script><script>render(location.hash);</script>',
        'shared/sink.js': 'function render(x) { document.body.innerHTML = x; }',
      };
      const trace = await analyze(files);
      assert(!trace.partial, 'subdirectory <script src> analysis should succeed');
      const f = trace.taintFlows.find(fl => fl.sink && fl.sink.prop === 'innerHTML');
      assert(f, 'inline script calling function from ../shared/sink.js should detect taint flow');
      assertEqual(f.sink.location.file, 'shared/sink.js', 'sink attributed to shared/sink.js');

      // Passing both HTML and referenced script in options.project must not double-walk or crash.
      const traceProj = await analyze(files, { project: ['pages/view.html', 'shared/sink.js'] });
      assert(!traceProj.partial, 'options.project with overlapping <script src> should succeed');
      assert(traceProj.taintFlows.length >= 1, 'overlapping options.project still detects flow');
    },
  },

  {
    name: 'M10: analyzer UI includes diff editor, demo preset switcher, provenance trace viewer, and JSON export',
    async fn() {
      const htmlSrc = fs.readFileSync(INDEX_HTML_PATH, 'utf8');
      const monacoSrc = fs.readFileSync(MONACO_INIT_PATH, 'utf8');
      parse(monacoSrc);

      assert(htmlSrc.includes('id="demoPreset"') &&
             htmlSrc.includes('id="toggleDiffView"') &&
             htmlSrc.includes('id="diffEditor"') &&
             htmlSrc.includes('id="fileFilter"') &&
             htmlSrc.includes('value="es-modules"'),
        'M10/M13 controls present in analyzer/index.html');
      assert(monacoSrc.includes('createDiffEditor') &&
             monacoSrc.includes('buildJsonReport') &&
             monacoSrc.includes('buildSarifReport') &&
             monacoSrc.includes('Export JSON') &&
             monacoSrc.includes('Export SARIF') &&
             monacoSrc.includes('Show Trace') &&
             monacoSrc.includes('DEMO_PRESETS'),
        'M10/M13 diff editor, JSON/SARIF export, provenance trace, and demo presets present in analyzer/monaco-init.js');
    },
  },

  {
    name: 'M13: es-modules demo preset and buildSarifReport produce valid OASIS SARIF 2.1.0 with codeFlows',
    async fn() {
      const monacoSrc = fs.readFileSync(MONACO_INIT_PATH, 'utf8');
      const defLine = monacoSrc.split('\n').find(l => l.includes('var defaultInput = '));
      const pStart = monacoSrc.indexOf('var DEMO_PRESETS = {');
      const pEnd = monacoSrc.indexOf('\n    var editor =', pStart);
      const presets = vm.runInNewContext(defLine + '\n' + monacoSrc.slice(pStart, pEnd) + '\nDEMO_PRESETS;');
      assert(presets['es-modules'], 'es-modules preset present in DEMO_PRESETS');

      const { sandbox } = createBrowserSandbox();
      const esmRes = await sandbox.__runAllConsumers(presets['es-modules'].files);
      assert(!esmRes.partial, 'es-modules preset should complete cleanly');
      const sinkProps = esmRes.taint.findings.map(f => f.sink.targetType + '.' + f.sink.prop);
      assert(sinkProps.includes('HTMLElement.innerHTML'),
        'es-modules should detect sessionStorage -> Proxy -> innerHTML: ' + JSON.stringify(sinkProps));
      assert(sinkProps.includes('HTMLAnchorElement.href'),
        'es-modules should detect querySelector("a.nav-link").href: ' + JSON.stringify(sinkProps));
      assert(sinkProps.includes('HTMLIFrameElement.src'),
        'es-modules should detect querySelector("iframe.preview").src: ' + JSON.stringify(sinkProps));
      const ssFinding = esmRes.taint.findings.find(f => f.sink.prop === 'innerHTML');
      assert(ssFinding && ssFinding.poc && ssFinding.poc.reproducer.includes('sessionStorage.setItem("user_bio"'),
        'es-modules innerHTML PoC should use sessionStorage.setItem("user_bio", ...), got:\n' +
        (ssFinding && ssFinding.poc && ssFinding.poc.reproducer));

      // Extract and run sarifLevelForSeverity + buildSarifReport on real findings.
      const sStart = monacoSrc.indexOf('function sarifLevelForSeverity(');
      const sEnd = monacoSrc.indexOf('\n    function createExportJsonButton(', sStart);
      assert(sStart > 0 && sEnd > sStart, 'buildSarifReport extracted cleanly from monaco-init.js');
      const buildSarif = vm.runInNewContext(monacoSrc.slice(sStart, sEnd) + '\nbuildSarifReport;');
      const sarif = buildSarif({
        taint: esmRes.taint,
        mode: 'precise',
        contextUrl: 'https://example.com/',
        partial: esmRes.partial,
        warnings: [],
      });
      assertEqual(sarif.version, '2.1.0', 'SARIF version 2.1.0');
      assertEqual(sarif.runs.length, 1, '1 SARIF run');
      assertEqual(sarif.runs[0].tool.driver.name, 'jsanalyze', 'SARIF driver name');
      assert(sarif.runs[0].tool.driver.rules.length >= 2, 'SARIF rules populated');
      assertEqual(sarif.runs[0].results.length, esmRes.taint.findings.length, '1 SARIF result per finding');
      for (const r of sarif.runs[0].results) {
        assert(r.ruleId && r.ruleId.startsWith('jsanalyze/'), 'ruleId starts with jsanalyze/');
        assert(['error', 'warning', 'note'].includes(r.level), 'valid SARIF level');
        const loc = r.locations[0].physicalLocation;
        assert(loc.artifactLocation.uri && loc.region.startLine >= 1 && loc.region.startColumn >= 1,
          'valid 1-indexed SARIF physicalLocation');
        assert(r.codeFlows && r.codeFlows[0].threadFlows[0].locations.length >= 2,
          'SARIF result carries provenance codeFlows');
      }
    },
  },

  {
    name: 'M16: analyzer UI includes + New file prototyping, keyboard shortcuts, and shell-safe Copy cURL builder',
    async fn() {
      const htmlSrc = fs.readFileSync(INDEX_HTML_PATH, 'utf8');
      const monacoSrc = fs.readFileSync(MONACO_INIT_PATH, 'utf8');
      parse(monacoSrc);

      assert(htmlSrc.includes('id="addFileBtn"') &&
             htmlSrc.includes('id="newFileRow"') &&
             htmlSrc.includes('id="newFileName"'),
        'M16 inline New File controls present in analyzer/index.html');
      assert(monacoSrc.includes('commitNewFile') &&
             monacoSrc.includes('Copy cURL') &&
             monacoSrc.includes('buildCurlCommand'),
        'M16 New File and Copy cURL logic present in analyzer/monaco-init.js');

      const cStart = monacoSrc.indexOf('function shellSingleQuote(');
      const cEnd = monacoSrc.indexOf('\n    function renderFetch()', cStart);
      assert(cStart > 0 && cEnd > cStart, 'buildCurlCommand extracted cleanly');
      const buildCurl = vm.runInNewContext(monacoSrc.slice(cStart, cEnd) + '\nbuildCurlCommand;');

      const cmd = buildCurl({
        api: 'fetch',
        method: 'POST',
        url: "https://api.example.com/v1?q=a'b",
        headers: { 'Content-Type': 'application/json' },
        body: '{"k":"v"}',
      });
      assert(cmd.startsWith('curl -X POST '), 'POST flag emitted: ' + cmd);
      assert(cmd.includes("-H 'Content-Type: application/json'"), 'header quoted: ' + cmd);
      assert(cmd.includes("--data-raw '{\"k\":\"v\"}'"), 'body quoted: ' + cmd);
      assert(cmd.includes("'https://api.example.com/v1?q=a'\\''b'"), 'single quotes safely shell-escaped: ' + cmd);
      assertEqual(buildCurl({ api: 'WebSocket', url: 'wss://example.com/' }), null, 'WebSocket omitted from cURL');
      assertEqual(buildCurl({ api: 'fetch', url: null }), null, 'dynamic null URL omitted from cURL');

      const fdCmd = buildCurl({
        api: 'fetch',
        method: 'POST',
        url: 'https://upload.example.com/form',
        body: null,
        bodyFields: { role: 'viewer', note: "it's ok" },
      });
      assert(fdCmd.includes("-F 'role=viewer'") && fdCmd.includes("-F 'note=it'\\''s ok'"),
        'FormData bodyFields emitted as shell-escaped -F flags: ' + fdCmd);
      assert(monacoSrc.includes('activeFileOnly') && monacoSrc.includes('s.urlPattern'),
        'M17 per-file finding filter and urlPattern rendering present in analyzer/monaco-init.js');
      assert(htmlSrc.includes('id="fetchExternalScripts"') &&
             htmlSrc.includes("connect-src 'self' https: http:;"),
        'analyzer/index.html exposes opt-in #fetchExternalScripts checkbox and allows http/https fetch in CSP');
      assert(monacoSrc.includes('fetchExternalScripts') && monacoSrc.includes('externalScriptsList'),
        'analyzer/monaco-init.js wires opt-in fetchExternalScripts toggle and status reporting');
    },
  },
  {
    name: 'M34: browser bridge __runAllConsumers forwards fetchExternal and returns externalScripts with cross-script taint/fetch/CSP',
    async fn() {
      const { sandbox } = createBrowserSandbox();
      const mockFetch = async (url, init) => {
        assertEqual(init && init.credentials, 'omit', 'browser external fetch must omit credentials by default');
        if (url === 'https://cdn.example/ext.js') {
          return {
            ok: true,
            status: 200,
            url,
            headers: { get: () => 'application/javascript' },
            text: async () => 'function show(x) { document.getElementById("out").innerHTML = x; } fetch("https://api.ext.example/log");',
          };
        }
        return { ok: false, status: 404, url, headers: { get: () => 'text/plain' }, text: async () => 'Not Found' };
      };
      const files = {
        'page.html': '<!doctype html><html><body><div id="out"></div><script src="https://cdn.example/ext.js"></script><script>show(location.hash.slice(1));</script></body></html>',
      };
      // 1. Default offline: 0 findings, status=external
      const offRes = await sandbox.__runAllConsumers(files, { contextUrl: 'https://app.example/' });
      assertEqual(offRes.taint.findings.length, 0, 'offline run must not fetch external script');
      assertEqual(offRes.externalScripts.length, 1);
      assertEqual(offRes.externalScripts[0].status, 'external');

      // 2. Opt-in fetchExternal: cross-script taint + PoC + fetch + CSP + no remote URL in convertedFiles
      const onRes = await sandbox.__runAllConsumers(files, {
        contextUrl: 'https://app.example/',
        fetchExternal: { fetch: mockFetch },
      });
      assertEqual(onRes.externalScripts.length, 1);
      assertEqual(onRes.externalScripts[0].status, 'fetched');
      assertEqual(onRes.taint.findings.length, 1, 'cross-script finding detected via browser bridge');
      assertEqual(onRes.taint.findings[0].poc.verdict, 'synthesised', 'PoC synthesised via browser bridge');
      assertEqual(onRes.fetches.length, 1, 'fetch inside fetched script surfaced');
      assert(onRes.csp['connect-src'].includes('https://api.ext.example'), 'CSP includes fetched script connect-src');
      assert(!Object.keys(onRes.convertedFiles).some(k => k.startsWith('https://')),
        'convertedFiles must not include remote URLs');
    },
  },
];

module.exports = { tests };
