// external-scripts.test.js — Regression coverage for external <script src>
// and ES module soundness accounting + opt-in fetchExternal / loadExternal.

'use strict';

const { analyze, REASONS } = require('../src/index.js');
const taintReport = require('../consumers/taint-report.js');
const cspDerive = require('../consumers/csp-derive.js');
const fetchTrace = require('../consumers/fetch-trace.js');
const domConvert = require('../consumers/dom-convert.js');
const { assert, assertEqual } = require('./run.js');

function makeMockFetch(routes) {
  const calls = [];
  const fn = async (url, init) => {
    calls.push({ url, init });
    const entry = routes[url];
    if (!entry) {
      return { ok: false, status: 404, url, headers: { get: () => 'text/plain' }, text: async () => 'Not Found' };
    }
    if (entry.throwErr) {
      throw new Error(entry.throwErr);
    }
    const ct = entry.contentType || 'application/javascript';
    return {
      ok: entry.status == null ? true : (entry.status >= 200 && entry.status < 300),
      status: entry.status == null ? 200 : entry.status,
      url: entry.finalUrl || url,
      headers: { get: (h) => (String(h).toLowerCase() === 'content-type' ? ct : null) },
      text: async () => entry.body || '',
    };
  };
  return { fn, calls };
}

const tests = [
  {
    name: 'external: offline by default — records htmlResources.scripts and raises EXTERNAL_MODULE soundness assumption',
    fn: async () => {
      const html = `<!DOCTYPE html>
<html><body>
  <script src="https://cdn.example/lib.js" integrity="sha384-abc" crossorigin="anonymous"></script>
  <script src="./missing.js" defer></script>
  <script>console.log("inline");</script>
</body></html>`;
      const tr = await analyze({ 'index.html': html });
      assertEqual(tr.partial, false, 'default accept accepts external-module');
      assertEqual(tr.htmlResources.scripts.length, 2, 'both external script tags recorded');
      assertEqual(tr.htmlResources.scripts[0].url, 'https://cdn.example/lib.js');
      assertEqual(tr.htmlResources.scripts[0].status, 'external');
      assertEqual(tr.htmlResources.scripts[0].integrity, 'sha384-abc');
      assertEqual(tr.htmlResources.scripts[0].crossorigin, 'anonymous');
      assertEqual(tr.htmlResources.scripts[1].url, './missing.js');
      assertEqual(tr.htmlResources.scripts[1].defer, true);
      assertEqual(tr.htmlResources.scripts[1].status, 'external');

      const extAssumptions = tr.assumptions.filter(a => a.reason === REASONS.EXTERNAL_MODULE);
      assertEqual(extAssumptions.length, 2, 'two EXTERNAL_MODULE assumptions raised');
      assertEqual(extAssumptions[0].severity, 'soundness', 'EXTERNAL_MODULE has soundness severity');

      // Strict mode rejects EXTERNAL_MODULE and sets partial = true.
      const strict = await analyze({ 'index.html': html }, { accept: new Set() });
      assertEqual(strict.partial, true, 'strict mode rejects external-module');
      assert(strict.rejectedAssumptions.some(a => a.reason === REASONS.EXTERNAL_MODULE),
        'EXTERNAL_MODULE surfaced in rejectedAssumptions');
    },
  },
  {
    name: 'external: opt-in fetchExternal loads classic <script src> in HTML document order and traces cross-script XSS + PoC',
    fn: async () => {
      const mock = makeMockFetch({
        'https://cdn.example/helper.js': {
          body: 'function renderHtml(v) { document.getElementById("out").innerHTML = v; }',
        },
      });
      const files = {
        'index.html': `<!DOCTYPE html>
<html><body>
  <div id="out"></div>
  <script src="https://cdn.example/helper.js"></script>
  <script>
    renderHtml(location.hash.slice(1));
  </script>
</body></html>`,
      };
      const rep = await taintReport.analyze(files, {
        contextUrl: 'https://app.example/index.html',
        fetchExternal: { fetch: mock.fn },
      });
      assertEqual(mock.calls.length, 1, 'fetch called once for external script');
      assertEqual(mock.calls[0].url, 'https://cdn.example/helper.js');
      assertEqual(rep.flows.length, 1, 'cross-script taint flow through fetched script detected');
      assertEqual(rep.flows[0].poc.verdict, 'synthesised', 'Z3 PoC synthesised across fetched script');

      const tr = await analyze(files, { fetchExternal: { fetch: mock.fn } });
      assertEqual(tr.htmlResources.scripts.length, 1);
      assertEqual(tr.htmlResources.scripts[0].status, 'fetched');
      assertEqual(tr.assumptions.filter(a => a.reason === REASONS.EXTERNAL_MODULE).length, 0,
        'fetched script raises zero EXTERNAL_MODULE assumptions');

      // dom-convert must NOT emit fetched remote URLs as local output files.
      const converted = await domConvert.convertProject(files, { trace: tr });
      assert(!Object.keys(converted).some(k => k.startsWith('https://')),
        'dom-convert does not pollute output files with remote URLs: ' + JSON.stringify(Object.keys(converted)));
    },
  },
  {
    name: 'external: opt-in fetchExternal resolves transitive ES module imports (and terminates on cyclic remote imports)',
    fn: async () => {
      const mock = makeMockFetch({
        'https://app.example/js/main.js': {
          body: `
            import { writeBanner } from './sink.js';
            import { ping } from './cycle.js';
            ping();
            writeBanner(location.hash.slice(1));
          `,
        },
        'https://app.example/js/sink.js': {
          body: `
            export function writeBanner(html) {
              document.getElementById('banner').innerHTML = html;
            }
          `,
        },
        'https://app.example/js/cycle.js': {
          body: `
            import './main.js';
            export function ping() { fetch('https://api.example/ping'); }
          `,
        },
      });
      const files = {
        'index.html': `<!DOCTYPE html>
<html><body>
  <div id="banner"></div>
  <script type="module" src="/js/main.js"></script>
</body></html>`,
      };
      const tr = await analyze(files, {
        contextUrl: 'https://app.example/index.html',
        fetchExternal: { fetch: mock.fn },
      });
      assertEqual(mock.calls.length, 3, 'all 3 remote modules fetched once each (cycle deduped)');
      const rep = await taintReport.analyze(files, { trace: tr, contextUrl: 'https://app.example/index.html' });
      assertEqual(rep.flows.length, 1, 'transitive ES module sink flow found');
      assertEqual(rep.flows[0].poc.verdict, 'synthesised', 'PoC synthesised through transitive remote ES module');
      const fetches = await fetchTrace.trace(files, { trace: tr });
      assertEqual(fetches.length, 1, 'fetch() inside transitive remote module traced');
      const csp = await cspDerive.derive(files, { trace: tr });
      assert(csp['connect-src'].indexOf('https://api.example') >= 0, 'CSP derived connect-src from fetched module');
    },
  },
  {
    name: 'external: allowOrigins restricts fetchExternal to same-origin or allowlisted origins',
    fn: async () => {
      const mock = makeMockFetch({
        'https://app.example/local.js': { body: 'window.a = 1;' },
        'https://evil-cdn.example/other.js': { body: 'document.body.innerHTML = location.hash;' },
      });
      const html = `<!DOCTYPE html>
<html><body>
  <script src="/local.js"></script>
  <script src="https://evil-cdn.example/other.js"></script>
</body></html>`;
      const tr = await analyze({ 'index.html': html }, {
        contextUrl: 'https://app.example/index.html',
        fetchExternal: { allowOrigins: 'same-origin', fetch: mock.fn },
      });
      assertEqual(mock.calls.length, 1, 'only same-origin script was fetched');
      assertEqual(mock.calls[0].url, 'https://app.example/local.js');
      const byUrl = new Map(tr.htmlResources.scripts.map(s => [s.url, s]));
      assertEqual(byUrl.get('/local.js').status, 'fetched');
      assertEqual(byUrl.get('https://evil-cdn.example/other.js').status, 'external');
      assert(byUrl.get('https://evil-cdn.example/other.js').error.indexOf('allowOrigins') >= 0);
      assertEqual(tr.taintFlows.length, 0, 'disallowed cross-origin script was not executed');
    },
  },
  {
    name: 'external: HTTP 404, network errors, text/html fallback pages, and non-http schemes fail gracefully with EXTERNAL_MODULE',
    fn: async () => {
      const mock = makeMockFetch({
        'https://cdn.example/missing.js': { status: 404, body: 'Not Found' },
        'https://cdn.example/cors-fail.js': { throwErr: 'TypeError: Failed to fetch' },
        'https://cdn.example/spa-fallback.js': { status: 200, contentType: 'text/html; charset=utf-8', body: '<html>404</html>' },
      });
      const html = `<!DOCTYPE html>
<html><body>
  <script src="https://cdn.example/missing.js"></script>
  <script src="https://cdn.example/cors-fail.js"></script>
  <script src="https://cdn.example/spa-fallback.js"></script>
  <script src="file:///etc/passwd"></script>
</body></html>`;
      const tr = await analyze({ 'index.html': html }, {
        fetchExternal: { fetch: mock.fn },
      });
      assertEqual(tr.warnings.length, 0, 'failed external fetches do not crash analysis');
      assertEqual(tr.htmlResources.scripts.length, 4);
      const byUrl = new Map(tr.htmlResources.scripts.map(s => [s.url, s]));
      assertEqual(byUrl.get('https://cdn.example/missing.js').status, 'fetch-failed');
      assert(byUrl.get('https://cdn.example/missing.js').error.indexOf('404') >= 0);
      assertEqual(byUrl.get('https://cdn.example/cors-fail.js').status, 'fetch-failed');
      assert(byUrl.get('https://cdn.example/cors-fail.js').error.indexOf('Failed to fetch') >= 0);
      assertEqual(byUrl.get('https://cdn.example/spa-fallback.js').status, 'fetch-failed');
      assert(byUrl.get('https://cdn.example/spa-fallback.js').error.indexOf('text/html') >= 0);
      assertEqual(byUrl.get('file:///etc/passwd').status, 'external');
      assertEqual(mock.calls.length, 3, 'file:// URL was never passed to fetch()');
      assertEqual(tr.assumptions.filter(a => a.reason === REASONS.EXTERNAL_MODULE).length, 4);
    },
  },
  {
    name: 'external: custom loadExternal hook loads bare packages and local fixtures without network I/O',
    fn: async () => {
      const code = `
        import { unsafeSet } from 'my-ui-kit';
        unsafeSet(location.hash.slice(1));
      `;
      const rep = await taintReport.analyze({ 'entry.js': code }, {
        contextUrl: 'https://app.example/',
        loadExternal: async (spec) => {
          if (spec === 'my-ui-kit') {
            return 'export function unsafeSet(s) { document.body.innerHTML = s; }';
          }
          return null;
        },
      });
      assertEqual(rep.flows.length, 1, 'custom loadExternal resolved bare package import and traced XSS');
      assertEqual(rep.flows[0].poc.verdict, 'synthesised');

      // Bare npm specifiers must NEVER be fetched as relative URLs even when
      // fetchExternal + contextUrl are both set.
      const mock = makeMockFetch({});
      const trBare = await analyze({ 'entry.js': 'import React from "react"; console.log(React);' }, {
        contextUrl: 'https://app.example/index.html',
        fetchExternal: { fetch: mock.fn },
      });
      assertEqual(mock.calls.length, 0, 'bare npm specifier must not trigger fetch()');
      assertEqual(trBare.assumptions.filter(a => a.reason === REASONS.EXTERNAL_MODULE).length, 1);
    },
  },
  {
    name: 'external: static fetch("data:...") avoids false network taint while dynamic https:// fetch preserves strPattern origin & URL pattern',
    fn: async () => {
      const mock = makeMockFetch({
        'https://cdn.example/utils.js': {
          body: `
            async function dl(url, name) {
              var a = document.createElement('a');
              a.href = await fetch(url).then(r => r.blob()).then(b => URL.createObjectURL(b));
              a.download = name;
              a.click();
            }
          `,
        },
      });
      const files = {
        'static-data.html': `<!DOCTYPE html><html><body>
          <script src="https://cdn.example/utils.js"></script>
          <script>dl("data:text/html,Hello", "hello.txt");</script>
        </body></html>`,
        'remote-asset.html': `<!DOCTYPE html><html><body>
          <script src="https://cdn.example/utils.js"></script>
          <script>dl("https://assets.example/img/" + idx + ".png", "img.png");</script>
        </body></html>`,
      };
      const tr = await analyze(files, { fetchExternal: { fetch: mock.fn } });
      const rep = await taintReport.analyze(files, { trace: tr });
      const csp = await cspDerive.derive(files, { trace: tr });
      const fetches = await fetchTrace.trace(files, { trace: tr });

      // Only the remote https:// fetch produces a network -> a.href flow;
      // the hardcoded data: URL produces 0 false-positive network flows!
      assertEqual(rep.flows.length, 1, 'static data: fetch must not false-positive as network taint');
      assert(csp['connect-src'].indexOf('https://assets.example') >= 0,
        'CSP connect-src locks exact origin from strPattern prefix: ' + JSON.stringify(csp['connect-src']));
      assert(csp['connect-src'].indexOf('data:') >= 0,
        'CSP connect-src includes data: scheme: ' + JSON.stringify(csp['connect-src']));
      assert(csp['connect-src'].indexOf('*') < 0,
        'CSP connect-src must not degrade to wildcard *: ' + JSON.stringify(csp['connect-src']));
      assert(fetches.some(f => f.urlPattern === 'https://assets.example/img/<*>.png'),
        'fetch-trace extracts exact urlPattern from strPattern: ' + JSON.stringify(fetches.map(f => f.url || f.urlPattern)));
    },
  },
];

module.exports = { tests };
