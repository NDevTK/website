'use strict';

const { assert, assertEqual } = require('./run.js');
const { analyze } = require('../src/index.js');
const taintReport = require('../consumers/taint-report.js');
const cspDerive = require('../consumers/csp-derive.js');
const domConvert = require('../consumers/dom-convert.js');

const tests = [
  {
    name: 'M20: cross-file HTML DOM schema narrows getElementById, #id/.class/[name] selectors, getElementsByClassName, and getElementsByName',
    async fn() {
      const files = {
        'index.html': [
          '<!DOCTYPE html><html><body>',
          '  <img id="avatar" src="/default.png">',
          '  <iframe id="preview" class="sandbox"></iframe>',
          '  <a id="next" class="nav">Next</a>',
          '  <form name="login"></form>',
          '  <script src="app.js"></script>',
          '</body></html>',
        ].join('\n'),
        'app.js': [
          'const h = location.hash.slice(1);',
          'document.getElementById("avatar").setAttribute("src", h);',
          'document.getElementById("preview").src = h;',
          'document.getElementById("next").href = h;',
          'document.querySelector("#preview").src = h;',
          'document.querySelector(".sandbox").src = h;',
          'document.querySelector("[name=login]").action = h;',
          'document.getElementsByClassName("nav")[0].href = h;',
          'document.getElementsByName("login")[0].action = h;',
        ].join('\n'),
      };
      const rep = await taintReport.analyze(files, { contextUrl: 'https://example.com/' });
      assertEqual(rep.flows.length, 7,
        'all 7 real XSS sinks should fire with 0 FPs on <img id="avatar"> setAttribute("src"), got ' +
        JSON.stringify(rep.flows.map(f => f.sink.prop + '@' + f.sink.targetType)));
      for (const f of rep.flows) {
        assertEqual(f.poc.verdict, 'synthesised');
      }
    },
  },

  {
    name: 'M20: typed Document collections (scripts, links, forms, embeds, images) preserve exact element innerType',
    async fn() {
      const code = [
        'const h = location.hash.slice(1);',
        'document.scripts[0].src = h;',
        'document.links[0].href = h;',
        'for (const f of document.forms) { f.action = h; }',
        'Array.from(document.embeds).forEach(e => { e.src = h; });',
        'document.images[0].src = h;',
        'document.images[0].setAttribute("src", h);',
      ].join('\n');
      const trace = await analyze(code);
      assertEqual(trace.taintFlows.length, 4,
        'scripts/links/forms/embeds should fire 4 flows and document.images should fire 0 FPs, got ' +
        trace.taintFlows.length);
    },
  },

  {
    name: 'M20: cross-file HTML DOM schema routes getElementById writes to exact CSP directives (frame-src, img-src, script-src)',
    async fn() {
      const files = {
        'index.html': [
          '<!DOCTYPE html><html><body>',
          '  <iframe id="embedBox"></iframe>',
          '  <img id="heroImg">',
          '  <script id="dynScript"></script>',
          '  <script src="app.js"></script>',
          '</body></html>',
        ].join('\n'),
        'app.js': [
          'document.getElementById("embedBox").src = "https://frames.example.com/player";',
          'document.getElementById("heroImg").src = "https://pics.example.com/hero.png";',
          'document.getElementById("dynScript").src = "https://cdn.example.com/widget.js";',
        ].join('\n'),
      };
      const csp = await cspDerive.derive(files);
      assert(csp['frame-src'].includes('https://frames.example.com'),
        'getElementById iframe.src feeds frame-src: ' + JSON.stringify(csp['frame-src']));
      assert(csp['img-src'].includes('https://pics.example.com'),
        'getElementById img.src feeds img-src: ' + JSON.stringify(csp['img-src']));
      assert(csp['script-src'].includes('https://cdn.example.com'),
        'getElementById script.src feeds script-src: ' + JSON.stringify(csp['script-src']));
    },
  },

  {
    name: 'M20: cross-file HTML DOM schema enables dom-convert __safeNav protection on getElementById("next").href',
    async fn() {
      const files = {
        'index.html': '<a id="nextLink">Go</a><script src="app.js"></script>',
        'app.js': 'document.getElementById("nextLink").href = location.hash.slice(1);',
      };
      const out = await domConvert.convertProject(files);
      assert(out['app.js'] && out['app.js'].includes('__safeNav'),
        'dom-convert should protect getElementById("nextLink").href using HTML schema: ' + out['app.js']);
    },
  },

  {
    name: 'M20: multi-page HTML tag collisions stay sound (Disjunct) and self-closing HTML event handlers are extracted',
    async fn() {
      const files = {
        'page1.html': '<div class="target"></div><img id="selfImg" onerror="eval(location.hash.slice(1))" />',
        'page2.html': '<a class="target">Link</a><script src="app.js"></script>',
        'app.js': 'document.querySelector(".target").href = location.hash.slice(1);',
      };
      const rep = await taintReport.analyze(files, { contextUrl: 'https://example.com/' });
      const props = rep.flows.map(f => f.sink.prop);
      assert(props.includes('href'),
        'multi-page .target collision (div + a) must soundly catch a.href XSS: ' + JSON.stringify(props));
      assert(props.includes('eval.arg0'),
        'self-closing <img ... onerror="eval(...)" /> must be extracted and caught: ' + JSON.stringify(props));
    },
  },
];

module.exports = { tests };
