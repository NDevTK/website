// html-consumers-hardening.test.js — Milestone 5 regression suite for
// html.js, html-templates.js, dom-convert.js, taint-report.js,
// fetch-trace.js, and csp-derive.js hardening.

'use strict';

const html = require('../src/html.js');
const HtmlTemplates = require('../consumers/html-templates.js');
const dc = require('../consumers/dom-convert.js');
const tr = require('../consumers/taint-report.js');
const ft = require('../consumers/fetch-trace.js');
const csp = require('../consumers/csp-derive.js');
const { analyze } = require('../src/index.js');
const SMT = require('../src/smt.js');
const TDB = require('../src/default-typedb.js');
const { assert, assertEqual, assertDeepEqual } = require('./run.js');

const tests = [
  // =========================================================================
  // 1. html.js hardening (§6.1)
  // =========================================================================
  {
    name: 'html: decodeEntities prototype-safe, strict radix, long leading zeros, colon, and semicolon-less',
    fn: () => {
      assertEqual(html.decodeEntities('&toString;'), '&toString;');
      assertEqual(html.decodeEntities('&constructor;'), '&constructor;');
      assertEqual(html.decodeEntities('&__proto__;'), '&__proto__;');
      assertEqual(html.decodeEntities('javascript&colon;alert(1)'), 'javascript:alert(1)');
      assertEqual(html.decodeEntities('&#000000000000106;avascript:1'), 'javascript:1');
      assertEqual(html.decodeEntities('&#x00000000006a;avascript:1'), 'javascript:1');
      // A numeric reference ends at its last digit, with or without `;`.
      assertEqual(html.decodeEntities('&#x41xyz;'), 'Axyz;');
      assertEqual(html.decodeEntities('&#65'), 'A');
      assertEqual(html.decodeEntities('&amp'), '&');
    },
  },
  {
    name: 'html: form-feed tag terminator, comment edge cases, raw-text <script/>, first-wins attrs',
    fn: () => {
      // Form feed `\f` (0x0c) terminates tag name so attributes are visible.
      const doc1 = html.parse('<img\fsrc=x\fonerror=alert(1)>');
      const img = doc1.children[0];
      assertEqual(img.tag, 'img');
      assertEqual(img.attrs.src, 'x');
      assertEqual(img.attrs.onerror, 'alert(1)');

      // Abrupt-closing empty comments `<!-->` and `<!--->` and `--!>` close.
      const doc2 = html.parse('<!--><script>alert(1)</script>');
      assertEqual(doc2.children.length, 2);
      assertEqual(doc2.children[0].type, 'comment');
      assertEqual(doc2.children[1].tag, 'script');

      const doc3 = html.parse('<!---><img src=x>');
      assertEqual(doc3.children.length, 2);
      assertEqual(doc3.children[1].tag, 'img');

      const doc4 = html.parse('<!-- comment --!><b>after</b>');
      assertEqual(doc4.children.length, 2);
      assertEqual(doc4.children[0].type, 'comment');
      assertEqual(doc4.children[1].tag, 'b');

      // `<script/>alert(1)</script>` enters raw-text mode outside foreign SVG/MathML.
      const doc5 = html.parse('<script/>alert(1)</script>');
      assertEqual(doc5.children.length, 1);
      assertEqual(doc5.children[0].tag, 'script');
      assertEqual(doc5.children[0].children[0].value, 'alert(1)');

      // First-wins duplicate attributes per HTML5.
      const doc6 = html.parse('<a href="javascript:alert(1)" href="https://safe.example">x</a>');
      assertEqual(doc6.children[0].attrs.href, 'javascript:alert(1)');
    },
  },
  {
    name: 'html: serializeTokens preserves raw-text elements and boolean attributes, iterative serialize()',
    fn: () => {
      const rawHtml = '<title>a &amp; b <c></title><textarea>x < y</textarea><script>if (a < b && c > d) {}</script>';
      const toks = html.tokenize(rawHtml);
      assertEqual(html.serializeTokens(toks), rawHtml);

      const boolToks = html.tokenize('<iframe credentialless loading="lazy"></iframe>');
      const serialized = html.serializeTokens(boolToks);
      assert(serialized.indexOf('credentialless ') >= 0 || serialized.indexOf('credentialless>') >= 0,
        'boolean attribute stays valueless: ' + serialized);
      assert(serialized.indexOf('credentialless=""') < 0,
        'boolean attribute must not become ="": ' + serialized);

      // Deeply nested serialize() is O(1) JS stack (no RangeError).
      const N = 3000;
      const deepSrc = '<div>'.repeat(N) + 'ok' + '</div>'.repeat(N);
      const deepTree = html.parse(deepSrc);
      const deepOut = html.serialize(deepTree);
      assertEqual(deepOut.length, deepSrc.length);
    },
  },

  // =========================================================================
  // 2. html-templates.js hardening (§6.2)
  // =========================================================================
  {
    name: 'html-templates: preserves trailing/leading text, single/unquoted/boolean attrs, and arithmetic (1 + 2)',
    fn: async () => {
      const src1 = 'document.body.innerHTML = "<span>Hello " + name + " (admin)</span>";';
      const out1 = (await dc.convertProject({ 'a.js': src1 }))['a.js'];
      assert(out1.indexOf('"Hello "') >= 0, 'leading text preserved: ' + out1);
      assert(out1.indexOf('" (admin)"') >= 0, 'trailing text preserved: ' + out1);
      // `name` is not known to be plain text, so it keeps being parsed as
      // markup (sanitized, in the context of its parent) instead of being
      // shown literally.
      assert(/__n0\.appendChild\(__jsaHtml\(__n0, "" \+ name\)\)/.test(out1), 'dynamic name preserved as markup: ' + out1);
      assert(out1.indexOf('createTextNode(name)') < 0, 'unknown trusted value is not coerced to text: ' + out1);

      // Trailing sibling markup after closing tag must NOT be silently dropped:
      // multi-root templates convert ALL sibling nodes, while unbalanced
      // trailing markup falls back to `opaque`.
      const src2 = 'document.body.innerHTML = "<span>" + x + "</span><b>keep</b>";';
      const out2 = (await dc.convertProject({ 'b.js': src2 }))['b.js'];
      assert(out2.indexOf('createElement("span")') >= 0, 'first sibling span preserved: ' + out2);
      assert(/__jsaHtml\(__n0, "" \+ x\)/.test(out2), 'dynamic x preserved: ' + out2);
      assert(out2.indexOf('createElement("b")') >= 0, 'trailing sibling <b> preserved: ' + out2);
      assert(out2.indexOf('"keep"') >= 0, 'trailing sibling text preserved: ' + out2);
      const src2Bad = 'document.body.innerHTML = "<span>" + x + "</span><b>unclosed";';
      const tmpl2Bad = HtmlTemplates.extractTemplate(src2Bad, 0, 'b2.js');
      assertEqual(tmpl2Bad.kind, 'opaque', 'unbalanced trailing sibling must fall back to opaque');

      // Single-quoted, unquoted, and boolean attributes are preserved.
      const src3 = 'document.body.innerHTML = "<button class=\'btn\' id=go disabled>" + label + "</button>";';
      const out3 = (await dc.convertProject({ 'c.js': src3 }))['c.js'];
      assert(out3.indexOf('"class", "btn"') >= 0, 'single-quoted attr preserved: ' + out3);
      assert(out3.indexOf('"id", "go"') >= 0, 'unquoted attr preserved: ' + out3);
      assert(out3.indexOf('"disabled", ""') >= 0, 'boolean attr preserved: ' + out3);

      // Arithmetic `(1 + 2)` inside concat must stay `(1 + 2)`, not split into `"1"` + `"2"`.
      const src4 = 'document.body.innerHTML = "<p>" + (1 + 2) + "</p>";';
      const out4 = (await dc.convertProject({ 'd.js': src4 }))['d.js'];
      assert(out4.indexOf('createTextNode(1 + 2)') >= 0, 'arithmetic kept intact: ' + out4);
    },
  },
  {
    name: 'html-templates: never deletes sideEffect(), sibling var decls, loop vars, or post-sink var refs',
    fn: async () => {
      // Intervening sideEffect() must NEVER be deleted by ternary branch rewrite.
      const s1 = 'var H = cond ? "<a>1</a>" : "<b>2</b>";\nsideEffect();\ndocument.body.innerHTML = H;';
      const o1 = (await dc.convertProject({ 's1.js': s1 }))['s1.js'] || s1;
      assert(o1.indexOf('sideEffect()') >= 0, 'sideEffect() must not be deleted: ' + o1);

      // Multi-declarator `var a = 1, H = ...` must NEVER delete `a = 1`.
      const s2 = 'var a = 1, H = cond ? "<a>1</a>" : "<b>2</b>";\ndocument.body.innerHTML = H;';
      const o2 = (await dc.convertProject({ 's2.js': s2 }))['s2.js'] || s2;
      assert(o2.indexOf('a = 1') >= 0, 'sibling declarator a = 1 must not be deleted: ' + o2);

      // Post-sink reference to H must prevent deleting H.
      const s3 = 'var H = cond ? "<a>1</a>" : "<b>2</b>";\ndocument.body.innerHTML = H;\nconsole.log(H);';
      const o3 = (await dc.convertProject({ 's3.js': s3 }))['s3.js'] || s3;
      assert(o3.indexOf('var H =') >= 0, 'H must remain defined when used after sink: ' + o3);

      // `var j = 0;` inside a branch block-loop must be preserved.
      const s4 = [
        'var items = ["a", "b"];',
        'var H;',
        'if (items.length > 0) {',
        '  H = "<ul>";',
        '  var j = 0;',
        '  while (j < items.length) { H += "<li>" + items[j] + "</li>"; j++; }',
        '  H += "</ul>";',
        '} else {',
        '  H = "<p>empty</p>";',
        '}',
        'document.body.innerHTML = H;',
      ].join('\n');
      const o4 = (await dc.convertProject({ 's4.js': s4 }))['s4.js'];
      assert(o4 && o4.indexOf('var j = 0;') >= 0, 'var j = 0 must be preserved inside block-loop: ' + o4);

      // Switch without break (fallthrough) must not silently insert a bogus break;
      // switch missing default without literal init must not corrupt unmatched values.
      const s5 = 'var H; switch (x) { case "a": H = "<a>1</a>"; case "b": H = "<b>2</b>"; break; default: H = "<c>3</c>"; } document.body.innerHTML = H;';
      const tmpl5 = HtmlTemplates.extractTemplate(s5, s5.indexOf('document.body'), 's5.js');
      assertEqual(tmpl5.kind, 'opaque', 'non-empty fallthrough case must not silently add break');

      const s6 = 'var H; switch (x) { case "a": H = "<a>1</a>"; break; } document.body.innerHTML = H;';
      const tmpl6 = HtmlTemplates.extractTemplate(s6, s6.indexOf('document.body'), 's6.js');
      assertEqual(tmpl6.kind, 'opaque', 'switch without default/init must not clear unconditionally');

      // outerHTML on branch/append emits parentNode.replaceChild, not replaceChildren.
      const s7 = 'var el = document.getElementById("x");\nel.outerHTML = "<p>" + msg + "</p>";';
      const o7 = (await dc.convertProject({ 's7.js': s7 }))['s7.js'];
      assert(o7.indexOf('replaceChild(__f, el)') >= 0, 'outerHTML append uses replaceChild: ' + o7);
      assert(o7.indexOf('replaceChildren') < 0, 'outerHTML must not emit replaceChildren: ' + o7);
    },
  },
  {
    name: 'html-templates: deep concat chains and ASTs walk iteratively without stack overflow',
    fn: () => {
      const N = 2000;
      let expr = '"<span>"';
      for (let i = 0; i < N; i++) expr += ' + "a"';
      expr += ' + x + "</span>"';
      const src = 'document.body.innerHTML = ' + expr + ';';
      const tmpl = HtmlTemplates.extractTemplate(src, 0, 'deep.js');
      assertEqual(tmpl.kind, 'append');
    },
  },

  // =========================================================================
  // 3. dom-convert.js security & correctness hardening (§6.3)
  // =========================================================================
  {
    name: 'dom-convert: NEVER converts innerHTML <script> into live createElement("script")',
    fn: async () => {
      const src = 'document.body.innerHTML = "<script>alert(1)</script><p>ok</p>";';
      const out = (await dc.convertProject({ 'a.js': src }))['a.js'];
      assert(out.indexOf('createElement("script")') < 0,
        'must NEVER emit createElement("script") from innerHTML: ' + out);
      assert(out.indexOf('createComment("[inert script removed]")') >= 0,
        'inert script replaced by comment: ' + out);
      assert(out.indexOf('createElement("p")') >= 0,
        'safe sibling preserved: ' + out);

      // Dynamic template with <script> tag must also be neutralized.
      const src2 = 'document.body.innerHTML = "<script>" + code + "</script>";';
      const out2 = (await dc.convertProject({ 'b.js': src2 }))['b.js'];
      assert(out2.indexOf('createElement("script")') < 0,
        'dynamic <script> template must not emit createElement("script"): ' + out2);
    },
  },
  {
    name: 'dom-convert: strips on* and unsafe URL attrs in DOM lowering, guards dynamic href/src with __safeNav',
    fn: async () => {
      const src1 = 'document.body.innerHTML = "<img src=x onerror=alert(1)><a href=\\"javascript:alert(1)\\">go</a>";';
      const out1 = (await dc.convertProject({ 'a.js': src1 }))['a.js'];
      assert(out1.indexOf('setAttribute("onerror"') < 0, 'onerror stripped: ' + out1);
      assert(out1.indexOf('javascript:alert(1)') < 0, 'javascript: href stripped: ' + out1);

      const src2 = 'document.body.innerHTML = "<a href=\\"" + userUrl + "\\">" + label + "</a>";';
      const out2 = (await dc.convertProject({ 'b.js': src2 }))['b.js'];
      // A dynamic URL that the analysis does not mark as untrusted keeps
      // every non-script scheme (mailto:, tel:, blob:, …): __safeUrl only
      // refuses javascript:/vbscript:/data:text/html. Untrusted URLs get the
      // strict __safeNav allowlist (next case).
      assert(out2.indexOf('__safeUrl(') >= 0, 'dynamic href wrapped in __safeUrl: ' + out2);
      assert(out2.indexOf('function __safeUrl(') >= 0, '__safeUrl helper prepended: ' + out2);
      const src2t = 'document.body.innerHTML = "<a href=\\"" + location.hash.slice(1) + "\\">x</a>";';
      const out2t = (await dc.convertProject({ 'bt.js': src2t }))['bt.js'];
      assert(out2t.indexOf('__safeNav(location.hash.slice(1))') >= 0, 'untrusted href wrapped in __safeNav: ' + out2t);
      assert(out2t.indexOf('function __safeNav(') >= 0, '__safeNav helper prepended: ' + out2t);

      // setAttribute("onclick", ...) blocked, setAttribute("href", tainted) wrapped in __safeNav.
      const src3 = 'var a = document.createElement("a"); a.setAttribute("onclick", location.hash); a.setAttribute("href", location.hash);';
      const out3 = (await dc.convertProject({ 'c.js': src3 }))['c.js'];
      assert(out3.indexOf('[blocked: unsafe setAttribute event handler]') >= 0, 'setAttribute onclick blocked: ' + out3);
      assert(out3.indexOf('__safeNav(location.hash)') >= 0, 'setAttribute href guarded: ' + out3);
    },
  },
  {
    name: 'dom-convert: escapes id, on*, and CSS prop in convertHtmlMarkup; preserves non-JS script types',
    fn: () => {
      const markup =
        '<div id="x\');alert(1)//" style="color\');alert(2)//:red">hi</div>' +
        '<a href="  \t javascript:doIt()">click</a>' +
        '<script type="application/json">{"a":1}</script>' +
        '<script type="importmap">{"imports":{}}</script>';
      const res = dc.convertHtmlMarkup(markup, 'page.html');
      assert(res.handlers, 'handlers emitted');
      // Must parse as valid JS with NO injected top-level alert() call!
      new Function(res.handlers.content);
      assert(res.handlers.content.indexOf("getElementById('x\\');alert(1)//')") >= 0,
        'id properly escaped: ' + res.handlers.content);
      assert(res.handlers.content.indexOf("setProperty('color\\');alert(2)//'") >= 0,
        'CSS prop properly escaped: ' + res.handlers.content);
      assert(res.handlers.content.indexOf('doIt()') >= 0,
        'leading-whitespace javascript: href extracted: ' + res.handlers.content);
      assertEqual(res.extractedScripts.length, 0,
        'application/json and importmap scripts must NOT be extracted as JS');
      assert(res.html.indexOf('{"a":1}') >= 0 && res.html.indexOf('{"imports":{}}') >= 0,
        'JSON and importmap script bodies preserved verbatim');
    },
  },
  {
    name: 'dom-convert: NAV_SAFE_FILTER regex bypass closed, window.eval & location.assign guarded',
    fn: async () => {
      // `"javascript:" + location.hash + ""` previously bypassed `/^(["']).*\1$/`!
      const src1 = 'location.href = "javascript:" + location.hash + "";';
      const out1 = (await dc.convertProject({ 'a.js': src1 }))['a.js'];
      assert(out1 && out1.indexOf('__safeNav(') >= 0,
        'concat between quotes must be wrapped in __safeNav: ' + out1);

      const src2 = 'window.eval(location.hash); location.assign(location.hash);';
      const out2 = (await dc.convertProject({ 'b.js': src2 }))['b.js'];
      assert(out2 && out2.indexOf('[blocked: eval with dynamic argument]') >= 0,
        'window.eval blocked: ' + out2);
      assert(out2.indexOf('__safeNav(location.hash)') >= 0 && out2.indexOf('location.assign(__u)') >= 0,
        'location.assign guarded: ' + out2);
    },
  },
  {
    name: 'dom-convert: multi-caller innerHTML does not hardcode first caller; braceless if wrapped in block',
    fn: async () => {
      const src1 = 'function render(x) { document.body.innerHTML = x; }\nrender("<b>a</b>");\nrender(location.hash);';
      const out1 = (await dc.convertProject({ 'a.js': src1 }))['a.js'] || src1;
      assert(out1.indexOf('createElement("b")') < 0,
        'multi-caller render(x) must NOT hardcode first caller string: ' + out1);

      const src2 = 'if (cond) document.body.innerHTML = "<p>ok</p>"; else document.body.innerHTML = "<p>no</p>";';
      const out2 = (await dc.convertProject({ 'b.js': src2 }))['b.js'];
      // Must parse as valid JS with braces around multi-statement branches!
      new Function('cond', 'document', out2);
      assert(out2.indexOf('if (cond) {') >= 0 && out2.indexOf('} else {') >= 0,
        'braceless if/else wrapped in blocks: ' + out2);
    },
  },
  {
    name: 'dom-convert: convertProject isolates subdirectories, resolves relative scripts, and analyzes handlers.js',
    fn: async () => {
      const out = await dc.convertProject({
        'a/index.html': '<body><button onclick="eval(location.hash)">A</button><script src="./app.js"></script></body>',
        'a/app.js': 'document.body.innerHTML = "<p>A</p>";',
        'b/index.html': '<body><button onclick="bFn()">B</button></body>',
      });
      assert(out['a/index.handlers.js'], 'a/index.handlers.js created under a/');
      assert(out['b/index.handlers.js'], 'b/index.handlers.js created under b/');
      assert(!out['index.handlers.js'], 'no root collision index.handlers.js');
      assert(out['a/index.handlers.js'].indexOf('[blocked: eval with dynamic argument]') >= 0,
        'extracted handlers.js analyzed and eval blocked: ' + out['a/index.handlers.js']);
      assert(out['a/app.js'] && out['a/app.js'].indexOf('createElement("p")') >= 0,
        'relative ./app.js resolved and converted');
    },
  },

  // =========================================================================
  // 4. taint-report.js hardening (§6.4)
  // =========================================================================
  {
    name: 'taint-report: urlPath preserves hostname and existing #hash does not break ?search or #hash',
    fn: () => {
      const flow = {
        source: [{ label: 'url', delivery: 'location-pathname' }],
        sink: { prop: 'innerHTML', location: { file: 'a.js', line: 1 } },
      };
      const reproPath = tr.buildReproducer(flow, {
        payload: '<img src=x onerror=alert(1)>',
        attempt: 'img-onerror',
        deliveries: [{ label: 'url', delivery: 'location-pathname', value: '/evil' }],
        bindings: { url: '/evil' },
      }, TDB, { contextUrl: 'https://example.com/app#old' });
      assert(reproPath.indexOf('https://example.com/evil') >= 0,
        'hostname preserved on urlPath override: ' + reproPath);

      const reproSearch = tr.buildReproducer(flow, {
        payload: 'alert(1)',
        attempt: 'js',
        deliveries: [
          { label: 'url', delivery: 'location-search', value: 'q=1' },
          { label: 'url', delivery: 'location-fragment', value: 'new' },
        ],
        bindings: { url: 'q=1' },
      }, TDB, { contextUrl: 'https://example.com/app#old' });
      assert(reproSearch.indexOf('https://example.com/app?q=1#new') >= 0,
        'search placed before replaced hash: ' + reproSearch);
      assert(reproSearch.indexOf('#old') < 0, 'old hash stripped: ' + reproSearch);
    },
  },
  {
    name: 'taint-report: if (ev.data) eval(ev.data.cmd) does not crash and emits cross-origin-safe PoC',
    fn: async () => {
      const report = await tr.analyze(
        'window.addEventListener("message", function(ev) { if (ev.data) eval(ev.data.cmd); });',
        { contextUrl: 'https://victim.example/' }
      );
      const flow = report.flows.find(f => f.sink && f.sink.kind === 'code');
      assert(flow && flow.poc, 'flow and poc present');
      assertEqual(flow.poc.verdict, 'synthesised', 'must not throw or fail synthesis: ' + flow.poc.note);
      assert(flow.poc.reproducer.indexOf('w.addEventListener("load"') < 0,
        'must not use cross-origin SecurityError w.addEventListener("load"): ' + flow.poc.reproducer);
      assert(flow.poc.reproducer.indexOf('setTimeout(') >= 0,
        'uses cross-origin-safe setTimeout: ' + flow.poc.reproducer);
      new Function(flow.poc.reproducer);
    },
  },
  {
    name: 'taint-report: same-label sources (location.hash + location.search, ev.origin + ev.data) do not collide',
    fn: async () => {
      // Read location.hash first, then flow location.search into eval: PoC must use `?`, not `#`!
      const report1 = await tr.analyze(
        'var unused = location.hash; var q = location.search; eval(q);',
        { contextUrl: 'https://victim.example/p' }
      );
      const f1 = report1.flows.find(f => f.sink && f.sink.kind === 'code');
      assert(f1 && f1.poc && f1.poc.reproducer, 'reproducer built');
      assert(f1.poc.reproducer.indexOf('https://victim.example/p?') >= 0,
        'location.search must deliver via ?, not #: ' + f1.poc.reproducer);

      // ev.origin guard + ev.data sink: both postMessage:origin note and postMessage:data delivery preserved!
      const report2 = await tr.analyze(
        'window.addEventListener("message", function(ev) { if (ev.origin === "https://trusted.example") eval(ev.data); });',
        { contextUrl: 'https://victim.example/' }
      );
      const f2 = report2.flows.find(f => f.sink && f.sink.kind === 'code');
      assert(f2 && f2.poc && f2.poc.reproducer, 'postMessage reproducer built');
      assert(f2.poc.reproducer.indexOf('postMessage(') >= 0,
        'ev.data postMessage delivery preserved: ' + f2.poc.reproducer);
      assert(f2.poc.reproducer.indexOf('event.origin') >= 0,
        'ev.origin host-origin note preserved: ' + f2.poc.reproducer);

      // window.name uses 2nd arg of window.open(url, name) instead of cross-origin w.name = ...
      const report3 = await tr.analyze('eval(window.name);', { contextUrl: 'https://victim.example/' });
      const f3 = report3.flows.find(f => f.sink && f.sink.kind === 'code');
      assert(f3 && f3.poc && f3.poc.reproducer, 'window.name reproducer built');
      assert(f3.poc.reproducer.indexOf('w.name =') < 0, 'no cross-origin w.name assignment');
      assert(f3.poc.reproducer.indexOf('window.open("https://victim.example/", "alert(1)")') >= 0,
        'window.name passed via 2nd arg of window.open: ' + f3.poc.reproducer);
    },
  },
  {
    name: 'taint-report: incompatible/unknown Z3 status yields unsolvable (never infeasible), critical count & render groupBy',
    fn: async () => {
      // Craft a trace whose flow carries an incompatible formula — verdict must be 'unsolvable', NOT 'infeasible'.
      const fakeTrace = {
        taintFlows: [{
          id: 1,
          severity: 'critical',
          source: [{ label: 'url', delivery: 'location-hash' }],
          sink: { kind: 'code', prop: 'eval', exploit: 'js-expression', location: { file: 'x.js', line: 3 } },
          pathFormula: { expr: 'false', sorts: { __conflict: true }, isBool: true, incompatible: true },
          valueFormula: SMT.mkSym('Location.hash_1', 'String'),
        }],
        refutedFlows: [],
        sourceSchema: {},
        symbolTable: {},
        partial: false,
        warnings: [],
      };
      const report = await tr.analyze('', { trace: fakeTrace });
      assertEqual(report.flows[0].poc.verdict, 'unsolvable',
        'incompatible formula must be unsolvable, never infeasible');
      assertEqual(report.counts.critical, 1, 'critical severity counted');

      const bySink = tr.render(report, { groupBy: 'sink' });
      assert(bySink.indexOf('sink: eval') >= 0, 'render honors groupBy=sink: ' + bySink);
      const bySev = tr.render(report, { groupBy: 'severity' });
      assert(bySev.indexOf('severity: critical') >= 0 && bySev.indexOf('1 critical') >= 0,
        'render honors groupBy=severity and critical header: ' + bySev);
      const byFile = tr.render(report, { groupBy: 'file' });
      assert(byFile.indexOf('file: x.js') >= 0, 'render honors groupBy=file: ' + byFile);
    },
  },

  // =========================================================================
  // 5. fetch-trace.js hardening (§6.4)
  // =========================================================================
  {
    name: 'fetch-trace: extracts heap-resolved init method, headers, body; qualifies XHR.open; guards malformed %',
    fn: async () => {
      const code = [
        'fetch("https://api.example.com/items?bad%ZZ=1&ok=2", {',
        '  method: "post",',
        '  headers: { "Content-Type": "application/json", "X-Key": "secret" },',
        '  body: "{\\"a\\":1}"',
        '});',
        'window.open("https://popup.example.com");',
        'caches.open("v1");',
        'var xhr = new XMLHttpRequest();',
        'xhr.open("PUT", "https://api.example.com/update");',
      ].join('\n');
      const sites = await ft.trace(code);
      assertEqual(sites.length, 2, 'only fetch and XMLHttpRequest.open matched (not window.open or caches.open)');
      const f = sites.find(s => s.api === 'fetch');
      assertEqual(f.method, 'POST');
      assertDeepEqual(f.headers, { 'Content-Type': 'application/json', 'X-Key': 'secret' });
      assertEqual(f.body, '{"a":1}');
      assert(f.queryKeys.indexOf('bad%ZZ') >= 0 && f.queryKeys.indexOf('ok') >= 0,
        'malformed % query key survived without URIError: ' + JSON.stringify(f.queryKeys));

      const x = sites.find(s => s.api === 'XMLHttpRequest');
      assertEqual(x.method, 'PUT');
      assertEqual(x.url, 'https://api.example.com/update');
    },
  },

  // =========================================================================
  // 6. csp-derive.js hardening (§6.4)
  // =========================================================================
  {
    name: 'csp-derive: originOf rejects javascript:// and handles protocol-relative & uppercase schemes',
    fn: () => {
      assertEqual(csp.originOf('javascript://example.com/%0aalert(1)'), null);
      assertEqual(csp.originOf('  JavaScript:alert(1)'), null);
      assertEqual(csp.originOf('vbscript:msgbox(1)'), null);
      assertEqual(csp.originOf('DATA:image/png;base64,AAA'), 'data:');
      assertEqual(csp.originOf('BLOB:https://x.com/1'), 'blob:');
      assertEqual(csp.originOf('//cdn.example.com/lib.js'), 'https://cdn.example.com');
    },
  },
  {
    name: 'csp-derive: qualifies open/register, extracts HTML tags & setAttribute/new Image/dynamic setTimeout/full directives',
    fn: async () => {
      // Unrelated `window.open` / `myApp.register` must NOT inject `*` into connect-src/worker-src.
      const clean = await csp.derive('window.open(location.hash); var app = {}; app.register(location.hash);');
      assert(clean['connect-src'].indexOf('*') < 0, 'window.open must not pollute connect-src');
      assert(clean['worker-src'].indexOf('*') < 0, 'app.register must not pollute worker-src');
      assertDeepEqual(clean['object-src'], ["'none'"]);
      assertDeepEqual(clean['default-src'], ["'self'"]);

      // HTML + JS combined: iframe src, script src, form action, new Image, setAttribute, dynamic setTimeout.
      const policy = await csp.derive({
        'index.html':
          '<iframe src="https://ndevtk.github.io/bg.html"></iframe>' +
          '<form action="https://forms.example.com/submit"></form>' +
          '<object data="https://plugins.example.com/app.swf"></object>' +
          '<script src="app.js"></script>',
        'app.js':
          'var img = new Image(); img.src = "https://img.example.com/a.png";\n' +
          'var sc = document.createElement("script"); sc.setAttribute("src", "https://cdn.example.com/a.js");\n' +
          'setTimeout(location.hash, 0);\n',
      });
      assert(policy['frame-src'].indexOf('https://ndevtk.github.io') >= 0,
        'HTML iframe origin extracted: ' + JSON.stringify(policy['frame-src']));
      assert(policy['form-action'].indexOf('https://forms.example.com') >= 0,
        'HTML form-action extracted: ' + JSON.stringify(policy['form-action']));
      assert(policy['object-src'].indexOf('https://plugins.example.com') >= 0,
        'HTML object-src extracted: ' + JSON.stringify(policy['object-src']));
      assert(policy['img-src'].indexOf('https://img.example.com') >= 0,
        'new Image().src extracted: ' + JSON.stringify(policy['img-src']));
      assert(policy['script-src'].indexOf('https://cdn.example.com') >= 0,
        'script.setAttribute("src", ...) extracted: ' + JSON.stringify(policy['script-src']));
      assertEqual(policy['report-unsafe-eval'], true,
        'non-concrete setTimeout(location.hash, 0) flags unsafe-eval');
    },
  },
  {
    name: 'consumers: all consumers accept a shared pre-computed options.trace',
    fn: async () => {
      const files = {
        'app.js': 'fetch("https://api.example.com/v1", { method: "POST" }); document.body.innerHTML = location.hash;',
      };
      const sharedTrace = await analyze(files, { typeDB: TDB });
      const [report, calls, policy, converted] = await Promise.all([
        tr.analyze(files, { trace: sharedTrace }),
        ft.trace(files, { trace: sharedTrace }),
        csp.derive(files, { trace: sharedTrace }),
        dc.convertProject(files, { trace: sharedTrace }),
      ]);
      assertEqual(report.flows.length, 1);
      assertEqual(calls.length, 1);
      assertEqual(calls[0].method, 'POST');
      assert(policy['connect-src'].indexOf('https://api.example.com') >= 0);
      assert(typeof converted === 'object');

      // Stage-1 style-only `*.handlers.js` + extra standalone JS files must
      // still reuse the caller-supplied `options.trace` per project!
      const multi = {
        'index.html': '<!doctype html><html><head><style>body{color:#fff}</style></head><body style="display:none"><script src="app.js"></script></body></html>',
        'app.js': 'document.body.innerHTML = "<b>hi</b>";',
        'worker.js': 'console.log("bg");',
      };
      const multiTrace = await analyze(multi, { typeDB: TDB });
      const st1 = dc.convertHtmlMarkup(multi['index.html'], 'index.html');
      assertEqual(st1.handlers.styleOnly, true, 'style-only handlers marked styleOnly=true');
      const multiOut = await dc.convertProject(multi, { trace: multiTrace });
      assert(multiOut['index.css'] && multiOut['index.handlers.js'] && multiOut['index.html'],
        'HTML styles extracted cleanly');
      assert(multiOut['app.js'] && multiOut['app.js'].indexOf('createElement("b")') >= 0,
        'app.js converted cleanly using precomputed trace: ' + multiOut['app.js']);
      assert(!multiOut['worker.js'], 'unchanged standalone worker.js omitted from output');
    },
  },
];

module.exports = { tests };
