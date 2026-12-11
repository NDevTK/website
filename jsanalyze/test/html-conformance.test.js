// html-conformance.test.js — src/html.js against the WHATWG HTML Standard.
//
// Regression tests for the HTML tokenizer, tree builder and serializers,
// and for the HTML-extraction step of analyze() that relies on them:
//
//   * markup a browser executes must be visible to the analyzer
//     (tokenizer states driven by tree construction, character
//     references, script-data escapes, `javascript:` URL parsing);
//   * markup a browser does not execute must not be reported;
//   * the serializers must never emit markup that parses differently
//     from the tokens / tree they were given;
//   * tokenizing and tree building are linear in the input;
//   * the tree builder builds the tree the standard specifies, for
//     documents and for fragments with a context element.
//
// Expected trees were checked against parse5 (see the notes on
// `<select>`, where the tests follow the current standard instead).

'use strict';

const html = require('../src/html.js');
const { analyze, query } = require('../src/index.js');
const { assert, assertEqual, assertDeepEqual } = require('./run.js');

const PAYLOAD = 'document.body.innerHTML=location.hash';

// --- helpers -----------------------------------------------------------------

// The elements with event-handler attributes a browser would create:
// ['img@onerror', …]. Tags the tree builder ignored and template contents
// are not elements of the document.
function handlers(src, context) {
  const out = [];
  for (const t of html.tokenize(src, context ? { context } : undefined)) {
    if (t.type !== 'start' && t.type !== 'self') continue;
    if (t.ignored || t.inert) continue;
    for (const a of t.attrs) {
      if (/^on/.test(a.name) && !a.ignored) out.push(t.tagName + '@' + a.name);
    }
  }
  return out;
}

function startTags(tokens) {
  return tokens.filter(t => t.type === 'start' || t.type === 'self').map(t => t.tagName);
}

// Compact tree dump: <tag a=v>children</>, "text", #"comment", !doctype.
function dump(node) {
  const out = [];
  const stack = [{ n: node, close: null }];
  while (stack.length > 0) {
    const f = stack.pop();
    if (f.close !== null) { out.push(f.close); continue; }
    const n = f.n;
    if (n.type === 'text') { out.push(JSON.stringify(n.value)); continue; }
    if (n.type === 'comment') { out.push('#' + JSON.stringify(n.value)); continue; }
    if (n.type === 'doctype') { out.push('!' + n.name); continue; }
    if (n.type === 'element') {
      const ns = n.namespace ? n.namespace + ':' : '';
      const attrs = Object.keys(n.attrs).map(k => k + '=' + n.attrs[k]);
      out.push('<' + ns + (n.name || n.tag) + (attrs.length ? ' ' + attrs.join(' ') : '') + '>');
      stack.push({ n: null, close: '</>' });
    }
    for (let i = n.children.length - 1; i >= 0; i--) stack.push({ n: n.children[i], close: null });
  }
  return out.join('');
}

function tree(src, context) {
  return dump(html.parse(src, { context }));
}

// Token list reduced to what a parser sees: adjacent text merged, tags
// with their attributes, comments, doctypes.
function canon(tokens) {
  const out = [];
  for (const t of tokens) {
    if (!t) continue;
    if (t.type === 'text' || t.type === 'cdata') {
      const v = String(t.value);
      if (v === '') continue;
      if (out.length > 0 && out[out.length - 1][0] === 'T') out[out.length - 1][1] += v;
      else out.push(['T', v]);
    } else if (t.type === 'start' || t.type === 'self') {
      const attrs = {};
      for (const a of t.attrs) if (!(a.name in attrs)) attrs[a.name] = String(a.value);
      out.push(['S', t.tagName, Object.keys(attrs).sort().map(k => [k, attrs[k]])]);
    } else if (t.type === 'end') {
      out.push(['E', t.tagName]);
    } else if (t.type === 'comment') {
      out.push(['C', t.value]);
    } else if (t.type === 'doctype') {
      out.push(['D', t.name]);
    }
  }
  return out;
}

// Copies of tokens without their source text, as a consumer that builds
// or rewrites tokens produces them: forces the serializer to synthesise.
function withoutSource(tokens) {
  return tokens.map(t => {
    const c = Object.assign({}, t);
    delete c.src;
    if (c.attrs) c.attrs = c.attrs.map(a => Object.assign({}, a));
    return c;
  });
}

function elementSignatures(root) {
  const set = new Set();
  const stack = [root];
  while (stack.length > 0) {
    const n = stack.pop();
    if (n.type === 'element') {
      set.add(n.tag + ' ' + JSON.stringify(Object.keys(n.attrs).sort().map(k => [k, n.attrs[k]])));
    }
    if (n.children) for (const c of n.children) stack.push(c);
  }
  return set;
}

// Deterministic generator of hostile markup.
function rng(seed) {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6D2B79F5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const GEN_TAGS = ('a b i u em font nobr p div span ul li dl dt dd h1 h2 pre listing table caption colgroup ' +
  'col tbody thead tr td th form input button select option optgroup textarea title style script ' +
  'noscript noembed noframes iframe xmp plaintext template svg math foreignObject desc g path mi mo ' +
  'mtext annotation-xml img br hr object marquee html head body frameset frame base meta x-el').split(' ');
const GEN_ATTRS = ['id=a', 'class="x y"', "title='t'", 'href="javascript:1"', 'onerror=alert(1)', 'src=x',
  'type=hidden', 'encoding="text/html"', 'color=red', 'viewbox="0 0 1 1"', 'xlink:href="#a"',
  'a="&lt;&amp;&quot;"', 'b=&amp', 'c="&notit;"', 'd=&ampx', 'f', 'A=B', "y='\"'", 'x=`', '=x', 'a=b=c',
  "a='b'c", 'shadowrootmode=open'];
const GEN_TEXTS = ['x', ' ', '\n', 'hello world', '&amp;', '&lt;b&gt;', '&notin;', '&not', '&#0;', '&#x80;',
  '&unknown;', 'a < b', '<', '</', '&', '&#', ']]>', '-->', '\r\n', 'ab\u0000cd', '\u00E9', '</>', '&AMP',
  '&Tab;', '&nbsp', '=', '"', "'"];
const GEN_MISC = ['<!-- c -->', '<!--', '<!-->', '<!--->', '<!-- a --!>', '<![CDATA[x<y]]>', '<![CDATA[',
  '<!DOCTYPE html>', '<!x>', '<?pi x?>', '</ x>', '<!DOCTYPE', '<!--x--', '<!---->', '<!--a--b-->'];
const GEN_CONTEXTS = ['#document', 'div', 'div', 'table', 'tbody', 'tr', 'template', 'select', 'title',
  'textarea', 'script', 'style', 'svg', 'math', { tag: 'foreignObject', namespace: 'svg' },
  { tag: 'title', namespace: 'svg' }, { tag: 'mi', namespace: 'mathml' }];
function generate(r) {
  const pick = a => a[Math.floor(r() * a.length)];
  const n = 1 + Math.floor(r() * 12);
  let out = '';
  const open = [];
  for (let k = 0; k < n; k++) {
    const x = r();
    if (x < 0.42) {
      const t = pick(GEN_TAGS);
      let s = '<' + (r() < 0.05 ? t.toUpperCase() : t);
      const na = r() < 0.35 ? 1 + Math.floor(r() * 3) : 0;
      for (let j = 0; j < na; j++) s += (r() < 0.9 ? ' ' : (r() < 0.5 ? '\n' : '/')) + pick(GEN_ATTRS);
      if (r() < 0.08) s += r() < 0.5 ? '/' : ' /';
      out += s + '>';
      open.push(t);
    } else if (x < 0.62) {
      out += '</' + (r() < 0.6 && open.length ? open[Math.floor(r() * open.length)] : pick(GEN_TAGS)) + '>';
    } else if (x < 0.9) {
      out += pick(GEN_TEXTS);
    } else {
      out += pick(GEN_MISC);
    }
  }
  if (r() < 0.08) out = out.slice(0, Math.floor(r() * out.length));
  return out;
}

async function flowCount(input, options) {
  const trace = await analyze(input, options);
  return query.taintFlows(trace).length;
}

function fnv1a(str) {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h;
}

const tests = [
  // ===========================================================================
  // X1 — the tokenizer must not hide executable markup
  // ===========================================================================
  {
    name: 'X1: raw-text names inside SVG/MathML are ordinary elements; HTML tags break out of foreign content',
    fn: () => {
      assertDeepEqual(handlers('<svg><style><img src=x onerror="1"></style></svg>'), ['img@onerror']);
      assertDeepEqual(handlers('<svg><textarea><img src=x onerror="1"></textarea></svg>'), ['img@onerror']);
      assertDeepEqual(handlers('<math><noscript><img src=x onerror="1"></noscript></math>'), ['img@onerror']);
      assertDeepEqual(handlers('<svg><iframe><img src=x onerror="1"></iframe></svg>'), ['img@onerror']);
      assertDeepEqual(handlers('<svg><xmp><img src=x onerror="1"></xmp></svg>'), ['img@onerror']);
      // …but in an HTML integration point the HTML rules apply again.
      assertDeepEqual(handlers('<svg><foreignObject><style><img src=x onerror="1"></style>'), []);
      assertDeepEqual(handlers('<svg><desc><textarea><img src=x onerror="1"></textarea>'), []);
      assertDeepEqual(handlers('<math><annotation-xml encoding="TEXT/html"><xmp><img onerror=1></xmp>'), []);
      assertDeepEqual(handlers('<math><annotation-xml><style><img src=x onerror=1></style>'), ['img@onerror']);
      // The element is in the namespace the tree builder put it in.
      const toks = html.tokenize('<svg><style><img src=x></style><circle/></svg><svg><g>');
      assertEqual(toks[1].ns, 'svg');
      assertEqual(toks[2].ns, undefined, 'img broke out into HTML');
    },
  },
  {
    name: 'X1: a stray </svg> or </math> does not end foreign content',
    fn: () => {
      // <title> is RCDATA only in HTML; inside <svg> it is an element
      // whose content is markup (HTML markup: it is an integration point).
      assertDeepEqual(handlers('<svg></math><title><img src=x onerror="1"></title></svg>'), ['img@onerror']);
      assertDeepEqual(handlers('<math></svg><title><img src=x onerror="1"></title></math>'), ['img@onerror']);
      assertDeepEqual(handlers('<svg></svg></svg><title><img src=x onerror="1"></title>'), []);
      assertDeepEqual(handlers('<svg><g></p><title><img src=x onerror="1"></title>'), []);
    },
  },
  {
    name: 'X1: CDATA sections exist only in foreign content',
    fn: () => {
      // In HTML content `<![CDATA[` starts a bogus comment that ends at
      // the first `>`.
      const toks = html.tokenize('<![CDATA[><img src=x onerror="1">]]>');
      assertEqual(toks[0].type, 'comment');
      assertEqual(toks[0].value, '[CDATA[');
      assert(toks[0].bogus);
      assertDeepEqual(startTags(toks), ['img']);
      assertEqual(toks[2].value, ']]>');
      // In SVG / MathML it is a CDATA section: text.
      const svg = html.tokenize('<svg><![CDATA[><img src=x onerror="1">]]></svg>');
      assertEqual(svg[1].type, 'cdata');
      assertEqual(svg[1].value, '><img src=x onerror="1">');
      assertDeepEqual(startTags(svg), ['svg']);
      // Integration points count as HTML here (as in every browser engine).
      assertDeepEqual(handlers('<svg><foreignObject><![CDATA[><img src=x onerror=1>]]>'), ['img@onerror']);
      assertDeepEqual(handlers('<math><mi><![CDATA[><img src=x onerror=1>]]>'), ['img@onerror']);
      assertDeepEqual(handlers('<svg><p><![CDATA[><img src=x onerror=1>]]>'), ['img@onerror']);
      assertEqual(tree('<svg><![CDATA[a<b]]>]]></svg>', 'div'), '<svg:svg>"a<b]]>"</>');
    },
  },
  {
    name: 'X1: script data escaped and double-escaped states',
    fn: () => {
      const src = '<script><!--<script></script>\nalert(1)\n//--></script>x';
      const toks = html.tokenize(src);
      assertEqual(toks.length, 4);
      assertEqual(toks[1].value, '<!--<script></script>\nalert(1)\n//-->');
      assert(toks[1].raw);
      assertEqual(toks[2].type, 'end');
      assertEqual(toks[3].value, 'x');
      const body = s => {
        const t = html.tokenize('<script>' + s);
        return t[1] && t[1].type === 'text' ? t[1].value : '';
      };
      // Escaped (not double-escaped): </script> still ends the element.
      assertEqual(body('<!-- x </script> y'), '<!-- x ');
      // `-->` leaves the escaped states.
      assertEqual(body('<!--<script>--></script>z'), '<!--<script>-->');
      assertEqual(body('<!--><script></script>z'), '<!--><script>');
      assertEqual(body('<!--<script></script>--></script>z'), '<!--<script></script>-->');
      // Double escape needs the exact name followed by space, / or >.
      assertEqual(body('<!--<scriptx></script>z'), '<!--<scriptx>');
      assertEqual(body('<!--<SCRIPT ></SCRIPT/></script>z'), '<!--<SCRIPT ></SCRIPT/>');
      // </script> inside double escape returns to the escaped state.
      assertEqual(body('<!--<script></script></script>z'), '<!--<script></script>');
      // Unterminated: everything is script text.
      assertEqual(body('<!--<script></script>'), '<!--<script></script>');
      // The same states decide where an inline handler after the script is.
      assertDeepEqual(handlers('<script><!--<script></script><img src=x onerror=1>--></script>'), []);
      assertDeepEqual(handlers('<script><!--<b></script><img src=x onerror=1>'), ['img@onerror']);
    },
  },
  {
    name: 'X1: the complete named character reference table',
    fn: () => {
      const names = Object.keys(html.NAMED_ENTITIES).sort();
      assertEqual(names.length, 2125, 'names that take a semicolon');
      let legacy = 0;
      let acc = '';
      for (const n of names) {
        const v = html.NAMED_ENTITIES[n];
        assertEqual(html.decodeEntities('&' + n + ';', false), v);
        const isLegacy = html.decodeEntities('&' + n, false) === v;
        if (isLegacy) legacy++;
        acc += n + (isLegacy ? '!' : '') + '=' +
          Array.from(v).map(c => c.codePointAt(0).toString(16)).join('+') + ';';
      }
      assertEqual(legacy, 106, 'names also recognised without a semicolon');
      // 2125 + 106 = the 2231 entries of the standard's table.
      assertEqual(fnv1a(acc).toString(16), '24d1ad80', 'table contents');
      const d = s => html.decodeEntities(s, false);
      assertEqual(d('&Tab;&NewLine;'), '\t\n');
      assertEqual(d('&tab;&newline;'), '&tab;&newline;', 'names are case-sensitive');
      assertEqual(d('&lbrace;&lbrack;&dollar;&vert;&DiacriticalGrave;&NoBreak;'), '{[$|`\u2060');
      assertEqual(d('&lpar;&rpar;&colon;&sol;&bsol;&quot;&apos;'), '():/\\"\'');
      assertEqual(d('&NotEqualTilde;&fjlig;'), '\u2242\u0338fj', 'two-code-point references');
      assertEqual(d('&CounterClockwiseContourIntegral;'), '\u2233');
      assertEqual(d('&toString;&constructor;&__proto__;&hasOwnProperty;'),
        '&toString;&constructor;&__proto__;&hasOwnProperty;');
    },
  },
  {
    name: 'X1: legacy references, the attribute exception, numeric references',
    fn: () => {
      const text = s => html.decodeEntities(s, false);
      const attr = s => html.decodeEntities(s, true);
      // Longest match; legacy names need no semicolon.
      assertEqual(text('&notin; &notit; &not'), '\u2209 \u00ACit; \u00AC');
      assertEqual(text('&amp &ampx &AMP; &copy2 &lt&gt'), '& &x & \u00A92 <>');
      assertEqual(text('&ampamp;'), '&amp;');
      // In an attribute, a semicolon-less name followed by `=` or an
      // alphanumeric is not a reference…
      assertEqual(attr('?a=1&not=2&copy=3&amp=4&ampx&lt5'), '?a=1&not=2&copy=3&amp=4&ampx&lt5');
      // …anything else is.
      assertEqual(attr('&not &amp; &copy&'), '\u00AC & \u00A9&');
      assertEqual(attr('&notin;'), '\u2209');
      const t = html.tokenize('<a href="?x=1&copy=2&reg;&lt" title=&amp=&gt>');
      assertEqual(t[0].attrs[0].value, '?x=1&copy=2\u00AE<');
      assertEqual(t[0].attrs[1].value, '&amp=>');
      // Numeric references end at the last digit, with or without `;`.
      assertEqual(text('&#58name; &#x3Aname; &#65&#x42;&#X43 &#x41xyz;'), ':name; :name; ABC Axyz;');
      assertEqual(attr('javascript&#58alert(1)'), 'javascript:alert(1)');
      assertEqual(text('&#000000000000000000000065;'), 'A');
      // No digits: not a reference.
      assertEqual(text('&# &#x &#; &#xg;'), '&# &#x &#; &#xg;');
      // Windows-1252 remapping of C1 controls.
      assertEqual(text('&#x80;&#130;&#x9F;&#x81;'), '\u20AC\u201A\u0178\u0081');
      // NUL, surrogates and out-of-range values become U+FFFD.
      assertEqual(text('&#0;&#xD800;&#xDFFF;&#x110000;&#99999999999999999999;'), '\uFFFD\uFFFD\uFFFD\uFFFD\uFFFD');
      assertEqual(text('&#x10FFFF;&#x1F600;'), '\u{10FFFF}\u{1F600}');
    },
  },
  {
    name: 'X1: analyze() reports the handlers a browser would run',
    fn: async () => {
      const live = [
        `<svg><style><img src=x onerror="${PAYLOAD}"></style></svg>`,
        `<svg></math><title><img src=x onerror="${PAYLOAD}"></title></svg>`,
        `<math></svg><title><img src=x onerror="${PAYLOAD}"></title></math>`,
        `<![CDATA[><img src=x onerror="${PAYLOAD}">]]>`,
        `<script><!--<script></script>\n${PAYLOAD}\n//--></script>`,
        `<a href="java&Tab;script:${PAYLOAD}">x</a>`,
        `<a href="java&NewLine;script:${PAYLOAD}">x</a>`,
        `<a href="javascript&#58${PAYLOAD}">x</a>`,
        `<a href="javascript&#x3Awindow.${PAYLOAD}">x</a>`,
        `<a href="javascript&colon;${PAYLOAD}">x</a>`,
      ];
      for (const src of live) {
        assertEqual(await flowCount({ 'index.html': src }), 1, src);
      }
    },
  },

  // ===========================================================================
  // X2 — the serializers must not create markup
  // ===========================================================================
  {
    name: 'X2: decoded text in foreign content is escaped again by both serializers',
    fn: () => {
      const inputs = [
        '<svg><title>&lt;img src=x onerror=alert(1)&gt;</title></svg>',
        '<svg><textarea>&lt;img src=x onerror=alert(1)&gt;</textarea></svg>',
        '<svg><noscript>&lt;img src=x onerror=alert(1)&gt;</noscript></svg>',
        '<svg><iframe>&lt;img src=x onerror=alert(1)&gt;</iframe></svg>',
        '<svg><style>&lt;img src=x onerror=alert(1)&gt;</style></svg>',
        '<svg><script>&lt;img src=x onerror=alert(1)&gt;</script></svg>',
        '<math><title>&lt;img src=x onerror=alert(1)&gt;</title></math>',
        '<math><xmp>&lt;img src=x onerror=alert(1)&gt;</xmp></math>',
      ];
      for (const src of inputs) {
        const toks = html.tokenize(src);
        assertEqual(startTags(toks).indexOf('img'), -1, 'no img in the input: ' + src);
        // Unmodified tokens reproduce the source exactly…
        assertEqual(html.serializeTokens(toks), src);
        // …and synthesised output is equivalent.
        const synthesised = html.serializeTokens(withoutSource(toks));
        assertDeepEqual(canon(html.tokenize(synthesised)), canon(toks), synthesised);
        assertEqual(startTags(html.tokenize(synthesised)).indexOf('img'), -1, synthesised);
        // The tree serializer.
        const out = html.serialize(html.parse(src));
        assertEqual(startTags(html.tokenize(out)).indexOf('img'), -1, out);
        assertEqual(dump(html.parse(out)), dump(html.parse(src)), out);
      }
      assertEqual(html.serialize(html.parse('<svg><title>&lt;b&gt;&amp;</title></svg>')),
        '<svg><title>&lt;b&gt;&amp;</title></svg>');
      // HTML raw text stays raw, RCDATA is escaped.
      assertEqual(html.serialize(html.parse('<script>a<b&&c</script><style>a>b</style><title>a&amp;b&lt;c</title>')),
        '<script>a<b&&c</script><style>a>b</style><title>a&amp;b&lt;c</title>');
    },
  },
  {
    name: 'X2: serializeTokens reproduces unmodified input byte for byte',
    fn: () => {
      const inputs = [
        '<!DOCTYPE html>\r\n<HTML lang=en><Body CLASS = "a"  id=\'b\' hidden>x &amp; y &copy z<br/><p >a</P >',
        '<title>a &amp; b <c></title><textarea>\nx < y &lt;</textarea><script>if (a < b && c > d) {}</script>',
        '<div a=1 a=2 A=3 / b>dup</div><img src=x =y "z"><a href=a/>',
        '<!-- c --><!--><!---><!-- a --!><!x><?pi ?></ y><![CDATA[z]]></>t</',
        '<svg viewBox="0 0 1 1"><![CDATA[a<b]]>&lt;<path d=M0 /><foreignObject><p>x</svg>',
        '<table>x<tr><td>y</table><select><option>a<optgroup>',
        'a < b && c > d &amp &unknown; &#x41 \u0000 \r\n',
        '<script><!--<script></script>--></script><style></style ><xmp></xm</xmp>',
        '<plaintext></plaintext><b>',
        '<div class="unterminated',
        '<!-- unterminated',
        '<textarea>x</textarea ',
        '<svg><![CDATA[unterminated',
        '',
      ];
      for (const src of inputs) {
        const toks = html.tokenize(src);
        assertEqual(html.serializeTokens(toks), src);
        // The tokens partition the input.
        let at = 0;
        for (const t of toks) {
          assertEqual(t.start, at, 'gap before token in ' + JSON.stringify(src));
          assertEqual(t.src, src.slice(t.start, t.end));
          at = t.end;
        }
        assertEqual(at, src.length);
      }
    },
  },
  {
    name: 'X2: edited tokens are escaped for the context they are written into',
    fn: () => {
      const evil = '"><img src=x onerror=alert(1)>&lt;\'`';
      // Attribute values: all three quoting styles.
      for (const quoted of ['"', "'", null]) {
        const toks = html.tokenize('<a href=x>t</a>');
        toks[0].attrs[0].value = evil;
        toks[0].attrs[0].quoted = quoted;
        const out = html.serializeTokens(toks);
        const re = html.tokenize(out);
        assertDeepEqual(startTags(re), ['a'], out);
        assertEqual(re[0].attrs.length, 1, out);
        assertEqual(re[0].attrs[0].value, evil, out);
      }
      // Unquoted values that need quotes get them.
      for (const value of ['', 'a b', 'a=b', 'a>b', 'a\tb', 'a`b', "a'b", 'a"b', 'a<b', 'a&amp;b', 'x/']) {
        const out = html.serializeTokens([{ type: 'self', tagName: 'input', attrs: [
          { name: 'value', value, quoted: null }, { name: 'z', value: '1', quoted: null }] }]);
        const re = html.tokenize(out);
        assertEqual(re.length, 1, out);
        assertEqual(re[0].attrs.length, 2, out);
        assertEqual(re[0].attrs[0].value, value, out);
      }
      assertEqual(html.serializeTokens([{ type: 'start', tagName: 'a', attrs: [
        { name: 'title', value: 'a & "b" <c>', quoted: '"' }, { name: 'hidden', value: '', boolean: true },
        { name: '=x', value: '', boolean: true }] }]),
        '<a title="a &amp; &quot;b&quot; &lt;c>" hidden="" =x>');
      // Text in data content.
      const data = html.tokenize('<p>x</p>');
      data[1].value = '</p><img src=x onerror=alert(1)>&lt;';
      let out = html.serializeTokens(data);
      assertDeepEqual(startTags(html.tokenize(out)), ['p'], out);
      assertEqual(html.tokenize(out)[1].value, '</p><img src=x onerror=alert(1)>&lt;');
      // Text in RCDATA: the element cannot be closed from inside.
      const rc = html.tokenize('<textarea>x</textarea>');
      rc[1].value = '</textarea><img src=x onerror=alert(1)>&amp;';
      out = html.serializeTokens(rc);
      assertEqual(out, '<textarea>&lt;/textarea>&lt;img src=x onerror=alert(1)>&amp;amp;</textarea>');
      assertEqual(html.tokenize(out)[1].value, '</textarea><img src=x onerror=alert(1)>&amp;');
      // The same edit in SVG, where <textarea> is an ordinary element.
      const svg = html.tokenize('<svg><textarea>x</textarea></svg>');
      svg[2].value = '<img src=x onerror=alert(1)>';
      out = html.serializeTokens(svg);
      assertDeepEqual(startTags(html.tokenize(out)), ['svg', 'textarea'], out);
      // Text that was raw is escaped once its element is gone.
      const moved = html.tokenize('<xmp><img src=x onerror=alert(1)></xmp>');
      out = html.serializeTokens([moved[1]]);
      assertEqual(out, '&lt;img src=x onerror=alert(1)&gt;');
      // Adjacent pieces of text cannot fuse into a tag or a reference.
      out = html.serializeTokens([{ type: 'text', value: '<' }, { type: 'text', value: 'img src=x onerror=1>' },
        { type: 'text', value: '&am' }, { type: 'text', value: 'p;' }]);
      assertDeepEqual(canon(html.tokenize(out)), [['T', '<img src=x onerror=1>&amp;']]);
      const cut = html.tokenize('a &am<b>p;</b>');
      cut.splice(1, 1);
      out = html.serializeTokens(cut);
      assertEqual(canon(html.tokenize(out))[0][1], 'a &amp;', out);
      // Comments stay one comment.
      for (const value of ['--><img src=x onerror=1>', '--!><img onerror=1>', '>x', '->x', 'a--b', '-', '<!--']) {
        out = html.serializeTokens([{ type: 'comment', value }, { type: 'text', value: 't' }]);
        const re = html.tokenize(out);
        assertEqual(re.length, 2, out);
        assertEqual(re[0].type, 'comment', out);
        assertEqual(re[1].value, 't', out);
      }
      // CDATA that contains its own terminator.
      out = html.serializeTokens([{ type: 'start', tagName: 'svg', attrs: [] }, { type: 'cdata', value: 'a]]><b>' }]);
      assertDeepEqual(canon(html.tokenize(out)), [['S', 'svg', []], ['T', 'a]]><b>']]);
      // CDATA outside foreign content is plain text.
      out = html.serializeTokens([{ type: 'cdata', value: '<img onerror=1>' }]);
      assertDeepEqual(canon(html.tokenize(out)), [['T', '<img onerror=1>']]);
      // A tag that was cut off by the end of input does not swallow what
      // a consumer appends after it.
      const partial = html.tokenize('x<div title="');
      assertEqual(partial[1].type, 'ignored');
      partial.push({ type: 'start', tagName: 'b', attrs: [] });
      assertDeepEqual(canon(html.tokenize(html.serializeTokens(partial))), [['T', 'x'], ['S', 'b', []]]);
      // Likewise an unterminated comment.
      const open = html.tokenize('<!-- open');
      open.push({ type: 'start', tagName: 'b', attrs: [] });
      assertDeepEqual(canon(html.tokenize(html.serializeTokens(open))), [['C', ' open'], ['S', 'b', []]]);
    },
  },
  {
    name: 'X2: edited raw text cannot end its element early (documented neutralisation)',
    fn: () => {
      const edit = (src, value) => {
        const toks = html.tokenize(src);
        toks[1].value = value;
        return html.serializeTokens(toks);
      };
      // Harmless edits are written as they are.
      assertEqual(edit('<script>x</script>', 'if (a < b) { s = "<b>"; }'), '<script>if (a < b) { s = "<b>"; }</script>');
      assertEqual(edit('<style>x</style>', 'a > b { }'), '<style>a > b { }</style>');
      // An end tag in script text: `<` is written as \x3C.
      let out = edit('<script>x</script>', 'a = "</script><img src=x onerror=alert(1)>";');
      assertEqual(out, '<script>a = "\\x3C/script><img src=x onerror=alert(1)>";</script>');
      assertDeepEqual(startTags(html.tokenize(out)), ['script']);
      // Text that would leave the script in the double-escaped state,
      // where its real end tag would not count.
      out = edit('<script>x</script><img src=y>', 'a = "<!--<script>";');
      assertDeepEqual(canon(html.tokenize(out)).map(t => t[0] + (t[1] || '')),
        ['Sscript', 'Ta = "\\x3C!--\\x3Cscript>";', 'Escript', 'Simg']);
      // <style>: the CSS escape.
      out = edit('<style>x</style>', 'a::after { content: "</style><img src=x onerror=1>" }');
      assertDeepEqual(startTags(html.tokenize(out)), ['style'], out);
      assert(out.indexOf('\\3C /style>') > 0, out);
      // Other raw-text elements have no escape: `&lt;`.
      out = edit('<xmp>x</xmp>', '</xmp><img src=x onerror=1>');
      assertEqual(out, '<xmp>&lt;/xmp><img src=x onerror=1></xmp>');
      assertDeepEqual(startTags(html.tokenize(out)), ['xmp']);
      // Pieces that only together form the end tag.
      out = html.serializeTokens([{ type: 'start', tagName: 'script', attrs: [] },
        { type: 'text', value: 'x</scr' }, { type: 'text', value: 'ipt><img src=x onerror=1>' },
        { type: 'end', tagName: 'script' }]);
      assertDeepEqual(startTags(html.tokenize(out)), ['script'], out);
      // A tag token placed inside raw text is text.
      out = html.serializeTokens([{ type: 'start', tagName: 'script', attrs: [] },
        { type: 'start', tagName: 'b', attrs: [] }, { type: 'end', tagName: 'script' }]);
      assertEqual(out, '<script><b></script>');
    },
  },
  {
    name: 'X2: serializers are context-aware — the same tokens in a different context',
    fn: () => {
      // A consumer drops the <svg> wrapper: <title> becomes an HTML
      // RCDATA element and its children must be written as text.
      const toks = html.tokenize('<svg><title><b onclick=1>x</b></title></svg>');
      const kept = toks.slice(1, toks.length - 1);
      const out = html.serializeTokens(kept);
      assertDeepEqual(startTags(html.tokenize(out)), ['title'], out);
      // Tree serializer: a hand-built tree with a foreign <style>.
      const built = { type: 'fragment', children: [
        { type: 'element', tag: 'svg', namespace: 'svg', attrs: {}, children: [
          { type: 'element', tag: 'style', namespace: 'svg', attrs: {}, children: [
            { type: 'text', value: '<img src=x onerror=1>' }] }] },
        { type: 'element', tag: 'style', attrs: {}, children: [{ type: 'text', value: 'a>b{}' }] },
        { type: 'element', tag: 'p', attrs: { title: 'a"b<c>&' }, children: [{ type: 'text', value: '1<2&3' }] },
      ] };
      assertEqual(html.serialize(built),
        '<svg><style>&lt;img src=x onerror=1&gt;</style></svg><style>a>b{}</style><p title="a&quot;b&lt;c>&amp;">1&lt;2&amp;3</p>');
      // A fragment remembers its context, so serialize() targets it.
      const frag = html.parse('<title>&lt;b&gt;</title><circle r=1 />', { context: 'svg' });
      assertEqual(frag.context, 'svg');
      assertEqual(html.serialize(frag), '<title>&lt;b&gt;</title><circle r="1"></circle>');
      assertEqual(html.serialize(html.parse('<tr><td>x', { context: 'tbody' })), '<tr><td>x</td></tr>');
      // Leading newline of pre / textarea survives a round trip.
      const pre = html.parse('<pre>\n\nx</pre><textarea>\n\ny</textarea>');
      assertEqual(dump(html.parse(html.serialize(pre))), dump(pre));
    },
  },
  {
    name: 'X2: round-trip invariants hold on 4000 generated documents',
    fn: () => {
      for (let k = 0; k < 4000; k++) {
        const r = rng(0xC0FFEE + k);
        const context = GEN_CONTEXTS[Math.floor(r() * GEN_CONTEXTS.length)];
        const src = generate(r);
        const label = JSON.stringify(src) + ' in ' + JSON.stringify(context);
        const toks = html.tokenize(src, { context });
        // 1. Source preservation.
        assertEqual(html.serializeTokens(toks, { context }), src, label);
        // 2. Synthesised output tokenizes to the same tokens.
        const out = html.serializeTokens(withoutSource(toks), { context });
        assertDeepEqual(canon(html.tokenize(out, { context })), canon(toks), label + ' → ' + JSON.stringify(out));
        // 3. The tree serializer adds no element and no attribute.
        const parsed = html.parse(src, { context });
        const before = elementSignatures(parsed);
        const ser = html.serialize(parsed);
        for (const sig of elementSignatures(html.parse(ser, { context }))) {
          assert(before.has(sig) || /^(html|head|body|tbody|tr|colgroup|p) \[\]$/.test(sig),
            label + ' → ' + JSON.stringify(ser) + ' created ' + sig);
        }
      }
    },
  },

  // ===========================================================================
  // X3 — linear time
  // ===========================================================================
  {
    name: 'X3: adversarial inputs are tokenized and parsed in linear time',
    fn: () => {
      const KB = 1024;
      const rep = (unit, bytes) => unit.repeat(Math.ceil(bytes / unit.length));
      const size = 400 * KB;
      const n = size / 10 | 0;
      const shapes = {
        'comments': rep('<!--a-->', size),
        'unterminated comment openers': rep('<!--a ', size),
        'unmatched end tags over <div>': '<div>'.repeat(n) + '</x>'.repeat(n),
        'unmatched end tags over <span>': '<span>'.repeat(n) + '</x>'.repeat(n),
        'end tags blocked by a special element': '<x><div>' + '<span>'.repeat(n) + '</x>'.repeat(n),
        'attributes on one tag': '<a ' + Array.from({ length: n / 2 | 0 }, (_, i) => 'a' + i + '=1').join(' ') + '>',
        'duplicate attributes on one tag': '<a ' + 'x=1 '.repeat(n) + '>',
        'ampersands in an attribute': '<a title="' + rep('&amp;&x;&#65;&', size) + '">',
        'ampersands in text': rep('&amp;&x;&#65;&notit;&', size),
        'nested formatting': '<b>'.repeat(n) + 'x' + '</b>'.repeat(n),
        'alternating formatting': '<b><i>'.repeat(n) + 'x',
        'unclosed <p>': rep('<p>x', size),
        'unclosed <li>': rep('<li>x', size),
        'unclosed <td>': '<table>' + rep('<td>x', size),
        '<li> under deep <div>': '<div>'.repeat(n) + '<li></li>'.repeat(n),
        '</p> under deep <div>': '<div>'.repeat(n) + '</p>'.repeat(n),
        'tables under deep <div>': '<div>'.repeat(n / 2 | 0) + '<table></table>'.repeat(n / 2 | 0),
        'foreign end tags': '<svg>' + '<g>'.repeat(n) + '</x>'.repeat(n),
        'adoption agency per tag': rep('<a><div>', size),
        'adoption agency under deep <div>': '<a>' + '<div>'.repeat(n) + '</a>'.repeat(n),
        'less-than signs in text': rep('a < b <1 <= ', size),
        'whitespace': ' '.repeat(size),
        'whitespace in a tag': '<a' + ' '.repeat(size) + 'b=c>',
        'script escapes': '<script>' + rep('<!--<script>-->', size),
        'bogus comments': rep('<!x ', size),
        'CDATA openers in HTML': rep('<![CDATA[x]] ', size),
        'forms removed from mid-stack': rep('<form><span></form>', size / 2),
      };
      for (const name of Object.keys(shapes)) {
        const src = shapes[name];
        const t0 = Date.now();
        const toks = html.tokenize(src, { context: 'div' });
        html.parse(src);
        const out = html.serializeTokens(toks, { context: 'div' });
        const ms = Date.now() - t0;
        assertEqual(out.length, src.length, name);
        // Each of these took tens of seconds when any step was quadratic;
        // linear they take a few hundred milliseconds in total.
        assert(ms < 5000, name + ' (' + src.length + ' bytes) took ' + ms + ' ms');
      }
    },
  },

  // ===========================================================================
  // X4 — markup that does not execute is not reported
  // ===========================================================================
  {
    name: 'X4: text-only elements, templates, bogus comments, cut-off tags, attribute names',
    fn: () => {
      for (const tag of ['xmp', 'noembed', 'noframes', 'noscript', 'iframe', 'style', 'script']) {
        const src = '<' + tag + '><img src=x onerror=1>&amp;</' + tag + '><b>';
        const toks = html.tokenize(src);
        assertDeepEqual(startTags(toks), [tag, 'b'], src);
        assertEqual(toks[1].value, '<img src=x onerror=1>&amp;', 'raw text is not decoded');
        assert(toks[1].raw && !toks[1].rcdata);
      }
      for (const tag of ['textarea', 'title']) {
        const toks = html.tokenize('<' + tag + '><img src=x onerror=1>&amp;&lt;/' + tag + '></' + tag + '><b>');
        assertDeepEqual(startTags(toks), [tag, 'b']);
        assertEqual(toks[1].value, '<img src=x onerror=1>&</' + tag + '>', 'RCDATA is decoded');
        assert(toks[1].raw && toks[1].rcdata);
      }
      // <plaintext> never ends.
      const pt = html.tokenize('<plaintext><img onerror=1></plaintext><b>');
      assertEqual(pt.length, 2);
      assertEqual(pt[1].value, '<img onerror=1></plaintext><b>');
      // Template contents are tokenized (so they can be rewritten) but inert.
      const tp = html.tokenize('<template><img src=x onerror=1><script>x()</script></template><img onload=2>');
      assertDeepEqual(startTags(tp), ['template', 'img', 'script', 'img']);
      assertDeepEqual(tp.filter(t => t.inert).map(t => t.tagName), ['img', 'script']);
      assertDeepEqual(handlers('<template><img src=x onerror=1></template><img onload=2>'), ['img@onload']);
      assertDeepEqual(handlers('<img onerror=1>', 'template'), []);
      // A declarative shadow root is not inert when the document is parsed.
      assertDeepEqual(handlers('<div><template shadowrootmode=open><img onerror=1></template>', '#document'), ['img@onerror']);
      assertDeepEqual(handlers('<div><template shadowrootmode=open><img onerror=1></template>', 'div'), []);
      // `<?` starts a bogus comment that ends at the first `>`.
      const pi = html.tokenize('<?x <img onerror=1 src=x> ?>');
      assertEqual(pi[0].type, 'comment');
      assertEqual(pi[0].value, '?x <img onerror=1 src=x');
      assertDeepEqual(startTags(pi), []);
      assertEqual(pi[1].value, ' ?>');
      // `<!x`, `</ x` likewise; `</>` is nothing at all.
      assertDeepEqual(canon(html.tokenize('<!x y>a</ z>b</>c')), [['C', 'x y'], ['T', 'a'], ['C', ' z'], ['T', 'bc']]);
      // A tag the input ends in is never emitted.
      for (const src of ['<img src=x onerror=alert(1)', '<img src=x onerror="alert(1)', '<img src=x onerror=',
        '<img src=x onerror', '<img/', '</div', '<a href=x ']) {
        const toks = html.tokenize('t' + src);
        assertDeepEqual(startTags(toks), [], src);
        assertEqual(toks[toks.length - 1].type, 'ignored', src);
        assertEqual(toks[toks.length - 1].kind, 'eof-in-tag');
        assertEqual(dump(html.parse('t' + src)), '"t"', src);
      }
      assertEqual(html.tokenize('<img src=x onerror="a').pop().partial.attrs[1].value, 'a');
      // `=` at the start of an attribute name is part of the name.
      const eq = html.tokenize('<img src=x =onerror=alert(1)>')[0];
      assertDeepEqual(eq.attrs.map(a => [a.name, a.value]), [['src', 'x'], ['=onerror', 'alert(1)']]);
      assertDeepEqual(handlers('<img src=x =onerror=alert(1)>'), []);
      // Attribute syntax corners.
      const odd = html.tokenize('<a b= c d=\'e\'f / g=h/ "i"=j k=">" l=m>')[0];
      assertDeepEqual(odd.attrs.map(a => [a.name, a.value]),
        [['b', 'c'], ['d', 'e'], ['f', ''], ['g', 'h/'], ['"i"', 'j'], ['k', '>'], ['l', 'm']]);
      assertEqual(odd.type, 'start');
      // End tags have attributes too (ignored, but they contain the `>`).
      assertDeepEqual(canon(html.tokenize('<p></p a=">">x')), [['S', 'p', []], ['E', 'p'], ['T', 'x']]);
      // Tag and attribute names are lowercased as ASCII only.
      const kelvin = html.tokenize('<LIN\u212A ONCLIC\u212A=1>')[0];
      assertEqual(kelvin.tagName, 'lin\u212A');
      assertEqual(kelvin.attrs[0].name, 'onclic\u212A');
    },
  },
  {
    name: 'X4: analyze() does not report markup that cannot run',
    fn: async () => {
      const inert = [
        `<xmp><img src=x onerror="${PAYLOAD}"></xmp>`,
        `<noembed><img src=x onerror="${PAYLOAD}"></noembed>`,
        `<noframes><img src=x onerror="${PAYLOAD}"></noframes>`,
        `<plaintext><img src=x onerror="${PAYLOAD}">`,
        `<noscript><img src=x onerror="${PAYLOAD}"></noscript>`,
        `<textarea><img src=x onerror="${PAYLOAD}"></textarea>`,
        `<title><img src=x onerror="${PAYLOAD}"></title>`,
        `<iframe><img src=x onerror="${PAYLOAD}"></iframe>`,
        `<template><img src=x onerror="${PAYLOAD}"><script>${PAYLOAD}</script></template>`,
        `<?x <img onerror="${PAYLOAD}" src=x ?>`,
        `<img src=x onerror="${PAYLOAD}"`,
        `<img src=x =onerror="${PAYLOAD}">`,
        `<svg><foreignObject><style><img src=x onerror="${PAYLOAD}"></style>`,
      ];
      for (const src of inert) {
        assertEqual(await flowCount({ 'index.html': src }), 0, src);
      }
      // The control: the same handler in live markup is reported.
      assertEqual(await flowCount({ 'index.html': `<img src=x onerror="${PAYLOAD}">` }), 1);
    },
  },

  {
    name: 'endState: the tokenizer state after a prefix of markup',
    fn: () => {
      const st = (src, context) => {
        const e = html.endState(src, context ? { context } : undefined);
        if (e.kind === 'tag') return [e.end ? '</' + e.tagName : '<' + e.tagName, e.stoppedIn, e.attrName, e.quoted].join(' ');
        if (e.kind === 'data') return 'data' + (e.foreign ? ' foreign' : '') + (e.open ? ' ' + e.open : '');
        return e.kind + (e.tag ? ' ' + e.tag : '') + (e.bogus ? ' bogus' : '');
      };
      const cases = [
        ['', 'data'], ['x', 'data'], ['x<', 'data <'], ['x</', 'data </'], ['<p>&am', 'data'],
        ['<p', '<p tag-name  '], ['<p ', '<p between-attributes  '], ['<p cl', '<p attribute-name cl '],
        ['<p class ', '<p between-attributes  '], ['<p class=', '<p attribute-value class '],
        ['<p class="a', '<p attribute-value class "'], ["<p class='a b", "<p attribute-value class '"],
        ['<p class=a', '<p attribute-value class '], ['<p class="a"', '<p between-attributes  '],
        ['<p a=1 a="2', '<p attribute-value a "'], ['</p x', '</p attribute-name x '],
        ['<img src=x onerror="', '<img attribute-value onerror "'],
        ['<script>x', 'script script'], ['<script>x</scrip', 'script script'],
        ['<script>x</script ', '</script between-attributes  '],
        ['<script><!--<script></script>', 'script script'], ['<script><!--<b></script>', 'data'],
        ['<title>x', 'rcdata title'], ['<textarea>', 'rcdata textarea'], ['<style>', 'rawtext style'],
        ['<xmp>', 'rawtext xmp'], ['<noscript>', 'rawtext noscript'], ['<plaintext>', 'plaintext plaintext'],
        // Decided by tree construction, not by tag names:
        ['<svg><title>x', 'data'], ['<svg>x', 'data foreign'], ['<svg><style>', 'data foreign'],
        ['<svg><foreignObject><style>', 'rawtext style'], ['<svg><p><title>', 'rcdata title'],
        ['<svg></math><title>', 'data'], ['<select><title>', 'rcdata title'],
        ['<!--x', 'comment'], ['<!-- x -->', 'data'], ['<!x', 'comment bogus'], ['<?x', 'comment bogus'],
        ['<!doctype', 'doctype'], ['<svg><![CDATA[x', 'cdata'], ['<![CDATA[x', 'comment bogus'],
        ['<svg><![CDATA[x]]>', 'data foreign'],
      ];
      for (const [src, expected] of cases) assertEqual(st(src), expected, JSON.stringify(src));
      assertEqual(st('<frameset><title>', '#document'), 'data', 'ignored in a frameset document');
      assertEqual(st('<frameset><title>', 'div'), 'rcdata title');
      assertEqual(st('x', 'textarea'), 'rcdata');
      assertEqual(st('x', 'script'), 'script');
    },
  },

  // ===========================================================================
  // X5 — tree construction
  // ===========================================================================
  {
    name: 'X5: formatting elements — adoption agency, reconstruction, Noah\'s Ark',
    fn: () => {
      const cases = [
        ['<b><i>x</b>y</i>', '<b><i>"x"</></><i>"y"</>'],
        ['<a href=1>x<a href=2>y</a></a>', '<a href=1>"x"</><a href=2>"y"</>'],
        ['<b><p>x</b>y</p>z', '<b></><p><b>"x"</>"y"</>"z"'],
        ['<p><b><i><u>1<p>2', '<p><b><i><u>"1"</></></></><p><b><i><u>"2"</></></></>'],
        ['<b x=1><b x=1><b x=1><b x=1>a<p>b', '<b x=1><b x=1><b x=1><b x=1>"a"<p>"b"</></></></></>'],
        ['<a><table><a>', '<a><a></><table></></>'],
        ['<nobr>a<nobr>b', '<nobr>"a"</><nobr>"b"</>'],
        ['<object><b>x</object>y', '<object><b>"x"</></>"y"'],
        ['<table><b><tr><td>aaa</td></tr>bbb</table>ccc',
          '<b></><b>"bbb"</><table><tbody><tr><td>"aaa"</></></></><b>"ccc"</>'],
      ];
      for (const [src, expected] of cases) assertEqual(tree(src, 'div'), expected, src);
    },
  },
  {
    name: 'X5: implied end tags, headings, buttons, forms, void elements, </br> and </p>',
    fn: () => {
      const cases = [
        ['<p>one<p>two<div>three</div>', '<p>"one"</><p>"two"</><div>"three"</>'],
        ['<ul><li>a<li>b<ul><li>c</ul><li>d</ul>', '<ul><li>"a"</><li>"b"<ul><li>"c"</></></><li>"d"</></>'],
        ['<dl><dt>a<dd>b<dt>c</dl>', '<dl><dt>"a"</><dd>"b"</><dt>"c"</></>'],
        ['<h1>a<h2>b</h2>c', '<h1>"a"</><h2>"b"</>"c"'],
        ['<button>a<button>b', '<button>"a"</><button>"b"</>'],
        ['<form>a<form>b</form>c</form>d', '<form>"ab"</>"cd"'],
        ['a</p>b</br>c', '"a"<p></>"b"<br></>"c"'],
        ['<div/>x<br/>y<img>z</img>', '<div>"x"<br></>"y"<img></>"z"</>'],
        ['<ruby>a<rb>b<rt>c<rp>d', '<ruby>"a"<rb>"b"</><rt>"c"</><rp>"d"</></>'],
        ['<image src=x>', '<img src=x></>'],
        ['<p>x<hr>y<xmp><b></xmp>', '<p>"x"</><hr></>"y"<xmp>"<b>"</>'],
        ['<pre>\n\nx</pre><textarea>\n&amp;</textarea><listing>\ny', '<pre>"\\nx"</><textarea>"&"</><listing>"y"</>'],
        ['<template><td>x</td><img onerror=1></template><b>y', '<template><td>"x"</><img onerror=1></></><b>"y"</>'],
        ['<body onload=x><p>y</body>z', '<p>"yz"</>'],
      ];
      for (const [src, expected] of cases) assertEqual(tree(src, 'div'), expected, src);
      assertEqual(tree('<li>a<div><li>b</div><li>c', 'ul'), '<li>"a"<div></></><li>"b"</><li>"c"</>');
      // Self-closing syntax: `type: 'self'` records the slash, `slashIgnored`
      // that it did not close anything.
      const toks = html.tokenize('<div/><br/><svg><g/></svg><script/>x</script>');
      assertDeepEqual(toks.filter(t => t.tagName && t.type !== 'end').map(t => [t.tagName, t.type, !!t.slashIgnored]),
        [['div', 'self', true], ['br', 'self', false], ['svg', 'start', false], ['g', 'self', false], ['script', 'start', false]]);
    },
  },
  {
    name: 'X5: tables — implied tbody/tr, foster parenting, and the fragment context element',
    fn: () => {
      assertEqual(tree('<table>x<tr><td>y</td></tr></table>', 'div'), '"x"<table><tbody><tr><td>"y"</></></></>');
      assertEqual(tree('<table><td>a<td>b<tr><th>c</table>', 'div'),
        '<table><tbody><tr><td>"a"</><td>"b"</></><tr><th>"c"</></></></>');
      assertEqual(tree('<table><caption>c<col><tbody><tr><td>1</table>', 'div'),
        '<table><caption>"c"</><colgroup><col></></><tbody><tr><td>"1"</></></></>');
      // The same markup in different contexts.
      const rows = '<tr><td>x</td></tr>';
      assertEqual(tree(rows, 'div'), '"x"', 'table parts are dropped outside a table');
      assertEqual(tree(rows, 'tbody'), '<tr><td>"x"</></>');
      assertEqual(tree(rows, 'table'), '<tbody><tr><td>"x"</></></>');
      assertEqual(tree(rows, 'template'), '<tr><td>"x"</></>');
      assertEqual(tree('<td>x<td>y', 'tr'), '<td>"x"</><td>"y"</>');
      assertEqual(tree('<td>x<td>y', 'div'), '"xy"');
      // Start tags the tree builder dropped are flagged on the token.
      assertDeepEqual(html.tokenize(rows, { context: 'div' }).filter(t => t.ignored).map(t => t.tagName), ['tr', 'td']);
      assertDeepEqual(html.tokenize(rows, { context: 'tbody' }).filter(t => t.ignored).map(t => t.tagName), []);
      // Without an explicit context it is inferred from the first tag.
      assertEqual(dump(html.parse(rows)), '<tr><td>"x"</></>');
      assertEqual(html.parse(rows).context, 'tbody');
      assertEqual(html.parse('<td>x').context, 'tr');
      assertEqual(html.parse('<col>').context, 'colgroup');
      assertEqual(html.parse('<p>x').context, 'div');
      assertEqual(html.parse(' <!-- c --> <!doctype html>').context, '#document');
      // Context given as an object, including a form ancestor.
      assertEqual(tree('<form>x</form>', { tag: 'div', insideForm: true }), '"x"');
      assertEqual(tree('<form>x</form>', 'div'), '<form>"x"</>');
    },
  },
  {
    name: 'X5: foreign content — namespaces, integration points, breakout, case fixes',
    fn: () => {
      const cases = [
        ['<svg><g/><path d="M0"/><foreignObject><div/>x</foreignObject></svg>y',
          '<svg:svg><svg:g></><svg:path d=M0></><svg:foreignObject><div>"xy"</></></>'],
        ['<svg><circle/><p>x</p></svg>', '<svg:svg><svg:circle></></><p>"x"</>'],
        ['<svg><desc><b>x</desc><font>y</font><font color=red>z',
          '<svg:svg><svg:desc><b>"x"<font>"y"</><font color=red>"z"</></></></>'],
        ['<math><mi><b>x</b></mi><annotation-xml encoding="text/html"><div>y</div></annotation-xml><annotation-xml><div>z',
          '<mathml:math><mathml:mi><b>"x"</></><mathml:annotation-xml encoding=text/html><div>"y"</></><mathml:annotation-xml></></><div>"z"</>'],
        ['<svg viewbox="0 0 1 1"><lineargradient gradientunits=x xlink:href="#a"/></svg>',
          '<svg:svg viewbox=0 0 1 1><svg:linearGradient gradientunits=x xlink:href=#a></></>'],
      ];
      for (const [src, expected] of cases) assertEqual(tree(src, 'div'), expected, src);
      assertEqual(tree('<circle r=1 /><title>&lt;b&gt;</title>', 'svg'), '<svg:circle r=1></><svg:title>"<b>"</>');
      assertEqual(tree('<b>x', { tag: 'foreignObject', namespace: 'svg' }), '<b>"x"</>');
      assertEqual(tree('<b>x', { tag: 'g', namespace: 'svg' }), '<b>"x"</>', 'breakout tag');
      assertEqual(tree('<x>y', { tag: 'g', namespace: 'svg' }), '<svg:x>"y"</>');
      // Attribute case fixes are recorded for consumers.
      const svg = html.parse('<svg viewbox="0 0 1 1">').children[0];
      assertEqual(svg.attrList[0].adjustedName, 'viewBox');
      assertEqual(html.serialize(svg), '<svg viewBox="0 0 1 1"></svg>');
    },
  },
  {
    name: 'X5: documents — implied html/head/body, quirks mode, attribute merging, frameset',
    fn: () => {
      const doc = (src) => tree(src, '#document');
      assertEqual(doc('<!DOCTYPE html><title>t</title><p>x'), '!html<html><head><title>"t"</></><body><p>"x"</></></>');
      assertEqual(doc('x'), '<html><head></><body>"x"</></>');
      assertEqual(doc(''), '<html><head></><body></></>');
      assertEqual(doc('<html lang=en><body class=a><p>x<body id=b class=c></html><!--c-->y'),
        '<html lang=en><head></><body class=a id=b><p>"xy"</></></>#"c"');
      assertEqual(doc('<!doctype html><frameset><frame src=a></frameset><noframes><p>x</noframes>y'),
        '!html<html><head></><frameset><frame src=a></></><noframes>"<p>x"</></>');
      // Without a DOCTYPE the document is in quirks mode, where <table>
      // does not close <p>.
      assertEqual(doc('<p><table>'), '<html><head></><body><p><table></></></></>');
      assertEqual(doc('<!DOCTYPE html><p><table>'), '!html<html><head></><body><p></><table></></></>');
      // A repeated <body>: only attributes the element lacks are added.
      const toks = html.tokenize('<body onload=a><body onload=b onhashchange=c>', { context: '#document' });
      assert(toks[1].merged);
      assertDeepEqual(toks[1].attrs.map(a => [a.name, !!a.ignored]), [['onload', true], ['onhashchange', false]]);
      assertDeepEqual(handlers('<body onload=a><body onload=b onhashchange=c>', '#document'),
        ['body@onload', 'body@onhashchange']);
      // In a frameset document, body content is dropped.
      assertDeepEqual(handlers('<frameset><img src=x onerror=1></frameset>', '#document'), []);
      // A byte order mark is not content.
      assertEqual(doc('\uFEFF<!DOCTYPE html><frameset></frameset>'), '!html<html><head></><frameset></></>');
      assertEqual(html.serializeTokens(html.tokenize('\uFEFF<p>x', { context: '#document' }), { context: '#document' }), '\uFEFF<p>x');
      assertEqual(tree('\uFEFFx', 'div'), '"\uFEFFx"');
      // DOCTYPE details.
      const dt = html.tokenize('<!DOCTYPE html PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">')[0];
      assertDeepEqual([dt.name, dt.publicId, dt.systemId, dt.forceQuirks],
        ['html', '-//W3C//DTD HTML 4.01//EN', 'http://www.w3.org/TR/html4/strict.dtd', false]);
      assertEqual(html.tokenize('<!DOCTYPE')[0].forceQuirks, true);
    },
  },
  {
    name: 'X5: <select> follows the current standard',
    fn: () => {
      // No "in select" insertion mode any more: content is kept, and
      // select is a scope boundary.
      const cases = [
        ['<select><option>a<option>b<optgroup><option>c</select>d',
          '<select><option>"a"</><option>"b"</><optgroup><option>"c"</></></>"d"'],
        ['<select><div>x</div><img onerror=1></select>', '<select><div>"x"</><img onerror=1></></>'],
        ['<select><option>a<select>b', '<select><option>"a"</></>"b"'],
        ['<select>a<input>b', '<select>"a"</><input></>"b"'],
        ['<select><option>a<hr><option>b</select>', '<select><option>"a"</><hr></><option>"b"</></>'],
        ['<select><b>x</select>y', '<select><b>"x"</></><b>"y"</>'],
        ['<p><select><p>x</select>', '<p><select><p>"x"</></></>'],
      ];
      for (const [src, expected] of cases) assertEqual(tree(src, 'div'), expected, src);
      assertEqual(tree('<option>a<option>b', 'select'), '<option>"a"</><option>"b"</>');
      assertDeepEqual(handlers('<select><img src=x onerror=1>'), ['img@onerror']);
      assertDeepEqual(handlers('<select><title><img src=x onerror=1></title>'), []);
    },
  },
  {
    name: 'X5: deep nesting needs no recursion; nodes carry source locations',
    fn: () => {
      const depth = 20000;
      const root = html.parse('<div>'.repeat(depth) + '<b><i>x</b>y</i>' + '</div>'.repeat(depth));
      let n = 0;
      let node = root;
      while (node.children[0] && node.children[0].tag === 'div') { node = node.children[0]; n++; }
      assertEqual(n, depth);
      assertEqual(html.serialize(root).length, depth * 11 + '<b><i>x</i></b><i>y</i>'.length);
      const src = '<p id=a>x<b>y</b></p>';
      const p = html.parse(src).children[0];
      assertDeepEqual([p.loc.start, p.loc.end], [0, src.length]);
      assertDeepEqual([p.children[1].loc.start, p.children[1].loc.end], [9, 17]);
      // Trees have no cycles visible to JSON.
      assert(JSON.stringify(root.children[0].attrs) === '{}');
      assert(JSON.stringify(html.parse(src)).length > 0);
    },
  },

  // ===========================================================================
  // X6 — duplicate attributes
  // ===========================================================================
  {
    name: 'X6: the first of duplicate attributes wins; the rest are dropped from the token',
    fn: () => {
      const src = '<img src=x onerror="1" ONERROR="2" onerror=3 alt=a>';
      const toks = html.tokenize(src);
      assertDeepEqual(toks[0].attrs.map(a => [a.name, a.value]), [['src', 'x'], ['onerror', '1'], ['alt', 'a']]);
      assertDeepEqual(toks[0].droppedAttrs.map(a => [a.nameRaw, a.value]), [['ONERROR', '2'], ['onerror', '3']]);
      assertEqual(html.parse(src).children[0].attrs.onerror, '1');
      // Source text is still reproduced exactly…
      assertEqual(html.serializeTokens(toks), src);
      // …and once a consumer removes the live attribute, the dropped
      // duplicates do not come back to life.
      toks[0].attrs = toks[0].attrs.filter(a => a.name !== 'onerror');
      assertEqual(html.serializeTokens(toks), '<img src=x alt=a>');
      // Many attributes (the duplicate check is not quadratic).
      const many = html.tokenize('<a ' + Array.from({ length: 300 }, (_, i) => 'k' + (i % 100) + '=' + i).join(' ') + '>')[0];
      assertEqual(many.attrs.length, 100);
      assertEqual(many.attrs[99].value, '99');
      assertEqual(many.droppedAttrs.length, 200);
    },
  },
  {
    name: 'X6: analyze() runs the first duplicate handler only',
    fn: async () => {
      assertEqual(await flowCount({ 'index.html': `<img src=x onerror="1" onerror="${PAYLOAD}">` }), 0);
      assertEqual(await flowCount({ 'index.html': `<img src=x onerror="${PAYLOAD}" onerror="1">` }), 1);
    },
  },

  // ===========================================================================
  // X7 — HTML or JavaScript?
  // ===========================================================================
  {
    name: 'X7: sniffHtml — a program cannot start with markup',
    fn: () => {
      for (const src of ['<p>x', '<a href=x>', '<svg onload=x>', '<meta charset=utf-8>', '<h1>t</h1>', '<span>',
        '<main>', '<x-app>', '<!DOCTYPE html>', '<!doctype html>', '</div>', '<?xml version="1.0"?>',
        '  \n\t<p>', '\uFEFF<html>', '<!-- c --><p>', '<!-- a -->\n<!-- b --!>\r\n <div>', '<!--><p>',
        '<!-- c --> <!DOCTYPE html>', '<![CDATA[x]]>']) {
        assert(html.sniffHtml(src), JSON.stringify(src));
      }
      for (const src of ['var a = 1;', 'a < b', '', '  ', 'x<p>', '// <p>', '/* <p> */', '"<p>"', '< p',
        '<', '<1', '<<', '<=',
        // `<!--` starts a single-line comment in a classic script: text
        // that is only comments, or comments followed by code, is a script.
        '<!-- hide\nalert(1)\n//-->', '<!-- c -->', '<!-- c -->\nalert(1)', '<!-- never closed <p>',
        '<!-- a --> x <p>']) {
        assert(!html.sniffHtml(src), JSON.stringify(src));
      }
    },
  },
  {
    name: 'X7: analyze(string) treats markup as HTML and honours options.inputType',
    fn: async () => {
      const markup = [
        `<p onclick="${PAYLOAD}">x</p>`,
        `<a href="javascript:${PAYLOAD}">x</a>`,
        `<svg onload="${PAYLOAD}"></svg>`,
        `<!-- comment -->\n<h1 onclick="${PAYLOAD}">t</h1>`,
        `  <span onmouseover="${PAYLOAD}">x</span>`,
        `<main><script>${PAYLOAD}</script></main>`,
        `<meta charset="utf-8"><script>${PAYLOAD}</script>`,
      ];
      for (const src of markup) {
        const trace = await analyze(src);
        assert('<input>.html' in trace.files, src);
        assertEqual(query.taintFlows(trace).length, 1, src);
      }
      // A script wrapped in HTML-like comments is a script.
      const wrapped = await analyze(`<!-- hide from old browsers\n${PAYLOAD};\n//-->`);
      assert('<input>.js' in wrapped.files);
      assertEqual(query.taintFlows(wrapped).length, 1);
      assert('<input>.js' in (await analyze(PAYLOAD + ';')).files);
      // The caller can decide.
      const text = `hello <img src=x onerror="${PAYLOAD}">`;
      assert('<input>.js' in (await analyze(text)).files);
      const asHtml = await analyze(text, { inputType: 'html' });
      assert('<input>.html' in asHtml.files);
      assertEqual(query.taintFlows(asHtml).length, 1);
      const asJs = await analyze(`<p onclick="${PAYLOAD}">`, { inputType: 'js' });
      assert('<input>.js' in asJs.files);
      assertEqual(query.taintFlows(asJs).length, 0);
    },
  },

  // ===========================================================================
  // X8 — javascript: URLs as the URL parser sees them
  // ===========================================================================
  {
    name: 'X8: urlScheme / isJavascriptUrl / javascriptUrlBody implement the URL parser\'s preprocessing',
    fn: () => {
      for (const v of ['javascript:x', 'JaVaScRiPt:x', 'java\tscript:x', 'java\nscr\ript:x', 'j\ta\nv\ra\tscript\t:x',
        ' javascript:x', '\u0000\u0001 \t\njavascript:x', '\u001Fjavascript:x', 'javascript\n:x']) {
        assertEqual(html.urlScheme(v), 'javascript', JSON.stringify(v));
        assert(html.isJavascriptUrl(v), JSON.stringify(v));
        assertEqual(html.javascriptUrlBody(v), 'x', JSON.stringify(v));
      }
      // Agreement with the platform's URL parser.
      for (const v of ['java\tscript:x', ' \njavascript:x', 'java script:x', 'javascript :x', 'java\u000Bscript:x',
        'java\u00A0script:x', '\u00A0javascript:x', 'x-javascript:y', '/javascript:x', 'http://a/', 'data:text/html,x']) {
        const expected = URL.canParse(v) ? new URL(v).protocol.slice(0, -1) : null;
        assertEqual(html.urlScheme(v), expected, JSON.stringify(v));
      }
      for (const v of ['', 'x', 'java script:x', 'javascript', '#javascript:x', '?javascript:x', './javascript:x',
        'java&Tab;script:x', '1javascript:x', null, undefined]) {
        assert(!html.isJavascriptUrl(v), JSON.stringify(v));
        assertEqual(html.javascriptUrlBody(v), null);
      }
      assertEqual(html.urlScheme('HTTPS://x'), 'https');
      assertEqual(html.urlScheme('a+b-c.d:x'), 'a+b-c.d');
      // The body is what the browser evaluates: tabs and newlines are
      // gone, percent-escapes are decoded (as UTF-8).
      assertEqual(html.javascriptUrlBody('javascript:al\tert%281%29'), 'alert(1)');
      assertEqual(html.javascriptUrlBody('javascript:x=%22%C3%A9%F0%9F%98%80\u00E9%22'), 'x="\u00E9\u{1F600}\u00E9"');
      assertEqual(html.javascriptUrlBody('javascript:%zz%4'), '%zz%4');
      assertEqual(html.javascriptUrlBody('javascript:a%0Ab '), 'a\nb');
    },
  },
  {
    name: 'X8: analyze() finds javascript: URLs however the scheme is spelled',
    fn: async () => {
      const live = [
        `<a href="java&#9;script:${PAYLOAD}">x</a>`,
        `<a href="java\tscr\nipt:${PAYLOAD}">x</a>`,
        `<a href="&#1; \njavascript:${PAYLOAD}">x</a>`,
        `<a href="JAVASCRIPT&NewLine;:${PAYLOAD}">x</a>`,
        '<a href="javascript:document.body.innerHTML%3Dlocation.hash">x</a>',
        `<iframe srcdoc="&lt;a href=&quot;java&amp;Tab;script:${PAYLOAD}&quot;&gt;x&lt;/a&gt;"></iframe>`,
      ];
      for (const src of live) {
        assertEqual(await flowCount({ 'index.html': src }), 1, src);
      }
      assertEqual(await flowCount({ 'index.html': `<a href="java script:${PAYLOAD}">x</a>` }), 0);
      const trace = await analyze({ 'index.html': '<a href="java\tscript:void(0)">x</a>' });
      assert(trace.htmlResources.hasJavascriptUrl);
    },
  },

  // ===========================================================================
  // X9 — what analyze() extracts from an HTML document
  // ===========================================================================
  {
    name: 'X9: scripts — SVG and MathML, script types, language, CDATA bodies',
    fn: async () => {
      const cases = [
        // An SVG script runs; its body is ordinary text and CDATA.
        [`<svg><script>${PAYLOAD}</script></svg>`, 1],
        [`<svg><script><![CDATA[${PAYLOAD}]]></script></svg>`, 1],
        [`<svg><script>document.body.innerHTML&#x3D;location.hash</script></svg>`, 1],
        // `src` means nothing on an SVG script: the body still runs.
        [`<svg><script src="x.js">${PAYLOAD}</script></svg>`, 1],
        // A MathML <script> is just an unknown element.
        [`<math><script>${PAYLOAD}</script></math>`, 0],
        // An HTML script with src ignores its body.
        [`<script src="missing.js">${PAYLOAD}</script>`, 0],
        // Script type / language.
        [`<script type="text/x-javascript">${PAYLOAD}</script>`, 1],
        [`<script type="application/x-ecmascript">${PAYLOAD}</script>`, 1],
        [`<script type="">${PAYLOAD}</script>`, 1],
        [`<script type=" TEXT/JavaScript ">${PAYLOAD}</script>`, 1],
        [`<script language="JavaScript1.2">${PAYLOAD}</script>`, 1],
        [`<script language="vbscript">${PAYLOAD}</script>`, 0],
        [`<script type="text/plain">${PAYLOAD}</script>`, 0],
        [`<script type="application/json">${PAYLOAD}</script>`, 0],
        [`<script type="text/template"><img src=x onerror="${PAYLOAD}"></script>`, 0],
      ];
      for (const [src, expected] of cases) {
        assertEqual(await flowCount({ 'index.html': src }), expected, src);
      }
      // An external SVG script is named by href / xlink:href.
      const trace = await analyze({
        'index.html': '<svg><script href="a.js"></script><script xlink:href="b.js"></script></svg>',
        'a.js': PAYLOAD + ';', 'b.js': 'var ok = 1;',
      });
      assertDeepEqual(trace.htmlResources.scripts.map(s => [s.url, s.resolvedPath]), [['a.js', 'a.js'], ['b.js', 'b.js']]);
      assertEqual(query.taintFlows(trace).length, 1);
    },
  },
  {
    name: 'X9: javascript: URLs run only where a browser navigates to them',
    fn: async () => {
      const cases = [
        [`<a href="javascript:${PAYLOAD}">x</a>`, 1],
        [`<map><area href="javascript:${PAYLOAD}"></map>`, 1],
        [`<form action="javascript:${PAYLOAD}"><button formaction="javascript:${PAYLOAD}"><input type=submit formaction="javascript:${PAYLOAD}">`, 3],
        [`<iframe src="javascript:${PAYLOAD}"></iframe>`, 1],
        [`<embed src="javascript:${PAYLOAD}">`, 1],
        [`<object data="javascript:${PAYLOAD}"></object>`, 1],
        [`<svg><a xlink:href="javascript:${PAYLOAD}"><text>x</text></a></svg>`, 1],
        [`<svg><a href="javascript:${PAYLOAD}"><text>x</text></a></svg>`, 1],
        [`<svg><a><animate attributeName="href" values="#;javascript:${PAYLOAD}"/></a></svg>`, 1],
        [`<math href="javascript:${PAYLOAD}">x</math>`, 1],
        // Not navigations: these URLs are fetched (or ignored), never run.
        [`<img src="javascript:${PAYLOAD}">`, 0],
        [`<link rel=stylesheet href="javascript:${PAYLOAD}">`, 0],
        [`<base href="javascript:${PAYLOAD}">`, 0],
        [`<video src="javascript:${PAYLOAD}"></video>`, 0],
        [`<div href="javascript:${PAYLOAD}" data="javascript:${PAYLOAD}"></div>`, 0],
        [`<svg><image href="javascript:${PAYLOAD}"/><animate attributeName="x" to="javascript:${PAYLOAD}"/></svg>`, 0],
        [`<meta http-equiv="refresh" content="0;url=javascript:${PAYLOAD}">`, 0],
      ];
      for (const [src, expected] of cases) {
        assertEqual(await flowCount({ 'index.html': src }), expected, src);
      }
    },
  },
  {
    name: 'X9: handlers on merged <body> tags, in <select>, in framesets, in shadow roots and in nested srcdoc',
    fn: async () => {
      const esc = (s) => s.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');
      let nested = `<img src=x onerror="${PAYLOAD}" />`;
      for (let depth = 0; depth < 6; depth++) nested = '<iframe srcdoc="' + esc(nested) + '"></iframe>';
      const cases = [
        [`<body onload="1"><body onload="${PAYLOAD}">`, 0],
        [`<body><p>x<body onload="${PAYLOAD}">`, 1],
        [`<svg onload="${PAYLOAD}"><circle onclick="${PAYLOAD}"/></svg><math onclick="${PAYLOAD}"></math>`, 3],
        [`<select><img src=x onerror="${PAYLOAD}"></select>`, 1],
        [`<frameset><img src=x onerror="${PAYLOAD}"></frameset>`, 0],
        [`<frameset onload="${PAYLOAD}"><frame src=a></frameset>`, 1],
        [`<div><template shadowrootmode="open"><img src=x onerror="${PAYLOAD}"></template></div>`, 1],
        [`<table><tr><td>x</td></tr><img src=x onerror="${PAYLOAD}"></table>`, 1],
        // srcdoc: self-closing tags count, and nesting depth is not capped.
        [`<iframe srcdoc="&lt;img src=x onerror=&quot;${PAYLOAD}&quot; /&gt;"></iframe>`, 1],
        [nested, 1],
        [`<iframe srcdoc="&lt;template&gt;&lt;img src=x onerror=&quot;${PAYLOAD}&quot;&gt;&lt;/template&gt;"></iframe>`, 0],
        [`<iframe srcdoc="&lt;svg&gt;&lt;script&gt;&lt;![CDATA[${PAYLOAD}]]&gt;&lt;/script&gt;"></iframe>`, 1],
      ];
      for (const [src, expected] of cases) {
        assertEqual(await flowCount({ 'index.html': src }), expected, src);
      }
      const trace = await analyze({ 'index.html': nested });
      assert(trace.htmlResources.hasInlineHandler && trace.htmlResources.hasSrcdoc);
    },
  },
  {
    name: 'X9: <base href> decides which file a relative script URL names',
    fn: async () => {
      const resolved = async (page) => {
        const trace = await analyze({
          'pages/index.html': page,
          'pages/app.js': 'var local = 1;',
          'assets/app.js': 'var shared = 2;',
        });
        return trace.htmlResources.scripts.map(s => s.resolvedPath).join(',');
      };
      assertEqual(await resolved('<script src="app.js"></script>'), 'pages/app.js');
      assertEqual(await resolved('<base href="/assets/"><script src="app.js"></script>'), 'assets/app.js');
      assertEqual(await resolved('<base href="../assets/x.html"><script src="app.js"></script>'), 'assets/app.js');
      assertEqual(await resolved('<base target=_blank><base href="./"><script src="app.js"></script>'), 'pages/app.js');
      // Only the first <base href> counts, and only for what follows it.
      assertEqual(await resolved('<script src="app.js"></script><base href="/assets/"><base href="/pages/"><script src="app.js"></script>'),
        'pages/app.js,assets/app.js');
      // A base on another origin: no project file is meant, and the
      // script that was not analysed is reported.
      const remote = await analyze({
        'pages/index.html': '<base href="https://cdn.example/lib/"><script src="app.js"></script>',
        'pages/app.js': 'var local = 1;',
      });
      assertEqual(remote.htmlResources.scripts[0].resolvedPath, null);
      assert(remote.assumptions.some(a => /app\.js/.test(JSON.stringify(a))),
        'the unanalysed external script is reported as an assumption');
    },
  },
];

module.exports = { tests };
