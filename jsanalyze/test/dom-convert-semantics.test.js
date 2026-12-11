// dom-convert-semantics.test.js — the rewritten program must behave like
// the original.
//
// Each test converts a small program and checks two things:
//
//   * the structure of the generated code (what was emitted, and which
//     diagnostics describe it);
//   * where the property is about run-time behaviour (evaluation order,
//     single evaluation, the resulting tree), the original and the
//     converted program are both executed in Node's `vm` against the tiny
//     DOM below, and their results are compared.
//
// The DOM is hand-written and deliberately small: elements, text, comments,
// fragments, the mutation methods the converter emits, an `innerHTML`
// family implemented with the library's own HTML parser (so the ORIGINAL
// program can run), listeners, and a recorder (`log`).

'use strict';

const vm = require('vm');
const dc = require('../consumers/dom-convert.js');
const { analyze, html, parse } = require('../src/index.js');
const TDB = require('../src/default-typedb.js');
const { assert, assertEqual } = require('./run.js');

// --- A tiny DOM -------------------------------------------------------------

const HTML_NS = 'http://www.w3.org/1999/xhtml';
const SVG_NS = 'http://www.w3.org/2000/svg';
const VOID = new Set(['br', 'hr', 'img', 'input', 'meta', 'link', 'col']);

function makeDom(pageHtml) {
  const mutations = [];
  const byId = (root, id) => {
    const stack = [root];
    while (stack.length) {
      const n = stack.pop();
      if (n.nodeType === 1 && n.getAttribute('id') === id) return n;
      for (let i = n.childNodes.length - 1; i >= 0; i--) stack.push(n.childNodes[i]);
    }
    return null;
  };

  class Node {
    constructor(type) { this.nodeType = type; this.parentNode = null; this.childNodes = []; }
    get firstChild() { return this.childNodes[0] || null; }
    get lastChild() { return this.childNodes[this.childNodes.length - 1] || null; }
    get nextSibling() {
      if (!this.parentNode) return null;
      const s = this.parentNode.childNodes;
      return s[s.indexOf(this) + 1] || null;
    }
    get previousSibling() {
      if (!this.parentNode) return null;
      const s = this.parentNode.childNodes;
      return s[s.indexOf(this) - 1] || null;
    }
    get children() { return this.childNodes.filter(c => c.nodeType === 1); }
    get ownerDocument() { return document; }
    get textContent() {
      if (this.nodeType === 3 || this.nodeType === 8) return this.data;
      return this.childNodes.map(c => (c.nodeType === 8 ? '' : c.textContent)).join('');
    }
    set textContent(v) { this.replaceChildren(new Text(String(v))); }
    _detach() {
      if (this.parentNode) {
        const s = this.parentNode.childNodes;
        s.splice(s.indexOf(this), 1);
        this.parentNode = null;
      }
    }
    _attached() {
      for (let n = this; n; n = n.parentNode) if (n === document) return true;
      return false;
    }
    _insert(node, ref) {
      const list = node.nodeType === 11 ? node.childNodes.slice() : [node];
      for (const n of list) {
        n._detach();
        const at = ref ? this.childNodes.indexOf(ref) : this.childNodes.length;
        this.childNodes.splice(at, 0, n);
        n.parentNode = this;
      }
      if (this._attached()) mutations.push('insert');
      return node;
    }
    appendChild(node) { return this._insert(node, null); }
    insertBefore(node, ref) { return this._insert(node, ref || null); }
    removeChild(node) { node._detach(); if (this._attached()) mutations.push('remove'); return node; }
    replaceChild(node, old) {
      const ref = old.nextSibling;
      old._detach();
      this._insert(node, ref);
      return old;
    }
    replaceChildren(...nodes) {
      for (const c of this.childNodes.slice()) c._detach();
      for (const n of nodes) {
        const list = n.nodeType === 11 ? n.childNodes.slice() : [n];
        for (const x of list) { x._detach(); this.childNodes.push(x); x.parentNode = this; }
      }
      if (this._attached()) mutations.push('replace');
    }
    remove() { if (this.parentNode) this.parentNode.removeChild(this); }
    normalize() {
      for (let i = 0; i < this.childNodes.length; i++) {
        const c = this.childNodes[i];
        if (c.nodeType === 3) {
          while (this.childNodes[i + 1] && this.childNodes[i + 1].nodeType === 3) {
            c.data += this.childNodes[i + 1].data;
            this.childNodes[i + 1]._detach();
          }
          if (c.data === '') { c._detach(); i--; }
        } else {
          c.normalize();
        }
      }
    }
    getRootNode() { let n = this; while (n.parentNode) n = n.parentNode; return n; }
  }
  class Text extends Node { constructor(d) { super(3); this.data = String(d); } }
  class Comment extends Node { constructor(d) { super(8); this.data = String(d); } }
  class Fragment extends Node { constructor() { super(11); } }
  class Element extends Node {
    constructor(tag, ns) {
      super(1);
      this.localName = tag;
      this.tagName = ns === HTML_NS ? tag.toUpperCase() : tag;
      this.namespaceURI = ns;
      this.attributes = [];
      this._listeners = [];
      const self = this;
      this.style = {
        _decls: [],
        setProperty(p, v, prio) { this._decls.push(p + ':' + v + (prio ? '!' + prio : '')); },
        set cssText(v) { this._decls = v ? [String(v)] : []; self.setAttribute('style', String(v)); },
        get cssText() { return this._decls.join(';'); },
      };
      if (tag === 'template' && ns === HTML_NS) this.content = new Fragment();
    }
    getAttribute(name) {
      const a = this.attributes.find(x => x.name === name);
      return a ? a.value : null;
    }
    setAttribute(name, value) {
      if (!/^[A-Za-z_:][A-Za-z0-9_.:\-]*$/.test(name)) throw new Error('InvalidCharacterError');
      const a = this.attributes.find(x => x.name === name);
      if (a) a.value = String(value); else this.attributes.push({ name, value: String(value) });
    }
    setAttributeNS(ns, name, value) { this.setAttribute(name, value); }
    removeAttributeNode(a) { this.attributes.splice(this.attributes.indexOf(a), 1); }
    get id() { return this.getAttribute('id') || ''; }
    get href() { return this.getAttribute('href') || ''; }
    set href(v) { this.setAttribute('href', v); }
    get value() { return this._value !== undefined ? this._value : (this.getAttribute('value') || ''); }
    set value(v) { this._value = String(v); }
    get form() {
      for (let n = this.parentNode; n; n = n.parentNode) if (n.localName === 'form') return n;
      return null;
    }
    addEventListener(type, fn) { this._listeners.push({ type, fn }); }
    dispatchEvent(ev) {
      ev.target = ev.target || this;
      for (const l of this._listeners.slice()) if (l.type === ev.type) l.fn.call(this, ev);
      return !ev.defaultPrevented;
    }
    click() { return this.dispatchEvent(makeEvent('click')); }
    // The original program's sinks: parse with the library parser.
    set innerHTML(v) {
      const target = this.content || this;
      target.replaceChildren(parseFragment(v === null ? '' : String(v), this));
    }
    get innerHTML() { return this.childNodes.map(serialize).join(''); }
    set outerHTML(v) { this.parentNode.replaceChild(parseFragment(String(v), this.parentNode), this); }
    insertAdjacentHTML(pos, v) {
      const p = String(pos).toLowerCase();
      const ctx = (p === 'beforebegin' || p === 'afterend') ? this.parentNode : this;
      const f = parseFragment(String(v), ctx);
      if (p === 'beforeend') this.appendChild(f);
      else if (p === 'afterbegin') this.insertBefore(f, this.firstChild);
      else if (p === 'beforebegin') this.parentNode.insertBefore(f, this);
      else this.parentNode.insertBefore(f, this.nextSibling);
    }
  }

  function build(htmlNode, parent, ns) {
    for (const c of htmlNode.children || []) {
      if (c.type === 'text') { if (c.value !== '') parent.appendChild(new Text(c.value)); continue; }
      if (c.type === 'comment') { parent.appendChild(new Comment(c.value)); continue; }
      if (c.type !== 'element') continue;
      const elNs = c.tag === 'svg' ? SVG_NS : ns;
      const el = new Element(c.tag, elNs);
      for (const a of c.attrList || []) if (el.getAttribute(a.name) === null) el.setAttribute(a.name, a.value);
      parent.appendChild(el);
      build(c, el.content || el, elNs);
    }
  }
  function parseFragment(str, ctx) {
    const f = new Fragment();
    build(html.parse(str), f, ctx && ctx.namespaceURI === SVG_NS ? SVG_NS : HTML_NS);
    f.normalize();
    return f;
  }
  function makeEvent(type) {
    return {
      type, defaultPrevented: false, returnValue: '',
      preventDefault() { this.defaultPrevented = true; },
    };
  }

  const document = new Node(9);
  Object.assign(document, {
    createElement: (t) => new Element(String(t).toLowerCase(), HTML_NS),
    createElementNS: (ns, t) => new Element(String(t), ns),
    createTextNode: (d) => new Text(d),
    createComment: (d) => new Comment(d),
    createDocumentFragment: () => new Fragment(),
    getElementById: (id) => byId(document, id),
    createRange: () => {
      let ctx = null;
      return {
        selectNodeContents(n) { ctx = n; },
        createContextualFragment: (s) => parseFragment(String(s), ctx),
      };
    },
    readyState: 'loading',
    currentScript: null,
    title: '',
  });
  const htmlEl = new Element('html', HTML_NS);
  document.appendChild(htmlEl);
  const body = new Element('body', HTML_NS);
  htmlEl.appendChild(body);
  build(html.parse(pageHtml || ''), body, HTML_NS);
  document.body = body;
  document.documentElement = htmlEl;
  mutations.length = 0;
  return { document, mutations, makeEvent, Element, Node };
}

function serialize(n) {
  if (n.nodeType === 3) return n.data.replace(/&/g, '&amp;').replace(/</g, '&lt;');
  if (n.nodeType === 8) return '<!--' + n.data + '-->';
  if (n.nodeType === 11) return n.childNodes.map(serialize).join('');
  const ns = n.namespaceURI === HTML_NS ? '' : 'svg:';
  const attrs = n.attributes.filter(a => !/^on/.test(a.name) && a.name !== 'style')
    .map(a => ' ' + a.name + '="' + a.value + '"').join('');
  const kids = (n.content || n).childNodes.map(serialize).join('');
  return '<' + ns + n.localName + attrs + '>' + (VOID.has(n.localName) ? '' : kids + '</' + n.localName + '>');
}

const PAGE = '<div id="out">orig</div><div id="o2">orig2</div><ul id="list"><li>old</li></ul>' +
  '<table><tbody id="tb"></tbody></table><form id="frm"><input id="inp" name="q" value=" pad "></form>';

// Run a program against a fresh DOM; returns what can be observed.
function run(code, opts) {
  opts = opts || {};
  const dom = makeDom(opts.page || PAGE);
  const log = [];
  const warnings = [];
  const sandbox = {
    document: dom.document,
    location: { href: 'https://example.test/app', protocol: 'https:', hash: opts.hash || '', search: '' },
    console: { warn: (...a) => warnings.push(a.join(' ')), log() {} },
    URL,
    log: (x) => { log.push(String(x)); return x; },
    Node: dom.Node,
    result: undefined,
  };
  sandbox.window = sandbox;
  sandbox.globalThis = sandbox;
  Object.assign(sandbox, opts.globals || {});
  vm.createContext(sandbox);
  let error = null;
  try {
    vm.runInContext(code, sandbox, { timeout: 2000 });
    if (opts.after) vm.runInContext(opts.after, sandbox, { timeout: 2000 });
  } catch (e) {
    error = e && e.name ? e.name : String(e);
  }
  return {
    dom: serialize(dom.document.body),
    log: log.join(','),
    error,
    mutations: dom.mutations.slice(),
    warnings,
    sandbox,
    makeEvent: dom.makeEvent,
  };
}

async function convert(src, options) {
  const trace = await analyze({ 'app.js': src }, { typeDB: TDB, includeUncalledFunctions: true });
  const res = dc.convertJsFileDetailed(src, trace, 'app.js', options || {});
  parse(res.code, 'out.js');          // the output must always be valid JS
  return res;
}

// Convert, run both programs, and require identical observations.
async function same(src, opts) {
  const res = await convert(src, opts && opts.convert);
  const a = run(src, opts);
  const b = run(res.code, opts);
  assertEqual(b.error, a.error, 'same error\n' + res.code);
  assertEqual(b.dom, a.dom, 'same DOM\n' + res.code);
  assertEqual(b.log, a.log, 'same side-effect log\n' + res.code);
  if (!opts || !opts.ignoreResult) assertEqual(String(b.sandbox.result), String(a.sandbox.result), 'same result value\n' + res.code);
  return { res, orig: a, conv: b, code: res.code, diags: res.diagnostics };
}

const kinds = (diags) => diags.map(d => d.kind + ':' + d.code);
const has = (diags, kind, code) => diags.some(d => d.kind === kind && (!code || d.code === code));
// The converted statements without the injected one-line runtime helpers.
const body = (code) => code.split('\n').filter(l => !/^function __(?:jsa|safe)\w*\(/.test(l)).join('\n');

const tests = [
  // ---------------------------------------------------------------- D1
  {
    name: 'D1: the right-hand side is evaluated before the receiver is touched',
    fn: async () => {
      const r = await same('var el = document.getElementById("out"); el.innerHTML = "<p>" + el.textContent + "</p>";');
      assertEqual(r.conv.dom.indexOf('<p>orig</p>') >= 0, true, 'old content was read: ' + r.conv.dom);
      const code = body(r.code);
      assert(/createDocumentFragment\(\)/.test(code), 'built in a detached fragment: ' + code);
      assert(!/replaceChildren\(\)/.test(code), 'never cleared before building: ' + code);
      assert(code.indexOf('el.textContent') < code.indexOf('replaceChildren('), 'read precedes the only mutation');
      await same('var el = document.getElementById("list"); el.innerHTML = "<li>" + el.children.length + "</li><li>" + el.firstChild.textContent + "</li>";');
      await same('function cur() { return document.getElementById("out").textContent; } ' +
        'document.getElementById("out").innerHTML = "<b>" + cur() + "</b><i>" + cur() + "</i>";');
    },
  },
  {
    name: 'D1: the new content is swapped in with a single mutation',
    fn: async () => {
      const r = await same('document.getElementById("out").innerHTML = "<p>a</p><p>b</p>text";');
      assertEqual(r.conv.mutations.join(','), 'replace', 'one mutation of the live tree');
      const r2 = await same('document.getElementById("list").insertAdjacentHTML("beforeend", "<li>x</li><li>y</li>");');
      assertEqual(r2.conv.mutations.join(','), 'insert', 'one insertion of the live tree');
    },
  },
  {
    name: 'D1: an interpolation that throws leaves the document unchanged',
    fn: async () => {
      const r = await same('function boom() { throw new Error("x"); } try { ' +
        'document.getElementById("out").innerHTML = "<p>a</p>" + boom() + "<p>b</p>"; } catch (e) { log("caught"); }');
      assertEqual(r.conv.mutations.length, 0, 'no mutation happened');
      assert(r.conv.dom.indexOf('<div id="out">orig</div>') >= 0, 'content intact');
    },
  },
  {
    name: 'D1: a loop accumulator that reads the receiver sees the old content',
    fn: async () => {
      const r = await same('var el = document.getElementById("list"); var h = ""; ' +
        'for (var i = 0; i < 2; i++) { h += "<li>" + el.children.length + "</li>"; } el.innerHTML = h;');
      assert(r.conv.dom.indexOf('<li>1</li><li>1</li>') >= 0, r.conv.dom);
      assert(/for \(var i = 0; i < 2; i\+\+\)/.test(r.code), 'loop kept: ' + r.code);
    },
  },

  // ---------------------------------------------------------------- D2
  {
    name: 'D2: a side-effecting receiver is evaluated exactly once',
    fn: async () => {
      const src = 'var ids = ["out", "o2"], n = 0; function next() { return document.getElementById(ids[n++]); } ' +
        'next().innerHTML = "<p>a</p><p>b</p>"; result = n;';
      const r = await same(src);
      assertEqual(r.conv.sandbox.result, 1, 'receiver evaluated once');
      assertEqual((body(r.code).match(/next\(\)/g) || []).length, 2, 'one definition + one call: ' + r.code);
      for (const sink of ['next().outerHTML = "<p id=n>a</p>";',
        'next().insertAdjacentHTML("afterend", "<p>a</p>");',
        'next().insertAdjacentHTML("afterbegin", "<p>a</p>");',
        'next().insertAdjacentHTML("beforebegin", "<p>a</p>");',
        'next().innerHTML += "<p>a</p>";']) {
        const rr = await same('var ids = ["out", "o2"], n = 0; function next() { return document.getElementById(ids[n++]); } ' +
          sink + ' result = n;');
        assertEqual(rr.conv.sandbox.result, 1, 'receiver evaluated once in: ' + sink);
      }
    },
  },
  {
    name: 'D2: the receiver is evaluated before the right-hand side',
    fn: async () => {
      const r = await same('function recv() { log("recv"); return document.getElementById("out"); } ' +
        'function val() { log("val"); return 7; } recv().innerHTML = "<p>" + val() + "</p>";');
      assertEqual(r.conv.log, 'recv,val');
      // A receiver variable reassigned while the value is computed: the old
      // element is still the one written to.
      await same('var el = document.getElementById("out"); function sw() { el = document.getElementById("o2"); return 1; } ' +
        'el.innerHTML = "<p>" + sw() + "</p>";');
    },
  },
  {
    name: 'D2: a plain receiver with a side-effect-free value is not copied needlessly',
    fn: async () => {
      const r = await convert('var el = document.getElementById("out"); el.innerHTML = "<p>static</p>";');
      assert(/el\.replaceChildren\(__f\)/.test(r.code), r.code);
      assert(!/__r\b/.test(r.code), 'no receiver temporary: ' + r.code);
      const q = await convert('document.getElementById("out").innerHTML = "<p>static</p>";');
      assertEqual((q.code.match(/getElementById/g) || []).length, 1, 'queried once: ' + q.code);
    },
  },

  // ---------------------------------------------------------------- D3
  {
    name: 'D3: a ternary with markup branches builds the chosen branch',
    fn: async () => {
      for (const ok of ['true', 'false']) {
        const r = await same('var ok = document.title === "" ? ' + ok + ' : null; ' +
          'document.getElementById("out").innerHTML = "<div>" + (ok ? "<b>yes</b>" : "<i>no</i>") + "</div>";');
        assert(/if \(ok\) \{/.test(r.code) && /\} else \{/.test(r.code), 'conditional construction: ' + r.code);
        assert(/createElement\("b"\)/.test(r.code) && /createElement\("i"\)/.test(r.code), r.code);
        assert(!/createTextNode\(ok \?/.test(r.code), 'branches are not text: ' + r.code);
        assert(!has(r.diags, 'sanitized-fallback'), 'fully static structure: ' + kinds(r.diags));
      }
    },
  },
  {
    name: 'D3: && / || / ?? pieces keep both the markup branch and the value branch',
    fn: async () => {
      await same('function f(v) { return v; } document.getElementById("out").innerHTML = ' +
        '"<p>" + (f(1) && "<b>shown</b>") + (f(0) && "<i>hidden</i>") + "</p>";');
      await same('function f(v) { return v; } document.getElementById("out").innerHTML = ' +
        '"<p>" + (f("") || "<i>none</i>") + "|" + (f("set") || "<i>none</i>") + "</p>";');
      await same('function f(v) { return v; } document.getElementById("out").innerHTML = ' +
        '"<p>" + (f(null) ?? "<i>dflt</i>") + "|" + (f(0) ?? "x") + "</p>";');
    },
  },
  {
    name: 'D3: a helper returning an HTML template gets a fragment-building twin',
    fn: async () => {
      const r = await same('function badge(t) { return "<span class=\\"badge\\">" + t + "</span>"; } ' +
        'document.getElementById("out").innerHTML = "<p>" + badge("new") + badge("<b>hot</b>") + "</p>";');
      assert(/function __frag_badge\(t\) \{/.test(r.code), 'twin declared: ' + r.code);
      assert(/appendChild\(__frag_badge\("new"\)\)/.test(r.code), 'twin called: ' + r.code);
      assert(/function badge\(t\) \{ return "<span/.test(r.code), 'original helper kept: ' + r.code);
      assert(has(r.diags, 'converted', 'html-helper'), kinds(r.diags));
      assert(r.conv.dom.indexOf('<span class="badge"><b>hot</b></span>') >= 0, 'markup argument stays markup: ' + r.conv.dom);
    },
  },
  {
    name: 'D3: array.map(helper).join("") appends one fragment per item',
    fn: async () => {
      const r = await same('function row(x) { return "<li>" + x + "</li>"; } function render(items) { ' +
        'document.getElementById("list").innerHTML = "<ul>" + items.map(row).join("") + "</ul>"; } ' +
        'render(["a", "<b>b</b>", "c &amp; d"]);');
      assert(/items\.forEach\(\(\.\.\.__a0\) => \{ __n0\.appendChild\(__frag_row\(\.\.\.__a0\)\); \}\);/.test(r.code), r.code);
      assert(r.conv.dom.indexOf('<ul><li>a</li><li><b>b</b></li><li>c &amp; d</li></ul>') >= 0, r.conv.dom);
      // Inline callbacks, block bodies with several returns, index argument.
      await same('var xs = [1, 2, 3]; document.getElementById("list").innerHTML = xs.map(function (x, i) { ' +
        'if (x === 2) return ""; var y = x * 10; return "<li data-i=\\"" + i + "\\">" + y + "</li>"; }).join("");');
      await same('var n = 3; document.getElementById("out").innerHTML = `<ul>${[1, 2, 3].map(i => `<li>${i * n}</li>`).join("")}</ul>`;');
    },
  },
  {
    name: 'D3: helpers returning conditionally, nested helpers and recursion',
    fn: async () => {
      await same('function item(x) { if (!x) return ""; if (x > 1) { return "<b>" + x + "</b>"; } return "<i>" + x + "</i>"; } ' +
        'document.getElementById("out").innerHTML = item(0) + item(1) + item(2);');
      const r = await same('function cell(v) { return "<td>" + v + "</td>"; } ' +
        'function row(r) { return "<tr>" + r.map(cell).join("") + "</tr>"; } ' +
        'var tb = document.createElement("tbody"); tb.innerHTML = [[1, 2], [3, 4]].map(row).join(""); ' +
        'document.getElementById("tb").appendChild(tb.firstChild);');
      assert(/__frag_row/.test(r.code) && /__frag_cell/.test(r.code), r.code);
      await same('function node(n) { return "<li>" + n.name + (n.kids.length ? "<ul>" + n.kids.map(node).join("") + "</ul>" : "") + "</li>"; } ' +
        'document.getElementById("list").innerHTML = node({ name: "r", kids: [{ name: "a", kids: [] }, { name: "b", kids: [{ name: "c", kids: [] }] }] });');
      // The helper's side effects happen once per call, as before.
      const s = await same('var n = 0; function cnt() { n++; log("c" + n); return "<b>" + n + "</b>"; } ' +
        'document.getElementById("out").innerHTML = cnt() + cnt(); result = n;');
      assertEqual(s.conv.sandbox.result, 2);
    },
  },
  {
    name: 'D3: a constant that contains markup is part of the static template',
    fn: async () => {
      const r = await same('var n = "A<b>bold</b>&amp;"; document.getElementById("out").innerHTML = "<p>Hello " + n + "</p>";');
      assert(/createElement\("b"\)/.test(r.code), 'constant markup became elements: ' + r.code);
      assert(!/createTextNode\(n\)/.test(r.code), r.code);
      assert(r.conv.dom.indexOf('<p>Hello A<b>bold</b>&amp;</p>') >= 0, r.conv.dom);
    },
  },
  {
    name: 'D3: pieces proven to be plain text become text nodes without a fallback',
    fn: async () => {
      const r = await same('var k = 0; function f() { return ++k; } var items = ["x", "y"]; ' +
        'document.getElementById("out").innerHTML = "<i>" + (k * 2) + "</i><b>" + items[0] + "</b><u>" + items.length + "</u>";');
      assert(!has(r.diags, 'sanitized-fallback') && !has(r.diags, 'text-coerced'), kinds(r.diags));
      assert(/createTextNode\(k \* 2\)/.test(r.code) && /createTextNode\(items\[0\]\)/.test(r.code), r.code);
      // Text next to a dynamic piece stays ONE text node.
      const t = await same('var n = 3; document.getElementById("out").innerHTML = "<p>" + n + " items</p>"; ' +
        'result = document.getElementById("out").firstChild.childNodes.length;');
      assertEqual(t.conv.sandbox.result, 1);
      assert(/createTextNode\(n \+ " items"\)/.test(t.code), t.code);
    },
  },
  {
    name: 'D3: a trusted value of unknown content is parsed at run time, in context, and reported',
    fn: async () => {
      const r = await same('function label() { return window.cfg; } ' +
        'document.getElementById("out").innerHTML = "<p>Hello " + label() + "!</p>";',
        { globals: { cfg: '<i>it</i> &amp; more' } });
      assert(/__n0\.appendChild\(__jsaHtml\(__n0, "" \+ label\(\)\)\)/.test(r.code), r.code);
      assert(/^function __jsaHtml\(c,h\)\{/m.test(r.code), 'helper injected');
      const d = r.diags.find(x => x.kind === 'sanitized-fallback');
      assert(d && d.code === 'runtime-fragment' && d.line === 1 && d.detail.expression === 'label()', JSON.stringify(d));
      assert(r.conv.dom.indexOf('<p>Hello <i>it</i> &amp; more!</p>') >= 0, r.conv.dom);
      // Whole-value trusted markup: one run-time fragment.
      await same('function mk() { return "<p>a</p><p>b</p>"; } function draw(h) { document.getElementById("out").innerHTML = h; } draw(mk());');
      // Read-modify-write.
      await same('var o = document.getElementById("list"); o.innerHTML = o.innerHTML.replace("old", "<b>new</b>");');
    },
  },
  {
    name: 'D3: the run-time fragment helper strips script-executing constructs',
    fn: async () => {
      const src = 'function get() { return window.cfg; } document.getElementById("out").innerHTML = get();';
      const res = await convert(src);
      const r = run(res.code, { globals: {
        cfg: '<p onclick="x()">t</p><script>bad()</script><a href="javascript:bad()">l</a><a href="/ok">k</a><iframe srcdoc="<p>"></iframe>',
      } });
      assertEqual(r.error, null);
      assert(r.dom.indexOf('<!--[inert script removed]-->') >= 0 && r.dom.indexOf('<script') < 0, r.dom);
      assert(r.dom.indexOf('javascript:') < 0 && r.dom.indexOf('href="/ok"') >= 0, r.dom);
      assert(r.dom.indexOf('srcdoc') < 0, r.dom);
      const p = r.sandbox.document.getElementById('out').firstChild;
      assertEqual(p.getAttribute('onclick'), null, 'handler attribute removed');
    },
  },
  {
    name: 'D3: untrusted pieces stay text, and the change is reported per piece',
    fn: async () => {
      const src = 'document.getElementById("out").innerHTML = "<p>" + decodeURIComponent(location.hash.slice(1)) + "</p>";';
      const res = await convert(src);
      assert(/createTextNode\(decodeURIComponent\(location\.hash\.slice\(1\)\)\)/.test(res.code), res.code);
      assert(!/__jsaHtml/.test(res.code), 'untrusted data never reaches the run-time parser: ' + res.code);
      const d = res.diagnostics.find(x => x.kind === 'text-coerced');
      assert(d && d.code === 'untrusted-text' && d.detail.expression.indexOf('location.hash') >= 0, JSON.stringify(res.diagnostics));
      const r = run(res.code, { hash: '#%3Cb%3Ex%3C/b%3E' });
      assert(r.dom.indexOf('<p>&lt;b>x&lt;/b></p>') >= 0, 'markup shown as text: ' + r.dom);
    },
  },
  {
    name: 'D3: a piece that would change how the surrounding markup parses is not built piecewise',
    fn: async () => {
      // <div> inside <p> closes the paragraph: building the branch under the
      // <p> element would give a different tree.
      const r = await same('var ok = document.title === ""; ' +
        'document.getElementById("out").innerHTML = "<p>" + (ok ? "<span>a</span>" : "b") + "</p>";');
      assert(/if \(ok\)/.test(r.code), 'compatible branches are structural: ' + r.code);
      const q = await convert('var ok = document.title === ""; ' +
        'document.getElementById("out").innerHTML = "<p>" + (ok ? "<div>a</div>" : "b") + "</p>";');
      assert(!/if \(ok\)/.test(body(q.code)), 'incompatible branch falls back: ' + q.code);
      assert(has(q.diagnostics, 'sanitized-fallback'), kinds(q.diagnostics));
      // Tags split across pieces: the whole value goes through the helper.
      const u = await same('function o() { return "<div class=x>"; } function c() { return "</div>"; } ' +
        'document.getElementById("out").innerHTML = o() + "text" + c();');
      assert(/__jsaHtml\(__r, o\(\) \+ "text" \+ c\(\)\)/.test(u.code), u.code);
    },
  },
  {
    name: 'D3: attribute pieces keep setAttribute; unknown ones get character references decoded',
    fn: async () => {
      const r = await same('function esc(s) { return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;"); } ' +
        'var v = "Tom & <Jerry>"; ' +
        'document.getElementById("out").innerHTML = "<p title=\\"" + esc(v) + "\\" data-n=\\"" + (1 + 2) + "\\">x</p>";');
      assert(/setAttribute\("title", __jsaAttr\(esc\(v\)\)\)/.test(r.code), r.code);
      assert(/setAttribute\("data-n", 1 \+ 2\)/.test(r.code), 'numbers need no decoding: ' + r.code);
      assert(r.conv.dom.indexOf('title="Tom & <Jerry>"') >= 0, 'not double-escaped: ' + r.conv.dom);
    },
  },

  {
    name: 'D3: helper bodies keep their statements — if/else returns, nested sinks, side effects',
    fn: async () => {
      const r = await same('function f(x) { if (x) return "<b>a</b>"; else return "<i>b</i>"; } ' +
        'document.getElementById("out").innerHTML = f(1) + f(0);');
      assert(/\} else \{/.test(r.code) && !/\};\s*else/.test(r.code), 'statement terminators consumed: ' + r.code);
      await same('document.getElementById("list").innerHTML = [1, 2].map(function (v) { ' +
        'if (v > 1) return "<li>" + v + "</li>"; else return "<li class=o>" + v + "</li>"; }).join("");');
      // A sink inside code that another conversion copies is converted too.
      const n = await same('document.getElementById("out").innerHTML = "<p>" + [1, 2].map(function (x) { ' +
        'document.getElementById("o2").innerHTML = "<i>" + x + "</i>"; return "<u>" + x + "</u>"; }).join("") + "</p>";');
      assert(!/innerHTML/.test(body(n.code)), 'nested sink converted: ' + n.code);
      assertEqual(n.diags.filter(d => d.kind === 'converted' && d.code === 'html-sink').length, 2);
      const l = await same('var items = [1, 2]; var h = "<ul>"; for (var i = 0; i < items.length; i++) { ' +
        'h += "<li>" + items[i] + "</li>"; document.getElementById("o2").innerHTML = "<b>" + i + "</b>"; } ' +
        'h += "</ul>"; document.getElementById("out").innerHTML = h;');
      assert(!/innerHTML/.test(body(l.code)), 'sink in the loop body converted: ' + l.code);
      const h = await same('function hp(x) { document.getElementById("o2").innerHTML = "<i>" + x + "</i>"; return "<b>" + x + "</b>"; } ' +
        'document.getElementById("out").innerHTML = "<p>" + hp(3) + "</p>";');
      assertEqual((body(h.code).match(/innerHTML/g) || []).length, 0, 'helper and its twin are both converted: ' + h.code);
    },
  },

  // ---------------------------------------------------------------- D4
  {
    name: 'D4: static document.write is built structurally and inserted at the script',
    fn: async () => {
      const res = await convert('document.write("<p>hello <b>w</b></p>"); document.writeln("<i>x</i>");');
      const code = body(res.code);
      assert(/createElement\("p"\)/.test(code) && /createElement\("b"\)/.test(code), code);
      assert(!/createTextNode\("<p>/.test(code), 'markup is not text: ' + code);
      assert(/__jsaWrite\(__f, "<p>hello <b>w<\/b><\/p>"\);/.test(code), code);
      assert(/__jsaWrite\(__f, "<i>x<\/i>\\n"\);/.test(code), 'writeln appends a line feed: ' + code);
      assert(!/document\.body/.test(code), 'no blind append to <body>: ' + code);
      // Run it with a current script in the middle of the body: both writes
      // land right after the script, in call order.
      const dom = makeDom('<div id="a">a</div><script id="s"></script><div id="z">z</div>');
      dom.document.currentScript = dom.document.getElementById('s');
      const sandbox = { document: dom.document, console: { warn() {} } };
      vm.createContext(sandbox);
      vm.runInContext(res.code, sandbox);
      assertEqual(serialize(dom.document.body),
        '<body><div id="a">a</div><script id="s"></script><p>hello <b>w</b></p><i>x</i>\n<div id="z">z</div></body>');
      // Not during parsing: the original call is made instead.
      const dom2 = makeDom('<div id="a">a</div>');
      const written = [];
      dom2.document.readyState = 'complete';
      dom2.document.write = (s) => written.push(s);
      const sb2 = { document: dom2.document, console: { warn() {} } };
      vm.createContext(sb2);
      vm.runInContext(res.code, sb2);
      assertEqual(written.join('|'), '<p>hello <b>w</b></p>|<i>x</i>\n');
    },
  },
  {
    name: 'D4: document.write that may run after parsing, writes scripts, or is unbalanced is reported, not converted',
    fn: async () => {
      const a = await convert('function later() { document.write("<p>x</p>"); } setTimeout(later, 10);');
      assert(/document\.write\("<p>x<\/p>"\)/.test(a.code), 'left unchanged: ' + a.code);
      assert(has(a.diagnostics, 'unconverted', 'write-after-parsing'), kinds(a.diagnostics));
      const b = await convert('document.write("<scr" + "ipt src=\\"x.js\\"></scr" + "ipt>");');
      assert(/document\.write\(/.test(b.code) && has(b.diagnostics, 'unconverted', 'live-script'), kinds(b.diagnostics));
      const c = await convert('document.write("<div class=w>"); document.write("</div>");');
      assert(c.code.indexOf('__jsaWrite') < 0, c.code);
      assertEqual(c.diagnostics.filter(d => d.kind === 'unconverted' && d.code === 'unbalanced-write').length, 2);
      // One call that has to stay keeps its neighbours too: a real write may
      // leave an element open, and DOM-built content would miss it.
      const m = await convert('document.write("<div class=w>"); document.write("inner"); document.write("</div>");');
      assertEqual(m.code.indexOf('__jsaWrite'), -1, 'none converted: ' + m.code);
      assertEqual(m.diagnostics.map(d => d.kind + ':' + d.code).join(','),
        'unconverted:unbalanced-write,unconverted:write-mixed,unconverted:unbalanced-write');
      // An immediately-invoked function at the top level still runs during parsing.
      const d = await convert('(function () { document.write("<p>iife</p>"); })();');
      assert(/__jsaWrite\(__f, "<p>iife<\/p>"\)/.test(d.code), d.code);
      // Module scripts are deferred.
      const e = await convert('document.write("<p>m</p>");', { scriptKind: 'module' });
      assert(has(e.diagnostics, 'unconverted', 'write-after-parsing'), kinds(e.diagnostics));
    },
  },

  // ---------------------------------------------------------------- D5
  {
    name: 'D5: convertProjectDetailed returns files and diagnostics; convertProject keeps its shape',
    fn: async () => {
      const files = {
        'index.html': '<body><div id="out" onclick="go()"></div><script src="app.js"></script></body>',
        'app.js': 'document.getElementById("out").innerHTML = "<p>x</p>";\nvar $ = window.jq; $("#out").html("<p>" + location.hash + "</p>");',
      };
      const seen = [];
      const res = await dc.convertProjectDetailed(files, { onDiagnostic: d => seen.push(d) });
      assertEqual(Object.keys(res).sort().join(','), 'diagnostics,files');
      assert(res.files['app.js'] && res.files['index.handlers.js'] && res.files['index.html'], Object.keys(res.files).join(','));
      assertEqual(seen.length, res.diagnostics.length, 'onDiagnostic sees every diagnostic');
      const conv = res.diagnostics.find(d => d.file === 'app.js' && d.kind === 'converted' && d.code === 'html-sink');
      assert(conv && conv.line === 1 && conv.col === 1 && conv.start === 0 && conv.end > conv.start &&
        conv.detail.sink === 'innerHTML' && conv.detail.how === 'static-dom', JSON.stringify(conv));
      const lib = res.diagnostics.find(d => d.kind === 'unconverted' && d.code === 'library-html-call');
      assert(lib && lib.file === 'app.js' && lib.line === 2, JSON.stringify(lib));
      assert(res.diagnostics.some(d => d.file === 'index.html' && d.kind === 'converted' && d.code === 'inline-handler'));
      for (const d of res.diagnostics) {
        assert(typeof d.kind === 'string' && typeof d.code === 'string' && typeof d.file === 'string' &&
          typeof d.message === 'string' && d.line >= 1 && d.col >= 1 && d.end >= d.start, JSON.stringify(d));
      }
      // The classic entry point still returns the plain files map.
      const out = await dc.convertProject(files);
      assertEqual(Object.keys(out).sort().join(','), Object.keys(res.files).sort().join(','));
      assert(Array.isArray(out.diagnostics) && out.diagnostics.length === res.diagnostics.length, 'non-enumerable diagnostics');
      assertEqual(JSON.stringify(out).indexOf('diagnostics'), -1);
      // Nothing to do: empty map, no diagnostics.
      const clean = await dc.convertProjectDetailed({ 'c.js': 'var a = 1;' });
      assertEqual(Object.keys(clean.files).length + clean.diagnostics.length, 0);
    },
  },
  {
    name: 'D5: every recognised sink that is not converted is reported with a reason',
    fn: async () => {
      const cases = [
        ['var el = document.getElementById("out"); el.outerHTML += "<p>a</p>";', 'outerhtml-append'],
        ['var el = document.getElementById("out"); el["innerHTML"] = "<p>c</p>";', 'computed-property'],
        ['function p() { return "beforeend"; } document.getElementById("out").insertAdjacentHTML(p(), "<i>z</i>");', 'dynamic-position'],
        ['eval("window.x = 1");', 'static-eval'],
        ['var $ = window.jq; $("#out").html(window.someHtml);', 'library-html-call'],
        ['async function f() { return (document.getElementById("out").innerHTML = "<p>" + await g() + "</p>"); }', 'await-in-expression'],
      ];
      for (const [src, code] of cases) {
        const res = await convert(src);
        assertEqual(res.code, src, 'left unchanged: ' + src);
        const d = res.diagnostics.find(x => x.kind === 'unconverted');
        assert(d && d.code === code && d.message.length > 20, code + ' ← ' + JSON.stringify(res.diagnostics));
      }
      // A receiver the analysis reached but could not type as a DOM node.
      const nd = await convert('function fill(el, v) { el.innerHTML = "<p>" + v + "</p>"; } window.fill = fill;');
      assert(/el\.innerHTML = /.test(nd.code) && has(nd.diagnostics, 'unconverted', 'receiver-not-dom'), kinds(nd.diagnostics));
      const blocked = await convert('eval(location.hash.slice(1)); setTimeout("tick()", 5);');
      assertEqual(blocked.diagnostics.filter(d => d.kind === 'blocked').map(d => d.code).sort().join(','), 'eval,timer-string');
    },
  },
  {
    name: 'D5: sinks that used to be skipped are converted — whole dynamic value, tag/attribute names, arrow bodies',
    fn: async () => {
      const u = await convert('document.getElementById("out").innerHTML = location.hash.slice(1);');
      assert(/createTextNode\(/.test(u.code) && !/innerHTML/.test(u.code) && has(u.diagnostics, 'text-coerced'), u.code);
      const t = await same('var tag = "em"; function t() { return tag; } ' +
        'document.getElementById("out").innerHTML = "<" + t() + ">x</" + t() + ">";');
      const dt = t.diags.find(d => d.kind === 'sanitized-fallback');
      assert(dt && dt.detail.reason === 'dynamic tag name', JSON.stringify(t.diags));
      const a = await same('function a() { return "title"; } document.getElementById("out").innerHTML = "<p " + a() + "=1>x</p>";');
      assertEqual(a.diags.find(d => d.kind === 'sanitized-fallback').detail.reason, 'dynamic attribute name');
      const arrow = await same('var set = h => document.getElementById("out").innerHTML = h; result = set("<em>q</em>");');
      assert(!/innerHTML/.test(body(arrow.code)), arrow.code);
      // Markup assembled elsewhere that contains untrusted data can neither
      // be shown as text nor parsed: reported.
      const mix = await convert('var parts = []; parts.push("<p>"); parts.push(location.hash); parts.push("</p>"); ' +
        'var s = parts.join(""); document.getElementById("out").innerHTML = s;');
      assert(/innerHTML = s/.test(mix.code) && has(mix.diagnostics, 'unconverted', 'untrusted-markup-mix'), kinds(mix.diagnostics));
    },
  },

  // ---------------------------------------------------------------- D6
  {
    name: 'D6: a static inline handler in an HTML string becomes a listener',
    fn: async () => {
      const src = 'window.hit = 0; document.getElementById("out").innerHTML = "<button id=b onclick=\\"window.hit++\\">b</button>";';
      const res = await convert(src);
      assert(/__n0\.addEventListener\("click", function\(event\) \{ window\.hit\+\+/.test(res.code), res.code);
      assert(!/blocked/.test(res.code) && has(res.diagnostics, 'converted', 'inline-handler'), kinds(res.diagnostics));
      const r = run(res.code, { after: 'document.getElementById("b").click(); document.getElementById("b").click(); result = window.hit;' });
      assertEqual(r.sandbox.result, 2);
    },
  },
  {
    name: 'D6: converted string handlers keep this, event, return false and the element/form/document scope chain',
    fn: async () => {
      const res = await convert('var count = 0; function mark(el, n) { log(el.id + n); } ' +
        'document.getElementById("frm").innerHTML = "<input id=i value=\\" pad \\" onfocus=\\"value = value.trim(); mark(this, event.type)\\">' +
        '<a id=l href=\\"#x\\" onclick=\\"count++; return false\\">l</a>' +
        '<b id=d onclick=\\"getElementById(\'o2\').textContent = id + typeof nothere\\">d</b>";');
      const r = run(res.code, { after:
        'var i = document.getElementById("i"); i.dispatchEvent({ type: "focus", preventDefault() {} }); log("[" + i.value + "]");' +
        'var ev = { type: "click", defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } };' +
        'document.getElementById("l").dispatchEvent(ev); log(count + ":" + ev.defaultPrevented);' +
        'document.getElementById("d").click(); log(document.getElementById("o2").textContent);' });
      assertEqual(r.error, null, res.code);
      assertEqual(r.log, 'ifocus,[pad],1:true,dundefined');
      assert(/__jsaScope\(this\)/.test(res.code), 'scope helper used for free names: ' + res.code);
    },
  },
  {
    name: 'D6: a handler built from dynamic text is removed and reported',
    fn: async () => {
      const res = await convert('function nm() { return "t"; } ' +
        'document.getElementById("out").innerHTML = "<b id=b onclick=\\"window." + nm() + "++\\">b</b>";');
      assert(/\[blocked: unsafe attribute "onclick"\]/.test(res.code) && !/addEventListener/.test(res.code), res.code);
      assert(has(res.diagnostics, 'blocked', 'inline-handler'), kinds(res.diagnostics));
      assert(/void \(nm\(\)\);/.test(res.code), 'the interpolation is still evaluated: ' + res.code);
    },
  },

  // ---------------------------------------------------------------- D7
  {
    name: 'D7: an assignment used as a value yields the assigned string',
    fn: async () => {
      const r = await same('function f() { return document.getElementById("out").innerHTML = "<p>r</p>"; } result = f();');
      assertEqual(r.conv.sandbox.result, '<p>r</p>');
      assert(/return \(\(\) => \{/.test(r.code) && /return "<p>r<\/p>";/.test(r.code), r.code);
      const d = await same('function f(x) { return document.getElementById("out").innerHTML = "<p>" + x + "</p>"; } result = f(7);');
      assertEqual(d.conv.sandbox.result, '<p>7</p>');
      await same('var a, b; a = b = document.getElementById("out").innerHTML = "<p>ch</p>"; result = a + b;');
      await same('var k = (log("a"), document.getElementById("out").innerHTML = "<b>last</b>"); result = k;');
      await same('function id(x) { return x; } result = id(document.getElementById("out").innerHTML = "<p>arg</p>");');
      await same('var set = h => document.getElementById("out").innerHTML = h; result = set("<em>q</em>");');
      // null assigns "" but evaluates to null.
      await same('result = String(document.getElementById("out").innerHTML = null);');
    },
  },
  {
    name: 'D7: code moved into the expression wrapper keeps this and arguments',
    fn: async () => {
      await same('var o = { el: document.getElementById("out"), go: function () { ' +
        'var f = (h) => this.el.innerHTML = "<b>" + h + "</b>"; return f("t"); } }; result = o.go();');
      const r = await same('function f() { return (document.getElementById("out").innerHTML = "<p>" + arguments[0] + "</p>"); } result = f("A");');
      assert(/\(\(\) => \{/.test(r.code) && !/\(function\s*\(\)/.test(body(r.code)), 'arrow wrapper: ' + r.code);
      // Unused value in expression position: no wrapper result needed.
      await same('var show = document.title === ""; show && (document.getElementById("out").innerHTML = "<p>shown</p>");');
      await same('var k = 0; k++, document.getElementById("out").innerHTML = "<p>c</p>", k++; result = k;');
      await same('var show = document.title === "zzz"; show ? document.getElementById("out").innerHTML = "<p>y</p>" ' +
        ': document.getElementById("o2").innerHTML = "<p>n</p>";');
    },
  },
  {
    name: 'D7: statement positions without braces, labels, switch cases and ASI stay valid',
    fn: async () => {
      await same('var c = document.title === ""; if (c) document.getElementById("out").innerHTML = "<p>ok</p>"; ' +
        'else document.getElementById("out").innerHTML = "<p>no</p>";');
      await same('for (var i = 0; i < 3; i++) document.getElementById("list").innerHTML += "<li>n</li>";');
      await same('var c = 0; do document.getElementById("list").innerHTML += "<li>d</li>"; while (++c < 2);');
      await same('var m = 2; switch (m) { case 1: document.getElementById("out").innerHTML = "<p>one</p>"; break; ' +
        'case 2: document.getElementById("out").innerHTML = "<p>two</p>"; }');
      await same('lbl: document.getElementById("out").innerHTML = "<p>l</p>";');
      await same('var a = 1\ndocument.getElementById("out").innerHTML = "<p>x</p>"\nvar b = 2\nresult = a + b');
      await same('document.getElementById("out").innerHTML = "<p>x</p>"\n;[1, 2].forEach(function (v) { log(v) })');
      // await / yield in statement position stay where they are.
      const g = await same('function* g() { document.getElementById("out").innerHTML = "<p>" + (yield 1) + "</p>"; } ' +
        'var it = g(); it.next(); it.next(5);');
      assert(/yield 1/.test(body(g.code)) && !/innerHTML/.test(body(g.code)), g.code);
    },
  },

  // ---------------------------------------------------------------- D8
  {
    name: 'D8: generated names never collide with identifiers of the file',
    fn: async () => {
      const r = await same('let __n0 = 5; const __f = "keep"; class __r {} ' +
        'function next() { return document.getElementById("out"); } ' +
        'next().outerHTML = "<p id=out>" + __n0 + __f + typeof __r + "</p>";');
      assert(/const __f1 = document\.createDocumentFragment\(\)/.test(r.code), r.code);
      assert(/const __n1 = document\.createElement\("p"\)/.test(r.code), r.code);
      assert(/const __r1 = next\(\)/.test(r.code), r.code);
      await same('function f(__n0, __f) { document.getElementById("out").innerHTML = "<p>" + __n0 + __f + "</p>"; } f("a", "b");');
      await same('{ let __n0 = 1, __t0 = 2; document.getElementById("out").innerHTML = "<p>" + (__n0 + __t0) + "</p>"; }');
    },
  },
  {
    name: 'D8: temporaries are block scoped and nothing leaks into the global object',
    fn: async () => {
      const src = 'document.getElementById("out").innerHTML = "<p>1</p>"; document.getElementById("o2").innerHTML = "<p>" + 2 + "</p>"; ' +
        'document.getElementById("list").innerHTML += "<li>3</li>";';
      const r = await same(src);
      assert(!/\bvar __/.test(r.code), 'no var temporaries: ' + r.code);
      assertEqual((r.code.match(/const __f = /g) || []).length, 3, 'each site has its own block-scoped fragment');
      const leaked = Object.keys(r.conv.sandbox).filter(k => /^__/.test(k));
      assertEqual(leaked.join(','), '', 'no generated global');
    },
  },

  // ---------------------------------------------------------------- D9
  {
    name: 'D9: handlers moved out of HTML run with the element, form owner and document in scope',
    fn: async () => {
      const res = dc.convertHtmlMarkup(
        '<form id="f"><input id="i" name="q" value=" pad " oninput="value = value.trim(); log(elements.length + \'|\' + getElementById(\'i\').id)"></form>',
        'p.html');
      assert(/with \(document\) \{ with \(this\.form \|\| \{\}\) \{ with \(this\) \{/.test(res.handlers.content), res.handlers.content);
      assert(res.handlers.content.indexOf('value = value.trim()') >= 0, 'body text untouched');
      const dom = makeDom(res.html);
      const log = [];
      const sandbox = { document: dom.document, log: (x) => log.push(String(x)) };
      sandbox.window = sandbox;
      vm.createContext(sandbox);
      vm.runInContext(res.handlers.content, sandbox);
      const input = dom.document.getElementById('i');
      Object.defineProperty(dom.document.getElementById('f'), 'elements', { get() { return this.children; } });
      input.dispatchEvent(dom.makeEvent('input'));
      assertEqual(input.value, 'pad', 'value resolved on the element');
      assertEqual(log.join(','), '1|i', 'elements from the form owner, getElementById from the document');
      assertEqual(Object.prototype.hasOwnProperty.call(sandbox, 'value'), false, 'no global created');
    },
  },
  {
    name: 'D9: return false cancels, and a cancelled click does not run the javascript: href',
    fn: async () => {
      const res = dc.convertHtmlMarkup(
        '<a id="a" href="javascript:void(doIt(1))" onclick="log(\'pre\'); return false">x</a>' +
        '<a id="b" href="javascript:void(doIt(%22two%22))">y</a>', 'p.html');
      assert(/<a id="a" href="#">/.test(res.html) && /<a id="b" href="#">/.test(res.html), 'still links: ' + res.html);
      assert(res.handlers.content.indexOf('if (event.defaultPrevented) return;') >= 0, res.handlers.content);
      assert(res.handlers.content.indexOf('doIt("two")') >= 0, 'URL body percent-decoded');
      const dom = makeDom(res.html);
      const log = [];
      const sandbox = { document: dom.document, log: (x) => log.push(String(x)), doIt: (n) => log.push('did' + n) };
      sandbox.window = sandbox;
      vm.createContext(sandbox);
      vm.runInContext(res.handlers.content, sandbox);
      const ev = dom.makeEvent('click');
      dom.document.getElementById('a').dispatchEvent(ev);
      assertEqual(log.join(','), 'pre', 'onclick ran first and suppressed the URL');
      assertEqual(ev.defaultPrevented, true);
      const ev2 = dom.makeEvent('click');
      dom.document.getElementById('b').dispatchEvent(ev2);
      assertEqual(log.join(','), 'pre,didtwo');
      assertEqual(ev2.defaultPrevented, true, 'the "#" navigation is cancelled');
      assert(res.diagnostics.some(d => d.code === 'javascript-url' && d.kind === 'converted'));
      // A form action runs on a real submission only.
      const form = dc.convertHtmlMarkup('<form id="f" action="javascript:send()"><input name="a"></form>', 'f.html');
      assert(form.handlers.content.indexOf("addEventListener('submit', function(event) {\n  if (event.defaultPrevented || !event.isTrusted) return;") >= 0,
        form.handlers.content);
    },
  },
  {
    name: 'D9: body handlers for window events, onerror arguments and beforeunload return values',
    fn: async () => {
      const res = dc.convertHtmlMarkup(
        '<body onload="log(\'load:\' + (this === window))" onclick="log(\'click:\' + this.localName)" ' +
        'onerror="log(event + \'@\' + lineno); return true" onbeforeunload="return \'sure?\'"><p>x</p></body>', 'p.html');
      const js = res.handlers.content;
      assert(/window\.addEventListener\('load', function\(event\) \{ with \(document\) \{/.test(js), js);
      assert(/document\.querySelector\('\[data-handler="0"\]'\)\.addEventListener\('click'/.test(js), 'onclick stays on <body>: ' + js);
      assert(/function\(event, source, lineno, colno, error\)/.test(js), js);
      assert(/=== true\) __e\.preventDefault\(\)/.test(js), 'window.onerror cancels on true: ' + js);
      assert(/!= null\) \{ event\.preventDefault\(\); if \(event\.returnValue === ''\) event\.returnValue = __r; \}/.test(js), js);
      new Function(js);
      // Run the window listeners.
      const listeners = {};
      const log = [];
      const dom = makeDom('');
      dom.document.querySelector = () => dom.document.body;
      const sandbox = { document: dom.document, log: (x) => log.push(String(x)),
        addEventListener: (t, fn) => { listeners[t] = fn; } };
      sandbox.window = sandbox;
      class ErrorEvent { constructor() { this.message = 'boom'; this.lineno = 7; } preventDefault() { this.prevented = true; } }
      sandbox.ErrorEvent = ErrorEvent;
      vm.createContext(sandbox);
      vm.runInContext(js, sandbox);
      const win = vm.runInContext('this', sandbox);     // the window the listeners are called on
      listeners.load.call(win, dom.makeEvent('load'));
      const ee = new ErrorEvent();
      listeners.error.call(win, ee);
      const bu = dom.makeEvent('beforeunload');
      listeners.beforeunload.call(win, bu);
      assertEqual(log.join(','), 'load:true,boom@7');
      assertEqual(ee.prevented, true);
      assertEqual(bu.defaultPrevented && bu.returnValue, 'sure?');
    },
  },
  {
    name: 'D9: handler bodies ending in a comment, and handler order',
    fn: async () => {
      const res = dc.convertHtmlMarkup('<button id="b" onmousedown="log(\'d\')" onclick="log(\'c\') // note">b</button>', 'p.html');
      new Function(res.handlers.content);
      const dom = makeDom(res.html);
      const log = [];
      const sandbox = { document: dom.document, log: (x) => log.push(String(x)) };
      sandbox.window = sandbox;
      vm.createContext(sandbox);
      vm.runInContext(res.handlers.content, sandbox);
      const b = dom.document.getElementById('b');
      assertEqual(b._listeners.map(l => l.type).join(','), 'mousedown,click', 'attribute order');
      b.click();
      assertEqual(log.join(','), 'c');
      // No </body>: the handlers script goes last, after every element.
      const frag = dc.convertHtmlMarkup('<script src="a.js"></script><button onclick="go()">x</button>', 'q.html');
      assert(frag.html.indexOf('<button') < frag.html.indexOf('q.handlers.js'), frag.html);
      // A script that follows the last element with a handler runs after the
      // handlers are registered (it may click the button or add listeners).
      const ord = dc.convertHtmlMarkup(
        '<body><button id="b" onclick="go()">x</button><script src="app.js"></script><p>later</p></body>', 'r.html');
      assert(ord.html.indexOf('</button><script src="r.handlers.js"></script>') >= 0 &&
        ord.html.indexOf('r.handlers.js') < ord.html.indexOf('app.js'), ord.html);
    },
  },

  {
    name: 'D9: onload / onerror of an element still run when the resource finished before the handlers file',
    fn: async () => {
      const res = dc.convertHtmlMarkup(
        '<html><head><title>t</title></head><body><p>x</p><img id="i" src="missing.png" onerror="log(\'err:\' + this.id + event.type)"></body></html>',
        'p.html');
      assert(res.early && res.early.relName === 'p.handlers.early.js', 'recorder file generated');
      assert(res.html.indexOf('<script src="p.handlers.early.js"></script></head>') >= 0, 'recorder runs before the element: ' + res.html);
      // The recorder captures load/error on the document.
      const captured = {};
      const recSandbox = { document: { addEventListener: (t, fn, cap) => { if (cap) captured[t] = fn; }, removeEventListener() {} } };
      recSandbox.window = recSandbox;
      vm.createContext(recSandbox);
      vm.runInContext(res.early.content, recSandbox);
      assertEqual(Object.keys(captured).sort().join(','), 'error,load');
      // An error that fired during parsing is replayed once the listener exists.
      const dom = makeDom('<img id="i" src="missing.png">');
      const img = dom.document.getElementById('i');
      const log = [];
      const rec = (type, target) => ({ type, target, event: { type, target: null } });   // dispatch is over: no target
      const early = [rec('error', img), rec('load', img), rec('error', {})];
      let stopped = false;
      early.stop = () => { stopped = true; };
      const sandbox = { document: dom.document, log: (x) => log.push(String(x)), __jsaEarlyEvents: early };
      sandbox.window = sandbox;
      vm.createContext(sandbox);
      vm.runInContext(res.handlers.content, sandbox);
      assertEqual(log.join(','), 'err:ierror', 'replayed exactly the matching early event');
      assertEqual(stopped, true, 'recorder stopped after binding');
      img.dispatchEvent(dom.makeEvent('error'));
      assertEqual(log.length, 2, 'later events arrive through the listener');
      const proj = await dc.convertProject({ 'p.html': '<body><img src="a.png" onload="ready()"></body>' });
      assertEqual(Object.keys(proj).sort().join(','), 'p.handlers.early.js,p.handlers.js,p.html');
    },
  },

  // ---------------------------------------------------------------- D10
  {
    name: 'D10: the URL helper is defined whenever it is used, whatever the file mentions',
    fn: async () => {
      const src = '// function __safeNav is mentioned here\nvar s = "function __safeNav";\n' +
        'var a = document.createElement("a"); a.href = location.hash.slice(1); result = String(a.getAttribute("href"));';
      const res = await convert(src);
      assert(/^function __safeNav\(url\)\{/m.test(res.code), 'helper defined: ' + res.code);
      const ok = run(res.code, { hash: '#https://x.test/p' });
      assertEqual(ok.error, null);
      assertEqual(ok.sandbox.result, 'https://x.test/p');
      // A user function of the same name is not replaced, and not used.
      const user = 'function __safeNav(x) { return "/mine/" + x; } var a = document.createElement("a"); ' +
        'a.href = location.hash.slice(1); result = __safeNav("t") + "|" + a.getAttribute("href");';
      const r2 = await convert(user);
      assert(/^function __safeNav1\(url\)\{/m.test(r2.code) && /__safeNav1\(location\.hash\.slice\(1\)\)/.test(r2.code), r2.code);
      assertEqual(run(r2.code, { hash: '#https://x.test/p' }).sandbox.result, '/mine/t|https://x.test/p');
      // Converting the output again reuses the helper that is already there.
      const again = await convert(res.code + '\nvar b = document.createElement("a"); b.href = location.hash.slice(2);');
      assertEqual((again.code.match(/^function __safeNav\w*\(/gm) || []).length, 1, again.code);
    },
  },
  {
    name: 'D10: untrusted URLs are limited to http(s) with a warning; the restriction is reported and configurable',
    fn: async () => {
      const src = 'var a = document.createElement("a"); a.href = location.hash.slice(1); result = String(a.getAttribute("href"));';
      const res = await convert(src);
      const d = res.diagnostics.find(x => x.kind === 'url-guarded');
      assert(d && d.code === 'untrusted-url' && /http: or https:/.test(d.message), JSON.stringify(res.diagnostics));
      const rel = run(res.code, { hash: '#/rel/path' });
      assertEqual(rel.sandbox.result, '/rel/path');
      const bad = run(res.code, { hash: '#javascript:alert(1)' });
      assertEqual(bad.sandbox.result, 'null', 'href not set');
      assertEqual(bad.warnings.length, 1, 'rejection is not silent');
      const mail = run(res.code, { hash: '#mailto:a@b.c' });
      assertEqual(mail.sandbox.result, 'null');
      assert(/blocked untrusted URL/.test(mail.warnings[0]), mail.warnings[0]);
      const wide = await convert(src, { untrustedUrlSchemes: ['mailto:', 'tel:', 'javascript:'] });
      assertEqual(run(wide.code, { hash: '#mailto:a@b.c' }).sandbox.result, 'mailto:a@b.c');
      assertEqual(run(wide.code, { hash: '#javascript:alert(1)' }).sandbox.result, 'null', 'script schemes cannot be allowed');
    },
  },
  {
    name: 'D10: a trusted dynamic URL attribute keeps non-script schemes',
    fn: async () => {
      const src = 'function u() { return window.cfg; } ' +
        'document.getElementById("out").innerHTML = "<a href=\\"" + u() + "\\">l</a><img src=\\"data:image/png;base64,AA\\">";';
      const res = await convert(src);
      assert(/__safeUrl\(__jsaAttr\(u\(\)\)\)/.test(res.code) && !/__safeNav\(/.test(res.code), res.code);
      assert(has(res.diagnostics, 'url-guarded', 'dynamic-url-attribute'), kinds(res.diagnostics));
      for (const url of ['mailto:a@b.c', 'tel:+1', 'blob:https://x/1', '/rel']) {
        const r = run(res.code, { globals: { cfg: url } });
        assert(r.dom.indexOf('href="' + url + '"') >= 0, url + ' kept: ' + r.dom);
        assertEqual(run(src, { globals: { cfg: url } }).dom, r.dom);
      }
      const js = run(res.code, { globals: { cfg: ' javascript:alert(1)' } });
      assert(js.dom.indexOf('href') < 0 && js.warnings.length === 1, js.dom);
    },
  },

  // ---------------------------------------------------------------- D11
  {
    name: 'D11: a dynamic style attribute is applied declaration by declaration; untrusted ones are dropped',
    fn: async () => {
      const res = await convert('function st() { return "color: red; margin: 0 !important; background: url(a;b.png)"; } ' +
        'document.getElementById("out").innerHTML = "<p style=\\"" + st() + "\\">s</p>";');
      assert(/__jsaStyle\(__n0, __jsaAttr\(st\(\)\)\);/.test(res.code) && !/cssText\s*=/.test(body(res.code)), res.code);
      const r = run(res.code);
      const p = r.sandbox.document.getElementById('out').firstChild;
      assertEqual(p.style._decls.join(' ; '), 'color:red ; margin:0!important ; background:url(a;b.png)');
      const t = await convert('document.getElementById("out").innerHTML = "<p style=\\"" + location.hash.slice(1) + "\\">s</p>";');
      assert(/\[blocked: untrusted style attribute\]/.test(t.code) && !/__jsaStyle/.test(t.code), t.code);
      assert(has(t.diagnostics, 'blocked', 'untrusted-style'), kinds(t.diagnostics));
    },
  },
  {
    name: 'D11: markup whose tree needs rules the static parser lacks is never emitted as a wrong tree',
    fn: async () => {
      const cases = [
        ['<b><i>x</b>y</i>', /adoption agency/],
        ['<table><tr><td>x</td></tr></table>', /implied table structure/],
        ['<p><span>x<div>y</div>', /closes an open <p>/],
        ['<a href=1>x<a href=2>y</a></a>', /nested <a>/],
        ['<div/>after', /self-closing/],
        ['a</p>b', /stray <\/p>/],
      ];
      for (const [markup, why] of cases) {
        // Whatever the conversion does, the converted program builds the
        // tree the HTML parser builds for the markup.
        const t = await same('document.getElementById("out").innerHTML = ' + JSON.stringify(markup) + ';');
        const code = body(t.code);
        const d = t.diags.find(x => x.kind === 'sanitized-fallback');
        // A static tree is emitted only when html.parse implements the rule
        // the markup needs (dom-convert probes this); otherwise the markup
        // is parsed at run time, and the diagnostic says why.
        if (!d) continue;
        assert(!/createElement\(/.test(code), 'no static tree for ' + markup + ': ' + code);
        assert(code.indexOf('__jsaHtml(__r, ' + JSON.stringify(markup) + ')') >= 0, code);
        assert(why.test(d.detail.reason) || /tree-construction rules/.test(d.detail.reason),
          markup + ' → ' + JSON.stringify(d));
      }
      // Well-formed markup with the classic implied end tags stays static.
      const ok = await convert('document.getElementById("out").innerHTML = "<ul><li>a<li>b</ul><p>one<p>two<br>";');
      assert(!has(ok.diagnostics, 'sanitized-fallback') && /createElement\("li"\)/.test(ok.code), ok.code);
    },
  },
  {
    name: 'D11: the receiver element is the parsing context when it is known',
    fn: async () => {
      // Known <tbody>/<tr>: table parts are built statically.
      const known = await same('var tb = document.createElement("tbody"); tb.innerHTML = "<tr><td>1</td></tr>"; ' +
        'document.getElementById("tb").appendChild(tb.firstChild);');
      assert(/createElement\("tr"\)/.test(known.code) && !has(known.diags, 'sanitized-fallback'), known.code);
      // The page tells what an id is.
      const viaPage = await convert('document.getElementById("tb").innerHTML = "<tr><td>1</td></tr>";',
        { pageElements: { ids: { tb: { tag: 'tbody', ns: null } } } });
      assert(/createElement\("tr"\)/.test(viaPage.code), viaPage.code);
      // <tr> into a known <table>: the parser implies one <tbody> around the
      // rows, and so does the conversion.
      const table = await convert('var t = document.createElement("table"); t.innerHTML = "<tr><td>1</td></tr>";');
      assert(/const __w0 = document\.createElement\("tbody"\);\s*__w0\.appendChild\(__f\);\s*__f\.appendChild\(__w0\);\s*t\.replaceChildren\(__f\);/
        .test(table.code), table.code);
      // Into a <div> the parser drops the table tags: not built statically.
      const div = await convert('var d = document.createElement("div"); d.innerHTML = "<tr><td>1</td></tr>";');
      assert(!/createElement\("tr"\)/.test(div.code) && /__jsaHtml\(d, /.test(div.code), div.code);
      // Unknown receiver: the run-time helper parses in the real context.
      const unknown = await convert('function fill(el) { el.innerHTML = "<tr><td>1</td></tr>"; } fill(document.querySelector(".rows"));');
      assert(/__jsaHtml\(el, "<tr><td>1<\/td><\/tr>"\)/.test(unknown.code), unknown.code);
      assert(/receiver element as parsing context/.test(unknown.diagnostics.find(d => d.kind === 'sanitized-fallback').detail.reason));
      // SVG receiver: children are created in the SVG namespace.
      const svg = await convert('var s = document.createElementNS("http://www.w3.org/2000/svg", "svg"); ' +
        's.innerHTML = "<circle r=\\"2\\"/><lineargradient id=\\"g\\"></lineargradient>";');
      assert(/createElementNS\("http:\/\/www\.w3\.org\/2000\/svg", "circle"\)/.test(svg.code), svg.code);
      assert(/createElementNS\("http:\/\/www\.w3\.org\/2000\/svg", "linearGradient"\)/.test(svg.code), 'canonical SVG casing: ' + svg.code);
    },
  },
  {
    name: 'D11: untrusted rows written into a receiver of unknown type assume the table context and say so',
    fn: async () => {
      const res = await convert('var rows = JSON.parse(location.hash.slice(1)); var el = document.querySelector("#t"); ' +
        'el.innerHTML = rows.map(function (r) { return "<tr><td>" + r.id + "</td></tr>"; }).join("");');
      assert(/createElement\("tr"\)/.test(res.code) && /createTextNode\(r\.id\)/.test(res.code) && !/__jsaHtml/.test(res.code), res.code);
      const d = res.diagnostics.find(x => x.code === 'assumed-context');
      assert(d && d.detail.assumedContext === 'tbody', JSON.stringify(res.diagnostics));
      assert(/localName === "table"\) \{ const __w0 = document\.createElement\("tbody"\)/.test(res.code), 'implied tbody for a <table>: ' + res.code);
    },
  },

  {
    name: 'converting the output again changes nothing',
    fn: async () => {
      const sources = [
        // run-time fragment + attribute helpers (they contain createContextualFragment themselves)
        'function get() { return window.cfg; } document.getElementById("out").innerHTML = "<p title=\\"" + get() + "\\">" + get() + "</p>";',
        // URL guards on an attribute and on a property
        'var a = document.createElement("a"); a.setAttribute("href", location.hash.slice(1)); a.href = location.hash.slice(2);',
        'document.getElementById("out").innerHTML = "<a href=\\"" + location.hash.slice(1) + "\\">go</a>";',
        // helper twin, document.write, handler listener
        'function row(x) { return "<li>" + x + "</li>"; } document.getElementById("list").innerHTML = [1, 2].map(row).join("");',
        'document.write("<p>w</p>");',
        'document.getElementById("out").innerHTML = "<b onclick=\\"go(this)\\">b</b>";',
      ];
      for (const src of sources) {
        const first = await convert(src);
        assert(first.code !== src, 'converted: ' + src);
        const second = await convert(first.code);
        assertEqual(second.code, first.code, 'second conversion is the identity for: ' + src);
      }
    },
  },

  // ---------------------------------------------------------------- D12
  {
    name: 'D12: the module header documents what the module does',
    fn: () => {
      const src = require('fs').readFileSync(require('path').join(__dirname, '..', 'consumers', 'dom-convert.js'), 'utf8');
      const header = src.slice(0, src.indexOf("'use strict'"));
      assert(header.indexOf('next commit') < 0, 'no stale "next commit" note');
      assert(header.indexOf('document.body.appendChild(document.createTextNode(literal))') < 0, 'no stale document.write note');
      assert(/convertProjectDetailed/.test(header) && /diagnostics/.test(header), 'diagnostics API documented in the header');
    },
  },
];

module.exports = { tests };
