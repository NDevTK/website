// guard-sanitizer-soundness.test.js — a guard or sanitizer may suppress a
// flow only when it is PROVABLY sufficient for the sink and the syntactic
// context the value reaches. Every group below pairs the exploitable
// programs (must report a flow) with the genuinely safe variants (must
// stay at 0 flows), so a fix that merely disables guard reasoning fails
// just like one that trusts an insufficient guard.

'use strict';

const { assert, assertEqual } = require('./run.js');
const { analyze, query } = require('../src/index.js');
const RX = require('../src/regex.js');
const TF = require('../src/taint-facts.js');

const H = 'var h = decodeURIComponent(location.hash.slice(1)); ';
// A correct five-character, global-replace HTML escaper.
const ESC = "function esc(s){ return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')" +
  ".replace(/\"/g,'&quot;').replace(/'/g,'&#39;'); } ";
const SCRIPT = function (expr) {
  return "{ var s = document.createElement('script'); s.src = " + expr + '; document.head.appendChild(s); }';
};

async function flowsOf(code, options) {
  const trace = await analyze(code, options);
  assertEqual(trace.partial, false, 'analysis must not be partial for: ' + code);
  return query.taintFlows(trace);
}

// Every program in `cases` must report at least one flow.
async function mustFlow(cases) {
  for (const code of cases) {
    const flows = await flowsOf(code);
    assert(flows.length >= 1, 'exploitable program reported 0 flows: ' + code);
  }
}

// Every program in `cases` must report no flow.
async function mustNotFlow(cases) {
  for (const code of cases) {
    const flows = await flowsOf(code);
    assertEqual(flows.length, 0, 'safe program reported a flow: ' + code);
  }
}

const tests = [
  // =========================================================================
  // G1 — regex guards are analysed from a real regex AST
  // =========================================================================
  {
    name: 'G1: regex front end parses ECMAScript syntax and fails closed',
    fn: () => {
      const p = RX.parseRegex('^(?:a|b)[c-e\\x3c\\u0041\\d]{2,3}?(?<n>x)\\k<n>(?=y)\\b$', 'i');
      assert(p.ok, 'pattern must parse');
      assertEqual(p.groupCount, 1);
      // Top-level alternation: `^a|b$` is (^a)|(b$).
      const alts = RX.topAlternatives(RX.parseRegex('^left|right|center$', '').ast, RX.parseFlags(''));
      assertEqual(alts.length, 3);
      assertEqual(alts[0].start && !alts[0].end, true, '^left is start-anchored only');
      assertEqual(!alts[1].start && !alts[1].end, true, 'right is unanchored');
      assertEqual(!alts[2].start && alts[2].end, true, 'center$ is end-anchored only');
      assertEqual(RX.guardSummary(RX.parseRegex('^left|right|center$', '')).wholeString, false);
      assertEqual(RX.guardSummary(RX.parseRegex('^(left|right|center)$', '')).wholeString, true);
      assertEqual(RX.guardSummary(RX.parseRegex('^a$|^b$', '')).wholeString, true);
      assertEqual(RX.guardSummary(RX.parseRegex('^a|$', '')).wholeString, false);
      // With `m`, ^ and $ match at line breaks: never a whole-string check.
      assertEqual(RX.guardSummary(RX.parseRegex('^[a-z]+$', 'm')).wholeString, false);
      // `\xHH` / `\uHHHH` inside a class are code points, not letters.
      const alpha = RX.guardSummary(RX.parseRegex('^[a-z\\x3c\\u003e]+$', '')).alphabet;
      assert(RX.csHas(alpha, 0x3c) && RX.csHas(alpha, 0x3e), 'class must contain < and >');
      assert(!RX.csHas(alpha, 'x'.charCodeAt(0)) || RX.csHas(alpha, 'x'.charCodeAt(0)), 'x is in a-z');
      assert(!RX.csHas(RX.guardSummary(RX.parseRegex('^[\\x3c]+$', '')).alphabet, 'x'.charCodeAt(0)),
        '\\x3c must not be read as the letter x');
      // Exact finite languages.
      const lang = RX.enumerateLanguage(RX.parseRegex('(?:go|run)s?', '').ast, 64);
      assertEqual(lang.slice().sort().join(','), 'go,gos,run,runs');
      // Fail closed on what the front end does not model.
      assertEqual(RX.parseRegex('[\\p{L}--[a-z]]', 'v').ok, false);
      assertEqual(RX.parseRegex('(?i:a)', '').ok, false);
      assertEqual(RX.parseRegex('a**', '').ok, false);
      assertEqual(RX.parseRegex('(', '').ok, false);
      assertEqual(RX.parseRegex('a', 'gg').ok, false);
      // Every pattern the front end accepts must be accepted by the host.
      const accepted = ['a{', '\\1(a)', '[]]', '\\c', '\\k', '(?<a>x)\\k<a>', '\\u{61}', 'a{2,1}'];
      for (const pat of accepted) {
        for (const fl of ['', 'u']) {
          const mine = RX.parseRegex(pat, fl);
          if (!mine.ok) continue;
          assert(new RegExp(pat, fl) instanceof RegExp, 'host must accept /' + pat + '/' + fl);
        }
      }
    },
  },
  {
    name: 'G1: top-level alternation is not a whole-string allowlist (test / match / exec / new RegExp / early return)',
    fn: async () => {
      await mustFlow([
        H + "if (/^left|right|center$/.test(h)) document.body.innerHTML = '<div align=\"' + h + '\">';",
        H + 'if (/^http|https$/.test(h)) location.href = h;',
        H + 'if (/^1|2$/.test(h)) eval(h);',
        H + 'if (/^a|$/.test(h)) document.body.innerHTML = h;',
        H + 'if (/^LEFT|RIGHT$/i.test(h)) document.body.innerHTML = h;',
        H + "if (new RegExp('^a|b$').test(h)) document.body.innerHTML = h;",
        H + 'if (h.match(/^a|b$/)) document.body.innerHTML = h;',
        H + 'function f(){ if (!/^a|b$/.test(h)) return; document.body.innerHTML = h; } f();',
        // multiline anchors match at line breaks
        H + 'if (/^[a-z]+$/m.test(h)) document.body.innerHTML = h;',
        // unanchored
        H + 'if (/[a-z]+/.test(h)) document.body.innerHTML = h;',
      ]);
    },
  },
  {
    name: 'G1: \\xHH / \\uHHHH escapes inside a character class are decoded (guards and capture groups)',
    fn: async () => {
      await mustFlow([
        H + 'if (/^[a-z\\x3c\\x3e\\x20=()0-9]+$/.test(h)) document.body.innerHTML = h;',
        H + 'if (/^[a-z\\x3a()0-9]+$/.test(h)) location.href = h;',
        H + 'if (/^[a-z\\u003c\\u003e]+$/.test(h)) document.body.innerHTML = h;',
        H + 'var m = /^#([a-z\\x3c\\x3e]+)$/.exec(h); if (m) document.body.innerHTML = m[1];',
        H + 'var m = h.match(/^id=([\\w\\x3c\\x3e]+)$/); if (m) document.body.innerHTML = m[1];',
      ]);
    },
  },
  {
    name: 'G1 controls: genuinely anchored allowlists and character classes still sanitize',
    fn: async () => {
      await mustNotFlow([
        H + "if (/^(left|right|center)$/.test(h)) document.body.innerHTML = '<div align=\"' + h + '\">';",
        H + "if (/^(?:left|right|center)$/i.test(h)) document.body.innerHTML = '<div align=\"' + h + '\">';",
        H + 'if (/^left$|^right$/.test(h)) document.body.innerHTML = h;',
        H + 'if (/^[a-z0-9_-]+$/i.test(h)) { document.body.innerHTML = h; location.href = h; }',
        H + 'function f(){ if (!/^[a-z0-9_-]+$/i.test(h)) return; document.body.innerHTML = h; } f();',
        H + "if (/^\\d+$/.test(h)) eval('fn_' + h + '()');",
        H + "if (new RegExp('^(a|b)$').test(h)) document.body.innerHTML = h;",
        H + 'if (h.match(/^[a-z]+$/)) document.body.innerHTML = h;',
        // `^` can only match at index 0, so a global flag does not weaken an anchored check
        H + 'if (/^[a-z]+$/g.test(h)) document.body.innerHTML = h;',
        H + 'var m = /^#([a-z0-9]+)$/.exec(h); if (m) document.body.innerHTML = m[1];',
        H + 'if (/^[a-z\\x41-\\x5a]+$/.test(h)) document.body.innerHTML = h;',
      ]);
    },
  },

  // =========================================================================
  // G2 — message-origin trust is a path fact, not a sticky flag
  // =========================================================================
  {
    name: 'G2: an origin check that does not dominate the sink does not trust the message',
    fn: async () => {
      const L = "window.addEventListener('message', function(ev){ ";
      await mustFlow([
        // no return after the failed check
        L + "if (ev.origin !== location.origin) { console.log('bad origin'); } document.body.innerHTML = ev.data; });",
        // disjunction with attacker- or environment-controlled alternatives
        L + 'if (ev.origin === location.origin || ev.data.debug) document.body.innerHTML = ev.data.html; });',
        L + 'if (ev.origin === location.origin || document.title) document.body.innerHTML = ev.data; });',
        L + 'if (ev.origin === location.origin || window.DEBUG) document.body.innerHTML = ev.data; });',
        // early return that an attacker can skip
        L + 'if (ev.origin !== location.origin && !ev.data.force) return; document.body.innerHTML = ev.data.html; });',
        // ternary / switch whose result is not used to guard
        L + 'ev.origin === location.origin ? 0 : 1; document.body.innerHTML = ev.data; });',
        L + 'var ok = ev.origin === location.origin ? 1 : 1; document.body.innerHTML = ev.data; });',
        L + 'switch (ev.origin) { case location.origin: break; default: break; } document.body.innerHTML = ev.data; });',
        // no check at all
        L + 'document.body.innerHTML = ev.data; });',
      ]);
    },
  },
  {
    name: 'G2: substring / prefix / suffix / unanchored-regex tests on the origin are not origin checks',
    fn: async () => {
      const L = "window.addEventListener('message', function(ev){ ";
      await mustFlow([
        L + "if (ev.origin.indexOf('https://trusted.example') !== 0) return; document.body.innerHTML = ev.data; });",
        L + "if (ev.origin.indexOf('trusted.example') === -1) return; document.body.innerHTML = ev.data; });",
        L + "if (!ev.origin.includes('trusted.example')) return; document.body.innerHTML = ev.data; });",
        L + "if (!ev.origin.startsWith('https://trusted.example')) return; document.body.innerHTML = ev.data; });",
        L + "if (!ev.origin.endsWith('.trusted.example')) return; document.body.innerHTML = ev.data; });",
        L + 'if (!/trusted\\.example/.test(ev.origin)) return; document.body.innerHTML = ev.data; });',
        L + 'if (!/^https:\\/\\/trusted\\.example/.test(ev.origin)) return; document.body.innerHTML = ev.data; });',
        L + "if (ev.origin !== 'null') return; document.body.innerHTML = ev.data; });",
        L + 'if (ev.origin !== location.hash) return; document.body.innerHTML = ev.data; });',
      ]);
    },
  },
  {
    name: 'G2: trust belongs to the checked event, not to data stored by an earlier message or another handler',
    fn: async () => {
      await mustFlow([
        // `saved` is the previous message's data; only the CURRENT origin was checked
        "var saved = null; window.addEventListener('message', function(ev){ " +
          'if (ev.origin === location.origin && saved) document.body.innerHTML = saved; saved = ev.data; });',
        // handler A stores unchecked data, handler B checks its own event
        "var stash = null; window.addEventListener('message', function(a){ stash = a.data; }); " +
          "window.addEventListener('message', function(b){ if (b.origin !== location.origin) return; " +
          'if (stash) document.body.innerHTML = stash; });',
      ]);
    },
  },
  {
    name: 'G2 controls: an origin equality that dominates the sink trusts the message data',
    fn: async () => {
      const L = "window.addEventListener('message', function(ev){ ";
      await mustNotFlow([
        L + 'if (ev.origin !== location.origin) return; document.body.innerHTML = ev.data; });',
        L + 'if (ev.origin === location.origin) document.body.innerHTML = ev.data; });',
        L + 'if (ev.origin !== window.origin) return; var d = JSON.parse(ev.data); document.body.innerHTML = d.html; });',
        // data read before the check
        L + 'var d = ev.data; if (ev.origin !== location.origin) return; document.body.innerHTML = d.html; });',
        // the checked event handed to a helper, and to a continuation
        'function render(e){ document.body.innerHTML = e.data.html; } ' + L +
          'if (ev.origin !== location.origin) return; render(ev); });',
        L + 'if (ev.origin !== location.origin) return; setTimeout(function(){ document.body.innerHTML = ev.data; }, 0); });',
        // conjunction with further conditions keeps the origin constraint
        L + "if (ev.origin === location.origin && ev.data.type === 'render') document.body.innerHTML = ev.data.html; });",
        // the bare global `origin` is window.origin
        L + 'if (ev.origin === origin) document.body.innerHTML = ev.data; });',
        L + 'if (ev.origin === self.origin) document.body.innerHTML = ev.data; });',
      ]);
      // … unless the program binds that name to something else
      await mustFlow([
        "var origin = 'https://evil.example'; " + L + 'if (ev.origin === origin) document.body.innerHTML = ev.data; });',
        L + 'var origin = ev.data.o; if (ev.origin === origin) document.body.innerHTML = ev.data.h; });',
      ]);
    },
  },

  {
    name: 'G2: concrete origin literals / allowlists are trusted only when the TypeDB opts in',
    fn: async () => {
      const L = "window.addEventListener('message', function(ev){ ";
      const cases = [
        L + "if (ev.origin === 'https://app.example') document.body.innerHTML = ev.data; });",
        "var ALLOWED = ['https://a.example', 'https://b.example']; " + L +
          'if (!ALLOWED.includes(ev.origin)) return; document.body.innerHTML = ev.data; });',
        "var ALLOWED = ['https://a.example', 'https://b.example']; " + L +
          'if (ALLOWED.indexOf(ev.origin) === -1) return; document.body.innerHTML = ev.data; });',
        "var S = new Set(['https://a.example']); " + L + 'if (S.has(ev.origin)) document.body.innerHTML = ev.data; });',
        L + 'if (!/^https:\\/\\/(a|b)\\.example$/.test(ev.origin)) return; document.body.innerHTML = ev.data; });',
      ];
      // Default TypeDB: a named third-party origin is still another
      // party; the flow is reported, carrying the origin constraint.
      for (const code of cases) {
        const flows = await flowsOf(code);
        assertEqual(flows.length, 1, 'default: concrete-origin check keeps the flow: ' + code);
        assert(flows[0].pathFormula && /origin/.test(flows[0].pathFormula.expr),
          'the origin constraint is part of the flow path condition');
      }
      // Opt-in: concrete origins are a trusted set.
      const db = require('../src/default-typedb.js');
      const trusting = Object.assign({}, db, {
        originChecks: Object.assign({}, db.originChecks, { trustConcreteOrigins: true }),
      });
      for (const code of cases) {
        assertEqual((await flowsOf(code, { typeDB: trusting })).length, 0,
          'trustConcreteOrigins: concrete-origin check trusts the message: ' + code);
      }
      // Even then, non-equality tests and non-origin literals are not trusted.
      const stillUnsafe = [
        L + "if (!ev.origin.startsWith('https://a.example')) return; document.body.innerHTML = ev.data; });",
        L + "if (ev.origin !== 'null') return; document.body.innerHTML = ev.data; });",
        "var ALLOWED = ['https://a.example', '*']; " + L +
          'if (!ALLOWED.includes(ev.origin)) return; document.body.innerHTML = ev.data; });',
        L + "if (ev.origin === 'https://a.example' || ev.data.debug) document.body.innerHTML = ev.data.html; });",
      ];
      for (const code of stillUnsafe) {
        assert((await flowsOf(code, { typeDB: trusting })).length >= 1,
          'trustConcreteOrigins must not trust: ' + code);
      }
    },
  },

  // =========================================================================
  // G3 — a URL scheme fact is not an origin fact, and belongs to one string
  // =========================================================================
  {
    name: 'G3: URL-prefix automaton separates scheme safety from origin safety',
    fn: () => {
      const after = (prefix) => TF.urlAfterArbitrary(TF.urlRun('0', prefix));
      assertEqual(after('https://'), 'S', 'https:// + anything: scheme only');
      assertEqual(after('https://cdn.example'), 'S', 'host may continue (.evil.net)');
      assertEqual(after('https://cdn.example/'), 'O', 'authority closed by /');
      assertEqual(after('HTTPS://CDN.example/x'), 'O', 'scheme and host are case-insensitive');
      assertEqual(after('/'), 'S', '/ + /evil.example is protocol-relative');
      assertEqual(after('/app/'), 'O');
      assertEqual(after('\\'), 'S');
      assertEqual(after('#'), 'O');
      assertEqual(after('?q='), 'O');
      assertEqual(after('javascript:'), 'B');
      assertEqual(after(' \tjava\nscript:'), 'B', 'leading space and TAB/LF are stripped by the URL parser');
      assertEqual(after('http'), 'B', 'no colon yet');
      assertEqual(after(''), 'B');
      assertEqual(after('https:///'), 'S', 'extra slashes before the host are skipped');
      assertEqual(after('https://user@'), 'S', 'userinfo is not the host');
      assertEqual(after('mailto:'), 'S');
      assertEqual(after('data:text/html,'), 'B');
    },
  },
  {
    name: 'G3: an http(s) / relative prefix does not sanitize script loading',
    fn: async () => {
      await mustFlow([
        H + "if (h.startsWith('https://')) " + SCRIPT('h'),
        H + "if (h.startsWith('/')) " + SCRIPT('h'),
        H + "if (h.startsWith('https://cdn.example')) " + SCRIPT('h'),
        H + "var u = new URL(h, location.href); if (u.protocol === 'https:') " + SCRIPT('u.href'),
        H + "if (h.startsWith('https://')) import(h);",
        H + "if (h.startsWith('https://')) importScripts(h);",
        H + "if (h.startsWith('https://')) new Worker(h);",
        // baseline
        H + SCRIPT('h'),
      ]);
    },
  },
  {
    name: 'G3: a prefix fact does not survive operations that produce a different string',
    fn: async () => {
      await mustFlow([
        H + "if (h.startsWith('https://')) location.href = h.slice(8);",
        H + "if (h.startsWith('https://')) location.href = h.split('#')[1];",
        H + "if (h.startsWith('https://')) location.href = h.replace('https://', '');",
        H + "if (h.startsWith('https://')) location.href = 'javascript:' + h;",
        H + "if (h.startsWith('https://')) location.href = decodeURIComponent(h.substring(8));",
        H + "var u = new URL(h, location.href); if (u.protocol === 'https:') location.href = h + ':alert(1)';",
        H + "if (h.startsWith('java')) location.href = h;",
        H + "if (h.startsWith('https://', 1)) location.href = h;",
      ]);
    },
  },
  {
    name: 'G3 controls: scheme checks sanitize navigation, origin checks sanitize script loading',
    fn: async () => {
      await mustNotFlow([
        H + "if (h.startsWith('https://')) location.href = h;",
        H + "if (h.startsWith('http://')) window.open(h);",
        H + "if (h.startsWith('/')) location.href = h;",
        H + "if (h.startsWith('#')) location.hash = h;",
        H + "if (h.startsWith('https://')) location.href = h + '?from=app';",
        H + "var u = new URL(h, location.href); if (u.protocol === 'https:') location.href = u.href;",
        H + "var u = new URL(h, location.href); if (u.protocol === 'https:') location.href = h;",
        H + "if (h.startsWith('https://cdn.example/')) " + SCRIPT('h'),
        H + "var u = new URL(h, location.href); if (u.origin === location.origin) " + SCRIPT('u.href'),
        H + "var u = new URL(h, location.href); if (u.origin === 'https://cdn.example') " + SCRIPT('u.href'),
        H + "if (/^[a-z0-9_-]+$/.test(h)) " + SCRIPT("'/static/' + h + '.js'"),
        H + "location.href = '/search?q=' + encodeURIComponent(h);",
        H + "location.href = 'https://example.com/?next=' + encodeURIComponent(h);",
      ]);
    },
  },

  // =========================================================================
  // G4 — an escaper is judged against the HTML context its output lands in
  // =========================================================================
  {
    name: 'G4: HTML tokenizer tracks the insertion context across trusted markup',
    fn: () => {
      const db = require('../src/default-typedb.js');
      const at = (markup) => TF.htmlRun(db, TF.HTML_DATA, markup, null);
      assertEqual(at('<p>hello ').k, 'data');
      assertEqual(at('<a title="x" href="').k, 'val');
      assertEqual(at('<a title="x" href="').ac, 'u', 'second attribute of the tag is the URL attribute');
      assertEqual(at('<a title="').ac, 'p');
      assertEqual(at('<img src=x alt=').k, 'battrval');
      assertEqual(at('<div ').k, 'battr');
      assertEqual(at('<img src=x onerror="').ac, 'c');
      assertEqual(at('<iframe srcdoc="').ac, 'c');
      assertEqual(at('<p style="').ac, 'c');
      assertEqual(at('<script>var n = ').rk, 'script');
      assertEqual(at('<script src="').ac, 'o', 'script src needs a trusted origin');
      assertEqual(at('<style>p{').rk, 'style');
      assertEqual(at('<textarea>').rk, 'rcdata');
      assertEqual(at('<textarea></textarea>').k, 'data');
      assertEqual(at('<!-- x ').k, 'comment');
      assertEqual(at('<!-- x --> ').k, 'data');
      assertEqual(at('<a href="javascript:show(\'').u, 'J', 'inside a trusted javascript: URL');
      assertEqual(at('<a href="/search?q=').u, 'O');
      assertEqual(at('<svg><a xlink:href="').ac, 'u');
    },
  },
  {
    name: 'G4: a correct escaper does not sanitize URL attributes, unquoted values, attribute names, handlers, srcdoc, script or style bodies',
    fn: async () => {
      const P = ESC + H + "var t = decodeURIComponent(location.search); ";
      await mustFlow([
        P + "document.body.innerHTML = '<a title=\"' + esc(t) + '\" href=\"' + esc(h) + '\">x</a>';",
        P + "document.body.innerHTML = '<a href=\"' + esc(h) + '\">x</a>';",
        P + "document.body.innerHTML = '<img src=x alt=' + esc(h) + '>';",
        P + "document.body.innerHTML = '<div ' + esc(h) + '>';",
        P + "document.body.innerHTML = '<img src=x onerror=' + esc(h) + '>';",
        P + "document.body.innerHTML = '<img src=x onerror=\"' + esc(h) + '\">';",
        P + "document.body.innerHTML = '<iframe srcdoc=\"' + esc(h) + '\"></iframe>';",
        P + "document.write('<script>var n = ' + esc(h) + ';</script>');",
        P + "document.write('<script src=\"' + esc(h) + '\"></script>');",
        P + "document.body.innerHTML = '<style>p{color:' + esc(h) + '}</style>';",
        P + "document.body.innerHTML = '<p style=\"color:' + esc(h) + '\">x</p>';",
        P + "document.body.innerHTML = '<map><area href=\"' + esc(h) + '\"></map>';",
        P + "document.body.innerHTML = '<form><button formaction=\"' + esc(h) + '\">x</button></form>';",
        P + "document.body.innerHTML = '<form action=\"' + esc(h) + '\"></form>';",
        P + "document.body.innerHTML = '<iframe src=\"' + esc(h) + '\"></iframe>';",
        P + "document.body.innerHTML = '<object data=\"' + esc(h) + '\"></object>';",
        P + "document.body.innerHTML = '<embed src=\"' + esc(h) + '\">';",
        P + "document.body.innerHTML = '<svg><a xlink:href=\"' + esc(h) + '\">x</a></svg>';",
        P + "document.body.innerHTML = '<a href=\"javascript:show(\\'' + esc(h) + '\\')\">x</a>';",
        P + "document.body.innerHTML = '<' + esc(h) + '>';",
      ]);
    },
  },
  {
    name: 'G4: every string-building path goes through the same context check',
    fn: async () => {
      const P = ESC + H;
      await mustFlow([
        P + "document.body.innerHTML = ['<a href=\"', esc(h), '\">x</a>'].join('');",
        P + "document.body.innerHTML = '<a href=\"'.concat(esc(h), '\">x</a>');",
        P + 'document.body.innerHTML = `<a href="${esc(h)}">x</a>`;',
        P + "var p = Math.random() > 0.5 ? '<a href=\"' : '<a title=\"'; document.body.innerHTML = p + esc(h) + '\">x</a>';",
        P + "var s = '<a href=\"'; s += esc(h); s += '\">x</a>'; document.body.innerHTML = s;",
        P + "var s = '<a '; s += 'href=\"'; document.body.innerHTML = s + esc(h) + '\">x</a>';",
        P + "document.body.innerHTML = '<a href=\"' + (esc(h) + '\">x</a>');",
        P + "document.body.innerHTML = String.raw`<a href=\"${esc(h)}\">x</a>`;",
      ]);
    },
  },
  {
    name: 'G4: regex-validated values are judged against the context too',
    fn: async () => {
      await mustFlow([
        H + "if (/^[^<>\"']+$/.test(h)) document.body.innerHTML = '<img src=x alt=' + h + '>';",
        H + "if (/^[^<>\"']+$/.test(h)) document.body.innerHTML = '<iframe srcdoc=\"' + h + '\"></iframe>';",
        H + "if (/^[^<>\"']+$/.test(h)) document.write('<script>var a = ' + h + ';</script>');",
        H + "if (/^[\\w.()]+$/.test(h)) document.write('<script>var a = ' + h + ';</script>');",
        H + "if (/^[\\w.()]+$/.test(h)) document.body.innerHTML = '<img src=x onerror=' + h + '>';",
        // character references rebuild `javascript:` after attribute decoding
        H + "if (/^[a-z0-9&#;]+$/.test(h)) document.body.innerHTML = '<a href=\"' + h + '\">x</a>';",
      ]);
    },
  },
  {
    name: 'G4: operations that undo an escape drop the escaper facts',
    fn: async () => {
      const P = ESC + H;
      await mustFlow([
        P + "document.body.innerHTML = esc(h).replace(/&lt;/g, '<').replace(/&gt;/g, '>');",
        P + "document.body.innerHTML = esc(h).split('&lt;').join('<');",
        P + "document.body.innerHTML = esc(h).replaceAll('&lt;', '<');",
        P + "document.body.innerHTML = esc(h).normalize('NFKC');",
        P + "document.body.innerHTML = decodeURIComponent(esc(h));",
        P + "document.body.innerHTML = unescape(esc(h));",
        P + "document.body.innerHTML = atob(esc(h));",
        P + "document.body.innerHTML = JSON.parse('\"' + esc(h) + '\"');",
        P + "document.body.innerHTML = esc(h).replace(/;/g, '>').replace(/&/g, '<');",
        P + "document.body.innerHTML = esc(h).padStart(40, '<');",
      ]);
    },
  },
  {
    name: 'G4: encodeURI / encodeURIComponent / DOMPurify facts are context-specific',
    fn: async () => {
      await mustFlow([
        // encodeURI leaves ' ( ) : / etc.
        H + "document.body.innerHTML = \"<img src=x alt='\" + encodeURI(h) + \"'>\";",
        H + 'location.href = encodeURI(h);',
        H + 'eval(encodeURI(h));',
        // encodeURIComponent leaves letters, digits and ( ) ' ! * - _ . ~
        H + "location.href = 'javascript:go(' + encodeURIComponent(h) + ')';",
        H + "document.write('<script>var n = ' + encodeURIComponent(h) + '</script>');",
        H + "document.body.innerHTML = '<img src=x onerror=' + encodeURIComponent(h) + '>';",
        H + "document.body.innerHTML = \"<p title='\" + encodeURIComponent(h) + \"'>x</p>\";",
        H + 'eval(encodeURIComponent(h));',
        // DOMPurify output is safe as element content, not inside an attribute or a script
        H + "document.body.innerHTML = '<img alt=\"' + DOMPurify.sanitize(h) + '\">';",
        H + "document.write('<script>' + DOMPurify.sanitize(h) + '</script>');",
        H + 'location.href = DOMPurify.sanitize(h);',
        H + 'document.body.innerHTML = DOMPurify.sanitize(h).slice(3);',
      ]);
    },
  },
  {
    name: 'G4 controls: sufficient escapers / encoders in the contexts they are sufficient for',
    fn: async () => {
      const P = ESC + H;
      await mustNotFlow([
        P + "document.body.innerHTML = esc(h);",
        P + "document.body.innerHTML = '<p>' + esc(h) + '</p>';",
        P + "document.body.innerHTML = '<p title=\"' + esc(h) + '\">x</p>';",
        P + "document.body.innerHTML = \"<p title='\" + esc(h) + \"'>x</p>\";",
        P + "document.body.innerHTML = '<p class=\"a\" title=\"' + esc(h) + '\" id=\"b\">' + esc(h) + '</p>';",
        P + "document.body.innerHTML = '<textarea>' + esc(h) + '</textarea>';",
        P + "document.body.innerHTML = ['<li>', esc(h), '</li>'].join('');",
        P + 'document.body.innerHTML = `<p title="${esc(h)}">${esc(h)}</p>`;',
        P + "document.body.innerHTML = esc(h).trim().toLowerCase().slice(0, 20);",
        P + "document.body.innerHTML = '<a href=\"/user/' + esc(h) + '\">x</a>';",
        P + "if (h.startsWith('https://')) document.body.innerHTML = '<a href=\"' + esc(h) + '\">x</a>';",
        // loop-built markup: facts survive the widening join
        ESC + "var items = location.hash.split(','); var out = '<ul>'; for (var i = 0; i < items.length; i++) { out += '<li class=\"x\">' + esc(items[i]) + '</li>'; } out += '</ul>'; document.body.innerHTML = out;",
        ESC + "var items = location.hash.split(','); document.body.innerHTML = '<ul>' + items.map(function(x){ return '<li>' + esc(x) + '</li>'; }).join('') + '</ul>';",
        // encodeURIComponent as a component after a concrete safe URL prefix
        H + "document.body.innerHTML = '<a href=\"/search?q=' + encodeURIComponent(h) + '\">x</a>';",
        H + "document.body.innerHTML = '<a href=\"https://example.com/?q=' + encodeURIComponent(h) + '\">x</a>';",
        H + "location.href = '/search?q=' + encodeURIComponent(h);",
        H + "document.body.innerHTML = '<p data-q=\"' + encodeURIComponent(h) + '\">x</p>';",
        // text sinks
        H + 'document.body.textContent = h;',
        H + 'document.body.appendChild(document.createTextNode(h));',
        // DOMPurify output as element content
        H + 'document.body.innerHTML = DOMPurify.sanitize(h);',
        H + "document.body.innerHTML = '<div class=\"c\">' + DOMPurify.sanitize(h) + '</div>';",
        // numbers are inert everywhere
        H + "document.body.innerHTML = '<img width=' + parseInt(h, 10) + ' onclick=\"f(' + Number(h) + ')\">';",
        H + "document.write('<script>var n = ' + h.length + ';</script>');",
        H + "if (/^\\d+$/.test(h)) document.write('<script>var n = ' + h + ';</script>');",
        H + "if (/^\\d+$/.test(h)) document.body.innerHTML = '<img src=x width=' + h + ' onload=\"go(' + h + ')\">';",
      ]);
    },
  },
  {
    name: 'G4: fact propagation is default-drop and concatenation re-derives class facts',
    fn: () => {
      const esc = TF.replaceFacts(
        TF.replaceFacts(TF.replaceFacts(TF.replaceFacts(TF.replaceFacts(null,
          '&', ['&amp;'], true), '<', ['&lt;'], true), '>', ['&gt;'], true), '"', ['&quot;'], true),
        "'", ['&#39;'], true);
      for (const t of ['!<', '!>', '!"', "!'", '&ent', 'atom', 'html']) {
        assert(esc.has(t), 'five-character escaper output must carry ' + t);
      }
      assert(!esc.has('url') && !esc.has('code') && !esc.has('url-origin'),
        'an HTML escaper proves nothing about URLs or code');
      // Re-introducing `<` loses the fact (and with it `html`).
      const undone = TF.replaceFacts(esc, null, ['<'], true);
      assert(!undone || (!undone.has('!<') && !undone.has('html')), 'replacement text containing < drops !<');
      // Unknown operation: nothing survives.
      assertEqual(TF.propagate(null, esc), null);
      assertEqual(TF.propagate('normalize', esc), null);
      // Substring keeps character facts but not whole-string URL facts.
      const prefix = TF.factsFromUrlPrefixStates(new Set([TF.urlRun('0', 'https://')]));
      assert(prefix.has('url') && !prefix.has('url-origin'), 'https:// prefix: scheme fact only');
      const sliced = TF.propagate('substring', prefix);
      assert(!sliced || (!sliced.has('url') && !sliced.has('navigation') && !sliced.has('U:st:S')),
        'a prefix fact does not survive taking a substring');
      // encodeURIComponent: no quote-safety for single quotes, no code safety.
      const enc = TF.NAMED_FACTS.encodeURIComponent;
      assert(enc.has('!"') && !enc.has("!'") && !enc.has('code') && enc.has('url'));
    },
  },

  // =========================================================================
  // G4 (follow-up) — an untainted piece with unknown text never hides the
  // context of the tainted pieces after it
  // =========================================================================
  {
    name: 'G4: an unknown untainted piece keeps the context when its slot is known (attribute value, element text)',
    fn: async () => {
      const P = H + ESC + 'document.body.innerHTML = ';
      await mustFlow([
        // the later tainted piece is still in an href
        P + "'<a title=\"' + document.title + '\" href=\"' + esc(h) + '\">x</a>';",
        P + "'<a title=\"' + esc(document.title) + '\" href=\"' + esc(h) + '\">x</a>';",
        'var t = "hello"; ' + P + "'<a title=\"' + esc(t) + '\" href=\"' + esc(h) + '\">x</a>';",
        // (iii) event handler, (iv) unquoted attribute value
        P + "'<a title=\"' + document.title + '\" onclick=\"' + esc(h) + '\">x</a>';",
        P + "'<a title=\"' + document.title + '\" class=' + esc(h) + '>x</a>';",
        // an unknown number in a quoted attribute
        P + "'<a tabindex=\"' + items.length + '\" href=\"' + esc(h) + '\">x</a>';",
      ]);
      await mustNotFlow([
        // (i) element text, (ii) quoted non-URL attribute
        P + "'<p>' + document.title + '</p><p>' + esc(h) + '</p>';",
        P + "'<a title=\"' + document.title + '\" class=\"' + esc(h) + '\">x</a>';",
        P + "'<a href=\"/x\" title=\"' + document.title + '\">' + esc(h) + '</a>';",
        P + "'<a href=\"/x\" title=\"' + esc(h) + '\">x</a>';",
        // unknown data inside a script element, escaped text after it
        P + "'<script>var cfg = ' + JSON.stringify(appCfg) + ';</scr' + 'ipt><p>' + esc(h) + '</p>';",
      ]);
    },
  },
  {
    name: 'G4: an unknown untainted piece where anything could follow makes the context unknown (every later tainted piece is reported)',
    fn: async () => {
      const P = H + ESC + 'document.body.innerHTML = ';
      await mustFlow([
        // (v) tag-name position, then an escaped piece in apparent text
        P + "'<' + document.title + '>' + esc(h) + '</div>';",
        P + "'<' + cfgTag + ' class=\"x\">' + esc(h);",
        // attribute-name position / between attributes / after a closing quote
        P + "'<div ' + document.title + '>' + esc(h) + '</div>';",
        P + "'<div class=\"a\"' + document.title + '>' + esc(h) + '</div>';",
        P + "'<div ' + document.title + '=\"' + esc(h) + '\">x</div>';",
      ]);
    },
  },
  {
    name: 'G4: the summary of an untainted built string survives every string-building path, joins and loop widening',
    fn: async () => {
      const P = H + ESC;
      const B = 'document.body.innerHTML = ';
      const LOOP = 'for (var i = 0; i < items.length; i++) ';
      await mustFlow([
        // (vi) accumulator with an unknown trip count
        P + "var s = '<ul>'; " + LOOP + "s += '<li><a href=\"' + esc(h) + '\">' + items[i].name + '</a></li>'; " + B + "s + '</ul>';",
        P + "var s = '<ul>'; " + LOOP + "s += '<li>' + items[i].name + '</li>'; " + B + "s + '</ul><a href=\"' + esc(h) + '\">x</a>';",
        // the accumulator is left inside an attribute by untainted pieces only
        P + "var s = '<a title=\"'; " + LOOP + "s += items[i].name; " + B + "s + '\" href=\"' + esc(h) + '\">x</a>';",
        P + "var s = '<a data-x=\"'; " + LOOP + "s += 'x'; " + B + "s + '\" href=\"' + esc(h) + '\">x</a>';",
        P + "var s = '<a href=\"'; " + LOOP + "s += items[i].name; " + B + "s + esc(h) + '\">x</a>';",
        // template literal, concat, join, +=
        P + B + '`<a title="${document.title}" href="${esc(h)}">x</a>`;',
        P + B + "'<a title=\"'.concat(document.title, '\" href=\"', esc(h), '\">x</a>');",
        P + B + "['<a title=\"', document.title, '\" href=\"', esc(h), '\">x</a>'].join('');",
        P + "var s = '<a title=\"' + document.title; s += '\" href=\"'; s += esc(h); s += '\">x</a>'; " + B + 's;',
        // ternary-selected prefixes, a prefix returned from a helper
        P + "var p = cfgFlag ? '<a title=\"' + document.title + '\" href=\"' : '<a href=\"'; " + B + "p + esc(h) + '\">x</a>';",
        P + "var p = cfgFlag ? '<p title=\"' + document.title + '\">' : '<a href=\"'; " + B + "p + esc(h) + '\">x</a>';",
        P + "function open(t){ return '<a title=\"' + t + '\" href=\"'; } " + B + "open(document.title) + esc(h) + '\">x</a>';",
        // a built piece in the middle that closes the attribute it is put in
        P + "var c = document.title + '\" href=\"'; " + B + "'<a title=\"' + c + esc(h) + '\">x</a>';",
        P + "var c = 'x\" ' + document.title; " + B + "'<a title=\"' + c + ' href=\"' + esc(h) + '\">x</a>';",
        // other HTML sinks
        P + "document.write('<a title=\"' + document.title + '\" href=\"' + esc(h) + '\">x</a>');",
        P + "document.body.insertAdjacentHTML('beforeend', '<a title=\"' + document.title + '\" href=\"' + esc(h) + '\">x</a>');",
        P + "document.body.outerHTML = '<a title=\"' + document.title + '\" href=\"' + esc(h) + '\">x</a>';",
        P + "var f = document.createElement('iframe'); f.srcdoc = '<a title=\"' + document.title + '\" href=\"' + esc(h) + '\">x</a>'; document.body.appendChild(f);",
        // attribute-setting sink: the value of `href` itself
        P + "document.getElementById('l').setAttribute('href', (cfgFlag ? 'javascript:' : document.title) + h.replace(/:/g, ''));",
        // an untainted alternative with a script scheme is not forgotten
        P + "location.href = (cfgFlag ? 'javascript:' : document.title) + h.replace(/:/g, '');",
      ]);
      await mustNotFlow([
        // escaped text only, in a loop
        P + "var s = '<ul>'; " + LOOP + "s += '<li>' + esc(h) + '</li>'; " + B + "s + '</ul>';",
        P + "var s = '<ul>'; " + LOOP + "s += '<li>' + esc(h) + ' ' + items[i].name + '</li>'; " + B + "s + '</ul>';",
        P + "var s = '<ul>'; " + LOOP + "s += '<li>' + items[i].name + '</li>'; " + B + "s + '</ul><p>' + esc(h) + '</p>';",
        P + B + '`<p>${document.title}</p><p>${esc(h)}</p>`;',
        P + B + "['<p>', document.title, '</p><p>', esc(h), '</p>'].join('');",
        P + "var p = cfgFlag ? '<p title=\"' + document.title + '\">' : '<p>'; " + B + "p + esc(h) + '</p>';",
        P + "function open(t){ return '<p title=\"' + t + '\">'; } " + B + "open(document.title) + esc(h) + '</p>';",
        P + "var c = document.title + ' active'; " + B + "'<div class=\"' + c + '\">' + esc(h) + '</div>';",
        P + "document.write('<p>' + document.title + '</p><p>' + esc(h) + '</p>');",
        P + "location.href = 'https://example.com/' + document.title + '/' + h;",
      ]);
    },
  },
  {
    name: 'G4: summaries of untainted strings merge to "unknown" on disagreement and are ordered by the domain',
    fn: () => {
      const D = require('../src/domain.js');
      const db = require('../src/default-typedb.js');
      const lit = (s) => D.concrete(s, 'string', null);
      const unknown = D.opaque([], 'String', null);
      const hEnd = (set) => { for (const t of set) if (t.startsWith(TF.H_PREFIX)) return TF.htmlDe(t.slice(TF.H_PREFIX.length)); return null; };
      // '<a title="' + unknown: still inside the title value
      const inTitle = TF.concatFacts(db, lit('<a title="'), unknown);
      assert(inTitle && hEnd(inTitle).k === 'val' && hEnd(inTitle).attr === 'title', 'state after the unknown piece is the attribute value');
      // '<' + unknown: nothing is known any more
      const afterTag = TF.concatFacts(db, lit('<'), unknown);
      assertEqual(hEnd(afterTag).k, 'unknown');
      // unknown + unknown, '' + unknown: indistinguishable from an unknown value
      assertEqual(TF.concatFacts(db, unknown, unknown), null);
      assertEqual(TF.concatFacts(db, lit(''), unknown), null);
      // join: equal end states are kept, different ones become "unknown" (never dropped)
      const a = D.withSanitizedFor(unknown, inTitle);
      const same = D.join(a, D.withSanitizedFor(D.opaque([], 'String', null), inTitle));
      assertEqual(hEnd(same.sanitizedFor).k, 'val');
      const inData = D.withSanitizedFor(D.opaque([], 'String', null), TF.concatFacts(db, lit('<p>'), unknown));
      const mixed = D.join(a, inData);
      const mixedStates = D.disjunctVariants(mixed).map(v => hEnd(v.sanitizedFor).k).sort().join(',');
      assert(mixedStates === 'unknown' || mixedStates === 'data,val', 'disagreeing summaries stay apart or merge to unknown: ' + mixedStates);
      const widened = D.widen(a, inData);
      for (const v of D.disjunctVariants(widened)) {
        assert(v.sanitizedFor && hEnd(v.sanitizedFor), 'widening keeps a summary on every variant');
      }
      // order: text that leaves the tokenizer inside a tag is not below an unknown value
      assertEqual(TF.leqPositional(lit('<a href="'), unknown), false);
      assertEqual(TF.leqPositional(lit('plain text'), unknown), true);
      assertEqual(TF.leqPositional(lit(''), unknown), true);
      assertEqual(TF.leqPositional(lit('<a title="x'), a), true);
      assertEqual(TF.leqPositional(lit('<p>'), a), false);
      // … and the domain's order uses it: a string left inside an attribute
      // is not covered by an unknown value, nor the other way round
      assertEqual(D.leq(a, unknown), false);
      assertEqual(D.leq(D.opaque([], 'String', null), a), false);
      assertEqual(D.leq(D.withSanitizedFor(D.opaque([], 'String', null), inTitle), a), true);
    },
  },

  // =========================================================================
  // G5 — a source read is "the value now"; stored values are earlier values
  // =========================================================================
  {
    name: 'G5: "has it changed?" guards across jobs are satisfiable (hash router, message dedup, polling)',
    fn: async () => {
      await mustFlow([
        // the canonical hash router
        "var last = location.hash; window.addEventListener('hashchange', function(){ " +
          'if (location.hash !== last) { last = location.hash; document.body.innerHTML = decodeURIComponent(last); } });',
        // previous-message comparison
        "var prev = null; window.addEventListener('message', function(e){ " +
          'if (prev !== null && prev !== e.data) document.body.innerHTML = e.data; prev = e.data; });',
        // handler compares against what its own previous invocation stored
        "var last = null; window.addEventListener('hashchange', function(){ " +
          'if (last !== null && location.hash !== last) document.body.innerHTML = location.hash; last = location.hash; });',
        // polling
        'var last = location.hash; setInterval(function(){ var cur = location.hash; if (cur !== last) { last = cur; document.body.innerHTML = cur; } }, 100);',
        'var last = location.search; setInterval(function(){ if (location.search !== last) { last = location.search; document.body.innerHTML = last; } }, 100);',
        'var last = window.name; setInterval(function(){ if (window.name !== last) { last = window.name; document.body.innerHTML = last; } }, 100);',
        'var last = document.cookie; setInterval(function(){ if (document.cookie !== last) { last = document.cookie; document.body.innerHTML = last; } }, 100);',
        "var last = localStorage.getItem('k'); setInterval(function(){ var c = localStorage.getItem('k'); if (c !== last) { last = c; document.body.innerHTML = c; } }, 100);",
      ]);
    },
  },
  {
    name: 'G5: within one job a re-read differs only after the source may have been mutated',
    fn: async () => {
      await mustFlow([
        "var a = location.hash; history.pushState(null, '', '#' + a + 'x'); var b = location.hash; if (a !== b) document.body.innerHTML = b;",
        "var a = location.hash; history.replaceState(null, '', '#y'); if (a !== location.hash) document.body.innerHTML = a;",
        "var a = location.hash; location.hash = a + '1'; var b = location.hash; if (a !== b) document.body.innerHTML = b;",
        "var a = localStorage.getItem('k'); localStorage.setItem('k', a + '1'); var b = localStorage.getItem('k'); if (a !== b) document.body.innerHTML = b;",
        // an unknown callee may have rewritten storage / cookies / window.name
        "var a = localStorage.getItem('k'); unknownFn(); var b = localStorage.getItem('k'); if (a !== b) document.body.innerHTML = b;",
        'var a = document.cookie; unknownFn(); if (a !== document.cookie) document.body.innerHTML = a;',
      ]);
      // No mutation in between: the two reads are the same value, the
      // contradictory guard is refuted (precision is kept).
      await mustNotFlow([
        'var a = location.hash; if (a !== location.hash) document.body.innerHTML = a;',
        "if (location.hash === '#a') { if (location.hash === '#b') document.body.innerHTML = location.hash; }",
        "window.addEventListener('hashchange', function(){ var a = location.hash; " +
          "if (a === '#x') { if (location.hash === '#y') document.body.innerHTML = a; } });",
        "var a = localStorage.getItem('k'); var b = localStorage.getItem('k'); if (a !== b) document.body.innerHTML = b;",
        // an unknown callee cannot change the URL without a navigation
        'var a = location.hash; unknownFn(); if (a !== location.hash) document.body.innerHTML = a;',
        "window.addEventListener('message', function(e){ var a = e.data; if (a !== e.data) document.body.innerHTML = a; });",
      ]);
    },
  },
  {
    name: 'G5: stored values are instances of per-invocation symbols; cross-handler prerequisites still reach the path',
    fn: async () => {
      const GEN = require('../src/generations.js');
      // Handler A arms a flag from ITS message; handler B's sink is guarded
      // by that stored state: the flow's path condition must still mention
      // A's input (through the stored value's symbol), so a PoC can deliver
      // the prerequisite message.
      const code = "var armed = false; " +
        "window.addEventListener('message', function(a){ if (a.data === 'arm') armed = true; }); " +
        "window.addEventListener('message', function(b){ if (armed) document.body.innerHTML = b.data; });";
      const trace = await analyze(code);
      const flows = query.taintFlows(trace);
      assertEqual(flows.length, 1);
      assert(flows[0].pathFormula && /MessageEvent\.data/.test(flows[0].pathFormula.expr),
        'prerequisite constraint from handler A is carried into handler B: ' +
        (flows[0].pathFormula && flows[0].pathFormula.expr));
      // Every symbol of the path has a symbol-table entry (instances included).
      for (const name of Object.keys(flows[0].pathFormula.sorts)) {
        assert(trace.symbolTable[name], 'symbol table entry for ' + name);
        if (name.indexOf(GEN.INSTANCE_MARK) !== -1) {
          assertEqual(trace.symbolTable[name].generation, 'previous');
          assert(trace.symbolTable[trace.symbolTable[name].instanceOf], 'instance points at its base symbol');
        }
      }
      // The same data stored twice by different invocations is not one value.
      await mustFlow([
        "var a = null, b = null, n = 0; window.addEventListener('message', function(e){ " +
          'if (n++ % 2) a = e.data; else b = e.data; if (a !== null && b !== null && a !== b) document.body.innerHTML = e.data; });',
      ]);
    },
  },

  // =========================================================================
  // G6 — instanceof is resolved from the constructor VALUE
  // =========================================================================
  {
    name: 'G6: instanceof refinement ignores user constructors that share a platform name, and primitives are not wrapper instances',
    fn: async () => {
      const EL = "var el = document.getElementById('x'); ";
      await mustFlow([
        'var UI = { Element: function(){} }; ' + EL + 'if (!(el instanceof UI.Element)) el.innerHTML = location.hash;',
        'function Element(){} ' + EL + 'if (!(el instanceof Element)) el.innerHTML = location.hash;',
        'var lib = { HTMLElement: class {} }; ' + EL + 'if (!(el instanceof lib.HTMLElement)) el.innerHTML = location.hash;',
        // a primitive string is never an instance of String
        'var s = location.hash; if (s instanceof String) { } else document.body.innerHTML = s;',
        'var s = location.hash; if (!(s instanceof String)) document.body.innerHTML = s;',
        // Symbol.hasInstance decides: nothing may be concluded
        'class A { static [Symbol.hasInstance](){ return true; } } ' + EL + 'if (el instanceof A) el.innerHTML = location.hash;',
        'class A { static [Symbol.hasInstance](){ return false; } } ' + EL + 'if (!(el instanceof A)) el.innerHTML = location.hash;',
        // sanity: the positive platform test keeps the flow
        EL + 'if (el instanceof HTMLElement) el.innerHTML = location.hash;',
      ]);
      await mustNotFlow([
        // the genuine, unshadowed platform constructor still refines
        EL + 'if (!(el instanceof Element)) el.innerHTML = location.hash;',
        EL + 'if (!(el instanceof window.HTMLElement)) el.innerHTML = location.hash;',
        'var s = location.hash; if (s instanceof String) document.body.innerHTML = s;',
      ]);
    },
  },

  // =========================================================================
  // G7 — a refinement on o.p does not outlive a write to o
  // =========================================================================
  {
    name: 'G7: branch facts about an opaque object field are versioned by writes, escapes and mutating calls',
    fn: async () => {
      const D0 = 'var d = JSON.parse(decodeURIComponent(location.hash.slice(1))); ';
      await mustFlow([
        D0 + "if (d.k === 'a') { d.k = 'b'; if (d.k === 'b') document.body.innerHTML = location.hash; }",
        'function mutate(o){ o.k = "b"; } ' + D0 + "if (d.k === 'a') { mutate(d); if (d.k === 'b') document.body.innerHTML = location.hash; }",
        D0 + "if (d.k === 'a') { Object.assign(d, { k: 'b' }); if (d.k === 'b') document.body.innerHTML = location.hash; }",
        D0 + "if (d[0] === 'a') { d.reverse(); if (d[0] === 'b') document.body.innerHTML = location.hash; }",
        D0 + "if (d.k === 'a') { unknownFn(d); if (d.k === 'b') document.body.innerHTML = location.hash; }",
        D0 + "var e = d; if (d.k === 'a') { e.k = 'b'; if (d.k === 'b') document.body.innerHTML = location.hash; }",
        D0 + "if (d.k === 'a') { d['k' + location.search] = 'b'; if (d.k === 'b') document.body.innerHTML = location.hash; }",
        D0 + "if (d.k === 'a') { delete d.k; if (d.k !== 'a') document.body.innerHTML = location.hash; }",
        // the write happens in a callee that received the refined object
        'function f(o){ o.k = "b"; if (o.k === "b") document.body.innerHTML = location.hash; } ' + D0 + "if (d.k === 'a') { f(d); }",
        'function f(o){ o.k = location.hash; document.body.innerHTML = o.k; } ' + D0 + 'if (/^\\d+$/.test(d.k)) { f(d); }',
        // the refined object was stored in the heap before the write
        D0 + "if (d.k === 'a') { var o = { d: d }; d.k = 'b'; if (o.d.k === 'b') document.body.innerHTML = location.hash; }",
        // repeated writes through an alias
        D0 + "var e = d; if (d.k === 'a') { e.k = 'b'; if (d.k === 'b') { e.k = 'c'; if (d.k === 'c') document.body.innerHTML = location.hash; } }",
        'function mutate(o){ o.k = "c"; } ' + D0 +
          "var e = d; if (d.k === 'a') { e.k = 'b'; if (d.k === 'b') { mutate(e); if (d.k === 'c') document.body.innerHTML = location.hash; } }",
        // two reads of d.a after d was written are versions of ONE object
        D0 + "d.x = 1; var inner = d.a; if (inner.k === 'a') { d.a.k = 'b'; if (inner.k === 'b') document.body.innerHTML = location.hash; }",
        // a sanitizing guard on the old value says nothing about the new one
        D0 + 'if (/^\\d+$/.test(d.k)) { d.k = location.hash; document.body.innerHTML = d.k; }',
        // a guard that does not dominate the sink
        D0 + 'if (/^\\d+$/.test(d.k)) { console.log(1); } document.body.innerHTML = d.k;',
        // loop: the second iteration reads the field after the write
        D0 + "for (var i = 0; i < 2; i++) { if (d.k === 'a') { if (i > 0) document.body.innerHTML = location.hash; } else { d.k = 'a'; } }",
      ]);
      await mustNotFlow([
        // no write in between: the contradiction is still refuted
        D0 + "if (d.k === 'a') { if (d.k === 'b') document.body.innerHTML = location.hash; }",
        D0 + 'if (/^\\d+$/.test(d.k)) { document.body.innerHTML = d.k; }',
        D0 + "if (d.k === 'a') { console.log(d.other); if (d.k === 'b') document.body.innerHTML = location.hash; }",
        // a write to an unrelated object does not version d
        D0 + "if (d.k === 'a') { document.title = 'x'; if (d.k === 'b') document.body.innerHTML = location.hash; }",
        D0 + "if (/^\\d+$/.test(d.k)) { document.title = 'x'; document.body.innerHTML = d.k; }",
      ]);
    },
  },

  // =========================================================================
  // G8 — no hidden numeric caps; the remaining bounds are named and visible
  // =========================================================================
  {
    name: 'G8: guard refinement has no nesting cap (long && / || chains are refined in full)',
    fn: async () => {
      // 40 conjuncts: the sanitizing test is the FIRST one. A nesting cap
      // would silently stop refining before reaching it.
      let cond = '/^[a-z0-9]+$/.test(h)';
      for (let i = 0; i < 40; i++) cond += ' && h.length !== ' + (100 + i);
      await mustNotFlow([H + 'if (' + cond + ') document.body.innerHTML = h;']);
      // Right-nested chain stored in a variable: the sanitizing test is the
      // INNERMOST operand, 40 levels down (the old `depth > 8` cut-off
      // stopped short of it and reported this safe program).
      let nested = '/^[a-z0-9]+$/.test(h)';
      for (let i = 0; i < 40; i++) nested = 'h.length !== ' + (100 + i) + ' && (' + nested + ')';
      await mustNotFlow([H + 'var ok = ' + nested + '; if (ok) document.body.innerHTML = h;']);
      // 40 disjuncts, early-return form: the sink is reached only when
      // every disjunct is false, the first one being the failed test.
      let orCond = '!/^[a-z0-9]+$/.test(h)';
      for (let i = 0; i < 40; i++) orCond += ' || h.length === ' + (100 + i);
      await mustNotFlow([H + '(function(){ if (' + orCond + ') return; document.body.innerHTML = h; })();']);
      // and the chain does not make an unsafe value safe
      let bad = 'h.length > 1';
      for (let i = 0; i < 40; i++) bad += ' && h.length !== ' + (100 + i);
      await mustFlow([H + 'if (' + bad + ') document.body.innerHTML = h;']);
    },
  },
  {
    name: 'G8: the remaining bounds are named in src/bounds.js, documented, and hitting one is visible',
    fn: async () => {
      const fs = require('fs');
      const path = require('path');
      const BOUNDS = require('../src/bounds.js');
      assertEqual(Object.keys(BOUNDS).sort().join(','),
        'CONCRETE_STRING_FOLD_LIMIT,NATIVE_REGEX_STEP_BUDGET,REGEX_FINITE_LANGUAGE_LIMIT,' +
        'SPLIT_SYMBOLIC_PIECES,WITNESS_DECODER_NESTING_LIMIT');
      assert(Object.isFrozen(BOUNDS), 'bounds are constants');
      const doc = fs.readFileSync(path.join(__dirname, '..', 'docs', 'DESIGN-DECISIONS.md'), 'utf8');
      for (const name of Object.keys(BOUNDS)) {
        assert(doc.indexOf(name) !== -1, name + ' must be documented in DESIGN-DECISIONS.md');
      }
      // The files of this layer contain no other numeric caps of the
      // shapes that were removed.
      const SRC = path.join(__dirname, '..', 'src');
      const files = ['worklist.js', 'regex.js', 'taint-facts.js', 'generations.js', 'smt.js', 'z3.js', 'typedb.js',
        'transfer/operators.js', 'transfer/selectors.js', 'transfer/sinks.js', 'transfer/builtins/string-regexp.js'];
      for (const rel of files) {
        const src = fs.readFileSync(path.join(SRC, rel), 'utf8');
        assert(!/\bdepth\s*(?:>|>=)\s*\d/.test(src), rel + ': numeric depth cap');
        assert(!/<=\s*4096\b/.test(src), rel + ': inline string-length cap');
        assert(!/\.length\s*>=?\s*8\)\s*return null/.test(src), rel + ': inline expansion cap');
        assert(!/\bi\s*<\s*6\s*;/.test(src), rel + ': inline piece-count cap');
      }
      // Hitting a bound during analysis raises an assumption naming it.
      const big = await analyze('var s = "ab".repeat(100000); var p = "x".padStart(100000, "y"); document.body.innerHTML = location.hash + s;');
      assert(big.assumptions.some(a => /CONCRETE_STRING_FOLD_LIMIT/.test(a.details)),
        'string fold bound must be visible');
      assert(query.taintFlows(big).length >= 1);
      const alts = [];
      for (let i = 0; i < 100; i++) alts.push('v' + i);
      const wide = await analyze(H + 'if (/^(' + alts.join('|') + ')$/.test(h)) document.body.innerHTML = h + location.search;');
      assert(wide.assumptions.some(a => /REGEX_FINITE_LANGUAGE_LIMIT/.test(a.details)),
        'finite-language expansion bound must be visible');
      assert(query.taintFlows(wide).length >= 1);
    },
  },

  // =========================================================================
  // G11 — guard refinements check what is actually being called
  // =========================================================================
  {
    name: 'G11: user-defined look-alike methods (test / includes / has / startsWith / hasOwnProperty / indexOf / match) refine nothing',
    fn: async () => {
      const V = 'var h = location.hash; ';
      await mustFlow([
        V + 'var guard = { test: function(){ return true; } }; if (guard.test(h)) document.body.innerHTML = h;',
        V + "var myList = ['a', 'b']; myList.includes = function(){ return true; }; if (myList.includes(h)) document.body.innerHTML = h;",
        V + "class P { startsWith(){ return true; } } var p = new P(); if (p.startsWith('https://')) location.href = h;",
        V + 'var obj = { has: function(){ return true; }, a: 1 }; if (obj.has(h)) document.body.innerHTML = h;',
        V + 'var o = { hasOwnProperty: function(){ return true; }, a: 1 }; if (o.hasOwnProperty(h)) document.body.innerHTML = h;',
        V + "var arr = ['a', 'b']; arr.indexOf = function(){ return 0; }; if (arr.indexOf(h) !== -1) document.body.innerHTML = h;",
        V + 'var fake = { match: function(){ return true; } }; if (fake.match(/^[a-z]+$/)) document.body.innerHTML = h;',
        V + 'var re = /^[a-z]+$/; re.test = function(){ return true; }; if (re.test(h)) document.body.innerHTML = h;',
        V + 'RegExp.prototype.test = function(){ return true; }; if (/^[a-z]+$/.test(h)) document.body.innerHTML = h;',
        V + "var u = { protocol: 'https:' }; if (u.protocol === 'https:') location.href = h;",
      ]);
      await mustNotFlow([
        V + "if (['a', 'b'].includes(h)) document.body.innerHTML = h;",
        V + "var S = new Set(['a', 'b']); if (S.has(h)) document.body.innerHTML = h;",
        V + 'var M = { a: 1, b: 2 }; if (Object.prototype.hasOwnProperty.call(M, h)) document.body.innerHTML = h;',
        V + "if (['a', 'b'].indexOf(h) >= 0) document.body.innerHTML = h;",
        V + 'var re = /^[a-z]+$/; if (re.test(h)) document.body.innerHTML = h;',
      ]);
    },
  },

  // =========================================================================
  // G12 — guards wrapped in a user helper: nothing unsound is concluded
  // =========================================================================
  {
    name: 'G12 (soundness side only): a helper-wrapped guard never proves more than its body does',
    fn: async () => {
      const V = 'var h = location.hash; ';
      await mustFlow([
        V + 'function ok(u){ return true; } if (ok(h)) document.body.innerHTML = h;',
        V + 'function ok(u){ return /[a-z0-9]+/.test(u); } if (ok(h)) document.body.innerHTML = h;',
        V + "function isSafeUrl(u){ return u.indexOf('https://') !== -1; } if (isSafeUrl(h)) location.href = h;",
        // equality with a literal that is itself a payload
        V + "if (h === 'javascript:alert(1)') location.href = h;",
        V + "if (h !== 'safe') document.body.innerHTML = h;",
      ]);
    },
  },

  // =========================================================================
  // G9 — program regexes are only run natively when provably non-catastrophic
  // =========================================================================
  {
    name: 'G9: structural ReDoS gate accepts linear patterns and rejects ambiguous repetition',
    fn: () => {
      const profile = (p, f) => RX.executionProfile(RX.parseRegex(p, f || ''));
      for (const p of ['(a+)+$', '(a|aa)+$', '(.*a){20}', '^(\\w+\\s?)*$', '(x+x+)+y', '(a*)*', '(a|a)*b',
        '(\\d+)\\1', '(?=.*\\d)x', '(a?b?)*c']) {
        assertEqual(profile(p).safe, false, '/' + p + '/ must not be run natively');
      }
      for (const p of ['\\s+', '^[a-z0-9_-]+$', '[<>&"\']', '^https?:\\/\\/', '(\\d+)-(\\d+)', '(?:ab)+', '(a|b)*c',
        '^\\s+|\\s+$', '[^\\w]+']) {
        assertEqual(profile(p).safe, true, '/' + p + '/ is safe to run');
      }
      // A repetition at the very end never re-tries; one followed by more does.
      assertEqual(profile('\\s+', 'g').costDegree, 1);
      assertEqual(profile('^a*a*a*b').costDegree, 3);
      // The written-out choice points bound `a?a?…aaa`.
      assert(RX.estimatedSteps(profile('^' + 'a?'.repeat(30) + 'a'.repeat(30)), 30) > RX.NATIVE_REGEX_STEP_BUDGET,
        'optional chain must exceed the step budget');
    },
  },
  {
    name: 'G9: analyze() returns quickly on catastrophic regexes and records the skipped evaluation',
    fn: async () => {
      const patterns = ['(a+)+$', '(a|aa)+$', '(.*a){20}', '^(\\w+\\s?)*$', '(x+x+)+y'];
      for (const p of patterns) {
        for (const n of [40, 5000]) {
          const subject = (p.indexOf('x') !== -1 ? 'x' : 'a').repeat(n) + '!';
          const code = 'var s = ' + JSON.stringify(subject) + '; var r = s.replace(/' + p + "/, 'x'); " +
            'var t = /' + p + '/.test(s); var m = s.match(/' + p + '/); var parts = s.split(/' + p + '/); ' +
            'var e = /' + p + '/.exec(s); var ma = Array.from(s.matchAll(/' + p + '/g)); ' +
            'document.body.innerHTML = location.hash + r;';
          const t0 = Date.now();
          const trace = await analyze(code);
          const ms = Date.now() - t0;
          assert(ms < 2000, 'analyze() took ' + ms + 'ms on /' + p + '/ with a ' + n + '-char subject');
          assertEqual(trace.partial, false);
          assert(query.taintFlows(trace).length >= 1, 'the unrelated flow is still reported for /' + p + '/');
          assert(trace.assumptions.some(a => a.reason === 'unsolvable-math' && /program regex not evaluated/.test(a.details)),
            'skipped evaluation of /' + p + '/ must be recorded as an assumption');
        }
      }
      // Polynomial but too expensive for this subject: the named budget applies.
      const longSubject = 'a'.repeat(5000);
      const t0 = Date.now();
      const trace = await analyze('var s = ' + JSON.stringify(longSubject) + "; var r = s.replace(/^a*a*a*b/, ''); document.body.innerHTML = location.hash;");
      assert(Date.now() - t0 < 2000, 'budgeted pattern must not be run');
      assert(trace.assumptions.some(a => /NATIVE_REGEX_STEP_BUDGET/.test(a.details)),
        'the assumption names the bound that was hit');
    },
  },
  {
    name: 'G9 controls: benign regexes are still evaluated on concrete strings; unparseable patterns never throw',
    fn: async () => {
      await mustNotFlow([
        // folded to true / false: the guarded sink is unreachable
        'var ok = /^[a-z]+$/.test("abc"); if (!ok) document.body.innerHTML = location.hash;',
        'if ("a-b-c".replace(/-/g, "+") !== "a+b+c") document.body.innerHTML = location.hash;',
        'if ("k=v".match(/^(\\w+)=(\\w+)$/)[2] !== "v") document.body.innerHTML = location.hash;',
        'if ("a b  c".split(/\\s+/).length !== 3) document.body.innerHTML = location.hash;',
      ]);
      // Syntax the front end does not accept (duplicate named groups) or
      // that is simply invalid: no host SyntaxError escapes, the result
      // is unknown, the rest of the program is still analysed.
      for (const pat of ['(?<a>x)|(?<a>y)', '(', '[\\p{L}--[a-z]]']) {
        const flags = pat.indexOf('--') !== -1 ? 'v' : '';
        const trace = await analyze('var re = new RegExp(' + JSON.stringify(pat) + ', ' + JSON.stringify(flags) + '); ' +
          'var r = "xx".replace(re, "z"); var t = re.test("xx"); document.body.innerHTML = location.hash;');
        assertEqual(trace.partial, false, 'pattern ' + pat + ' must not abort the analysis');
        assertEqual(trace.warnings.length, 0, 'pattern ' + pat + ' must not raise a boundary warning');
        assert(query.taintFlows(trace).length >= 1);
      }
    },
  },

  // =========================================================================
  // G10 — sticky replace and offset-dependent replacement callbacks
  // =========================================================================
  {
    name: 'G10: a sticky (gy) replace and an offset-dependent callback are not complete escapers',
    fn: async () => {
      const MAP = "var MAP = {'<':'&lt;','>':'&gt;','&':'&amp;','\"':'&quot;',\"'\":'&#39;'}; ";
      await mustFlow([
        H + "document.body.innerHTML = h.replace(/</gy, '&lt;').replace(/>/gy, '&gt;').replace(/\"/gy, '&quot;');",
        H + "document.body.innerHTML = h.replace(/[<>&\"']/gy, '');",
        MAP + H + "document.body.innerHTML = h.replace(/[<>&\"']/g, function(c, off){ return off === 0 ? c : MAP[c]; });",
        MAP + H + "document.body.innerHTML = h.replace(/[<>&\"']/g, function(c, off, str){ return str.length > 5 ? c : MAP[c]; });",
      ]);
      await mustNotFlow([
        MAP + H + "document.body.innerHTML = h.replace(/[<>&\"']/g, function(c){ return MAP[c]; });",
        MAP + H + "document.body.innerHTML = h.replace(/[<>&\"']/g, function(c, off){ return MAP[c]; });",
        H + "document.body.innerHTML = h.replace(/[<>&\"']/g, '');",
      ]);
    },
  },
];

module.exports = { tests };
