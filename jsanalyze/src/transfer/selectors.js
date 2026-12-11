// transfer/selectors.js — CSS selector TypeDB resolver, capture-group regex
// parser, concrete RegExp constructor helper, and Blob MIME classifier.
// Pure module with zero dependency on transfer.js. Catch-free & iterative.

'use strict';

const D = require('../domain.js');
const RX = require('../regex.js');
const TF = require('../taint-facts.js');

function createSelectors(deps) {
  const { dbType, unwrapPromiseValue } = deps;

  // Summarise a linear capture-group regex (e.g. `/user=([a-z0-9_]+)&bio=(.+)/`,
  // `/[?&]q=([^&]+)/`, `/(?<role>admin|guest):(?<msg>.+)/`) as alternating
  // literal / noncap / capture segments, from the AST produced by the
  // engine's regex front end (src/regex.js). Returns `null` conservatively
  // for anything that is not a top-level sequence of simple pieces
  // (top-level alternation, lookaround, backreferences, nested or
  // quantified capture groups, patterns the front end does not parse).
  //
  // Each capture segment carries `facts`: the sanitizer facts every
  // string the group can match satisfies (src/taint-facts.js).
  function parseSimpleCaptureRegex(pattern, flags) {
    if (typeof pattern !== 'string' || pattern.length === 0) return null;
    flags = typeof flags === 'string' ? flags : '';
    const parsed = RX.parseRegex(pattern, flags);
    if (!parsed.ok || parsed.groupCount === 0) return null;
    const fl = parsed.flags;
    if (parsed.ast.type === 'alt') return null;
    const items = parsed.ast.type === 'seq' ? parsed.ast.items.slice()
      : (parsed.ast.type === 'empty' ? [] : [parsed.ast]);
    let anchoredStart = false;
    let anchoredEnd = false;
    if (items.length > 0 && items[0].type === 'assert' && items[0].kind === 'start') {
      anchoredStart = true;
      items.shift();
    }
    if (items.length > 0 && items[items.length - 1].type === 'assert' &&
        items[items.length - 1].kind === 'end') {
      anchoredEnd = true;
      items.pop();
    }

    // A representative character of a set.
    const sampleCharOf = (set) => {
      if (set === null) return 'a';
      const candidates = ['a', 'x', '1', '_', 'z', ' '];
      for (let c = 0; c < candidates.length; c++) {
        if (RX.csHas(set, candidates[c].charCodeAt(0))) return candidates[c];
      }
      for (let code = 33; code <= 126; code++) {
        if (RX.csHas(set, code)) return String.fromCharCode(code);
      }
      return set.length > 0 ? String.fromCodePoint(set[0][0]) : null;
    };

    // A short string in the language of a capture-free sub-pattern, or
    // null. Explicit stack: each frame evaluates one node into `out`.
    const sampleOf = (root) => {
      const results = new Map();
      const stack = [{ node: root, visited: false }];
      while (stack.length > 0) {
        const top = stack[stack.length - 1];
        const cur = top.node;
        if (!top.visited) {
          top.visited = true;
          if (cur.type === 'seq') for (const it of cur.items) stack.push({ node: it, visited: false });
          else if (cur.type === 'alt') for (const it of cur.alts) stack.push({ node: it, visited: false });
          else if (cur.type === 'group' || cur.type === 'quant') stack.push({ node: cur.body, visited: false });
          continue;
        }
        stack.pop();
        let r = null;
        switch (cur.type) {
          case 'empty': r = ''; break;
          case 'char': r = String.fromCodePoint(cur.cp); break;
          case 'class': r = sampleCharOf(RX.atomSet(cur, fl)); break;
          case 'assert': r = cur.kind === 'nwordb' ? null : ''; break;
          case 'group': r = cur.capture ? null : results.get(cur.body); break;
          case 'quant': {
            const b = results.get(cur.body);
            r = cur.min === 0 ? '' : (b === null || b === undefined ? null : b.repeat(cur.min));
            break;
          }
          case 'seq': {
            r = '';
            for (const it of cur.items) {
              const b = results.get(it);
              if (b === null || b === undefined) { r = null; break; }
              r += b;
            }
            break;
          }
          case 'alt': {
            // `(?:^|&)`: at the start of input the empty alternative holds.
            for (const it of cur.alts) {
              if (it.type === 'assert' && it.kind === 'start') { r = ''; break; }
            }
            if (r === null) {
              for (const it of cur.alts) {
                const b = results.get(it);
                if (b !== null && b !== undefined) { r = b; break; }
              }
            }
            break;
          }
          default: r = null; break;      // look / backref
        }
        results.set(cur, r);
      }
      const res = results.get(root);
      return res === undefined ? null : res;
    };

    const isLiteralish = (node) => {
      const stack = [node];
      while (stack.length > 0) {
        const cur = stack.pop();
        if (cur.type === 'class') {
          const s = RX.atomSet(cur, { i: false });
          if (s === null || RX.csSize(s) !== 1) return false;
        } else if (cur.type === 'seq') { for (const it of cur.items) stack.push(it); }
        else if (cur.type === 'alt') { for (const it of cur.alts) stack.push(it); }
        else if (cur.type === 'group' || cur.type === 'quant') stack.push(cur.body);
        else if (cur.type !== 'char' && cur.type !== 'empty') return false;
      }
      return true;
    };

    // Analyze the body of a capturing group.
    const analyzeCaptureBody = (body) => {
      if (RX.containsKind(body, { group: 1, look: 1, backref: 1, assert: 1 })) {
        // Nested groups are only tolerated when non-capturing.
        const stack = [body];
        while (stack.length > 0) {
          const cur = stack.pop();
          if (cur.type === 'look' || cur.type === 'backref' || cur.type === 'assert') return null;
          if (cur.type === 'group' && cur.capture) return null;
          if (cur.type === 'seq') for (const it of cur.items) stack.push(it);
          else if (cur.type === 'alt') for (const it of cur.alts) stack.push(it);
          else if (cur.type === 'group' || cur.type === 'quant') stack.push(cur.body);
        }
      }
      const facts = TF.factsFromRegexNode(body, fl);
      // Finite literal language `(admin|guest)`.
      if (isLiteralish(body) && !fl.i) {
        const lits = RX.enumerateLanguage(body, RX.REGEX_FINITE_LANGUAGE_LIMIT);
        if (lits && lits.length >= 1) {
          return {
            minLen: 0, maxLen: null, forbidChars: [],
            defaultSample: lits[0], allowedLits: lits, facts,
          };
        }
      }
      // Single atom + optional quantifier.
      let node = body;
      while (node.type === 'group') node = node.body;
      let minLen = 1;
      let maxLen = 1;
      if (node.type === 'quant') {
        minLen = node.min;
        maxLen = node.max === Infinity ? null : node.max;
        node = node.body;
        while (node.type === 'group') node = node.body;
      }
      if (node.type !== 'char' && node.type !== 'class') return null;
      const set = RX.atomSet(node, fl);
      const sampleChar = sampleCharOf(set);
      if (sampleChar === null) return null;
      // Characters the capture can never contain, when that set is small
      // enough to state as SMT `not contains` guards for PoC synthesis.
      const forbidChars = [];
      if (set !== null) {
        const excluded = RX.csNegate(set);
        if (RX.csSize(excluded) <= RX.REGEX_FINITE_LANGUAGE_LIMIT) {
          for (let i = 0; i < excluded.length; i++) {
            for (let cp = excluded[i][0]; cp <= excluded[i][1]; cp++) forbidChars.push(String.fromCodePoint(cp));
          }
        }
      }
      return {
        minLen, maxLen, forbidChars,
        defaultSample: maxLen === 0 ? '' : sampleChar.repeat(Math.max(1, minLen)),
        allowedLits: null, facts,
      };
    };

    const segments = [];
    const pushLit = (s) => {
      if (!s) return;
      if (segments.length > 0 && segments[segments.length - 1].kind === 'lit') {
        segments[segments.length - 1].value += s;
      } else {
        segments.push({ kind: 'lit', value: s });
      }
    };
    let capCount = 0;
    for (let i = 0; i < items.length; i++) {
      const it = items[i];
      if (it.type === 'char') { pushLit(String.fromCodePoint(it.cp)); continue; }
      if (it.type === 'assert') {
        if (it.kind === 'wordb') continue;
        return null;
      }
      if (it.type === 'group' && it.capture) {
        const spec = analyzeCaptureBody(it.body);
        if (!spec) return null;
        capCount++;
        segments.push({
          kind: 'cap',
          index: it.index,
          name: it.name || null,
          minLen: spec.minLen,
          maxLen: spec.maxLen,
          forbidChars: spec.forbidChars,
          defaultSample: spec.defaultSample,
          allowedLits: spec.allowedLits,
          facts: spec.facts,
        });
        continue;
      }
      if (it.type === 'look' || it.type === 'backref') return null;
      // Anything else must be capture-free.
      if (RX.containsKind(it, { backref: 1, look: 1 })) return null;
      if (RX.captureGroups(it).length > 0) return null;
      const sample = sampleOf(it);
      if (sample === null) return null;
      segments.push({ kind: 'noncap', sample });
    }
    if (capCount === 0 || capCount !== parsed.groupCount) return null;
    return { segments, captureCount: capCount, anchoredStart, anchoredEnd, pattern, flags };
  }

  function classifyBlobMime(rawMime) {
    const base = String(rawMime || '').split(';')[0].trim().toLowerCase();
    if (!base) return 'unknown';
    if (base === 'text/html') {
      return 'html';
    }
    if (base === 'application/xhtml+xml' || base === 'image/svg+xml' ||
        base === 'text/xml' || base === 'application/xml') {
      return 'svg-xml';
    }
    if (base === 'text/javascript' || base === 'application/javascript' ||
        base === 'application/x-javascript' || base === 'text/ecmascript' ||
        base === 'application/ecmascript') {
      return 'script';
    }
    // Per Fetch/HTML spec ("should response to request be blocked due to its MIME type"),
    // `audio/*`, `video/*`, raster `image/*`, `font/*`, and `text/csv` are blocked even
    // for `<script src>`.
    if (base === 'text/csv' ||
        base === 'image/png' || base === 'image/jpeg' || base === 'image/gif' ||
        base === 'image/webp' || base === 'image/bmp' || base === 'image/x-icon' ||
        base === 'image/avif' ||
        base.startsWith('audio/') || base.startsWith('video/') || base.startsWith('font/')) {
      return 'inert-all';
    }
    // Navigating to / embedding `text/plain`, `application/json`, `application/octet-stream`,
    // `text/markdown`, `text/tab-separated-values`, `application/zip` does not execute JS,
    // but `<script src="blob:...">` DOES execute them (blob URLs have no `nosniff` header).
    if (base === 'text/plain' || base === 'text/tab-separated-values' ||
        base === 'text/markdown' || base === 'application/json' ||
        (base.startsWith('application/') && base.endsWith('+json')) ||
        base === 'application/octet-stream' || base === 'application/zip') {
      return 'inert-non-script';
    }
    return 'unknown';
  }

  function buildConcreteRegExpValue(patArg, flagsArg, loc) {
    const p = unwrapPromiseValue(patArg);
    const f = flagsArg !== undefined ? unwrapPromiseValue(flagsArg) : null;
    let patStr = null;
    let flagStr = '';
    if (!p || (p.kind === D.V.CONCRETE && p.value === undefined)) {
      patStr = '(?:)';
    } else if (p.kind === D.V.CONCRETE && typeof p.value === 'string') {
      patStr = p.value;
    } else if (p.kind === D.V.CONCRETE && p.value) {
      if (p.value instanceof RegExp) {
        patStr = p.value.source;
        flagStr = p.value.flags;
      } else if (typeof p.value.pattern === 'string') {
        patStr = p.value.pattern;
        flagStr = typeof p.value.flags === 'string' ? p.value.flags : '';
      }
    }
    if (patStr === null) return null;
    if (f && !(f.kind === D.V.CONCRETE && f.value === undefined)) {
      if (f.kind !== D.V.CONCRETE || typeof f.value !== 'string') return null;
      flagStr = f.value;
    }
    if (!/^[dgimsuvy]*$/.test(flagStr)) return null;
    const seenFlags = new Set();
    for (let i = 0; i < flagStr.length; i++) {
      if (seenFlags.has(flagStr[i])) return null;
      seenFlags.add(flagStr[i]);
    }
    const labels = f ? D.unionLabels(p, f) : (p ? p.labels : D.EMPTY_LABELS);
    return D.concrete(Object.freeze({ pattern: patStr, flags: flagStr }), 'RegExp', loc, labels);
  }

  // Split a CSS selector list on top-level commas (outside brackets,
  // parentheses, and quoted attribute values).
  function splitTopLevelSelectorList(sel) {
    const parts = [];
    let start = 0;
    let paren = 0;
    let bracket = 0;
    let quote = null;
    for (let i = 0; i < sel.length; i++) {
      const ch = sel[i];
      if (quote) {
        if (ch === '\\') { i++; continue; }
        if (ch === quote) quote = null;
        continue;
      }
      if (ch === '\'' || ch === '"') { quote = ch; continue; }
      if (ch === '[') { bracket++; continue; }
      if (ch === ']' && bracket > 0) { bracket--; continue; }
      if (ch === '(') { paren++; continue; }
      if (ch === ')' && paren > 0) { paren--; continue; }
      if (ch === ',' && paren === 0 && bracket === 0) {
        parts.push(sel.slice(start, i).trim());
        start = i + 1;
      }
    }
    parts.push(sel.slice(start).trim());
    return parts;
  }

  // Extract the rightmost compound selector of a single complex
  // selector (everything after the last top-level combinator:
  // whitespace, '>', '+', or '~').
  function rightmostCompoundSelector(branch) {
    let lastBreak = -1;
    let paren = 0;
    let bracket = 0;
    let quote = null;
    for (let i = 0; i < branch.length; i++) {
      const ch = branch[i];
      if (quote) {
        if (ch === '\\') { i++; continue; }
        if (ch === quote) quote = null;
        continue;
      }
      if (ch === '\'' || ch === '"') { quote = ch; continue; }
      if (ch === '[') { bracket++; continue; }
      if (ch === ']' && bracket > 0) { bracket--; continue; }
      if (ch === '(') { paren++; continue; }
      if (ch === ')' && paren > 0) { paren--; continue; }
      if (paren === 0 && bracket === 0 &&
          (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r' ||
           ch === '>' || ch === '+' || ch === '~')) {
        lastBreak = i;
      }
    }
    return branch.slice(lastBreak + 1).trim();
  }

  // Resolve a static CSS selector string to the TypeDB element type
  function resolveDomIndexTagSet(db, tagSet) {
    if (!db || !db.tagMap || !tagSet || tagSet.size === 0) return [];
    const types = [];
    const seen = new Set();
    for (const tag of tagSet) {
      const mapped = db.tagMap[tag];
      const t = (mapped && dbType(db, mapped)) ? mapped : 'HTMLElement';
      if (!seen.has(t)) {
        seen.add(t);
        types.push(t);
      }
    }
    return types;
  }

  function intersectTagSets(sets) {
    if (!sets || sets.length === 0) return null;
    let cur = new Set(sets[0]);
    for (let i = 1; i < sets.length; i++) {
      const next = new Set();
      for (const t of cur) {
        if (sets[i].has(t)) next.add(t);
      }
      cur = next;
    }
    return cur;
  }

  // Resolve a CSS selector to the concrete DOM element TypeDB type
  // names it can match (e.g. "a.btn" -> ["HTMLAnchorElement"],
  // "#main > iframe.embed" -> ["HTMLIFrameElement"],
  // "a, iframe" -> ["HTMLAnchorElement", "HTMLIFrameElement"]).
  // When no explicit tag is written in a compound selector (e.g.
  // "#preview", ".sandbox", "[name='login']"), consults the project's
  // `htmlDomIndex` extracted from `.html` files. Returns an empty array
  // when the selector gives no narrower type than generic HTMLElement.
  function resolveSelectorElementTypes(db, selector, htmlDomIndex) {
    if (!db || !db.tagMap || typeof selector !== 'string') return [];
    const queue = splitTopLevelSelectorList(selector);
    const visited = new Set();
    const specific = [];
    const seenTypes = new Set();
    let hasGeneric = false;
    for (let qi = 0; qi < queue.length; qi++) {
      const raw = queue[qi];
      if (!raw || visited.has(raw)) continue;
      visited.add(raw);
      const compound = rightmostCompoundSelector(raw);
      if (!compound) continue;
      // Unwrap top-level `:is(...)` / `:where(...)` compound selectors.
      const isWhere = /^:(?:is|where)\(([\s\S]+)\)$/.exec(compound);
      if (isWhere && isWhere[1].length < raw.length) {
        const innerParts = splitTopLevelSelectorList(isWhere[1]);
        for (const ip of innerParts) {
          if (ip && !visited.has(ip)) queue.push(ip);
        }
        continue;
      }
      // Optional XML namespace prefix (`svg|a`, `*|a`) followed by tag.
      const m = /^(?:(?:[a-zA-Z0-9_-]+|\*)?\|)?([a-zA-Z][a-zA-Z0-9-]*)/.exec(compound);
      if (m) {
        const mapped = db.tagMap[m[1].toLowerCase()];
        if (mapped && dbType(db, mapped)) {
          if (!seenTypes.has(mapped)) {
            seenTypes.add(mapped);
            specific.push(mapped);
          }
          continue;
        }
      }
      // Cross-file HTML DOM schema resolution for tagless selectors
      // (`#id`, `.class`, `[name="..."]`).
      if (htmlDomIndex) {
        const candidateSets = [];
        const idMatches = compound.match(/#([a-zA-Z0-9_-]+)/g);
        if (idMatches) {
          for (const tok of idMatches) {
            const ts = htmlDomIndex.byId && htmlDomIndex.byId.get(tok.slice(1));
            if (ts && ts.size > 0) candidateSets.push(ts);
          }
        }
        const clsMatches = compound.match(/\.([a-zA-Z0-9_-]+)/g);
        if (clsMatches) {
          for (const tok of clsMatches) {
            const ts = htmlDomIndex.byClass && htmlDomIndex.byClass.get(tok.slice(1));
            if (ts && ts.size > 0) candidateSets.push(ts);
          }
        }
        const nameAttr = /\[\s*name\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s\]]+))\s*\]/i.exec(compound);
        if (nameAttr) {
          const nv = nameAttr[1] || nameAttr[2] || nameAttr[3];
          const ts = nv && htmlDomIndex.byName && htmlDomIndex.byName.get(nv);
          if (ts && ts.size > 0) candidateSets.push(ts);
        }
        if (candidateSets.length > 0) {
          const intersected = intersectTagSets(candidateSets);
          const resolved = resolveDomIndexTagSet(db, intersected);
          const hasConcrete = resolved.some(t => t !== 'HTMLElement');
          if (hasConcrete) {
            for (const t of resolved) {
              if (!seenTypes.has(t)) {
                seenTypes.add(t);
                specific.push(t);
              }
            }
            continue;
          }
        }
      }
      hasGeneric = true;
    }
    if (specific.length === 0) return [];
    if (hasGeneric && !seenTypes.has('HTMLElement') && dbType(db, 'HTMLElement')) {
      specific.push('HTMLElement');
    }
    return specific;
  }

  return {
    parseSimpleCaptureRegex,
    classifyBlobMime,
    buildConcreteRegExpValue,
    splitTopLevelSelectorList,
    rightmostCompoundSelector,
    resolveDomIndexTagSet,
    intersectTagSets,
    resolveSelectorElementTypes,
  };
}

module.exports = { createSelectors };
