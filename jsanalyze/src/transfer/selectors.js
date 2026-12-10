// transfer/selectors.js — CSS selector TypeDB resolver, capture-group regex
// parser, concrete RegExp constructor helper, and Blob MIME classifier.
// Pure module with zero dependency on transfer.js. Catch-free & iterative.

'use strict';

const D = require('../domain.js');

function createSelectors(deps) {
  const { dbType, unwrapPromiseValue } = deps;

  // Parse simple linear capture-group regexes (e.g. `/user=([a-z0-9_]+)&bio=(.+)/`,
  // `/[?&]q=([^&]+)/`, `/(?<role>admin|guest):(?<msg>.+)/`) into alternating
  // literal / noncap / capture segments without using `new RegExp` or `try/catch`.
  // Returns `null` conservatively for lookarounds, backreferences, nested groups,
  // or top-level alternations.
  function parseSimpleCaptureRegex(pattern, flags) {
    if (typeof pattern !== 'string' || pattern.length === 0) return null;
    flags = typeof flags === 'string' ? flags : '';
    const dotAll = flags.indexOf('s') !== -1;
    let start = 0;
    let end = pattern.length;
    let anchoredStart = false;
    let anchoredEnd = false;
    if (pattern[0] === '^') { anchoredStart = true; start = 1; }
    // Check trailing unescaped `$`.
    if (end > start && pattern[end - 1] === '$') {
      let bs = 0;
      for (let k = end - 2; k >= start && pattern[k] === '\\'; k--) bs++;
      if (bs % 2 === 0) { anchoredEnd = true; end--; }
    }
    const HTML_META = ['<', '>', '"', "'"];
    const URL_META = [':', '/', '\\', '\t', '\n', '\r'];
  
    const decodeEsc = (ch) => {
      if (ch === 'n') return '\n';
      if (ch === 'r') return '\r';
      if (ch === 't') return '\t';
      if (ch === 'f') return '\f';
      if (ch === 'v') return '\v';
      return ch;
    };
  
    // Parse a quantifier at `pos` inside `src` (up to `limit`), returning
    // `{ minLen, maxLen, nextPos }`.
    const readQuant = (src, pos, limit) => {
      if (pos >= limit) return { minLen: 1, maxLen: 1, nextPos: pos, hasQuant: false };
      const ch = src[pos];
      if (ch === '*' || ch === '+' || ch === '?') {
        let next = pos + 1;
        if (next < limit && src[next] === '?') next++; // lazy modifier
        return {
          minLen: ch === '+' ? 1 : 0,
          maxLen: ch === '?' ? 1 : null,
          nextPos: next,
          hasQuant: true,
        };
      }
      if (ch === '{') {
        const m = src.slice(pos, limit).match(/^\{(\d+)(?:,(\d*))?\}\??/);
        if (m) {
          const minLen = parseInt(m[1], 10);
          const maxLen = m[2] === undefined ? minLen : (m[2] === '' ? null : parseInt(m[2], 10));
          if (maxLen !== null && maxLen < minLen) return null;
          return { minLen, maxLen, nextPos: pos + m[0].length, hasQuant: true };
        }
      }
      return { minLen: 1, maxLen: 1, nextPos: pos, hasQuant: false };
    };
  
    // Parse a bracketed character class `[...]` (inner text without `[` and `]`).
    const parseCharClass = (inner) => {
      if (!inner) return null;
      if (inner === '\\s\\S' || inner === '\\S\\s') {
        return { negated: false, forbidChars: [], sampleChar: 'a', sanitizedFor: null };
      }
      if (inner[0] === '^') {
        const excluded = new Set();
        for (let k = 1; k < inner.length; k++) {
          let ch = inner[k];
          if (ch === '\\') {
            if (k + 1 >= inner.length) return null;
            const nx = inner[++k];
            if (nx === 's') { excluded.add(' '); excluded.add('\t'); excluded.add('\n'); excluded.add('\r'); continue; }
            if ('dDwWSbBpPk0123456789cu'.indexOf(nx) !== -1) return null;
            ch = decodeEsc(nx);
          } else if (ch === '[' || ch === ']') {
            return null;
          } else if (ch === '-' && k > 1 && k < inner.length - 1) {
            return null;
          }
          excluded.add(ch);
        }
        const candidates = ['a', 'x', '1', '_', 'z'];
        let sampleChar = null;
        for (let c = 0; c < candidates.length; c++) {
          if (!excluded.has(candidates[c])) { sampleChar = candidates[c]; break; }
        }
        if (!sampleChar) {
          for (let code = 33; code <= 126; code++) {
            const ch = String.fromCharCode(code);
            if (!excluded.has(ch)) { sampleChar = ch; break; }
          }
        }
        if (!sampleChar) return null;
        const san = HTML_META.every(mc => excluded.has(mc)) ? ['html'] : null;
        return { negated: true, forbidChars: Array.from(excluded), sampleChar, sanitizedFor: san };
      }
      // Positive character class `[...]`.
      let hasHtmlMeta = false;
      let hasUrlMeta = false;
      let nonDigit = false;
      let sampleChar = null;
      const markChar = (ch) => {
        if (HTML_META.indexOf(ch) !== -1) hasHtmlMeta = true;
        if (URL_META.indexOf(ch) !== -1) hasUrlMeta = true;
        if (ch < '0' || ch > '9') nonDigit = true;
        if (sampleChar === null) sampleChar = ch;
      };
      let k = 0;
      while (k < inner.length) {
        let ch = inner[k];
        if (ch === '\\') {
          if (k + 1 >= inner.length) return null;
          const nx = inner[++k];
          if (nx === 'd') { markChar('1'); k++; continue; }
          if (nx === 'w') { nonDigit = true; markChar('a'); k++; continue; }
          if (nx === 's') { hasUrlMeta = true; nonDigit = true; markChar(' '); k++; continue; }
          if ('DWSbBpPk0123456789cu'.indexOf(nx) !== -1) return null;
          ch = decodeEsc(nx);
        } else if (ch === '[' || ch === ']') {
          return null;
        }
        if (k + 2 < inner.length && inner[k + 1] === '-') {
          let endCh = inner[k + 2];
          let step = 3;
          if (endCh === '\\') {
            if (k + 3 >= inner.length) return null;
            endCh = decodeEsc(inner[k + 3]);
            step = 4;
          }
          const lo = ch.charCodeAt(0);
          const hi = endCh.charCodeAt(0);
          if (hi < lo || hi > 127) return null;
          for (let code = lo; code <= hi; code++) markChar(String.fromCharCode(code));
          k += step;
          continue;
        }
        markChar(ch);
        k++;
      }
      if (sampleChar === null) return null;
      const san = [];
      if (!hasHtmlMeta) san.push('html');
      if (!hasUrlMeta) { san.push('url'); san.push('navigation'); }
      if (!nonDigit) san.push('code');
      return { negated: false, forbidChars: [], sampleChar, sanitizedFor: san.length > 0 ? san : null };
    };
  
    // Parse a pure literal string or literal alternation `a|b|c` (used for capture
    // groups like `(admin|guest)` or non-capturing `(?:^|&)`).
    const parseLiteralAlts = (src) => {
      const parts = [];
      let cur = '';
      for (let k = 0; k < src.length; k++) {
        const ch = src[k];
        if (ch === '|') { parts.push(cur); cur = ''; continue; }
        if (ch === '\\') {
          if (k + 1 >= src.length) return null;
          const nx = src[++k];
          if ('dDwWsSbBpPk0123456789cux'.indexOf(nx) !== -1) return null;
          cur += decodeEsc(nx);
          continue;
        }
        if ('^$.*+?()[]{}'.indexOf(ch) !== -1) return null;
        cur += ch;
      }
      parts.push(cur);
      return parts.length > 0 ? parts : null;
    };
  
    // Analyze the interior of a single capturing group `(...)`.
    const analyzeCaptureBody = (body) => {
      if (!body) return null;
      // Check finite literal / literal alternation `(admin|guest)`.
      const lits = parseLiteralAlts(body);
      if (lits && lits.length >= 1) {
        const hasHtml = lits.some(s => /[<>"']/.test(s));
        const hasUrl = lits.some(s => /[:/\\\t\n\r]/.test(s));
        const allDigits = lits.every(s => /^\d+$/.test(s));
        const san = [];
        if (!hasHtml) san.push('html');
        if (!hasUrl) { san.push('url'); san.push('navigation'); }
        if (allDigits) san.push('code');
        return {
          minLen: 0,
          maxLen: null,
          forbidChars: [],
          defaultSample: lits[0],
          allowedLits: lits,
          sanitizedFor: san.length > 0 ? san : null,
        };
      }
      // Single atom + optional quantifier.
      let atomEnd = 0;
      let atomInfo = null;
      if (body[0] === '.') {
        atomEnd = 1;
        atomInfo = { forbidChars: dotAll ? [] : ['\n', '\r'], sampleChar: 'a', sanitizedFor: null };
      } else if (body[0] === '\\' && body.length >= 2) {
        const nx = body[1];
        atomEnd = 2;
        if (nx === 'd') atomInfo = { forbidChars: [], sampleChar: '1', sanitizedFor: ['html', 'url', 'navigation', 'code'] };
        else if (nx === 'w') atomInfo = { forbidChars: [], sampleChar: 'a', sanitizedFor: ['html', 'url', 'navigation'] };
        else if (nx === 'S') atomInfo = { forbidChars: [' ', '\t', '\n', '\r'], sampleChar: 'a', sanitizedFor: null };
        else if (nx === 's') atomInfo = { forbidChars: [], sampleChar: ' ', sanitizedFor: ['html'] };
        else return null;
      } else if (body[0] === '[') {
        let close = -1;
        for (let k = 1; k < body.length; k++) {
          if (body[k] === '\\') { k++; continue; }
          if (body[k] === ']') { close = k; break; }
        }
        if (close < 0) return null;
        atomInfo = parseCharClass(body.slice(1, close));
        if (!atomInfo) return null;
        atomEnd = close + 1;
      } else {
        return null;
      }
      const q = readQuant(body, atomEnd, body.length);
      if (!q || q.nextPos !== body.length) return null;
      const rep = Math.max(1, q.minLen);
      return {
        minLen: q.minLen,
        maxLen: q.maxLen,
        forbidChars: atomInfo.forbidChars,
        defaultSample: q.maxLen === 0 ? '' : atomInfo.sampleChar.repeat(rep),
        allowedLits: null,
        sanitizedFor: atomInfo.sanitizedFor,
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
  
    let capIndex = 0;
    let i = start;
    while (i < end) {
      const ch = pattern[i];
      if (ch === '|' || ch === '^' || ch === '$' || ch === ')') return null;
  
      if (ch === '(') {
        // Find matching `)` (disallowing nested groups).
        let isNonCap = false;
        let groupName = null;
        let bodyStart = i + 1;
        if (pattern.startsWith('(?:', i)) {
          isNonCap = true;
          bodyStart = i + 3;
        } else if (pattern.startsWith('(?<', i) && !pattern.startsWith('(?<=', i) && !pattern.startsWith('(?<!', i)) {
          const gt = pattern.indexOf('>', i + 3);
          if (gt < 0 || gt >= end) return null;
          const nm = pattern.slice(i + 3, gt);
          if (!/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(nm)) return null;
          groupName = nm;
          bodyStart = gt + 1;
        } else if (i + 1 < end && pattern[i + 1] === '?') {
          return null; // lookahead / inline flags
        }
        let inClass = false;
        let close = -1;
        for (let k = bodyStart; k < end; k++) {
          const c = pattern[k];
          if (c === '\\') { k++; continue; }
          if (inClass) { if (c === ']') inClass = false; continue; }
          if (c === '[') { inClass = true; continue; }
          if (c === '(') return null; // nested group
          if (c === ')') { close = k; break; }
        }
        if (close < 0) return null;
        const body = pattern.slice(bodyStart, close);
        const q = readQuant(pattern, close + 1, end);
        if (!q) return null;
  
        if (isNonCap) {
          if (q.minLen === 0) {
            segments.push({ kind: 'noncap', sample: '' });
            i = q.nextPos;
            continue;
          }
          // Check alternatives like `(?:^|&)` or `(?:^|;\s*)` or `(?:foo|bar)`.
          const alts = body.split('|');
          let sample = null;
          if (alts.indexOf('^') !== -1) {
            sample = '';
          } else {
            const parsedAlts = parseLiteralAlts(body);
            if (parsedAlts && parsedAlts.length > 0) sample = parsedAlts[0].repeat(Math.max(1, q.minLen));
          }
          if (sample === null) return null;
          segments.push({ kind: 'noncap', sample });
          i = q.nextPos;
          continue;
        }
  
        // Capturing group cannot have a quantifier after `)`.
        if (q.hasQuant) return null;
        const spec = analyzeCaptureBody(body);
        if (!spec) return null;
        capIndex++;
        segments.push({
          kind: 'cap',
          index: capIndex,
          name: groupName,
          minLen: spec.minLen,
          maxLen: spec.maxLen,
          forbidChars: spec.forbidChars,
          defaultSample: spec.defaultSample,
          allowedLits: spec.allowedLits,
          sanitizedFor: spec.sanitizedFor,
        });
        i = close + 1;
        continue;
      }
  
      if (ch === '[') {
        let close = -1;
        for (let k = i + 1; k < end; k++) {
          if (pattern[k] === '\\') { k++; continue; }
          if (pattern[k] === ']') { close = k; break; }
        }
        if (close < 0) return null;
        const cc = parseCharClass(pattern.slice(i + 1, close));
        if (!cc) return null;
        const q = readQuant(pattern, close + 1, end);
        if (!q) return null;
        const sample = q.minLen === 0 ? '' : cc.sampleChar.repeat(q.minLen);
        segments.push({ kind: 'noncap', sample });
        i = q.nextPos;
        continue;
      }
  
      if (ch === '\\') {
        if (i + 1 >= end) return null;
        const nx = pattern[i + 1];
        if (nx === 'b') { i += 2; continue; }
        const q = readQuant(pattern, i + 2, end);
        if (!q) return null;
        if (nx === 's' || nx === 'd' || nx === 'w' || nx === 'S') {
          const sc = nx === 'd' ? '1' : (nx === 's' ? ' ' : 'a');
          segments.push({ kind: 'noncap', sample: q.minLen === 0 ? '' : sc.repeat(q.minLen) });
          i = q.nextPos;
          continue;
        }
        if ('DWBpPk0123456789cux'.indexOf(nx) !== -1) return null;
        const litCh = decodeEsc(nx);
        if (q.hasQuant) {
          segments.push({ kind: 'noncap', sample: q.minLen === 0 ? '' : litCh.repeat(q.minLen) });
        } else {
          pushLit(litCh);
        }
        i = q.nextPos;
        continue;
      }
  
      if (ch === '.') {
        const q = readQuant(pattern, i + 1, end);
        if (!q) return null;
        segments.push({ kind: 'noncap', sample: q.minLen === 0 ? '' : 'a'.repeat(q.minLen) });
        i = q.nextPos;
        continue;
      }
  
      if (ch === '*' || ch === '+' || ch === '?' || ch === '{') return null;
  
      const q = readQuant(pattern, i + 1, end);
      if (!q) return null;
      if (q.hasQuant) {
        segments.push({ kind: 'noncap', sample: q.minLen === 0 ? '' : ch.repeat(q.minLen) });
      } else {
        pushLit(ch);
      }
      i = q.nextPos;
    }
  
    if (capIndex === 0) return null;
    return { segments, captureCount: capIndex, anchoredStart, anchoredEnd, pattern, flags };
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
