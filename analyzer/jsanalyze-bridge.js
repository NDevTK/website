// jsanalyze-bridge.js — thin adapter between the new jsanalyze
// engine (loaded via browser-bundle.js as `globalThis.Jsanalyze`)
// and the UI in `monaco-init.js`.
//
// The bridge exposes one async function per consumer output the
// UI panels need, and runs a SINGLE `analyze()` call per
// convert cycle whose trace is shared across every consumer
// that's pure-over-trace. This keeps the hot path O(files)
// instead of O(files × consumers).
//
// Exposed globals:
//
//   globalThis.HtmldomConvert = {
//     convertProject(files, options?) → { filename: content }
//     convertHtmlMarkup(html, pagePath, reserved)
//     convertJsFile(jsContent, filename?)
//   }
//
//   globalThis.__runAllConsumers(files, options?) → {
//     convertedFiles: { path: content },   // dom-convert output
//     taint:   { findings, summary, refuted, refutedCount }, // taint-report reshaped
//     csp:     { 'script-src': [...], ... },// csp-derive policy
//     fetches: FetchCallSite[],             // fetch-trace
//     accept:  string[],                    // echo of the accept set used
//     allAssumptions: Assumption[],         // every assumption raised
//     rejectedAssumptions: Assumption[],    // ones outside the accept set
//     partial: boolean,                     // analysis did not complete
//     warnings: Warning[],                  // why, one entry per failure
//   }
//
// `partial` / `warnings` matter more than they look. The engine
// contains each file's parse and walk errors so one bad file
// can't sink a multi-file run, which means a run that failed
// outright still returns a well-formed trace with zero findings.
// Passed through unchanged that is indistinguishable from a
// clean bill of health — the single worst thing a security tool
// can report. The UI reads these two fields to say "analysis
// incomplete" instead of "no issues found".
//
// `options.accept`, when passed, is forwarded to every engine
// call (analyze + each consumer) so the UI's assumption-
// choice control is the single knob that steers precision /
// soundness / performance for the whole run.
//
// Finding records are enriched with their `assumptions` —
// the Assumption objects reached via `flow.assumptionIds` —
// so the UI can render "what assumptions this finding
// depends on" next to each sink. The bridge does the id →
// record lookup so the UI never has to cross-reference
// trace.assumptions itself.
//
// Load order (set by monaco-init.js):
//   1. analyzer/jsanalyze-z3-browser.js     (registers __htmldomZ3Init)
//   2. jsanalyze/browser-bundle.js          (sets globalThis.Jsanalyze)
//   3. analyzer/jsanalyze-bridge.js         (this file)

(function () {
  'use strict';

  if (typeof globalThis === 'undefined' || !globalThis.Jsanalyze) {
    throw new Error('jsanalyze-bridge: globalThis.Jsanalyze not available — ' +
      'load jsanalyze/browser-bundle.js before this file.');
  }

  var J = globalThis.Jsanalyze;

  // --- HtmldomConvert facade ----------------------------------------
  //
  // Thin pass-through to the dom-convert consumer. The UI's
  // convertAll() path stays unchanged so the existing
  // download / copy / file-list plumbing keeps working.
  globalThis.HtmldomConvert = {
    convertProject: function (files, options) {
      return J.consumers.domConvert.convertProject(files, options);
    },
    convertHtmlMarkup: function (html, pagePath, reserved) {
      return J.consumers.domConvert.convertHtmlMarkup(html, pagePath, reserved);
    },
    convertJsFile: async function (jsContent, filename, options) {
      var name = filename || '<input>.js';
      var trace = await J.analyze({ [name]: jsContent }, buildAnalyseOptions(options));
      return J.consumers.domConvert.convertJsFile(jsContent, trace, name);
    },
  };

  // --- Analysis options ----------------------------------------------
  //
  // `__runAllConsumers` takes an optional second argument:
  //
  //   { accept: string[] | null, smtTimeoutMs?: number, contextUrl?: string }
  //
  // When `accept` is an array, it's forwarded as-is to every
  // engine entry point. When null / undefined, the engine
  // uses its own DEFAULT_ACCEPT (every reason except the
  // opt-in 'smt-skipped', i.e. Z3 runs).
  //
  // The UI surfaces four presets:
  //
  //   * 'precise' (default) → null       — engine default: Z3 on,
  //                                        every soundness-floor
  //                                        reason accepted.
  //   * 'fast'              → DEFAULT_ACCEPT ∪ ['smt-skipped']
  //                                      — Z3 off at branches
  //                                        and post-pass.
  //   * 'exact'             → DEFAULT_ACCEPT − ['summary-reused',
  //                                        'loop-widening']
  //                                      — every call site walks
  //                                        the callee body
  //                                        fresh; loops iterate
  //                                        per-iteration.
  //   * 'strict'            → empty set  — rejects everything.
  //                                        Every assumption raised
  //                                        during the walk is
  //                                        flagged on the trace
  //                                        and surfaces in the UI.
  //
  // The bridge just forwards whichever array the UI built;
  // the preset names are a UI concern.
  function buildAnalyseOptions(options) {
    var opts = {};
    if (options && options.accept != null) {
      opts.accept = options.accept;
    }
    if (options && options.smtTimeoutMs != null) {
      opts.smtTimeoutMs = options.smtTimeoutMs;
    }
    if (options && options.contextUrl) {
      opts.contextUrl = options.contextUrl;
    }
    if (options && options.fetchExternal) {
      opts.fetchExternal = options.fetchExternal;
    }
    if (options && typeof options.loadExternal === 'function') {
      opts.loadExternal = options.loadExternal;
    }
    return opts;
  }

  // --- Shared project trace ------------------------------------------
  //
  // For every consumer that's pure-over-trace we run a single
  // `analyze()` on the whole input map and share its result.
  // dom-convert reuses this trace directly for JS-only and
  // external-script projects, and runs a scoped per-page pass
  // only when Stage 1 extracted inline scripts/handlers with new
  // byte offsets.
  //
  // When the input has multiple HTML pages with different
  // script-src sets, this shared trace is an over-approximation
  // (union of all JS files). That's fine for CSP derivation,
  // fetch discovery, and PoC synthesis — each consumer's output
  // is a set that already accommodates the union. Taint
  // findings get their per-file attribution via
  // flow.sink.location.file.
  async function analyseAll(files, options) {
    var input = Object.create(null);
    for (var p in files) input[p] = files[p];
    var engineOpts = buildAnalyseOptions(options);
    var trace = await J.analyze(input, engineOpts);
    // PoC synthesis lives in the taint-report consumer (D11.1 —
    // exploit shapes are consumer output, not engine knowledge).
    // Forward `contextUrl`, `accept`, and `smtTimeoutMs` so Fast
    // mode skips Z3 end-to-end and the reproducer targets the
    // right victim page.
    if (J.consumers && J.consumers.taintReport &&
        typeof J.consumers.taintReport.synthesisePocs === 'function') {
      await J.consumers.taintReport.synthesisePocs(trace, {
        contextUrl: options && options.contextUrl,
        accept: engineOpts.accept,
        smtTimeoutMs: engineOpts.smtTimeoutMs,
      });
    }
    return trace;
  }

  // --- Assumption helpers --------------------------------------------
  //
  // Build an index from `trace.assumptions` that lets findings
  // resolve `assumptionIds: number[]` → Assumption[] in O(k)
  // instead of O(k × n).
  function buildAssumptionIndex(trace) {
    var byId = Object.create(null);
    var all = (trace && trace.assumptions) || [];
    for (var i = 0; i < all.length; i++) {
      byId[all[i].id] = all[i];
    }
    return byId;
  }

  function assumptionsFor(ids, byId) {
    if (!ids || !ids.length) return [];
    var out = [];
    var seen = Object.create(null);
    for (var i = 0; i < ids.length; i++) {
      var a = byId[ids[i]];
      if (!a || seen[a.id]) continue;
      seen[a.id] = true;
      out.push(a);
    }
    return out;
  }

  // --- Taint findings (shape for the sidebar) ------------------------
  //
  // Reshapes trace.taintFlows into the UI's { findings, summary }
  // schema. Each finding carries its own `assumptions: Assumption[]`
  // so the UI can render "what the engine had to assume" next to
  // each sink.
  function taintFindingsFromTrace(trace) {
    var findings = [];
    var byId = buildAssumptionIndex(trace);
    var flows = (trace && trace.taintFlows) || [];
    for (var i = 0; i < flows.length; i++) {
      var f = flows[i];
      var sources = [];
      var seenSrc = Object.create(null);
      for (var j = 0; j < (f.source || []).length; j++) {
        var lbl = f.source[j].label;
        if (lbl && !seenSrc[lbl]) {
          seenSrc[lbl] = true;
          sources.push(lbl);
        }
      }
      var sinkLoc = (f.sink && f.sink.location) || null;
      var conditions = [];
      if (f.pathFormula && f.pathFormula.expr) {
        conditions.push(f.pathFormula.expr);
      }
      // The engine remaps inline-script filenames back to their
      // originating HTML at trace projection time, so this is
      // already 'example.html' rather than 'example.inline.0.js'.
      var originatingFile = sinkLoc ? sinkLoc.file : null;
      var pathRec = (J.query && typeof J.query.pathTo === 'function')
        ? J.query.pathTo(trace, f)
        : null;
      findings.push({
        id: f.id,
        sources: sources,
        sink: {
          prop: (f.sink && f.sink.prop) || null,
          kind: (f.sink && f.sink.kind) || null,
          targetType:  (f.sink && f.sink.targetType)  || null,
          elementTag:  (f.sink && f.sink.elementTag)  || null,
        },
        severity: f.severity || 'medium',
        file: originatingFile,
        location: sinkLoc ? { line: sinkLoc.line || 0, col: sinkLoc.col || 0 } : null,
        conditions: conditions,
        assumptions: assumptionsFor(f.assumptionIds, byId),
        path: pathRec ? { steps: pathRec.steps || [] } : null,
        // PoC record from the taint-report consumer. Shape:
        //   { verdict, payload, attempt, bindings, reproducer, note }
        // `payload` is the value that arrives at the sink.
        // `bindings` maps each source label to the string the
        // attacker must supply via that source. `attempt` names
        // the exploit shape Z3 matched. `reproducer` is
        // runnable JavaScript — the Copy-exploit button copies
        // this verbatim.
        poc: f.poc ? {
          verdict:    f.poc.verdict || null,
          payload:    f.poc.payload != null ? f.poc.payload : null,
          attempt:    f.poc.attempt || null,
          bindings:   f.poc.bindings || null,
          // Inputs another handler must receive before this flow
          // can fire. Shown next to the finding because a
          // reviewer reading "eval(ev.data.code)" needs to know
          // the sink is behind a state machine, not directly
          // reachable.
          prerequisites: f.poc.prerequisites || [],
          exploitUrl: f.poc.exploitUrl || null,
          reproducer: f.poc.reproducer || null,
          note:       f.poc.note || null,
        } : null,
      });
    }
    var counts = { critical: 0, high: 0, medium: 0, low: 0, total: findings.length };
    for (var k = 0; k < findings.length; k++) {
      var s = findings[k].severity;
      if (counts[s] != null) counts[s]++;
    }
    var refuted = [];
    var rawRefuted = (trace && trace.refutedFlows) || [];
    for (var ri = 0; ri < rawRefuted.length; ri++) {
      var rf = rawRefuted[ri];
      var rSources = [];
      var seenRSrc = Object.create(null);
      for (var rj = 0; rj < (rf.source || []).length; rj++) {
        var rlbl = rf.source[rj].label;
        if (rlbl && !seenRSrc[rlbl]) {
          seenRSrc[rlbl] = true;
          rSources.push(rlbl);
        }
      }
      var rLoc = (rf.sink && rf.sink.location) || null;
      var rConds = [];
      if (rf.pathFormula && rf.pathFormula.expr) {
        rConds.push(rf.pathFormula.expr);
      }
      refuted.push({
        id: rf.id,
        sources: rSources,
        sink: {
          prop: (rf.sink && rf.sink.prop) || null,
          kind: (rf.sink && rf.sink.kind) || null,
          targetType: (rf.sink && rf.sink.targetType) || null,
          elementTag: (rf.sink && rf.sink.elementTag) || null,
        },
        file: rLoc ? rLoc.file : null,
        location: rLoc ? { line: rLoc.line || 0, col: rLoc.col || 0 } : null,
        conditions: rConds,
      });
    }
    return {
      findings: findings,
      summary: counts,
      refuted: refuted,
      refutedCount: refuted.length,
    };
  }

  // Kept for backwards compat — monaco-init.js historically
  // called __traceTaint(files) as its own entry point. We
  // leave it pointing at the shared trace path.
  globalThis.__traceTaint = async function (files, options) {
    var trace = await analyseAll(files, options);
    return taintFindingsFromTrace(trace);
  };

  // --- Unified runner --------------------------------------------------
  //
  // Runs ONE shared analyse() call and passes its `trace` into
  // every consumer (`domConvert`, `cspDerive`, `fetchTrace`, and
  // taint/PoC reshaping). Returns an aggregate object the UI
  // renders from.
  //
  // `options.accept` and `options.smtTimeoutMs` are forwarded
  // consistently so every consumer obeys the same precision /
  // budget setting. Any consumer failure is surfaced in
  // `warnings` with `partial: true` — never silently swallowed.
  globalThis.__runAllConsumers = async function (files, options) {
    options = options || {};
    var engineOpts = buildAnalyseOptions(options);

    var trace;
    try {
      trace = await analyseAll(files, options);
    } catch (e) {
      console.error('[analyzer] analyse failed:', e && (e.stack || e.message));
      var fallbackWarnings = [{
        severity: 'error',
        message: 'analysis failed: ' + (e && e.message ? e.message : String(e)),
      }];
      var fallbackConverted = {};
      try {
        fallbackConverted = (await J.consumers.domConvert.convertProject(
          files, engineOpts)) || {};
      } catch (ce) {
        console.error('[analyzer] convertProject failed:', ce && (ce.stack || ce.message));
        fallbackWarnings.push({
          severity: 'error',
          message: 'convertProject failed: ' + (ce && ce.message ? ce.message : String(ce)),
        });
      }
      return {
        convertedFiles: fallbackConverted,
        taint:   { findings: [], summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0 }, refuted: [], refutedCount: 0 },
        csp:     null,
        fetches: [],
        accept:  options.accept || null,
        allAssumptions: [],
        rejectedAssumptions: [],
        partial: true,
        warnings: fallbackWarnings,
        error:   e && e.message,
      };
    }

    var sharedOpts = Object.assign({}, engineOpts, { trace: trace });
    var warnings = (trace.warnings || []).slice();
    var partial = !!trace.partial;

    var convertedFiles = {};
    try {
      convertedFiles = (await J.consumers.domConvert.convertProject(
        files, sharedOpts)) || {};
    } catch (e) {
      console.error('[analyzer] convertProject failed:', e && (e.stack || e.message));
      partial = true;
      warnings.push({
        severity: 'error',
        message: 'convertProject failed: ' + (e && e.message ? e.message : String(e)),
      });
    }

    var taint  = taintFindingsFromTrace(trace);
    var csp    = null;
    var fetches = [];
    // Each consumer is independent — a failure in one shouldn't
    // take down the others, but it MUST mark the run partial and
    // surface a warning so incomplete output is never silent.
    try {
      csp = await J.consumers.cspDerive.derive(files, sharedOpts);
    } catch (e) {
      console.error('[analyzer] cspDerive failed:', e && (e.stack || e.message));
      partial = true;
      warnings.push({
        severity: 'error',
        message: 'cspDerive failed: ' + (e && e.message ? e.message : String(e)),
      });
    }
    try {
      fetches = await J.consumers.fetchTrace.trace(files, sharedOpts);
    } catch (e) {
      console.error('[analyzer] fetchTrace failed:', e && (e.stack || e.message));
      partial = true;
      warnings.push({
        severity: 'error',
        message: 'fetchTrace failed: ' + (e && e.message ? e.message : String(e)),
      });
    }

    return {
      convertedFiles: convertedFiles,
      taint:   taint,
      csp:     csp,
      fetches: fetches,
      accept:  options.accept || null,
      allAssumptions:      trace.assumptions || [],
      rejectedAssumptions: trace.rejectedAssumptions || [],
      externalScripts:     (trace.htmlResources && trace.htmlResources.scripts) || [],
      // Contained per-file and per-consumer failures. Zero
      // findings from a partial run is not a clean result and
      // must not render as one.
      partial:  partial,
      warnings: warnings,
    };
  };

  // --- Preset accept-set builders ------------------------------------
  //
  // Exposed so monaco-init.js can build the four mode presets
  // from the engine's own REASONS table instead of hardcoding
  // strings. Returns an Array<string> suitable for passing as
  // `options.accept` to __runAllConsumers.
  globalThis.__buildAcceptSet = function (mode) {
    var all = Object.values(J.REASONS || {});
    var def = Array.from(J.DEFAULT_ACCEPT || []);
    if (mode === 'fast') {
      // DEFAULT_ACCEPT plus smt-skipped.
      return def.concat(['smt-skipped']);
    }
    if (mode === 'exact') {
      // Remove performance shortcuts from DEFAULT_ACCEPT so
      // the engine walks every call context fresh and iterates
      // loops per-iteration.
      return def.filter(function (r) {
        return r !== 'summary-reused' && r !== 'loop-widening';
      });
    }
    if (mode === 'strict') {
      // Reject everything. The engine still raises assumptions
      // for unknowable bytes; they end up in
      // rejectedAssumptions and the UI flags them.
      return [];
    }
    // 'precise' and anything else → null (engine default).
    return null;
  };

  // --- Expose the reason catalogue to the UI ------------------------
  //
  // monaco-init.js renders a "Custom accept set" checkbox list
  // when the user wants fine-grained control. Each checkbox's
  // label comes from this ordered list. The categories match
  // docs/ASSUMPTIONS.md so the grouping in the UI mirrors the
  // design doc.
  globalThis.__assumptionCatalog = [
    { group: 'Theoretical floor',
      note:  'Bytes the engine cannot know at analysis time. Rejecting these is advisory — the engine still cannot read them.',
      reasons: [
        'network', 'attacker-input', 'persistent-state', 'dom-state',
        'ui-interaction', 'environmental', 'runtime-time', 'pseudorandom',
        'cryptographic-random', 'unsolvable-math',
      ] },
    { group: 'Environmental',
      note:  'Can be narrowed with more input to the analyser (e.g. a consumer-supplied TypeDB).',
      reasons: ['opaque-call', 'external-module', 'code-from-data'] },
    { group: 'Engineering gaps',
      note:  'Could be eliminated by implementing the missing transfer function.',
      reasons: ['unimplemented', 'heap-escape'] },
    { group: 'Performance shortcuts',
      note:  'Rejecting these is PRESCRIPTIVE — the engine actually stops taking the shortcut. Costs more time; gains precision.',
      reasons: ['loop-widening', 'summary-reused', 'smt-skipped'] },
  ];

})();
