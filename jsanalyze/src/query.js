// query.js — pure query functions over a Trace
//
// Every function here is a simple read of precomputed trace
// arrays. No re-walking, no mutation. Safe to call arbitrarily.

'use strict';

function calls(trace, filter) {
  const out = [];
  for (const c of (trace && trace.calls) || []) {
    if (filter && !matchCallFilter(c, filter)) continue;
    out.push(c);
  }
  return out;
}

function matchEffectFilter(eff, filter) {
  if (!eff) return false;
  if (typeof filter === 'string') return eff.kind === filter;
  if (typeof filter === 'function') return !!filter(eff);
  if (filter && typeof filter === 'object') {
    for (const k of Object.keys(filter)) {
      if (eff[k] !== filter[k]) return false;
    }
    return true;
  }
  return true;
}

// Query calls by semantic effect descriptor (e.g. `query.effects(trace, 'network-request')`
// or `query.effects(trace, { kind: 'code-eval', form: 'eval' })`).
function effects(trace, filter) {
  const out = [];
  for (const c of (trace && trace.calls) || []) {
    const eff = c && c.resolved && c.resolved.effect;
    if (!eff) continue;
    if (filter !== undefined && !matchEffectFilter(eff, filter)) continue;
    out.push(c);
  }
  return out;
}

function matchCallFilter(c, filter) {
  if (filter.excludeUserClosures && c.resolved && c.resolved.isUserClosure) return false;
  if (filter.effect !== undefined && !matchEffectFilter(c.resolved && c.resolved.effect, filter.effect)) return false;
  if (filter.targetType && (!c.resolved || c.resolved.targetType !== filter.targetType)) return false;
  if (filter.prop && (!c.resolved || c.resolved.prop !== filter.prop)) return false;
  if (filter.targets && !filter.targets.some(t => (c.callee.text || '').startsWith(t))) return false;
  if (filter.reached && c.reachability !== 'reachable') return false;
  if (filter.site && !filter.site(c.site)) return false;
  return true;
}

function taintFlows(trace, filter) {
  const out = [];
  for (const f of trace.taintFlows) {
    if (filter && !matchFlowFilter(f, filter)) continue;
    out.push(f);
  }
  return out;
}

function matchFlowFilter(f, filter) {
  if (filter.severity && f.severity !== filter.severity) return false;
  if (filter.source) {
    if (!Array.isArray(f.source) || !f.source.some(s => s && s.label === filter.source)) {
      return false;
    }
  }
  if (filter.sinkKind && (!f.sink || f.sink.kind !== filter.sinkKind)) return false;
  return true;
}

// Taint escapes: tainted values handed to code outside the analysis
// (an unresolved callee, an external module, a property of an object
// of unknown origin). These are NOT findings — nothing is known about
// what the receiving code does — but each one marks a place where a
// real flow may continue unseen.
//
//   filter.source   — only escapes carrying this source label
//   filter.reason   — reason code (or array): 'opaque-call',
//                     'external-module', 'heap-escape'
//   filter.role     — 'argument' | 'receiver' | 'property'
//   filter.callee   — exact callee name, or a predicate over it
function taintEscapes(trace, filter) {
  const out = [];
  for (const e of (trace && trace.taintEscapes) || []) {
    if (filter && !matchEscapeFilter(e, filter)) continue;
    out.push(e);
  }
  return out;
}

function matchEscapeFilter(e, filter) {
  if (filter.source) {
    if (!Array.isArray(e.source) || !e.source.some(s => s && s.label === filter.source)) return false;
  }
  if (filter.reason) {
    const reasons = Array.isArray(filter.reason) ? filter.reason : [filter.reason];
    if (!reasons.includes(e.reason)) return false;
  }
  if (filter.role && e.role !== filter.role) return false;
  if (filter.callee !== undefined) {
    if (typeof filter.callee === 'function') {
      if (!filter.callee(e.callee)) return false;
    } else if (e.callee !== filter.callee) {
      return false;
    }
  }
  return true;
}

function innerHtmlAssignments(trace) {
  return trace.innerHtmlAssignments.slice();
}

function stringLiterals(trace, filter) {
  const out = [];
  for (const l of trace.stringLiterals) {
    if (filter && filter.context && l.context !== filter.context) continue;
    out.push(l);
  }
  return out;
}

function valueSetOf(trace, path) {
  return trace.mayBe[path] || null;
}

function callGraph(trace) {
  return { nodes: trace.callGraph.nodes.slice(), edges: trace.callGraph.edges.slice() };
}

function assumptions(trace, filter) {
  const out = [];
  for (const a of trace.assumptions) {
    if (filter && !matchAssumptionFilter(a, filter)) continue;
    out.push(a);
  }
  return out;
}

function matchAssumptionFilter(a, filter) {
  if (filter.reason) {
    const reasons = Array.isArray(filter.reason) ? filter.reason : [filter.reason];
    if (!reasons.includes(a.reason)) return false;
  }
  if (filter.severity && a.severity !== filter.severity) return false;
  if (filter.file && a.location.file !== filter.file) return false;
  if (filter.affectsPath && a.affects !== filter.affectsPath) return false;
  return true;
}

function reachability(trace, location) {
  // Location may be passed by pos or by (file, line, col).
  // When multiple IR instructions map to the same source site,
  // `'reachable'` takes precedence over `'unreachable'`.
  let verdict = 'unknown';
  if (typeof location === 'number') {
    for (const [loc, v] of trace.reachability) {
      if (loc.pos === location) {
        if (v === 'reachable') return 'reachable';
        verdict = v;
      }
    }
    return verdict;
  }
  for (const [loc, v] of trace.reachability) {
    if (loc.file === location.file && loc.line === location.line && loc.col === location.col) {
      if (v === 'reachable') return 'reachable';
      verdict = v;
    }
  }
  return verdict;
}

// Reconstruct an ordered source-to-sink provenance path for a taint
// flow (or flow id), following assumption dependency chains from
// source reads through intermediate derivations to the sink.
function pathTo(trace, finding) {
  if (!trace) return null;
  let flow = finding;
  if (typeof finding === 'number') {
    flow = (trace.taintFlows || []).find(f => f && f.id === finding) || null;
  }
  if (!flow) return null;

  const byId = Object.create(null);
  for (const a of trace.assumptions || []) {
    byId[a.id] = a;
  }

  // Topological traversal of flow.assumptionIds following `a.chain`
  // dependencies so root source assumptions appear before derived steps.
  const orderedAssumptions = [];
  const visited = new Set();
  const stack = [];
  const roots = Array.isArray(flow.assumptionIds) ? flow.assumptionIds : [];
  for (let i = roots.length - 1; i >= 0; i--) {
    stack.push({ id: roots[i], expanded: false });
  }
  while (stack.length > 0) {
    const item = stack.pop();
    const a = byId[item.id];
    if (!a) continue;
    if (item.expanded) {
      if (!visited.has('done:' + a.id)) {
        visited.add('done:' + a.id);
        orderedAssumptions.push(a);
      }
      continue;
    }
    if (visited.has('seen:' + a.id)) continue;
    visited.add('seen:' + a.id);
    stack.push({ id: a.id, expanded: true });
    if (Array.isArray(a.chain)) {
      for (let j = a.chain.length - 1; j >= 0; j--) {
        if (!visited.has('seen:' + a.chain[j])) {
          stack.push({ id: a.chain[j], expanded: false });
        }
      }
    }
  }

  const steps = [];
  for (const s of flow.source || []) {
    steps.push({
      kind: 'source',
      label: s.label || null,
      delivery: s.delivery || null,
      location: s.location || null,
      detail: 'source `' + (s.label || 'unknown') + '`' +
        (s.delivery ? ' (' + s.delivery + ')' : ''),
    });
  }
  for (const a of orderedAssumptions) {
    steps.push({
      kind: 'assumption',
      id: a.id,
      reason: a.reason,
      severity: a.severity,
      location: a.location || null,
      detail: a.details || '',
    });
  }
  if (flow.sink) {
    steps.push({
      kind: 'sink',
      sinkKind: flow.sink.kind || null,
      prop: flow.sink.prop || null,
      elementTag: flow.sink.elementTag || null,
      location: flow.sink.location || null,
      detail: 'sink `' + (flow.sink.prop || flow.sink.kind || 'unknown') + '`',
    });
  }

  return {
    flowId: flow.id != null ? flow.id : null,
    sources: (flow.source || []).slice(),
    sink: flow.sink || null,
    steps,
    assumptions: orderedAssumptions,
    pathFormula: flow.pathFormula || null,
    valueFormula: flow.valueFormula || null,
  };
}

// Helper: accept a Value and return the single concrete primitive
// if it's a Concrete value, else null.
function asConcrete(value) {
  if (!value) return null;
  if (value.kind === 'concrete') return value.value;
  return null;
}

// Helper: enumerate every concrete primitive a Value can take, or
// null if it's unenumerable.
function enumerate(value) {
  if (!value) return null;
  if (value.kind === 'concrete') return [value.value];
  if (value.kind === 'oneOf') return value.values.slice();
  return null;
}

// Helper: resolve the flow-sensitively attached TypeDB typeName on
// the Value, or null.
function typeName(value) {
  return value && value.typeName ? value.typeName : null;
}

module.exports = {
  calls, effects, taintFlows, taintEscapes, innerHtmlAssignments, stringLiterals,
  valueSetOf, callGraph, assumptions, reachability, pathTo,
  asConcrete, enumerate, typeName,
};
