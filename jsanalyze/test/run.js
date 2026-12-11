// test/run.js — minimal test harness for jsanalyze
//
// Run with: node jsanalyze/test/run.js
//
// Each test file exports an array of { name, fn } entries. This
// runner executes them and prints pass/fail counts. No external
// dependencies.

'use strict';

const path = require('path');
const fs = require('fs');

const testFiles = [
  'parse.test.js',
  'assumptions.test.js',
  'ir.test.js',
  'domain.test.js',
  'transfer.test.js',
  'worklist.test.js',
  'analyze.test.js',
  'no-caps.test.js',
  'typedb.test.js',
  'source-classification.test.js',
  'sink-classification.test.js',
  'smt.test.js',
  'formula.test.js',
  'path-cond.test.js',
  'refine.test.js',
  'interproc.test.js',
  'per-path-type.test.js',
  'type-narrow.test.js',
  'scope.test.js',
  'loop.test.js',
  'try.test.js',
  'arrow.test.js',
  'destructure.test.js',
  'modern-js.test.js',
  'class.test.js',
  'wave8.test.js',
  'closure.test.js',
  'switch.test.js',
  'wave10.test.js',
  'wave11.test.js',
  'html.test.js',
  'accept.test.js',
  'dom-convert.test.js',
  'csp-derive.test.js',
  'fetch-trace.test.js',
  'taint-report.test.js',
  'state-channel.test.js',
  'construct-coverage.test.js',
  'writes.test.js',
  'legacy-replay.test.js',
  'smt-z3-hardening.test.js',
  'termination-soundness.test.js',
  'transfer-typedb-refine.test.js',
  'parse-ir-hardening.test.js',
  'html-consumers-hardening.test.js',
  'browser-bridge-e2e.test.js',
  'modern-web-collections.test.js',
  'poc-convert-upgrades.test.js',
  'async-gen-url-request.test.js',
  'esm-proxy-storage.test.js',
  'selector-dom-sarif.test.js',
  'crossframe-svg-es2024.test.js',
  'exceptions-events-smt.test.js',
  'url-iterables-srcdoc.test.js',
  'headers-formdata-channels.test.js',
  'es2025-clone-atob-poc.test.js',
  'composed-decoders-precision.test.js',
  'html-dom-schema.test.js',
  'iterables-decodeuri-collections.test.js',
  'nested-json-srcdoc-convert.test.js',
  'normalizers-escapers-fetchjson.test.js',
  'regex-guards-join-raw.test.js',
  'url-protocol-return-precision.test.js',
  'html-context-oracle.test.js',
  'allowlists-trustedtypes-mapjoin.test.js',
  'js-oracle-dict-svg-reduce.test.js',
  'm29-spread-numeric-origin-regex.test.js',
  'm30-nested-dom-encoders-getall.test.js',
  'm31-closures-blob-stringify-pushjoin.test.js',
  'm32-regexp-matchall-multivariant-callloops.test.js',
  'm33-dom-escaper-script-nodes-groupby-branches.test.js',
  'm34-realworld-hardening.test.js',
  'external-scripts.test.js',
  'strict-csp-and-library-tracing.test.js',
  'ecmascript-semantics.test.js',
  'architecture-boundary.test.js',
];

// The list above fixes the execution order of the established suites.
// Any other `*.test.js` file in this directory is discovered and run
// after them, so a new suite can never be silently left out. Optional
// CLI arguments filter by substring: `node run.js parse html`.
function resolveTestFiles(filters) {
  const onDisk = fs.readdirSync(__dirname).filter(f => f.endsWith('.test.js')).sort();
  const listed = new Set(testFiles);
  const all = testFiles.concat(onDisk.filter(f => !listed.has(f)));
  if (filters.length === 0) return all;
  return all.filter(f => filters.some(q => f.includes(q)));
}

async function main() {
  let total = 0, passed = 0, failed = 0;
  const failures = [];
  const filters = process.argv.slice(2);
  const selected = resolveTestFiles(filters);
  if (selected.length === 0) {
    console.log('No test files match: ' + filters.join(' '));
    process.exit(1);
  }
  for (const tf of selected) {
    const full = path.join(__dirname, tf);
    if (!fs.existsSync(full)) {
      total++;
      failed++;
      failures.push({ file: tf, name: '(load)', error: new Error('listed test file does not exist') });
      continue;
    }
    const mod = require(full);
    if (!mod.tests || !Array.isArray(mod.tests)) {
      total++;
      failed++;
      failures.push({ file: tf, name: '(load)', error: new Error('test file does not export a `tests` array') });
      continue;
    }
    console.log('\n' + tf);
    console.log('-'.repeat(tf.length));
    for (const t of mod.tests) {
      total++;
      try {
        await t.fn();
        passed++;
        process.stdout.write('.');
      } catch (e) {
        failed++;
        process.stdout.write('F');
        failures.push({ file: tf, name: t.name, error: e });
      }
    }
    console.log('');
  }
  console.log('\n' + '='.repeat(60));
  console.log('Total: ' + total + '  Passed: ' + passed + '  Failed: ' + failed);
  if (failures.length > 0) {
    console.log('');
    for (const f of failures) {
      console.log('FAIL ' + f.file + ' :: ' + f.name);
      console.log('  ' + (f.error.message || f.error));
      if (f.error.stack) {
        console.log('  ' + f.error.stack.split('\n').slice(1, 4).join('\n  '));
      }
    }
    process.exit(1);
  }
  process.exit(0);
}

// Simple assertion helpers used by test files.
function assert(cond, msg) {
  if (!cond) throw new Error('assertion failed: ' + (msg || ''));
}
function assertEqual(actual, expected, msg) {
  if (actual !== expected) {
    throw new Error((msg || 'values differ') + '\n  expected: ' + JSON.stringify(expected) + '\n  actual:   ' + JSON.stringify(actual));
  }
}
function assertDeepEqual(actual, expected, msg) {
  const a = JSON.stringify(actual);
  const e = JSON.stringify(expected);
  if (a !== e) {
    throw new Error((msg || 'values differ') + '\n  expected: ' + e + '\n  actual:   ' + a);
  }
}
function assertThrows(fn, msg) {
  let threw = false;
  try { fn(); } catch (_) { threw = true; }
  if (!threw) throw new Error('expected to throw: ' + (msg || ''));
}

module.exports = { assert, assertEqual, assertDeepEqual, assertThrows };

if (require.main === module) main();
