// bounds.js — every numeric bound of the guard / sanitizer / solver
// layer, named and documented in ONE place.
//
// DESIGN-DECISIONS §D14 forbids hidden thresholds: an analysis result
// must never silently depend on a tuned constant. The bounds below are
// the ones that are genuinely required — to keep a backtracking regex
// matcher, a concrete string fold, an SMT disjunction or a witness
// search from consuming unbounded host time or memory. Each one obeys
// the same contract:
//
//   * hitting it falls back to the CONSERVATIVE result (the value /
//     branch is treated as unknown, taint and flows are kept);
//   * hitting it during analysis is VISIBLE: the engine raises an
//     assumption whose `details` name the constant (bounds that only
//     affect PoC witness synthesis surface as an `unknown` solver
//     status instead — no flow is ever dropped because of them);
//   * the value lives here and nowhere else
//     (test/guard-sanitizer-soundness.test.js checks that the files of
//     this layer contain no other numeric caps).

'use strict';

module.exports = Object.freeze({
  // Upper bound on the estimated number of backtracking steps for which
  // a program-supplied regex is run with the host RegExp engine on a
  // concrete string (src/regex.js `executionProfile` /
  // `estimatedSteps`). The structural ReDoS check comes first; this
  // budget only limits patterns already proven polynomial.
  NATIVE_REGEX_STEP_BUDGET: 5e7,

  // Maximum number of strings a finite regex language is expanded into
  // when it becomes an SMT disjunction (`re.test` path predicate), an
  // exact capture-group value set, or an excluded-character list.
  REGEX_FINITE_LANGUAGE_LIMIT: 64,

  // Maximum length of a string the engine materialises when folding
  // `repeat` / `padStart` / `padEnd` on concrete operands.
  CONCRETE_STRING_FOLD_LIMIT: 4096,

  // Number of leading pieces of `tainted.split(sep)` that get their own
  // SMT symbol (so a PoC can address `parts[0]` … `parts[N-1]`). Later
  // pieces are still tainted array elements, just without a symbol.
  SPLIT_SYMBOLIC_PIECES: 6,

  // Maximum nesting of symbolic decoders (`atob(decodeURIComponent(…))`)
  // and of virtual decoder roots (split / regex / JSON pieces of pieces)
  // the WITNESS solver peels when synthesising a PoC input. Deeper
  // formulas are solved as-is and may come back `unknown`.
  WITNESS_DECODER_NESTING_LIMIT: 4,
});
