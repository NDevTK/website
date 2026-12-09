// jsanalyze — public package entry point
//
// Exposes the core static analysis library (`analyze`, `parse`, `query`,
// `AssumptionTracker`, `REASONS`, `DEFAULT_ACCEPT`, `resetCache`, and
// canonical engine utilities). Reference example consumers live under
// `consumers/`.

'use strict';

module.exports = require('./src/index.js');
