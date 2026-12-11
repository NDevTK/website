// typedb-es-builtins.js — ECMAScript built-in member catalogue.
//
// Pure data plus one merge function. The browser TypeDB in
// `default-typedb.js` was grown around the DOM: it lists the
// members of built-in prototypes that mattered for taint (string
// slicing, array iteration) and nothing else. Every member it
// did not list used to look "absent" to the engine, and an absent
// method called on a concrete receiver is a TypeError — so
// `(19.999).toFixed(2)` aborted the abstract execution of the
// whole program.
//
// The engine no longer equates "no model" with "absent" (see
// `propLookupForVariant` in transfer.js), so correctness does not
// depend on this file. What it buys is PRECISION: each entry here
// turns an opaque call with a soundness assumption into a typed,
// label-propagating result.
//
// `install(db)` only ADDS: an existing descriptor in the target
// TypeDB always wins, so hand-tuned entries (smtOp, sanitizer,
// sink annotations) are never overridden, and the function is
// idempotent.
//
// Descriptor vocabulary (the same one default-typedb.js uses):
//   returnType                  — TypeDB type of the result
//   preservesLabelsFromReceiver — result is derived from `this`
//   preservesLabelsFromArgs     — result is derived from every argument
//   preservesLabelsFromArg: N   — result is derived from argument N

'use strict';

// Result derived from the receiver.
const strR = { returnType: 'String', preservesLabelsFromReceiver: true };
const numR = { returnType: 'Number', preservesLabelsFromReceiver: true };
const boolR = { returnType: 'Boolean', preservesLabelsFromReceiver: true };
// Result derived from the receiver and the arguments.
const strRA = { returnType: 'String', preservesLabelsFromReceiver: true, preservesLabelsFromArgs: true };
// Result carries no attacker-chosen content. Methods that STORE an argument
// into the receiver (Map#set, Set#add, ...) are deliberately not listed: on a
// receiver the engine cannot see into, that write would be lost without a
// trace, so those calls keep their `opaque-call` assumption.
const num = { returnType: 'Number' };
const bool = { returnType: 'Boolean' };
const str = { returnType: 'String' };
const none = {};

function each(names, desc) {
  const out = {};
  for (const n of names) out[n] = desc;
  return out;
}

const TYPED_ARRAY_METHODS = Object.assign(
  each(['at', 'find', 'findLast', 'reduce', 'reduceRight', 'forEach', 'set'], { preservesLabelsFromReceiver: true }),
  each(['copyWithin', 'fill', 'filter', 'map', 'reverse', 'slice', 'sort', 'subarray',
    'toReversed', 'toSorted', 'with'], { returnType: 'Uint8Array', preservesLabelsFromReceiver: true }),
  each(['every', 'some', 'includes'], bool),
  each(['findIndex', 'findLastIndex', 'indexOf', 'lastIndexOf'], num),
  each(['join', 'toString', 'toLocaleString', 'toBase64', 'toHex'], strR),
  each(['entries', 'keys', 'values'], { returnType: 'Iterator', preservesLabelsFromReceiver: true }),
  each(['setFromBase64', 'setFromHex'], { returnType: 'Object' })
);

const DATA_VIEW_METHODS = Object.assign(
  each(['getInt8', 'getUint8', 'getInt16', 'getUint16', 'getInt32', 'getUint32',
    'getFloat16', 'getFloat32', 'getFloat64'], numR),
  each(['getBigInt64', 'getBigUint64'], { returnType: 'BigInt', preservesLabelsFromReceiver: true }),
  each(['setInt8', 'setUint8', 'setInt16', 'setUint16', 'setInt32', 'setUint32',
    'setFloat16', 'setFloat32', 'setFloat64', 'setBigInt64', 'setBigUint64'], none)
);

const DATE_METHODS = Object.assign(
  each(['getDate', 'getDay', 'getFullYear', 'getHours', 'getMilliseconds', 'getMinutes',
    'getMonth', 'getSeconds', 'getTime', 'getTimezoneOffset', 'getUTCDate', 'getUTCDay',
    'getUTCFullYear', 'getUTCHours', 'getUTCMilliseconds', 'getUTCMinutes', 'getUTCMonth',
    'getUTCSeconds', 'getYear', 'valueOf',
    'setDate', 'setFullYear', 'setHours', 'setMilliseconds', 'setMinutes', 'setMonth',
    'setSeconds', 'setTime', 'setUTCDate', 'setUTCFullYear', 'setUTCHours',
    'setUTCMilliseconds', 'setUTCMinutes', 'setUTCMonth', 'setUTCSeconds', 'setYear'], num),
  each(['toDateString', 'toISOString', 'toJSON', 'toLocaleDateString', 'toLocaleString',
    'toLocaleTimeString', 'toString', 'toTimeString', 'toUTCString', 'toGMTString'], str)
);

const INTL_FORMATTER = {
  extends: 'Object',
  methods: Object.assign(
    each(['format', 'select', 'selectRange', 'formatRange'], { returnType: 'String', preservesLabelsFromArgs: true }),
    each(['formatToParts', 'formatRangeToParts', 'segment'], { returnType: 'Array', preservesLabelsFromArgs: true }),
    { compare: num, resolvedOptions: { returnType: 'Object' }, of: { returnType: 'String', preservesLabelsFromArgs: true } }
  ),
};

// --- Prototype members ------------------------------------------------------
const TYPES = {
  Object: {
    methods: {
      __defineGetter__: none,
      __defineSetter__: none,
      __lookupGetter__: none,
      __lookupSetter__: none,
    },
  },
  Function: {
    props: {
      length: { readType: 'Number' },
      name:   { readType: 'String' },
    },
  },
  Number: {
    extends: 'Object',
    methods: Object.assign(
      each(['toExponential', 'toFixed', 'toPrecision', 'toString', 'toLocaleString'], strR),
      { valueOf: numR }
    ),
  },
  Boolean: {
    extends: 'Object',
    methods: { toString: strR, valueOf: boolR },
  },
  BigInt: {
    extends: 'Object',
    methods: {
      toString: strR,
      toLocaleString: strR,
      valueOf: { returnType: 'BigInt', preservesLabelsFromReceiver: true },
    },
  },
  Symbol: {
    extends: 'Object',
    props: { description: { readType: 'String' } },
    methods: { toString: strR, valueOf: { returnType: 'Symbol' } },
  },
  String: {
    methods: Object.assign(
      // Annex B HTML wrappers build markup around the receiver and
      // interpolate their argument, so both carry through.
      each(['anchor', 'big', 'blink', 'bold', 'fixed', 'fontcolor', 'fontsize', 'italics',
        'link', 'small', 'strike', 'sub', 'sup'], strRA),
      each(['toLocaleLowerCase', 'toLocaleUpperCase', 'toWellFormed', 'valueOf'], strR),
      // A code unit IS the string's content in another encoding:
      // `String.fromCharCode(s.charCodeAt(i))` rebuilds it, so the
      // number stays labelled. A comparison result or an index does not.
      each(['charCodeAt', 'codePointAt'], numR),
      each(['localeCompare', 'search'], num),
      {
        isWellFormed: bool,
        match:    { preservesLabelsFromReceiver: true },
        matchAll: { returnType: 'Iterator', preservesLabelsFromReceiver: true },
      }
    ),
  },
  RegExp: {
    props: Object.assign(each(['dotAll', 'hasIndices', 'sticky', 'unicode', 'unicodeSets'], { readType: 'Boolean' })),
    methods: { compile: { returnType: 'RegExp', preservesLabelsFromReceiver: true } },
  },
  Date: { methods: DATE_METHODS },
  Error: {
    props: { cause: {} },
    methods: { toString: strR },
  },
  Map: {
    methods: {
      get: { preservesLabelsFromReceiver: true },
      has: bool,
      delete: bool,
      clear: none,
      forEach: none,
      entries: { returnType: 'Iterator', preservesLabelsFromReceiver: true },
      keys:    { returnType: 'Iterator', preservesLabelsFromReceiver: true },
      values:  { returnType: 'Iterator', preservesLabelsFromReceiver: true },
    },
  },
  Set: {
    methods: Object.assign(
      {
        has: bool,
        delete: bool,
        clear: none,
        forEach: none,
        entries: { returnType: 'Iterator', preservesLabelsFromReceiver: true },
        keys:    { returnType: 'Iterator', preservesLabelsFromReceiver: true },
        values:  { returnType: 'Iterator', preservesLabelsFromReceiver: true },
      },
      each(['union', 'intersection', 'difference', 'symmetricDifference'],
        { returnType: 'Set', preservesLabelsFromReceiver: true, preservesLabelsFromArgs: true }),
      each(['isSubsetOf', 'isSupersetOf', 'isDisjointFrom'], bool)
    ),
  },
  WeakMap: {
    methods: {
      get: { preservesLabelsFromReceiver: true },
      has: bool,
      delete: bool,
    },
  },
  WeakSet: {
    methods: { has: bool, delete: bool },
  },
  WeakRef: { methods: { deref: { preservesLabelsFromReceiver: true } } },
  ArrayBuffer: {
    props: Object.assign(
      each(['byteLength', 'maxByteLength'], { readType: 'Number' }),
      each(['resizable', 'detached'], { readType: 'Boolean' })
    ),
    methods: Object.assign(
      each(['slice', 'transfer', 'transferToFixedLength'], { returnType: 'ArrayBuffer', preservesLabelsFromReceiver: true }),
      { resize: none }
    ),
  },
  DataView: {
    props: Object.assign(
      each(['byteLength', 'byteOffset'], { readType: 'Number' }),
      { buffer: { readType: 'ArrayBuffer' } }
    ),
    methods: DATA_VIEW_METHODS,
  },
  Uint8Array: {
    extends: 'Object',
    props: Object.assign(
      each(['length', 'byteLength', 'byteOffset', 'BYTES_PER_ELEMENT'], { readType: 'Number' }),
      { buffer: { readType: 'ArrayBuffer' } }
    ),
    methods: TYPED_ARRAY_METHODS,
  },
  URLSearchParams: {
    props: { size: { readType: 'Number' } },
    methods: { sort: none },
  },
  // Server-sent events: every named event an EventSource delivers is
  // a MessageEvent (`es.addEventListener('update', e => e.data)`);
  // only the connection lifecycle events are plain Events.
  EventSource: {
    eventTypes: { '*': 'MessageEvent', open: 'Event', error: 'Event' },
  },
  // `Intl.*` formatters: locale-dependent output, never a source.
  IntlFormatter: INTL_FORMATTER,
  GlobalIntlFormatterCtor: {
    call: { returnType: 'IntlFormatter' },
    construct: { returnType: 'IntlFormatter' },
    methods: { supportedLocalesOf: { returnType: 'Array' } },
  },
  GlobalIntl: {
    builtinName: 'Intl',
    props: each(['Collator', 'DateTimeFormat', 'DisplayNames', 'DurationFormat', 'ListFormat',
      'NumberFormat', 'PluralRules', 'RelativeTimeFormat', 'Segmenter'],
      { readType: 'GlobalIntlFormatterCtor' }),
    methods: {
      getCanonicalLocales: { returnType: 'Array', preservesLabelsFromArgs: true },
      supportedValuesOf: { returnType: 'Array' },
    },
  },
};

// --- Static members of constructors / namespaces ------------------------------
//
// Keyed by `builtinName`, resolved to whichever TypeDB type declares
// that name, so a renamed constructor type keeps working.
const STATICS = {
  Number: {
    props: each(['EPSILON', 'MAX_SAFE_INTEGER', 'MAX_VALUE', 'MIN_SAFE_INTEGER', 'MIN_VALUE',
      'NaN', 'NEGATIVE_INFINITY', 'POSITIVE_INFINITY'], { readType: 'Number' }),
  },
  Math: {
    props: each(['E', 'LN10', 'LN2', 'LOG10E', 'LOG2E', 'PI', 'SQRT1_2', 'SQRT2'], { readType: 'Number' }),
    methods: each(['f16round', 'sumPrecise'], { returnType: 'Number', sanitizer: true, sanitizes: 'all' }),
  },
  BigInt: {
    methods: each(['asIntN', 'asUintN'], { returnType: 'BigInt' }),
  },
  Array: {
    methods: { fromAsync: { returnType: 'Promise', innerType: 'Array' } },
  },
  Object: {
    methods: {
      isExtensible: bool,
      preventExtensions: { returnType: 'Object' },
      getOwnPropertySymbols: { returnType: 'Array' },
    },
  },
};

// Label flow missing from a descriptor the hand-written TypeDB already
// has. Unlike the catalogue above, an amendment adds a FIELD to an
// existing entry (and never changes a field that entry sets):
// `String.fromCharCode(code)` builds its result out of its arguments,
// so a string rebuilt code unit by code unit stays tainted.
const STATIC_AMENDMENTS = {
  String: {
    fromCharCode:  { preservesLabelsFromArgs: true },
    fromCodePoint: { preservesLabelsFromArgs: true },
    raw:           { preservesLabelsFromArgs: true },
  },
};

function hasOwn(obj, key) {
  return obj != null && Object.prototype.hasOwnProperty.call(obj, key);
}

function mergeMembers(target, kind, members) {
  if (!members) return;
  if (!hasOwn(target, kind) || !target[kind]) target[kind] = {};
  const dst = target[kind];
  for (const name in members) {
    if (!hasOwn(members, name)) continue;
    // A method must not shadow a hand-written property of the same
    // name on the same type, or the other way round.
    if (hasOwn(dst, name)) continue;
    const other = kind === 'methods' ? target.props : target.methods;
    if (other && hasOwn(other, name)) continue;
    dst[name] = members[name];
  }
}

function install(db) {
  if (!db || !db.types) return db;
  if (db._esBuiltinsInstalled) return db;
  for (const typeName in TYPES) {
    if (!hasOwn(TYPES, typeName)) continue;
    const src = TYPES[typeName];
    if (!hasOwn(db.types, typeName) || !db.types[typeName]) db.types[typeName] = {};
    const dst = db.types[typeName];
    for (const k in src) {
      if (!hasOwn(src, k) || k === 'methods' || k === 'props') continue;
      if (!hasOwn(dst, k)) dst[k] = src[k];
    }
    mergeMembers(dst, 'props', src.props);
    mergeMembers(dst, 'methods', src.methods);
  }
  const byBuiltinName = Object.create(null);
  for (const typeName in db.types) {
    if (!hasOwn(db.types, typeName)) continue;
    const td = db.types[typeName];
    if (td && typeof td.builtinName === 'string' && !byBuiltinName[td.builtinName]) {
      byBuiltinName[td.builtinName] = td;
    }
  }
  for (const bName in STATICS) {
    if (!hasOwn(STATICS, bName)) continue;
    const dst = byBuiltinName[bName];
    if (!dst) continue;
    mergeMembers(dst, 'props', STATICS[bName].props);
    mergeMembers(dst, 'methods', STATICS[bName].methods);
  }
  for (const bName in STATIC_AMENDMENTS) {
    if (!hasOwn(STATIC_AMENDMENTS, bName)) continue;
    const dst = byBuiltinName[bName];
    if (!dst || !dst.methods) continue;
    for (const name in STATIC_AMENDMENTS[bName]) {
      const cur = dst.methods[name];
      if (!cur) continue;
      const add = STATIC_AMENDMENTS[bName][name];
      let next = null;
      for (const f in add) {
        if (hasOwn(cur, f)) continue;
        if (!next) next = Object.assign({}, cur);
        next[f] = add[f];
      }
      if (next) dst.methods[name] = next;
    }
  }
  if (db.roots && !hasOwn(db.roots, 'Intl')) db.roots.Intl = 'GlobalIntl';
  Object.defineProperty(db, '_esBuiltinsInstalled', { value: true, enumerable: false });
  return db;
}

module.exports = { install, TYPES, STATICS };
