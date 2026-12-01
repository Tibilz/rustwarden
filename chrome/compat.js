// Chrome-Build: die Erweiterung nutzt durchgehend die Promise-API `browser.*` (wie Safari/Firefox).
// Chrome bietet dieselbe API in MV3 unter `chrome.*` an.
'use strict';
if (typeof globalThis.browser === 'undefined' && typeof chrome !== 'undefined') globalThis.browser = chrome;
globalThis.RW_PLATFORM = 'chrome';
