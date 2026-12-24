// Schutz vor Clickjacking für unsere Fenster in Webseiten: Klicks zählen erst nach kurzer Anzeigedauer und – wo der
// Browser es melden kann (Chromium) – nur, solange das Fenster tatsächlich unverdeckt auf dem Bildschirm steht.
// Zusätzlich prüft das Content-Script die Einbettung (genuine() in content.js).
'use strict';
const guarded = (() => {
  const born = performance.now();
  let visible = typeof IntersectionObserverEntry === 'undefined' || !('isVisible' in IntersectionObserverEntry.prototype);
  if (!visible) {
    new IntersectionObserver((es) => (visible = es.at(-1).isVisible), { trackVisibility: true, delay: 100, threshold: [0, 0.5, 1] }).observe(document.body);
  }
  return (fn) => (e) => {
    if (e.isTrusted && visible && performance.now() - born > 400) fn(e);
  };
})();
