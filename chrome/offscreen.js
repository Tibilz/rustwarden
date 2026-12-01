// Offscreen-Dokument (nur Chrome): leert die Zwischenablage, wenn der Hintergrund es verlangt.
'use strict';
browser.runtime.onMessage.addListener((m, sender, respond) => {
  if (!m || m.target !== 'offscreen' || sender.id !== browser.runtime.id) return;
  if (m.cmd === 'clearClipboard') {
    const put = (e) => {
      e.clipboardData.setData('text/plain', '');
      e.preventDefault();
    };
    document.addEventListener('copy', put, { once: true });
    document.execCommand('copy');
    document.removeEventListener('copy', put);
    respond({});
  }
});
