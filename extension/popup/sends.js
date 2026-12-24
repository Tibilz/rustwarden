'use strict';

// ---------- Send ----------

async function viewSends() {
  let list;
  try {
    list = (await send('sends')).sends;
  } catch (e) {
    return toast(e.message);
  }
  const rows = list.map((sd) =>
    el(
      'div',
      { class: 'row', title: 'Klicken kopiert den Link', onclick: () => sd.url && copy(sd.url, 'Link') },
      el('div', { class: 'badge' }, sd.type === 1 ? 'DA' : 'TX'),
      el(
        'div',
        { class: 'txt' },
        el('div', { class: 'name' }, sd.name),
        el(
          'div',
          { class: 'sub' },
          [
            sd.type === 1 ? sd.fileName || 'Datei' : 'Text',
            sd.deletionDate && `bis ${new Date(sd.deletionDate).toLocaleDateString('de-DE')}`,
            `${sd.accessCount || 0}${sd.maxAccessCount ? '/' + sd.maxAccessCount : ''} Abrufe`,
          ]
            .filter(Boolean)
            .join(' · '),
        ),
      ),
      el(
        'div',
        { class: 'acts' },
        el(
          'button',
          {
            class: 'icon',
            title: 'Löschen',
            onclick: async (e) => {
              e.stopPropagation();
              if (!confirm(`Send „${sd.name}“ löschen?`)) return;
              try {
                await send('sendDelete', { id: sd.id });
                await viewSends();
              } catch (err) {
                toast(err.message);
              }
            },
          },
          icon('x'),
        ),
      ),
    ),
  );
  render(
    header('Send', {
      back: () => viewMain(false),
      actions: iconBtn('plus', 'Neues Send', () => viewSendNew()),
    }),
    el('main', { class: 'flush' }, rows.length ? rows : el('div', { class: 'empty' }, 'Noch keine Sends.')),
  );
}

function viewSendNew() {
  let file = null;
  const name = el('input', { type: 'text', autocomplete: 'off' });
  const text = el('textarea', {});
  const hidden = el('input', { type: 'checkbox' });
  const fileInfo = el('span', { class: 'muted small' }, 'Keine Datei gewählt');
  const textPart = el('div', {}, el('label', {}, 'Text'), text, el('label', { class: 'check' }, hidden, 'Text beim Abruf zunächst verbergen'));
  const filePart = el(
    'div',
    { style: 'display:none' },
    el('label', {}, 'Datei'),
    el(
      'div',
      { class: 'inline' },
      el(
        'button',
        {
          type: 'button',
          onclick: async () => {
            file = await pickFile();
            fileInfo.textContent = file ? `${file.name} (${Math.ceil(file.size / 1024)} kB)` : 'Keine Datei gewählt';
            if (file && !name.value) name.value = file.name;
          },
        },
        'Datei wählen',
      ),
      fileInfo,
    ),
  );
  const type = el(
    'select',
    {
      onchange: () => {
        if (type.value === 'file' && !inTab) return openTab('sends');
        textPart.style.display = type.value === 'file' ? 'none' : '';
        filePart.style.display = type.value === 'file' ? '' : 'none';
      },
    },
    el('option', { value: 'text' }, 'Text'),
    el('option', { value: 'file' }, 'Datei'),
  );
  const days = el('select', { value: '7' }, [1, 2, 3, 7, 14, 30].map((d) => el('option', { value: d }, d === 1 ? '1 Tag' : `${d} Tage`)));
  const max = el('input', { type: 'number', min: 1, placeholder: 'unbegrenzt' });
  const btn = el('button', { class: 'primary' }, 'Erstellen & Link kopieren');
  render(
    header('Neues Send', { back: () => viewSends() }),
    el(
      'main',
      {},
      el(
        'form',
        {
          onsubmit: busy(btn, async () => {
            const isFile = type.value === 'file';
            if (isFile && !file) throw new Error('Bitte eine Datei wählen');
            const job = (async () =>
              send('sendSave', {
                name: name.value.trim(),
                text: isFile ? null : text.value,
                hidden: hidden.checked,
                days: Number(days.value),
                maxAccess: Number(max.value) || null,
                file: isFile ? { name: file.name, b64: await fileB64(file) } : null,
              }))();
            copy(job.then((r) => r.url), 'Send erstellt – Link');
            await job;
            await viewSends();
          }),
        },
        el('label', {}, 'Art'),
        type,
        el('label', {}, 'Name'),
        name,
        textPart,
        filePart,
        el('label', {}, 'Wird gelöscht nach'),
        days,
        el('label', {}, 'Maximale Abrufe'),
        max,
        el('div', { class: 'btns' }, btn),
      ),
    ),
  );
  name.focus();
}
