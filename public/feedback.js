// NEW HIRE > Feature requests: file a feature request or bug report for Entity 360 as an r360 ticket (R360-CHG-<n>).
// Any signed-in person can use it: no Entity 360 role and no PIM activation (server/feedback.mjs).
// What the person types is kept in this browser until the ticket is filed, so an r360 outage loses nothing.
export const FEEDBACK_VIEW = 'feedback';
export const FEEDBACK_TITLE = ['Feature requests', 'Ask for a new feature or report a bug in Entity 360. It is filed as an r360 change request; no role or PIM activation needed.'];
export const DRAFT_STORE = 'e360.feedback.draft';
// r360 serves the form (owner, 2026-12-04: portable between the 360 apps; "Shared form served by r360"). It is drawn
// into this page, so the person stays in Entity 360; only the code comes from r360.
export const WIDGET_PATH = '/widgets/ticket-form.js';

// The message shown in place of the form when it can't be loaded from r360.
export function loadFailText(status) {
  if (!status?.configured) return { tone: 'warn', text: 'Filing tickets is not set up on this Entity 360 host yet. An admin runs, in an elevated PowerShell 7 window: cd C:\\src\\r360; pwsh -File .\\tools\\Set-R360E360Tickets.ps1 -Apply; C:\\src\\identity\\Install-E360Local.ps1 -Update -Apply' };
  return { tone: 'bad', text: `r360 can't be reached at ${status.r360Url}, so the ticket form can't load. Anything you already typed is kept in this browser; come back once r360 is running.` };
}

// Rail pages a ticket can be about, read from the menu so the list always matches it.
export function menuPages(doc) {
  const out = [];
  let section = '';
  for (const n of doc.querySelectorAll('#navigation .nav-label, #navigation [data-view]')) {
    if (n.classList.contains('nav-label')) { section = (n.querySelector('span')?.textContent || n.textContent).trim(); continue; }
    const label = n.textContent.trim();
    if (label) out.push(section ? `${section} > ${label}` : label);
  }
  return [...new Set(out)];
}

// importer: loads the module from a URL (a seam for tests; the browser uses import()).
export function createFeedbackUi({ root, api, toast = () => {}, storage = globalThis.localStorage, doc = globalThis.document, importer = url => import(url) }) {
  const el = (tag, props = {}, ...kids) => { const n = doc.createElement(tag); Object.assign(n, props); for (const k of kids) if (k != null) n.append(k); return n; };
  async function show() {
    const panel = root();
    const slot = el('div', { id: 'feedback-slot' }, el('p', { className: 'account-note', textContent: 'Loading the ticket form from r360...' }));
    const intro = el('p', { textContent: 'Anyone signed in to Entity 360 can file one. It becomes an R360-CHG change request in r360, filed with your own sign-in, so it shows who asked. If r360 is not running, nothing is lost: your text stays here until it is filed.' });
    const box = el('div', { className: 'panel' }, el('div', { className: 'panel-heading' }, el('div', {}, el('h2', { textContent: 'File a ticket' }), intro)), slot);
    panel.replaceChildren(box);
    let status = null;
    try { status = await api('/api/feedback/status'); } catch { /* shown below */ }
    let widget = null;
    if (status?.configured && status.r360Url) { try { widget = await importer(`${status.r360Url}${WIDGET_PATH}`); } catch { /* r360 down */ } }
    if (!widget?.mountTicketForm) {
      const m = loadFailText(status || { configured: true, r360Url: 'its address' });
      slot.replaceChildren(el('p', { className: `account-note r360-ticket-${m.tone}`, id: 'feedback-unavailable', textContent: m.text }));
      return;
    }
    widget.mountTicketForm({
      root: slot, appName: 'Entity 360', doc, storage, draftKey: DRAFT_STORE, pages: menuPages(doc), buttonClass: 'btn', noteClass: 'account-note',
      file: body => api('/api/feedback/tickets', { method: 'POST', body: JSON.stringify(body) }),
      onFiled: r => toast(r.message),
    });
  }
  return { show };
}
