// /elevate: the page another app on this PC (ex360) opens in a window to activate one PIM row. It runs as the person
// signed in to Entity 360: sign in here if needed, give the reason, and Entity 360 sends the request with that
// person's own token. When Microsoft confirms (or the request waits for approval), the opener is told to refresh.
import { activateFormHtml, wirePsBlock, setBusy, settled, friendlyError, groupNote, POLL_MS, POLL_MAX } from './pim.js';

const $ = s => document.querySelector(s);
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
let csrf = null, callers = [];
async function api(url, options = {}) {
  const res = await fetch(url, { credentials: 'same-origin', ...options, headers: { 'Content-Type': 'application/json', ...(csrf ? { 'X-CSRF-Token': csrf } : {}), ...options.headers } });
  let data = {}; try { data = await res.json(); } catch { /* not JSON */ }
  if (!res.ok) throw Object.assign(new Error(data.error || `Request failed (HTTP ${res.status}).`), { status: res.status });
  return data;
}
const status = (text, kind = '') => { const el = $('[data-el-status]'); el.textContent = text; el.className = `status ${kind}`; };
const show = (sel, on = true) => { $(sel).hidden = !on; };

// Tell the window that opened this page (ex360) what happened, so it can refresh. Only to the configured callers.
export function notifyOpener(message, { opener = globalThis.opener, origins = callers } = {}) {
  if (!opener || opener.closed) return 0;
  let n = 0;
  for (const o of origins) { try { opener.postMessage({ source: 'entity-360', kind: 'elevation', ...message }, o); n++; } catch { /* other origin */ } }
  return n;
}

function finish(text, message) {
  show('[data-el-form-host]', false); show('[data-el-done]');
  $('[data-el-done-text]').textContent = text;
  const told = notifyOpener(message);
  status(told ? 'The page that opened this window was told to refresh.' : 'Refresh the page that sent you here.', 'ok');
}

async function waitForActive(row) {
  for (let n = 1; n <= POLL_MAX; n++) {
    await new Promise(r => setTimeout(r, n === 1 ? 1500 : POLL_MS));
    try { const d = await api('/api/elevation/active'); if (settled(d.rows.map(r => ({ key: r.key, state: r.state })), row.key, 'activate')) return true; } catch { /* keep waiting */ }
    status(`Microsoft accepted the request. Waiting for ${row.name} to show as active (check ${n} of ${POLL_MAX}).`);
  }
  return false;
}

async function main() {
  const q = new URLSearchParams(location.search);
  const session = await api('/api/session'); csrf = session.csrf;
  if (session.mode !== 'live') {
    const back = `/elevate${location.search}`;
    $('[data-el-signin-link]').href = `/auth/login?return=${encodeURIComponent(back)}`;
    $('[data-el-signin-link]').addEventListener('click', e => setBusy(e.currentTarget, true, 'Opening sign-in…'));
    show('[data-el-signin]'); status('Not signed in to Entity 360.', 'err'); return;
  }
  const info = await api('/api/elevation'); callers = info.callers || [];
  const req = await api(`/api/elevation/request?${new URLSearchParams({ type: q.get('type') || '', name: q.get('name') || '', target: q.get('target') || '' })}`);
  const row = { type: req.type, name: req.name || req.type, target: req.target, key: keyOf(req) };
  $('[data-el-title]').textContent = `Activate ${row.name}`;
  status(`Signed in as ${session.viewer?.email || session.viewer?.name}. Reading the activation policy.`);
  let policy;
  try { policy = await api('/api/me/pim/policy', { method: 'POST', body: JSON.stringify({ type: row.type, target: row.target }) }); }
  catch (e) { policy = { maxMinutes: 480, justification: true, reason: e.message }; }
  const tenantId = session.activeTenant || session.defaultTenant || null;
  const host = $('[data-el-form-host]'); host.innerHTML = activateFormHtml(row, policy, { esc, tenantId }); show('[data-el-form-host]');
  const f = host.querySelector('[data-pim-form]');
  wirePsBlock(f, row, { tenantId });
  status(`Signed in as ${session.viewer?.email || session.viewer?.name}. Give the reason and choose Activate.`);
  f.querySelector('input[name="reason"]')?.focus();
  f.querySelector('[data-pim-cancel]').addEventListener('click', () => finish('Nothing was sent to Microsoft.', { status: 'Cancelled', type: row.type, name: row.name, key: row.key }));
  f.addEventListener('submit', async e => {
    e.preventDefault();
    const v = n => f.elements[n]?.value?.trim() || '', btn = f.querySelector('[data-pim-confirm]');
    setBusy(btn, true, 'Activating…'); f.querySelector('[data-pim-cancel]').disabled = true; status(`Sending the activation of ${row.name} to Microsoft.`);
    let r;
    try { r = await api('/api/elevation/activate', { method: 'POST', body: JSON.stringify({ type: row.type, target: row.target, action: 'activate', reason: v('reason'), minutes: Number(v('minutes')), ticket: v('ticketNumber') ? { number: v('ticketNumber'), system: v('ticketSystem') } : null }) }); }
    catch (err) { setBusy(btn, false); f.querySelector('[data-pim-cancel]').disabled = false; status(friendlyError(err.message), 'err'); return; }
    if (/pending/i.test(r.status || '')) return finish(`Request sent: ${r.status}. ${row.name} becomes active after an approver approves it.`, { status: r.status, requestId: r.id, type: row.type, name: row.name, key: row.key });
    const ok = await waitForActive(row);
    finish(ok ? `${row.name} is active.${groupNote(row)}` : `Microsoft accepted the request (${r.status || 'Submitted'}) but has not shown ${row.name} as active yet. Refresh in a minute.`, { status: ok ? 'Active' : r.status || 'Submitted', requestId: r.id, type: row.type, name: row.name, key: row.key });
  });
}
// Same keys as server/pim.mjs, so the poll can match the row.
export function keyOf({ type, target: t }) {
  if (type === 'Group') return `group|${t.groupId}|${t.accessId}`.toLowerCase();
  if (type === 'Entra role') return `entra|${t.roleDefinitionId}|${t.directoryScopeId}`.toLowerCase();
  return `azure|${t.roleDefinitionId}|${t.scope}`.toLowerCase();
}

if (typeof document !== 'undefined' && document.querySelector('[data-el-status]')) {
  $('[data-el-close]')?.addEventListener('click', () => globalThis.close());
  main().catch(e => status(e.status === 401 ? 'Not signed in to Entity 360. Reload this window to sign in.' : e.message, 'err'));
}
