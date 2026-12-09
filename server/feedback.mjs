// NEW HIRE > Feature requests: any person signed in to Entity 360 files a feature request or bug report as an r360
// change request (R360-CHG-<n>). No Entity 360 role and no PIM activation are needed (owner, 2026-12-04: "any signed in
// user ... can file a ticket" and "I don't want the user to have to elevate").
// Entity 360 gets the person's own delegated token for r360's API (scope Tickets.Create, admin-consented once by
// r360's tools/Set-R360E360Tickets.ps1) and posts the ticket to r360. The token never reaches the browser.
// If r360 can't be reached, the person is told plainly and the page keeps what they typed (owner: "gracefully fail").
//   R360_URL            where r360 runs, e.g. http://localhost:3660
//   R360_TICKETS_SCOPE  api://<r360-web app id>/Tickets.Create
export const R360_TIMEOUT_MS = 20000;
export const KINDS = { feature: 'Feature request', bug: 'Bug report' };

export function feedbackConfig(env = process.env) {
  const url = String(env.R360_URL || '').trim().replace(/\/+$/, '');
  const scope = String(env.R360_TICKETS_SCOPE || '').trim();
  const okUrl = /^https?:\/\/[A-Za-z0-9.-]+(:\d+)?$/.test(url);
  const okScope = /^api:\/\/[0-9a-f-]{36}\/Tickets\.Create$/i.test(scope);
  return { configured: okUrl && okScope, url: okUrl ? url : '', scope: okScope ? scope : '', r360Requests: okUrl ? `${url}/#requests` : '' };
}
const SETUP = 'Filing tickets is not set up yet. On the Entity 360 host run: cd C:\\src\\r360; pwsh -File .\\tools\\Set-R360E360Tickets.ps1 -Apply; C:\\src\\identity\\Install-E360Local.ps1 -Update -Apply';

// Same limits r360 enforces, checked here first so the person gets the message without a round trip.
export function validateTicket(body) {
  const b = body && typeof body === 'object' ? body : {};
  const t = { kind: String(b.kind ?? ''), title: String(b.title ?? '').trim(), summary: String(b.summary ?? '').trim(), description: String(b.description ?? '').trim(), page: String(b.page ?? '').trim().slice(0, 120) };
  const bad = [];
  if (!KINDS[t.kind]) bad.push('Choose Feature request or Bug report.');
  if (t.title.length < 4 || t.title.length > 180) bad.push('Title must be 4 to 180 characters.');
  if (t.summary.length > 300) bad.push('Short description must be at most 300 characters.');
  if (t.description.length < 10 || t.description.length > 3800) bad.push('Details must be 10 to 3800 characters.');
  return { ticket: t, problems: bad };
}

const result = (status, message, extra = {}) => ({ status, message, ...extra });

// getToken(scope) returns the viewer's access token for r360's API, or throws. Never throws itself: every failure is a
// result the page can show, with the person's text kept on the page.
export async function fileTicket(body, { getToken, config = feedbackConfig(), fetcher = fetch, timeout = R360_TIMEOUT_MS } = {}) {
  const { ticket, problems } = validateTicket(body);
  if (problems.length) return result('invalid', problems.join(' '));
  if (!config.configured) return result('notConfigured', SETUP);
  let token;
  try { token = await getToken(config.scope); }
  catch (e) { return result('notConnected', `Entity 360 could not get a sign-in for r360 (${String(e?.errorCode || e?.message || 'no token').slice(0, 160)}). An admin runs tools/Set-R360E360Tickets.ps1 -Apply in C:\\src\\r360 once; then sign out of Entity 360 and back in.`); }
  let res, data = {};
  try {
    const send = path => fetcher(`${config.url}${path}`, { method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: JSON.stringify(ticket), signal: AbortSignal.timeout(timeout) });
    res = await send('/api/tickets');
    if (res.status === 404) res = await send('/api/e360/tickets'); // r360 from before the shared form
    data = await res.json().catch(() => ({}));
  } catch (e) {
    const timedOut = e?.name === 'TimeoutError' || e?.name === 'AbortError';
    return result('unreachable', `r360 ${timedOut ? `did not answer within ${timeout / 1000} seconds` : 'could not be reached'} at ${config.url}, so the ticket was not filed. What you typed is still here; try again once r360 is running.`);
  }
  if (res.ok && data.ok && data.changeNumber) return result('filed', `Filed ${data.changeNumber}.`, { changeNumber: data.changeNumber, number: data.number, r360Requests: config.r360Requests, ...(data.warning ? { warning: String(data.warning).slice(0, 300) } : {}) });
  const why = String(data.message || `HTTP ${res.status}`).slice(0, 400);
  if (res.status === 401 || res.status === 403) return result('refused', `r360 refused the ticket: ${why}`);
  if (res.status === 400) return result('invalid', why);
  return result('unreachable', `r360 could not file the ticket right now: ${why} What you typed is still here; try again later.`);
}
