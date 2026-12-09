// INVESTIGATE > Access > Exchange & Purview. Pure renderer: data in, HTML out. Helpers come from the caller.
export const EXO_TAB = {
  title: 'Exchange & Purview',
  intro: 'Exchange Online role groups, direct Exchange role assignments, mailbox permissions and Microsoft Purview role groups for this user, directly or through any group they are in. Read live by PowerShell on the Entity 360 host with your own sign-in when this tab opens; nothing is stored.',
  scope: 'the Exchange Online and Purview delegated permissions (Grant-E360ExchangeScopes.ps1) and the ExchangeOnlineManagement module 3.8.0 or later on the Entity 360 host',
};
export const exoUrl = entity => `/api/investigate/exchange?id=${encodeURIComponent(entity.id)}&type=${encodeURIComponent(entity.type || 'user')}`;

const STATUS_TEXT = { denied: 'Not readable with your sign-in', error: 'Could not be read', notConnected: 'Not connected', noModule: 'Module missing', notRun: 'Not read' };

function table(id, headers, rows, esc) {
  return `<div class="table-wrap"><table class="event-table" data-table-id="${id}"><thead><tr>${headers.map(x => `<th>${esc(x)}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`;
}
function unread(title, p, esc) {
  return `<p class="account-note"><strong>${esc(title)}: ${esc(STATUS_TEXT[p?.status] || 'Not read')}.</strong> ${esc(p?.message || '')}</p>`;
}
const roleCell = (roles, esc) => roles.length ? `${esc(roles.slice(0, 4).join(', '))}${roles.length > 4 ? ` <small>and ${roles.length - 4} more</small>` : ''}` : 'None returned';

export function exoPanel(st, h) {
  const { esc, emptyBox, linkBtn } = h;
  const head = `<div class="panel-heading"><div><h2>${esc(EXO_TAB.title)}</h2><p>${esc(EXO_TAB.intro)}</p></div></div>`;
  if (!st || st.loading) return head + '<p class="muted">Loading. Connecting to Exchange Online and Purview takes 10 to 40 seconds.</p>';
  if (st.error) return head + emptyBox(`${st.error} This tab needs ${EXO_TAB.scope}.`);
  const d = st.data;
  if (d.status !== 'live') return head + emptyBox(d.message || 'Not read.');
  const ex = d.exchange || {}, pv = d.purview || {}, links = d.links || {};
  const out = [head];
  out.push(`<p class="account-note">Read ${esc(d.readAt ? new Date(d.readAt).toLocaleString() : 'now')} for <code>${esc(d.target?.upn || '')}</code>, matched against the user and ${esc(String(d.groupsChecked ?? 0))} groups they are in (from Entra).</p>`);

  // Each part is its own collapsible section (public/sections.js folds every .e360-section, collapsed by default),
  // in a bordered card so the five parts are clearly apart.
  const part = (title, count, body) => out.push(`<div class="e360-section exo-part"><h3>${esc(title)}${count == null ? '' : ` <span class="exo-count">${esc(String(count))}</span>`}</h3>${body}</div>`);
  const desc = d => d ? `<small class="exo-desc">${esc(d)}</small>` : '';

  if (ex.status !== 'live') part('Exchange Online', null, unread('Exchange Online', ex, esc));
  else {
    part('Exchange role groups', ex.roleGroups.length, ex.roleGroups.length ? table('exo-rolegroups', ['Role group', 'How assigned', 'Roles', ''], ex.roleGroups.map(g => `<tr><td>${esc(g.name)}${desc(g.description)}</td><td>${esc(g.via)}</td><td>${roleCell(g.roles, esc)}</td><td>${linkBtn(links.roleGroups, 'Open')}</td></tr>`), esc) : emptyBox('Not a member of any Exchange role group, directly or through a group.'));
    part('Direct Exchange role assignments', ex.directAssignments.length, ex.directAssignments.length ? table('exo-direct', ['Role', 'Scope', 'Assignment'], ex.directAssignments.map(a => `<tr><td>${esc(a.role)}</td><td>${esc(a.scope)}</td><td><code>${esc(a.name)}</code></td></tr>`), esc) : emptyBox('No Exchange management role is assigned to this user directly.'));
    part('Mailboxes this user can use', ex.canAccess.length, ex.canAccess.length ? table('exo-canaccess', ['Mailbox', 'Type', 'Permission', 'How assigned'], ex.canAccess.map(m => `<tr><td>${esc(m.mailbox)}${desc(m.address)}</td><td>${esc(m.kind)}</td><td>${esc(m.right)}</td><td>${esc(m.via)}</td></tr>`), esc) : emptyBox(`No Full Access, Send As or Send on Behalf on any other mailbox${ex.mailboxesChecked != null ? ` (${ex.mailboxesChecked} mailboxes checked)` : ''}.`));
    part('Who can use this user\'s mailbox', ex.ownMailbox.length, (ex.ownMailbox.length ? table('exo-ownmailbox', ['Holder', 'Permission', 'Inherited'], ex.ownMailbox.map(m => `<tr><td>${esc(m.holder)}</td><td>${esc(m.right)}</td><td>${m.inherited ? 'Yes' : 'No'}</td></tr>`), esc) : emptyBox('Nobody else has Full Access, Send As or Send on Behalf on this mailbox (or the user has no mailbox).'))
      + (ex.notes?.length ? `<p class="account-note">${esc(ex.notes.join(' · '))}</p>` : ''));
  }

  if (pv.status !== 'live') part('Purview role groups', null, unread('Microsoft Purview', pv, esc));
  else part('Purview role groups', pv.roleGroups.length, (pv.roleGroups.length ? table('exo-purview', ['Role group', 'How assigned', 'Roles', ''], pv.roleGroups.map(g => `<tr><td>${esc(g.name)}${desc(g.description)}</td><td>${esc(g.via)}</td><td>${roleCell(g.roles, esc)}</td><td>${linkBtn(links.purview, 'Open')}</td></tr>`), esc) : emptyBox('Not a member of any Purview role group, directly or through a group.'))
    + (pv.notes?.length ? `<p class="account-note">${esc(pv.notes.join(' · '))}</p>` : ''));
  return out.join('');
}
