// INVESTIGATE > Logs and Events: the event logs, in one tabbed page that works like Access.
//  - Authorization log: Entity 360's own allow and deny decisions, app-wide, E360.Admin only (authz-log.js draws it).
//  - Entra audit, PIM requests, Provisioning: Entra events for the user picked with Change user (tab-tables.js draws them).
// These used to live at #authz and on Access (#access/audit, #access/pimreq, #access/prov). Access now holds only what an
// identity can do today; what happened lives here. The old addresses still open the matching tab here.
export const EVENTS_VIEW = 'events';
export const EVENTS_TABS = ['authz', 'audit', 'pimreq', 'prov'];
// Sign-ins and Azure activity are tabs of this page too, but stay their own pages underneath (#signins, #activity), so
// their links, exports, role checks and date range work as before. The tab strip and the rail treat them as this page.
export const EVENTS_PAGE_TABS = ['signins', 'activity'];
export const EVENTS_GROUP = [EVENTS_VIEW, ...EVENTS_PAGE_TABS];
// The view a tab opens: Sign-ins and Azure activity open their own page; the rest open Logs and Events on that tab.
export const tabView = tab => EVENTS_PAGE_TABS.includes(tab) ? tab : EVENTS_VIEW;
// Tabs that read the selected identity.
export const ENTITY_EVENT_TABS = ['audit', 'pimreq', 'prov'];

// The new address for an old one (#authz, #access/audit, ...), or null when the address is not an old one.
export function legacyEventsHash(hash) {
  const [view, tab] = String(hash || '').replace(/^#\/?/, '').split('?')[0].split('/');
  if (view === 'authz') return `#${EVENTS_VIEW}/authz`;
  if (view === 'access' && ENTITY_EVENT_TABS.includes(tab)) return `#${EVENTS_VIEW}/${tab}`;
  if (view === EVENTS_VIEW && EVENTS_PAGE_TABS.includes(tab)) return `#${tab}`;
  return null;
}

// Pages that were renamed: a stored page name (favorites, the page to return to after sign-in) maps to its new page.
export const RENAMED_VIEWS = { authz: EVENTS_VIEW };
// The rail item that stands for a page: Sign-ins and Azure activity have none of their own any more.
export const railView = view => EVENTS_GROUP.includes(view) ? EVENTS_VIEW : view;
// The tab a page name opens on, for renamed pages that became a tab.
export const RENAMED_TABS = { authz: 'authz' };

// The tab to show: the one asked for when the viewer may see it, else the first one they may see.
// The Authorization log tab shows only for viewers who may read it (E360.Admin, see authzVisible).
export function eventsTabs({ admin }) { return EVENTS_TABS.filter(t => t !== 'authz' || admin); }
export function pickEventsTab(want, { admin }) {
  const tabs = eventsTabs({ admin });
  return tabs.includes(want) ? want : tabs[0];
}

export const NO_ENTITY_TEXT = 'No user is selected. Use Change user at the top (press /) to pick a person, application, managed identity or device, and this tab lists their events.';
