// Favorite pages and a hideable rail.
//  - A star next to each page title adds the page to Favorites (or takes it off again).
//  - Favorites show as a bar of links under the top bar, so every favorite stays one click away when the rail is hidden.
//  - The "Hide menu" button at the left of the top bar hides the rail and gives the page the full width; the choice is
//    remembered. At phone width the rail is already a drawer behind the Menu button, so the hide button is not shown there.
// Both settings live in this browser only (localStorage), like the open rail sections.
export const FAVORITES_STORE = 'e360.favorites';
export const RAIL_HIDDEN_STORE = 'e360.rail.hidden';

const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const VIEW_RE = /^[a-z0-9-]+$/;

// Pages that were renamed keep their favorite: Authorization log is now a tab of Logs and Events (#events).
// Sign-ins and Azure activity are tabs of that page as well.
const RENAMED = { authz: 'events', signins: 'events', activity: 'events' };

export function readFavorites(storage) {
  try {
    const value = JSON.parse(storage?.getItem(FAVORITES_STORE) || '[]');
    return Array.isArray(value) ? [...new Set(value.filter(v => typeof v === 'string' && VIEW_RE.test(v)).map(v => RENAMED[v] || v))] : [];
  } catch { return []; }
}

// Adds the page at the end, or removes it if it is already a favorite.
export function toggleFavorite(list, view) {
  return list.includes(view) ? list.filter(v => v !== view) : [...list, view];
}

// "MY ACCOUNT" -> "My account"
const sectionName = text => { const t = String(text || '').trim().toLowerCase(); return t.charAt(0).toUpperCase() + t.slice(1); };

// Name and icon of every page in the rail. Pages whose names repeat (Summary, PIM) get their section added.
export function railPages(nav) {
  const pages = new Map();
  let section = '';
  for (const el of nav?.children || []) {
    if (el.classList.contains('nav-label')) { section = sectionName(el.textContent); continue; }
    const view = el.dataset?.view;
    if (!view || !VIEW_RE.test(view)) continue;
    pages.set(view, { view, name: el.textContent.trim(), section, icon: el.querySelector('svg')?.outerHTML || '' });
  }
  const counts = {};
  for (const p of pages.values()) counts[p.name] = (counts[p.name] || 0) + 1;
  for (const p of pages.values()) p.label = counts[p.name] > 1 && p.section ? `${p.name} (${p.section})` : p.name;
  return pages;
}

export function favoritesBarHtml(favorites, pages, current) {
  const items = favorites.filter(v => pages.has(v)).map(v => {
    const p = pages.get(v);
    const here = v === current ? ' aria-current="page"' : '';
    return `<li class="fav-item"><a class="fav-link" href="#${esc(v)}" data-fav-view="${esc(v)}"${here} title="${esc(p.section ? `${p.section} · ${p.name}` : p.name)}">${p.icon}<span>${esc(p.label)}</span></a>`
      + `<button type="button" class="fav-remove" data-fav-remove="${esc(v)}" data-busy="none" title="Remove ${esc(p.label)} from favorites" aria-label="Remove ${esc(p.label)} from favorites">×</button></li>`;
  }).join('');
  if (items) return `<span class="fav-heading" aria-hidden="true">★ Favorites</span><ul class="fav-list">${items}</ul>`;
  return '<span class="fav-heading" aria-hidden="true">★ Favorites</span><span class="fav-empty">Select ☆ next to a page title to pin that page here.</span>';
}

const STAR = '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3.5l2.6 5.3 5.8.8-4.2 4.1 1 5.8-5.2-2.7-5.2 2.7 1-5.8-4.2-4.1 5.8-.8z"/></svg>';
const PANEL = '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M9 4v16"/></svg>';

export function installFavorites(doc = document, { storage, onNavigate, toast } = {}) {
  if (storage === undefined) { try { storage = doc.defaultView.localStorage; } catch { storage = null; } }
  const nav = doc.getElementById('navigation');
  const title = doc.getElementById('page-title');
  const topbar = doc.querySelector('.topbar');
  if (!nav || !title || !topbar) return null;
  const pages = railPages(nav);
  let favorites = readFavorites(storage).filter(v => pages.has(v));
  const save = (key, value) => { try { storage?.setItem(key, value); } catch { /* storage unavailable */ } };
  const currentView = () => nav.querySelector('[aria-current="page"]')?.dataset.view || nav.querySelector('.nav-item.active')?.dataset.view || null;

  // Hide / show the rail.
  const hide = doc.createElement('button');
  hide.type = 'button'; hide.id = 'rail-hide'; hide.className = 'rail-hide'; hide.dataset.busy = 'none';
  hide.setAttribute('aria-controls', 'rail');
  hide.innerHTML = `${PANEL}<span class="rail-hide-label"></span>`;
  topbar.prepend(hide);
  const setHidden = hidden => {
    doc.body.classList.toggle('rail-hidden', hidden);
    hide.setAttribute('aria-pressed', String(hidden));
    hide.setAttribute('aria-expanded', String(!hidden));
    hide.querySelector('.rail-hide-label').textContent = hidden ? 'Show menu' : 'Hide menu';
    hide.title = hidden ? 'Show the left menu' : 'Hide the left menu (your favorites stay in the bar above the page)';
    renderBar();
  };
  hide.addEventListener('click', () => { const next = !doc.body.classList.contains('rail-hidden'); save(RAIL_HIDDEN_STORE, next ? '1' : '0'); setHidden(next); });

  // The star next to the page title. The title text is rewritten on every page change, so the star sits beside it.
  const row = doc.createElement('div'); row.className = 'page-title-row';
  title.replaceWith(row); row.append(title);
  const star = doc.createElement('button');
  star.type = 'button'; star.id = 'favorite-toggle'; star.className = 'fav-star'; star.dataset.busy = 'none';
  star.innerHTML = STAR;
  row.append(star);

  // Favorites bar: a full-width row at the bottom of the sticky top bar.
  const bar = doc.createElement('nav');
  bar.id = 'favorites-bar'; bar.className = 'favorites-bar'; bar.setAttribute('aria-label', 'Favorite pages');
  topbar.append(bar);

  function renderStar() {
    const v = currentView();
    star.hidden = !v || !pages.has(v);
    if (star.hidden) return;
    const on = favorites.includes(v);
    const label = pages.get(v).label;
    star.setAttribute('aria-pressed', String(on));
    star.classList.toggle('is-on', on);
    star.title = on ? `Remove ${label} from favorites` : `Add ${label} to favorites`;
    star.setAttribute('aria-label', star.title);
  }
  function renderBar() {
    // With the rail shown and nothing pinned, the bar stays out of the way. With the rail hidden it always shows,
    // so the way back to pages (and the hint on how to pin one) is never lost.
    bar.hidden = !favorites.length && !doc.body.classList.contains('rail-hidden');
    bar.innerHTML = favoritesBarHtml(favorites, pages, currentView());
  }
  const update = (next, message) => {
    favorites = next; save(FAVORITES_STORE, JSON.stringify(favorites)); renderStar(); renderBar();
    if (message) toast?.(message);
  };
  star.addEventListener('click', () => {
    const v = currentView(); if (!v) return;
    const on = favorites.includes(v);
    update(toggleFavorite(favorites, v), on ? `Removed ${pages.get(v).label} from favorites.` : `Added ${pages.get(v).label} to favorites.`);
    star.focus();
  });
  bar.addEventListener('click', e => {
    const remove = e.target.closest('[data-fav-remove]');
    if (remove) { const v = remove.dataset.favRemove; update(favorites.filter(x => x !== v), `Removed ${pages.get(v)?.label || v} from favorites.`); return; }
    const link = e.target.closest('[data-fav-view]');
    if (!link || e.button > 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return; // new tab or window: leave it to the browser
    if (onNavigate) { e.preventDefault(); onNavigate(link.dataset.favView); }
  });
  // Follow page changes: the app marks the current rail link with aria-current.
  new doc.defaultView.MutationObserver(() => { renderStar(); renderBar(); })
    .observe(nav, { subtree: true, attributes: true, attributeFilter: ['aria-current', 'class'] });
  // Another tab changed the favorites or the rail setting.
  doc.defaultView.addEventListener('storage', e => {
    if (e.key === FAVORITES_STORE) { favorites = readFavorites(storage).filter(v => pages.has(v)); renderStar(); renderBar(); }
    if (e.key === RAIL_HIDDEN_STORE) setHidden(e.newValue === '1');
  });

  let hidden = false; try { hidden = storage?.getItem(RAIL_HIDDEN_STORE) === '1'; } catch { /* storage unavailable */ }
  setHidden(hidden);
  renderStar();
  return { favorites: () => [...favorites], setHidden };
}
