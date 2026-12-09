// /elevation-api.html: draws each PowerShell step as its own collapsed block with a Copy button (busy, then Copied).
// Works signed out: the steps are built in the browser from elevation-ps.js. Signed in, the tenant id is filled in.
import { psSteps } from './elevation-ps.js';
import { PIM_ACTIVATION_LINKS } from './device-links.js';
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
export function stepsHtml(steps) {
  return steps.map((s, i) => `<details class="ps-step"><summary>Step ${s.step}. ${esc(s.title)}</summary><pre class="ps-code"><code data-ps-i="${i}">${esc(s.script)}</code></pre><div class="card-actions"><button type="button" class="btn" data-ps-copy="${i}">Copy PowerShell</button></div></details>`).join('');
}
async function draw() {
  const links = document.querySelector('[data-portal-links]');
  if (links) links.innerHTML = PIM_ACTIVATION_LINKS.map(([label, url]) => `<a class="btn" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(label)}</a>`).join('');
  const host = document.querySelector('[data-ps-steps]'); if (!host) return;
  let tenantId = null;
  try { const r = await fetch('/api/session', { credentials: 'same-origin' }); const s = await r.json(); tenantId = s.activeTenant || s.defaultTenant || null; } catch { /* signed out: placeholder */ }
  host.innerHTML = stepsHtml(psSteps({ tenantId }));
  host.addEventListener('click', async e => {
    const b = e.target.closest('[data-ps-copy]'); if (!b) return;
    b.disabled = true; b.setAttribute('aria-busy', 'true'); b.textContent = 'Copying…';
    let ok = false; try { await navigator.clipboard.writeText(host.querySelector(`[data-ps-i="${b.dataset.psCopy}"]`).textContent); ok = true; } catch { /* blocked */ }
    b.disabled = false; b.removeAttribute('aria-busy'); b.textContent = ok ? 'Copied' : 'Select the text and copy it';
    setTimeout(() => { b.textContent = 'Copy PowerShell'; }, 2500);
  });
}
if (typeof document !== 'undefined') draw();
