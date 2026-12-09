// One device card shape for INVESTIGATE > Devices and MY ACCOUNT > My device, so both pages show the same fields
// in the same order. Each card is one device: its Intune record and its Entra object are matched on the Entra device ID.
import { entraDeviceLink, intuneDeviceLink, joinTypeLabel } from './device-links.js';

const yesNo = v => v === true ? 'Yes' : v === false ? 'No' : 'Not returned';
const OWNER = { company: 'Corporate', personal: 'Personal' };

// My device: turn the account report's Entra and Intune lists into the same card records the Devices page uses.
// Intune devices come first; an Entra device with the same device ID joins that card; the rest are Entra-only cards.
export function accountDeviceCards(sections = {}) {
  const entra = sections.devices || [], used = new Set(), cards = [];
  const graphEntra = d => ({ id: d.id, deviceId: d.deviceId, displayName: d.name, operatingSystem: d.os, operatingSystemVersion: d.version, trustType: d.trust, isManaged: d.managed, isCompliant: d.compliant, approximateLastSignInDateTime: d.lastSignIn, manufacturer: d.manufacturer, model: d.model, deviceOwnership: d.ownership });
  for (const m of sections.intune || []) {
    const e = entra.find(x => x.deviceId && m.deviceId && x.deviceId.toLowerCase() === m.deviceId.toLowerCase());
    if (e) used.add(e);
    cards.push({
      id: m.id, name: m.name, kind: 'Device', status: m.compliance || 'Not returned', relation: e ? 'Intune primary user · Entra registered or owned' : 'Intune primary user', source: 'intune',
      link: intuneDeviceLink(m.id), evidence: { operatingSystem: m.os, osVersion: m.version, manufacturer: m.manufacturer, model: m.model, serialNumber: m.serial, isEncrypted: m.encrypted, enrolledDateTime: m.enrolled, managedDeviceOwnerType: m.ownership, lastSyncDateTime: m.lastSync, managementAgent: m.agent, azureADDeviceId: m.deviceId },
      deviceId: m.id, intuneId: m.id, entraId: e?.id || null, azureADDeviceId: m.deviceId || null, trustType: e?.trust ?? null, entra: e ? graphEntra(e) : null,
    });
  }
  for (const e of entra) {
    if (used.has(e)) continue;
    const g = graphEntra(e);
    cards.push({ id: e.id, name: e.name || e.id, kind: 'Device', status: 'Not in Intune', relation: 'Entra registered or owned', source: 'directory', link: entraDeviceLink(e), evidence: g, deviceId: null, entraId: e.id, intuneId: null, trustType: e.trust || null, entra: g });
  }
  return cards;
}

// The fields every device card shows, in order. `badge` renders the compliance pill; values are already escaped.
export function deviceFacts(p, { esc, fmtTime, badge }) {
  const intune = p.source === 'intune', ev = p.evidence || {}, en = p.entra || (intune ? null : ev);
  const os = [ev.operatingSystem, ev.osVersion || ev.operatingSystemVersion].filter(Boolean).join(' ') || 'Not returned';
  const own = OWNER[String(ev.managedDeviceOwnerType || en?.deviceOwnership || '').toLowerCase()] || 'Not returned';
  const sync = ev.lastSyncDateTime ? fmtTime(ev.lastSyncDateTime) : (/^Last synchronized:\s*/i.test(p.detail || '') ? String(p.detail).replace(/^Last synchronized:\s*/i, '') : 'Not returned');
  const needs = 'Needs an Intune record', noEntra = p.entraId ? 'Not returned' : 'No Entra object returned';
  const join = p.trustType ? `${joinTypeLabel(p.trustType)}${joinTypeLabel(p.trustType) === p.trustType ? '' : ` (${p.trustType})`}` : joinTypeLabel(null);
  return [
    ['Compliance', badge(p.status)],
    ['Linked as', esc(p.relation || p.assignment || '')],
    ['Operating system', esc(os)],
    ['Model', esc([ev.manufacturer || en?.manufacturer, ev.model || en?.model].filter(Boolean).join(' ') || 'Not returned')],
    ['Serial number', esc(intune ? ev.serialNumber || 'Not returned' : needs)],
    ['Ownership', esc(own)],
    ['Encrypted', esc(intune ? yesNo(ev.isEncrypted) : needs)],
    ['Enrolled', esc(intune ? (ev.enrolledDateTime ? fmtTime(ev.enrolledDateTime) : 'Not returned') : 'Not enrolled')],
    ['Last sync', esc(intune ? sync : needs)],
    ['Management agent', esc(intune ? ev.managementAgent || 'Not returned' : needs)],
    ['Last sign-in', esc(en ? (en.approximateLastSignInDateTime ? fmtTime(en.approximateLastSignInDateTime) : 'Not returned') : noEntra)],
    ['Join type', esc(join)],
    ['Entra device ID', esc(en?.deviceId || p.azureADDeviceId || ev.azureADDeviceId || 'Not returned')],
    ['Entra managed', esc(en ? yesNo(en.isManaged) : noEntra)],
    ['Entra compliant', esc(en ? yesNo(en.isCompliant) : noEntra)],
  ];
}
