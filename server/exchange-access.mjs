// INVESTIGATE > Access > Exchange & Purview: one user's Exchange Online role groups, direct management role
// assignments, mailbox permissions (both directions) and Microsoft Purview role groups. Graph has no API for these,
// so Entity 360 runs a read-only PowerShell script (server/exo/Get-E360ExchangeAccess.ps1) on its own host when the
// tab is opened, with the signed-in viewer's own delegated tokens. Nothing runs in the background; nothing is stored.
//   E360_EXO_ENABLED  'false' turns the read off
// Windows hosts with the ExchangeOnlineManagement module (3.8.0 or later) only; a cloud-hosted copy skips it.
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { GUID, fail, describeError, queryUrl } from './model.mjs';
import { cloudHosted } from './ad-forest.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const EXO_SCRIPT = path.join(root, 'server', 'exo', 'Get-E360ExchangeAccess.ps1');
export const EXO_TIMEOUT_MS = 180000;
export const EXCHANGE_RESOURCE = 'https://outlook.office365.com';
export const COMPLIANCE_RESOURCE = 'https://ps.compliance.protection.outlook.com';
export const EXO_LINKS = {
  roleGroups: 'https://admin.cloud.microsoft/exchange#/adminRoles',
  mailboxes: 'https://admin.cloud.microsoft/exchange#/mailboxes',
  purview: 'https://purview.microsoft.com/settings/permissions',
};
const STATUSES = new Set(['live', 'denied', 'error', 'notRun', 'notConnected', 'noModule']);

export function exoConfig(env = process.env, platform = process.platform) {
  const cloud = cloudHosted(env);
  return { enabled: env.E360_EXO_ENABLED !== 'false' && platform === 'win32' && !cloud, cloud, platform };
}

// PSModulePath for a Windows PowerShell 5.1 child. When Entity 360 itself was started from PowerShell 7, the inherited
// PSModulePath lists PowerShell 7's module folders first, and 5.1 then tries to load 7-only modules (PackageManagement
// from C:\Program Files\PowerShell\7\Modules) and fails. Without the variable, 5.1 builds its own default path from
// the user and machine settings: Documents\WindowsPowerShell\Modules, Program Files\WindowsPowerShell\Modules, System32.
export function ps51Env(env = process.env) {
  return Object.fromEntries(Object.entries(env).filter(([k]) => k.toLowerCase() !== 'psmodulepath'));
}

// Windows PowerShell 5.1, no profile. The input (with the tokens) goes to stdin, never onto the command line.
export function runExoScript(input, { timeout = EXO_TIMEOUT_MS, script = EXO_SCRIPT } = {}) {
  const exe = path.join(process.env.WINDIR || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  return new Promise((resolve, reject) => {
    const child = spawn(exe, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', script], { windowsHide: true, env: ps51Env() });
    let out = '', err = '';
    const timer = setTimeout(() => { child.kill(); reject(Object.assign(new Error('timeout'), { killed: true })); }, timeout);
    child.stdout.on('data', d => { if (out.length < 16 * 1024 * 1024) out += d; });
    child.stderr.on('data', d => { if (err.length < 65536) err += d; });
    child.on('error', e => { clearTimeout(timer); reject(e); });
    child.on('close', code => { clearTimeout(timer); out.trim() ? resolve(out) : reject(Object.assign(new Error('no output'), { stderr: err.trim() || `PowerShell exited with code ${code} and printed nothing` })); });
    child.stdin.on('error', () => { /* the script exited before reading its input; the close handler reports it */ });
    child.stdin.end(JSON.stringify(input));
  });
}

const text = (v, max = 400) => (typeof v === 'string' ? v.slice(0, max) : v == null ? '' : String(v).slice(0, max));
const list = (v, n = 500) => (Array.isArray(v) ? v : v == null ? [] : [v]).slice(0, n);
const roleGroup = g => ({ name: text(g?.name, 256), via: text(g?.via, 300) || 'Direct', roles: list(g?.roles, 100).map(r => text(r, 200)).filter(Boolean), description: text(g?.description, 600) });
function plane(p, extra) {
  const status = STATUSES.has(p?.status) ? p.status : 'error';
  return { status, message: text(p?.message, 600), notes: list(p?.notes, 20).map(n => text(n)), ...extra(p || {}) };
}

// Bounds and shapes the script output. Anything unexpected becomes an error result, never a thrown exception.
export function parseExoResult(stdout) {
  let r;
  try { r = JSON.parse(String(stdout).replace(/^\uFEFF/, '').trim()); } catch { return { status: 'error', message: 'The Exchange query returned output Entity 360 could not read.', exchange: null, purview: null }; }
  if (r?.status !== 'live') return { status: STATUSES.has(r?.status) ? r.status : 'error', message: text(r?.message, 600), exchange: null, purview: null };
  return {
    status: 'live', message: '',
    exchange: plane(r.exchange, p => ({
      roleGroups: list(p.roleGroups).map(roleGroup),
      directAssignments: list(p.directAssignments).map(a => ({ role: text(a?.role, 256), scope: text(a?.scope, 256) || 'Organization', name: text(a?.name, 256) })),
      ownMailbox: list(p.ownMailbox, 1000).map(m => ({ right: text(m?.right, 40), holder: text(m?.holder, 300), inherited: m?.inherited === true })),
      canAccess: list(p.canAccess, 2000).map(m => ({ mailbox: text(m?.mailbox, 256), address: text(m?.address, 320), kind: text(m?.kind, 80), right: text(m?.right, 40), via: text(m?.via, 300) || 'Direct' })),
      mailboxesChecked: Number.isFinite(p.mailboxesChecked) ? p.mailboxesChecked : null,
    })),
    purview: plane(r.purview, p => ({ roleGroups: list(p.roleGroups).map(roleGroup) })),
  };
}

// First lines of PowerShell's error output, with anything token-shaped removed, so the tab says why it failed.
export function errorDetail(e) {
  const raw = String(e?.stderr || e?.code || e?.message || '').replace(/eyJ[\w-]+\.[\w-]+\.[\w-]*/g, '[token]').replace(/\s+/g, ' ').trim();
  return raw && raw !== 'no output' ? raw.slice(0, 400) : '';
}
const NOT_AVAILABLE = (status, message) => ({ status, message, exchange: null, purview: null });

// getToken(resource) returns the viewer's delegated access token for that resource, or throws.
export async function exchangeAccess(api, id, { viewerUpn, getToken, config = exoConfig(), run = runExoScript } = {}) {
  if (!GUID.test(String(id))) throw fail('Invalid entity identifier.');
  if (config.cloud) return NOT_AVAILABLE('cloud', 'Entity 360 is hosted in the cloud. Exchange and Purview role groups are read by PowerShell on the Entity 360 host, so only a copy running on your own Windows PC can show them.');
  if (!config.enabled) return NOT_AVAILABLE('off', config.platform !== 'win32' ? 'Exchange and Purview role groups need Entity 360 running on Windows (PowerShell reads them).' : 'Exchange and Purview reads are turned off (E360_EXO_ENABLED=false).');
  const target = await api.request(`/v1.0/users/${id}?$select=id,userPrincipalName,displayName,mail`);
  const groups = (await api.pages(queryUrl(`/v1.0/users/${id}/transitiveMemberOf/microsoft.graph.group`, { '$select': 'id,displayName,mail' }))).rows || [];
  let exchangeToken;
  try { exchangeToken = await getToken('exchange'); }
  catch (e) { return NOT_AVAILABLE('notConnected', `No Exchange Online token for your sign-in (${describeError(e)}). Run Grant-E360ExchangeScopes.ps1 -Apply on the Entity 360 host, then sign out and back in.`); }
  let complianceToken = null;
  try { complianceToken = await getToken('compliance'); } catch { /* Purview shows notConnected */ }
  const input = { exchangeToken, complianceToken, viewerUpn, target: { id: target.id, upn: target.userPrincipalName, name: target.displayName }, groups: groups.map(g => ({ id: g.id, name: g.displayName || g.id, mail: g.mail || null })), mailboxLimit: 1000 };
  let result;
  try { result = parseExoResult(await run(input)); }
  catch (e) {
    const why = e?.killed ? `The Exchange query timed out after ${EXO_TIMEOUT_MS / 1000} seconds.` : `The Exchange query did not complete on this host${errorDetail(e) ? `: ${errorDetail(e)}` : '.'}`;
    console.error(`[exchange-access] ${why}`);
    result = NOT_AVAILABLE('error', why);
  }
  return { ...result, target: { id: target.id, upn: target.userPrincipalName || '', name: target.displayName || '' }, groupsChecked: groups.length, links: EXO_LINKS, readAt: new Date().toISOString() };
}
