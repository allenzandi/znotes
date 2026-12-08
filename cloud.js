/* zNOTES cloud layer
   Replaces the services zNOTES used to get from Claude with Microsoft ones:
   - sign in with a Microsoft account
   - notes, directory and settings saved as files in OneDrive › Apps › zNOTES › data
   - photos and videos saved in OneDrive › Apps › zNOTES › assets
   - everything also kept on the device, so it works with no signal and syncs later
   - Outlook calendar, people search and "save PDF to OneDrive" through Microsoft Graph
   - dictation, downloads and "install app" through the browser
*/
(() => {
'use strict';
const CLIENT_ID = '28cf7d21-a149-4b26-b20f-1c9be5b0e4ab';
const AUTH = 'https://login.microsoftonline.com/common/oauth2/v2.0';
const GRAPH = 'https://graph.microsoft.com/v1.0';
const BASE_SCOPES = 'openid profile offline_access Files.ReadWrite.AppFolder';   // only the zNOTES folder in OneDrive
const TEAM_SCOPE = 'Files.Read.All';                                              // asked for only when someone joins another person's team
const REDIRECT = new URL('./', location.href).href.split('?')[0].split('#')[0];
const POLL_MS = 15000;
const W = window, D = document;
const sleep = ms => new Promise(r => setTimeout(r, ms));
const err = (msg, code, extra) => Object.assign(new Error(msg), { code }, extra || {});

/* ---------------- small IndexedDB helper ---------------- */
const idb = (() => {
  let p;
  const open = () => p || (p = new Promise((res, rej) => {
    const r = indexedDB.open('znotes-cloud', 2);
    r.onupgradeneeded = () => { const d = r.result; ['docs', 'pending', 'meta', 'assets', 'team'].forEach(n => { if (!d.objectStoreNames.contains(n)) d.createObjectStore(n); }); };
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  }));
  const run = async (store, mode, fn) => {
    const d = await open();
    return new Promise((res, rej) => {
      const t = d.transaction(store, mode), s = t.objectStore(store);
      const q = fn(s);
      t.oncomplete = () => res(q && 'result' in q ? q.result : undefined);
      t.onerror = () => rej(t.error); t.onabort = () => rej(t.error);
    });
  };
  return {
    get: (s, k) => run(s, 'readonly', o => o.get(k)),
    set: (s, k, v) => run(s, 'readwrite', o => { o.put(v, k); }),
    del: (s, k) => run(s, 'readwrite', o => { o.delete(k); }),
    all: s => run(s, 'readonly', o => o.getAll()),
    clear: s => run(s, 'readwrite', o => { o.clear(); })
  };
})();

/* ---------------- sign in (OAuth code flow with PKCE) ---------------- */
let auth = null;
try { auth = JSON.parse(localStorage.getItem('znotes.auth') || 'null'); } catch (e) {}
const saveAuth = () => { try { auth ? localStorage.setItem('znotes.auth', JSON.stringify(auth)) : localStorage.removeItem('znotes.auth'); } catch (e) {} };
const b64u = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const rnd = n => b64u(crypto.getRandomValues(new Uint8Array(n)));
let needSignIn = false, signError = '';

async function signIn(hint, scope) {
  scope = scope || (auth && auth.scope) || BASE_SCOPES;
  localStorage.setItem('znotes.scope', scope);
  const v = rnd(48), s = rnd(16);
  localStorage.setItem('znotes.pkce', JSON.stringify({ v, s, t: Date.now() }));
  localStorage.setItem('znotes.lastRedirect', String(Date.now()));
  const ch = b64u(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(v)));
  const q = new URLSearchParams({ client_id: CLIENT_ID, response_type: 'code', redirect_uri: REDIRECT, response_mode: 'query', scope, state: s, code_challenge: ch, code_challenge_method: 'S256' });
  if (hint) q.set('login_hint', hint); else q.set('prompt', 'select_account');
  location.assign(AUTH + '/authorize?' + q);
}

async function tokenRequest(params) {
  let r;
  try {
    r = await fetch(AUTH + '/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ client_id: CLIENT_ID, scope: (auth && auth.scope) || localStorage.getItem('znotes.scope') || BASE_SCOPES, ...params }) });
  } catch (e) { throw err('You appear to be offline', 'offline'); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw err(j.error_description || j.error || ('Sign-in failed (' + r.status + ')'), /invalid_grant|interaction_required|login_required|consent_required/.test(j.error || '') ? 'needs_signin' : 'token_failed');
  return j;
}
function keepTokens(j) {
  auth = { ...(auth || {}), at: j.access_token, exp: Date.now() + (Math.max(60, +j.expires_in || 3600) - 120) * 1000, rt: j.refresh_token || (auth && auth.rt) };
  saveAuth();
}
let refreshing = null;
async function token(force) {
  if (!auth || !auth.rt) { needSignIn = true; paint(); throw err('Please sign in', 'needs_signin'); }
  if (!force && auth.at && Date.now() < auth.exp) return auth.at;
  if (!refreshing) refreshing = (async () => {
    try {
      keepTokens(await tokenRequest({ grant_type: 'refresh_token', refresh_token: auth.rt }));
      if (needSignIn) { needSignIn = false; paint(); }
      return auth.at;
    } catch (e) {
      if (e.code === 'needs_signin') { auth.rt = null; auth.at = null; saveAuth(); needSignIn = true; paint(); }
      throw e;
    } finally { refreshing = null; }
  })();
  return refreshing;
}

async function graph(path, o = {}) {
  const url = /^https:\/\//.test(path) ? path : GRAPH + path;
  for (let i = 0; i < 5; i++) {
    const t = await token(i > 0 && o._retry401);
    let r;
    try { r = await fetch(url, { ...o, headers: { Authorization: 'Bearer ' + t, ...(o.headers || {}) } }); }
    catch (e) { throw err('You appear to be offline', 'offline'); }
    if (r.status === 401 && !o._retry401) { o = { ...o, _retry401: true }; continue; }
    if (r.status === 429 || r.status === 503 || r.status === 504) { await sleep(Math.min(30, +r.headers.get('Retry-After') || 2 * (i + 1)) * 1000); continue; }
    if (!r.ok) { const j = await r.json().catch(() => ({})); throw err((j.error && j.error.message) || ('Microsoft returned ' + r.status), (j.error && j.error.code) || 'http_' + r.status, { status: r.status }); }
    if (o.raw) return r;
    if (r.status === 204) return null;
    return (r.headers.get('content-type') || '').includes('json') ? r.json() : r;
  }
  throw err('Microsoft is busy. Try again shortly', 'busy');
}

async function finishRedirect() {
  const u = new URL(location.href);
  if (!u.searchParams.has('code') && !u.searchParams.has('error')) return;
  const p = JSON.parse(localStorage.getItem('znotes.pkce') || 'null');
  const code = u.searchParams.get('code'), state = u.searchParams.get('state');
  const e = u.searchParams.get('error_description') || u.searchParams.get('error');
  history.replaceState(null, '', REDIRECT);
  localStorage.removeItem('znotes.pkce');
  if (e) { signError = e.split('\n')[0].slice(0, 300); return; }
  if (!p || p.s !== state) { signError = 'Sign-in could not be confirmed. Please try again.'; return; }
  try {
    const j = await tokenRequest({ grant_type: 'authorization_code', code, redirect_uri: REDIRECT, code_verifier: p.v, scope: localStorage.getItem('znotes.scope') || BASE_SCOPES });
    keepTokens(j);
    auth.scope = localStorage.getItem('znotes.scope') || BASE_SCOPES;
    const c = JSON.parse(decodeURIComponent(escape(atob(String(j.id_token || '').split('.')[1].replace(/-/g, '+').replace(/_/g, '/')))));
    const me = { id: c.oid || c.sub, displayName: c.name || '', mail: c.email || '', userPrincipalName: c.preferred_username || '' };
    if (!me.id) throw err('Sign-in did not return an account', 'token_failed');
    const prev = await idb.get('meta', 'acct').catch(() => null);
    const prevEmail = String((auth && auth.acct && auth.acct.email) || '').toLowerCase(), newEmail = String(me.mail || me.userPrincipalName || '').toLowerCase();
    if (prev && prev !== me.id && !(prevEmail && prevEmail === newEmail)) { for (const s of ['docs', 'pending', 'meta', 'assets', 'team']) await idb.clear(s); try { await caches.delete('znotes-blobs'); } catch (x) {} }
    await idb.set('meta', 'acct', me.id);
    auth.acct = { id: me.id, name: me.displayName || '', email: me.mail || me.userPrincipalName || '' };
    saveAuth();
    needSignIn = false;
  } catch (x) { auth = null; saveAuth(); signError = x.message || 'Sign-in failed'; }
}

/* ---------------- sign-in screen ---------------- */
const LOGO = '<svg viewBox="-860 295 372 372" style="height:46px;fill:#f2a900"><path d="m -819.10863,297.46749 c -13.51668,23.83069 -27.28444,47.54045 -40.35645,71.61972 0.0605,5.07634 7.10137,2.12704 10.31501,3.04005 51.8193,0.72449 103.65495,-0.20676 155.46723,0.97782 -54.21516,96.9095 -110.92911,192.49522 -165.59118,289.14045 0.85262,4.55288 7.34098,2.32059 10.6235,3.13635 104.55375,1.0611 209.12019,0.27046 313.67893,0.49792 7.04158,1.39588 7.66181,-7.91611 11.2044,-11.96395 11.28979,-19.96318 22.69569,-39.86123 33.84333,-59.90399 0.15716,-5.50343 -7.81042,-2.2197 -11.25532,-3.26121 -76.3189,-1.08215 -152.76444,0.21579 -229.01249,-1.07446 -4.30426,-0.71307 3.49553,-7.90094 4.31483,-11.34419 53.45952,-92.88633 106.76408,-185.87626 160.6748,-278.50562 -0.67358,-6.08819 -10.68795,-1.71328 -15.26939,-3.0361 -79.04508,0 -158.09015,0 -237.13523,0 l -0.88293,0.39809 z"/></svg>';
function showSignIn() {
  const go = () => {
    if (D.getElementById('zSign')) return;
    const d = D.createElement('div'); d.id = 'zSign';
    d.style.cssText = 'position:fixed;inset:0;z-index:9999;background:#0B1728;color:#fff;display:flex;align-items:center;justify-content:center;padding:24px;font:16px/1.45 system-ui,-apple-system,Segoe UI,Arial,sans-serif';
    d.innerHTML = `<div style="max-width:380px;text-align:center;display:grid;gap:18px;justify-items:center">
      <div style="display:flex;align-items:flex-end;gap:4px">${LOGO}<span style="font:700 34px/1 system-ui,Segoe UI,Arial,sans-serif;letter-spacing:.5px">NOTES</span></div>
      <p style="margin:0;color:#c3d3ea">Capture in the field. Finish at your desk.<br>Sign in with your Microsoft account. Your notes and photos are saved in your OneDrive, in <b>Apps › zNOTES</b>.</p>
      <button id="zSignBtn" style="display:flex;align-items:center;gap:10px;background:#fff;color:#1b1b1b;border:0;border-radius:6px;padding:12px 20px;font:600 16px system-ui,Segoe UI,Arial,sans-serif;cursor:pointer">
        <svg width="20" height="20" viewBox="0 0 21 21"><path fill="#f25022" d="M0 0h10v10H0z"/><path fill="#7fba00" d="M11 0h10v10H11z"/><path fill="#00a4ef" d="M0 11h10v10H0z"/><path fill="#ffb900" d="M11 11h10v10H11z"/></svg>Sign in with Microsoft</button>
      <p id="zSignMsg" style="margin:0;color:#ffb4b4;font-size:14px">${signError ? signError.replace(/[<>&]/g, '') : (navigator.onLine ? '' : 'You are offline. Connect to the internet to sign in.')}</p>
    </div>`;
    D.body.appendChild(d);
    D.getElementById('zSignBtn').onclick = () => signIn();
  };
  D.body ? go() : D.addEventListener('DOMContentLoaded', go);
}

/* ---------------- OneDrive storage ---------------- */
const cache = new Map();        // id -> doc
const pending = new Map();      // id -> {id, op, data, t}
let firstPull = false, pendingAssets = 0, online = navigator.onLine, lastSync = 0, syncing = null, flushing = null;
const listeners = [];
let items = {}, tags = {};      // OneDrive item id -> doc id, item id -> cTag we already have

const enc = id => String(id).replace(/[^A-Za-z0-9_\-.]/g, c => '~' + c.charCodeAt(0).toString(16).padStart(2, '0')) + '.json';
const dec = n => String(n).replace(/\.json$/i, '').replace(/~([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));

async function folderId(name) {
  const k = 'f_' + name;
  const have = await idb.get('meta', k);
  if (have) return have;
  const root = await graph('/me/drive/special/approot?$select=id');
  let it;
  try { it = await graph('/me/drive/items/' + root.id + ':/' + name + '?$select=id'); }
  catch (e) {
    if (e.status !== 404) throw e;
    try { it = await graph('/me/drive/items/' + root.id + '/children', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name, folder: {}, '@microsoft.graph.conflictBehavior': 'fail' }) }); }
    catch (e2) { if (e2.status !== 409) throw e2; it = await graph('/me/drive/items/' + root.id + ':/' + name + '?$select=id'); }
  }
  await idb.set('meta', k, it.id);
  return it.id;
}

async function withFolder(name, fn) {
  try { return await fn(await folderId(name)); }
  catch (e) {
    if (e.status !== 404) throw e;
    await idb.del('meta', 'f_' + name);
    if (name === 'data') tags = {};
    return fn(await folderId(name));
  }
}

function snapshot(fromCache) {
  const docs = [...view().values()].map(d => ({ id: d.id, exists: true, data: () => JSON.parse(JSON.stringify(d)) }));
  return { docs, metadata: { fromCache: !!fromCache } };
}
function emit(fromCache) { const s = snapshot(fromCache); listeners.forEach(l => { try { l.next(s); } catch (e) { console.error(e); } }); }

async function downloadJson(it) {
  let url = it['@microsoft.graph.downloadUrl'];
  if (!url) { const m = await graph('/me/drive/items/' + it.id); url = m['@microsoft.graph.downloadUrl']; }
  if (!url) throw err('No download link', 'no_url');
  let r;
  try { r = await fetch(url); } catch (e) { throw err('offline', 'offline'); }
  if (!r.ok) throw err('Download failed', 'http_' + r.status);
  return r.json();
}

async function pull() { return withFolder('data', pullIn); }
const recentPut = new Map();
async function listFolder(path) {
  let url = path + '/children?$top=999', out = [];
  while (url) { const j = await graph(url); out = out.concat(j.value || []); url = j['@odata.nextLink'] || null; }
  return out;
}
async function pullIn(fid) {
  const list = await listFolder('/me/drive/items/' + fid);
  const changed = [], seen = new Set();
  for (const it of list) {
    if (!it.file || !/\.json$/i.test(it.name || '')) continue;
    seen.add(dec(it.name));
    if (tags[it.id] && it.cTag && tags[it.id] === it.cTag && cache.has(items[it.id])) continue;
    changed.push(it);
  }
  let touched = false;
  for (let i = 0; i < changed.length; i += 6) {
    await Promise.all(changed.slice(i, i + 6).map(async it => {
      const d = await downloadJson(it).catch(e => { if (e.code === 'offline') throw e; return null; });
      const id = d && typeof d.id === 'string' ? d.id : dec(it.name);
      items[it.id] = id; if (it.cTag) tags[it.id] = it.cTag;
      if (!d || pending.has(id)) return;
      const cur = cache.get(id);
      if (cur && JSON.stringify(cur) === JSON.stringify(d)) return;
      cache.set(id, d); touched = true; await idb.set('docs', id, d);
    }));
  }
  const known = new Set(Object.values(items));
  for (const id of [...cache.keys()]) {
    if (seen.has(id) || pending.has(id) || !known.has(id)) continue;
    if (Date.now() - (recentPut.get(id) || 0) < 120000) continue;
    cache.delete(id); touched = true; await idb.del('docs', id);
    for (const [k, v] of Object.entries(items)) if (v === id) { delete items[k]; delete tags[k]; }
  }
  await idb.set('meta', 'items', items); await idb.set('meta', 'tags', tags);
  return touched;
}

async function putDoc(p) { return withFolder('data', fid => putDocIn(fid, p)); }
async function putDocIn(fid, p) {
  const it = await graph('/me/drive/items/' + fid + ':/' + encodeURIComponent(enc(p.id)) + ':/content', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(p.data) });
  if (it && it.id) { items[it.id] = p.id; if (it.cTag) tags[it.id] = it.cTag; }
  recentPut.set(p.id, Date.now());
}
async function delDoc(p) {
  const fid = await folderId('data');
  try { await graph('/me/drive/items/' + fid + ':/' + encodeURIComponent(enc(p.id)), { method: 'DELETE' }); }
  catch (e) { if (e.status !== 404) throw e; }
}

async function uploadAsset(a) { return withFolder('assets', aid => uploadAssetIn(aid, a)); }
async function uploadAssetIn(aid, a) {
  const bin = a.buf, type = a.type || 'application/octet-stream';
  const path = '/me/drive/items/' + aid + ':/' + encodeURIComponent(a.id);
  if (bin.byteLength <= 4 * 1024 * 1024) {
    await graph(path + ':/content', { method: 'PUT', headers: { 'Content-Type': type }, body: bin });
    return;
  }
  const s = await graph(path + ':/createUploadSession', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ item: { '@microsoft.graph.conflictBehavior': 'replace' } }) });
  const CH = 320 * 1024 * 16;
  for (let o = 0; o < bin.byteLength; o += CH) {
    const end = Math.min(o + CH, bin.byteLength);
    let r;
    try { r = await fetch(s.uploadUrl, { method: 'PUT', headers: { 'Content-Range': `bytes ${o}-${end - 1}/${bin.byteLength}` }, body: bin.slice(o, end) }); }
    catch (e) { throw err('offline', 'offline'); }
    if (!r.ok && r.status !== 202) throw err('Upload failed (' + r.status + ')', 'http_' + r.status);
  }
}

async function flush() {
  if (flushing) return flushing;
  flushing = (async () => {
    paint();
    for (const p of [...pending.values()].sort((a, b) => a.t - b.t)) {
      try { p.team ? await teamWrite(p) : (p.op === 'del' ? await delDoc(p) : await putDoc(p)); }
      catch (e) {
        if (e.code === 'offline' || e.code === 'needs_signin' || e.code === 'busy' || e.code === 'token_failed') throw e;
        console.warn('zNOTES: could not save', p.id, e);
        if (!(e.status >= 400 && e.status < 500)) throw e;
      }
      const key = p.team ? 'T:' + p.id : p.id;
      const now = pending.get(key);
      if (now && now.t === p.t) { pending.delete(key); await idb.del('pending', key); }
      paint();
    }
    await idb.set('meta', 'items', items); await idb.set('meta', 'tags', tags);
    for (const a of await idb.all('assets')) {
      try { await uploadAsset(a); }
      catch (e) {
        if (e.code === 'offline' || e.code === 'needs_signin' || e.code === 'busy' || e.code === 'token_failed') throw e;
        console.warn('zNOTES: could not upload', a.id, e);
        if (!(e.status >= 400 && e.status < 500)) throw e;
      }
      await idb.del('assets', a.id); pendingAssets = Math.max(0, pendingAssets - 1); paint();
    }
  })().finally(() => { flushing = null; paint(); });
  return flushing;
}

async function sync() {
  if (syncing) return syncing;
  syncing = (async () => {
    if (!auth || !auth.rt) { paint(); return; }
    try {
      await flush();
      const ch = await pull();
      const tch = await pullTeam().catch(e => { if (e.code === 'offline' || e.code === 'needs_signin') throw e; console.warn('zNOTES team:', e); return false; });
      lastSync = Date.now(); online = true;
      if (ch || tch || !firstPull) { firstPull = true; emit(false); }
    } catch (e) {
      if (e.code === 'offline') online = false;
      else if (e.code !== 'needs_signin') console.warn('zNOTES sync:', e);
    }
    paint();
  })().finally(() => { syncing = null; });
  return syncing;
}
let kickT = null;
function kick(ms = 400) { clearTimeout(kickT); kickT = setTimeout(() => sync(), ms); }

/* ---------------- team: shared settings, templates and directory ---------------- */
const TEAM_KINDS = new Set(['contact', 'company', 'site', 'dept']);
const PERSONAL = ['author', 'autosave', 'odDrive', 'odFolder', 'odName', 'odUrl', 'theme'];
const tcache = new Map();
let tItems = {}, teamLastPull = 0, teamLost = false, deniedAt = 0;
const tBase = t => t.role === 'owner' ? `/me/drive/items/${t.folderId}` : `/drives/${t.driveId}/items/${t.folderId}`;
const teamCfg = () => { const c = cache.get('zteam'); return c && c.driveId && c.folderId ? c : null; };
const stable = v => JSON.stringify(v, (k, x) => x && typeof x === 'object' && !Array.isArray(x) ? Object.keys(x).sort().reduce((o, q) => (o[q] = x[q], o), {}) : x);
const pick = (o, ks) => { const r = {}; ks.forEach(k => { if (o && k in o) r[k] = o[k]; }); return r; };
const omit = (o, ks) => { const r = { ...o }; ks.forEach(k => delete r[k]); return r; };

function view() {
  const out = new Map();
  for (const [id, d] of cache) if (id !== 'zteam') out.set(id, d);
  if (teamCfg() && tcache.size) {
    for (const [id, d] of tcache) if (id !== 'settings') out.set(id, d);
    const ts = tcache.get('settings');
    if (ts) out.set('settings', { ...omit(ts, PERSONAL), ...pick(cache.get('settings'), PERSONAL), id: 'settings', kind: 'settings' });
  }
  return out;
}
let emitT = null;
function emitSoon() { clearTimeout(emitT); emitT = setTimeout(() => emit(false), 50); }
function denied() {
  emitSoon();
  if (Date.now() - deniedAt < 4000) return; deniedAt = Date.now();
  const t = teamCfg();
  toast(`Only ${(t && t.ownerName) || 'the team owner'} can change shared settings, templates and directory entries. Your change wasn’t saved.`);
}
function teamDiffers(next, cur) {
  if (!cur) return true;
  for (const k of new Set([...Object.keys(next), ...Object.keys(cur)])) {
    if (k === 'id' || k === 'kind' || k === 'updated' || k === 'dev') continue;
    if (!(k in cur)) continue;
    if (stable(next[k]) !== stable(cur[k])) return true;
  }
  return false;
}

async function personalSet(id, d) {
  d = JSON.parse(JSON.stringify({ ...d, id }));
  cache.set(id, d);
  const p = { id, op: 'set', data: d, t: Date.now() + Math.random() };
  pending.set(id, p); paint();
  await idb.set('docs', id, d); await idb.set('pending', id, p);
}
async function personalDel(id) {
  cache.delete(id);
  const p = { id, op: 'del', t: Date.now() + Math.random() };
  pending.set(id, p); paint();
  await idb.del('docs', id); await idb.set('pending', id, p);
}
async function teamSet(id, d) {
  d = JSON.parse(JSON.stringify({ ...d, id }));
  tcache.set(id, d);
  const p = { id, team: true, op: 'set', data: d, t: Date.now() + Math.random() };
  pending.set('T:' + id, p); paint();
  await idb.set('team', id, d); await idb.set('pending', 'T:' + id, p);
}
async function teamDel(id) {
  tcache.delete(id);
  const p = { id, team: true, op: 'del', t: Date.now() + Math.random() };
  pending.set('T:' + id, p); paint();
  await idb.del('team', id); await idb.set('pending', 'T:' + id, p);
}
async function teamWrite(p) {
  const t = teamCfg(); if (!t) return;
  const base = `${tBase(t)}:/${encodeURIComponent(enc(p.id))}`;
  if (p.op === 'del') { try { await graph(base, { method: 'DELETE' }); } catch (e) { if (e.status !== 404) throw e; } return; }
  const it = await graph(base + ':/content', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(p.data) });
  if (it && it.id) tItems[it.id] = { id: p.id, cTag: it.cTag };
}
async function pullTeam(force) {
  const t = teamCfg(); if (!t) return false;
  if (!force && Date.now() - teamLastPull < 45000 && tcache.size) return false;
  let url = `${tBase(t)}/children?$top=999`, list = [];
  try { while (url) { const j = await graph(url); list = list.concat(j.value || []); url = j['@odata.nextLink'] || null; } }
  catch (e) {
    if (e.status === 403 || e.status === 404) { if (!teamLost) { teamLost = true; toast('zNOTES can’t reach the shared team folder. Using the last copy saved on this device.'); } return false; }
    throw e;
  }
  teamLost = false; teamLastPull = Date.now();
  let touched = false; const seen = new Set();
  const files = list.filter(it => it.file && /\.json$/i.test(it.name || '') && !/^_/.test(it.name));
  for (let i = 0; i < files.length; i += 6) {
    await Promise.all(files.slice(i, i + 6).map(async it => {
      const id = dec(it.name); seen.add(id);
      const k = tItems[it.id];
      if (k && k.cTag === it.cTag && tcache.has(id)) return;
      const d = await downloadJson(it).catch(e => { if (e.code === 'offline') throw e; return null; });
      tItems[it.id] = { id, cTag: it.cTag };
      if (!d || pending.has('T:' + id)) return;
      if (stable(tcache.get(id)) === stable(d)) return;
      tcache.set(id, d); touched = true; await idb.set('team', id, d);
    }));
  }
  for (const id of [...tcache.keys()]) if (!seen.has(id) && !pending.has('T:' + id)) { tcache.delete(id); touched = true; await idb.del('team', id); }
  await idb.set('meta', 'titems', tItems);
  return touched;
}

async function startTeam() {
  const me = (auth && auth.acct) || {};
  const root = await graph('/me/drive/special/approot');
  const f = await graph('/me/drive/items/' + root.id + '/children', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: 'Team', folder: {}, '@microsoft.graph.conflictBehavior': 'rename' }) });
  const drv = { id: (f.parentReference && f.parentReference.driveId) || (root.parentReference && root.parentReference.driveId) };
  await graph(`/me/drive/items/${f.id}:/_team.json:/content`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ app: 'zNOTES', ownerName: me.name || '', ownerEmail: me.email || '', created: new Date().toISOString() }) });
  const cfg = { id: 'zteam', kind: 'zteam', driveId: drv.id, folderId: f.id, role: 'owner', ownerName: me.name || '', ownerEmail: me.email || '', folderName: f.name, webUrl: f.webUrl || '' };
  const ps = cache.get('settings') || {};
  await personalSet('zteam', cfg);
  await teamSet('settings', omit(ps, PERSONAL));
  for (const d of [...cache.values()]) if (d && TEAM_KINDS.has(d.kind)) { await teamSet(d.id, d); await personalDel(d.id); }
  await personalSet('settings', { ...pick(ps, PERSONAL), id: 'settings', kind: 'settings' });
  teamLastPull = Date.now(); emitSoon(); await flush().catch(() => {});
}
async function joinTeam(code) {
  code = String(code || '').trim();
  if (!/zt:|^https?:/.test(code)) throw err('That doesn’t look like a team code or a OneDrive link.', 'bad_code');
  if (!((auth && auth.scope) || '').includes(TEAM_SCOPE)) {
    localStorage.setItem('znotes.pendingJoin', code);
    toast('Microsoft will ask you to allow zNOTES to read the shared team folder…');
    await sleep(1200);
    signIn(auth.acct && auth.acct.email, BASE_SCOPES + ' ' + TEAM_SCOPE);
    return new Promise(() => {});
  }
  let driveId, folderId;
  const m = code.match(/^zt:([^:]+):(.+)$/);
  if (m) { driveId = m[1]; folderId = m[2]; }
  else if (/^https?:\/\//.test(code)) {
    const enc64 = 'u!' + btoa(unescape(encodeURIComponent(code))).replace(/=+$/, '').replace(/\//g, '_').replace(/\+/g, '-');
    const it = await graph(`/shares/${enc64}/driveItem`);
    driveId = it.parentReference && it.parentReference.driveId; folderId = it.id;
    if (it.remoteItem) { driveId = it.remoteItem.parentReference.driveId; folderId = it.remoteItem.id; }
  } else throw err('That doesn’t look like a team code or a OneDrive link.', 'bad_code');
  let info = {};
  try { const r = await graph(`/drives/${driveId}/items/${folderId}:/_team.json`); info = await downloadJson(r); }
  catch (e) { if (e.status === 403 || e.status === 404) throw err('This account can’t open that team folder. Ask the owner to invite the email address you use for zNOTES.', 'no_access'); throw e; }
  await personalSet('zteam', { id: 'zteam', kind: 'zteam', driveId, folderId, role: 'member', ownerName: info.ownerName || '', ownerEmail: info.ownerEmail || '' });
  tcache.clear(); tItems = {}; await idb.clear('team');
  await pullTeam(true); emitSoon(); flush().catch(() => {});
}
async function leaveTeam() {
  const ts = tcache.get('settings');
  if (ts) await personalSet('settings', { ...omit(ts, PERSONAL), ...pick(cache.get('settings'), PERSONAL), id: 'settings', kind: 'settings' });
  for (const [id, d] of tcache) if (id !== 'settings' && !cache.has(id)) await personalSet(id, d);
  for (const k of [...pending.keys()]) if (k.startsWith('T:')) { pending.delete(k); await idb.del('pending', k); }
  await personalDel('zteam');
  tcache.clear(); tItems = {}; await idb.clear('team');
  emitSoon(); flush().catch(() => {});
}
async function teamInvite(email) {
  const t = teamCfg(); const me = (auth && auth.acct) || {};
  await graph(`${tBase(t)}/invite`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ recipients: [{ email }], roles: ['read'], requireSignIn: true, sendInvitation: true, message: `${me.name || 'I'} shared the zNOTES team settings with you. Open zNOTES, go to Settings › Team, and paste this team code: zt:${t.driveId}:${t.folderId}` }) });
}
async function teamMembers() {
  const t = teamCfg();
  const j = await graph(`${tBase(t)}/permissions`);
  return (j.value || []).filter(p => !(p.roles || []).includes('owner')).map(p => {
    const ids = [p.grantedToV2, ...(p.grantedToIdentitiesV2 || [])].filter(Boolean).map(g => g.user || g.siteUser || {}).filter(u => u.displayName || u.email);
    const names = ids.map(u => u.displayName || u.email);
    if (!names.length && p.invitation && p.invitation.email) names.push(p.invitation.email);
    if (!names.length && p.link) names.push('Anyone with the link');
    return { id: p.id, names, role: (p.roles || []).join(', ') };
  });
}
async function teamRemove(pid) { const t = teamCfg(); await graph(`${tBase(t)}/permissions/${pid}`, { method: 'DELETE' }); }

const DB = {
  collection() {
    return {
      doc(id) {
        return {
          async set(data) {
            const d = JSON.parse(JSON.stringify({ ...data, id: data.id || id }));
            const t = teamCfg();
            if (t && id !== 'zteam' && (id === 'settings' || TEAM_KINDS.has(d.kind))) {
              if (id === 'settings') {
                await personalSet('settings', { ...pick(d, PERSONAL), id: 'settings', kind: 'settings' });
                const part = omit(d, PERSONAL);
                if (teamDiffers(part, tcache.get('settings'))) { if (t.role === 'owner') await teamSet('settings', part); else denied(); }
              } else if (t.role === 'owner') {
                await teamSet(id, d); if (cache.has(id)) await personalDel(id);
              } else if (tcache.has(id)) {
                if (teamDiffers(d, tcache.get(id))) denied();
                return;
              } else await personalSet(id, d);
            } else await personalSet(id, d);
            const done = flush().then(() => true, () => false);
            await Promise.race([done, sleep(6000)]);
          },
          async delete() {
            const t = teamCfg();
            if (t && tcache.has(id)) { if (t.role === 'owner') await teamDel(id); else { denied(); return; } }
            else await personalDel(id);
            flush().catch(() => {});
          }
        };
      },
      onSnapshot(next, error) {
        const l = { next, error }; listeners.push(l);
        setTimeout(() => { next(snapshot(true)); sync(); }, 0);
        return () => { const i = listeners.indexOf(l); if (i >= 0) listeners.splice(i, 1); };
      }
    };
  }
};

/* ---------------- team panel in Settings ---------------- */
const escH = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
async function renderTeam(box) {
  box.dataset.done = '1';
  const t = teamCfg();
  if (!t) {
    box.innerHTML = `<p class="note" style="margin:0 0 8px">Share one set of settings, templates and directory (people, companies, sites, departments) with everyone who uses zNOTES. Each person’s notes stay private in their own OneDrive.</p>
      <div style="display:grid;gap:14px">
      <div><b>Start a team</b><p class="note" style="margin:2px 0 6px">Creates a Team folder inside Apps › zNOTES in your OneDrive and moves your current settings, templates and directory into it. You can then invite people by email. Only you will be able to change them.</p><button class="tb pri sm" data-zt="start">Start a team</button></div>
      <div><b>Join a team</b><p class="note" style="margin:2px 0 6px">The first time, Microsoft asks you to let zNOTES read the folder that was shared with you. Paste the team code (it starts with <b>zt:</b>) from the invitation email, or the OneDrive link to the team folder.</p><div style="display:flex;gap:6px"><input type="text" id="ztCode" placeholder="zt:… or https://1drv.ms/…"><button class="tb pri sm" data-zt="join">Join</button></div></div>
      </div><p class="note" id="ztMsg" style="margin:8px 0 0"></p>`;
    return;
  }
  if (t.role === 'member') {
    box.innerHTML = `<p style="margin:0 0 6px">You’re using the team settings shared by <b>${escH(t.ownerName || t.ownerEmail || 'the team owner')}</b>.</p>
      <p class="note" style="margin:0 0 8px">Settings, templates and the directory come from the team and update automatically. Only the owner can change them. People and companies you add yourself are kept in your own directory. Your name for “Prepared By”, your PDF folder and autosave stay your own.</p>
      ${teamLost ? '<p class="note" style="color:var(--red)">The team folder can’t be reached right now, so the last copy on this device is being used.</p>' : ''}
      <button class="tb sm" data-zt="refresh">Check for updates</button> <button class="tb sm" data-zt="leave">Leave team</button><p class="note" id="ztMsg" style="margin:8px 0 0"></p>`;
    return;
  }
  const code = `zt:${t.driveId}:${t.folderId}`;
  box.innerHTML = `<p style="margin:0 0 6px">You own this team. Changes you make to settings, templates and the directory are shared with every member.</p>
    <label>Team code<div style="display:flex;gap:6px"><input type="text" readonly value="${escH(code)}" id="ztCodeOut"><button class="tb sm" data-zt="copy">Copy</button></div></label>
    <p class="note" style="margin:4px 0 12px">The invitation email includes this code. A person only gets in after you invite the email address they sign in to zNOTES with.</p>
    <b>Invite someone</b><div style="display:flex;gap:6px;margin:4px 0 12px"><input type="email" id="ztEmail" placeholder="name@outlook.com"><button class="tb pri sm" data-zt="invite">Invite</button></div>
    <b>Members</b><div id="ztMembers" class="note" style="margin:4px 0 12px">Loading…</div>
    <button class="tb sm" data-zt="stop">Stop sharing</button><p class="note" id="ztMsg" style="margin:8px 0 0"></p>`;
  try {
    const ms = await teamMembers();
    const el = box.querySelector('#ztMembers'); if (!el) return;
    el.innerHTML = ms.length ? ms.map(m => `<div style="display:flex;gap:8px;align-items:center;padding:4px 0;border-bottom:1px solid var(--line)"><span style="flex:1">${escH(m.names.join(', '))}</span><button class="tb sm" data-zt="remove" data-pid="${escH(m.id)}">Remove</button></div>`).join('') : 'No one yet.';
  } catch (e) { const el = box.querySelector('#ztMembers'); if (el) el.textContent = 'Members can’t be listed right now.'; }
}
D.addEventListener('click', async e => {
  const b = e.target.closest && e.target.closest('[data-zt]'); if (!b) return;
  const box = D.getElementById('zTeam'); const msg = box && box.querySelector('#ztMsg');
  const say = t => { if (msg) msg.textContent = t; };
  const k = b.dataset.zt; b.disabled = true;
  try {
    if (k === 'start') { if (!confirm('Start a team? Your settings, templates and directory will move into a shared Team folder inside Apps › zNOTES in your OneDrive.')) return; say('Setting up the team folder…'); await startTeam(); toast('Team started. Now invite people.'); }
    if (k === 'join') { say('Joining…'); await joinTeam(box.querySelector('#ztCode').value); toast('Joined the team'); }
    if (k === 'leave') { if (!confirm('Leave the team? You’ll keep a copy of the current settings and directory, but they will stop updating.')) return; await leaveTeam(); toast('You left the team'); }
    if (k === 'stop') { if (!confirm('Stop sharing? Your settings and directory move back into your own zNOTES. Members keep their last copy until they leave the team. The Team folder stays in Apps › zNOTES until you delete it.')) return; await leaveTeam(); toast('Team sharing stopped'); }
    if (k === 'refresh') { await pullTeam(true); emitSoon(); toast('Team settings are up to date'); }
    if (k === 'copy') { const i = box.querySelector('#ztCodeOut'); try { await navigator.clipboard.writeText(i.value); toast('Team code copied'); } catch (x) { i.select(); } return; }
    if (k === 'invite') { const em = box.querySelector('#ztEmail').value.trim(); if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(em)) { say('Enter an email address.'); return; } say('Sending invitation…'); await teamInvite(em); toast('Invitation sent to ' + em); }
    if (k === 'remove') { if (!confirm('Remove this person from the team?')) return; await teamRemove(b.dataset.pid); toast('Removed'); }
    renderTeam(box);
  } catch (x) { say(x.code === 'offline' ? 'You’re offline. Try again when you have a connection.' : (x.message || 'That didn’t work. Try again.')); }
  finally { b.disabled = false; }
});
new MutationObserver(() => {
  const box = D.getElementById('zTeam');
  if (box && !box.dataset.done) renderTeam(box);
  const t = teamCfg();
  if (t && t.role === 'member') {
    for (const host of D.querySelectorAll('#main .set, #main .dir')) {
      if (host.querySelector('.zTeamNote') || host.querySelector('#zTeam')) continue;
      const n = D.createElement('div'); n.className = 'banner zTeamNote';
      n.style.cssText = 'padding:8px 12px;border-radius:6px;margin:0 0 10px;font-size:13px';
      n.textContent = `Shared by ${t.ownerName || 'the team owner'}: settings, templates and the shared directory can only be changed by them. People and companies you add are kept in your own directory.`;
      const h = host.querySelector('h2'); h ? h.after(n) : host.prepend(n);
    }
  }
}).observe(D.documentElement, { childList: true, subtree: true });

/* ---------------- photos and videos ---------------- */
const EXT = { 'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp', 'image/gif': 'gif', 'image/heic': 'heic', 'video/mp4': 'mp4', 'video/webm': 'webm', 'video/quicktime': 'mov' };
const blobKey = id => location.origin + '/_blob/' + encodeURIComponent(id);
async function cacheBlob(id, blob) {
  try { const c = await caches.open('znotes-blobs'); await c.put(blobKey(id), new Response(blob, { headers: { 'Content-Type': blob.type || 'application/octet-stream', 'Content-Length': String(blob.size) } })); } catch (e) {}
}
const ASSETS = {
  async upload(blob) {
    const type = blob.type || 'application/octet-stream';
    const id = Date.now().toString(36) + Math.random().toString(36).slice(2, 10) + '.' + (EXT[type] || (type.split('/')[1] || 'bin').replace(/[^a-z0-9]/gi, '').slice(0, 5));
    await cacheBlob(id, blob);
    await idb.set('assets', id, { id, type, buf: await blob.arrayBuffer() });
    pendingAssets++; paint(); kick(200);
    return { id, url: '/_blob/' + id };
  }
};
const fetching = new Map();
function fetchAsset(id) {
  if (fetching.has(id)) return fetching.get(id);
  const p = (async () => {
    await ready;
    const aid = await folderId('assets');
    const m = await graph('/me/drive/items/' + aid + ':/' + encodeURIComponent(id));
    const url = m['@microsoft.graph.downloadUrl'];
    if (!url) throw err('missing', 'missing');
    const r = await fetch(url);
    if (!r.ok) throw err('missing', 'missing');
    const b = await r.blob();
    await cacheBlob(id, new Blob([b], { type: (m.file && m.file.mimeType) || b.type }));
    return true;
  })().finally(() => setTimeout(() => fetching.delete(id), 5000));
  fetching.set(id, p);
  return p;
}
async function inline(o) {
  if (!o || typeof o !== 'object') return;
  for (const k of Object.keys(o)) {
    const v = o[k];
    if ((k === 'url' || k === 'poster') && typeof v === 'string' && /^data:(image|video)\//.test(v)) {
      try { const b = await (await fetch(v)).blob(); const r = await ASSETS.upload(b); o[k] = r.url; if (k === 'url') o.aid = r.id; } catch (e) {}
    } else if (v && typeof v === 'object') await inline(v);
  }
}

/* ---------------- dictation ---------------- */
const SR = W.SpeechRecognition || W.webkitSpeechRecognition;
const DICT = SR ? (() => {
  let rec = null; const fin = [], stt = [];
  const state = s => stt.forEach(f => { try { f({ state: s }); } catch (e) {} });
  return {
    onFinal(f) { fin.push(f); }, onState(f) { stt.push(f); },
    async start() {
      if (rec) { try { rec.stop(); } catch (e) {} }
      rec = new SR(); rec.lang = navigator.language || 'en-US'; rec.continuous = true; rec.interimResults = false;
      rec.onresult = e => { for (let i = e.resultIndex; i < e.results.length; i++) { const r = e.results[i]; if (r.isFinal) { const text = String(r[0].transcript || '').trim(); if (text) fin.forEach(f => { try { f({ text }); } catch (x) {} }); } } };
      rec.onstart = () => state('listening');
      rec.onend = () => { rec = null; state('idle'); };
      rec.onerror = e => { if (e.error === 'not-allowed') toast('Allow microphone access to dictate'); };
      rec.start();
    },
    async stop() { if (rec) rec.stop(); }
  };
})() : null;

/* ---------------- downloads ---------------- */
const MOBILE = /Android|iPhone|iPad|iPod/i.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
const DL = {
  async save({ filename, data }) {
    const blob = data instanceof Blob ? data : new Blob([data], { type: /\.json$/i.test(filename) ? 'application/json' : 'text/plain' });
    if (MOBILE && navigator.canShare) {
      const f = new File([blob], filename, { type: blob.type || 'application/octet-stream' });
      if (navigator.canShare({ files: [f] })) {
        try { await navigator.share({ files: [f], title: filename }); return; }
        catch (e) { if (e && e.name === 'AbortError') throw err('Cancelled', 'declined'); }
      }
    }
    const u = URL.createObjectURL(blob);
    const a = D.createElement('a'); a.href = u; a.download = filename; D.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(u), 60000);
  }
};

/* ---------------- install as an app ---------------- */
let bip = null;
const STANDALONE = matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
const IOS = /iPhone|iPad|iPod/i.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
W.addEventListener('beforeinstallprompt', e => { e.preventDefault(); bip = e; const b = D.getElementById('installBtn'); if (b) b.hidden = false; });
W.addEventListener('appinstalled', () => { bip = null; const b = D.getElementById('installBtn'); if (b) b.hidden = true; });
const DESK = {
  install: {
    async state() { if (STANDALONE) return 'installed'; return bip || IOS ? 'available' : 'unavailable'; },
    async request() {
      if (bip) { bip.prompt(); try { await bip.userChoice; } catch (e) {} bip = null; const b = D.getElementById('installBtn'); if (b) b.hidden = true; return; }
      if (IOS) panel(`<b>Install zNOTES on this iPhone</b><ol style="margin:8px 0 0;padding-left:20px"><li>Tap the <b>Share</b> button (the square with an arrow) in Safari.</li><li>Scroll down and tap <b>Add to Home Screen</b>.</li><li>Tap <b>Add</b>.</li></ol>`);
    }
  }
};

/* ---------------- Microsoft 365: OneDrive folders, people, calendar ---------------- */
const b64ToBytes = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const TOOLS = {
  // PDF folders: only folders inside Apps › zNOTES. Typing a new name creates it.
  async sharepoint_folder_search({ name, limit }) {
    const root = await graph('/me/drive/special/approot');
    const q = String(name || '').trim();
    const skip = new Set(['data', 'assets', 'team']);
    let list = (await listFolder('/me/drive/items/' + root.id)).filter(x => x.folder && !skip.has(String(x.name).toLowerCase()));
    let hits = q && q !== '*' ? list.filter(x => x.name.toLowerCase().includes(q.toLowerCase())) : list;
    if (q && q !== '*' && !hits.some(x => x.name.toLowerCase() === q.toLowerCase()) && !skip.has(q.toLowerCase())) {
      const f = await graph('/me/drive/items/' + root.id + '/children', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: q.replace(/[\\/:*?"<>|#%]/g, '-'), folder: {}, '@microsoft.graph.conflictBehavior': 'fail' }) }).catch(() => null);
      if (f) hits = [f].concat(hits);
    }
    return hits.slice(0, limit || 10).map(x => ({ driveId: (x.parentReference && x.parentReference.driveId) || 'me', id: x.id, name: x.name, webUrl: x.webUrl, folderPath: 'Apps › zNOTES' }));
  },
  async sharepoint_upload_file({ parentItemId, filename, contentBase64, conflictBehavior }) {
    const bin = b64ToBytes(contentBase64), cb = conflictBehavior || 'rename';
    const path = `/me/drive/items/${parentItemId}:/${encodeURIComponent(filename)}:`;
    if (bin.byteLength <= 4 * 1024 * 1024) {
      const it = await graph(`${path}/content?@microsoft.graph.conflictBehavior=${cb}`, { method: 'PUT', headers: { 'Content-Type': 'application/pdf' }, body: bin });
      return { webUrl: it.webUrl, id: it.id, name: it.name };
    }
    const s = await graph(`${path}/createUploadSession`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ item: { '@microsoft.graph.conflictBehavior': cb } }) });
    const CH = 320 * 1024 * 16; let last = null;
    for (let o = 0; o < bin.byteLength; o += CH) {
      const end = Math.min(o + CH, bin.byteLength);
      const r = await fetch(s.uploadUrl, { method: 'PUT', headers: { 'Content-Range': `bytes ${o}-${end - 1}/${bin.byteLength}` }, body: bin.slice(o, end) });
      if (!r.ok && r.status !== 202) throw err('Upload failed', 'upstream_error');
      last = r;
    }
    const it = last ? await last.json().catch(() => ({})) : {};
    return { webUrl: it.webUrl, id: it.id, name: it.name };
  }
};
const MCP = {
  async callTool(server, name, args) {
    const f = TOOLS[name];
    if (!f) throw err('Not available', 'not_in_manifest');
    try { return { payload: await f(args || {}) }; }
    catch (e) { if (e.code === 'needs_signin') e.code = 'needs_reauth'; else if (e.code === 'offline') e.code = 'server_unavailable'; throw e; }
  }
};

/* ---------------- status pill and account menu ---------------- */
function label() {
  const n = pending.size + pendingAssets;
  if (needSignIn) return n ? `Sign in to sync (${n} waiting)` : 'Sign in to sync';
  if (!online) return n ? 'Offline · saved on device' : 'Offline';
  if (n) return 'Saving to OneDrive…';
  return 'Synced';
}
function paint() {
  const el = D.getElementById('sync'); if (!el || !auth) return;
  const n = pending.size + pendingAssets;
  el.dataset.s = needSignIn ? 'err' : (!online ? 'idle' : (n ? 'saving' : 'ok'));
  const sp = el.querySelector('span'); if (sp) sp.textContent = label();
  el.style.cursor = 'pointer'; el.title = 'Sync and account';
}
function toast(t) {
  const el = D.getElementById('toast'); if (!el) return;
  const s = el.querySelector('span'); if (s) s.textContent = t;
  const b = el.querySelector('button'); if (b) b.hidden = true;
  el.style.display = 'flex'; clearTimeout(toast.t); toast.t = setTimeout(() => { el.style.display = 'none'; }, 3500);
}
function panel(html) {
  let p = D.getElementById('zPanel');
  if (p) p.remove();
  p = D.createElement('div'); p.id = 'zPanel';
  p.style.cssText = 'position:fixed;top:60px;right:12px;z-index:9000;max-width:320px;background:var(--panel,#fff);color:var(--ink,#111);border:1px solid var(--line,#ccc);border-radius:8px;padding:14px;box-shadow:0 8px 24px rgba(0,0,0,.25);font-size:14px;line-height:1.45';
  p.innerHTML = html + '<div style="text-align:right;margin-top:10px"><button class="tb sm" data-z="close">Close</button></div>';
  D.body.appendChild(p);
  p.addEventListener('click', e => {
    const b = e.target.closest('[data-z]'); if (!b) return;
    const k = b.dataset.z;
    if (k === 'close') p.remove();
    if (k === 'sync') { p.remove(); toast('Syncing…'); sync().then(() => toast(label())); }
    if (k === 'signin') { p.remove(); toast('Opening Microsoft sign-in…'); setTimeout(() => signIn(auth && auth.acct && auth.acct.email), 1200); }
    if (k === 'signout') signOut();
  });
  setTimeout(() => D.addEventListener('click', function off(e) { if (!p.contains(e.target)) { p.remove(); D.removeEventListener('click', off); } }), 0);
}
function accountPanel() {
  const a = (auth && auth.acct) || {};
  const n = pending.size + pendingAssets;
  const esc = s => String(s || '').replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  panel(`<div style="font-weight:700">${esc(a.name || 'Microsoft account')}</div><div style="color:var(--mut,#666)">${esc(a.email)}</div>
    <p style="margin:10px 0">${esc(label())}${n ? ` · ${n} change${n > 1 ? 's' : ''} waiting to upload` : ''}${lastSync ? `<br><small style="color:var(--mut,#666)">Last checked ${new Date(lastSync).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}</small>` : ''}</p>
    <p style="margin:0 0 10px;color:var(--mut,#666);font-size:13px">Files live in your OneDrive under Apps › zNOTES.</p>
    <div style="display:flex;gap:6px;flex-wrap:wrap">${needSignIn ? '<button class="tb sm pri" data-z="signin">Sign in again</button>' : '<button class="tb sm pri" data-z="sync">Sync now</button>'}<button class="tb sm" data-z="signout">Sign out</button></div>`);
}
async function signOut() {
  const n = pending.size + pendingAssets;
  if (n && !confirm(`${n} change${n > 1 ? 's have' : ' has'} not reached OneDrive yet and will be lost if you sign out now. Sign out anyway?`)) return;
  for (const s of ['docs', 'pending', 'meta', 'assets', 'team']) { try { await idb.clear(s); } catch (e) {} }
  try { await caches.delete('znotes-blobs'); } catch (e) {}
  auth = null; saveAuth();
  location.assign(AUTH + '/logout?post_logout_redirect_uri=' + encodeURIComponent(REDIRECT));
}
D.addEventListener('click', e => { if (auth && e.target.closest && e.target.closest('#sync')) { e.stopPropagation(); accountPanel(); } }, true);

/* ---------------- start up ---------------- */
if ('serviceWorker' in navigator) {
  navigator.serviceWorker.addEventListener('message', e => {
    if (!e.data || e.data.t !== 'blob' || !e.ports[0]) return;
    const port = e.ports[0];
    fetchAsset(e.data.id).then(() => port.postMessage(true), () => port.postMessage(false));
  });
  try { navigator.serviceWorker.startMessages(); } catch (e) {}
  W.addEventListener('load', () => { navigator.serviceWorker.register('./sw.js').catch(e => console.warn('Service worker not registered', e)); });
}

const ready = (async () => {
  await finishRedirect();
  if (!auth || !auth.rt || !auth.acct) { auth = null; saveAuth(); showSignIn(); return new Promise(() => {}); }
  try {
    for (const d of await idb.all('docs')) if (d && d.id) cache.set(d.id, d);
    for (const p of await idb.all('pending')) if (p && p.id) pending.set(p.team ? 'T:' + p.id : p.id, p);
    pendingAssets = (await idb.all('assets')).length;
    items = (await idb.get('meta', 'items')) || {}; tags = (await idb.get('meta', 'tags')) || {};
    for (const [k, v] of Object.entries((await idb.get('meta', 'titems')) || {})) tItems[k] = v;
    const tk = await idb.all('team'); for (const d of tk) if (d && d.id) tcache.set(d.id, d);
  } catch (e) { console.warn('zNOTES: local cache unavailable', e); }
  try { await token(); }
  catch (e) {
    if (e.code === 'needs_signin' && navigator.onLine && Date.now() - +(localStorage.getItem('znotes.lastRedirect') || 0) > 60000) {
      signIn(auth.acct && auth.acct.email); return new Promise(() => {});
    }
    if (e.code === 'offline') online = false;
  }
  return auth;
})();

ready.then(async () => {
  const code = localStorage.getItem('znotes.pendingJoin');
  if (!code || !((auth && auth.scope) || '').includes(TEAM_SCOPE)) return;
  localStorage.removeItem('znotes.pendingJoin');
  try { await joinTeam(code); toast('Joined the team'); const b = D.getElementById('zTeam'); if (b) renderTeam(b); }
  catch (e) { toast(e.message || 'Could not join the team'); }
});
setInterval(() => { if (D.visibilityState === 'visible') sync(); }, POLL_MS);
D.addEventListener('visibilitychange', () => { if (D.visibilityState === 'visible') kick(100); });
W.addEventListener('online', () => { online = true; kick(100); });
W.addEventListener('offline', () => { online = false; paint(); });

W.zCloud = { label, inline, sync, signIn };
W.claude = {
  use(name) {
    switch (name) {
      case 'db': return ready.then(() => DB);
      case 'user': return ready.then(a => ({ id: async () => a.acct.id }));
      case 'assets': return ready.then(() => ASSETS);
      case 'mcp': return ready.then(() => MCP);
      case 'dictation': return Promise.resolve(DICT);
      case 'downloads': return Promise.resolve(DL);
      case 'desktop': return Promise.resolve(DESK);
      default: return Promise.resolve(null);
    }
  }
};
})();
