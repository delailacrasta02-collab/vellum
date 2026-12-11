// Dawn — a private, encrypted journal.
// Everything you write is encrypted on this device (AES-256-GCM) before it is
// stored or synced. The key only exists in memory while the app is unlocked.

const VERSION = '1.4.3';
const GOAL_STATUSES = ['active', 'paused', 'done', 'irrelevant'];
const ITER = 600000;                       // PBKDF2 iterations for the passphrase
const SHARDS = '0123456789abcdef'.split('');
const SOURCES = {
  here: 'Written here', paper: 'Physical journal', app: 'Journal notebook',
  claude: 'Claude', notes: 'Notes', other: 'Voice memo',
};
const AREAS = ['School', 'University', 'Ventures', 'Health & fitness', 'Relationships',
  'Personal growth', 'Creative', 'Money', 'Family', 'Other'];

/* ============================== utils ============================== */
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const te = new TextEncoder();
const td = new TextDecoder();
const esc = s => String(s ?? '').replace(/[&<>"']/g, c =>
  ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const rand = n => crypto.getRandomValues(new Uint8Array(n));
const newId = () => [...rand(12)].map(b => b.toString(16).padStart(2, '0')).join('');

function bytesToB64(bytes) {
  bytes = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
function b64ToBytes(b64) {
  const s = atob(String(b64).replace(/\s/g, ''));
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}
const pad2 = n => String(n).padStart(2, '0');
const localISO = d => `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;
const todayISO = () => localISO(new Date());
function isoToDate(iso) { const [y, m, d] = iso.split('-').map(Number); return new Date(y, m - 1, d, 12); }
const fmtDate = iso => isoToDate(iso).toLocaleDateString('en-GB', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' });
const fmtShort = iso => isoToDate(iso).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
const fmtMonth = ym => isoToDate(ym + '-01').toLocaleDateString('en-GB', { month: 'long', year: 'numeric' });
const plural = (n, w) => `${n} ${n === 1 ? w : (/[^aeiou]y$/.test(w) ? w.slice(0, -1) + 'ies' : w + 's')}`;
function ago(ts) {
  if (!ts) return 'never';
  const s = Math.round((Date.now() - ts) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return new Date(ts).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });
}
function toast(msg, ms = 2600) {
  const t = $('#toast');
  t.textContent = msg;
  t.classList.add('show');
  clearTimeout(toast._t);
  toast._t = setTimeout(() => t.classList.remove('show'), ms);
}
function slug(s) {
  return String(s || '').toLowerCase().normalize('NFKD').replace(/[̀-ͯ]/g, '')
    .replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40);
}
function parseTags(s) {
  const out = [];
  for (let t of String(s || '').split(',')) {
    t = t.trim().replace(/^#+/, '').trim();
    if (t && !out.some(x => x.toLowerCase() === t.toLowerCase())) out.push(t);
  }
  return out;
}
function setErr(form, msg) { const e = $('.err', form); if (e) e.textContent = msg || ''; }
function busy(btn, on, label) {
  if (!btn) return;
  if (on) { btn.dataset.label = btn.textContent; btn.textContent = label || 'Working…'; btn.disabled = true; }
  else { btn.textContent = btn.dataset.label || btn.textContent; btn.disabled = false; }
}
async function hashText(s) {
  const h = await crypto.subtle.digest('SHA-256', te.encode(s));
  return bytesToB64(new Uint8Array(h)).slice(0, 22);
}

/* ============================== storage ============================== */
const DB = {
  db: null,
  open() {
    return new Promise((res, rej) => {
      const r = indexedDB.open('vellum', 1);
      r.onupgradeneeded = () => {
        const d = r.result;
        d.createObjectStore('kv');
        d.createObjectStore('items', { keyPath: 'id' });
        d.createObjectStore('atts', { keyPath: 'id' });
      };
      r.onsuccess = () => { this.db = r.result; res(); };
      r.onerror = () => rej(r.error);
    });
  },
  tx(store, mode, fn) {
    return new Promise((res, rej) => {
      const t = this.db.transaction(store, mode);
      const req = fn(t.objectStore(store));
      let out;
      if (req) req.onsuccess = () => { out = req.result; };
      t.oncomplete = () => res(out);
      t.onerror = () => rej(t.error);
      t.onabort = () => rej(t.error);
    });
  },
  get(store, key) { return this.tx(store, 'readonly', s => s.get(key)); },
  put(store, val, key) { return this.tx(store, 'readwrite', s => (key === undefined ? s.put(val) : s.put(val, key))); },
  del(store, key) { return this.tx(store, 'readwrite', s => s.delete(key)); },
  all(store) { return this.tx(store, 'readonly', s => s.getAll()); },
  putMany(store, vals) { return this.tx(store, 'readwrite', s => { for (const v of vals) s.put(v); }); },
};
const kv = {
  get: k => DB.get('kv', k),
  set: (k, v) => DB.put('kv', v, k),
  del: k => DB.del('kv', k),
};

/* ============================== crypto ============================== */
async function passKek(pass, saltB64, iter) {
  const base = await crypto.subtle.importKey('raw', te.encode(pass.normalize('NFKC')), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt: b64ToBytes(saltB64), iterations: iter },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function prfKek(prfOut) {
  const base = await crypto.subtle.importKey('raw', prfOut, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: te.encode('vellum-prf'), info: te.encode('vellum-kek-v1') },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function aesEnc(key, bytes, aad) {
  const iv = rand(12);
  const params = { name: 'AES-GCM', iv };
  if (aad) params.additionalData = aad;
  const ct = await crypto.subtle.encrypt(params, key, bytes);
  return { iv: bytesToB64(iv), ct: bytesToB64(ct) };
}
async function aesDec(key, box, aad) {
  const params = { name: 'AES-GCM', iv: b64ToBytes(box.iv) };
  if (aad) params.additionalData = aad;
  return new Uint8Array(await crypto.subtle.decrypt(params, key, b64ToBytes(box.ct)));
}
const WRAP_AAD = te.encode('vellum-wrap');
async function rawKeyFromPass(pass, meta = S.meta) {
  const kek = await passKek(pass, meta.pass.salt, meta.pass.iter);
  try { return await aesDec(kek, meta.pass.wrap, WRAP_AAD); }
  catch { return null; }
}

/* ---------- Face ID / Touch ID via passkeys (WebAuthn PRF) ---------- */
async function passkeyAvailable() {
  try {
    if (!window.PublicKeyCredential || !window.isSecureContext) return false;
    if (PublicKeyCredential.getClientCapabilities) {
      const caps = await PublicKeyCredential.getClientCapabilities();
      if (caps && caps['extension:prf'] === false) return false;
    }
    return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
  } catch { return false; }
}
async function prfFromAssertion(credIds, saltB64) {
  const a = await navigator.credentials.get({
    publicKey: {
      challenge: rand(32),
      allowCredentials: credIds.map(id => ({ type: 'public-key', id: b64ToBytes(id) })),
      userVerification: 'required',
      timeout: 60000,
      extensions: { prf: { eval: { first: b64ToBytes(saltB64) } } },
    },
  });
  const out = a.getClientExtensionResults()?.prf?.results?.first;
  if (!out) throw new Error('prf-missing');
  return { out: new Uint8Array(out), credId: bytesToB64(new Uint8Array(a.rawId)) };
}
async function enrollPasskey(raw) {
  const salt = S.meta.prfSalt;
  const cred = await navigator.credentials.create({
    publicKey: {
      rp: { name: 'Dawn' },
      user: { id: rand(16), name: 'Dawn journal', displayName: 'Dawn journal' },
      challenge: rand(32),
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
      timeout: 60000,
      extensions: { prf: { eval: { first: b64ToBytes(salt) } } },
    },
  });
  const credId = bytesToB64(new Uint8Array(cred.rawId));
  const ext = cred.getClientExtensionResults()?.prf;
  if (!ext || ext.enabled === false) throw new Error('prf-unsupported');
  let out = ext.results?.first ? new Uint8Array(ext.results.first) : null;
  if (!out) out = (await prfFromAssertion([credId], salt)).out;
  const wrap = await aesEnc(await prfKek(out), raw, WRAP_AAD);
  S.meta.passkeys = [...(S.meta.passkeys || []).filter(p => p.credId !== credId),
    { credId, wrap, added: Date.now() }];
  await saveMeta();
}
async function rawKeyFromPasskey() {
  const pks = S.meta.passkeys || [];
  const { out, credId } = await prfFromAssertion(pks.map(p => p.credId), S.meta.prfSalt);
  const pk = pks.find(p => p.credId === credId);
  if (!pk) throw new Error('unknown-passkey');
  return aesDec(await prfKek(out), pk.wrap, WRAP_AAD);
}

/* ============================== session ============================== */
const S = {
  meta: null, key: null, items: new Map(), gh: null, pendingGh: null,
  syncing: false, syncStatus: '', lastSync: 0, editorDirty: false, urls: [],
  hiddenAt: 0, lastActivity: Date.now(), autoLockMin: 5,
  filter: { q: '', src: '', tag: '' }, importDraft: null, edit: null, prefillTag: '',
  timers: [], tmpRaw: null, ignoreHash: false,
};

async function saveMeta() {
  S.meta.updated = Date.now();
  await kv.set('meta', S.meta);
  await kv.set('metaDirty', true);
  scheduleSync();
}

async function startSession(raw) {
  S.key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
  await loadItems();
  const ghBox = await kv.get('ghBox');
  S.gh = null;
  if (S.pendingGh) {
    S.gh = S.pendingGh;
    S.pendingGh = null;
    await storeGh(S.gh);
  } else if (ghBox) {
    try { S.gh = JSON.parse(td.decode(await aesDec(S.key, ghBox, te.encode('gh')))); } catch { S.gh = null; }
  }
  S.lastSync = (await kv.get('lastSync')) || 0;
  S.lastActivity = Date.now();
  S.timers.push(setInterval(checkIdle, 15000));
  S.timers.push(setInterval(() => sync(), 120000));
  route();
  sync();
}
async function storeGh(cfg) {
  await kv.set('ghBox', await aesEnc(S.key, te.encode(JSON.stringify(cfg)), te.encode('gh')));
}
function lock(reason) {
  if (!S.key) return;
  S.key = null;
  S.items.clear();
  S.gh = null;
  S.edit = null;
  S.importDraft = null;
  S.editorDirty = false;
  if (S.tmpRaw) { S.tmpRaw.fill(0); S.tmpRaw = null; }
  S.timers.forEach(clearInterval);
  S.timers = [];
  revokeUrls();
  renderLocked();
  if (reason) toast(reason);
}
function checkIdle() {
  if (S.key && S.autoLockMin > 0 && Date.now() - S.lastActivity > S.autoLockMin * 60000) lock('Locked after inactivity');
}
['pointerdown', 'keydown', 'touchstart', 'scroll'].forEach(ev =>
  addEventListener(ev, () => { S.lastActivity = Date.now(); }, { passive: true, capture: true }));
document.addEventListener('visibilitychange', () => {
  if (document.hidden) { S.hiddenAt = Date.now(); return; }
  if (S.key && S.hiddenAt && Date.now() - S.hiddenAt > 60000) lock();
  else if (S.key) sync();
});
addEventListener('online', () => sync());

/* ============================== items ============================== */
async function loadItems() {
  S.items.clear();
  const recs = await DB.all('items');
  await Promise.all(recs.filter(r => !r.deleted).map(async r => {
    try { S.items.set(r.id, await decRec(r)); } catch (e) { console.warn('Could not decrypt', r.id); }
  }));
}
async function decRec(r) { return JSON.parse(td.decode(await aesDec(S.key, r, te.encode(r.id)))); }
async function encRec(plain) {
  const box = await aesEnc(S.key, te.encode(JSON.stringify(plain)), te.encode(plain.id));
  return { id: plain.id, updated: plain.updated, deleted: false, ...box };
}
async function markDirty(ids) {
  const d = new Set((await kv.get('dirty')) || []);
  for (const id of ids) d.add(id[0]);
  await kv.set('dirty', [...d]);
}
async function saveItems(plains) {
  const now = Date.now();
  const recs = [];
  for (const p of plains) {
    p.updated = now;
    if (!p.created) p.created = now;
    recs.push(await encRec(p));
  }
  await DB.putMany('items', recs);
  for (const p of plains) S.items.set(p.id, p);
  await markDirty(plains.map(p => p.id));
  scheduleSync();
}
const saveItem = p => saveItems([p]);
async function removeItem(id) {
  const it = S.items.get(id);
  await DB.put('items', { id, updated: Date.now(), deleted: true });
  S.items.delete(id);
  for (const a of it?.photos || []) await DB.del('atts', a);
  await markDirty([id]);
  scheduleSync();
}
const allEntries = () => [...S.items.values()].filter(i => i.kind === 'entry')
  .sort((a, b) => (b.date || '').localeCompare(a.date || '') || (b.created || 0) - (a.created || 0));
const GOAL_CATS = [['pursuits', 'Pursuits', 'School, university, work and building things.'],
  ['inner', 'Inner life', 'How you feel, who you are becoming, the people around you.'],
  ['someday', 'Someday', 'Things you want to do, try, learn or see.']];
const CAT_LABEL = Object.fromEntries(GOAL_CATS.map(c => [c[0], c[1]]));
function goalCat(g) {
  if (CAT_LABEL[g.cat]) return g.cat;
  if (['School', 'University', 'Ventures', 'Money'].includes(g.area)) return 'pursuits';
  if (g.area === 'Creative') return 'someday';
  return 'inner';
}
const SIDES = [['pursuits', 'Pursuits'], ['inner', 'Inner life']];
const reportSide = r => (r.side === 'pursuits' || r.side === 'proof' ? r.side : 'inner');
const allGoals = () => [...S.items.values()].filter(i => i.kind === 'goal')
  .sort((a, b) => (b.since || '').localeCompare(a.since || '') || (a.created || 0) - (b.created || 0));

/* ---------- photos ---------- */
async function shrinkImage(file) {
  const bmp = await createImageBitmap(file);
  const max = 1600;
  const sc = Math.min(1, max / Math.max(bmp.width, bmp.height));
  const c = document.createElement('canvas');
  c.width = Math.round(bmp.width * sc);
  c.height = Math.round(bmp.height * sc);
  c.getContext('2d').drawImage(bmp, 0, 0, c.width, c.height);
  bmp.close?.();
  const blob = await new Promise(r => c.toBlob(r, 'image/jpeg', 0.82));
  return new Uint8Array(await blob.arrayBuffer());
}
async function addPhoto(file) {
  const bytes = await shrinkImage(file);
  const id = newId();
  await DB.put('atts', { id, ...(await aesEnc(S.key, bytes, te.encode(id))) });
  const p = new Set((await kv.get('attsPending')) || []);
  p.add(id);
  await kv.set('attsPending', [...p]);
  return id;
}
async function photoURL(id) {
  let a = await DB.get('atts', id);
  if (!a && S.gh) { try { a = await fetchAtt(id); } catch { a = null; } }
  if (!a || !S.key) return null;
  const bytes = await aesDec(S.key, a, te.encode(id));
  const url = URL.createObjectURL(new Blob([bytes], { type: 'image/jpeg' }));
  S.urls.push(url);
  return url;
}
function revokeUrls() { S.urls.forEach(u => URL.revokeObjectURL(u)); S.urls = []; }
async function hydratePhotos() {
  for (const img of $$('img[data-photo]')) {
    const id = img.dataset.photo;
    try {
      const url = await photoURL(id);
      if (url) img.src = url;
      else img.replaceWith(Object.assign(document.createElement('div'),
        { className: 'ph-missing', textContent: 'Photo not on this device yet — it will appear after sync' }));
    } catch {
      img.replaceWith(Object.assign(document.createElement('div'), { className: 'ph-missing', textContent: 'Could not open photo' }));
    }
  }
}

/* ============================== GitHub sync ============================== */
function parseRepo(s) {
  const clean = String(s || '').trim().replace(/^https?:\/\/(www\.)?github\.com\//i, '')
    .replace(/\.git$/i, '').replace(/\/+$/, '');
  const parts = clean.split('/');
  if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
  return { owner: parts[0], repo: parts[1] };
}
const repoPath = cfg => `/repos/${encodeURIComponent(cfg.owner)}/${encodeURIComponent(cfg.repo)}`;
async function ghApi(cfg, path, { method = 'GET', body, raw = false } = {}) {
  const headers = {
    Accept: raw ? 'application/vnd.github.raw+json' : 'application/vnd.github+json',
    Authorization: 'Bearer ' + cfg.token,
    'X-GitHub-Api-Version': '2022-11-28',
  };
  if (body) headers['Content-Type'] = 'application/json';
  let r;
  try {
    r = await fetch('https://api.github.com' + path, {
      method, headers, body: body ? JSON.stringify(body) : undefined, cache: 'no-store',
    });
  } catch {
    const e = new Error("Can't reach GitHub. Check your internet connection.");
    e.offline = true;
    throw e;
  }
  const text = await r.text();
  let json = null;
  if (!raw) { try { json = JSON.parse(text); } catch { /* not json */ } }
  return { status: r.status, json, text };
}
function ghError(res, what) {
  const e = new Error(
    res.status === 401 ? 'GitHub rejected the token. It may have expired — make a new one and reconnect.'
    : res.status === 403 || res.status === 404 ? "This token can't reach that repository. Check the name and that the token has Contents: Read and write on it."
    : `GitHub error ${res.status} while ${what}.`);
  e.status = res.status;
  return e;
}
async function checkRepo(cfg) {
  const r = await ghApi(cfg, repoPath(cfg));
  if (r.status !== 200) throw ghError(r, 'checking the repository');
  if (!r.json.private) throw new Error('That repository is public. Make it private on GitHub first (Settings → General → Danger Zone → Change visibility).');
  cfg.branch = r.json.default_branch || 'main';
  return cfg;
}
async function getTree(cfg) {
  const r = await ghApi(cfg, `${repoPath(cfg)}/git/trees/${encodeURIComponent(cfg.branch)}?recursive=1`);
  const tree = {};
  if (r.status === 200) { for (const f of r.json.tree || []) if (f.type === 'blob') tree[f.path] = f.sha; }
  else if (r.status === 409 || r.status === 404) { /* empty repository */ }
  else throw ghError(r, 'reading the repository');
  return tree;
}
async function readBlob(cfg, sha) {
  const r = await ghApi(cfg, `${repoPath(cfg)}/git/blobs/${sha}`);
  if (r.status !== 200) throw ghError(r, 'downloading');
  return JSON.parse(td.decode(b64ToBytes(r.json.content)));
}
async function putFile(cfg, path, obj, sha) {
  const body = { message: 'Dawn sync', content: bytesToB64(te.encode(JSON.stringify(obj))) };
  if (sha) body.sha = sha;
  const r = await ghApi(cfg, `${repoPath(cfg)}/contents/${path.split('/').map(encodeURIComponent).join('/')}`, { method: 'PUT', body });
  if (r.status === 200 || r.status === 201) return r.json.content.sha;
  if (r.status === 409 || r.status === 422) { const e = new Error('conflict'); e.conflict = true; throw e; }
  throw ghError(r, 'uploading');
}
async function fetchAtt(id) {
  const r = await ghApi(S.gh, `${repoPath(S.gh)}/contents/att/${id}.json`, { raw: true });
  if (r.status !== 200) return null;
  const box = JSON.parse(r.text);
  const a = { id, iv: box.iv, ct: box.ct };
  await DB.put('atts', a);
  return a;
}
let syncTimer = null;
function scheduleSync() { clearTimeout(syncTimer); syncTimer = setTimeout(() => sync(), 3000); }
function setSyncStatus(msg) {
  S.syncStatus = msg;
  $$('[data-sync-status]').forEach(el => { el.textContent = msg; });
}
async function sync({ manual = false } = {}) {
  if (!S.key || !S.gh || S.syncing) return;
  if (!navigator.onLine) { setSyncStatus('Offline — will sync later'); return; }
  S.syncing = true;
  setSyncStatus('Syncing…');
  try {
    let changed;
    try { changed = await syncOnce(); }
    catch (e) { if (e.conflict) changed = await syncOnce(); else throw e; }
    S.lastSync = Date.now();
    await kv.set('lastSync', S.lastSync);
    setSyncStatus('Synced ' + ago(S.lastSync));
    if (manual) toast('Synced');
    if (changed && S.key && !S.editorDirty && !['edit', 'goaledit', 'import'].includes(S.route?.name)) route();
  } catch (e) {
    setSyncStatus(e.offline ? 'Offline — will sync later' : 'Sync problem — see Settings');
    S.syncError = e.message;
    if (manual) toast(e.message, 5000);
    console.warn('sync', e);
  } finally {
    S.syncing = false;
  }
}
async function syncOnce() {
  const cfg = S.gh;
  const key = S.key;
  const tree = await getTree(cfg);
  const shas = (await kv.get('remoteShas')) || {};
  let changedLocal = false;

  // 1. vault settings (wrapped keys) — newest wins
  const mp = 'vault/meta.json';
  let metaDirty = !!(await kv.get('metaDirty')) || !tree[mp];
  if (tree[mp] && tree[mp] !== shas[mp]) {
    const rm = await readBlob(cfg, tree[mp]);
    if (rm.vaultId !== S.meta.vaultId) throw new Error('That repository holds a different journal. Use a new, empty private repository.');
    if ((rm.updated || 0) > (S.meta.updated || 0)) { S.meta = rm; await kv.set('meta', rm); metaDirty = false; }
    else if ((rm.updated || 0) < (S.meta.updated || 0)) metaDirty = true;
    shas[mp] = tree[mp];
  }

  // 2. entries & goals, in 16 shards — newest edit of each item wins
  const local = new Map((await DB.all('items')).map(r => [r.id, r]));
  const dirty = new Set((await kv.get('dirty')) || []);
  for (const s of SHARDS) {
    const p = `vault/s-${s}.json`;
    if (!tree[p] || tree[p] === shas[p]) continue;
    const remote = (await readBlob(cfg, tree[p])).items || {};
    const toPut = [];
    for (const [id, rr] of Object.entries(remote)) {
      const lr = local.get(id);
      if (!lr || (rr.updated || 0) > (lr.updated || 0)) {
        const rec = { id, updated: rr.updated, deleted: !!rr.deleted };
        if (!rr.deleted) { rec.iv = rr.iv; rec.ct = rr.ct; }
        toPut.push(rec);
        local.set(id, rec);
      } else if ((lr.updated || 0) > (rr.updated || 0)) dirty.add(s);
    }
    for (const [id, lr] of local) if (id[0] === s && !remote[id] && lr) dirty.add(s);
    if (toPut.length) {
      await DB.putMany('items', toPut);
      for (const rec of toPut) {
        if (rec.deleted) S.items.delete(rec.id);
        else if (key === S.key) { try { S.items.set(rec.id, await decRec(rec)); } catch { /* skip */ } }
      }
      changedLocal = true;
    }
    shas[p] = tree[p];
  }
  for (const s of dirty) {
    const p = `vault/s-${s}.json`;
    const items = {};
    for (const [id, r] of local) {
      if (id[0] !== s) continue;
      items[id] = r.deleted ? { updated: r.updated, deleted: true } : { updated: r.updated, iv: r.iv, ct: r.ct };
    }
    shas[p] = await putFile(cfg, p, { v: 1, items }, tree[p]);
    tree[p] = shas[p];
    await kv.set('remoteShas', shas);
  }
  await kv.set('dirty', []);

  if (metaDirty) {
    shas[mp] = await putFile(cfg, mp, S.meta, tree[mp]);
    await kv.set('metaDirty', false);
  }

  // 3. photos — each one its own encrypted file
  const pending = (await kv.get('attsPending')) || [];
  const left = [];
  for (const id of pending) {
    const p = `att/${id}.json`;
    if (tree[p]) continue;
    const a = await DB.get('atts', id);
    if (!a) continue;
    try { shas[p] = await putFile(cfg, p, { iv: a.iv, ct: a.ct }); }
    catch (e) { left.push(id); if (!e.conflict) throw e; }
  }
  await kv.set('attsPending', left);
  await kv.set('remoteShas', shas);
  return changedLocal;
}
async function markEverythingForUpload() {
  await kv.set('dirty', SHARDS.slice());
  await kv.set('metaDirty', true);
  const atts = await DB.all('atts');
  await kv.set('attsPending', atts.map(a => a.id));
  await kv.set('remoteShas', {});
}

/* ============================== backups ============================== */
async function saveOrShare(name, blob) {
  const file = new File([blob], name, { type: 'application/json' });
  if (navigator.canShare?.({ files: [file] }) && /iPhone|iPad|Android/i.test(navigator.userAgent + (navigator.maxTouchPoints > 1 ? 'iPad' : ''))) {
    try { await navigator.share({ files: [file], title: name }); return; } catch (e) { if (e.name === 'AbortError') return; }
  }
  const url = URL.createObjectURL(blob);
  const a = Object.assign(document.createElement('a'), { href: url, download: name });
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}
async function exportReadable() {
  const items = [...S.items.values()];
  const byDate = (a, b) => String(a.date || a.since || a.made_on || '').localeCompare(String(b.date || b.since || b.made_on || ''));
  const entries = items.filter(i => i.kind === 'entry').sort(byDate).map(e => ({
    date: e.date || null, title: e.title || '', text: e.body || '', tags: e.tags || [],
    source: e.source || null, source_label: SOURCES[e.source] || '', photos: (e.photos || []).length,
  }));
  const goals = items.filter(i => i.kind === 'goal').map(g => ({
    kind: 'goal', title: g.title || '', cat: goalCat(g), area: g.area || '', status: g.status || 'active',
    since: g.since || '', target: g.target || '', why: g.why || '', tag: g.tag || '',
    from_date: g.fromDate || '', from_title: g.fromTitle || '',
    milestones: (g.milestones || []).map(m => ({ text: m.t, done: !!m.done })),
  })).sort((a, b) => a.since.localeCompare(b.since));
  const reports = items.filter(i => i.kind === 'report').map(r => {
    const { id, updated, created, ...rest } = r; return rest;
  });
  const data = {
    format: 'dawn-readable', version: 1, app_version: VERSION, exported: new Date().toISOString(),
    warning: 'NOT ENCRYPTED. This is a plain-text copy of everything in Dawn. Delete it once you are done with it.',
    counts: { entries: entries.length, goals: goals.length, reports: reports.length },
    entries, goals, reports,
  };
  await saveOrShare(`Dawn readable copy ${todayISO()}.json`, new Blob([JSON.stringify(data, null, 1)], { type: 'application/json' }));
}
async function exportBackup() {
  const data = {
    format: 'vellum-backup', version: 1, exported: new Date().toISOString(),
    meta: S.meta, items: await DB.all('items'), atts: await DB.all('atts'),
  };
  const name = `Dawn backup ${todayISO()}.json`;
  const blob = new Blob([JSON.stringify(data)], { type: 'application/json' });
  const file = new File([blob], name, { type: 'application/json' });
  if (navigator.canShare?.({ files: [file] }) && /iPhone|iPad|Android/i.test(navigator.userAgent + (navigator.maxTouchPoints > 1 ? 'iPad' : ''))) {
    try { await navigator.share({ files: [file], title: name }); return; } catch (e) { if (e.name === 'AbortError') return; }
  }
  const url = URL.createObjectURL(blob);
  const a = Object.assign(document.createElement('a'), { href: url, download: name });
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}
async function readBackupFile(file) {
  let data;
  try { data = JSON.parse(await file.text()); } catch { throw new Error("That file isn't a Dawn backup."); }
  if (data?.format !== 'vellum-backup' || !data.meta?.pass) throw new Error("That file isn't a Dawn backup.");
  return data;
}
async function mergeBackup(data) {
  const local = new Map((await DB.all('items')).map(r => [r.id, r]));
  const toPut = (data.items || []).filter(r => !local.has(r.id) || (r.updated || 0) > (local.get(r.id).updated || 0));
  await DB.putMany('items', toPut);
  const atts = data.atts || [];
  if (atts.length) await DB.putMany('atts', atts);
  return { toPut, atts };
}

/* ============================== importing entries ============================== */
const MONTHS = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, sept: 9, oct: 10, nov: 11, dec: 12 };
function validISO(y, m, d) {
  y = +y; m = +m; d = +d;
  if (!(y > 1900 && y < 2200 && m >= 1 && m <= 12 && d >= 1 && d <= 31)) return null;
  const dt = new Date(y, m - 1, d, 12);
  if (dt.getMonth() !== m - 1) return null;
  return localISO(dt);
}
function parseDateLoose(v) {
  if (v == null || v === '') return null;
  if (typeof v === 'number') { const d = new Date(v < 1e12 ? v * 1000 : v); return isNaN(d) ? null : localISO(d); }
  const s = String(v).trim();
  let m = s.match(/^(\d{4})-(\d{1,2})-(\d{1,2})(?:$|[T\s])/);
  if (m) {
    if (/T\d/.test(s) && /(Z|[+-]\d\d:?\d\d)$/.test(s)) { const d = new Date(s); if (!isNaN(d)) return localISO(d); }
    return validISO(m[1], m[2], m[3]);
  }
  m = s.match(/^(\d{1,2})[/.](\d{1,2})[/.](\d{4})/);               // DD/MM/YYYY
  if (m) return validISO(m[3], m[2], m[1]);
  m = s.match(/(\d{1,2})(?:st|nd|rd|th)?\s+([A-Za-z]{3,9})\.?,?\s+(\d{4})/); // 14 March 2025
  if (m) {
    const mo = MONTHS[m[2].slice(0, 4).toLowerCase()] || MONTHS[m[2].slice(0, 3).toLowerCase()];
    if (mo) return validISO(m[3], mo, m[1]);
  }
  m = s.match(/([A-Za-z]{3,9})\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(\d{4})/); // March 14, 2025
  if (m) {
    const mo = MONTHS[m[1].slice(0, 4).toLowerCase()] || MONTHS[m[1].slice(0, 3).toLowerCase()];
    if (mo) return validISO(m[3], mo, m[2]);
  }
  const d = new Date(s);
  return isNaN(d) ? null : localISO(d);
}
const DAY = '(?:(?:mon|tue|tues|wed|thu|thur|thurs|fri|sat|sun)[a-z]*\\.?,?\\s+)?';
const HEAD_RES = [
  new RegExp('^\\s*(?:#{1,6}\\s*)?(?:\\*\\*)?(?:date\\s*[:\\-]\\s*)?' + DAY + '(\\d{4}-\\d{1,2}-\\d{1,2})(?:\\*\\*)?\\s*(?:[—–\\-:|]\\s*)?(.*)$', 'i'),
  new RegExp('^\\s*(?:#{1,6}\\s*)?(?:\\*\\*)?(?:date\\s*[:\\-]\\s*)?' + DAY + '(\\d{1,2}(?:st|nd|rd|th)?\\s+[A-Za-z]{3,9}\\.?,?\\s+\\d{4})(?:\\*\\*)?\\s*(?:[—–\\-:|]\\s*)?(.*)$', 'i'),
  new RegExp('^\\s*(?:#{1,6}\\s*)?(?:\\*\\*)?(?:date\\s*[:\\-]\\s*)?' + DAY + '([A-Za-z]{3,9}\\.?\\s+\\d{1,2}(?:st|nd|rd|th)?,?\\s+\\d{4})(?:\\*\\*)?\\s*(?:[—–\\-:|]\\s*)?(.*)$', 'i'),
  new RegExp('^\\s*(?:#{1,6}\\s*)?(?:\\*\\*)?(?:date\\s*[:\\-]\\s*)?' + DAY + '(\\d{1,2}[/.]\\d{1,2}[/.]\\d{4})(?:\\*\\*)?\\s*(?:[—–\\-:|]\\s*)?(.*)$', 'i'),
];
function headingDate(line) {
  if (line.length > 100) return null;
  for (const re of HEAD_RES) {
    const m = line.match(re);
    if (m) { const date = parseDateLoose(m[1]); if (date) return { date, title: m[2].replace(/^[#*\s]+|[*\s]+$/g, '').trim() }; }
  }
  return null;
}
function titleFromBody(body) {
  const lines = body.split('\n');
  if (/^#{1,3}\s+\S/.test(lines[0] || '')) return { title: lines[0].replace(/^#+\s*/, '').trim(), body: lines.slice(1).join('\n').trim() };
  return { title: '', body };
}
function parseTextImport(text, fallbackDate, fallbackTitle) {
  text = String(text).replace(/\r\n?/g, '\n');
  const lines = text.split('\n');
  const out = [];
  let cur = null;
  const pre = [];
  for (const line of lines) {
    const h = headingDate(line);
    if (h) { if (cur) out.push(cur); cur = { date: h.date, title: h.title, lines: [] }; }
    else if (cur) cur.lines.push(line);
    else pre.push(line);
  }
  if (cur) out.push(cur);
  const result = out.map(c => ({ date: c.date, title: c.title, body: c.lines.join('\n').trim() }))
    .filter(e => e.body || e.title);
  const preText = pre.join('\n').trim();
  if (preText) {
    const t = titleFromBody(preText);
    result.unshift({ date: fallbackDate, title: t.title || (result.length ? '' : fallbackTitle || ''), body: t.body });
  }
  return result;
}
function parseJsonImport(obj) {
  if (obj?.format === 'vellum-backup') throw new Error('This is a full Dawn backup — restore it from Settings → Backups instead.');
  const arr = Array.isArray(obj) ? obj : obj?.entries || obj?.items || obj?.data || obj?.notes;
  if (!Array.isArray(arr)) throw new Error("Couldn't find a list of entries in that JSON file.");
  const out = [];
  for (const e of arr) {
    if (!e || typeof e !== 'object') continue;
    let body = e.text ?? e.body ?? e.content ?? e.entry ?? e.markdown ?? e.note ?? '';
    if (typeof body !== 'string') body = JSON.stringify(body);
    body = body.replace(/\\([.!#*_\-()[\]])/g, '$1').trim(); // Day One escapes markdown
    let title = e.title ?? e.subject ?? e.heading ?? '';
    if (!title) { const t = titleFromBody(body); title = t.title; body = t.body; }
    const date = parseDateLoose(e.date ?? e.creationDate ?? e.created ?? e.created_at ?? e.createdAt ?? e.timestamp ?? e.day);
    let tags = e.tags ?? [];
    if (typeof tags === 'string') tags = parseTags(tags);
    if (!Array.isArray(tags)) tags = [];
    if (e.kind === 'report' && Array.isArray(e.blocks)) {
      out.push({ kind: 'report', title: String(e.title || 'Report'), subtitle: String(e.subtitle || ''),
        periodFrom: parseDateLoose(e.period_from) || '', periodTo: parseDateLoose(e.period_to) || '',
        madeOn: parseDateLoose(e.made_on) || todayISO(), blocks: e.blocks,
        side: ['pursuits', 'inner', 'proof'].includes(e.side) ? e.side : 'inner' });
      continue;
    }
    const kind = e.kind === 'goal' || e.type === 'goal' ? 'goal' : 'entry';
    if (kind === 'goal') {
      out.push({
        kind: 'goal', title: String(title || body.slice(0, 60)), why: e.why || body, area: e.area || '',
        cat: CAT_LABEL[e.cat] ? e.cat : undefined,
        status: GOAL_STATUSES.includes(e.status) ? e.status : 'active',
        target: parseDateLoose(e.target) || '', tag: slug(e.tag || title),
        since: parseDateLoose(e.since ?? e.set_on ?? e.date) || '',
        fromDate: parseDateLoose(e.from_date ?? e.fromDate) || '', fromTitle: String(e.from_title ?? e.fromTitle ?? ''),
        milestones: (e.milestones || []).map(m => (typeof m === 'string' ? { t: m, done: false } : { t: String(m.t || m.text || ''), done: !!m.done })),
      });
      continue;
    }
    if (!body && !title) continue;
    out.push({
      kind: 'entry', date: date || null, title: String(title || ''), body,
      tags: tags.map(String), source: SOURCES[e.source] ? e.source : null,
    });
  }
  return out;
}
async function buildImportDraft(parsed, source, extraTag) {
  const existing = new Set();
  for (const e of allEntries()) existing.add(await hashText(e.date + '|' + (e.body || '').slice(0, 400)));
  const today = todayISO();
  const rows = [];
  let dupes = 0;
  for (const p of parsed) {
    if (p.kind === 'goal' || p.kind === 'report') { rows.push(p); continue; }
    const date = p.date || today;
    const h = await hashText(date + '|' + (p.body || '').slice(0, 400));
    if (existing.has(h)) { dupes++; continue; }
    existing.add(h);
    const tags = [...(p.tags || [])];
    if (extraTag && !tags.includes(extraTag)) tags.push(extraTag);
    rows.push({ kind: 'entry', date, title: p.title || '', body: p.body || '', tags, source: p.source || source, photos: [], undated: !p.date });
  }
  return { rows, dupes };
}

/* ============================== icons ============================== */
const ic = p => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${p}</svg>`;
const ICONS = {
  home: ic('<path d="M3 11l9-7 9 7"/><path d="M5 10v10h14V10"/>'),
  entries: ic('<path d="M5 4h11a3 3 0 013 3v13H8a3 3 0 01-3-3z"/><path d="M5 17a3 3 0 013-3h11"/>'),
  write: ic('<path d="M12 5v14M5 12h14"/>'),
  goals: ic('<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="4"/><circle cx="12" cy="12" r=".6" fill="currentColor"/>'),
  import: ic('<path d="M12 4v11"/><path d="M7 10l5 5 5-5"/><path d="M5 20h14"/>'),
  settings: ic('<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.6 1.6 0 00.3 1.8l.1.1a2 2 0 11-2.8 2.8l-.1-.1a1.6 1.6 0 00-1.8-.3 1.6 1.6 0 00-1 1.5V21a2 2 0 11-4 0v-.1a1.6 1.6 0 00-1-1.5 1.6 1.6 0 00-1.8.3l-.1.1a2 2 0 11-2.8-2.8l.1-.1a1.6 1.6 0 00.3-1.8 1.6 1.6 0 00-1.5-1H3a2 2 0 110-4h.1a1.6 1.6 0 001.5-1 1.6 1.6 0 00-.3-1.8l-.1-.1a2 2 0 112.8-2.8l.1.1a1.6 1.6 0 001.8.3H9a1.6 1.6 0 001-1.5V3a2 2 0 114 0v.1a1.6 1.6 0 001 1.5 1.6 1.6 0 001.8-.3l.1-.1a2 2 0 112.8 2.8l-.1.1a1.6 1.6 0 00-.3 1.8V9a1.6 1.6 0 001.5 1H21a2 2 0 110 4h-.1a1.6 1.6 0 00-1.5 1z"/>'),
  proof: ic('<circle cx="12" cy="9" r="5.5"/><path d="M8.6 13.4 7.5 21l4.5-2.6 4.5 2.6-1.1-7.6"/>'),
  reports: ic('<path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/>'),
  lock: ic('<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 018 0v3"/>'),
  face: ic('<path d="M4 8V6a2 2 0 012-2h2M16 4h2a2 2 0 012 2v2M20 16v2a2 2 0 01-2 2h-2M8 20H6a2 2 0 01-2-2v-2"/><path d="M9 10v1M15 10v1M12 10v3h-1M9.5 16a4 4 0 005 0"/>'),
};

/* ============================== rendering ============================== */
const app = () => $('#app');
function render(html) { app().innerHTML = html; }

function lockShell(inner, title = 'Dawn') {
  return `<div class="lock"><div class="lock-card"><div class="mark">D</div><h1>${title}</h1>${inner}</div></div>`;
}
const WELCOME = 'Welcome back, Delaila';
async function renderLocked() {
  if (!S.meta) {
    render(lockShell(`<p class="sub">Your private journal. Only you can open it.</p>
      <div class="choices">
        <button class="choice" data-act="goCreate"><strong>Start a new journal</strong><span>Set it up on this device for the first time.</span></button>
        <button class="choice" data-act="goConnect"><strong>Open my synced journal</strong><span>Already set up on another device with GitHub sync.</span></button>
        <button class="choice" data-act="goRestore"><strong>Restore from a backup file</strong><span>Use a Dawn backup you exported.</span></button>
      </div>`));
    return;
  }
  const hasPk = (S.meta.passkeys || []).length > 0 && await passkeyAvailable();
  if (!hasPk) return renderLockedPass(false);
  render(lockShell(`<div class="stack unlock-quick">
      <button class="btn primary block" data-act="unlockFace">Unlock</button>
      <p class="err"></p>
      <button class="linkish" type="button" data-act="usePassphrase">Passphrase</button>
    </div>`, WELCOME));
}
function renderLockedPass(canGoBack = true) {
  render(lockShell(`<form data-form="unlock" class="stack">
      <label class="field">Passphrase<input type="password" name="pass" autocomplete="current-password" required></label>
      <p class="err"></p>
      <button class="btn primary block" type="submit">Unlock</button>
      ${canGoBack ? '<button class="linkish" type="button" data-act="backToUnlock">Back</button>' : ''}
    </form>`, WELCOME));
  setTimeout(() => $('input[name=pass]')?.focus(), 50);
}
function renderCreate() {
  render(lockShell(`<p class="sub">Choose a passphrase</p>
    <form data-form="create" class="stack">
      <div class="warnbox">This passphrase is the master key to your journal. It is never sent anywhere, and <b>nobody can reset it</b> — not GitHub, not Claude, not me. Lose it and the journal can't be opened.</div>
      <label class="field">Passphrase (at least 10 characters — a short sentence works well)<input type="password" name="pass" autocomplete="new-password" minlength="10" required></label>
      <label class="field">Type it again<input type="password" name="confirm" autocomplete="new-password" required></label>
      <label class="row note"><input type="checkbox" name="ack" required> I've written it down somewhere safe and offline.</label>
      <p class="err"></p>
      <button class="btn primary block" type="submit">Create my journal</button>
      <button class="linkish" type="button" data-act="toWelcome">Back</button>
    </form>`));
  setTimeout(() => $('input[name=pass]')?.focus(), 50);
}
function renderConnectLocked() {
  render(lockShell(`<p class="sub">Open your synced journal</p>
    <form data-form="connectLocked" class="stack">
      <label class="field">GitHub repository<input type="text" name="repo" placeholder="username/journal-vault" autocapitalize="off" autocorrect="off" spellcheck="false" required></label>
      <label class="field">Access token<input type="password" name="token" autocomplete="off" placeholder="github_pat_…" required></label>
      <p class="note">Use the same private repository and token you set up on your first device (or make a new token for this device).</p>
      <p class="err"></p>
      <button class="btn primary block" type="submit">Find my journal</button>
      <button class="linkish" type="button" data-act="toWelcome">Back</button>
    </form>`));
}
function renderRestoreLocked() {
  render(lockShell(`<p class="sub">Restore from a backup</p>
    <div class="stack">
      <label class="btn primary block">Choose backup file<input class="vh" type="file" accept=".json,application/json" data-change="restoreLocked"></label>
      <p class="err"></p>
      <p class="note">You'll need the passphrase the journal had when the backup was made.</p>
      <button class="linkish" type="button" data-act="toWelcome">Back</button>
    </div>`));
}
function renderOfferFaceId() {
  render(lockShell(`<p class="sub">Unlock with Face ID?</p>
    <div class="stack">
      <p class="note">Open your journal with Face ID or Touch ID instead of typing your passphrase. It uses an Apple passkey that syncs through your iCloud Keychain, so it works on your other Apple devices too. Your passphrase still works as a backup.</p>
      <p class="err"></p>
      <button class="btn primary block" data-act="enrollNow">${ICONS.face} Turn on Face ID</button>
      <button class="linkish" data-act="skipFace">Not now</button>
    </div>`));
}

const NAV = [
  ['home', 'Today', '#/home'], ['entries', 'Journal', '#/entries'], ['write', 'New entry', '#/edit/new'],
  ['goals', 'Goals', '#/goals'], ['proof', 'Proof', '#/proof'], ['reports', 'Reports', '#/reports'], ['import', 'Import', '#/import'],
  ['settings', 'Settings', '#/settings'],
];
function navActive(name) {
  if (['entry', 'entries'].includes(name)) return 'entries';
  if (['goal', 'goaledit', 'goals'].includes(name)) return 'goals';
  if (['report', 'reports'].includes(name)) return S.items.get(S.route?.id)?.side === 'proof' ? 'proof' : 'reports';
  if (name === 'edit') return S.route?.id === 'new' ? 'write' : 'entries';
  return name;
}
function shell(name, inner) {
  const act = navActive(name);
  const btn = ([k, label, href], tab) =>
    `<button class="nav-btn ${act === k ? 'active' : ''} ${tab && k === 'write' ? 'write' : ''}" data-act="nav" data-href="${href}">${ICONS[k]}<span>${tab && k === 'write' ? 'Write' : label}</span></button>`;
  const syncLine = S.gh ? `<div class="sync-pill" data-sync-status>${esc(S.syncStatus || 'Synced ' + ago(S.lastSync))}</div>` : `<div class="sync-pill">This device only</div>`;
  return `<div class="shell">
    <nav class="side" aria-label="Main">
      <div class="brand"><span class="dot">D</span>Dawn</div>
      ${NAV.map(n => btn(n)).join('')}
      <div class="spacer"></div>
      ${syncLine}
      <button class="nav-btn" data-act="lock">${ICONS.lock}<span>Lock</span></button>
    </nav>
    <main>${inner}</main>
    <nav class="tabbar" aria-label="Main">${NAV.filter(n => !['import', 'settings'].includes(n[0])).map(n => btn(n, true)).join('')}</nav>
  </div>`;
}
function route() {
  if (!S.key) return;
  const h = (location.hash || '').replace(/^#\/?/, '') || 'home';
  const [name, id] = h.split('/');
  S.route = { name, id };
  revokeUrls();
  const view = VIEWS[name] || VIEWS.home;
  render(shell(name, view(id)));
  S.editorDirty = false;
  afterRender();
  scrollTo(0, 0);
}
function afterRender() {
  for (const el of $$('[data-w]')) el.style.width = el.dataset.w + '%';
  for (const el of $$('[data-h]')) el.style.height = el.dataset.h + '%';
  hydratePhotos();
  const ta = $('textarea.body-input');
  if (ta) { autosize(ta); }
}
function autosize(ta) { ta.style.height = 'auto'; ta.style.height = Math.max(ta.scrollHeight, window.innerHeight * 0.46) + 'px'; }
function go(href) { if (location.hash === href) route(); else location.hash = href; }

/* ---------- pieces ---------- */
function entryCard(e) {
  const preview = (e.body || '').replace(/\s+/g, ' ').slice(0, 220);
  return `<button class="entry" data-act="nav" data-href="#/entry/${e.id}">
    <div class="meta">${[esc(fmtShort(e.date)), e.source && e.source !== 'here' ? `<span class="src">${esc(SOURCES[e.source] || '')}</span>` : '', (e.photos || []).length ? plural(e.photos.length, 'photo') : ''].filter(Boolean).join(' · ')}</div>
    <h4>${esc(e.title || fmtDate(e.date))}</h4>
    ${preview ? `<p>${esc(preview)}</p>` : ''}
  </button>`;
}
function goalProgress(g) {
  const ms = g.milestones || [];
  if (!ms.length) return g.status === 'done' ? 100 : null;
  return Math.round(ms.filter(m => m.done).length / ms.length * 100);
}
function goalCard(g) {
  const pct = goalProgress(g);
  const linked = allEntries().filter(e => (e.tags || []).some(t => slug(t) === g.tag)).length;
  return `<button class="entry goal" data-act="nav" data-href="#/goal/${g.id}">
    <div class="meta">${[g.area ? esc(g.area) : '', g.since ? `set ${esc(fmtShort(g.since))}` : '', g.target ? `by ${esc(fmtShort(g.target))}` : '', plural(linked, 'entry')].filter(Boolean).join(' · ')}</div>
    <h4>${esc(g.title)}</h4>
    ${g.why ? `<p>${esc(g.why)}</p>` : ''}
    ${pct !== null ? `<div class="bar"><i data-w="${pct}"></i></div>` : ''}
  </button>`;
}
function calcStreak(entries) {
  const days = new Set(entries.map(e => e.date));
  const d = new Date();
  if (!days.has(localISO(d))) d.setDate(d.getDate() - 1);
  let n = 0;
  while (days.has(localISO(d))) { n++; d.setDate(d.getDate() - 1); }
  return n;
}
function sourceOptions(sel) {
  return Object.entries(SOURCES).map(([k, v]) => `<option value="${k}" ${k === sel ? 'selected' : ''}>${esc(v)}</option>`).join('');
}

/* ============================== views ============================== */
const VIEWS = {
  home() {
    const entries = allEntries();
    const goals = allGoals().filter(g => g.status === 'active' && goalCat(g) !== 'someday');
    const t = todayISO();
    const onThisDay = entries.filter(e => e.date.slice(5) === t.slice(5) && e.date < t);
    const hr = new Date().getHours();
    const greet = hr < 5 ? 'Good night' : hr < 12 ? 'Good morning' : hr < 17 ? 'Good afternoon' : 'Good evening';
    const today = entries.filter(e => e.date === t);
    return `<div class="row between"><h2 class="page">${greet}.</h2><button class="btn small phone-only" data-act="nav" data-href="#/settings" aria-label="Settings">${ICONS.settings}</button></div>
      <p class="page-sub">${esc(fmtDate(t))}</p>
      <div class="row"><button class="btn primary" data-act="nav" data-href="#/edit/new">${today.length ? 'Write another entry' : "Write today's entry"}</button></div>
      <h3 class="sec">At a glance</h3>
      <div class="stats">
        <div class="stat"><b>${entries.length}</b><span>${entries.length === 1 ? 'entry' : 'entries'}</span></div>
        <div class="stat"><b>${calcStreak(entries)}</b><span>day streak</span></div>
        <div class="stat"><b>${goals.length}</b><span>active ${goals.length === 1 ? 'goal' : 'goals'}</span></div>
      </div>
      ${onThisDay.length ? `<h3 class="sec">On this day</h3><div class="cards">${onThisDay.map(entryCard).join('')}</div>` : ''}
      ${goals.length ? `<h3 class="sec">Active goals</h3><div class="grid2">${goals.slice(0, 4).map(goalCard).join('')}</div>` : ''}
      <h3 class="sec">Recent</h3>
      ${entries.length ? `<div class="cards">${entries.slice(0, 4).map(entryCard).join('')}</div>`
        : `<div class="empty"><span class="serif">Nothing here yet.</span>Write your first entry, or bring in old ones from Import.</div>`}`;
  },

  entries() {
    const entries = allEntries();
    const tagCount = new Map();
    for (const e of entries) for (const t of e.tags || []) tagCount.set(t, (tagCount.get(t) || 0) + 1);
    const tags = [...tagCount.entries()].sort((a, b) => b[1] - a[1]).slice(0, 18);
    const srcs = [...new Set(entries.map(e => e.source).filter(Boolean))];
    const f = S.filter;
    return `<div class="row between"><h2 class="page">Journal</h2><button class="btn small" data-act="nav" data-href="#/import">Import</button></div>
      <p class="page-sub">${plural(entries.length, 'entry')}</p>
      <div class="searchbar"><input type="search" placeholder="Search everything you've written" value="${esc(f.q)}" data-input="search" autocomplete="off"></div>
      ${srcs.length > 1 ? `<div class="chips">${srcs.map(s => `<button class="chip ${f.src === s ? 'on' : ''}" data-act="filterSrc" data-v="${s}">${esc(SOURCES[s] || s)}</button>`).join('')}</div>` : ''}
      ${tags.length ? `<div class="chips">${tags.map(([t, n]) => `<button class="chip ${f.tag === t ? 'on' : ''}" data-act="filterTag" data-v="${esc(t)}">#${esc(t)} <small>${n}</small></button>`).join('')}</div>` : ''}
      <div id="list">${entryListHTML()}</div>`;
  },

  entry(id) {
    const e = S.items.get(id);
    if (!e || e.kind !== 'entry') return `<div class="empty"><span class="serif">Entry not found.</span><button class="btn small" data-act="nav" data-href="#/entries">Back to journal</button></div>`;
    const goals = allGoals().filter(g => (e.tags || []).some(t => slug(t) === g.tag));
    return `<article class="reader">
      <div class="reader-head">
        <button class="btn small" data-act="back">← Back</button>
        <div class="row"><button class="btn small" data-act="nav" data-href="#/edit/${e.id}">Edit</button><button class="btn small danger" data-act="deleteEntry" data-id="${e.id}">Delete</button></div>
      </div>
      <div class="reader-date">${esc(fmtDate(e.date))}${e.source ? ` · ${esc(SOURCES[e.source] || '')}` : ''}</div>
      <h2>${esc(e.title || 'Untitled')}</h2>
      ${(e.tags || []).length ? `<div class="chips">${e.tags.map(t => `<button class="chip" data-act="tagJump" data-v="${esc(t)}">#${esc(t)}</button>`).join('')}</div>` : ''}
      ${(e.photos || []).length ? `<div class="photos">${e.photos.map(p => `<figure><img data-photo="${p}" alt="Journal photo" data-act="zoom"></figure>`).join('')}</div>` : ''}
      <div class="body">${esc(e.body || '')}</div>
      ${goals.length ? `<h3 class="sec">Linked goals</h3><div class="cards">${goals.map(goalCard).join('')}</div>` : ''}
    </article>`;
  },

  edit(id) {
    const isNew = id === 'new' || !S.items.get(id);
    const e = isNew ? { id: newId(), kind: 'entry', date: todayISO(), title: '', body: '', tags: S.prefillTag ? [S.prefillTag] : [], source: 'here', photos: [] }
      : structuredClone(S.items.get(id));
    S.prefillTag = '';
    S.edit = { entry: e, isNew, photos: [...(e.photos || [])], added: [] };
    const goalTags = allGoals().filter(g => g.status === 'active' && g.tag);
    return `<form class="editor" data-form="entry">
      <div class="row between"><button type="button" class="btn small" data-act="back">Cancel</button><button class="btn primary small" type="submit">Save</button></div>
      <input class="title-input" type="text" name="title" placeholder="Title (optional)" value="${esc(e.title)}" maxlength="200">
      <div class="opts">
        <label class="field">Date<input type="date" name="date" value="${esc(e.date)}" required></label>
        <label class="field">Source<select name="source">${sourceOptions(e.source)}</select></label>
        <label class="field">Tags<input type="text" name="tags" value="${esc((e.tags || []).join(', '))}" placeholder="comma, separated" autocapitalize="off"></label>
      </div>
      ${goalTags.length ? `<div class="chips"><span class="note">Goals:</span>${goalTags.map(g => `<button type="button" class="chip ${(e.tags || []).some(t => slug(t) === g.tag) ? 'on' : ''}" data-act="toggleTag" data-v="${esc(g.tag)}">${esc(g.title)}</button>`).join('')}</div>` : ''}
      <hr>
      <textarea class="body-input" name="body" placeholder="Write freely…">${esc(e.body)}</textarea>
      <div class="photos" id="ed-photos">${photoEditHTML()}</div>
      <div class="row"><label class="btn small">Add photos<input class="vh" type="file" accept="image/*" multiple data-change="addPhotos"></label><span class="note">Photos are encrypted too.</span></div>
    </form>`;
  },

  goals() {
    const tab = CAT_LABEL[S.goalTab] ? S.goalTab : 'pursuits';
    const all = allGoals();
    const goals = all.filter(g => goalCat(g) === tab);
    const tabs = `<div class="seg">${GOAL_CATS.map(([k, l]) => `<button class="${k === tab ? 'on' : ''}" data-act="goalTab" data-v="${k}">${l} <small>${all.filter(g => goalCat(g) === k && g.status !== 'irrelevant').length}</small></button>`).join('')}</div>`;
    const irr = goals.filter(g => g.status === 'irrelevant');
    const irrDrop = inner => irr.length ? `<details class="irrelevant-drop"><summary>Irrelevant <small>${irr.length}</small></summary>${inner}</details>` : '';
    const blurb = GOAL_CATS.find(c => c[0] === tab)[2];
    if (tab === 'someday') {
      const open = goals.filter(g => g.status !== 'done' && g.status !== 'irrelevant'), done = goals.filter(g => g.status === 'done');
      const row = g => `<div class="someday-row ${g.status === 'done' ? 'done' : ''}"><input type="checkbox" data-change="toggleSomeday" data-id="${g.id}" ${g.status === 'done' ? 'checked' : ''} aria-label="Done"><button class="linkrow" data-act="nav" data-href="#/goal/${g.id}">${esc(g.title)}${g.since ? `<small>${esc(fmtShort(g.since))}</small>` : ''}</button></div>`;
      return `<h2 class="page">Goals</h2>${tabs}<p class="page-sub">${blurb}</p>
        <form class="row someday-add" data-form="somedayAdd"><input type="text" name="t" placeholder="Something you want to do…" required maxlength="160" class="grow"><button class="btn primary small" type="submit">Add</button></form>
        ${goals.length ? `<div class="card someday">${open.map(row).join('')}${done.length ? `<h3 class="sec">Done</h3>${done.map(row).join('')}` : ''}</div>${irrDrop(`<div class="card someday">${irr.map(row).join('')}</div>`)}`
          : `<div class="empty"><span class="serif">Nothing here yet.</span>Learn to mix, go on a trek, start a vinyl collection…</div>`}`;
    }
    const sec = (st, label) => {
      const g = goals.filter(x => x.status === st);
      return g.length ? `<h3 class="sec">${label}</h3><div class="grid2">${g.map(goalCard).join('')}</div>` : '';
    };
    return `<div class="row between"><h2 class="page">Goals</h2><button class="btn primary small" data-act="nav" data-href="#/goaledit/new">New goal</button></div>
      ${tabs}<p class="page-sub">${blurb} Tag an entry with a goal to link your writing to it.</p>
      ${goals.length ? sec('active', 'Active') + sec('paused', 'Paused') + sec('done', 'Done') + irrDrop(`<div class="grid2">${irr.map(goalCard).join('')}</div>`)
        : `<div class="empty"><span class="serif">No goals here yet.</span>Add one — big or small. Your entries will gather under it as you write.</div>`}`;
  },

  goal(id) {
    const g = S.items.get(id);
    if (!g || g.kind !== 'goal') return `<div class="empty"><span class="serif">Goal not found.</span></div>`;
    const pct = goalProgress(g);
    const linked = allEntries().filter(e => (e.tags || []).some(t => slug(t) === g.tag));
    return `<article class="reader goal">
      <div class="reader-head">
        <button class="btn small" data-act="goalBack" data-v="${goalCat(g)}">← Goals</button>
        <div class="row"><button class="btn small" data-act="nav" data-href="#/goaledit/${g.id}">Edit</button><button class="btn small danger" data-act="deleteGoal" data-id="${g.id}">Delete</button></div>
      </div>
      <div class="reader-date"><span class="status ${esc(g.status)}">${esc(g.status)}</span> · ${esc(CAT_LABEL[goalCat(g)])}${g.area ? ` · ${esc(g.area)}` : ''}${g.target ? ` · by ${esc(fmtDate(g.target))}` : ''}</div>
      ${g.since ? `<p class="note">Set on ${esc(fmtDate(g.since))}${g.fromTitle || g.fromDate ? ` — from your entry “${esc(g.fromTitle || fmtShort(g.fromDate))}”` : ''}</p>` : ''}
      <h2>${esc(g.title)}</h2>
      ${g.why ? `<div class="body">${esc(g.why)}</div>` : ''}
      ${pct !== null ? `<div class="bar"><i data-w="${pct}"></i></div><p class="note">${pct}% of milestones done</p>` : ''}
      ${(g.milestones || []).length ? `<h3 class="sec">Milestones</h3><div class="card">${g.milestones.map((m, i) => `<label class="ms ${m.done ? 'done' : ''}"><input type="checkbox" data-change="toggleMs" data-id="${g.id}" data-i="${i}" ${m.done ? 'checked' : ''}><span>${esc(m.t)}</span></label>`).join('')}</div>` : ''}
      <h3 class="sec">Entries · #${esc(g.tag)}</h3>
      <div class="row"><button class="btn small" data-act="writeFor" data-v="${esc(g.tag)}">Write about this goal</button></div>
      <div class="cards">${linked.length ? linked.map(entryCard).join('') : '<p class="note">No entries tagged with this goal yet.</p>'}</div>
    </article>`;
  },

  goaledit(id) {
    const isNew = id === 'new' || !S.items.get(id);
    const g = isNew ? { id: newId(), kind: 'goal', cat: CAT_LABEL[S.goalTab] ? S.goalTab : 'pursuits', title: '', area: '', why: '', since: todayISO(), target: '', status: 'active', tag: '', milestones: [] } : S.items.get(id);
    const gc = goalCat(g);
    S.edit = { goal: structuredClone(g), isNew };
    return `<form class="editor goal-editor stack" data-form="goal">
      <div class="row between"><button type="button" class="btn small" data-act="back">Cancel</button><button class="btn primary small" type="submit">Save</button></div>
      <input class="title-input" type="text" name="title" placeholder="What do you want?" value="${esc(g.title)}" required maxlength="160">
      <div class="opts">
        <label class="field">Type<select name="cat">${GOAL_CATS.map(([k, l]) => `<option value="${k}" ${k === gc ? 'selected' : ''}>${l}</option>`).join('')}</select></label>
        <label class="field">Area<input type="text" name="area" list="areas" value="${esc(g.area)}"><datalist id="areas">${AREAS.map(a => `<option value="${esc(a)}">`).join('')}</datalist></label>
        <label class="field">Set on<input type="date" name="since" value="${esc(g.since || '')}"></label>
        <label class="field">Target date<input type="date" name="target" value="${esc(g.target)}"></label>
        <label class="field">Status<select name="status">${GOAL_STATUSES.map(s => `<option ${s === g.status ? 'selected' : ''}>${s}</option>`).join('')}</select></label>
      </div>
      <label class="field">Why it matters<textarea name="why" rows="4">${esc(g.why)}</textarea></label>
      <label class="field">Milestones — one per line<textarea name="milestones" rows="5" placeholder="Draft personal statement&#10;Get feedback from Ms. Archana">${esc((g.milestones || []).map(m => m.t).join('\n'))}</textarea></label>
      <label class="field">Tag that links entries to this goal<input type="text" name="tag" value="${esc(g.tag)}" placeholder="made from the title if left empty" autocapitalize="off"></label>
    </form>`;
  },

  import() {
    const d = S.importDraft;
    return `<h2 class="page">Import</h2>
      <p class="page-sub">Bring in entries from other journal apps, notes, files — or from Claude.</p>
      <div class="card stack">
        <div class="opts row">
          <label class="field grow">Mark imported entries as<select id="imp-src">${sourceOptions('app')}</select></label>
          <label class="field grow">Add a tag (optional)<input type="text" id="imp-tag" placeholder="e.g. old-journal" autocapitalize="off"></label>
        </div>
        <label class="btn">Choose files (.txt, .md, .json)<input class="vh" type="file" multiple accept=".txt,.md,.markdown,.json,text/plain,text/markdown,application/json" data-change="importFiles"></label>
        <label class="field">…or paste text<textarea id="imp-paste" rows="7" placeholder="Start each entry with a date on its own line, like:&#10;&#10;2025-03-14&#10;Today I…&#10;&#10;14 March 2025 — Title&#10;…"></textarea></label>
        <div class="row"><button class="btn" data-act="parsePaste">Preview pasted text</button></div>
        <p class="err" id="imp-err"></p>
      </div>
      <div id="imp-preview">${d ? importPreviewHTML(d) : ''}</div>
      <h3 class="sec">What works</h3>
      <div class="card stack">
        <p class="note"><b>Day One:</b> export as JSON and choose the .json file inside the zip.</p>
        <p class="note"><b>Notes, Google Docs, Word:</b> save or copy as plain text. Put a date line above each entry; dates like 2025-03-14, 14 March 2025, March 14, 2025 or 14/03/2025 (day first) are recognised.</p>
        <p class="note"><b>Physical journals:</b> photograph the pages and send them to Claude in chat. Claude can transcribe the handwriting into a .json file you import here. Or attach the photos to an entry directly.</p>
        <p class="note"><b>From Claude:</b> ask Claude for a Dawn import file. The format is a JSON list of {"date", "title", "text", "tags", "source"} — goals can be included with "kind": "goal".</p>
        <p class="note">Entries you've already imported are skipped automatically.</p>
      </div>`;
  },

  reports() {
    const side = S.reportTab === 'pursuits' ? 'pursuits' : 'inner';
    const all = [...S.items.values()].filter(i => i.kind === 'report' && reportSide(i) !== 'proof');
    const reps = all.filter(r => reportSide(r) === side).sort((a, b) => (b.madeOn || '').localeCompare(a.madeOn || ''));
    return `<h2 class="page">Reports</h2>
      <div class="seg">${SIDES.map(([k, l]) => `<button class="${k === side ? 'on' : ''}" data-act="reportTab" data-v="${k}">${l} <small>${all.filter(r => reportSide(r) === k).length}</small></button>`).join('')}</div>
      <p class="page-sub">${side === 'pursuits' ? 'How your work, studies and projects are going.' : 'Patterns in how you feel, read back to you.'}</p>
      ${reps.length ? `<div class="cards">${reps.map(reportCard).join('')}</div>`
        : `<div class="empty"><span class="serif">No reports here yet.</span>Ask Claude for one, then add the file in Import.</div>`}`;
  },

  proof() {
    const reps = [...S.items.values()].filter(i => i.kind === 'report' && reportSide(i) === 'proof').sort((a, b) => (b.madeOn || '').localeCompare(a.madeOn || ''));
    if (!reps.length) return `<h2 class="page">Proof</h2><p class="page-sub">What you've built, what you're good at, and the entries that prove it.</p>
      <div class="empty"><span class="serif">Nothing here yet.</span>Ask Claude for your Proof file, then add it in Import.</div>`;
    const r = reps[0];
    return `<article class="report">
      <div class="reader-date">Updated ${esc(fmtDate(r.madeOn))}</div>
      <h2 class="report-title">${esc(r.title || 'Proof')}</h2>
      ${r.subtitle ? `<p class="page-sub">${esc(r.subtitle)}</p>` : ''}
      ${(r.blocks || []).map(reportBlock).join('')}
      ${reps.length > 1 ? `<h3 class="sec">Earlier versions</h3><div class="cards">${reps.slice(1).map(reportCard).join('')}</div>` : ''}
    </article>`;
  },

  report(id) {
    const r = S.items.get(id);
    if (!r || r.kind !== 'report') return `<div class="empty"><span class="serif">Report not found.</span></div>`;
    return `<article class="report">
      <div class="reader-head"><button class="btn small" data-act="nav" data-href="${reportSide(r) === 'proof' ? '#/proof' : '#/reports'}">← ${reportSide(r) === 'proof' ? 'Proof' : 'Reports'}</button>
        <button class="btn small danger" data-act="deleteReport" data-id="${r.id}">Delete</button></div>
      <div class="reader-date">${r.periodFrom ? `${esc(fmtDate(r.periodFrom))} – ${esc(fmtDate(r.periodTo))}` : esc(fmtDate(r.madeOn))}</div>
      <h2 class="report-title">${esc(r.title)}</h2>
      ${r.subtitle ? `<p class="page-sub">${esc(r.subtitle)}</p>` : ''}
      ${(r.blocks || []).map(reportBlock).join('')}
    </article>`;
  },

  settings() {
    const pks = (S.meta.passkeys || []).length;
    return `<h2 class="page">Settings</h2>
      <p class="page-sub">Dawn ${VERSION} · everything is encrypted on your device</p>

      <h3 class="sec">Security</h3>
      <div class="card stack">
        <div class="row between"><div><b>Face ID / Touch ID</b><p class="note">${pks ? 'On — your passphrase also still works.' : 'Off'}</p></div>
          ${pks ? '<button class="btn small" data-act="removeFace">Turn off</button>' : '<button class="btn small" data-act="showEnroll">Turn on</button>'}</div>
        <form data-form="enroll" class="stack hidden" id="enroll-form">
          <label class="field">Confirm your passphrase<input type="password" name="pass" autocomplete="current-password" required></label>
          <p class="err"></p>
          <div class="row"><button class="btn primary small" type="submit">${ICONS.face} Set up Face ID</button></div>
        </form>
        <hr>
        <div class="row between"><b>Lock automatically after</b>
          <select data-change="autolock" class="grow" aria-label="Auto-lock">
            ${[[1, '1 minute'], [5, '5 minutes'], [15, '15 minutes'], [60, '1 hour']].map(([v, l]) => `<option value="${v}" ${S.autoLockMin === v ? 'selected' : ''}>${l} idle</option>`).join('')}
          </select></div>
        <p class="note">It also locks whenever the app has been in the background for over a minute.</p>
        <hr>
        <details><summary>Change passphrase</summary>
          <form data-form="changePass" class="stack">
            <label class="field">Current passphrase<input type="password" name="cur" autocomplete="current-password" required></label>
            <label class="field">New passphrase<input type="password" name="pass" autocomplete="new-password" minlength="10" required></label>
            <label class="field">New passphrase again<input type="password" name="confirm" autocomplete="new-password" required></label>
            <p class="err"></p>
            <div class="row"><button class="btn small primary" type="submit">Change passphrase</button></div>
          </form>
        </details>
        <div class="row"><button class="btn small" data-act="lock">${ICONS.lock} Lock now</button></div>
      </div>

      <h3 class="sec">Sync between your devices</h3>
      <div class="card stack">${S.gh ? syncConnectedHTML() : syncSetupHTML()}</div>

      <h3 class="sec">Backups</h3>
      <div class="card stack">
        <p class="note">A backup file is fully encrypted. Keep one somewhere safe (iCloud Drive, a USB stick) every so often.</p>
        <div class="row">
          <button class="btn small" data-act="exportBackup">Export encrypted backup</button>
          <label class="btn small">Merge in a backup<input class="vh" type="file" accept=".json,application/json" data-change="mergeBackup"></label>
        </div>
      </div>

      <h3 class="sec">Readable copy</h3>
      <div class="card stack">
        <p class="note">Every entry, goal and report as plain, readable text (photos are counted, not included). <b>It is not encrypted</b>, so delete it once you've used it.</p>
        <div class="row"><button class="btn small" data-act="exportReadable">Export readable copy</button></div>
      </div>

      <h3 class="sec">Install on your devices</h3>
      <div class="card stack">
        <p class="note"><b>iPhone / iPad:</b> open this page in Safari → Share → Add to Home Screen.</p>
        <p class="note"><b>Mac:</b> in Safari → File → Add to Dock.</p>
        <p class="note">Each installed copy keeps its own encrypted data and syncs through GitHub.</p>
      </div>

      <h3 class="sec">This device</h3>
      <div class="card stack">
        <p class="note">Removes the journal from this device only. Your synced copy and backups are untouched.</p>
        <div class="row"><button class="btn small danger" data-act="eraseDevice">Erase from this device</button></div>
      </div>`;
  },
};

/* ---------- report blocks ---------- */
function findEntryId(date, title) {
  const es = allEntries().filter(e => e.date === date);
  const hit = es.find(e => title && (e.title || '') === title) || es.find(e => title && (e.body || '').startsWith(title)) || (es.length === 1 ? es[0] : null);
  return hit?.id || null;
}
function evidenceHTML(ev) {
  if (!ev?.length) return '';
  return `<div class="chips evidence">${ev.map(x => {
    const id = findEntryId(x.date, x.title);
    const label = `${fmtShort(x.date)}${x.title ? ' · ' + x.title : ''}`;
    return id ? `<button class="chip" data-act="nav" data-href="#/entry/${id}">${esc(label)}</button>` : `<span class="chip">${esc(label)}</span>`;
  }).join('')}</div>`;
}
const pct = (v, max) => Math.max(2, Math.round((v / (max || 1)) * 100));
function reportBlock(b) {
  const head = b.title ? `<h3 class="sec">${esc(b.title)}</h3>` : '';
  const sub = b.note ? `<p class="note rb-note">${esc(b.note)}</p>` : '';
  switch (b.type) {
    case 'summary':
      return `${head}<div class="rb-summary">${(b.text || '').split('\n\n').map(p => `<p>${esc(p)}</p>`).join('')}</div>`;
    case 'stats':
      return `${head}<div class="stats">${(b.items || []).map(i => `<div class="stat"><b>${esc(i.value)}</b><span>${esc(i.label)}</span></div>`).join('')}</div>${sub}`;
    case 'bars': {
      const max = b.max || Math.max(...(b.items || []).map(i => i.value), 1);
      return `${head}${sub}<div class="card rb-bars">${(b.items || []).map(i => `<div class="rb-bar">
        <div class="rb-bar-top"><span>${esc(i.label)}</span><b>${esc(i.display ?? i.value)}</b></div>
        <div class="bar ${i.tone ? 'tone-' + esc(i.tone) : ''}"><i data-w="${pct(i.value, max)}"></i></div>
        ${i.text ? `<p class="note">${esc(i.text)}</p>` : ''}</div>`).join('')}</div>`;
    }
    case 'columns': {
      const max = Math.max(...(b.items || []).map(i => i.value), 1);
      return `${head}${sub}<div class="card rb-cols">${(b.items || []).map(i => `<div class="rb-col" title="${esc(i.label)}: ${esc(i.value)}">
        <span class="rb-col-v">${i.value || ''}</span><div class="rb-col-track"><i data-h="${i.value ? pct(i.value, max) : 0}" class="${i.highlight ? 'hl' : ''}"></i></div><span class="rb-col-l">${esc(i.label)}</span></div>`).join('')}</div>`;
    }
    case 'line': {
      const pts = b.points || [];
      if (!pts.length) return '';
      const W = 640, H = 200, pl = 34, pr = 24, pt = 14, pb = 26;
      const lo = b.min ?? 1, hi = b.max ?? 5;
      const x = i => pl + (pts.length === 1 ? 0 : i * (W - pl - pr) / (pts.length - 1));
      const y = v => pt + (hi - v) * (H - pt - pb) / (hi - lo);
      const path = pts.map((p, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(p.value).toFixed(1)}`).join(' ');
      const grid = [hi, (hi + lo) / 2, lo].map(v => `<line x1="${pl}" x2="${W - pr}" y1="${y(v)}" y2="${y(v)}" class="rb-grid"/>`).join('');
      const labels = (b.axis || []).map(a => `<text x="4" y="${y(a.value) + 4}" class="rb-axis">${esc(a.label)}</text>`).join('');
      const ticks = pts.map((p, i) => (i === 0 || i === pts.length - 1 || p.mark) ? `<text x="${x(i)}" y="${H - 6}" text-anchor="middle" class="rb-axis">${esc(fmtShortDM(p.date))}</text>` : '').join('');
      const dots = pts.map((p, i) => `<circle cx="${x(i).toFixed(1)}" cy="${y(p.value).toFixed(1)}" r="4.5" class="rb-dot ${p.tone ? 'tone-' + esc(p.tone) : ''}"><title>${esc(fmtShort(p.date) + ' — ' + (p.label || ''))}</title></circle>`).join('');
      return `${head}${sub}<div class="card rb-line"><svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(b.title || 'Chart')}">${grid}${labels}<path d="${path}" class="rb-path"/>${dots}${ticks}</svg>
        ${b.legend ? `<div class="chips rb-legend">${b.legend.map(l => `<span class="chip"><i class="rb-key tone-${esc(l.tone)}"></i>${esc(l.label)}</span>`).join('')}</div>` : ''}</div>`;
    }
    case 'insights':
      return `${head}${sub}<div class="cards">${(b.items || []).map((i, n) => `<div class="card rb-insight">
        <div class="rb-num">${n + 1}</div><div class="grow"><h4>${esc(i.title)}</h4>
        ${(i.text || '').split('\n\n').map(p => `<p>${esc(p)}</p>`).join('')}${evidenceHTML(i.evidence)}</div></div>`).join('')}</div>`;
    case 'quote':
      return `<figure class="rb-quote"><blockquote>${esc(b.text)}</blockquote>${b.cite ? `<figcaption>— you, ${esc(b.cite)}</figcaption>` : ''}</figure>`;
    case 'goals':
      return `${head}${sub}<div class="card">${(b.items || []).map(g => `<div class="rb-goal"><div class="row between"><b>${esc(g.title)}</b><span class="status ${esc(g.status || '')}">${esc(g.label || g.status || '')}</span></div>${g.text ? `<p class="note">${esc(g.text)}</p>` : ''}</div>`).join('')}</div>`;
    case 'list':
      return `${head}${sub}<ul class="card rb-list ${b.style ? 'rb-' + esc(b.style) : ''}">${(b.items || []).map(t => `<li>${esc(t)}</li>`).join('')}</ul>`;
    case 'questions':
      return `${head}${sub}<ol class="card rb-q">${(b.items || []).map(t => `<li>${esc(t)}</li>`).join('')}</ol>`;
    case 'care':
      return `<div class="card rb-care">${b.title ? `<h4>${esc(b.title)}</h4>` : ''}${(b.text || '').split('\n\n').map(p => `<p>${esc(p)}</p>`).join('')}</div>`;
    default:
      return '';
  }
}
const fmtShortDM = iso => isoToDate(iso).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });

function reportCard(r) {
  return `<button class="entry" data-act="nav" data-href="#/report/${r.id}">
    <div class="meta">${esc(fmtShort(r.madeOn))}${r.periodFrom ? ` · covers ${esc(fmtShort(r.periodFrom))} – ${esc(fmtShort(r.periodTo))}` : ''}</div>
    <h4>${esc(r.title)}</h4>${r.subtitle ? `<p>${esc(r.subtitle)}</p>` : ''}</button>`;
}
function entryListHTML() {
  const f = S.filter;
  const q = f.q.trim().toLowerCase();
  let list = allEntries();
  if (f.src) list = list.filter(e => e.source === f.src);
  if (f.tag) list = list.filter(e => (e.tags || []).includes(f.tag));
  if (q) {
    const words = q.split(/\s+/);
    list = list.filter(e => {
      const hay = `${e.title} ${e.body} ${(e.tags || []).join(' ')} ${fmtDate(e.date)}`.toLowerCase();
      return words.every(w => hay.includes(w));
    });
  }
  if (!list.length) return allEntries().length
    ? `<div class="empty"><span class="serif">No matches.</span></div>`
    : `<div class="empty"><span class="serif">Your journal is empty.</span>Write something, or bring in old entries.<div class="row"><button class="btn small" data-act="nav" data-href="#/edit/new">Write</button><button class="btn small" data-act="nav" data-href="#/import">Import</button></div></div>`;
  let html = '';
  let month = '';
  for (const e of list.slice(0, 400)) {
    const m = e.date.slice(0, 7);
    if (m !== month) { month = m; html += `<div class="month">${esc(fmtMonth(m))}</div>`; }
    html += entryCard(e) + '<div class="gap"></div>';
  }
  if (list.length > 400) html += `<p class="note">Showing the newest 400 of ${list.length}. Search to narrow down.</p>`;
  return html;
}
function photoEditHTML() {
  return (S.edit?.photos || []).map(p =>
    `<figure><img data-photo="${p}" alt="Photo"><button type="button" class="x" data-act="removePhoto" data-v="${p}" aria-label="Remove photo">×</button></figure>`).join('');
}
function importPreviewHTML(d) {
  const goals = d.rows.filter(r => r.kind === 'goal').length;
  const reports = d.rows.filter(r => r.kind === 'report').length;
  const entries = d.rows.length - goals - reports;
  const undated = d.rows.filter(r => r.undated).length;
  return `<h3 class="sec">Preview</h3>
    <div class="card stack">
      <p>${[entries ? `<b>${plural(entries, 'entry')}</b>` : '', goals ? `<b>${plural(goals, 'goal')}</b>` : '', reports ? `<b>${plural(reports, 'report')}</b>` : ''].filter(Boolean).join(' and ') || 'Nothing new'} ready to add.${d.dupes ? ` ${plural(d.dupes, 'duplicate')} skipped.` : ''}</p>
      ${undated ? `<p class="note">${undated} had no date I could read, so they're set to today — you can change each one after importing.</p>` : ''}
      <div class="import-list">${d.rows.slice(0, 200).map(r => r.kind === 'goal' || r.kind === 'report'
        ? `<div><small>${r.kind === 'goal' ? 'Goal' : 'Report'}</small><br>${esc(r.title)}</div>`
        : `<div><small>${esc(fmtShort(r.date))}${r.undated ? ' (no date found)' : ''}</small><br>${esc(r.title || (r.body || '').slice(0, 90))}</div>`).join('')}
        ${d.rows.length > 200 ? `<div><small>…and ${d.rows.length - 200} more</small></div>` : ''}</div>
      <div class="row"><button class="btn primary" data-act="commitImport" ${d.rows.length ? '' : 'disabled'}>Add ${plural(d.rows.length, 'item')}</button><button class="btn" data-act="cancelImport">Cancel</button></div>
    </div>`;
}
function syncSetupHTML() {
  return `<p class="note">Sync uses a <b>private GitHub repository</b> as an encrypted mailbox between your iPhone, iPad and Mac. Only scrambled data is uploaded — GitHub can't read it.</p>
    <details><summary>How to set it up (5 minutes, once)</summary>
      <ol class="note">
        <li>On github.com, create a new repository called <b>journal-vault</b>. Set it to <b>Private</b> and tick “Add a README”.</li>
        <li>Go to Settings → Developer settings → Personal access tokens → <b>Fine-grained tokens</b> → Generate new token.</li>
        <li>Repository access: <b>Only select repositories</b> → journal-vault. Permissions: <b>Contents → Read and write</b>. Choose a long expiry.</li>
        <li>Copy the token and paste it below. It's stored encrypted inside your journal.</li>
      </ol>
    </details>
    <form data-form="connect" class="stack">
      <label class="field">Repository<input type="text" name="repo" placeholder="username/journal-vault" autocapitalize="off" autocorrect="off" spellcheck="false" required></label>
      <label class="field">Access token<input type="password" name="token" autocomplete="off" placeholder="github_pat_…" required></label>
      <p class="err"></p>
      <div class="row"><button class="btn primary small" type="submit">Connect and sync</button></div>
    </form>`;
}
function syncConnectedHTML() {
  return `<div class="row between"><div><b>${esc(S.gh.owner)}/${esc(S.gh.repo)}</b><p class="note" data-sync-status>${esc(S.syncStatus || 'Synced ' + ago(S.lastSync))}</p></div>
      <button class="btn small" data-act="syncNow">Sync now</button></div>
    ${S.syncError && /problem/i.test(S.syncStatus) ? `<p class="err">${esc(S.syncError)}</p>` : ''}
    <p class="note">On your other devices: install Dawn, choose “Open my synced journal”, and enter this repository and token.</p>
    <div class="row"><button class="btn small" data-act="disconnect">Stop syncing on this device</button></div>`;
}

/* ============================== actions ============================== */
const ACT = {
  goCreate: renderCreate,
  goConnect: renderConnectLocked,
  goRestore: renderRestoreLocked,
  toWelcome: renderLocked,
  nav: el => {
    if (S.editorDirty && !confirm('Leave without saving?')) return;
    S.editorDirty = false;
    go(el.dataset.href);
  },
  back: () => {
    if (S.editorDirty && !confirm('Leave without saving?')) return;
    S.editorDirty = false;
    const r = S.route || {};
    if (r.name === 'edit' && r.id && r.id !== 'new' && S.items.get(r.id)) go('#/entry/' + r.id);
    else if (r.name === 'goaledit' && r.id && r.id !== 'new' && S.items.get(r.id)) go('#/goal/' + r.id);
    else if (r.name === 'goal' || r.name === 'goaledit') go('#/goals');
    else go('#/entries');
  },
  lock: () => {
    if (S.editorDirty && !confirm('Lock without saving?')) return;
    lock();
  },
  usePassphrase: () => renderLockedPass(true),
  backToUnlock: () => renderLocked(),
  async unlockFace(el) {
    busy(el, true, 'Unlocking…');
    try {
      const raw = await rawKeyFromPasskey();
      await startSession(raw);
      raw.fill(0);
    } catch (e) {
      busy(el, false);
      setErr(el.parentElement, e.name === 'NotAllowedError' ? 'Unlock was cancelled. Tap Unlock to try again, or use your passphrase.' : "That didn't work on this device. Use your passphrase.");
    }
  },
  async enrollNow(el) {
    busy(el, true, 'Waiting…');
    try {
      await enrollPasskey(S.tmpRaw);
      toast('Face ID is on');
      ACT.skipFace();
    } catch (e) {
      busy(el, false);
      setErr(el.parentElement, enrollError(e));
    }
  },
  skipFace() {
    if (S.tmpRaw) { S.tmpRaw.fill(0); S.tmpRaw = null; }
    location.hash = '#/home';
    route();
  },
  showEnroll() { $('#enroll-form')?.classList.remove('hidden'); $('#enroll-form input')?.focus(); },
  async removeFace() {
    if (!confirm('Turn off Face ID unlock on all your devices? Your passphrase will be the only way in.')) return;
    S.meta.passkeys = [];
    await saveMeta();
    toast('Face ID turned off');
    route();
  },
  filterSrc(el) { S.filter.src = S.filter.src === el.dataset.v ? '' : el.dataset.v; route(); },
  filterTag(el) { S.filter.tag = S.filter.tag === el.dataset.v ? '' : el.dataset.v; route(); },
  tagJump(el) { S.filter = { q: '', src: '', tag: el.dataset.v }; go('#/entries'); },
  async deleteEntry(el) {
    if (!confirm("Delete this entry? This can't be undone.")) return;
    await removeItem(el.dataset.id);
    toast('Entry deleted');
    go('#/entries');
  },
  goalTab(el) { S.goalTab = el.dataset.v; route(); },
  goalBack(el) { S.goalTab = el.dataset.v; go('#/goals'); },
  reportTab(el) { S.reportTab = el.dataset.v; route(); },
  async deleteReport(el) {
    if (!confirm('Delete this report?')) return;
    await removeItem(el.dataset.id);
    go('#/reports');
  },
  async deleteGoal(el) {
    if (!confirm('Delete this goal? Entries tagged with it are kept.')) return;
    const g = S.items.get(el.dataset.id);
    if (g) S.goalTab = goalCat(g);
    await removeItem(el.dataset.id);
    toast('Goal deleted');
    go('#/goals');
  },
  toggleTag(el) {
    const input = $('input[name=tags]');
    const tags = parseTags(input.value);
    const t = el.dataset.v;
    const i = tags.findIndex(x => slug(x) === t);
    if (i >= 0) tags.splice(i, 1); else tags.push(t);
    input.value = tags.join(', ');
    el.classList.toggle('on', i < 0);
    S.editorDirty = true;
  },
  removePhoto(el) {
    S.edit.photos = S.edit.photos.filter(p => p !== el.dataset.v);
    el.closest('figure').remove();
    S.editorDirty = true;
  },
  writeFor(el) { S.prefillTag = el.dataset.v; go('#/edit/new'); },
  zoom(el) {
    if (!el.src) return;
    const o = Object.assign(document.createElement('div'), { className: 'overlay' });
    o.innerHTML = `<img alt="Photo" src="${el.src}">`;
    o.addEventListener('click', () => o.remove());
    document.body.appendChild(o);
  },
  async parsePaste() {
    const text = $('#imp-paste').value;
    if (!text.trim()) return;
    await previewImport(parseTextImport(text, null, ''));
  },
  async commitImport(el) {
    const d = S.importDraft;
    if (!d) return;
    busy(el, true, 'Encrypting…');
    const items = d.rows.map(r => {
      const it = { ...r, id: newId() };
      delete it.undated;
      return it;
    });
    for (let i = 0; i < items.length; i += 200) await saveItems(items.slice(i, i + 200));
    // Tag each goal's source entry so it shows up under the goal
    const linked = new Map();
    for (const g of items.filter(i => i.kind === 'goal' && i.fromDate && i.tag)) {
      for (const e of allEntries()) {
        if (e.date !== g.fromDate || (g.fromTitle && (e.title || '') !== g.fromTitle && !(e.body || '').startsWith(g.fromTitle))) continue;
        const ent = linked.get(e.id) || e;
        if (!(ent.tags || []).some(t => slug(t) === g.tag)) ent.tags = [...(ent.tags || []), g.tag];
        linked.set(e.id, ent);
      }
    }
    if (linked.size) await saveItems([...linked.values()]);
    S.importDraft = null;
    toast(`Added ${plural(items.length, 'item')}${linked.size ? ` · linked ${plural(linked.size, 'entry')} to goals` : ''}`);
    const rep = items.find(i => i.kind === 'report');
    if (rep && rep.side === 'proof') { go('#/proof'); return; }
    if (rep) S.reportTab = rep.side;
    go(rep ? '#/report/' + rep.id : items.every(i => i.kind === 'goal') ? '#/goals' : '#/entries');
  },
  cancelImport() { S.importDraft = null; $('#imp-preview').innerHTML = ''; },
  exportBackup: () => exportBackup().catch(e => toast(e.message)),
  exportReadable: () => exportReadable().catch(e => toast(e.message)),
  async syncNow() { await sync({ manual: true }); if (S.route?.name === 'settings') route(); },
  async disconnect() {
    if (!confirm('Stop syncing on this device? Your data stays here and in GitHub.')) return;
    S.gh = null;
    await kv.del('ghBox');
    await kv.set('remoteShas', {});
    toast('Sync turned off on this device');
    route();
  },
  async eraseDevice() {
    const typed = prompt('This removes the journal from this device. Type ERASE to confirm.');
    if (typed !== 'ERASE') return;
    lock();
    DB.db.close();
    await new Promise(r => { const q = indexedDB.deleteDatabase('vellum'); q.onsuccess = q.onerror = q.onblocked = r; });
    location.hash = '';
    location.reload();
  },
};
function enrollError(e) {
  if (e?.message === 'prf-unsupported' || e?.message === 'prf-missing')
    return "This browser can't use Face ID to unlock encrypted data yet. It needs Safari on iOS 18 / macOS 15 or newer. Your passphrase still works.";
  if (e?.name === 'NotAllowedError') return 'Face ID setup was cancelled.';
  if (e?.name === 'InvalidStateError') return 'A passkey already exists on this device. Try again.';
  return "Couldn't set up Face ID here. Your passphrase still works.";
}
async function previewImport(parsed) {
  const err = $('#imp-err');
  if (err) err.textContent = '';
  const src = $('#imp-src')?.value || 'app';
  const tag = parseTags($('#imp-tag')?.value || '')[0] || '';
  S.importDraft = await buildImportDraft(parsed, src, tag);
  $('#imp-preview').innerHTML = importPreviewHTML(S.importDraft);
  $('#imp-preview').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

/* ============================== forms ============================== */
const FORM = {
  async unlock(f) {
    const btn = $('button[type=submit]', f);
    busy(btn, true, 'Unlocking…');
    setErr(f, '');
    const raw = await rawKeyFromPass(f.pass.value);
    if (!raw) {
      busy(btn, false);
      S.fails = (S.fails || 0) + 1;
      setErr(f, "That passphrase isn't right.");
      f.pass.select();
      if (S.fails >= 5) { btn.disabled = true; setTimeout(() => { btn.disabled = false; }, 15000 * (S.fails - 4)); }
      return;
    }
    S.fails = 0;
    await startSession(raw);
    raw.fill(0);
  },
  async create(f) {
    const p = f.pass.value;
    if (p.length < 10) return setErr(f, 'Use at least 10 characters.');
    if (p !== f.confirm.value) return setErr(f, "Those don't match.");
    if (!f.ack.checked) return setErr(f, 'Please write it down first.');
    const btn = $('button[type=submit]', f);
    busy(btn, true, 'Setting up…');
    const raw = rand(32);
    const salt = bytesToB64(rand(16));
    const wrap = await aesEnc(await passKek(p, salt, ITER), raw, WRAP_AAD);
    const now = Date.now();
    const meta = {
      v: 1, vaultId: newId(), created: now, updated: now,
      pass: { salt, iter: ITER, wrap, updated: now }, prfSalt: bytesToB64(rand(32)), passkeys: [],
    };
    await kv.set('meta', meta);
    S.meta = meta;
    navigator.storage?.persist?.().catch(() => {});
    S.tmpRaw = raw.slice();
    await startSession(raw);
    raw.fill(0);
    if (await passkeyAvailable()) renderOfferFaceId();
    else { S.tmpRaw.fill(0); S.tmpRaw = null; }
  },
  async connectLocked(f) {
    const r = parseRepo(f.repo.value);
    if (!r) return setErr(f, 'Enter it as username/repository.');
    const cfg = { ...r, token: f.token.value.trim() };
    const btn = $('button[type=submit]', f);
    busy(btn, true, 'Looking…');
    try {
      await checkRepo(cfg);
      const tree = await getTree(cfg);
      if (!tree['vault/meta.json']) throw new Error('No journal in that repository yet. Set up sync on your first device, then come back here.');
      const meta = await readBlob(cfg, tree['vault/meta.json']);
      if (!meta?.pass?.wrap) throw new Error("That repository doesn't contain a Dawn journal.");
      await kv.set('meta', meta);
      await kv.set('remoteShas', {});
      S.meta = meta;
      S.pendingGh = cfg;
      navigator.storage?.persist?.().catch(() => {});
      renderLocked();
      toast('Found it — now unlock');
    } catch (e) {
      busy(btn, false);
      setErr(f, e.message);
    }
  },
  async entry(f) {
    const e = S.edit.entry;
    const date = f.date.value;
    if (!date) return toast('Pick a date');
    e.title = f.title.value.trim();
    e.date = date;
    e.source = f.source.value;
    e.tags = parseTags(f.tags.value);
    e.body = f.body.value.replace(/\s+$/, '');
    const removed = (e.photos || []).filter(p => !S.edit.photos.includes(p));
    e.photos = S.edit.photos.slice();
    if (!e.title && !e.body.trim() && !e.photos.length) return toast('Write something first');
    await saveItem(e);
    for (const p of removed) await DB.del('atts', p);
    S.editorDirty = false;
    toast('Saved');
    location.hash = '#/entry/' + e.id;
  },
  async somedayAdd(f) {
    const t = f.t.value.trim();
    if (!t) return;
    await saveItem({ id: newId(), kind: 'goal', cat: 'someday', title: t, area: '', why: '', since: todayISO(), target: '', status: 'active', tag: slug(t), milestones: [] });
    S.goalTab = 'someday';
    route();
    toast('Added');
  },
  async goal(f) {
    const g = S.edit.goal;
    const old = new Map((g.milestones || []).map(m => [m.t, m.done]));
    g.title = f.title.value.trim();
    if (!g.title) return;
    g.area = f.area.value.trim();
    g.cat = f.cat.value;
    g.target = f.target.value;
    g.status = f.status.value;
    g.why = f.why.value.trim();
    g.since = f.since.value;
    g.tag = slug(f.tag.value) || slug(g.title);
    g.milestones = f.milestones.value.split('\n').map(s => s.trim()).filter(Boolean).map(t => ({ t, done: !!old.get(t) }));
    await saveItem(g);
    S.editorDirty = false;
    toast('Goal saved');
    location.hash = '#/goal/' + g.id;
  },
  async enroll(f) {
    const btn = $('button[type=submit]', f);
    busy(btn, true, 'Waiting…');
    const raw = await rawKeyFromPass(f.pass.value);
    if (!raw) { busy(btn, false); return setErr(f, "That passphrase isn't right."); }
    try {
      await enrollPasskey(raw);
      toast('Face ID is on');
      route();
    } catch (e) {
      busy(btn, false);
      setErr(f, enrollError(e));
    } finally { raw.fill(0); }
  },
  async changePass(f) {
    const p = f.pass.value;
    if (p.length < 10) return setErr(f, 'Use at least 10 characters.');
    if (p !== f.confirm.value) return setErr(f, "The new passphrases don't match.");
    const btn = $('button[type=submit]', f);
    busy(btn, true, 'Changing…');
    const raw = await rawKeyFromPass(f.cur.value);
    if (!raw) { busy(btn, false); return setErr(f, "Your current passphrase isn't right."); }
    const salt = bytesToB64(rand(16));
    const wrap = await aesEnc(await passKek(p, salt, ITER), raw, WRAP_AAD);
    raw.fill(0);
    S.meta.pass = { salt, iter: ITER, wrap, updated: Date.now() };
    await saveMeta();
    toast('Passphrase changed on all your devices');
    route();
  },
  async connect(f) {
    const r = parseRepo(f.repo.value);
    if (!r) return setErr(f, 'Enter it as username/repository.');
    const cfg = { ...r, token: f.token.value.trim() };
    const btn = $('button[type=submit]', f);
    busy(btn, true, 'Connecting…');
    try {
      await checkRepo(cfg);
      const tree = await getTree(cfg);
      if (tree['vault/meta.json']) {
        const rm = await readBlob(cfg, tree['vault/meta.json']);
        if (rm.vaultId !== S.meta.vaultId) throw new Error('That repository already holds a different journal. Use a new, empty private repository.');
      }
      await storeGh(cfg);
      await markEverythingForUpload();
      S.gh = cfg;
      await sync({ manual: true });
      route();
    } catch (e) {
      busy(btn, false);
      setErr(f, e.message);
    }
  },
};

/* ============================== change handlers ============================== */
const CHANGE = {
  async restoreLocked(el) {
    const file = el.files[0];
    if (!file) return;
    const box = el.closest('.stack');
    try {
      const data = await readBackupFile(file);
      await kv.set('meta', data.meta);
      S.meta = data.meta;
      await mergeBackup(data);
      navigator.storage?.persist?.().catch(() => {});
      renderLocked();
      toast('Backup loaded — now unlock');
    } catch (e) { setErr(box, e.message); }
  },
  async mergeBackup(el) {
    const file = el.files[0];
    if (!file) return;
    try {
      const data = await readBackupFile(file);
      if (data.meta.vaultId !== S.meta.vaultId) throw new Error('That backup is from a different journal.');
      const { toPut, atts } = await mergeBackup(data);
      await markDirty(toPut.map(r => r.id));
      const pend = new Set((await kv.get('attsPending')) || []);
      atts.forEach(a => pend.add(a.id));
      await kv.set('attsPending', [...pend]);
      await loadItems();
      scheduleSync();
      toast(`Merged ${plural(toPut.length, 'item')} from the backup`);
      route();
    } catch (e) { toast(e.message, 4000); }
    el.value = '';
  },
  async addPhotos(el) {
    const files = [...el.files];
    el.value = '';
    if (!files.length) return;
    toast(`Encrypting ${plural(files.length, 'photo')}…`);
    for (const f of files) {
      try {
        const id = await addPhoto(f);
        S.edit.photos.push(id);
        S.edit.added.push(id);
      } catch { toast("Couldn't read one of those photos"); }
    }
    $('#ed-photos').innerHTML = photoEditHTML();
    S.editorDirty = true;
    hydratePhotos();
  },
  async importFiles(el) {
    const files = [...el.files];
    el.value = '';
    const all = [];
    const errEl = $('#imp-err');
    for (const f of files) {
      try {
        const text = await f.text();
        const base = f.name.replace(/\.[^.]+$/, '');
        if (/\.json$/i.test(f.name) || /^\s*[[{]/.test(text)) all.push(...parseJsonImport(JSON.parse(text)));
        else {
          const fallback = parseDateLoose(base.match(/\d{4}-\d{1,2}-\d{1,2}/)?.[0]) || (f.lastModified ? localISO(new Date(f.lastModified)) : null);
          all.push(...parseTextImport(text, fallback, base));
        }
      } catch (e) {
        if (errEl) errEl.textContent = `${f.name}: ${e.message}`;
      }
    }
    if (all.length) await previewImport(all);
    else if (errEl && !errEl.textContent) errEl.textContent = 'No entries found in those files.';
  },
  async toggleSomeday(el) {
    const g = S.items.get(el.dataset.id);
    if (!g) return;
    g.status = el.checked ? 'done' : 'active';
    g.cat = 'someday';
    await saveItem(g);
    route();
  },
  async toggleMs(el) {
    const g = S.items.get(el.dataset.id);
    const m = g?.milestones?.[+el.dataset.i];
    if (!m) return;
    m.done = el.checked;
    await saveItem(g);
    route();
  },
  async autolock(el) {
    S.autoLockMin = +el.value;
    await kv.set('autoLockMin', S.autoLockMin);
    toast('Saved');
  },
};

/* ============================== wiring ============================== */
document.addEventListener('click', e => {
  const el = e.target.closest('[data-act]');
  if (!el || !ACT[el.dataset.act]) return;
  if (el.tagName === 'A') e.preventDefault();
  Promise.resolve(ACT[el.dataset.act](el, e)).catch(err => { console.error(err); toast('Something went wrong: ' + err.message, 4000); });
});
document.addEventListener('submit', e => {
  e.preventDefault();
  const f = e.target;
  const h = FORM[f.dataset.form];
  if (h) Promise.resolve(h(f)).catch(err => {
    console.error(err);
    $$('button[type=submit]', f).forEach(b => busy(b, false));
    setErr(f, 'Something went wrong: ' + err.message);
  });
});
document.addEventListener('change', e => {
  const el = e.target.closest('[data-change]');
  if (el && CHANGE[el.dataset.change]) Promise.resolve(CHANGE[el.dataset.change](el, e)).catch(err => { console.error(err); toast(err.message, 4000); });
});
document.addEventListener('input', e => {
  const t = e.target;
  if (t.closest('form.editor')) {
    S.editorDirty = true;
    if (t.matches('textarea.body-input')) autosize(t);
  }
  if (t.dataset.input === 'search') {
    S.filter.q = t.value;
    clearTimeout(S._st);
    S._st = setTimeout(() => { const l = $('#list'); if (l) l.innerHTML = entryListHTML(); }, 120);
  }
});
document.addEventListener('keydown', e => {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 's') {
    const f = $('form.editor');
    if (f) { e.preventDefault(); f.requestSubmit(); }
  }
  if (e.key === 'Escape') $('.overlay')?.remove();
});
addEventListener('hashchange', () => { if (S.key) route(); });
addEventListener('beforeunload', e => { if (S.editorDirty) { e.preventDefault(); e.returnValue = ''; } });

async function boot() {
  if (!window.crypto?.subtle || !window.indexedDB) {
    render(lockShell('<p class="sub">This browser can\'t run Dawn securely. Open it in Safari or Chrome over https.</p>'));
    return;
  }
  try { await DB.open(); }
  catch {
    render(lockShell('<p class="sub">Storage is blocked in this browser (private browsing?). Open Dawn in a normal window.</p>'));
    return;
  }
  S.meta = (await kv.get('meta')) || null;
  S.autoLockMin = (await kv.get('autoLockMin')) ?? 5;
  if ('serviceWorker' in navigator && isSecureContext) navigator.serviceWorker.register('sw.js').catch(() => {});
  renderLocked();
}
boot();

// exposed for automated tests only (no secrets live here while locked)
window.__vellum = { parseTextImport, parseJsonImport, parseDateLoose };
