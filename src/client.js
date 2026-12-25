/* Cryptiki v3 browser client. Plaintext secrets live only in this closure and memory. */
const API = (location.protocol === "file:" ? "https://cryptiki.com" : "").replace(/\/$/, "");
const VERSION = "3.1.0";
const enc = new TextEncoder();
const dec = new TextDecoder();
const MAX_ENTRIES = 1000;
const MAX_STRING = 16 * 1024;
const MAX_DOCUMENT_BYTES = 512 * 1024;
const MAX_BLOB = 128 * 1024;
const RETIREMENT_NOTICE_KEY = "cryptiki.retirement-notice-dismissed";
const $ = id => document.getElementById(id);
/* Captured while the document is still exactly as served, before vault data can reach the DOM, so
   "Save this app" cannot carry a rendered secret out with it. */
const PRISTINE_HTML = `<!doctype html>\n${document.documentElement.outerHTML}`;
const text = value => typeof value === "string" ? value : "";
const bytes = value => value instanceof Uint8Array ? value : new Uint8Array(value);
const cat = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let at = 0; for (const p of parts) { out.set(p, at); at += p.length; } return out; };
const hex = value => [...value].map(x => x.toString(16).padStart(2, "0")).join("");
const b64 = value => { let s = ""; for (let i = 0; i < value.length; i += 0x8000) s += String.fromCharCode(...value.subarray(i, i + 0x8000)); return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
function retirementNoticeDismissed() {
  try { return window.localStorage.getItem(RETIREMENT_NOTICE_KEY) === "1"; } catch { return false; }
}
function dismissRetirementNotice() {
  try { window.localStorage.setItem(RETIREMENT_NOTICE_KEY, "1"); } catch { /* Storage may be unavailable. */ }
  $("notice").hidden = true;
}
/* Syntax and size are checked on the encoded string, so an oversized paste never reaches atob(). */
const unb64 = (value, max = MAX_BLOB) => {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value) || value.length % 4 === 1) throw Error("Invalid encoded data");
  if (Math.floor(value.length / 4) * 3 > max) throw Error("Encoded value is too large");
  const raw = atob(value.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((value.length + 3) % 4));
  if (raw.length > max) throw Error("Encoded value is too large");
  return Uint8Array.from(raw, c => c.charCodeAt(0));
};

async function sha(value) { return bytes(await crypto.subtle.digest("SHA-256", value)); }
async function hkdf(key, salt, info) {
  const imported = await crypto.subtle.importKey("raw", key, "HKDF", false, ["deriveBits"]);
  return bytes(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, imported, 256));
}
async function keySet(name, root, password = "", nameSalt) {
  nameSalt ||= await sha(cat(enc.encode("cryptiki.v3.vault-salt\0"), enc.encode(name)));
  const [encKey, auth, idBytes] = await Promise.all([
    hkdf(root, nameSalt, enc.encode("cryptiki.v3.encryption")),
    hkdf(root, nameSalt, enc.encode("cryptiki.v3.authorization")),
    hkdf(root, nameSalt, enc.encode("cryptiki.v3.identifier")).then(x => x.subarray(0, 16))
  ]);
  return { name, password, nameSalt, root, encKey, auth, id: hex(idBytes) };
}
async function derive(name, password, progress) {
  const nameSalt = await sha(cat(enc.encode("cryptiki.v3.vault-salt\0"), enc.encode(name)));
  const root = await window.argon2idAsync(enc.encode(password), nameSalt, { m: 65536, t: 3, p: 1, dkLen: 32, maxmem: 70 * 1024 * 1024, asyncTick: 20, onProgress: progress });
  return keySet(name, root, password, nameSalt);
}
async function streamBytes(input, kind, maxBytes = Number.MAX_SAFE_INTEGER) {
  const stream = new Blob([input]).stream().pipeThrough(new kind());
  const reader = stream.getReader(); const chunks = []; let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) { await reader.cancel(); throw Error("Vault document is too large"); }
    chunks.push(value);
  }
  const out = new Uint8Array(total); let at = 0;
  for (const chunk of chunks) { out.set(chunk, at); at += chunk.byteLength; }
  return out;
}
function validDocument(doc) {
  if (!doc || doc.format !== 1 || !Array.isArray(doc.entries) || doc.entries.length > MAX_ENTRIES) throw Error("Invalid vault document");
  const ids = new Set();
  for (const e of doc.entries) {
    if (!e || typeof e.id !== "string" || typeof e.service !== "string" || typeof e.username !== "string" || typeof e.password !== "string" || typeof e.note !== "string") throw Error("Invalid vault entry");
    if (e.id.length > 256 || ids.has(e.id)) throw Error("Invalid vault entry");
    ids.add(e.id);
    for (const value of [e.service, e.username, e.password, e.note]) if (value.length > MAX_STRING) throw Error("Vault field is too long");
  }
  if (enc.encode(JSON.stringify(doc)).length > MAX_DOCUMENT_BYTES) throw Error("Vault document is too large");
  return doc;
}
async function encrypt(doc, key) {
  validDocument(doc);
  const compressed = await streamBytes(enc.encode(JSON.stringify(doc)), CompressionStream.bind(null, "deflate-raw"), MAX_BLOB - 29);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const aes = await crypto.subtle.importKey("raw", key, "AES-GCM", false, ["encrypt"]);
  const version = Uint8Array.of(1);
  const aad = cat(enc.encode("cryptiki.v3.blob\0"), version);
  const ciphertext = bytes(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 }, aes, compressed));
  return cat(version, nonce, ciphertext);
}
async function decrypt(blob, key) {
  if (blob.length < 29 || blob[0] !== 1) throw Error("Invalid encrypted vault");
  const aes = await crypto.subtle.importKey("raw", key, "AES-GCM", false, ["decrypt"]);
  const aad = cat(enc.encode("cryptiki.v3.blob\0"), Uint8Array.of(1));
  const compressed = bytes(await crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.subarray(1, 13), additionalData: aad, tagLength: 128 }, aes, blob.subarray(13)));
  return validDocument(JSON.parse(dec.decode(await streamBytes(compressed, DecompressionStream.bind(null, "deflate-raw"), MAX_DOCUMENT_BYTES))));
}
function emptyDocument() { return { format: 1, entries: [] }; }
const QUICK_DB = "cryptiki-v3", QUICK_STORE = "quick-unlock", QUICK_SLOT = "device";
const quickCapable = () => location.origin === "https://cryptiki.com" && !!globalThis.PublicKeyCredential && !!globalThis.indexedDB && !!navigator.credentials;
const requestResult = request => new Promise((resolve, reject) => { request.onsuccess = () => resolve(request.result); request.onerror = () => reject(request.error || Error("Device storage failed")); });
async function quickRecord(value) {
  if (!quickCapable()) return null;
  const open = indexedDB.open(QUICK_DB, 1);
  open.onupgradeneeded = () => { if (!open.result.objectStoreNames.contains(QUICK_STORE)) open.result.createObjectStore(QUICK_STORE); };
  const db = await requestResult(open);
  try {
    const tx = db.transaction(QUICK_STORE, value === undefined ? "readonly" : "readwrite");
    const done = new Promise((resolve, reject) => { tx.oncomplete = resolve; tx.onerror = () => reject(tx.error || Error("Device storage failed")); tx.onabort = tx.onerror; });
    const store = tx.objectStore(QUICK_STORE);
    const result = await requestResult(value === undefined ? store.get(QUICK_SLOT) : value === null ? store.delete(QUICK_SLOT) : store.put(value, QUICK_SLOT));
    await done; return result;
  } finally { db.close(); }
}
const quickAad = (credentialId, prfInput) => cat(enc.encode("cryptiki.v3.quick-unlock\0"), Uint8Array.of(1), credentialId, prfInput);
async function wrapQuickKeys(keys, credentialId, prfInput, prf) {
  const name = enc.encode(keys.name); if (name.length > 65535 || keys.root.length !== 32) throw Error("Vault credentials cannot be saved");
  const plain = cat(Uint8Array.of(1, name.length >>> 8, name.length & 255), name, keys.root), nonce = crypto.getRandomValues(new Uint8Array(12)); let wrappingKey;
  try {
    wrappingKey = await hkdf(prf, prfInput, enc.encode("cryptiki.v3.quick-unlock.wrap"));
    const aes = await crypto.subtle.importKey("raw", wrappingKey, "AES-GCM", false, ["encrypt"]);
    const wrapped = bytes(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: quickAad(credentialId, prfInput), tagLength: 128 }, aes, plain));
    return { format: 1, credentialId: b64(credentialId), prfInput: b64(prfInput), nonce: b64(nonce), wrapped: b64(wrapped) };
  } finally { plain.fill(0); wrappingKey?.fill?.(0); }
}
async function unwrapQuickRecord(record, prf) {
  if (!record || record.format !== 1) throw Error("Invalid saved quick unlock");
  const credentialId = unb64(record.credentialId, 1023), prfInput = unb64(record.prfInput, 32), nonce = unb64(record.nonce, 12), wrapped = unb64(record.wrapped, 64 * 1024);
  if (prf.length !== 32 || prfInput.length !== 32 || nonce.length !== 12) throw Error("Invalid saved quick unlock");
  let wrappingKey, plain;
  try {
    wrappingKey = await hkdf(prf, prfInput, enc.encode("cryptiki.v3.quick-unlock.wrap"));
    const aes = await crypto.subtle.importKey("raw", wrappingKey, "AES-GCM", false, ["decrypt"]);
    plain = bytes(await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: quickAad(credentialId, prfInput), tagLength: 128 }, aes, wrapped));
    const nameLength = plain[1] * 256 + plain[2];
    if (plain[0] !== 1 || nameLength > MAX_STRING * 3 || plain.length !== 3 + nameLength + 32) throw Error("Invalid saved quick unlock");
    return { name: dec.decode(plain.subarray(3, 3 + nameLength)), root: plain.slice(-32) };
  } finally { plain?.fill?.(0); wrappingKey?.fill?.(0); }
}
const prfOutput = credential => { const value = credential?.getClientExtensionResults?.().prf?.results?.first; const output = value && bytes(value); return output?.length === 32 ? output : null; };
async function requestQuickPrf(credentialId, prfInput) {
  const credential = await navigator.credentials.get({ publicKey: { challenge: crypto.getRandomValues(new Uint8Array(32)), allowCredentials: [{ type: "public-key", id: credentialId }], userVerification: "required", timeout: 60000, extensions: { prf: { eval: { first: prfInput } } } } });
  if (!credential || b64(bytes(credential.rawId)) !== b64(credentialId)) throw Error("Device returned the wrong credential");
  return prfOutput(credential) || Promise.reject(Error("This browser or authenticator does not support secure quick unlock"));
}
/* Probed at page load: Safari only lets a tap start a WebAuthn prompt if nothing slow is awaited first. */
let quickPrfUnsupported = false;
async function probeQuickPrf() {
  try { if (typeof PublicKeyCredential.getClientCapabilities === "function") quickPrfUnsupported = (await PublicKeyCredential.getClientCapabilities())["extension:prf"] === false; } catch { /* Unknown: let setup try. */ }
}
/* Discoverable, because Android only evaluates PRF for passkeys; Apple platforms make every credential one anyway.
   Returns output null when the authenticator only answers PRF on a later sign-in. */
async function createQuickCredential(prfInput) {
  if (quickPrfUnsupported) throw Error("This browser does not support secure quick unlock");
  const userId = crypto.getRandomValues(new Uint8Array(32));
  const credential = await navigator.credentials.create({ publicKey: { challenge: crypto.getRandomValues(new Uint8Array(32)), rp: { name: "Cryptiki" }, user: { id: userId, name: `quick-${b64(userId)}`, displayName: "Cryptiki quick unlock" }, pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }], authenticatorSelection: { authenticatorAttachment: "platform", residentKey: "required", requireResidentKey: true, userVerification: "required" }, timeout: 60000, attestation: "none", extensions: { prf: { eval: { first: prfInput } } } } });
  if (!credential) throw Error("Quick unlock setup was cancelled");
  const credentialId = bytes(credential.rawId);
  if (credential.getClientExtensionResults?.().prf?.enabled === false) {
    forgetQuickCredential(credentialId);
    throw Error("This device's passkey provider does not support secure quick unlock — choose Google Password Manager or iCloud Keychain as the provider");
  }
  return { credentialId, output: prfOutput(credential) };
}
/* Best effort: lets the passkey provider drop a credential nothing will use again. */
function forgetQuickCredential(credentialId) {
  try { PublicKeyCredential.signalUnknownCredential?.({ rpId: location.hostname, credentialId: b64(credentialId) }).catch(() => {}); } catch { /* Unsupported. */ }
}
/* Kept identical to strongCredentials() in src/migration-core.js; tests assert the two agree. */
function strongCredentials(name, password) { return name.length >= 4 && password.length >= 12 && name.length + password.length >= 24; }
const CREDENTIAL_RULE = "Use a vault name of 4+ characters and a master password of 12+ characters";

/* Auto-lock windows. Nothing is persisted, so closing or reloading the tab already locks the vault;
   these cover an unattended open tab, where the OS screen lock is the other line of defence. Both
   were short enough that ordinary use — a glance at another tab, a phone call — meant re-unlocking. */
const IDLE_LOCK_MS = 60 * 60 * 1000, HIDDEN_LOCK_MS = 15 * 60 * 1000;
const ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_";
const state = { keys: null, doc: null, rev: 0, dirty: false, lockTimer: 0, showAll: false, fresh: new Set(), openNotes: new Set(), rotation: null, quickPending: null };
let quickSaved = false;
function status(message, error = false) { $("status").textContent = message; $("status").className = error ? "error" : ""; }
function busy(value) { document.body.classList.toggle("busy", value); for (const id of ["unlock", "mode-toggle", "quick-unlock", "quick-enable", "quick-forget"]) $(id).disabled = value; }
function showEditor(value) { $("unlock-screen").hidden = value; $("editor-screen").hidden = !value; }
const creating = () => !$("confirm-field").hidden; /* create mode is exactly "the confirmation is showing" */
function setMode(create) {
  $("confirm-field").hidden = !create; if (!create) $("create-confirm").value = "";
  $("unlock-title").textContent = create ? "Create a new vault" : "Unlock your vault";
  $("unlock").textContent = create ? "Create vault" : "Unlock"; $("mode-toggle").textContent = create ? "I already have a vault" : "Create a new vault instead";
  $(create && $("master-password").value ? "create-confirm" : "name").focus();
}
function touch() { clearTimeout(state.lockTimer); state.lockTimer = setTimeout(() => lock("Locked after an hour without activity"), IDLE_LOCK_MS); }
function lock(reason = "Locked") {
  clearTimeout(state.lockTimer);
  for (const key of ["root", "encKey", "auth", "nameSalt"]) state.keys?.[key]?.fill?.(0);
  if (state.keys) { state.keys.password = ""; state.keys.name = ""; }
  for (const keySet of [state.rotation?.old, state.rotation?.next]) for (const key of ["root", "encKey", "auth", "nameSalt"]) keySet?.[key]?.fill?.(0);
  state.keys = null; state.doc = null; state.rev = 0; state.dirty = false; state.rotation = null; state.quickPending = null; updateQuickButtons();
  $("retry-old-delete").hidden = true;
  state.showAll = false; state.fresh.clear(); state.openNotes.clear();
  for (const id of ["name", "master-password", "create-confirm", "search"]) $(id).value = "";
  clearCredentialFields(); $("credential-dialog").close(); setMode(false);
  showEditor(false); renderEntries(); status(reason); $("name").focus();
}
function markDirty() { state.dirty = true; $("save").textContent = "Save changes"; status("Unsaved changes", false); $("status").className = "warn"; touch(); }
function toast(message) { const t = $("toast"); t.textContent = message; t.classList.add("up"); clearTimeout(t.timer); t.timer = setTimeout(() => t.classList.remove("up"), 1500); }
const SVG_NS = "http://www.w3.org/2000/svg";
/* Icons are built as nodes, never parsed from markup strings. */
function sprite(name) {
  const svg = document.createElementNS(SVG_NS, "svg"); const use = document.createElementNS(SVG_NS, "use");
  use.setAttribute("href", "#i-" + name); svg.append(use); return svg;
}
function el(tag, text, cls) { const node = document.createElement(tag); if (text) node.textContent = text; if (cls) node.className = cls; return node; }
function icon(name, label, cls, action) {
  const b = document.createElement("button"); b.type = "button"; b.className = "icon" + (cls ? " " + cls : "");
  b.setAttribute("aria-label", label); b.title = label;
  b.append(sprite(name)); b.addEventListener("click", action); return b;
}
/* Every value on screen is a live field; edits land in the document and wait for Save. */
function field(cls, value, placeholder, label, apply) {
  const input = document.createElement("input"); input.className = "f " + cls; input.value = value;
  input.placeholder = placeholder; input.setAttribute("aria-label", label); input.autocomplete = "off"; input.spellcheck = false;
  input.addEventListener("input", () => { apply(input.value); markDirty(); });
  return input;
}
function visibleEntries() {
  /* Every word must appear somewhere, in any order: "goo gm" finds "Gmail eli Google". */
  const words = $("search").value.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const all = state.doc?.entries || [];
  const found = words.length ? all.filter(e => { const text = [e.service, e.username, e.note].join("\n").toLowerCase(); return words.every(w => text.includes(w)); })
    : state.showAll ? all.slice() : all.filter(e => state.fresh.has(e.id));
  return found.sort((a, b) => a.service.localeCompare(b.service, "fi"));
}
function renderCount(shown) {
  const total = state.doc?.entries?.length || 0;
  const filtered = $("search").value.trim() || state.showAll;
  $("count").replaceChildren(el("b", String(filtered ? shown : total)),
    document.createTextNode(filtered ? ` shown of ${total}` : total === 1 ? " entry" : " entries"));
  $("toggle-all").textContent = state.showAll ? "Hide all" : "Show all";
  $("clear-search").hidden = !$("search").value;
}
function renderEntries() {
  const list = $("entries"); list.replaceChildren();
  const found = visibleEntries(); renderCount(found.length);
  const needle = $("search").value.trim();
  $("empty").hidden = found.length > 0;
  if (!found.length) {
    $("empty").querySelector(".big").textContent = needle ? `Nothing matches “${needle}”.` : "Nothing on screen — by design.";
    $("empty-hint").replaceChildren(...(needle
      ? [document.createTextNode("Try a shorter query, or "), el("b", "Show all"), document.createTextNode(".")]
      : [document.createTextNode("Type to find an entry. "), el("kbd", "/"), document.createTextNode(" focuses search, "),
         el("kbd", "Enter"), document.createTextNode(" copies the top match's password.")]));
    return;
  }
  const frag = document.createDocumentFragment();
  for (const entry of found) frag.append(entryRow(entry));
  list.append(frag);
}
function entryRow(entry) {
  const row = document.createElement("article"); row.className = "entry" + (state.fresh.has(entry.id) ? " fresh" : "");

  const svc = document.createElement("div"); svc.className = "cell c-svc";
  svc.append(field("svc", entry.service, "Service name", "Service", v => entry.service = v));

  const usr = document.createElement("div"); usr.className = "cell c-usr";
  usr.append(field("usr", entry.username, "no username", "Username", v => entry.username = v),
    icon("copy", "Copy username", "", event => copySecret(entry.username, event.currentTarget, "Username")));

  const pwCell = document.createElement("div"); pwCell.className = "cell c-pw";
  const password = field("pw", entry.password, "no password", "Password", v => entry.password = v); password.type = "password";
  const reveal = show => {
    password.type = show ? "text" : "password";
    eye.querySelector("use").setAttribute("href", show ? "#i-eye-off" : "#i-eye");
    eye.classList.toggle("on", show); row.classList.toggle("pw-open", show);
  };
  const eye = icon("eye", "Reveal password", "", () => { const show = password.type === "password"; reveal(show); if (show) password.focus({ preventScroll: true }); });
  pwCell.append(password, eye,
    icon("gen", "Generate a new password", "", () => {
      if (entry.password && !confirm(`Replace password for “${entry.service || "unnamed entry"}”?`)) return;
      const random = crypto.getRandomValues(new Uint8Array(24));
      password.value = [...random].map(x => ALPHABET[x % ALPHABET.length]).join("");
      entry.password = password.value; reveal(true); markDirty(); toast("Password generated — not saved yet");
    }),
    icon("copy", "Copy password", "", event => copySecret(entry.password, event.currentTarget, "Password")));

  const noteCell = document.createElement("div"); noteCell.className = "cell c-note";
  const noteButton = icon(entry.note ? "note" : "note-empty", entry.note ? "Note — open it" : "No note — add one",
    entry.note ? "has-note" : "", () => toggleNote(entry, row, noteButton));
  noteCell.append(noteButton);

  const killCell = document.createElement("div"); killCell.className = "cell c-kill";
  killCell.append(icon("trash", "Delete entry", "kill", () => {
    if (!confirm(`Delete “${entry.service || "unnamed entry"}”?`)) return;
    const at = state.doc.entries.indexOf(entry); if (at < 0) return;
    state.doc.entries.splice(at, 1); state.fresh.delete(entry.id); state.openNotes.delete(entry.id);
    row.remove(); renderCount(visibleEntries().length); markDirty(); toast("Entry deleted — save to sync");
  }));

  row.append(svc, usr, pwCell, noteCell, killCell);
  if (state.openNotes.has(entry.id)) row.append(noteField(entry, noteButton));
  return row;
}
/* The note opens in place rather than re-rendering, so revealed passwords and focus survive. */
function toggleNote(entry, row, noteButton) {
  const open = row.querySelector(".note-wrap");
  if (open) { open.remove(); state.openNotes.delete(entry.id); return; }
  state.openNotes.add(entry.id);
  const wrap = noteField(entry, noteButton); row.append(wrap); wrap.querySelector("textarea").focus();
}
function noteField(entry, noteButton) {
  const wrap = document.createElement("div"); wrap.className = "note-wrap";
  const area = document.createElement("textarea"); area.value = entry.note; area.rows = 5;
  area.placeholder = "Recovery codes, security answers, account numbers…";
  area.setAttribute("aria-label", "Note for " + (entry.service || "entry"));
  area.addEventListener("input", () => {
    const had = !!entry.note; entry.note = area.value; markDirty();
    if (had !== !!area.value) {
      noteButton.classList.toggle("has-note", !!area.value);
      noteButton.querySelector("use").setAttribute("href", area.value ? "#i-note" : "#i-note-empty");
      noteButton.title = area.value ? "Note — open it" : "No note — add one";
    }
  });
  wrap.append(area); return wrap;
}
function newEntry() {
  if (!state.doc) return;
  const entry = { id: crypto.randomUUID(), service: "", username: "", password: "", note: "" };
  state.doc.entries.push(entry); state.fresh.add(entry.id); $("search").value = "";
  markDirty(); renderEntries(); document.querySelector(".entry.fresh .f.svc")?.focus();
}
function applyTheme(mode) {
  document.documentElement.dataset.theme = mode;
  $("theme").querySelector("use").setAttribute("href", mode === "dark" ? "#i-sun" : "#i-moon");
}
async function api(method, path, headers = {}, body) {
  const h = new Headers(headers); if (state.keys) h.set("Authorization", `Bearer ${b64(state.keys.auth)}`); if (body) h.set("Content-Type", "application/json");
  return fetch(`${API}/api/vaults/${path}`, { method, headers: h, body: body && JSON.stringify(body), cache: "no-store" });
}
function updateQuickButtons() {
  const capable = quickCapable();
  $("quick-unlock").hidden = !capable || !quickSaved; $("quick-forget").hidden = !capable || !quickSaved; $("quick-enable").hidden = !capable;
  $("quick-enable").textContent = quickSaved ? "Remove quick unlock from this device" : state.quickPending ? "Finish enabling quick unlock" : "Enable quick unlock on this device";
}
async function refreshQuickUnlock() {
  if (!quickCapable()) return updateQuickButtons();
  await probeQuickPrf();
  try { quickSaved = !!await quickRecord(); } catch { quickSaved = false; }
  updateQuickButtons();
}
async function clearQuickUnlock() {
  if (quickCapable()) {
    const record = await quickRecord().catch(() => null);
    await quickRecord(null);
    try { if (record) forgetQuickCredential(unb64(record.credentialId, 1023)); } catch { /* Malformed record: nothing to signal. */ }
  }
  quickSaved = false; updateQuickButtons();
}
async function forgetQuickUnlock() {
  try { await clearQuickUnlock(); status("Quick unlock removed from this device"); }
  catch { status("Could not remove quick unlock from this device", true); }
}
async function toggleQuickUnlock() {
  if (quickSaved) return forgetQuickUnlock();
  if (!state.keys || !quickCapable()) return status("Quick unlock requires the HTTPS app and an open vault", true);
  busy(true); let output;
  try {
    if (!state.quickPending) {
      status("Verify with this device to enable quick unlock…");
      const prfInput = crypto.getRandomValues(new Uint8Array(32)), created = await createQuickCredential(prfInput);
      state.quickPending = { credentialId: created.credentialId, prfInput }; output = created.output;
    }
    const { credentialId, prfInput } = state.quickPending;
    if (!output) {
      status("Verify once more to finish quick unlock…");
      /* Safari grants one WebAuthn prompt per tap, so a refused second prompt waits for the next tap. */
      try { output = await requestQuickPrf(credentialId, prfInput); }
      catch (error) { if (error.name !== "NotAllowedError") throw error; updateQuickButtons(); return status("Tap “Finish enabling quick unlock” to verify once more"); }
    }
    await quickRecord(await wrapQuickKeys(state.keys, credentialId, prfInput, output));
    state.quickPending = null; quickSaved = true; updateQuickButtons(); status("Quick unlock enabled on this device");
  } catch (error) {
    if (state.quickPending) forgetQuickCredential(state.quickPending.credentialId);
    state.quickPending = null; updateQuickButtons();
    status(error.name === "NotAllowedError" ? "Quick unlock setup cancelled" : error.message || "Quick unlock setup failed", error.name !== "NotAllowedError");
  } finally { output?.fill?.(0); busy(false); }
}
async function quickUnlock() {
  busy(true); status("Verify with this device to unlock…"); let prf;
  try {
    const record = await quickRecord();
    if (!record) { quickSaved = false; updateQuickButtons(); throw Error("No quick unlock is saved on this device"); }
    const credentialId = unb64(record.credentialId, 1023), prfInput = unb64(record.prfInput, 32);
    prf = await requestQuickPrf(credentialId, prfInput);
    const saved = await unwrapQuickRecord(record, prf); state.keys = await keySet(saved.name, saved.root);
    const response = await api("GET", state.keys.id);
    if (!response.ok) {
      if (response.status === 404) { await clearQuickUnlock(); throw Error("That saved quick unlock no longer matches a vault — use your vault name and master password"); }
      throw Error("Quick unlock could not load the vault");
    }
    const data = await response.json(); state.doc = await decrypt(unb64(data.blob), state.keys.encKey); state.rev = data.rev;
    showEditor(true); renderEntries(); touch(); status(`Quick unlocked · revision ${state.rev}`); $("search").focus();
  } catch (error) {
    if (state.keys) lock();
    status(error.name === "NotAllowedError" ? "Quick unlock cancelled" : error.message || "Quick unlock failed", error.name !== "NotAllowedError");
  } finally { prf?.fill?.(0); busy(false); }
}
async function unlock(create) {
  const name = $("name").value.trim(), password = $("master-password").value;
  if (!name || !password) return status("Enter a vault name and master password", true);
  if (create && !strongCredentials(name, password)) return status(CREDENTIAL_RULE, true);
  /* Checked before the slow derivation, so a typo costs a retype rather than a wait. */
  if (create && $("create-confirm").value !== password) return status("The two passwords differ — retype the confirmation", true);
  busy(true); status("Deriving key (this takes a moment)…");
  try {
    const keys = await derive(name, password, p => { $("progress").value = p; }); state.keys = keys;
    const response = await api("GET", keys.id);
    if (response.ok) { const data = await response.json(); state.doc = await decrypt(unb64(data.blob), keys.encKey); state.rev = data.rev; }
    else if (response.status === 404 && create) { state.doc = emptyDocument(); const blob = await encrypt(state.doc, keys.encKey); const made = await api("POST", keys.id, { "If-None-Match": "*" }, { blob: b64(blob) }); if (!made.ok) throw Error(made.status === 409 ? "That vault already exists" : "Vault creation failed"); state.rev = 1; }
    else { state.keys = null; throw Error(response.status === 404 ? "No vault matches that name and password — check both, or create a new vault" : "Unlock failed"); }
    showEditor(true); renderEntries(); touch(); status(`Unlocked · revision ${state.rev}`); $("search").focus();
  } catch (error) { /* lock() empties the form — right after a session, but pure friction after a typo. */
    lock(); $("name").value = name; $("master-password").value = password; if (create) { setMode(true); $("create-confirm").value = password; }
    status(error.message || "Unlock failed", true); $("master-password").focus(); $("master-password").select();
  } finally { busy(false); $("progress").value = 0; }
}
async function saveVault() {
  if (!state.keys || !state.doc) return;
  busy(true); status("Encrypting…");
  try {
    const blob = await encrypt(state.doc, state.keys.encKey);
    const response = state.rev ? await api("PUT", state.keys.id, { "If-Match": String(state.rev) }, { blob: b64(blob) }) : await api("POST", state.keys.id, { "If-None-Match": "*" }, { blob: b64(blob) });
    /* Hand the conflict path the document, not the ciphertext: exportVault re-encrypts it. */
    if (response.status === 409) return showConflict(JSON.parse(JSON.stringify(state.doc)));
    if (!response.ok) throw Error(response.status === 400 ? "Vault document is too large or invalid" : "Save failed");
    state.rev = (await response.json()).rev; state.dirty = false; state.fresh.clear();
    status(`Saved revision ${state.rev}`); $("save").textContent = "Save"; renderEntries();
  } catch (error) { status(error.message || "Save failed", true); } finally { busy(false); }
}
async function showConflict(mine) {
  status("Conflict: someone saved a newer revision", true); $("conflict").hidden = false;
  $("reload-theirs").onclick = async () => { const r = await api("GET", state.keys.id); if (!r.ok) return status("Could not reload", true); const d = await r.json(); state.doc = await decrypt(unb64(d.blob), state.keys.encKey); state.rev = d.rev; state.dirty = false; $("conflict").hidden = true; renderEntries(); status("Reloaded their revision"); };
  $("download-mine").onclick = () => exportVault(mine, "cryptiki-v3-conflict.json");
}
async function copySecret(value, source, label) {
  if (!value) return toast(`No ${label.toLowerCase()} to copy`);
  try {
    await navigator.clipboard.writeText(value);
    /* No timed clear: a background tab cannot reliably write the clipboard, so promising one was
       worse than saying nothing. The clipboard is the user's to clear. */
    toast(`${label} copied — clear your clipboard when you are done`);
    if (source) {
      const use = source.querySelector("use"); use.setAttribute("href", "#i-check"); source.classList.add("ok");
      setTimeout(() => { use.setAttribute("href", "#i-copy"); source.classList.remove("ok"); }, 1200);
    }
  } catch { status("Clipboard unavailable", true); }
}
function download(name, content) { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([content], { type: "application/octet-stream" })); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000); }
/* Always call as exportVault() — bound straight to a click, the Event would arrive as `doc`. */
async function exportVault(doc = state.doc, filename = "cryptiki-v3-export.json") {
  if (!state.keys || !doc) return status("Nothing to export", true);
  try {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const blob = await encrypt(doc, await hkdf(state.keys.root, salt, enc.encode("cryptiki.v3.export")));
    download(filename, JSON.stringify({ format: 1, salt: b64(salt), blob: b64(blob) }, null, 2)); status(`Encrypted export written to ${filename}`);
  } catch (error) { status(error.message || "Export failed", true); }
}
async function importVault() { const raw = prompt("Paste a Cryptiki v3 export JSON"); if (!raw) return; try { const data = JSON.parse(raw); if (data?.format !== 1) throw Error(); const salt = unb64(data.salt); if (salt.length !== 16) throw Error(); const key = await hkdf(state.keys.root, salt, enc.encode("cryptiki.v3.export")); state.doc = await decrypt(unb64(data.blob), key); state.fresh.clear(); state.openNotes.clear(); markDirty(); renderEntries(); status("Imported; save to sync"); } catch { status("Import failed or export credentials differ", true); } }
function clearCredentialFields() { for (const id of ["new-credential-name", "new-credential-password", "new-credential-confirm"]) $(id).value = ""; }
async function changeCredentials() {
  clearCredentialFields(); $("credential-dialog").showModal(); $("new-credential-name").value = state.keys.name; $("new-credential-password").focus();
}
async function rotateCredentials(event) {
  event.preventDefault(); const name = $("new-credential-name").value.trim(), password = $("new-credential-password").value, confirmation = $("new-credential-confirm").value;
  if (!name || !password || password !== confirmation) return status("Enter matching new credentials", true);
  if (!strongCredentials(name, password)) return status(CREDENTIAL_RULE, true);
  busy(true); status("Creating and verifying the new vault…"); const old = state.keys;
  try {
    const next = await derive(name, password); if (next.id === old.id) throw Error("Choose a different credential");
    const blob = await encrypt(state.doc, next.encKey);
    /* A create can commit and lose its response, so the decrypted read-back, not the POST, decides. */
    let made = null;
    try { made = await apiWith("POST", next.id, next.auth, { "If-None-Match": "*" }, { blob: b64(blob) }); } catch { /* ambiguous; the read below decides */ }
    if (made && !made.ok && made.status !== 409) throw Error("New vault could not be created");
    const check = await apiWith("GET", next.id, next.auth);
    if (!check.ok) throw Error(check.status === 404 ? "New credentials already identify a different vault" : "New vault verification failed; nothing was deleted");
    const verified = await check.json(); const checkedDoc = await decrypt(unb64(verified.blob), next.encKey);
    if (JSON.stringify(checkedDoc) !== JSON.stringify(state.doc)) throw Error("New credentials already identify a different vault");
    /* Record the pending deletion before issuing it, so a lost response still leaves a retry path. */
    state.rotation = { old, next, rev: verified.rev }; $("retry-old-delete").hidden = false;
    if (!await deleteRotationSource()) { status("New vault verified; use “Delete old vault” to finish rotation", true); return; }
    status("Credentials changed");
  } catch (error) { status(error.message || "Credential change failed", true); } finally { busy(false); clearCredentialFields(); $("credential-dialog").close(); }
}
/* Finishes a pending rotation. A 404 from credentials that unlocked this vault moments ago means an
   earlier delete already committed, so a lost response resumes instead of stranding the rotation. */
async function deleteRotationSource() {
  const pending = state.rotation; if (!pending) return false;
  let removed = null;
  try { removed = await apiWith("DELETE", pending.old.id, pending.old.auth); } catch { return false; }
  if (!removed.ok && removed.status !== 204 && removed.status !== 404) return false;
  state.keys = pending.next; state.rev = pending.rev; state.dirty = false; state.rotation = null;
  $("name").value = pending.next.name; $("retry-old-delete").hidden = true;
  try { await clearQuickUnlock(); } catch { /* A stale local shortcut must not block a verified rotation. */ }
  return true;
}
async function retryOldDeletion() {
  if (!state.rotation) return;
  busy(true); status("Deleting the old vault…");
  try { const done = await deleteRotationSource(); status(done ? "Credentials changed; old vault deleted" : "Old vault deletion failed; retry later", !done); }
  finally { busy(false); }
}
async function deleteCurrentVault() {
  if (!state.keys || prompt("Type DELETE to permanently remove this vault") !== "DELETE") return;
  busy(true); status("Deleting vault…");
  try { const response = await api("DELETE", state.keys.id); if (!response.ok && response.status !== 204) throw Error("Vault deletion failed"); try { await clearQuickUnlock(); } catch { /* The server deletion already committed. */ } lock(); status("Vault deleted"); }
  catch (error) { status(error.message, true); } finally { busy(false); }
}
async function apiWith(method, id, auth, headers = {}, body) { const h = new Headers(headers); h.set("Authorization", `Bearer ${b64(auth)}`); if (body) h.set("Content-Type", "application/json"); return fetch(`${API}/api/vaults/${id}`, { method, headers: h, body: body && JSON.stringify(body), cache: "no-store" }); }
function saveApp() { download("cryptiki-v3.html", PRISTINE_HTML); }
function pageHash() { const html = document.documentElement.outerHTML.replace(/(<code id="page-hash">)[^<]*/, "$1"); sha(enc.encode(html)).then(x => $("page-hash").textContent = hex(x)); }
window.addEventListener("DOMContentLoaded", () => {
  $("version").textContent = VERSION; $("lock").onclick = () => lock(); $("mode-toggle").onclick = () => setMode(!creating());
  /* Enter anywhere in the form runs the button on screen: Unlock, or Create vault in create mode. */
  $("unlock-form").addEventListener("submit", event => { event.preventDefault(); unlock(creating()); }); $("quick-unlock").onclick = quickUnlock; $("quick-forget").onclick = forgetQuickUnlock; $("quick-enable").onclick = toggleQuickUnlock; $("new-entry").onclick = newEntry; $("save").onclick = saveVault; $("export").onclick = () => exportVault(); $("import").onclick = importVault; $("change").onclick = changeCredentials; $("save-app").onclick = saveApp; $("delete").onclick = deleteCurrentVault; $("retry-old-delete").onclick = retryOldDeletion; $("cancel-credentials").onclick = () => { clearCredentialFields(); $("credential-dialog").close(); }; $("credential-form").addEventListener("submit", rotateCredentials); $("search").oninput = renderEntries; $("dismiss").onclick = dismissRetirementNotice; $("notice").hidden = retirementNoticeDismissed(); $("name").focus(); refreshQuickUnlock(); pageHash();
  $("toggle-all").onclick = () => { state.showAll = !state.showAll; renderEntries(); };
  $("clear-search").onclick = () => { $("search").value = ""; $("search").focus(); renderEntries(); };
  /* Theme follows the OS until the user overrides it; nothing is persisted. */
  const dark = matchMedia("(prefers-color-scheme: dark)"); let chosen = false;
  applyTheme(dark.matches ? "dark" : "light");
  dark.addEventListener("change", event => { if (!chosen) applyTheme(event.matches ? "dark" : "light"); });
  $("theme").onclick = () => { chosen = true; applyTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark"); };
  for (const event of ["keydown", "pointerdown"]) document.addEventListener(event, touch); /* keydown alone locked mouse-only sessions mid-use */
  document.addEventListener("keydown", event => {
    const typing = /^(INPUT|TEXTAREA)$/.test(document.activeElement.tagName);
    if (event.key === "/" && !typing && !$("editor-screen").hidden) { event.preventDefault(); $("search").focus(); $("search").select(); }
    if (document.activeElement !== $("search")) return;
    if (event.key === "Escape" && $("search").value) { $("search").value = ""; renderEntries(); }
    if (event.key === "Enter") { const top = visibleEntries()[0]; if (top) copySecret(top.password, null, `Password for ${top.service}`); }
  });
  /* A hidden tab locks sooner than an active one, but not so soon that a glance elsewhere costs an unlock. */
  document.addEventListener("visibilitychange", () => { if (document.hidden) { clearTimeout(state.lockTimer); state.lockTimer = setTimeout(() => lock("Locked while the tab was in the background"), HIDDEN_LOCK_MS); } else touch(); });
  window.addEventListener("beforeunload", e => { if (state.dirty) { e.preventDefault(); e.returnValue = ""; } });
});
