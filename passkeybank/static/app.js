// PasskeyBank front end: thin wrapper around navigator.credentials.
"use strict";

const b64u = {
  toBuf(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  },
  fromBuf(buf) {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  },
};

async function api(method, path, body) {
  const res = await fetch(path, {
    method,
    credentials: "same-origin",
    headers: body !== undefined ? { "Content-Type": "application/json" } : {},
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  let data = {};
  try { data = await res.json(); } catch (_) { /* 204 */ }
  if (!res.ok) {
    const err = new Error(data.error || res.statusText);
    err.status = res.status; err.data = data;
    throw err;
  }
  return data;
}

function decodeCreation(opts) {
  const pk = structuredClone(opts.publicKey);
  pk.challenge = b64u.toBuf(pk.challenge);
  pk.user.id = b64u.toBuf(pk.user.id);
  pk.excludeCredentials = (pk.excludeCredentials || []).map(c => ({ ...c, id: b64u.toBuf(c.id) }));
  return { publicKey: pk };
}

function decodeRequest(opts) {
  const pk = structuredClone(opts.publicKey);
  pk.challenge = b64u.toBuf(pk.challenge);
  pk.allowCredentials = (pk.allowCredentials || []).map(c => ({ ...c, id: b64u.toBuf(c.id) }));
  return { publicKey: pk };
}

function credentialToJSON(cred) {
  const r = cred.response;
  const out = { id: cred.id, rawId: b64u.fromBuf(cred.rawId), type: cred.type, response: {
    clientDataJSON: b64u.fromBuf(r.clientDataJSON) } };
  if (r.attestationObject) {
    out.response.attestationObject = b64u.fromBuf(r.attestationObject);
    if (r.getTransports) out.response.transports = r.getTransports();
  } else {
    out.response.authenticatorData = b64u.fromBuf(r.authenticatorData);
    out.response.signature = b64u.fromBuf(r.signature);
    if (r.userHandle) out.response.userHandle = b64u.fromBuf(r.userHandle);
  }
  out.clientExtensionResults = cred.getClientExtensionResults ? cred.getClientExtensionResults() : {};
  return out;
}

async function createPasskey(options) {
  const cred = await navigator.credentials.create(decodeCreation(options));
  return credentialToJSON(cred);
}

async function getPasskey(options) {
  const cred = await navigator.credentials.get(decodeRequest(options));
  return credentialToJSON(cred);
}

function say(id, msg, ok = true) {
  const el = document.getElementById(id);
  if (!el) return;
  el.textContent = msg;
  el.className = "msg " + (ok ? "ok" : "bad");
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;",
    '"': "&quot;", "'": "&#39;" }[c]));
}

// ---------------------------------------------------------------- flows
async function doSignup() {
  try {
    const username = document.getElementById("su-username").value;
    const email = document.getElementById("su-email").value;
    const display_name = document.getElementById("su-display").value;
    const opts = await api("POST", "/api/signup/options", { username, email, display_name });
    const credential = await createPasskey(opts);
    await api("POST", "/api/signup/verify", { credential });
    say("su-msg", "Account created - signing you in...");
    location.href = "/dashboard";
  } catch (e) { say("su-msg", e.message, false); }
}

async function doLogin() {
  try {
    const username = document.getElementById("li-username").value;
    const opts = await api("POST", "/api/login/options", { username });
    const credential = await getPasskey(opts);
    await api("POST", "/api/login/verify", { credential, username: username || undefined });
    location.href = "/dashboard";
  } catch (e) { say("li-msg", e.message, false); }
}

async function doRecoveryStart() {
  try {
    const email = document.getElementById("rc-email").value;
    const r = await api("POST", "/api/recovery/start", { email });
    say("rc-msg", r.message);
  } catch (e) { say("rc-msg", e.message, false); }
}

async function doRecoveryFinish() {
  try {
    const token = document.getElementById("rv-token").value;
    const opts = await api("POST", "/api/recovery/options", { token });
    const credential = await createPasskey(opts);
    await api("POST", "/api/recovery/verify", { token, credential });
    say("rv-msg", "New passkey registered - other sessions were signed out.");
    location.href = "/dashboard";
  } catch (e) { say("rv-msg", e.message, false); }
}

async function doReauth() {
  const opts = await api("POST", "/api/reauth/options", {});
  const credential = await getPasskey(opts);
  await api("POST", "/api/reauth/verify", { credential });
}

async function withReauth(fn) {
  try { return await fn(); }
  catch (e) {
    if (e.data && e.data.code === "reauth_required") { await doReauth(); return await fn(); }
    throw e;
  }
}

async function doAddPasskey() {
  try {
    const name = document.getElementById("pk-name").value || undefined;
    await withReauth(async () => {
      const opts = await api("POST", "/api/credentials/options", {});
      const credential = await createPasskey(opts);
      await api("POST", "/api/credentials/verify", { credential, name });
    });
    say("pk-msg", "Passkey added");
    await loadDashboard();
  } catch (e) { say("pk-msg", e.message, false); }
}

async function deletePasskey(id) {
  if (!confirm("Remove this passkey?")) return;
  try {
    await withReauth(() => api("DELETE", "/api/credentials/" + encodeURIComponent(id)));
    say("pk-msg", "Passkey removed");
    await loadDashboard();
  } catch (e) { say("pk-msg", e.message, false); }
}

async function renamePasskey(id) {
  const name = prompt("New name for this passkey:");
  if (!name) return;
  try { await api("PATCH", "/api/credentials/" + encodeURIComponent(id), { name }); await loadDashboard(); }
  catch (e) { say("pk-msg", e.message, false); }
}

async function doTransfer() {
  try {
    await api("POST", "/api/transfers", {
      from_account: document.getElementById("tx-from").value,
      to_account: document.getElementById("tx-to").value,
      amount: document.getElementById("tx-amount").value,
    });
    say("tx-msg", "Transfer completed");
    await loadDashboard();
  } catch (e) { say("tx-msg", e.message, false); }
}

async function doLogout() {
  await api("POST", "/api/logout", {});
  location.href = "/";
}

async function loadDashboard() {
  let me;
  try { me = (await api("GET", "/api/me")).user; }
  catch (_) { location.href = "/"; return; }
  document.getElementById("who").textContent = `${me.display_name} (@${me.username}, ${me.role})`;
  const accts = (await api("GET", "/api/accounts")).accounts;
  const at = document.getElementById("accounts");
  at.innerHTML = "";
  const sel = document.getElementById("tx-from");
  sel.innerHTML = "";
  for (const a of accts) {
    const tx = (await api("GET", `/api/accounts/${a.id}/transactions`)).transactions;
    at.insertAdjacentHTML("beforeend", `<div class="acct"><div><b>${esc(a.label)}</b>
      <span class="muted">${esc(a.number)} &middot; id ${a.id}</span></div>
      <div class="bal">RM ${a.balance.toFixed(2)}</div>
      <ul class="tx">${tx.map(t => `<li>${esc(t.description)} <span>${t.amount.toFixed(2)}</span></li>`).join("")}</ul></div>`);
    sel.insertAdjacentHTML("beforeend", `<option value="${a.id}">${esc(a.number)}</option>`);
  }
  const creds = (await api("GET", "/api/credentials")).credentials;
  const ct = document.getElementById("passkeys");
  ct.innerHTML = creds.map(c => `<tr data-testid="cred-row"><td>${esc(c.name)}</td>
    <td class="mono">${esc(c.id.slice(0, 12))}&hellip;</td>
    <td>${c.backup_eligible ? "synced" : "device-bound"}</td>
    <td><button class="link" onclick="renamePasskey('${esc(c.id)}')">rename</button>
        <button class="link danger" onclick="deletePasskey('${esc(c.id)}')">remove</button></td></tr>`).join("");
  document.getElementById("admin-link").style.display = me.role === "admin" ? "inline" : "none";
}

async function loadAdmin() {
  try {
    const users = (await api("GET", "/api/admin/users")).users;
    document.getElementById("users").innerHTML = users.map(u => `<tr><td>${u.id}</td>
      <td>${esc(u.username)}</td><td>${esc(u.email)}</td><td>${esc(u.role)}</td>
      <td>${u.credential_count}</td><td>${u.locked ? "locked" : "active"}</td></tr>`).join("");
  } catch (e) { say("ad-msg", e.message, false); }
}
