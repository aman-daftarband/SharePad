const shell = document.getElementById("editor-shell");
const padId = shell.dataset.padId;
const titleInput = document.getElementById("pad-title");
const tagsInput = document.getElementById("pad-tags");
const editorEl = document.getElementById("note-editor");
const previewEl = document.getElementById("markdown-preview");
const panesEl = document.getElementById("editor-panes");
const saveStatusEl = document.getElementById("save-status");
const collabStatusEl = document.getElementById("collab-status");
const wordStatsEl = document.getElementById("word-stats");

const modeSelect = document.getElementById("editor-mode");

const urlParams = new URLSearchParams(window.location.search);
const shareToken = urlParams.get("share") || "";

let cm = null;
let suppressChange = false;
let ydoc = null;
let ytext = null;

if (window.CodeMirror) {
  cm = CodeMirror.fromTextArea(editorEl, {
    mode: "markdown",
    lineNumbers: true,
    lineWrapping: true,
    tabSize: 2,
    indentWithTabs: false,
    extraKeys: {
      "Ctrl-S": () => savePad(true),
      "Cmd-S": () => savePad(true),
    },
  });
  cm.on("change", (inst, changeObj) => {
    if (suppressChange) return;
    if (ydoc && ytext && changeObj) {
      const doc = inst.getDoc();
      const index = doc.indexFromPos(changeObj.from);
      const removedLen = changeObj.removed.join("\n").length;
      const inserted = changeObj.text.join("\n");
      ydoc.transact(() => {
        if (removedLen > 0) ytext.delete(index, removedLen);
        if (inserted.length > 0) ytext.insert(index, inserted);
      }, "local");
    }
    updateStats();
    scheduleSave();
  });
}

if (modeSelect) {
  modeSelect.addEventListener("change", () => {
    if (!cm) return;
    const val = modeSelect.value;
    cm.setOption("mode", val === "null" ? null : val);
  });
}

function getEditorText() {
  return cm ? cm.getValue() : editorEl.value;
}

function setEditorText(text, preserveCursor = false) {
  if (cm) {
    const cursor = preserveCursor ? cm.getCursor() : null;
    suppressChange = true;
    cm.setValue(text);
    if (cursor) cm.setCursor(cursor);
    suppressChange = false;
  } else {
    editorEl.value = text;
  }
}

function setEditorReadOnly(readOnly) {
  if (cm) {
    cm.setOption("readOnly", readOnly);
  } else {
    editorEl.readOnly = readOnly;
    editorEl.disabled = readOnly;
  }
}

let cryptoKey = null;
let keyB64 = null;
let padSaltB64 = null;
let padKdfAlgo = "pbkdf2";
let padIterations = 600000;
let currentVersion = 1;
let userRole = "edit";
let saveTimer = null;
let socket = null;
let previewOpen = false;

function openModal(id) {
  document.getElementById(id).classList.add("open");
}
function closeModal(id) {
  document.getElementById(id).classList.remove("open");
}
window.closeModal = closeModal;

function extractHashKey() {
  const hash = window.location.hash || "";
  const match = hash.match(/k=([A-Za-z0-9_-]+)/);
  return match ? match[1] : null;
}

function updateStats() {
  const text = getEditorText();
  const words = text.trim() ? text.trim().split(/\s+/).length : 0;
  wordStatsEl.textContent = `${words} words · ${text.length} characters`;
  if (previewOpen) renderMarkdown();
}

function renderMarkdown() {
  const raw = getEditorText();
  if (window.marked && window.DOMPurify) {
    previewEl.innerHTML = DOMPurify.sanitize(marked.parse(raw));
  } else {
    previewEl.textContent = raw;
  }
}

function setSaveStatus(text, isWarning = false) {
  saveStatusEl.textContent = text;
  saveStatusEl.className = "badge " + (isWarning ? "badge-warning" : "badge-success");
}

function initCRDT(initialText) {
  if (!window.Y || ydoc) return;
  ydoc = new window.Y.Doc();
  ytext = ydoc.getText("content");
  if (initialText) {
    ydoc.transact(() => {
      ytext.insert(0, initialText);
    }, "init");
  }
  ytext.observe((_, transaction) => {
    if (transaction.origin !== "remote") return;
    const synced = ytext.toString();
    if (getEditorText() !== synced) {
      setEditorText(synced, true);
      updateStats();
      setSaveStatus("⚡ CRDT Synced");
    }
  });
  ydoc.on("update", async (updateBytes, origin) => {
    if (origin !== "local" || !cryptoKey || !socket || !socket.connected || userRole === "read") return;
    try {
      const enc = await SharePadCrypto.encryptBytes(updateBytes, cryptoKey);
      socket.emit("crdt_update", {
        pad_id: padId,
        share_token: shareToken || null,
        ciphertext: enc.ciphertext,
        iv: enc.iv,
      });
    } catch (_) {}
  });
}

window.addEventListener("yjs-ready", () => {
  if (cryptoKey && !ydoc) {
    initCRDT(getEditorText());
  }
});

async function decryptPadData(pad) {
  const plaintext = await SharePadCrypto.decryptText(pad.ciphertext, pad.iv, cryptoKey);
  setEditorText(plaintext, false);
  initCRDT(plaintext);
  if (pad.title_ciphertext && pad.title_iv) {
    try {
      titleInput.value = await SharePadCrypto.decryptText(pad.title_ciphertext, pad.title_iv, cryptoKey);
    } catch (_) {}
  }
  if (pad.tags_ciphertext && pad.tags_iv) {
    try {
      tagsInput.value = await SharePadCrypto.decryptText(pad.tags_ciphertext, pad.tags_iv, cryptoKey);
    } catch (_) {}
  }
  updateStats();
}

async function loadPad() {
  const query = shareToken ? `?share=${encodeURIComponent(shareToken)}` : "";
  let data = null;
  let loadedOffline = false;

  try {
    const res = await fetch(`/api/pads/${padId}${query}`);
    data = await res.json();
    if (!res.ok) {
      setSaveStatus("⚠️ " + (data.error || "Unavailable"), true);
      setEditorReadOnly(true);
      titleInput.disabled = true;
      showToast(data.error || "Could not load pad");
      return;
    }
    if (window.SharePadOffline && !data.self_destructed) {
      SharePadOffline.cachePad(padId, data);
    }
  } catch (_) {
    if (window.SharePadOffline) {
      data = await SharePadOffline.getCachedPad(padId);
    }
    if (!data) {
      setSaveStatus("📴 Offline (Not Cached)", true);
      setEditorReadOnly(true);
      titleInput.disabled = true;
      showToast("Offline and this pad has not been cached yet");
      return;
    }
    loadedOffline = true;
    showToast("📴 Loaded encrypted pad from offline cache");
  }

  const pad = data.pad;
  userRole = data.role;
  currentVersion = pad.version;
  padSaltB64 = pad.salt;
  padKdfAlgo = pad.kdf_algo || "pbkdf2";
  padIterations = pad.kdf_iterations || (padKdfAlgo === "argon2id" ? 3 : 600000);

  if (userRole === "read") {
    setEditorReadOnly(true);
    titleInput.readOnly = true;
    tagsInput.readOnly = true;
    const saveBtn = document.getElementById("btn-save");
    if (saveBtn) saveBtn.disabled = true;
    setSaveStatus("👁️ Read-only");
  }

  if (data.self_destructed) {
    showToast("🔥 Self-destructing note: this pad has been deleted from the server.");
  }

  const favBtn = document.getElementById("btn-favorite");
  if (favBtn && data.is_favorite) favBtn.textContent = "★";

  keyB64 = extractHashKey();
  if (keyB64) {
    try {
      cryptoKey = await SharePadCrypto.importKey(keyB64);
      await decryptPadData(pad);
      initSocket();
      return;
    } catch (err) {
      showToast("Invalid decryption key in URL");
    }
  }

  if (pad.has_password) {
    setEditorReadOnly(true);
    openModal("password-modal");
    document.getElementById("unlock-form").onsubmit = async (e) => {
      e.preventDefault();
      const pw = document.getElementById("unlock-password").value;
      try {
        const saltBytes = SharePadCrypto.fromBase64Url(padSaltB64);
        cryptoKey = await SharePadCrypto.deriveKeyFromPassword(pw, saltBytes, padIterations, padKdfAlgo);
        await decryptPadData(pad);
        setEditorReadOnly(userRole === "read");
        setSaveStatus(userRole === "read" ? "👁️ Read-only" : "🔒 Encrypted");
        closeModal("password-modal");
        initSocket();
        showToast("Pad decrypted");
      } catch (_) {
        showToast("Incorrect passphrase or corrupted ciphertext");
      }
    };
  } else if (!keyB64) {
    // Check if an ECDH wrapped key exists for the logged-in user
    try {
      const wkRes = await fetch(`/api/pads/${padId}/wrapped-key`);
      if (wkRes.ok) {
        const wkData = await wkRes.json();
        const myKeysRes = await fetch("/api/auth/keys");
        const myKeys = await myKeysRes.json();
        if (myKeys.has_keys) {
          setEditorReadOnly(true);
          document.getElementById("unlock-modal-title").textContent = "🔐 Unlock Shared Pad (ECDH)";
          document.getElementById("unlock-modal-label").textContent = "Enter your ECDH keypair passphrase";
          openModal("password-modal");
          document.getElementById("unlock-form").onsubmit = async (e) => {
            e.preventDefault();
            const pw = document.getElementById("unlock-password").value;
            try {
              const saltBytes = SharePadCrypto.fromBase64Url(myKeys.ecdh_salt);
              const wrapKey = await SharePadCrypto.deriveKeyFromPassword(pw, saltBytes, 600000);
              const privJwkStr = await SharePadCrypto.decryptText(
                myKeys.ecdh_private_key_enc,
                myKeys.ecdh_private_iv,
                wrapKey
              );
              const privKey = await crypto.subtle.importKey(
                "jwk",
                JSON.parse(privJwkStr),
                { name: "ECDH", namedCurve: "P-256" },
                false,
                ["deriveKey"]
              );
              const sharedAes = await SharePadCrypto.deriveSharedAESKey(
                privKey,
                JSON.parse(wkData.user_share.sender_public_key)
              );
              keyB64 = await SharePadCrypto.decryptText(
                wkData.user_share.wrapped_key_ciphertext,
                wkData.user_share.wrapped_key_iv,
                sharedAes
              );
              cryptoKey = await SharePadCrypto.importKey(keyB64);
              await decryptPadData(pad);
              setEditorReadOnly(userRole === "read");
              setSaveStatus(userRole === "read" ? "👁️ Read-only" : "🔒 Encrypted");
              closeModal("password-modal");
              initSocket();
              showToast("Shared pad decrypted via ECDH");
            } catch (_) {
              showToast("Incorrect ECDH passphrase");
            }
          };
          return;
        }
      }
    } catch (_) {}
    setEditorReadOnly(true);
    setSaveStatus("🔑 Missing Key", true);
    showToast("Missing decryption key in URL fragment (#k=...)");
  }
}

let isSaving = false;
let pendingSave = false;
let pendingSaveVersion = false;

async function savePad(saveVersion = false) {
  if (!cryptoKey) {
    showToast("Cannot save: pad is locked or missing decryption key");
    return;
  }
  if (userRole === "read") return;
  clearTimeout(saveTimer);
  if (isSaving) {
    pendingSave = true;
    pendingSaveVersion = pendingSaveVersion || saveVersion;
    return;
  }
  isSaving = true;
  setSaveStatus("⏳ Encrypting & saving...", true);
  try {
    const encBody = await SharePadCrypto.encryptText(getEditorText(), cryptoKey);
    const encTitle = await SharePadCrypto.encryptText(titleInput.value || "Untitled Note", cryptoKey);
    const tagsVal = tagsInput.value.trim();
    const encTags = tagsVal ? await SharePadCrypto.encryptText(tagsVal, cryptoKey) : null;

    const payload = {
      ciphertext: encBody.ciphertext,
      iv: encBody.iv,
      salt: padSaltB64,
      title_ciphertext: encTitle.ciphertext,
      title_iv: encTitle.iv,
      tags_ciphertext: encTags ? encTags.ciphertext : null,
      tags_iv: encTags ? encTags.iv : null,
      expected_version: currentVersion,
      save_version: saveVersion,
    };

    const query = shareToken ? `?share=${encodeURIComponent(shareToken)}` : "";
    let res;
    try {
      res = await fetch(`/api/pads/${padId}${query}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
    } catch (netErr) {
      if (window.SharePadOffline) {
        await SharePadOffline.queueSave(padId, `/api/pads/${padId}${query}`, payload);
        setSaveStatus("📴 Queued Offline", true);
        showToast("Offline: encrypted note queued in IndexedDB");
        return;
      }
      throw netErr;
    }
    const data = await res.json();
    if (res.status === 409) {
      currentVersion = data.current_version;
      setSaveStatus("⚠️ Retrying save...", true);
      isSaving = false;
      return savePad(saveVersion);
    }
    if (!res.ok) {
      setSaveStatus("⚠️ Save failed", true);
      showToast(data.error || "Save failed");
      return;
    }

    currentVersion = data.pad.version;
    setSaveStatus("🔒 Encrypted & Saved");

    if (socket && socket.connected) {
      socket.emit("pad_update", {
        pad_id: padId,
        share_token: shareToken || null,
        ciphertext: encBody.ciphertext,
        iv: encBody.iv,
        salt: padSaltB64,
        title_ciphertext: encTitle.ciphertext,
        title_iv: encTitle.iv,
        version: currentVersion,
      });
    }
  } catch (err) {
    setSaveStatus("⚠️ Error", true);
    showToast("Encryption/save error: " + err.message);
  } finally {
    isSaving = false;
    if (pendingSave) {
      const nextVer = pendingSaveVersion;
      pendingSave = false;
      pendingSaveVersion = false;
      savePad(nextVer);
    }
  }
}

function scheduleSave() {
  if (userRole === "read") return;
  setSaveStatus("✎ Unsaved changes", true);
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => savePad(false), 1200);
}

function initSocket() {
  if (!window.io) return;
  socket = io();
  socket.on("connect", () => {
    socket.emit("join_pad", { pad_id: padId, share_token: shareToken || null });
    socket.emit("crdt_sync_request", { pad_id: padId, share_token: shareToken || null });
  });
  socket.on("presence_update", (data) => {
    if (data.pad_id === padId) {
      collabStatusEl.textContent = `👥 ${data.active_users} online`;
    }
  });
  socket.on("crdt_sync_request", async (data) => {
    if (!ydoc || !cryptoKey || data.pad_id !== padId || userRole === "read") return;
    try {
      const stateUpdate = window.Y.encodeStateAsUpdate(ydoc);
      const enc = await SharePadCrypto.encryptBytes(stateUpdate, cryptoKey);
      socket.emit("crdt_update", {
        pad_id: padId,
        share_token: shareToken || null,
        ciphertext: enc.ciphertext,
        iv: enc.iv,
      });
    } catch (_) {}
  });
  socket.on("crdt_remote_update", async (data) => {
    if (!ydoc || !cryptoKey || data.pad_id !== padId) return;
    try {
      const updateBytes = await SharePadCrypto.decryptBytes(data.ciphertext, data.iv, cryptoKey);
      window.Y.applyUpdate(ydoc, updateBytes, "remote");
    } catch (_) {}
  });
  socket.on("pad_remote_update", async (data) => {
    if (ydoc || !cryptoKey || data.pad_id !== padId) return;
    try {
      const remoteText = await SharePadCrypto.decryptText(data.ciphertext, data.iv, cryptoKey);
      if (getEditorText() !== remoteText) {
        setEditorText(remoteText, true);
        updateStats();
      }
      if (data.title_ciphertext && data.title_iv) {
        titleInput.value = await SharePadCrypto.decryptText(data.title_ciphertext, data.title_iv, cryptoKey);
      }
      if (data.version) currentVersion = data.version;
      setSaveStatus("⚡ Synced");
    } catch (_) {}
  });
}

if (!cm) {
  editorEl.addEventListener("input", () => {
    updateStats();
    scheduleSave();
  });
}
titleInput.addEventListener("input", scheduleSave);
tagsInput.addEventListener("input", scheduleSave);

document.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") {
    e.preventDefault();
    savePad(true);
  }
});

document.getElementById("btn-save").addEventListener("click", () => {
  savePad(true);
});

document.getElementById("btn-preview").addEventListener("click", () => {
  previewOpen = !previewOpen;
  previewEl.style.display = previewOpen ? "block" : "none";
  panesEl.classList.toggle("split", previewOpen);
  if (previewOpen) renderMarkdown();
});

document.getElementById("btn-fullscreen").addEventListener("click", () => {
  shell.classList.toggle("fullscreen");
  if (cm) setTimeout(() => cm.refresh(), 50);
});

function downloadFile(filename, content) {
  const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}

document.getElementById("btn-export-txt").addEventListener("click", () => {
  downloadFile(`${titleInput.value || padId}.txt`, getEditorText());
});
document.getElementById("btn-export-md").addEventListener("click", () => {
  downloadFile(`${titleInput.value || padId}.md`, getEditorText());
});
document.getElementById("btn-export-pdf").addEventListener("click", () => {
  renderMarkdown();
  window.print();
});

document.getElementById("btn-favorite").addEventListener("click", async () => {
  const res = await fetch(`/api/pads/${padId}/favorite`, { method: "POST" });
  if (res.status === 401) {
    showToast("Sign in to favorite pads");
    return;
  }
  const data = await res.json();
  if (res.ok) {
    document.getElementById("btn-favorite").textContent = data.is_favorite ? "★" : "☆";
  }
});

document.getElementById("btn-duplicate").addEventListener("click", async () => {
  const res = await fetch(`/api/pads/${padId}/duplicate`, { method: "POST" });
  const data = await res.json();
  if (res.ok) {
    const hash = keyB64 ? `#k=${keyB64}` : "";
    window.location.href = `/pad/${data.pad.pad_id}${hash}`;
  } else {
    showToast(data.error || "Duplicate failed");
  }
});

document.getElementById("btn-delete").addEventListener("click", async () => {
  if (!confirm("Permanently delete this encrypted pad?")) return;
  const res = await fetch(`/api/pads/${padId}`, { method: "DELETE" });
  if (res.ok) {
    window.location.href = "/";
  } else {
    const data = await res.json();
    showToast(data.error || "Delete failed");
  }
});

// Share modal
async function loadShares() {
  const res = await fetch(`/api/pads/${padId}/share`);
  const listEl = document.getElementById("share-links-list");
  if (!res.ok) {
    listEl.innerHTML = `<p style="color:var(--text-muted)">Only the owner can manage share links.</p>`;
    return;
  }
  const data = await res.json();
  const shares = data.shares || [];
  if (!shares.length) {
    listEl.innerHTML = `<p style="color:var(--text-muted)">No share links yet.</p>`;
    return;
  }
  listEl.innerHTML = shares.map((s) => {
    const fullUrl = `${window.location.origin}/pad/${padId}?share=${s.share_token}${keyB64 ? `#k=${keyB64}` : ""}`;
    return `
      <div class="card" style="padding:0.75rem;">
        <div style="display:flex; justify-content:space-between; align-items:center;">
          <span class="badge">${s.permission.toUpperCase()} · ${s.is_active ? "Active" : "Revoked/Expired"}</span>
          ${s.is_active ? `<button class="btn btn-sm btn-danger" onclick="revokeShare(${s.id})">Revoke</button>` : ""}
        </div>
        ${s.is_active ? `<input class="input" style="margin-top:0.5rem; font-size:0.8rem;" readonly value="${fullUrl}" onclick="this.select(); navigator.clipboard?.writeText(this.value); showToast('Link copied');" />` : ""}
      </div>
    `;
  }).join("");
}

window.revokeShare = async (shareId) => {
  const res = await fetch(`/api/pads/${padId}/share/${shareId}`, { method: "DELETE" });
  if (res.ok) {
    showToast("Share link revoked");
    loadShares();
  }
};

document.getElementById("btn-share").addEventListener("click", () => {
  openModal("share-modal");
  loadShares();
});

document.getElementById("create-share-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const permission = document.getElementById("share-permission").value;
  const expiry = document.getElementById("share-expiry").value;
  const res = await fetch(`/api/pads/${padId}/share`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      permission,
      expires_in_hours: expiry ? Number(expiry) : null,
    }),
  });
  if (res.ok) {
    showToast("Share link created");
    loadShares();
  } else {
    const data = await res.json();
    showToast(data.error || "Failed to create share link");
  }
});

// ECDH Account-to-Account Share
document.getElementById("share-user-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!keyB64) {
    showToast("Direct user sharing requires a Key-Link pad key");
    return;
  }
  const username = document.getElementById("share-username").value.trim();
  const permission = document.getElementById("share-user-permission").value;
  const pw = document.getElementById("share-user-passphrase").value;
  try {
    const [myRes, peerRes] = await Promise.all([
      fetch("/api/auth/keys"),
      fetch(`/api/auth/public-key/${encodeURIComponent(username)}`),
    ]);
    const myKeys = await myRes.json();
    const peerData = await peerRes.json();
    if (!myKeys.has_keys) {
      showToast("Generate your ECDH keypair in Settings first");
      return;
    }
    if (!peerRes.ok) {
      showToast(peerData.error || "Recipient has no ECDH key");
      return;
    }
    const saltBytes = SharePadCrypto.fromBase64Url(myKeys.ecdh_salt);
    const wrapKey = await SharePadCrypto.deriveKeyFromPassword(pw, saltBytes, 600000);
    const privJwkStr = await SharePadCrypto.decryptText(
      myKeys.ecdh_private_key_enc,
      myKeys.ecdh_private_iv,
      wrapKey
    );
    const privKey = await crypto.subtle.importKey(
      "jwk",
      JSON.parse(privJwkStr),
      { name: "ECDH", namedCurve: "P-256" },
      false,
      ["deriveKey"]
    );
    const sharedAes = await SharePadCrypto.deriveSharedAESKey(
      privKey,
      JSON.parse(peerData.ecdh_public_key)
    );
    const wrapped = await SharePadCrypto.encryptText(keyB64, sharedAes);
    const res = await fetch(`/api/pads/${padId}/share-user`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username,
        permission,
        wrapped_key_ciphertext: wrapped.ciphertext,
        wrapped_key_iv: wrapped.iv,
        sender_public_key: myKeys.ecdh_public_key,
      }),
    });
    if (res.ok) {
      showToast(`Shared encrypted pad with @${username}`);
      e.target.reset();
    } else {
      const d = await res.json();
      showToast(d.error || "User share failed");
    }
  } catch (_) {
    showToast("Failed to unwrap your ECDH key (wrong passphrase?)");
  }
});

// Attachments modal
async function loadAttachments() {
  const listEl = document.getElementById("attachments-list");
  const query = shareToken ? `?share=${encodeURIComponent(shareToken)}` : "";
  const res = await fetch(`/api/pads/${padId}/attachments${query}`);
  const data = await res.json();
  if (!res.ok) {
    listEl.innerHTML = `<p style="color:var(--text-muted)">Could not load attachments.</p>`;
    return;
  }
  const items = data.attachments || [];
  if (!items.length) {
    listEl.innerHTML = `<p style="color:var(--text-muted)">No encrypted attachments yet.</p>`;
    return;
  }
  listEl.innerHTML = "";
  for (const att of items) {
    let fname = att.attachment_id;
    if (cryptoKey) {
      try {
        fname = await SharePadCrypto.decryptText(att.filename_ciphertext, att.filename_iv, cryptoKey);
      } catch (_) {}
    }
    const row = document.createElement("div");
    row.className = "card";
    row.style.cssText = "padding:0.65rem; display:flex; justify-content:space-between; align-items:center; gap:0.5rem;";
    row.innerHTML = `
      <div><strong>${fname}</strong> <span style="font-size:0.78rem; color:var(--text-muted);">(${Math.round(att.size_bytes / 1024)} KB)</span></div>
      <div style="display:flex; gap:0.35rem;">
        <button class="btn btn-sm btn-primary" type="button">Decrypt</button>
        ${userRole !== "read" ? `<button class="btn btn-sm btn-danger" type="button">🗑</button>` : ""}
      </div>
    `;
    const btns = row.querySelectorAll("button");
    btns[0].onclick = async () => {
      if (!cryptoKey) return;
      const bytes = await SharePadCrypto.decryptBytes(att.ciphertext, att.iv, cryptoKey);
      const blob = new Blob([bytes], { type: att.mime_type });
      const url = URL.createObjectURL(blob);
      const prev = document.getElementById("attachment-preview");
      if (att.mime_type.startsWith("image/")) {
        prev.innerHTML = `<img src="${url}" alt="${fname}" style="max-width:100%; border-radius:8px; margin-top:0.5rem;" />`;
      } else {
        const a = document.createElement("a");
        a.href = url;
        a.download = fname;
        a.click();
      }
    };
    if (btns[1]) {
      btns[1].onclick = async () => {
        const delRes = await fetch(`/api/pads/${padId}/attachments/${att.attachment_id}${query}`, { method: "DELETE" });
        if (delRes.ok) {
          showToast("Attachment deleted");
          loadAttachments();
        }
      };
    }
    listEl.appendChild(row);
  }
}

document.getElementById("btn-attachments").addEventListener("click", () => {
  openModal("attachments-modal");
  document.getElementById("attachment-preview").innerHTML = "";
  loadAttachments();
});

document.getElementById("upload-attachment-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!cryptoKey || userRole === "read") return;
  const file = document.getElementById("attachment-file").files[0];
  if (!file) return;
  if (file.size > 25 * 1024 * 1024) {
    showToast("File exceeds 25 MB limit");
    return;
  }
  const bytes = new Uint8Array(await file.arrayBuffer());
  const encFile = await SharePadCrypto.encryptBytes(bytes, cryptoKey);
  const encName = await SharePadCrypto.encryptText(file.name, cryptoKey);
  const query = shareToken ? `?share=${encodeURIComponent(shareToken)}` : "";
  const res = await fetch(`/api/pads/${padId}/attachments${query}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      filename_ciphertext: encName.ciphertext,
      filename_iv: encName.iv,
      mime_type: file.type || "application/octet-stream",
      ciphertext: encFile.ciphertext,
      iv: encFile.iv,
      size_bytes: file.size,
    }),
  });
  if (res.ok) {
    showToast("Encrypted attachment uploaded");
    e.target.reset();
    loadAttachments();
  } else {
    const d = await res.json();
    showToast(d.error || "Upload failed");
  }
});

function computeLineDiff(oldText, newText) {
  const a = oldText.split("\n");
  const b = newText.split("\n");
  const m = a.length, n = b.length;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      dp[i][j] = a[i] === b[j] ? 1 + dp[i + 1][j + 1] : Math.max(dp[i + 1][j], dp[i][j + 1]);
    }
  }
  const ops = [];
  let i = 0, j = 0;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      ops.push({ type: "ctx", text: a[i] });
      i++; j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      ops.push({ type: "del", text: a[i] });
      i++;
    } else {
      ops.push({ type: "add", text: b[j] });
      j++;
    }
  }
  while (i < m) ops.push({ type: "del", text: a[i++] });
  while (j < n) ops.push({ type: "add", text: b[j++] });
  return ops;
}

window.diffVersion = async (versionNumber, ciphertext, iv) => {
  if (!cryptoKey) return;
  try {
    const oldText = await SharePadCrypto.decryptText(ciphertext, iv, cryptoKey);
    const currentText = getEditorText();
    const ops = computeLineDiff(oldText, currentText);
    const diffView = document.getElementById("version-diff-view");
    const diffTitle = document.getElementById("diff-title");
    const diffContent = document.getElementById("diff-content");
    diffTitle.textContent = `Diff: Version ${versionNumber} → Current`;
    diffContent.innerHTML = "";
    ops.forEach((op) => {
      const line = document.createElement("div");
      line.className = `diff-line diff-${op.type}`;
      const prefix = op.type === "add" ? "+ " : op.type === "del" ? "- " : "  ";
      line.textContent = prefix + op.text;
      diffContent.appendChild(line);
    });
    diffView.style.display = "block";
  } catch (_) {
    showToast("Could not decrypt this version with current key");
  }
};

// Versions modal
document.getElementById("btn-versions").addEventListener("click", async () => {
  openModal("versions-modal");
  document.getElementById("version-diff-view").style.display = "none";
  const listEl = document.getElementById("versions-list");
  const res = await fetch(`/api/pads/${padId}/versions`);
  const data = await res.json();
  if (!res.ok) {
    listEl.innerHTML = `<p style="color:var(--text-muted)">Could not load versions.</p>`;
    return;
  }
  const versions = data.versions || [];
  listEl.innerHTML = versions.map((v) => `
    <div class="card" style="padding:0.75rem; display:flex; justify-content:space-between; align-items:center; gap:0.5rem;">
      <div>
        <strong>Version ${v.version_number}</strong>
        <div style="font-size:0.8rem; color:var(--text-muted);">${new Date(v.created_at).toLocaleString()}</div>
      </div>
      <div style="display:flex; gap:0.4rem;">
        <button class="btn btn-sm" onclick='diffVersion(${v.version_number}, ${JSON.stringify(v.ciphertext)}, ${JSON.stringify(v.iv)})'>Diff</button>
        <button class="btn btn-sm btn-primary" onclick='restoreVersion(${JSON.stringify(v.ciphertext)}, ${JSON.stringify(v.iv)})'>Restore</button>
      </div>
    </div>
  `).join("");
});

window.restoreVersion = async (ciphertext, iv) => {
  if (!cryptoKey) return;
  try {
    const restored = await SharePadCrypto.decryptText(ciphertext, iv, cryptoKey);
    setEditorText(restored, false);
    if (ydoc && ytext) {
      ydoc.transact(() => {
        ytext.delete(0, ytext.length);
        ytext.insert(0, restored);
      }, "local");
    }
    updateStats();
    await savePad(false);
    closeModal("versions-modal");
    showToast("Version restored");
  } catch (_) {
    showToast("Could not decrypt this version with current key");
  }
};

loadPad();
