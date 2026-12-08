const BASE_PREFIX = (location.pathname.match(/^(\/d\/[^/]+)/)?.[1]) || '';
const E2EE_SALT_BYTES = new TextEncoder().encode('strain-e2e-salt-v1');
const E2EE_INFO_BYTES = new TextEncoder().encode('strain-e2e-aesgcm-v1');
const E2EE_AAD_STR = 'strain-e2e-v1';
const E2EE_AAD_BYTES = new TextEncoder().encode(E2EE_AAD_STR);
const E2EE_DB_NAME = 'strain-e2e-db';
const E2EE_STORE_NAME = 'keys';
const E2EE_KEY_ID = 'active_e2e_key';
const IMAGE_EXTS = new Set(['png', 'jpg', 'jpeg', 'webp', 'gif', 'svg', 'bmp']);

const state = {
  authenticated: false,
  overview: null,
  activeJobId: null,
  jobTimer: null,
  tmuxSocket: null,
  wsPingTimer: null,
  artifacts: [],
  qrUrls: new Set(),
  mediaUrls: new Set(),
  deferredInstallPrompt: null,
  lastPairTarget: 'auto',
  laptopPath: null,
  laptopParent: null,
  filesMode: 'browse',
  editingFilePath: null,
  cipherLoopTimer: null,
  e2eKey: null,
  fromRelay: false,
  e2eRequired: false,
  cameraTimer: null,
  cameraBusy: false,
  lastCameraBlob: null,
  mediaDownloadPath: null,
  mediaDownloadName: null,
  telemetryFocus: null,
};

function withBase(url) {
  if (!url || !url.startsWith('/')) return url;
  if (BASE_PREFIX && url.startsWith(BASE_PREFIX + '/')) return url;
  return `${BASE_PREFIX}${url}`;
}

function canUseE2EE() {
  return Boolean(window.isSecureContext && window.crypto?.subtle);
}

function bytesToB64(bytes) {
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function openE2EDb() {
  if (typeof indexedDB === 'undefined') return Promise.resolve(null);
  return new Promise((resolve) => {
    try {
      const req = indexedDB.open(E2EE_DB_NAME, 1);
      req.onupgradeneeded = () => {
        if (!req.result.objectStoreNames.contains(E2EE_STORE_NAME)) {
          req.result.createObjectStore(E2EE_STORE_NAME);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
}

async function loadPersistedE2EKey() {
  const db = await openE2EDb();
  if (!db) return null;
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(E2EE_STORE_NAME, 'readonly');
      const getReq = tx.objectStore(E2EE_STORE_NAME).get(E2EE_KEY_ID);
      getReq.onsuccess = () => resolve(getReq.result || null);
      getReq.onerror = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
}

async function savePersistedE2EKey(key) {
  const db = await openE2EDb();
  if (!db) return;
  await new Promise((resolve) => {
    try {
      const tx = db.transaction(E2EE_STORE_NAME, 'readwrite');
      if (key) tx.objectStore(E2EE_STORE_NAME).put(key, E2EE_KEY_ID);
      else tx.objectStore(E2EE_STORE_NAME).delete(E2EE_KEY_ID);
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    } catch {
      resolve();
    }
  });
}

async function deriveE2EKeyFromToken(token) {
  if (!canUseE2EE()) return null;
  const cleaned = String(token || '').trim();
  if (cleaned.length < 16) return null;
  const rawBytes = new TextEncoder().encode(cleaned);
  const baseKey = await crypto.subtle.importKey('raw', rawBytes, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: E2EE_SALT_BYTES, info: E2EE_INFO_BYTES },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function e2eEncryptEnvelope(key, payload) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plainBytes = new TextEncoder().encode(JSON.stringify(payload));
  const ctBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: E2EE_AAD_BYTES },
    key,
    plainBytes
  );
  return {
    v: 1,
    nonce: bytesToB64(iv),
    aad: E2EE_AAD_STR,
    ct: bytesToB64(new Uint8Array(ctBuf)),
  };
}

async function e2eDecryptEnvelope(key, envelope) {
  if (!envelope || Number(envelope.v) !== 1 || envelope.aad !== E2EE_AAD_STR) {
    throw new Error('Invalid E2EE response envelope');
  }
  const iv = b64ToBytes(envelope.nonce);
  const ct = b64ToBytes(envelope.ct);
  const plainBuf = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: E2EE_AAD_BYTES },
    key,
    ct
  );
  return JSON.parse(new TextDecoder().decode(plainBuf));
}

function updateTransportBadge() {
  const pill = document.getElementById('transport-pill');
  if (!pill) return;
  pill.classList.remove('ok', 'warn');
  if (state.e2eKey && state.fromRelay) {
    pill.textContent = 'E2EE · Relay';
    pill.classList.add('ok');
  } else if (state.e2eKey) {
    pill.textContent = 'E2EE · Direct';
    pill.classList.add('ok');
  } else if (state.fromRelay) {
    pill.textContent = 'Relay (Needs E2EE)';
    pill.classList.add('warn');
  } else {
    pill.textContent = 'Direct';
  }
}

const tabs = [...document.querySelectorAll('[role="tab"]')];
const panels = [...document.querySelectorAll('[role="tabpanel"]')];

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'text') node.textContent = String(v);
    else if (k === 'class') node.className = v;
    else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2), v);
    else if (v !== false && v !== null && v !== undefined) {
      node.setAttribute(k, v === true ? '' : String(v));
    }
  }
  for (const child of children) {
    if (typeof child === 'string') node.appendChild(document.createTextNode(child));
    else if (child) node.appendChild(child);
  }
  return node;
}

function setQrImage(imgEl, svgText) {
  if (!svgText) {
    imgEl.hidden = true;
    imgEl.removeAttribute('src');
    return false;
  }
  const blob = new Blob([svgText], { type: 'image/svg+xml' });
  const url = URL.createObjectURL(blob);
  const prev = imgEl.dataset.blobUrl;
  if (prev) {
    URL.revokeObjectURL(prev);
    state.qrUrls.delete(prev);
  }
  state.qrUrls.add(url);
  imgEl.dataset.blobUrl = url;
  imgEl.src = url;
  imgEl.hidden = false;
  return true;
}

function announce(msg) {
  if (typeof document.ariaNotify === 'function') {
    try {
      document.ariaNotify(msg);
      return;
    } catch {}
  }
  const region = document.getElementById('aria-announcer');
  if (region) region.textContent = msg;
}

function showToast(message) {
  if (document.getElementById('auth-dialog')?.open) {
    return;
  }
  const openDlg = document.querySelector('dialog[open]');
  const region = openDlg || document.getElementById('toast-region');
  for (const prev of document.querySelectorAll('.toast')) {
    prev.remove();
  }
  const id = `toast-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`;
  const toast = el('div', { id, class: 'toast' }, [el('span', { text: message })]);
  toast.setAttribute('popover', 'manual');

  const priorFocus = document.activeElement;
  const closeBtn = el('button', {
    type: 'button',
    class: 'btn secondary',
    popovertarget: id,
    popovertargetaction: 'hide',
    text: 'Close',
    onclick: () => dismiss(true),
  });
  toast.appendChild(closeBtn);
  region.appendChild(toast);

  if (typeof toast.showPopover === 'function') {
    try { toast.showPopover(); } catch { toast.classList.add(':popover-open'); }
  } else {
    toast.classList.add(':popover-open');
  }
  announce(message);

  let timer = setTimeout(() => dismiss(false), 5000);
  function dismiss(manual = false) {
    clearTimeout(timer);
    if (manual && toast.contains(document.activeElement)) {
      const nextToast = toast.nextElementSibling || toast.previousElementSibling;
      if (nextToast?.querySelector('button')) {
        nextToast.querySelector('button').focus();
      } else if (priorFocus instanceof HTMLElement && document.contains(priorFocus)) {
        priorFocus.focus();
      }
    }
    if (typeof toast.hidePopover === 'function' && toast.matches(':popover-open')) {
      try { toast.hidePopover(); } catch {}
    }
    toast.remove();
  }

  toast.addEventListener('focusin', () => clearTimeout(timer));
  toast.addEventListener('focusout', () => {
    timer = setTimeout(() => dismiss(false), 3000);
  });
}

async function fetchWithTimeout(url, opts = {}, timeoutMs = 15000) {
  const controller = new AbortController();
  const timer = setTimeout(
    () => controller.abort(new Error(`Request timed out after ${Math.round(timeoutMs / 1000)}s`)),
    timeoutMs
  );
  try {
    return await fetch(url, {
      credentials: 'same-origin',
      ...opts,
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timer);
  }
}

async function copyText(text) {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const container = document.querySelector('dialog[open]') || document.body;
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.className = 'visually-hidden';
  container.appendChild(ta);
  ta.focus();
  ta.select();
  if (typeof ta.setSelectionRange === 'function') {
    ta.setSelectionRange(0, text.length);
  }
  const ok = document.execCommand('copy');
  ta.remove();
  if (!ok) throw new Error('Clipboard copy unavailable on this origin.');
}

async function rawApiRequest(url, opts = {}) {
  const { timeoutMs = 15000, suppressAuthModal = false, ...rest } = opts;
  const method = String(rest.method || 'GET').toUpperCase();
  const headers = { 'Content-Type': 'application/json', ...(rest.headers || {}) };

  if (state.e2eKey) {
    const qIdx = url.indexOf('?');
    const cleanPath = qIdx >= 0 ? url.slice(0, qIdx) : url;
    const queryStr = qIdx >= 0 ? url.slice(qIdx + 1) : '';
    const bodyStr = typeof rest.body === 'string' ? rest.body : '';
    const bodyB64 = bodyStr ? bytesToB64(new TextEncoder().encode(bodyStr)) : '';
    const innerReq = {
      id: `${Date.now()}-${Math.random().toString(16).slice(2, 8)}`,
      ts: Date.now() / 1000,
      method,
      path: cleanPath,
      query: queryStr,
      headers: Object.entries(headers),
      body_b64: bodyB64,
    };
    const env = await e2eEncryptEnvelope(state.e2eKey, innerReq);
    const outerRes = await fetchWithTimeout(
      withBase('/api/v1/e2e/rpc'),
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(env),
      },
      timeoutMs
    );
    if (outerRes.status === 401) {
      state.e2eKey = null;
      await savePersistedE2EKey(null);
      state.authenticated = false;
      updateTransportBadge();
      updateAuthButton();
      if (!suppressAuthModal) openAuthDialog();
      throw new Error('Authentication required');
    }
    const respEnv = await outerRes.json().catch(() => null);
    if (!outerRes.ok) {
      throw new Error(respEnv?.detail || `E2EE request failed (${outerRes.status})`);
    }
    const innerRes = await e2eDecryptEnvelope(state.e2eKey, respEnv);
    const status = Number(innerRes.status || 500);
    const rawBytes = innerRes.body_b64 ? b64ToBytes(innerRes.body_b64) : new Uint8Array(0);
    const hdrMap = new Map();
    for (const pair of innerRes.headers || []) {
      if (Array.isArray(pair) && pair.length === 2) {
        hdrMap.set(String(pair[0]).toLowerCase(), String(pair[1]));
      }
    }
    if (status === 401) {
      state.e2eKey = null;
      await savePersistedE2EKey(null);
      state.authenticated = false;
      updateTransportBadge();
      updateAuthButton();
      if (!suppressAuthModal) openAuthDialog();
      throw new Error('Authentication required');
    }
    return { ok: status >= 200 && status < 300, status, bytes: rawBytes, headers: hdrMap };
  }

  const res = await fetchWithTimeout(
    withBase(url),
    {
      headers,
      ...rest,
    },
    timeoutMs
  );
  if (res.status === 401) {
    state.authenticated = false;
    updateAuthButton();
    if (!suppressAuthModal) openAuthDialog();
    throw new Error('Authentication required');
  }
  const buf = new Uint8Array(await res.arrayBuffer());
  const hdrMap = new Map();
  res.headers.forEach((v, k) => hdrMap.set(k.toLowerCase(), v));
  return { ok: res.ok, status: res.status, bytes: buf, headers: hdrMap };
}

async function api(url, opts = {}) {
  const res = await rawApiRequest(url, opts);
  const text = new TextDecoder().decode(res.bytes);
  let data = {};
  try {
    if (text) data = JSON.parse(text);
  } catch {
    data = {};
  }
  if (!res.ok) {
    throw new Error(data.detail || `Request failed (${res.status})`);
  }
  return data;
}

async function apiBlob(url, opts = {}) {
  const res = await rawApiRequest(url, opts);
  if (!res.ok) {
    const text = new TextDecoder().decode(res.bytes);
    let data = {};
    try {
      if (text) data = JSON.parse(text);
    } catch {}
    throw new Error(data.detail || `Request failed (${res.status})`);
  }
  const ct = res.headers.get('content-type') || 'application/octet-stream';
  return {
    blob: new Blob([res.bytes], { type: ct }),
    contentType: ct,
    headers: res.headers,
  };
}

/* Validation ARIA sync (:user-invalid + aria-describedby) */
function initAccessibleValidation() {
  const linkError = (field, shown) => {
    const errorId = field.dataset.error;
    if (!errorId) return;
    const ids = (field.getAttribute('aria-describedby') || '')
      .split(/\s+/)
      .filter((id) => id && id !== errorId);
    if (shown) ids.push(errorId);
    if (ids.length) field.setAttribute('aria-describedby', ids.join(' '));
    else field.removeAttribute('aria-describedby');
  };

  const supportsUserInvalid = CSS.supports('selector(:user-invalid)');
  const flagged = new WeakSet();
  const dirtyState = new WeakMap();

  const isFieldUserInvalid = (field) => {
    if (supportsUserInvalid) return field.matches(':user-invalid');
    const st = dirtyState.get(field);
    return Boolean(st?.hasInteracted && st?.hasBlurred && !field.checkValidity());
  };

  const syncAria = (field) => {
    if (!field?.matches?.('input, select, textarea')) return;
    const invalid = isFieldUserInvalid(field);
    if (!supportsUserInvalid) {
      field.classList.toggle('user-invalid-fallback', invalid);
      field.classList.toggle('user-valid-fallback', Boolean(dirtyState.get(field)?.hasInteracted && !invalid && field.value));
    }
    if (invalid) {
      field.setAttribute('aria-invalid', 'true');
      linkError(field, true);
      flagged.add(field);
    } else if (flagged.has(field) || field.getAttribute('aria-invalid') !== 'true') {
      field.setAttribute('aria-invalid', 'false');
      linkError(field, false);
      flagged.delete(field);
    }
  };

  document.querySelectorAll('input, select, textarea').forEach((node) => syncAria(node));
  document.addEventListener('blur', (e) => {
    const target = e.target;
    if (!target?.matches?.('input, select, textarea')) return;
    const st = dirtyState.get(target) || { hasInteracted: false, hasBlurred: false };
    st.hasBlurred = true;
    dirtyState.set(target, st);
    syncAria(target);
  }, true);
  document.addEventListener('input', (e) => {
    const target = e.target;
    if (!target?.matches?.('input, select, textarea')) return;
    const st = dirtyState.get(target) || { hasInteracted: false, hasBlurred: false };
    st.hasInteracted = true;
    dirtyState.set(target, st);
    syncAria(target);
  });
  document.addEventListener('change', (e) => syncAria(e.target), true);
  document.addEventListener('invalid', (e) => {
    const target = e.target;
    dirtyState.set(target, { hasInteracted: true, hasBlurred: true });
    syncAria(target);
  }, true);
  document.addEventListener('reset', (e) => {
    setTimeout(() => {
      for (const node of e.target.elements || []) {
        dirtyState.delete(node);
        node.classList.remove('user-invalid-fallback', 'user-valid-fallback');
        syncAria(node);
      }
    });
  }, true);
}

/* Native <dialog> fallback for Safari lacking closedby="any" */
function initDialogSupport() {
  for (const dialog of document.querySelectorAll('dialog')) {
    dialog.addEventListener('close', () => {
      const rv = dialog.returnValue;
      dialog.returnValue = '';
      if (dialog.id === 'auth-dialog' && rv !== 'authenticated') {
        document.getElementById('auth-error').textContent = '';
      }
    });
  }
  if (!('closedBy' in HTMLDialogElement.prototype)) {
    const outside = (e, dialog) => {
      const r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    for (const dialog of document.querySelectorAll('dialog[closedby="any"]')) {
      let pressedOutside = false;
      dialog.addEventListener('pointerdown', (e) => {
        pressedOutside = outside(e, dialog);
      });
      dialog.addEventListener('pointerup', (e) => {
        if (pressedOutside && outside(e, dialog)) dialog.close();
      });
    }
  }
}

function isDevConsoleVisible() {
  const cipherPanel = document.getElementById('panel-cipher');
  const devDetails = cipherPanel?.querySelector(':scope > details');
  return Boolean(cipherPanel && !cipherPanel.hidden && devDetails?.open);
}

function selectTab(tab, moveFocus = false) {
  for (const t of tabs) {
    const selected = t === tab;
    t.setAttribute('aria-selected', selected ? 'true' : 'false');
    t.setAttribute('tabindex', selected ? '0' : '-1');
  }
  const targetId = tab.dataset.panel;
  for (const p of panels) {
    p.hidden = p.id !== targetId;
  }
  if (moveFocus) tab.focus();
  try { tab.scrollIntoView({ block: 'nearest', inline: 'nearest' }); } catch {}

  stopCameraPeek();
  const camDlg = document.getElementById('camera-dialog');
  if (camDlg?.open) camDlg.close('switch-tab');
  if (targetId !== 'panel-cipher') {
    closeTmuxSocket();
    if (state.cipherLoopTimer) {
      clearInterval(state.cipherLoopTimer);
      state.cipherLoopTimer = null;
    }
  }

  if (!state.authenticated) return;
  if (targetId === 'panel-home') loadHomeApps();
  else if (targetId === 'panel-files') {
    if (state.filesMode === 'shots') loadScreenshots();
    else loadLaptopFs();
  } else if (targetId === 'panel-cipher') {
    loadCipherPanel();
    loadGitDiff();
    const sess = document.getElementById('session-select')?.value;
    if (sess && isDevConsoleVisible()) connectTmuxSocket(sess);
  } else if (targetId === 'panel-system') {
    loadMobileAndWg();
    loadRelayStatus();
    loadPrivacyStatus();
    loadPrivacyAudit();
    loadFeedback();
    loadLaptopProcesses();
    loadLaptopServices();
    loadProvision();
    loadWol();
  }
}

for (const tab of tabs) {
  tab.addEventListener('click', () => selectTab(tab));
  tab.addEventListener('keydown', (e) => {
    const idx = tabs.indexOf(tab);
    let next = idx;
    if (e.key === 'ArrowRight') next = (idx + 1) % tabs.length;
    else if (e.key === 'ArrowLeft') next = (idx - 1 + tabs.length) % tabs.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = tabs.length - 1;
    else return;
    e.preventDefault();
    selectTab(tabs[next], true);
  });
}

function openAuthDialog() {
  const dlg = document.getElementById('auth-dialog');
  document.getElementById('auth-error').textContent = '';
  if (!dlg.open) dlg.showModal();
}

function updateAuthButton() {
  const btn = document.getElementById('auth-btn');
  btn.textContent = state.authenticated ? 'Sign Out' : 'Unlock';
  btn.classList.toggle('primary', !state.authenticated);
  btn.classList.toggle('secondary', state.authenticated);
}

function confirmAction(message) {
  const dlg = document.getElementById('confirm-dialog');
  document.getElementById('confirm-message').textContent = message;
  return new Promise((resolve) => {
    const onClose = () => {
      const accepted = dlg.returnValue === 'confirm';
      dlg.returnValue = '';
      dlg.removeEventListener('close', onClose);
      resolve(accepted);
    };
    dlg.addEventListener('close', onClose);
    dlg.showModal();
  });
}

function openArtifactModal(title, meta, text, qrSvg = null) {
  document.getElementById('artifact-title').textContent = title;
  document.getElementById('artifact-meta').textContent = meta;
  document.getElementById('artifact-pre').textContent = text;
  const qrWrap = document.getElementById('artifact-qr-wrap');
  const qrImg = document.getElementById('artifact-qr-img');
  qrWrap.hidden = !setQrImage(qrImg, qrSvg);
  document.getElementById('artifact-dialog').showModal();
}

async function loadMeta() {
  try {
    const meta = await fetchWithTimeout(withBase('/api/v1/meta'), {}, 6000).then((r) => r.json());
    document.getElementById('api-version-pill').textContent = `API v${meta.api_version}`;
    document.getElementById('tls-pill').textContent = meta.tls_enabled ? 'HTTPS' : 'HTTP';
  } catch {}
}

function setAudioVitals(vol, muted) {
  const label = muted ? 'Muted' : (vol === null || vol === undefined ? '—' : `${vol}%`);
  document.getElementById('vital-vol').textContent = label;
  document.getElementById('meter-vol').value = muted || vol == null ? 0 : Math.min(100, Math.max(0, vol));
}

function renderOverview(data) {
  state.overview = data;
  const h = data.host;
  const m = data.metrics || {};
  const lanIp = h.network.lan_ips[0] || 'localhost';
  document.getElementById('host-subtitle').textContent = `${h.hostname} · ${lanIp}`;

  const cpuVal = Math.round(m.cpu_percent || 0);
  const ramVal = Math.round(m.memory_percent || 0);
  const diskVal = Math.round(m.disk_percent || 0);
  const gpu = m.gpu || {};
  document.getElementById('vital-cpu').textContent = `${cpuVal}%`;
  document.getElementById('vital-cpu-sub').textContent = m.cpu_cores ? `${m.cpu_cores} cores · tap to inspect` : 'Tap for top CPU apps';
  document.getElementById('meter-cpu').value = Math.min(100, Math.max(0, cpuVal));

  document.getElementById('vital-ram').textContent = `${m.memory_used_gb ?? '?'}/${m.memory_total_gb ?? '?'} GB`;
  document.getElementById('vital-ram-sub').textContent = `${ramVal}% used · tap to inspect`;
  document.getElementById('meter-ram').value = Math.min(100, Math.max(0, ramVal));

  if (gpu.available) {
    const gpuUtil = gpu.utilization_percent !== null && gpu.utilization_percent !== undefined ? Math.round(gpu.utilization_percent) : 0;
    document.getElementById('vital-gpu').textContent = gpu.utilization_percent !== null && gpu.utilization_percent !== undefined ? `${gpuUtil}%` : 'Active';
    const vramText = gpu.memory_used_mb !== null && gpu.memory_total_mb ? `${gpu.memory_used_mb}/${gpu.memory_total_mb} MiB` : (gpu.name || 'GPU ready');
    document.getElementById('vital-gpu-sub').textContent = vramText;
    document.getElementById('meter-gpu').value = Math.min(100, Math.max(0, gpuUtil));
  } else {
    document.getElementById('vital-gpu').textContent = gpu.name ? 'Ready' : 'N/A';
    document.getElementById('vital-gpu-sub').textContent = gpu.name || 'Tap for GPU details';
    document.getElementById('meter-gpu').value = 0;
  }

  document.getElementById('vital-disk').textContent = `${diskVal}%`;
  document.getElementById('vital-disk-sub').textContent =
    m.disk_used_gb !== undefined && m.disk_total_gb !== undefined
      ? `${m.disk_used_gb}/${m.disk_total_gb} GB · tap for folders`
      : 'Tap for top folders';
  document.getElementById('meter-disk').value = Math.min(100, Math.max(0, diskVal));

  if (m.battery_percent !== null && m.battery_percent !== undefined) {
    document.getElementById('vital-bat').textContent = `${m.battery_percent}%${m.battery_plugged ? ' AC' : ''}`;
    document.getElementById('vital-bat-sub').textContent = m.battery_plugged ? 'Charging / AC plugged' : 'Discharging on battery';
    document.getElementById('meter-bat').value = Math.min(100, Math.max(0, m.battery_percent));
  } else {
    document.getElementById('vital-bat').textContent = 'AC Power';
    document.getElementById('vital-bat-sub').textContent = 'Desktop / no battery sensor';
    document.getElementById('meter-bat').value = 100;
  }
  setAudioVitals(m.volume_percent, m.muted);
  document.getElementById('vital-vol-sub').textContent = m.muted ? 'Muted · tap to check' : 'PipeWire / Pulse audio';

  const inhibitBtn = document.getElementById('inhibit-btn');
  inhibitBtn.setAttribute('aria-checked', data.inhibit.active ? 'true' : 'false');
  document.getElementById('inhibit-label').textContent = data.inhibit.active ? 'Awake: On' : 'Awake: Off';

  document.getElementById('kv-os').textContent = `${h.os_name} (${h.kernel})`;
  document.getElementById('kv-wg').textContent = h.wireguard.tools_installed
    ? `${h.wireguard.service_active} (${h.wireguard.wg_ips.join(', ') || 'no active iface'})`
    : 'wireguard-tools not installed';
  document.getElementById('kv-lan').textContent = h.network.lan_ips.join(', ') || 'none';
  document.getElementById('kv-sec').textContent = `nftables=${h.network.firewall_active ? 'active' : 'off'} · ssh=${h.ssh.service_active}`;
  document.getElementById('kv-adb').textContent = h.adb.devices.length
    ? h.adb.devices.map((d) => `${d.serial} (${d.state})`).join(', ')
    : (h.adb.installed ? 'ready (plug USB)' : 'adb not installed');
  document.getElementById('kv-agy').textContent = h.agy.installed
    ? `${h.agy.version || 'installed'} (sandbox=${h.agy.supports_sandbox})`
    : 'not installed';

  const wsSelect = document.getElementById('active-workspace');
  wsSelect.replaceChildren();
  if (!data.projects.length) {
    wsSelect.appendChild(el('option', { value: '', text: 'Register a Git repository above...' }));
  } else {
    for (const p of data.projects) {
      const opt = el('option', { value: p, text: p });
      if (p === data.active_project) opt.selected = true;
      wsSelect.appendChild(opt);
    }
  }

  const sessSelect = document.getElementById('session-select');
  const prev = sessSelect.value;
  sessSelect.replaceChildren();
  if (!data.tmux_sessions.length) {
    sessSelect.appendChild(el('option', { value: '', text: 'No active tmux sessions' }));
    closeTmuxSocket();
    document.getElementById('tmux-output').textContent = 'No tmux session active.';
  } else {
    for (const s of data.tmux_sessions) {
      const opt = el('option', { value: s.name, text: `${s.name} (${s.current_command || 'shell'})` });
      if (s.name === prev) opt.selected = true;
      sessSelect.appendChild(opt);
    }
    if (!sessSelect.value) sessSelect.value = data.tmux_sessions[0].name;
    if (isDevConsoleVisible()) {
      connectTmuxSocket(sessSelect.value);
    } else {
      closeTmuxSocket();
    }
  }
}

async function loadHomeApps() {
  const list = document.getElementById('home-apps-list');
  try {
    const [appsRes, cipherRes] = await Promise.all([
      api('/api/v1/laptop/apps'),
      api('/api/v1/cipher/status').catch(() => ({ online: false })),
    ]);

    const badge = document.getElementById('cipher-badge-home');
    badge.textContent = cipherRes.online ? `CIPHER ON` : 'CIPHER OFF';
    badge.classList.toggle('teal', Boolean(cipherRes.online));

    list.replaceChildren();
    const windows = appsRes.windows || [];
    const bgApps = appsRes.background_apps || [];

    if (!windows.length && !bgApps.length) {
      list.appendChild(el('li', { class: 'muted', text: 'No open windows or user apps detected.' }));
      return;
    }

    for (const w of windows) {
      const info = el('div', { class: 'item-meta' }, [
        el('strong', { text: `${w.app}${w.focused ? ' (Active)' : ''}` }),
        el('div', { class: 'muted', text: `${w.title} · Desk ${w.workspace || '-'}` }),
      ]);
      const acts = [];
      if (w.address) {
        acts.push(
          el('button', {
            type: 'button',
            class: 'btn secondary',
            text: 'Focus',
            onclick: async () => {
              try {
                await api('/api/v1/laptop/windows/focus', { method: 'POST', body: JSON.stringify({ address: w.address }) });
                showToast(`Focused ${w.app}`);
              } catch (err) {
                showToast(err.message);
              }
            },
          })
        );
      }
      if (w.can_close) {
        const closeBtn = el('button', {
          type: 'button',
          class: 'btn danger',
          text: 'Close',
          onclick: async () => {
            closeBtn.disabled = true;
            closeBtn.textContent = 'Closing...';
            try {
              const res = await api('/api/v1/laptop/windows/close', {
                method: 'POST',
                body: JSON.stringify({
                  address: w.address || null,
                  pid: w.pid || null,
                  app_name: w.address ? null : w.app,
                  force_kill: true,
                }),
              });
              showToast(res.closed ? `Closed ${w.app}` : `Close sent for ${w.app}`);
              await loadHomeApps();
            } catch (err) {
              closeBtn.disabled = false;
              closeBtn.textContent = 'Close';
              showToast(err.message);
            }
          },
        });
        acts.push(closeBtn);
      }
      list.appendChild(el('li', { class: 'artifact-item' }, [info, el('div', { class: 'action-row' }, acts)]));
    }

    for (const bg of bgApps.slice(0, 6)) {
      const info = el('div', { class: 'item-meta' }, [
        el('strong', { text: `${bg.name} (background)` }),
        el('div', { class: 'muted', text: `RAM ${bg.memory_percent.toFixed(1)}% · ${bg.pids.length} proc(s)` }),
      ]);
      const closeBtn = el('button', {
        type: 'button',
        class: 'btn danger',
        text: 'Close',
        onclick: async () => {
          closeBtn.disabled = true;
          closeBtn.textContent = 'Closing...';
          try {
            await api('/api/v1/laptop/windows/close', {
              method: 'POST',
              body: JSON.stringify({ pid: bg.primary_pid, app_name: bg.name, force_kill: true }),
            });
            showToast(`Closed ${bg.name}`);
            await loadHomeApps();
          } catch (err) {
            closeBtn.disabled = false;
            closeBtn.textContent = 'Close';
            showToast(err.message);
          }
        },
      });
      list.appendChild(el('li', { class: 'artifact-item' }, [info, el('div', { class: 'action-row' }, [closeBtn])]));
    }
  } catch (err) {
    list.replaceChildren(el('li', { class: 'muted', text: err.message }));
  }
}

async function refreshAll() {
  const data = await api('/api/v1/overview');
  renderOverview(data);
  const activeTab = document.querySelector('[role="tab"][aria-selected="true"]');
  const panelId = activeTab?.dataset?.panel;
  if (panelId === 'panel-home') await loadHomeApps();
  else if (panelId === 'panel-files') {
    if (state.filesMode === 'shots') await loadScreenshots();
    else await loadLaptopFs();
  } else if (panelId === 'panel-cipher') await Promise.all([loadCipherPanel(), loadGitDiff()]);
  else if (panelId === 'panel-system') {
    await Promise.all([
      loadMobileAndWg(),
      loadRelayStatus(),
      loadPrivacyStatus(),
      loadPrivacyAudit(),
      loadFeedback(),
      loadLaptopProcesses(),
      loadLaptopServices(),
      loadProvision(),
      loadWol(),
    ]);
  }
}

function clearSensitiveDomState() {
  stopCameraPeek();
  closeTmuxSocket();
  clearInterval(state.jobTimer);
  state.jobTimer = null;
  clearInterval(state.cipherLoopTimer);
  state.cipherLoopTimer = null;
  state.overview = null;
  state.laptopPath = null;
  state.laptopParent = null;
  state.editingFilePath = null;
  for (const url of state.qrUrls) URL.revokeObjectURL(url);
  state.qrUrls.clear();
  for (const url of state.mediaUrls) URL.revokeObjectURL(url);
  state.mediaUrls.clear();
  state.lastCameraBlob = null;
  for (const id of ['pair-qr-img', 'artifact-qr-img', 'media-dialog-img', 'camera-preview-img']) {
    const img = document.getElementById(id);
    if (img) {
      img.hidden = true;
      img.removeAttribute('src');
      delete img.dataset.blobUrl;
    }
  }
  document.getElementById('pair-qr-fallback').hidden = false;
  document.getElementById('pair-qr-fallback').textContent = 'Unlock to generate pairing QR code.';
  document.getElementById('pair-url-preview').textContent = '—';
  document.getElementById('relay-remote-url').textContent = '—';
  document.getElementById('clipboard-preview').textContent = '';
  document.getElementById('home-apps-list').replaceChildren();
  document.getElementById('wg-peers-list').replaceChildren();
  document.getElementById('provision-list').replaceChildren();
  document.getElementById('wol-targets-list').replaceChildren();
  document.getElementById('git-files-list').replaceChildren();
  document.getElementById('git-diff-pre').textContent = 'Sign in to inspect git diff.';
  document.getElementById('tmux-output').textContent = 'Sign in to view tmux stream.';
  document.getElementById('agy-job-output').textContent = 'No task executed yet.';
  document.getElementById('laptop-fs-list').replaceChildren();
  document.getElementById('laptop-shots-grid').replaceChildren();
  document.getElementById('laptop-breadcrumbs').replaceChildren();
  document.getElementById('laptop-proc-list').replaceChildren();
  document.getElementById('laptop-svc-list').replaceChildren();
  document.getElementById('privacy-checks-list').replaceChildren();
  document.getElementById('privacy-audit-list').replaceChildren();
  document.getElementById('feedback-list').replaceChildren();
  document.getElementById('cipher-chat-log').textContent = 'Sign in to talk to local CIPHER.';
  document.getElementById('cipher-traps-list').replaceChildren();
  document.getElementById('cipher-loops-list').replaceChildren();
  document.getElementById('cipher-vault-list').replaceChildren();
  document.getElementById('cipher-vault-summary').textContent = 'Sign in to inspect vault.';
  document.getElementById('cipher-provider-note').textContent = 'Sign in to configure AI providers.';
  closeVitalsInspector();
}

function closeTmuxSocket() {
  clearInterval(state.wsPingTimer);
  state.wsPingTimer = null;
  if (state.tmuxSocket) {
    state.tmuxSocket.close();
    state.tmuxSocket = null;
  }
  document.getElementById('ws-status-badge').textContent = 'Disconnected';
}

async function sendTmuxWsPayload(obj) {
  const ws = state.tmuxSocket;
  if (!ws || ws.readyState !== WebSocket.OPEN) return false;
  if (state.e2eKey) {
    const env = await e2eEncryptEnvelope(state.e2eKey, { ...obj, ts: Date.now() / 1000 });
    ws.send(JSON.stringify({ type: 'e2e', ...env }));
  } else {
    ws.send(JSON.stringify(obj));
  }
  return true;
}

function connectTmuxSocket(sessionName) {
  if (!sessionName || !state.authenticated) return;
  if (state.tmuxSocket && state.tmuxSocket.datasetSession === sessionName && state.tmuxSocket.readyState <= 1) {
    return;
  }
  closeTmuxSocket();
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  const ws = new WebSocket(`${proto}://${location.host}${BASE_PREFIX}/ws/v1/tmux/${encodeURIComponent(sessionName)}`);
  ws.datasetSession = sessionName;
  state.tmuxSocket = ws;
  const badge = document.getElementById('ws-status-badge');
  badge.textContent = 'Connecting';

  ws.addEventListener('open', async () => {
    try {
      if (state.e2eKey) {
        const env = await e2eEncryptEnvelope(state.e2eKey, { action: 'auth', ts: Date.now() / 1000 });
        ws.send(JSON.stringify({ type: 'auth_e2e', ...env }));
      }
      badge.textContent = state.e2eKey ? 'Live (E2EE)' : 'Live';
      state.wsPingTimer = setInterval(() => {
        sendTmuxWsPayload({ type: 'ping' }).catch(() => {});
      }, 20000);
    } catch {
      ws.close();
    }
  });
  ws.addEventListener('message', async (ev) => {
    try {
      let frame = JSON.parse(ev.data);
      if (frame.type === 'e2e' && state.e2eKey) {
        frame = await e2eDecryptEnvelope(state.e2eKey, frame);
      }
      if (frame.type === 'pane') {
        document.getElementById('tmux-output').textContent = frame.output || '(empty pane)';
      } else if (frame.type === 'error') {
        showToast(frame.detail || 'WebSocket error');
      }
    } catch {}
  });
  ws.addEventListener('close', () => {
    clearInterval(state.wsPingTimer);
    state.wsPingTimer = null;
    if (state.tmuxSocket === ws) {
      badge.textContent = 'Disconnected';
      state.tmuxSocket = null;
    }
  });
}

async function loadGitDiff() {
  const wsPath = document.getElementById('active-workspace').value;
  const list = document.getElementById('git-files-list');
  const pre = document.getElementById('git-diff-pre');
  const meta = document.getElementById('git-branch-meta');
  list.replaceChildren();
  if (!wsPath) {
    meta.textContent = 'Register or select a Git repository first.';
    pre.textContent = '';
    return;
  }
  try {
    const [statusData, diffData] = await Promise.all([
      api(`/api/v1/git/status?workspace=${encodeURIComponent(wsPath)}`),
      api(`/api/v1/git/diff?workspace=${encodeURIComponent(wsPath)}`),
    ]);
    meta.textContent = `Branch: ${statusData.branch} · ${statusData.clean ? 'Clean' : `${statusData.files.length} changed file(s)`}`;
    pre.textContent = diffData.diff || 'Working tree matches HEAD.';
    for (const f of statusData.files) {
      const cb = el('input', { type: 'checkbox', value: f.path });
      const row = el('label', { class: 'diff-file-row' }, [
        cb,
        el('span', { class: 'badge', text: f.status }),
        el('span', { text: f.path }),
      ]);
      list.appendChild(row);
    }
  } catch (err) {
    meta.textContent = err.message;
  }
}

async function loadPairing(target = state.lastPairTarget) {
  state.lastPairTarget = target;
  const data = await api(`/api/v1/mobile/pairing?target=${encodeURIComponent(target)}`);
  document.getElementById('pair-url-preview').textContent = data.preferred_url;
  const img = document.getElementById('pair-qr-img');
  const fallback = document.getElementById('pair-qr-fallback');
  const shown = setQrImage(img, data.qr_svg);
  fallback.hidden = shown;
  if (!shown) {
    fallback.textContent = data.qr_error || 'Copy the pairing URL below.';
  }
  const caLink = document.getElementById('download-ca-link');
  caLink.hidden = !data.ca_available;
  caLink.href = withBase('/api/v1/tls/ca.crt');
  if (data.target_note) {
    showToast(data.target_note);
  }
}

async function loadWireguard() {
  const data = await api('/api/v1/wireguard/status');
  const pill = document.getElementById('wg-status-pill');
  const cfg = data.configured;
  const rt = data.runtime;
  if (!rt.tools_installed) {
    pill.textContent = 'Install wireguard-tools';
  } else if (rt.wg_ips.length) {
    pill.textContent = `Active (${rt.wg_ips[0]})`;
  } else if (cfg) {
    pill.textContent = `Ready (${cfg.interface})`;
  } else {
    pill.textContent = 'Unconfigured';
  }
  if (cfg?.endpoint) document.getElementById('wg-endpoint').value = cfg.endpoint;
  if (cfg?.listen_port) document.getElementById('wg-port').value = String(cfg.listen_port);

  const list = document.getElementById('wg-peers-list');
  list.replaceChildren();
  for (const peer of cfg?.peers || []) {
    const info = el('div', { class: 'item-meta' }, [
      el('strong', { text: `${peer.name} · ${peer.address}` }),
      el('div', { class: 'muted', text: `AllowedIPs: ${peer.allowed_ips}` }),
    ]);
    const qrBtn = el('button', {
      type: 'button',
      class: 'btn secondary',
      text: 'QR / Config',
      onclick: async () => {
        try {
          const res = await api(`/api/v1/wireguard/peers/${encodeURIComponent(peer.name)}/config`);
          openArtifactModal(`WireGuard Peer · ${peer.name}`, `${res.address}`, res.config, res.qr_svg);
        } catch (err) {
          showToast(err.message);
        }
      },
    });
    const delBtn = el('button', {
      type: 'button',
      class: 'btn danger',
      text: 'Remove',
      onclick: async () => {
        if (!(await confirmAction(`Remove WireGuard peer "${peer.name}"?`))) return;
        try {
          await api(`/api/v1/wireguard/peers/${encodeURIComponent(peer.name)}`, { method: 'DELETE' });
          await loadWireguard();
        } catch (err) {
          showToast(err.message);
        }
      },
    });
    list.appendChild(el('li', { class: 'artifact-item' }, [info, el('div', { class: 'action-row' }, [qrBtn, delBtn])]));
  }
}

async function loadMobileAndWg() {
  await Promise.all([loadPairing(), loadWireguard()]);
}

async function loadProvision() {
  const data = await api('/api/v1/provision/plan');
  state.artifacts = data.artifacts;
  const list = document.getElementById('provision-list');
  list.replaceChildren();
  for (const art of data.artifacts) {
    const info = el('div', { class: 'item-meta' }, [
      el('strong', { text: art.target_path }),
      el('div', { class: 'muted', text: `${art.stage} · status=${art.diff_status}` }),
    ]);
    const viewBtn = el('button', {
      type: 'button',
      class: 'btn secondary',
      text: 'Inspect',
      onclick: () => openArtifactModal(art.id, art.target_path, art.diff || art.content),
    });
    list.appendChild(el('li', { class: 'artifact-item' }, [info, viewBtn]));
  }
}

async function loadWol() {
  const data = await api('/api/v1/wol/targets');
  const list = document.getElementById('wol-targets-list');
  list.replaceChildren();
  const entries = [
    ...data.detected_nics.map((n) => ({ name: `${n.name} (local)`, mac: n.mac, saved: false })),
    ...data.saved_targets.map((t) => ({ name: t.name, mac: t.mac, saved: true })),
  ];
  for (const item of entries) {
    const info = el('div', { class: 'item-meta' }, [
      el('strong', { text: item.name }),
      el('div', { class: 'muted', text: item.mac }),
    ]);
    const sendBtn = el('button', {
      type: 'button',
      class: 'btn secondary',
      text: 'Wake',
      onclick: async () => {
        try {
          await api('/api/v1/wol/send', { method: 'POST', body: JSON.stringify({ mac: item.mac }) });
          showToast(`Sent WoL packet to ${item.mac}`);
        } catch (err) {
          showToast(err.message);
        }
      },
    });
    const actions = [sendBtn];
    if (item.saved) {
      actions.push(
        el('button', {
          type: 'button',
          class: 'btn danger',
          text: 'Delete',
          onclick: async () => {
            try {
              await api(`/api/v1/wol/targets/${encodeURIComponent(item.name)}`, { method: 'DELETE' });
              await loadWol();
            } catch (err) {
              showToast(err.message);
            }
          },
        })
      );
    }
    list.appendChild(el('li', { class: 'artifact-item' }, [info, el('div', { class: 'action-row' }, actions)]));
  }
}

/* ── Laptop Files & Processes ──────────────────────────────────── */
function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function setMediaImageUrl(imgEl, blob) {
  const prev = imgEl.dataset.blobUrl;
  if (prev) {
    URL.revokeObjectURL(prev);
    state.mediaUrls.delete(prev);
  }
  const url = URL.createObjectURL(blob);
  state.mediaUrls.add(url);
  imgEl.dataset.blobUrl = url;
  imgEl.src = url;
  imgEl.hidden = false;
  return url;
}

function triggerBlobDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename || 'download';
  a.className = 'visually-hidden';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}

function isImageFilename(name) {
  const idx = String(name || '').lastIndexOf('.');
  if (idx < 0) return false;
  return IMAGE_EXTS.has(name.slice(idx + 1).toLowerCase());
}

async function downloadLaptopFile(filePath, filename) {
  try {
    const { blob } = await apiBlob(`/api/v1/laptop/file/raw?download=1&path=${encodeURIComponent(filePath)}`, {
      timeoutMs: 30000,
    });
    triggerBlobDownload(blob, filename || 'file');
    showToast(`Downloaded ${filename || 'file'}.`);
  } catch (err) {
    showToast(err.message);
  }
}

async function openMediaPreview(filePath, filename, metaText = '') {
  try {
    const { blob } = await apiBlob(`/api/v1/laptop/file/raw?path=${encodeURIComponent(filePath)}`, {
      timeoutMs: 30000,
    });
    const img = document.getElementById('media-dialog-img');
    setMediaImageUrl(img, blob);
    document.getElementById('media-dialog-title').textContent = filename || 'Preview';
    document.getElementById('media-dialog-meta').textContent = metaText || formatBytes(blob.size);
    state.mediaDownloadPath = filePath;
    state.mediaDownloadName = filename || 'image';
    document.getElementById('media-dialog').showModal();
  } catch (err) {
    showToast(err.message);
  }
}

function setFilesMode(mode) {
  state.filesMode = mode === 'shots' ? 'shots' : 'browse';
  const isShots = state.filesMode === 'shots';
  document.getElementById('files-mode-browse').classList.toggle('primary', !isShots);
  document.getElementById('files-mode-browse').classList.toggle('secondary', isShots);
  document.getElementById('files-mode-shots').classList.toggle('primary', isShots);
  document.getElementById('files-mode-shots').classList.toggle('secondary', !isShots);
  document.getElementById('laptop-fs-list').hidden = isShots;
  document.getElementById('laptop-shots-grid').hidden = !isShots;
  if (isShots) loadScreenshots().catch((err) => showToast(err.message));
  else loadLaptopFs().catch((err) => showToast(err.message));
}

async function loadScreenshots() {
  const grid = document.getElementById('laptop-shots-grid');
  try {
    const data = await api('/api/v1/laptop/screenshots');
    grid.replaceChildren();
    document.getElementById('laptop-path-pill').textContent = `Screenshots (${data.count || 0})`;
    const shots = data.screenshots || [];
    if (!shots.length) {
      grid.appendChild(el('li', { class: 'muted', text: 'No screenshots found yet. Tap Screenshot or Snap & View on Home.' }));
      return;
    }
    for (const shot of shots) {
      const thumb = el('img', { class: 'gallery-thumb', alt: shot.name, hidden: true });
      const title = el('strong', { text: shot.name });
      const meta = el('div', { class: 'muted', text: `${formatBytes(shot.size)} · ${shot.modified_at}` });
      const loadBtn = el('button', {
        type: 'button',
        class: 'btn secondary',
        text: 'Preview',
        onclick: async () => {
          try {
            const { blob } = await apiBlob(`/api/v1/laptop/file/raw?path=${encodeURIComponent(shot.path)}`, { timeoutMs: 25000 });
            setMediaImageUrl(thumb, blob);
            loadBtn.textContent = 'Expand';
            loadBtn.onclick = () => openMediaPreview(shot.path, shot.name, `${formatBytes(shot.size)} · ${shot.modified_at}`);
          } catch (err) {
            showToast(err.message);
          }
        },
      });
      const dlBtn = el('button', {
        type: 'button',
        class: 'btn secondary',
        text: 'Download',
        onclick: () => downloadLaptopFile(shot.path, shot.name),
      });
      grid.appendChild(
        el('li', { class: 'gallery-card' }, [
          thumb,
          title,
          meta,
          el('div', { class: 'action-row' }, [loadBtn, dlBtn]),
        ])
      );
    }
  } catch (err) {
    grid.replaceChildren(el('li', { class: 'muted', text: err.message || 'Unable to load screenshots.' }));
    showToast(err.message);
  }
}

async function loadLaptopFs(pathOverride = state.laptopPath) {
  const list = document.getElementById('laptop-fs-list');
  try {
    const hidden = document.getElementById('laptop-hidden-chk').checked ? '1' : '0';
    const qs = new URLSearchParams({ hidden });
    if (pathOverride) qs.set('path', pathOverride);
    const data = await api(`/api/v1/laptop/fs?${qs.toString()}`);
    state.laptopPath = data.path;
    state.laptopParent = data.parent;
    document.getElementById('laptop-path-pill').textContent = data.path;
    document.getElementById('laptop-up-btn').disabled = !data.parent;

    const crumbs = document.getElementById('laptop-breadcrumbs');
    crumbs.replaceChildren();
    const bcList = data.breadcrumbs || [];
    bcList.forEach((c, idx) => {
      const btn = el('button', {
        type: 'button',
        class: 'crumb-btn',
        text: c.name,
        onclick: () => loadLaptopFs(c.path),
      });
      if (idx === bcList.length - 1) btn.setAttribute('aria-current', 'page');
      crumbs.appendChild(el('li', {}, [btn]));
    });

    list.replaceChildren();
    if (!data.entries.length) {
      list.appendChild(el('li', { class: 'muted', text: 'Folder is empty.' }));
      return;
    }
    for (const entry of data.entries) {
      const label = entry.is_dir ? `📁 ${entry.name}` : `📄 ${entry.name}`;
      const sub = entry.blocked
        ? 'Protected credential/key (locked)'
        : `${entry.is_dir ? 'Folder' : formatBytes(entry.size)} · ${entry.modified_at || ''}`;
      const info = el('div', { class: 'item-meta' }, [
        el('strong', { text: label }),
        el('div', { class: 'muted', text: sub }),
      ]);
      const actions = [];
      if (!entry.blocked) {
        if (entry.is_dir) {
          actions.push(
            el('button', {
              type: 'button',
              class: 'btn secondary',
              text: 'Open',
              onclick: () => loadLaptopFs(entry.path),
            })
          );
        } else {
          const isImg = isImageFilename(entry.name);
          actions.push(
            el('button', {
              type: 'button',
              class: 'btn secondary',
              text: isImg ? 'View Image' : 'View / Edit',
              onclick: () => (isImg ? openMediaPreview(entry.path, entry.name, formatBytes(entry.size)) : openLaptopFile(entry.path)),
            }),
            el('button', {
              type: 'button',
              class: 'btn secondary',
              text: 'Download',
              onclick: () => downloadLaptopFile(entry.path, entry.name),
            })
          );
        }
      }
      list.appendChild(el('li', { class: 'artifact-item' }, [info, el('div', { class: 'action-row' }, actions)]));
    }
  } catch (err) {
    list.replaceChildren(el('li', { class: 'muted', text: err.message || 'Unable to access laptop files.' }));
    showToast(err.message);
  }
}

async function openLaptopFile(filePath) {
  try {
    const res = await api(`/api/v1/laptop/file?path=${encodeURIComponent(filePath)}`);
    state.editingFilePath = res.path;
    document.getElementById('file-editor-title').textContent = res.name;
    document.getElementById('file-editor-meta').textContent = res.binary ? 'Binary' : (res.editable ? 'Editable' : 'Read-only');
    document.getElementById('file-editor-path').textContent = res.path;
    const ta = document.getElementById('file-editor-text');
    ta.value = res.binary ? '(Binary file — inline editing disabled)' : (res.content || '');
    ta.readOnly = !res.editable;
    document.getElementById('file-editor-save-btn').disabled = !res.editable;
    document.getElementById('file-editor-note').textContent = res.note || (res.truncated ? 'Preview truncated at 200 KB.' : '');
    document.getElementById('file-editor-dialog').showModal();
  } catch (err) {
    showToast(err.message);
  }
}

async function loadLaptopProcesses() {
  const list = document.getElementById('laptop-proc-list');
  try {
    const search = document.getElementById('laptop-proc-filter').value.trim();
    const qs = new URLSearchParams({ limit: '30' });
    if (search) qs.set('search', search);
    const data = await api(`/api/v1/laptop/processes?${qs.toString()}`);
    list.replaceChildren();
    for (const p of data.processes || []) {
      const info = el('div', { class: 'item-meta' }, [
        el('strong', { text: `${p.name} (PID ${p.pid})` }),
        el('div', { class: 'muted', text: `RAM ${p.memory_percent.toFixed(1)}% · CPU ${p.cpu_percent.toFixed(1)}% · ${p.command}` }),
      ]);
      const actions = [];
      if (p.can_terminate) {
        const endBtn = el('button', {
          type: 'button',
          class: 'btn danger',
          text: 'End',
          onclick: async () => {
            if (!(await confirmAction(`Force-close ${p.name} (PID ${p.pid}) and its child processes?`))) return;
            endBtn.disabled = true;
            endBtn.textContent = 'Ending...';
            try {
              const res = await api('/api/v1/laptop/processes/kill', { method: 'POST', body: JSON.stringify({ pid: p.pid }) });
              showToast(res.closed ? `Closed ${p.name} (${p.pid}).` : `Sent signal to ${p.name}.`);
              await Promise.all([loadLaptopProcesses(), loadHomeApps()]);
            } catch (err) {
              endBtn.disabled = false;
              endBtn.textContent = 'End';
              showToast(err.message);
            }
          },
        });
        actions.push(endBtn);
      }
      list.appendChild(el('li', { class: 'artifact-item' }, [info, el('div', { class: 'action-row' }, actions)]));
    }
  } catch (err) {
    list.replaceChildren(el('li', { class: 'muted', text: err.message }));
  }
}

async function loadLaptopServices() {
  try {
    const res = await api('/api/v1/laptop/services');
    const list = document.getElementById('laptop-svc-list');
    list.replaceChildren();
    for (const s of res.services || []) {
      list.appendChild(
        el('li', { class: 'artifact-item' }, [
          el('div', { class: 'item-meta' }, [
            el('strong', { text: s.unit }),
            el('div', { class: 'muted', text: `${s.active}/${s.sub} · ${s.description || ''}` }),
          ]),
        ])
      );
    }
  } catch {}
}

function stopCameraPeek() {
  if (state.cameraTimer) {
    clearInterval(state.cameraTimer);
    state.cameraTimer = null;
  }
  const btn = document.getElementById('camera-live-btn');
  if (btn) btn.textContent = 'Start Auto Peek';
  const pill = document.getElementById('camera-status-pill');
  if (pill && pill.textContent === 'Live Peek') pill.textContent = 'Stopped';
}

async function captureCameraSnapshot() {
  if (state.cameraBusy) return;
  state.cameraBusy = true;
  const pill = document.getElementById('camera-status-pill');
  const note = document.getElementById('camera-privacy-note');
  pill.textContent = 'Capturing...';
  try {
    const dev = document.getElementById('camera-device-select').value;
    const qs = dev ? `?device=${encodeURIComponent(dev)}` : '';
    const { blob, headers } = await apiBlob(`/api/v1/camera/snapshot${qs}`, { timeoutMs: 15000 });
    setMediaImageUrl(document.getElementById('camera-preview-img'), blob);
    state.lastCameraBlob = blob;
    document.getElementById('camera-save-btn').disabled = false;
    const usedDev = headers.get('x-camera-device') || dev || 'camera';
    pill.textContent = state.cameraTimer ? `Live Peek · ${usedDev}` : `Captured · ${usedDev}`;
    if (note) note.textContent = 'On-demand frame capture only. Camera hardware closes cleanly after each snapshot.';
  } catch (err) {
    pill.textContent = 'Blocked / Error';
    if (note) note.textContent = err.message;
    stopCameraPeek();
    showToast(err.message);
  } finally {
    state.cameraBusy = false;
  }
}

async function openCameraPeek() {
  try {
    const data = await api('/api/v1/camera/devices');
    const sel = document.getElementById('camera-device-select');
    sel.replaceChildren();
    const cams = data.cameras || [];
    if (!cams.length) {
      sel.appendChild(el('option', { value: '', text: 'No camera device detected' }));
    } else {
      for (const cam of cams) {
        sel.appendChild(el('option', { value: cam.device, text: `${cam.label} (${cam.device})` }));
      }
    }
    document.getElementById('camera-dialog').showModal();
    if (cams.length) await captureCameraSnapshot();
  } catch (err) {
    showToast(err.message);
  }
}

async function loadRelayStatus() {
  try {
    const data = await api('/api/v1/relay/status');
    const pill = document.getElementById('relay-status-pill');
    pill.classList.remove('ok', 'warn');
    if (data.connected) {
      pill.textContent = 'Connected';
      pill.classList.add('ok');
    } else if (data.enabled && data.relay_url) {
      pill.textContent = 'Connecting...';
      pill.classList.add('warn');
    } else {
      pill.textContent = 'Disabled';
    }
    if (data.relay_url) document.getElementById('relay-url-input').value = data.relay_url;
    document.getElementById('relay-enabled-chk').checked = Boolean(data.enabled);
    document.getElementById('relay-remote-url').textContent = data.remote_base_url || '—';
  } catch {}
}

async function loadPrivacyStatus() {
  try {
    const data = await api('/api/v1/privacy/status');
    const policy = data.policy || {};
    document.getElementById('priv-e2e-relay').checked = Boolean(policy.require_e2e_for_relay);
    document.getElementById('priv-remote-unlock').checked = Boolean(policy.remote_unlock_enabled);
    document.getElementById('priv-camera-enabled').checked = Boolean(policy.camera_enabled);
    document.getElementById('priv-files-read').checked = Boolean(policy.files_read_enabled);
    document.getElementById('priv-files-write').checked = Boolean(policy.files_write_enabled);
    document.getElementById('priv-clipboard').checked = Boolean(policy.clipboard_enabled);

    const pill = document.getElementById('privacy-overall-pill');
    pill.classList.remove('ok', 'warn');
    if (data.all_passed) {
      pill.textContent = `${data.passed_count}/${data.total_checks} Passed`;
      pill.classList.add('ok');
    } else {
      pill.textContent = `${data.passed_count}/${data.total_checks} Attention`;
      pill.classList.add('warn');
    }

    const list = document.getElementById('privacy-checks-list');
    list.replaceChildren();
    for (const chk of data.checks || []) {
      list.appendChild(
        el('li', { class: 'artifact-item' }, [
          el('div', { class: 'item-meta' }, [
            el('strong', { text: `${chk.passed ? '✓' : '✕'} ${chk.label}` }),
            el('div', { class: 'muted', text: chk.detail }),
          ]),
          el('span', { class: `pill ${chk.passed ? 'ok' : 'warn'}`, text: chk.passed ? 'PASS' : 'FAIL' }),
        ])
      );
    }
  } catch {}
}

async function loadPrivacyAudit() {
  try {
    const data = await api('/api/v1/privacy/audit?limit=30');
    const list = document.getElementById('privacy-audit-list');
    list.replaceChildren();
    const rows = data.audit || [];
    if (!rows.length) {
      list.appendChild(el('li', { class: 'muted', text: 'No sensitive actions recorded yet.' }));
      return;
    }
    for (const row of rows) {
      const okOutcome = row.outcome === 'allowed';
      list.appendChild(
        el('li', { class: 'artifact-item' }, [
          el('div', { class: 'item-meta' }, [
            el('strong', { text: `${row.action} (${row.transport}${row.e2e ? ' · E2EE' : ''})` }),
            el('div', { class: 'muted', text: `${row.ts} · ${row.detail || ''}` }),
          ]),
          el('span', { class: `pill ${okOutcome ? 'ok' : 'warn'}`, text: row.outcome }),
        ])
      );
    }
  } catch {}
}

async function loadFeedback() {
  try {
    const data = await api('/api/v1/feedback?limit=25');
    const list = document.getElementById('feedback-list');
    list.replaceChildren();
    const entries = data.entries || [];
    if (!entries.length) {
      list.appendChild(el('li', { class: 'muted', text: 'No feedback submitted yet.' }));
      return;
    }
    for (const item of entries) {
      const delBtn = el('button', {
        type: 'button',
        class: 'btn secondary',
        text: 'Delete',
        onclick: async () => {
          try {
            await api(`/api/v1/feedback/${encodeURIComponent(item.id)}`, { method: 'DELETE' });
            await loadFeedback();
          } catch (err) {
            showToast(err.message);
          }
        },
      });
      list.appendChild(
        el('li', { class: 'artifact-item' }, [
          el('div', { class: 'item-meta' }, [
            el('strong', { text: `${item.rating}/5 · ${item.category}` }),
            el('div', { class: 'muted', text: `Keep: ${item.keep_notes || '—'} | Change: ${item.change_notes || '—'}` }),
          ]),
          delBtn,
        ])
      );
    }
  } catch {}
}

/* ── Auth & Boot ──────────────────────────────────────────────── */
async function performLogin(tokenValue) {
  const cleaned = tokenValue.trim();
  if (canUseE2EE()) {
    const candKey = await deriveE2EKeyFromToken(cleaned);
    if (!candKey) throw new Error('Pairing token too short.');
    state.e2eKey = candKey;
    try {
      const status = await api('/api/v1/auth/status', { suppressAuthModal: true });
      state.fromRelay = Boolean(status.relay);
      await savePersistedE2EKey(candKey);
    } catch (err) {
      state.e2eKey = null;
      await savePersistedE2EKey(null);
      updateTransportBadge();
      throw err;
    }
  } else {
    await fetchWithTimeout(
      withBase('/api/v1/auth/login'),
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: cleaned }),
      },
      8000
    ).then(async (res) => {
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || 'Authentication failed');
    });
  }
  state.authenticated = true;
  updateTransportBadge();
  updateAuthButton();
  const dlg = document.getElementById('auth-dialog');
  if (dlg.open) dlg.close('authenticated');
  await refreshAll();
  showToast(state.e2eKey ? 'Connected with E2EE encryption.' : 'Connected to workstation.');
}

async function handleHashPairing() {
  const hash = window.location.hash || '';
  if (!hash.startsWith('#pair=')) return false;
  const rawToken = decodeURIComponent(hash.slice('#pair='.length));
  history.replaceState(null, '', window.location.pathname + window.location.search);
  if (!rawToken) return false;
  const sub = document.getElementById('host-subtitle');
  const prevSub = sub.textContent;
  sub.textContent = 'Pairing with workstation...';
  try {
    await performLogin(rawToken);
    return true;
  } catch (err) {
    sub.textContent = prevSub;
    openAuthDialog();
    document.getElementById('auth-error').textContent = err.message || 'QR pairing timed out.';
    return false;
  }
}

/* ── Event Bindings ────────────────────────────────────────────── */
document.getElementById('auth-btn').addEventListener('click', async () => {
  if (!state.authenticated) {
    openAuthDialog();
    return;
  }
  await api('/api/v1/auth/logout', { method: 'POST' }).catch(() => {});
  state.e2eKey = null;
  await savePersistedE2EKey(null);
  state.authenticated = false;
  clearSensitiveDomState();
  updateTransportBadge();
  updateAuthButton();
  showToast('Signed out.');
});

document.getElementById('auth-cancel-btn').addEventListener('click', () => {
  document.getElementById('auth-dialog').close('cancel');
});

document.getElementById('auth-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  if (!form.reportValidity()) return;
  const tok = document.getElementById('auth-token-input').value;
  try {
    await performLogin(tok);
    form.reset();
  } catch (err) {
    document.getElementById('auth-error').textContent = err.message;
  }
});

document.getElementById('refresh-btn').addEventListener('click', async () => {
  try {
    await refreshAll();
    showToast('Refreshed status.');
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('theme-btn').addEventListener('click', () => {
  const root = document.documentElement;
  const next = root.dataset.theme === 'light' ? 'dark' : 'light';
  root.dataset.theme = next;
  localStorage.setItem('strain-theme', next);
});

document.getElementById('inhibit-btn').addEventListener('click', async () => {
  try {
    const res = await api('/api/v1/inhibit/toggle', { method: 'POST' });
    document.getElementById('inhibit-btn').setAttribute('aria-checked', res.active ? 'true' : 'false');
    document.getElementById('inhibit-label').textContent = res.active ? 'Awake: On' : 'Awake: Off';
    showToast(res.active ? 'Laptop kept awake.' : 'Idle sleep allowed.');
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('home-apps-refresh').addEventListener('click', loadHomeApps);

for (const btn of document.querySelectorAll('.quick-act-btn')) {
  btn.addEventListener('click', async () => {
    if (btn.dataset.busy === '1') return;
    btn.dataset.busy = '1';
    btn.setAttribute('aria-busy', 'true');
    try {
      const res = await api('/api/v1/laptop/quick', {
        method: 'POST',
        body: JSON.stringify({ action: btn.dataset.action }),
      });
      if ('volume' in res || 'muted' in res) {
        setAudioVitals(res.volume, res.muted);
      }
      showToast(res.reply || 'Done.');
    } catch (err) {
      showToast(err.message);
    } finally {
      delete btn.dataset.busy;
      btn.removeAttribute('aria-busy');
    }
  });
}

async function runLaptopLaunch(target) {
  try {
    const res = await api('/api/v1/laptop/launch', { method: 'POST', body: JSON.stringify({ target }) });
    showToast(`Opened ${res.target}`);
    setTimeout(loadHomeApps, 700);
  } catch (err) {
    showToast(err.message);
  }
}

document.getElementById('laptop-launch-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!e.currentTarget.reportValidity()) return;
  const input = document.getElementById('laptop-launch-target');
  await runLaptopLaunch(input.value.trim());
  input.value = '';
});
for (const btn of document.querySelectorAll('.laptop-quick-launch')) {
  btn.addEventListener('click', () => runLaptopLaunch(btn.dataset.target));
}

async function askJarvisQuick(promptText) {
  const box = document.getElementById('home-jarvis-reply');
  box.textContent = 'Running...';
  try {
    const provSel = document.getElementById('cipher-provider-select')?.value || null;
    const res = await api('/api/v1/cipher/chat', {
      method: 'POST',
      timeoutMs: 120000,
      body: JSON.stringify({
        message: promptText,
        provider: provSel || null,
      }),
    });
    const tags = [res.provider, res.model, res.latency_ms ? `${res.latency_ms}ms` : '', res.cached ? 'cached' : '']
      .filter(Boolean)
      .join(' · ');
    const text = res.reply || JSON.stringify(res);
    box.textContent = tags ? `${text}\n[${tags}]` : text;
    if (['close_app', 'close_window', 'open_app', 'trap_run', 'trap_close'].includes(res.action)) {
      await loadHomeApps();
    }
  } catch (err) {
    box.textContent = err.message;
  }
}

function closeVitalsInspector() {
  state.telemetryFocus = null;
  const panel = document.getElementById('home-vitals-inspector');
  if (panel) panel.hidden = true;
  for (const btn of document.querySelectorAll('.vital-btn')) {
    btn.setAttribute('aria-expanded', 'false');
  }
}

async function inspectVitalTelemetry(focus, toggleIfSame = false) {
  if (!state.authenticated) {
    openAuthDialog();
    return;
  }
  if (toggleIfSame && state.telemetryFocus === focus) {
    closeVitalsInspector();
    return;
  }
  state.telemetryFocus = focus;
  for (const btn of document.querySelectorAll('.vital-btn')) {
    btn.setAttribute('aria-expanded', btn.dataset.focus === focus ? 'true' : 'false');
  }
  const panel = document.getElementById('home-vitals-inspector');
  const titleEl = document.getElementById('vitals-inspector-title');
  const subEl = document.getElementById('vitals-inspector-sub');
  const listEl = document.getElementById('vitals-inspector-list');
  panel.hidden = false;
  titleEl.textContent = `Inspecting ${focus.toUpperCase()}...`;
  subEl.textContent = 'Fetching live laptop metrics...';
  listEl.replaceChildren();

  try {
    const res = await api(`/api/v1/laptop/telemetry?focus=${encodeURIComponent(focus)}`);
    titleEl.textContent = res.title || `${focus.toUpperCase()} Telemetry`;
    const s = res.summary || {};

    if (focus === 'cpu' || focus === 'ram') {
      subEl.textContent = focus === 'cpu'
        ? `CPU ${s.cpu_percent ?? 0}% across ${s.cpu_cores ?? '?'} cores`
        : `Memory ${s.memory_used_gb ?? '?'}/${s.memory_total_gb ?? '?'} GB (${s.memory_percent ?? 0}%)`;
      const items = res.items || [];
      if (!items.length) {
        listEl.appendChild(el('li', { class: 'muted', text: 'No active processes matched.' }));
        return;
      }
      for (const p of items) {
        const acts = [];
        if (p.can_terminate) {
          acts.push(
            el('button', {
              type: 'button',
              class: 'btn danger',
              text: 'End',
              onclick: async () => {
                try {
                  await api('/api/v1/laptop/processes/kill', {
                    method: 'POST',
                    body: JSON.stringify({ pid: p.pid }),
                  });
                  showToast(`Ended ${p.name} (PID ${p.pid}).`);
                  await inspectVitalTelemetry(focus, false);
                } catch (err) {
                  showToast(err.message);
                }
              },
            })
          );
        }
        listEl.appendChild(
          el('li', { class: 'artifact-item' }, [
            el('div', { class: 'item-meta' }, [
              el('strong', { text: `${p.name} (PID ${p.pid})` }),
              el('div', { class: 'muted', text: `CPU ${p.cpu_percent}% · RAM ${p.memory_percent}% · ${p.command}` }),
            ]),
            el('div', { class: 'action-row' }, acts),
          ])
        );
      }
      return;
    }

    if (focus === 'storage') {
      subEl.textContent = `Root/Home ${s.disk_used_gb ?? '?'}/${s.disk_total_gb ?? '?'} GB (${s.disk_percent ?? 0}% used)`;
      const folders = res.items || [];
      const mounts = res.mounts || [];
      for (const f of folders) {
        listEl.appendChild(
          el('li', { class: 'artifact-item' }, [
            el('div', { class: 'item-meta' }, [
              el('strong', { text: f.name }),
              el('div', { class: 'muted', text: f.size_gb >= 0.1 ? `${f.size_gb} GB` : `${f.size_mb} MB` }),
            ]),
            el('div', { class: 'action-row' }, f.is_dir ? [
              el('button', {
                type: 'button',
                class: 'btn secondary',
                text: 'Open Folder',
                onclick: async () => {
                  selectTab(document.getElementById('tab-files'));
                  await setFilesMode('browse');
                  await loadLaptopDirectory(f.path);
                },
              }),
            ] : []),
          ])
        );
      }
      for (const mt of mounts) {
        listEl.appendChild(
          el('li', { class: 'artifact-item' }, [
            el('div', { class: 'item-meta' }, [
              el('strong', { text: `Mount ${mt.mount}` }),
              el('div', { class: 'muted', text: `${mt.used_gb}/${mt.total_gb} GB (${mt.percent}%) · ${mt.fstype}` }),
            ]),
          ])
        );
      }
      if (!folders.length && !mounts.length) {
        listEl.appendChild(el('li', { class: 'muted', text: 'No storage details reported.' }));
      }
      return;
    }

    if (focus === 'gpu') {
      const g = s.gpu || {};
      subEl.textContent = g.available ? `${g.name || 'GPU'} live hardware metrics` : 'No nvidia-smi or DRM GPU busy counter exposed';
      listEl.appendChild(
        el('li', { class: 'artifact-item' }, [
          el('div', { class: 'item-meta' }, [
            el('strong', { text: g.name || 'Integrated / Unavailable' }),
            el('div', {
              class: 'muted',
              text: g.available
                ? `Load: ${g.utilization_percent ?? '—'}% · VRAM: ${g.memory_used_mb ?? '—'}/${g.memory_total_mb ?? '—'} MiB · Temp: ${g.temperature_c ?? '—'}°C`
                : 'CPU & Memory metrics remain active.',
            }),
          ]),
        ])
      );
      return;
    }

    if (focus === 'battery') {
      subEl.textContent = s.battery_percent != null
        ? `Battery at ${s.battery_percent}% (${s.battery_plugged ? 'Charging' : 'On battery'})`
        : 'Running on AC power (no battery sensor detected)';
      listEl.appendChild(
        el('li', { class: 'artifact-item' }, [
          el('div', { class: 'item-meta' }, [
            el('strong', { text: s.battery_percent != null ? `${s.battery_percent}%` : 'AC Power' }),
            el('div', { class: 'muted', text: s.battery_plugged ? 'Charger connected' : 'Tap Awake switch in top bar to prevent sleep.' }),
          ]),
        ])
      );
      return;
    }

    subEl.textContent = s.muted ? 'Workstation output is currently muted' : `Workstation audio volume ${s.volume_percent ?? '—'}%`;
    listEl.appendChild(
      el('li', { class: 'artifact-item' }, [
        el('div', { class: 'item-meta' }, [
          el('strong', { text: s.muted ? 'Muted' : `${s.volume_percent ?? '—'}% Volume` }),
          el('div', { class: 'muted', text: 'Use Quick Controls below to mute, unmute, or step volume.' }),
        ]),
      ])
    );
  } catch (err) {
    titleEl.textContent = 'Telemetry Inspection Failed';
    subEl.textContent = err.message;
  }
}

for (const btn of document.querySelectorAll('.vital-btn')) {
  btn.addEventListener('click', () => inspectVitalTelemetry(btn.dataset.focus || 'cpu', true));
}
document.getElementById('vitals-inspector-refresh').addEventListener('click', () => {
  if (state.telemetryFocus) inspectVitalTelemetry(state.telemetryFocus, false);
});
document.getElementById('vitals-inspector-close').addEventListener('click', closeVitalsInspector);
document.getElementById('vitals-inspector-ask').addEventListener('click', () => {
  const map = {
    cpu: 'cpu usage',
    ram: 'what is using my ram',
    gpu: 'gpu usage',
    storage: 'disk space',
    battery: 'battery status',
    audio: 'what is my volume',
  };
  const q = map[state.telemetryFocus || 'cpu'] || 'system stats';
  askJarvisQuick(q);
});

document.getElementById('home-jarvis-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!e.currentTarget.reportValidity()) return;
  const input = document.getElementById('home-jarvis-input');
  const q = input.value.trim();
  input.value = '';
  await askJarvisQuick(q);
});
for (const chip of document.querySelectorAll('.home-prompt-chip')) {
  chip.addEventListener('click', () => askJarvisQuick(chip.dataset.prompt));
}

/* File explorer controls */
document.getElementById('files-mode-browse').addEventListener('click', () => setFilesMode('browse'));
document.getElementById('files-mode-shots').addEventListener('click', () => setFilesMode('shots'));
document.getElementById('laptop-upload-btn').addEventListener('click', () => {
  document.getElementById('laptop-upload-input').click();
});
document.getElementById('laptop-upload-input').addEventListener('change', async (e) => {
  const input = e.currentTarget;
  const file = input.files?.[0];
  input.value = '';
  if (!file) return;
  if (file.size > 18 * 1024 * 1024) {
    showToast('File too large for single upload (max 18 MB).');
    return;
  }
  try {
    const buf = new Uint8Array(await file.arrayBuffer());
    const content_b64 = bytesToB64(buf);
    await api('/api/v1/laptop/upload', {
      method: 'POST',
      timeoutMs: 45000,
      body: JSON.stringify({
        dir: state.laptopPath || '~',
        filename: file.name,
        content_b64,
      }),
    });
    showToast(`Uploaded ${file.name}.`);
    if (state.filesMode === 'shots') await loadScreenshots();
    else await loadLaptopFs();
  } catch (err) {
    showToast(err.message);
  }
});
document.getElementById('snap-view-btn').addEventListener('click', async () => {
  try {
    const res = await api('/api/v1/laptop/quick', {
      method: 'POST',
      body: JSON.stringify({ action: 'screenshot' }),
    });
    if (res.path) {
      await openMediaPreview(res.path, res.name || res.filename || 'screenshot.png', 'Fresh Screenshot');
    } else {
      showToast(res.reply || 'Screenshot captured.');
    }
  } catch (err) {
    showToast(err.message);
  }
});
document.getElementById('open-camera-btn').addEventListener('click', openCameraPeek);
document.getElementById('camera-snap-btn').addEventListener('click', captureCameraSnapshot);
document.getElementById('camera-live-btn').addEventListener('click', () => {
  if (state.cameraTimer) {
    stopCameraPeek();
  } else {
    captureCameraSnapshot();
    state.cameraTimer = setInterval(captureCameraSnapshot, 1100);
    document.getElementById('camera-live-btn').textContent = 'Stop Auto Peek';
  }
});
document.getElementById('camera-save-btn').addEventListener('click', () => {
  if (!state.lastCameraBlob) return;
  triggerBlobDownload(state.lastCameraBlob, `camera-${Date.now()}.jpg`);
});
document.getElementById('camera-close-btn').addEventListener('click', () => {
  stopCameraPeek();
  document.getElementById('camera-dialog').close('close');
});
document.getElementById('camera-dialog').addEventListener('close', stopCameraPeek);
document.getElementById('media-dialog-close-btn').addEventListener('click', () => {
  document.getElementById('media-dialog').close('close');
});
document.getElementById('media-dialog-download-btn').addEventListener('click', () => {
  if (state.mediaDownloadPath) {
    downloadLaptopFile(state.mediaDownloadPath, state.mediaDownloadName || 'file');
  }
});

document.getElementById('clipboard-pull-btn').addEventListener('click', async () => {
  try {
    const res = await api('/api/v1/laptop/clipboard');
    const txt = res.text || '';
    document.getElementById('clipboard-preview').textContent = txt || '(clipboard empty)';
    if (!txt) {
      showToast('Workstation clipboard is empty.');
      return;
    }
    document.getElementById('clipboard-input').value = txt;
    try {
      await copyText(txt);
      showToast('Copied workstation clipboard.');
    } catch {
      showToast('Loaded workstation clipboard below.');
    }
  } catch (err) {
    showToast(err.message);
  }
});
document.getElementById('clipboard-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const txt = document.getElementById('clipboard-input').value;
  try {
    await api('/api/v1/laptop/clipboard', {
      method: 'POST',
      body: JSON.stringify({ text: txt }),
    });
    document.getElementById('clipboard-preview').textContent = txt;
    showToast('Sent text to workstation clipboard.');
  } catch (err) {
    showToast(err.message);
  }
});

function ensureBrowseModeUi() {
  if (state.filesMode === 'browse') return;
  state.filesMode = 'browse';
  document.getElementById('files-mode-browse').classList.add('primary');
  document.getElementById('files-mode-browse').classList.remove('secondary');
  document.getElementById('files-mode-shots').classList.add('secondary');
  document.getElementById('files-mode-shots').classList.remove('primary');
  document.getElementById('laptop-fs-list').hidden = false;
  document.getElementById('laptop-shots-grid').hidden = true;
}

document.getElementById('laptop-up-btn').addEventListener('click', () => {
  if (!state.laptopParent) return;
  ensureBrowseModeUi();
  loadLaptopFs(state.laptopParent).catch((err) => showToast(err.message));
});
document.getElementById('laptop-refresh-btn').addEventListener('click', () => {
  if (state.filesMode === 'shots') loadScreenshots().catch((err) => showToast(err.message));
  else loadLaptopFs().catch((err) => showToast(err.message));
});
document.getElementById('laptop-hidden-chk').addEventListener('change', () => {
  ensureBrowseModeUi();
  loadLaptopFs().catch((err) => showToast(err.message));
});
for (const btn of document.querySelectorAll('.file-shortcut')) {
  btn.addEventListener('click', () => {
    ensureBrowseModeUi();
    loadLaptopFs(btn.dataset.path).catch((err) => showToast(err.message));
  });
}

document.getElementById('laptop-term-here-btn').addEventListener('click', async () => {
  try {
    const res = await api('/api/v1/laptop/terminal', {
      method: 'POST',
      body: JSON.stringify({ path: state.laptopPath, session: 'laptop' }),
    });
    await refreshAll();
    document.getElementById('session-select').value = res.session;
    connectTmuxSocket(res.session);
    selectTab(document.getElementById('tab-cipher'));
    const devDetails = document.querySelector('#panel-cipher > details');
    if (devDetails) devDetails.open = true;
    showToast(`Opened tmux session in ${res.path}`);
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('laptop-mkdir-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!e.currentTarget.reportValidity()) return;
  const nameEl = document.getElementById('laptop-mkdir-name');
  const base = state.laptopPath || '~';
  const target = base === '~' ? nameEl.value.trim() : `${base}/${nameEl.value.trim()}`;
  try {
    await api('/api/v1/laptop/mkdir', { method: 'POST', body: JSON.stringify({ path: target }) });
    nameEl.value = '';
    await loadLaptopFs();
    showToast('Folder created.');
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('file-editor-close-btn').addEventListener('click', () => {
  document.getElementById('file-editor-dialog').close('close');
});
document.getElementById('file-editor-save-btn').addEventListener('click', async () => {
  if (!state.editingFilePath) return;
  try {
    const content = document.getElementById('file-editor-text').value;
    await api('/api/v1/laptop/file', {
      method: 'POST',
      body: JSON.stringify({ path: state.editingFilePath, content }),
    });
    document.getElementById('file-editor-dialog').close('saved');
    await loadLaptopFs();
    showToast('Saved file changes.');
  } catch (err) {
    document.getElementById('file-editor-note').textContent = err.message;
    showToast(err.message);
  }
});

/* Developer Console + Git + tmux */
document.getElementById('project-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!e.currentTarget.reportValidity()) return;
  const input = document.getElementById('project-path');
  try {
    await api('/api/v1/projects', { method: 'POST', body: JSON.stringify({ path: input.value.trim(), activate: true }) });
    input.value = '';
    await refreshAll();
    showToast('Project registered.');
  } catch (err) {
    showToast(err.message);
  }
});

async function launchTmux(launchAgy) {
  const form = document.getElementById('launch-form');
  if (!form.reportValidity()) return;
  const payload = {
    name: document.getElementById('launch-session').value.trim(),
    workspace: document.getElementById('active-workspace').value,
    mode: document.getElementById('launch-mode').value,
    isolation: document.getElementById('launch-isolation').value,
    launch_agy: launchAgy,
    prompt: document.getElementById('launch-prompt').value.trim() || null,
  };
  try {
    const res = await api('/api/v1/tmux/sessions', { method: 'POST', body: JSON.stringify(payload) });
    await refreshAll();
    document.getElementById('session-select').value = res.session.name;
    connectTmuxSocket(res.session.name);
    showToast(`Started tmux session "${res.session.name}".`);
  } catch (err) {
    showToast(err.message);
  }
}

document.getElementById('launch-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  await launchTmux(true);
});
document.getElementById('launch-shell-btn').addEventListener('click', () => launchTmux(false));

document.getElementById('session-select').addEventListener('change', (e) => {
  if (e.target.value) connectTmuxSocket(e.target.value);
  else closeTmuxSocket();
});

const devConsoleDetails = document.querySelector('#panel-cipher > details');
if (devConsoleDetails) {
  devConsoleDetails.addEventListener('toggle', () => {
    const sess = document.getElementById('session-select')?.value;
    if (devConsoleDetails.open && sess && state.authenticated) {
      connectTmuxSocket(sess);
    } else if (!devConsoleDetails.open) {
      closeTmuxSocket();
    }
  });
}

document.getElementById('capture-btn').addEventListener('click', async () => {
  const sess = document.getElementById('session-select').value;
  if (!sess) return;
  try {
    const res = await api(`/api/v1/tmux/sessions/${encodeURIComponent(sess)}/capture`);
    document.getElementById('tmux-output').textContent = res.output || '(empty pane)';
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('kill-session-btn').addEventListener('click', async () => {
  const sess = document.getElementById('session-select').value;
  if (!sess || !(await confirmAction(`Kill tmux session "${sess}"?`))) return;
  try {
    await api(`/api/v1/tmux/sessions/${encodeURIComponent(sess)}`, { method: 'DELETE' });
    await refreshAll();
    showToast(`Killed ${sess}.`);
  } catch (err) {
    showToast(err.message);
  }
});

for (const btn of document.querySelectorAll('.key-btn')) {
  btn.addEventListener('click', async () => {
    const sess = document.getElementById('session-select').value;
    if (!sess) return;
    const rawKey = btn.dataset.rawKey;
    const litKey = btn.dataset.literalKey;
    if (state.tmuxSocket?.readyState === WebSocket.OPEN) {
      sendTmuxWsPayload({
        type: 'keys',
        keys: rawKey || litKey,
        literal: !rawKey,
        press_enter: Boolean(litKey),
      }).catch((err) => showToast(err.message));
      return;
    }
    try {
      await api(`/api/v1/tmux/sessions/${encodeURIComponent(sess)}/keys`, {
        method: 'POST',
        body: JSON.stringify({ keys: rawKey || litKey, literal: !rawKey, press_enter: Boolean(litKey) }),
      });
    } catch (err) {
      showToast(err.message);
    }
  });
}

document.getElementById('tmux-send-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const sess = document.getElementById('session-select').value;
  const input = document.getElementById('tmux-input');
  if (!sess || !input.value) return;
  const text = input.value;
  input.value = '';
  if (state.tmuxSocket?.readyState === WebSocket.OPEN) {
    sendTmuxWsPayload({ type: 'keys', keys: text, literal: true, press_enter: true }).catch((err) => showToast(err.message));
    return;
  }
  try {
    await api(`/api/v1/tmux/sessions/${encodeURIComponent(sess)}/keys`, {
      method: 'POST',
      body: JSON.stringify({ keys: text, literal: true, press_enter: true }),
    });
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('agy-job-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!e.currentTarget.reportValidity()) return;
  const workspace = document.getElementById('active-workspace').value;
  const prompt = document.getElementById('agy-job-prompt').value.trim();
  if (!workspace) {
    showToast('Select a Git workspace first.');
    return;
  }
  try {
    const started = await api('/api/v1/agy/run', {
      method: 'POST',
      body: JSON.stringify({ workspace, prompt, mode: document.getElementById('launch-mode').value, sandbox: true }),
    });
    state.activeJobId = started.job_id;
    document.getElementById('job-status-pill').textContent = 'running';
    clearInterval(state.jobTimer);
    state.jobTimer = setInterval(async () => {
      try {
        const job = await api(`/api/v1/agy/jobs/${encodeURIComponent(state.activeJobId)}`);
        document.getElementById('job-status-pill').textContent = job.status;
        document.getElementById('agy-job-output').textContent = job.lines.join('\n') || '(running...)';
        if (job.status !== 'running') {
          clearInterval(state.jobTimer);
          state.jobTimer = null;
        }
      } catch (err) {
        clearInterval(state.jobTimer);
        state.jobTimer = null;
        document.getElementById('job-status-pill').textContent = 'error';
        showToast(err.message);
      }
    }, 1000);
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('diff-refresh-btn').addEventListener('click', loadGitDiff);
document.getElementById('revert-selected-btn').addEventListener('click', async () => {
  const wsPath = document.getElementById('active-workspace').value;
  const paths = [...document.querySelectorAll('#git-files-list input:checked')].map((n) => n.value);
  if (!wsPath || !paths.length) return;
  if (!(await confirmAction(`Revert ${paths.length} selected file(s) back to HEAD?`))) return;
  try {
    await api('/api/v1/git/revert', { method: 'POST', body: JSON.stringify({ workspace: wsPath, paths }) });
    await loadGitDiff();
    showToast(`Reverted ${paths.length} file(s).`);
  } catch (err) {
    showToast(err.message);
  }
});

/* CIPHER Panel + Verify Loop */
function appendCipherChat(role, text, meta = '') {
  const log = document.getElementById('cipher-chat-log');
  if (log.firstChild && log.firstChild.nodeType === Node.TEXT_NODE) {
    log.replaceChildren();
  }
  const label = role === 'user' ? 'You' : `CIPHER${meta ? ` (${meta})` : ''}`;
  const labelEl = el('strong', { text: `${label}: ` });
  const bodyEl = el('span', { text });
  const card = el('div', { class: `chat-msg ${role === 'user' ? 'user' : 'jarvis'}` }, [
    labelEl,
    bodyEl,
  ]);
  log.appendChild(card);
  log.scrollTop = log.scrollHeight;
  return { card, labelEl, bodyEl };
}

function updateCipherChatNode(node, text, meta = '') {
  if (!node) return;
  node.labelEl.textContent = `CIPHER${meta ? ` (${meta})` : ''}: `;
  node.bodyEl.textContent = text;
  const log = document.getElementById('cipher-chat-log');
  log.scrollTop = log.scrollHeight;
}

async function streamCipherPrompt(message, model, provider, onMeta, onDelta) {
  const payload = JSON.stringify({ message, model: model || null, provider: provider || null });
  if (state.e2eKey) {
    const res = await api('/api/v1/cipher/chat', {
      method: 'POST',
      timeoutMs: 120000,
      body: payload,
    });
    return {
      reply: res.reply || JSON.stringify(res),
      provider: res.provider || null,
      model: res.model || null,
      action: res.action || null,
      cached: Boolean(res.cached),
      latency_ms: res.latency_ms ?? null,
    };
  }

  const res = await fetch(withBase('/api/v1/cipher/stream'), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: payload,
  });
  if (!res.ok) {
    const txt = await res.text().catch(() => '');
    let msg = `Stream failed (${res.status})`;
    try {
      const errObj = txt ? JSON.parse(txt) : {};
      msg = errObj.detail || errObj.error || msg;
    } catch {}
    throw new Error(msg);
  }
  if (!res.body || typeof res.body.getReader !== 'function') {
    const fallback = await api('/api/v1/cipher/chat', {
      method: 'POST',
      timeoutMs: 120000,
      body: payload,
    });
    return {
      reply: fallback.reply || JSON.stringify(fallback),
      provider: fallback.provider || null,
      model: fallback.model || null,
      action: fallback.action || null,
      cached: Boolean(fallback.cached),
      latency_ms: fallback.latency_ms ?? null,
    };
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let finalMeta = {};
  let accumulated = '';

  const processBlock = (block) => {
    const lines = block.split(/\r?\n/);
    let evName = 'message';
    const dataLines = [];
    for (const line of lines) {
      if (line.startsWith('event:')) evName = line.slice(6).trim();
      else if (line.startsWith('data:')) dataLines.push(line.slice(5).trim());
    }
    if (!dataLines.length) return;
    let obj = {};
    try {
      obj = JSON.parse(dataLines.join('\n'));
    } catch {
      return;
    }
    if (evName === 'meta') {
      finalMeta = { ...finalMeta, ...obj };
      if (onMeta) onMeta(finalMeta);
    } else if (evName === 'token') {
      const delta = obj.delta || obj.token || '';
      if (delta) {
        accumulated += delta;
        if (onDelta) onDelta(accumulated, finalMeta);
      }
    } else if (evName === 'error') {
      throw new Error(obj.error || obj.detail || 'Stream error');
    } else if (evName === 'done') {
      finalMeta = { ...finalMeta, ...obj };
      if (obj.reply && !accumulated) accumulated = obj.reply;
    }
  };

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let sep;
    while ((sep = buffer.indexOf('\n\n')) !== -1) {
      const rawBlock = buffer.slice(0, sep);
      buffer = buffer.slice(sep + 2);
      if (rawBlock.trim()) processBlock(rawBlock);
    }
  }
  buffer += decoder.decode();
  if (buffer.trim()) processBlock(buffer);

  return {
    reply: finalMeta.reply || accumulated || 'Done.',
    provider: finalMeta.provider || null,
    model: finalMeta.model || null,
    action: finalMeta.action || null,
    cached: Boolean(finalMeta.cached),
    latency_ms: finalMeta.latency_ms ?? null,
  };
}

function renderProviderData(pRes) {
  const provSel = document.getElementById('cipher-provider-select');
  const privSel = document.getElementById('cipher-privacy-select');
  const cacheChk = document.getElementById('cipher-cache-chk');
  const noteEl = document.getElementById('cipher-provider-note');
  if (!pRes || pRes.supported === false) {
    noteEl.textContent = 'Running standard local Ollama mode (provider switcher unavailable on this CIPHER build).';
    return;
  }
  const settings = pRes.settings || {};
  const list = pRes.providers || [];
  provSel.replaceChildren();
  provSel.appendChild(el('option', { value: 'auto', text: 'Auto (Fastest Available)' }));
  for (const p of list) {
    const stateTag = p.available ? 'ready' : 'unavailable';
    const label = `${p.label || p.id} · ${stateTag}`;
    provSel.appendChild(el('option', { value: p.id, text: label }));
  }
  if (settings.preferred_provider) provSel.value = settings.preferred_provider;
  if (settings.privacy_mode) privSel.value = settings.privacy_mode;
  cacheChk.checked = settings.cache_enabled !== false;

  const readyLabels = list.filter((p) => p.available).map((p) => p.id);
  noteEl.textContent = `Mode: ${settings.privacy_mode || 'hybrid'} · Ready providers: ${readyLabels.length ? readyLabels.join(', ') : 'none'}`;
}

async function loadCipherProviders() {
  try {
    const res = await api('/api/v1/cipher/providers');
    renderProviderData(res);
  } catch (err) {
    document.getElementById('cipher-provider-note').textContent = err.message;
  }
}

async function loadCipherVault() {
  const sumEl = document.getElementById('cipher-vault-summary');
  const listEl = document.getElementById('cipher-vault-list');
  try {
    const res = await api('/api/v1/cipher/vault?limit=15');
    if (res.supported === false) {
      sumEl.textContent = 'Encrypted vault requires updated CIPHER backend.';
      listEl.replaceChildren();
      return;
    }
    const stats = res.stats || {};
    const recent = res.recent || [];
    sumEl.textContent = `Fernet AES-128 Vault: ${stats.records ?? recent.length} entries · ${stats.cache_entries ?? 0} cached · Secrets scrubbed before storage`;
    listEl.replaceChildren();
    if (!recent.length) {
      listEl.appendChild(el('li', { class: 'muted', text: 'No encrypted interactions stored yet.' }));
      return;
    }
    for (const item of recent.slice(0, 8)) {
      const meta = [item.provider, item.model, item.latency_ms ? `${item.latency_ms}ms` : '', item.cached ? 'cached' : '']
        .filter(Boolean)
        .join(' · ');
      listEl.appendChild(
        el('li', { class: 'artifact-item' }, [
          el('div', { class: 'item-meta' }, [
            el('strong', { text: `${item.prompt || '(empty)'}` }),
            el('div', { class: 'muted', text: `${meta ? `${meta} — ` : ''}${(item.reply || '').slice(0, 120)}` }),
          ]),
        ])
      );
    }
  } catch (err) {
    sumEl.textContent = err.message;
  }
}

function renderCipherLoops(loops) {
  const list = document.getElementById('cipher-loops-list');
  list.replaceChildren();
  if (!loops.length) {
    list.appendChild(el('li', { class: 'muted', text: 'No verification loops started yet.' }));
    return;
  }
  const latest = loops[0];
  document.getElementById('cipher-loop-pill').textContent = `${latest.status} (${latest.current_iteration}/${latest.max_iterations})`;
  for (const job of loops) {
    const iterNotes = (job.iterations || [])
      .map((it) => `#${it.iteration}[${it.verdict}]: ${it.critic_summary || (it.issues || []).join('; ') || 'checked'}`)
      .join(' | ');
    const info = el('div', { class: 'item-meta' }, [
      el('strong', { text: `${job.id} · ${job.status.toUpperCase()} (${job.current_iteration}/${job.max_iterations})` }),
      el('div', { class: 'muted', text: `${job.goal} — ${job.final_summary || iterNotes || 'running...'}` }),
    ]);
    const actions = [];
    if (job.status === 'queued' || job.status === 'running') {
      actions.push(
        el('button', {
          type: 'button',
          class: 'btn danger',
          text: 'Cancel',
          onclick: async () => {
            try {
              await api(`/api/v1/cipher/loops/${encodeURIComponent(job.id)}/cancel`, { method: 'POST' });
              await loadCipherLoops();
            } catch (err) {
              showToast(err.message);
            }
          },
        })
      );
    }
    list.appendChild(el('li', { class: 'artifact-item' }, [info, el('div', { class: 'action-row' }, actions)]));
  }
}

async function loadCipherLoops() {
  try {
    const res = await api('/api/v1/cipher/loops');
    const loops = res.loops || [];
    renderCipherLoops(loops);
    const hasActive = loops.some((j) => j.status === 'queued' || j.status === 'running');
    if (hasActive && !state.cipherLoopTimer) {
      state.cipherLoopTimer = setInterval(loadCipherLoops, 2500);
    } else if (!hasActive && state.cipherLoopTimer) {
      clearInterval(state.cipherLoopTimer);
      state.cipherLoopTimer = null;
    }
  } catch {}
}

async function loadCipherPanel() {
  const pill = document.getElementById('cipher-status-pill');
  const meta = document.getElementById('cipher-status-meta');
  const wsInput = document.getElementById('cipher-loop-workspace');
  if (!wsInput.value && state.overview?.active_project) {
    wsInput.value = state.overview.active_project;
  }

  const st = await api('/api/v1/cipher/status');
  pill.textContent = st.online ? 'ONLINE' : 'OFFLINE';
  pill.classList.toggle('teal', Boolean(st.online));
  const provs = st.health?.providers || [];
  const activeProv = provs.find((p) => p.available && p.id !== 'ollama');
  meta.textContent = st.online
    ? (st.health?.local_llm?.available
        ? `Ollama (${st.health.local_llm.chat_model || 'local'}) + Multi-Provider Vault active`
        : activeProv
          ? `${activeProv.label || activeProv.id} active (${st.health?.provider_settings?.privacy_mode || 'hybrid'})`
          : 'OS Engine & Encrypted Vault active')
    : 'CIPHER is offline. Tap "Start CIPHER" to launch locally.';

  if (!st.online) {
    document.getElementById('cipher-traps-list').replaceChildren();
    document.getElementById('cipher-loops-list').replaceChildren();
    document.getElementById('cipher-vault-list').replaceChildren();
    return;
  }

  await Promise.all([loadCipherProviders(), loadCipherVault()]);

  try {
    const mRes = await api('/api/v1/cipher/models');
    for (const [selId, chosen] of [['cipher-chat-model', mRes.chat_model], ['cipher-critic-model', mRes.critic_model]]) {
      const sel = document.getElementById(selId);
      sel.replaceChildren();
      for (const m of mRes.models || []) {
        const opt = el('option', { value: m.name, text: `${m.name} (${m.parameter_size || m.size_gb + 'G'})` });
        if (m.name === chosen) opt.selected = true;
        sel.appendChild(opt);
      }
      if (!sel.options.length) sel.appendChild(el('option', { value: '', text: 'Default local model' }));
    }
  } catch {}

  try {
    const tRes = await api('/api/v1/cipher/traps');
    const traps = tRes.traps || {};
    const list = document.getElementById('cipher-traps-list');
    list.replaceChildren();
    for (const [key, t] of Object.entries(traps)) {
      list.appendChild(
        el('li', { class: 'artifact-item' }, [
          el('div', { class: 'item-meta' }, [
            el('strong', { text: t.name || key }),
            el('div', { class: 'muted', text: `${(t.apps || []).join(', ')} ${(t.sites || []).join(', ')}` }),
          ]),
          el('div', { class: 'action-row' }, [
            el('button', {
              type: 'button',
              class: 'btn secondary',
              text: 'Run',
              onclick: async () => {
                try {
                  const r = await api(`/api/v1/cipher/traps/${encodeURIComponent(key)}/run`, { method: 'POST' });
                  showToast(r.reply || `Ran trap ${key}`);
                } catch (err) {
                  showToast(err.message);
                }
              },
            }),
            el('button', {
              type: 'button',
              class: 'btn secondary',
              text: 'Close',
              onclick: async () => {
                try {
                  const r = await api(`/api/v1/cipher/traps/${encodeURIComponent(key)}/close`, { method: 'POST' });
                  showToast(r.reply || `Closed trap ${key}`);
                } catch (err) {
                  showToast(err.message);
                }
              },
            }),
          ]),
        ])
      );
    }
  } catch {}

  await loadCipherLoops();
}

document.getElementById('cipher-start-btn').addEventListener('click', async () => {
  try {
    await api('/api/v1/cipher/start', { method: 'POST' });
    await loadCipherPanel();
    showToast('CIPHER local engine started.');
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('cipher-stop-btn').addEventListener('click', async () => {
  try {
    const res = await api('/api/v1/cipher/stop', { method: 'POST' });
    await loadCipherPanel();
    showToast(res.stopped ? 'Stopped managed CIPHER.' : (res.note || 'Not managed by Strain.'));
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('cipher-reset-btn').addEventListener('click', async () => {
  try {
    await api('/api/v1/cipher/reset', { method: 'POST' });
    document.getElementById('cipher-chat-log').textContent = 'Conversation cleared.';
    showToast('Cleared CIPHER conversation.');
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('cipher-loops-refresh').addEventListener('click', loadCipherLoops);

document.getElementById('cipher-save-models-btn').addEventListener('click', async () => {
  try {
    await api('/api/v1/cipher/models/config', {
      method: 'POST',
      body: JSON.stringify({
        chat_model: document.getElementById('cipher-chat-model').value || null,
        critic_model: document.getElementById('cipher-critic-model').value || null,
      }),
    });
    showToast('Saved local Ollama model preferences.');
  } catch (err) {
    showToast(err.message);
  }
});

async function saveCipherProviderConfig() {
  try {
    const res = await api('/api/v1/cipher/providers', {
      method: 'POST',
      body: JSON.stringify({
        preferred_provider: document.getElementById('cipher-provider-select').value,
        privacy_mode: document.getElementById('cipher-privacy-select').value,
        cache_enabled: document.getElementById('cipher-cache-chk').checked,
      }),
    });
    renderProviderData(res);
    showToast('Updated AI provider & privacy mode.');
  } catch (err) {
    showToast(err.message);
  }
}

document.getElementById('cipher-save-providers-btn').addEventListener('click', saveCipherProviderConfig);
document.getElementById('cipher-provider-select').addEventListener('change', saveCipherProviderConfig);
document.getElementById('cipher-privacy-select').addEventListener('change', saveCipherProviderConfig);
document.getElementById('cipher-cache-chk').addEventListener('change', saveCipherProviderConfig);
document.getElementById('cipher-vault-refresh-btn').addEventListener('click', loadCipherVault);
document.getElementById('cipher-vault-clear-btn').addEventListener('click', async () => {
  try {
    const res = await api('/api/v1/cipher/vault', { method: 'DELETE' });
    showToast(`Cleared ${res.cleared_records ?? 0} encrypted vault entries.`);
    await loadCipherVault();
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('cipher-chat-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!e.currentTarget.reportValidity()) return;
  const input = document.getElementById('cipher-chat-input');
  const msg = input.value.trim();
  input.value = '';
  appendCipherChat('user', msg);
  const botNode = appendCipherChat('jarvis', 'Thinking...', 'streaming');
  try {
    const chatModel = document.getElementById('cipher-chat-model').value || null;
    const provider = document.getElementById('cipher-provider-select').value || null;
    const res = await streamCipherPrompt(
      msg,
      chatModel,
      provider,
      (m) => {
        const tag = [m.provider, m.model].filter(Boolean).join(' · ') || 'streaming';
        updateCipherChatNode(botNode, botNode.bodyEl.textContent === 'Thinking...' ? '' : botNode.bodyEl.textContent, tag);
      },
      (textSoFar, m) => {
        const tag = [m.provider, m.model].filter(Boolean).join(' · ') || 'streaming';
        updateCipherChatNode(botNode, textSoFar, tag);
      }
    );
    const doneTag = [res.provider, res.model, res.latency_ms ? `${res.latency_ms}ms` : '', res.cached ? 'cached' : '', res.action]
      .filter(Boolean)
      .join(' · ');
    updateCipherChatNode(botNode, res.reply, doneTag);
    await loadCipherVault();
  } catch (err) {
    updateCipherChatNode(botNode, err.message, 'error');
  }
});

document.getElementById('cipher-loop-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!e.currentTarget.reportValidity()) return;
  const probeUrl = document.getElementById('cipher-loop-probe-url').value.trim();
  const probeStart = document.getElementById('cipher-loop-probe-start').value.trim();
  const probeText = document.getElementById('cipher-loop-probe-text').value.trim();
  const verifyCmd = document.getElementById('cipher-loop-verify').value.trim();
  const payload = {
    workspace: document.getElementById('cipher-loop-workspace').value.trim(),
    goal: document.getElementById('cipher-loop-goal').value.trim(),
    user_script: document.getElementById('cipher-loop-script').value.trim(),
    verify_commands: verifyCmd ? [verifyCmd] : [],
    max_iterations: Number(document.getElementById('cipher-loop-iters').value || 3),
    model: document.getElementById('cipher-critic-model').value || null,
  };
  if (probeUrl && probeStart) {
    payload.launch_probe = {
      start_cmd: probeStart,
      probe_url: probeUrl,
      expected_text: probeText || null,
    };
  }
  try {
    const res = await api('/api/v1/cipher/loops', { method: 'POST', body: JSON.stringify(payload) });
    showToast(`Started verify loop ${res.loop?.id || ''}`);
    await loadCipherLoops();
  } catch (err) {
    showToast(err.message);
  }
});

/* System controls */
document.getElementById('pair-target-auto').addEventListener('click', () => loadPairing('auto').catch((err) => showToast(err.message)));
document.getElementById('pair-target-relay').addEventListener('click', () => loadPairing('relay').catch((err) => showToast(err.message)));
document.getElementById('pair-target-lan').addEventListener('click', () => loadPairing('lan').catch((err) => showToast(err.message)));
document.getElementById('pair-target-wg').addEventListener('click', () => loadPairing('wg').catch((err) => showToast(err.message)));

document.getElementById('relay-config-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const secretVal = document.getElementById('relay-secret-input').value.trim();
    const res = await api('/api/v1/relay/config', {
      method: 'POST',
      body: JSON.stringify({
        relay_url: document.getElementById('relay-url-input').value.trim(),
        enabled: document.getElementById('relay-enabled-chk').checked,
        shared_secret: secretVal || null,
      }),
    });
    document.getElementById('relay-secret-input').value = '';
    document.getElementById('relay-remote-url').textContent = res.remote_base_url || '—';
    await loadRelayStatus();
    await loadPairing('relay');
    showToast('Saved cross-network relay configuration.');
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('relay-rotate-btn').addEventListener('click', async () => {
  if (!(await confirmAction('Rotate relay Device ID? Existing Render bookmarks will stop working.'))) return;
  try {
    await api('/api/v1/relay/config', {
      method: 'POST',
      body: JSON.stringify({
        relay_url: document.getElementById('relay-url-input').value.trim(),
        enabled: document.getElementById('relay-enabled-chk').checked,
        rotate_device: true,
      }),
    });
    await loadRelayStatus();
    await loadPairing('relay');
    showToast('Rotated workstation relay Device ID.');
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('relay-copy-url-btn').addEventListener('click', async () => {
  const txt = document.getElementById('relay-remote-url').textContent;
  if (!txt || txt === '—') return;
  await copyText(txt).then(() => showToast('Copied relay URL.')).catch((err) => showToast(err.message));
});

const PRIVACY_TOGGLES = [
  ['priv-e2e-relay', 'require_e2e_for_relay'],
  ['priv-remote-unlock', 'remote_unlock_enabled'],
  ['priv-camera-enabled', 'camera_enabled'],
  ['priv-files-read', 'files_read_enabled'],
  ['priv-files-write', 'files_write_enabled'],
  ['priv-clipboard', 'clipboard_enabled'],
];

for (const [elemId, fieldKey] of PRIVACY_TOGGLES) {
  document.getElementById(elemId).addEventListener('change', async (e) => {
    const chk = e.currentTarget;
    try {
      await api('/api/v1/privacy/policy', {
        method: 'POST',
        body: JSON.stringify({ [fieldKey]: chk.checked }),
      });
      await loadPrivacyStatus();
      await loadPrivacyAudit();
      showToast('Updated Privacy Shield.');
    } catch (err) {
      chk.checked = !chk.checked;
      showToast(err.message);
    }
  });
}

document.getElementById('privacy-run-check-btn').addEventListener('click', async () => {
  try {
    await loadPrivacyStatus();
    await loadPrivacyAudit();
    showToast('Privacy verification completed.');
  } catch (err) {
    showToast(err.message);
  }
});
document.getElementById('privacy-refresh-audit-btn').addEventListener('click', loadPrivacyAudit);
document.getElementById('feedback-refresh-btn').addEventListener('click', loadFeedback);

document.getElementById('feedback-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await api('/api/v1/feedback', {
      method: 'POST',
      body: JSON.stringify({
        category: document.getElementById('feedback-category').value,
        rating: Number(document.getElementById('feedback-rating').value || 5),
        keep_notes: document.getElementById('feedback-keep').value.trim(),
        change_notes: document.getElementById('feedback-change').value.trim(),
      }),
    });
    e.currentTarget.reset();
    document.getElementById('feedback-rating').value = '5';
    await loadFeedback();
    showToast('Saved feedback note.');
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('adb-reverse-btn').addEventListener('click', async () => {
  try {
    const res = await api('/api/v1/mobile/adb-reverse', { method: 'POST', body: JSON.stringify({}) });
    document.getElementById('pair-url-preview').textContent = res.adb_reverse.local_url;
    setQrImage(document.getElementById('pair-qr-img'), res.qr_svg);
    document.getElementById('pair-qr-fallback').hidden = Boolean(res.qr_svg);
    showToast(`USB ADB active for ${res.adb_reverse.serial}`);
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('copy-pair-url-btn').addEventListener('click', async () => {
  const url = document.getElementById('pair-url-preview').textContent;
  if (!url || url === '—') return;
  try {
    await copyText(url);
    showToast('Pairing URL copied.');
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('wg-init-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!e.currentTarget.reportValidity()) return;
  try {
    await api('/api/v1/wireguard/init', {
      method: 'POST',
      body: JSON.stringify({
        endpoint: document.getElementById('wg-endpoint').value.trim(),
        listen_port: Number(document.getElementById('wg-port').value || 51820),
      }),
    });
    await loadWireguard();
    showToast('WireGuard server settings updated.');
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('wg-peer-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!e.currentTarget.reportValidity()) return;
  const input = document.getElementById('wg-peer-name');
  try {
    const res = await api('/api/v1/wireguard/peers', {
      method: 'POST',
      body: JSON.stringify({ name: input.value.trim() }),
    });
    input.value = '';
    await loadWireguard();
    openArtifactModal(`Scan in WireGuard App · ${res.peer.name}`, res.peer.address, res.config, res.qr_svg);
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('wol-add-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!e.currentTarget.reportValidity()) return;
  const form = e.currentTarget;
  try {
    await api('/api/v1/wol/targets', {
      method: 'POST',
      body: JSON.stringify({
        name: document.getElementById('wol-name').value.trim(),
        mac: document.getElementById('wol-mac').value.trim(),
      }),
    });
    form.reset();
    await loadWol();
    showToast('Wake-on-LAN target saved.');
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('laptop-procs-refresh').addEventListener('click', loadLaptopProcesses);
document.getElementById('laptop-proc-filter').addEventListener('input', () => {
  clearTimeout(document.getElementById('laptop-proc-filter')._t);
  document.getElementById('laptop-proc-filter')._t = setTimeout(loadLaptopProcesses, 250);
});

document.getElementById('artifact-copy-btn').addEventListener('click', async () => {
  try {
    await copyText(document.getElementById('artifact-pre').textContent);
    showToast('Copied to clipboard.');
  } catch (err) {
    showToast(err.message);
  }
});

window.addEventListener('beforeinstallprompt', (e) => {
  e.preventDefault();
  state.deferredInstallPrompt = e;
  document.getElementById('install-pwa-btn').hidden = false;
});

document.getElementById('install-pwa-btn').addEventListener('click', async () => {
  if (!state.deferredInstallPrompt) return;
  state.deferredInstallPrompt.prompt();
  await state.deferredInstallPrompt.userChoice;
  state.deferredInstallPrompt = null;
  document.getElementById('install-pwa-btn').hidden = true;
});

async function bootstrap() {
  const savedTheme = localStorage.getItem('strain-theme');
  if (savedTheme === 'light' || savedTheme === 'dark') {
    document.documentElement.dataset.theme = savedTheme;
  }
  initAccessibleValidation();
  initDialogSupport();

  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register(withBase('/sw.js')).catch(() => {});
  }

  await loadMeta();
  const pairedFromHash = await handleHashPairing();
  if (!pairedFromHash) {
    try {
      const authRes = await fetchWithTimeout(withBase('/api/v1/auth/status'), {}, 6000);
      const auth = await authRes.json().catch(() => ({}));
      state.fromRelay = Boolean(auth.relay);
      state.e2eRequired = Boolean(auth.e2e_required);
      state.authenticated = Boolean(auth.authenticated);

      if (!state.authenticated && canUseE2EE()) {
        const storedKey = await loadPersistedE2EKey();
        if (storedKey) {
          state.e2eKey = storedKey;
          try {
            const check = await api('/api/v1/auth/status', { suppressAuthModal: true });
            state.authenticated = Boolean(check.authenticated);
            state.fromRelay = Boolean(check.relay);
          } catch {
            state.e2eKey = null;
            await savePersistedE2EKey(null);
          }
        }
      }

      updateTransportBadge();
      updateAuthButton();
      if (state.authenticated) {
        await refreshAll();
      } else {
        openAuthDialog();
      }
    } catch (err) {
      updateTransportBadge();
      updateAuthButton();
      openAuthDialog();
      document.getElementById('auth-error').textContent = err.message || 'Unable to reach Strain server.';
    }
  }
}

document.addEventListener('visibilitychange', () => {
  if (!document.hidden) return;
  stopCameraPeek();
  clearInterval(state.cipherLoopTimer);
  state.cipherLoopTimer = null;
});
window.addEventListener('pagehide', () => {
  stopCameraPeek();
  clearInterval(state.cipherLoopTimer);
  state.cipherLoopTimer = null;
});

bootstrap().catch((err) => {
  openAuthDialog();
  document.getElementById('auth-error').textContent = err.message;
  showToast(err.message);
});
