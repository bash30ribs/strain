const state = {
  authenticated: false,
  overview: null,
  activeJobId: null,
  jobTimer: null,
  tmuxSocket: null,
  wsPingTimer: null,
  artifacts: [],
  qrUrls: new Set(),
  deferredInstallPrompt: null,
  lastPairTarget: 'auto',
  laptopPath: null,
  laptopParent: null,
  editingFilePath: null,
  cipherLoopTimer: null,
};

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
    document.ariaNotify(msg);
    return;
  }
  const region = document.getElementById('aria-announcer');
  if (region) region.textContent = msg;
}

function showToast(message) {
  if (document.querySelector('dialog[open]')) {
    return;
  }
  const region = document.getElementById('toast-region');
  for (const prev of region.querySelectorAll('.toast')) {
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
    toast.showPopover();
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
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.className = 'visually-hidden';
  document.body.appendChild(ta);
  ta.select();
  const ok = document.execCommand('copy');
  ta.remove();
  if (!ok) throw new Error('Clipboard copy unavailable on this origin.');
}

async function api(url, opts = {}) {
  const { timeoutMs = 15000, ...rest } = opts;
  const res = await fetchWithTimeout(
    url,
    {
      headers: { 'Content-Type': 'application/json', ...(rest.headers || {}) },
      ...rest,
    },
    timeoutMs
  );
  if (res.status === 401) {
    state.authenticated = false;
    updateAuthButton();
    openAuthDialog();
    throw new Error('Authentication required');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || `Request failed (${res.status})`);
  }
  return data;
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
  tab.scrollIntoView({ block: 'nearest', inline: 'nearest' });

  if (!state.authenticated) return;
  if (targetId === 'panel-home') loadHomeApps();
  else if (targetId === 'panel-files') loadLaptopFs();
  else if (targetId === 'panel-cipher') {
    loadCipherPanel();
    loadGitDiff();
  } else if (targetId === 'panel-system') {
    loadMobileAndWg();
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
    const meta = await fetchWithTimeout('/api/v1/meta', {}, 6000).then((r) => r.json());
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
  document.getElementById('vital-cpu').textContent = `${cpuVal}%`;
  document.getElementById('meter-cpu').value = Math.min(100, Math.max(0, cpuVal));
  document.getElementById('vital-ram').textContent = `${m.memory_used_gb ?? '?'}/${m.memory_total_gb ?? '?'} GB`;
  document.getElementById('meter-ram').value = Math.min(100, Math.max(0, ramVal));

  if (m.battery_percent !== null && m.battery_percent !== undefined) {
    document.getElementById('vital-bat').textContent = `${m.battery_percent}%${m.battery_plugged ? ' AC' : ''}`;
    document.getElementById('meter-bat').value = Math.min(100, Math.max(0, m.battery_percent));
  } else {
    document.getElementById('vital-bat').textContent = 'AC Power';
    document.getElementById('meter-bat').value = 100;
  }
  setAudioVitals(m.volume_percent, m.muted);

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
    connectTmuxSocket(sessSelect.value);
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
              await api('/api/v1/laptop/windows/focus', { method: 'POST', body: JSON.stringify({ address: w.address }) });
              showToast(`Focused ${w.app}`);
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
                body: JSON.stringify({ address: w.address || null, pid: w.pid || null, app_name: w.app, force_kill: true }),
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
  else if (panelId === 'panel-files') await loadLaptopFs();
  else if (panelId === 'panel-cipher') await Promise.all([loadCipherPanel(), loadGitDiff()]);
  else if (panelId === 'panel-system') {
    await Promise.all([loadMobileAndWg(), loadLaptopProcesses(), loadLaptopServices(), loadProvision(), loadWol()]);
  }
}

function clearSensitiveDomState() {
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
  for (const id of ['pair-qr-img', 'artifact-qr-img']) {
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
  document.getElementById('home-apps-list').replaceChildren();
  document.getElementById('wg-peers-list').replaceChildren();
  document.getElementById('provision-list').replaceChildren();
  document.getElementById('wol-targets-list').replaceChildren();
  document.getElementById('git-files-list').replaceChildren();
  document.getElementById('git-diff-pre').textContent = 'Sign in to inspect git diff.';
  document.getElementById('tmux-output').textContent = 'Sign in to view tmux stream.';
  document.getElementById('agy-job-output').textContent = 'No task executed yet.';
  document.getElementById('laptop-fs-list').replaceChildren();
  document.getElementById('laptop-breadcrumbs').replaceChildren();
  document.getElementById('laptop-proc-list').replaceChildren();
  document.getElementById('laptop-svc-list').replaceChildren();
  document.getElementById('cipher-chat-log').textContent = 'Sign in to talk to local CIPHER.';
  document.getElementById('cipher-traps-list').replaceChildren();
  document.getElementById('cipher-loops-list').replaceChildren();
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

function connectTmuxSocket(sessionName) {
  if (!sessionName || !state.authenticated) return;
  if (state.tmuxSocket && state.tmuxSocket.datasetSession === sessionName && state.tmuxSocket.readyState <= 1) {
    return;
  }
  closeTmuxSocket();
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  const ws = new WebSocket(`${proto}://${location.host}/ws/v1/tmux/${encodeURIComponent(sessionName)}`);
  ws.datasetSession = sessionName;
  state.tmuxSocket = ws;
  const badge = document.getElementById('ws-status-badge');
  badge.textContent = 'Connecting';

  ws.addEventListener('open', () => {
    badge.textContent = 'Live';
    state.wsPingTimer = setInterval(() => {
      if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'ping' }));
    }, 20000);
  });
  ws.addEventListener('message', (ev) => {
    try {
      const frame = JSON.parse(ev.data);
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
        const res = await api(`/api/v1/wireguard/peers/${encodeURIComponent(peer.name)}/config`);
        openArtifactModal(`WireGuard Peer · ${peer.name}`, `${res.address}`, res.config, res.qr_svg);
      },
    });
    const delBtn = el('button', {
      type: 'button',
      class: 'btn danger',
      text: 'Remove',
      onclick: async () => {
        if (!(await confirmAction(`Remove WireGuard peer "${peer.name}"?`))) return;
        await api(`/api/v1/wireguard/peers/${encodeURIComponent(peer.name)}`, { method: 'DELETE' });
        await loadWireguard();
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
        await api('/api/v1/wol/send', { method: 'POST', body: JSON.stringify({ mac: item.mac }) });
        showToast(`Sent WoL packet to ${item.mac}`);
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
            await api(`/api/v1/wol/targets/${encodeURIComponent(item.name)}`, { method: 'DELETE' });
            await loadWol();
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

async function loadLaptopFs(pathOverride = state.laptopPath) {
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

  const list = document.getElementById('laptop-fs-list');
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
      actions.push(
        el('button', {
          type: 'button',
          class: 'btn secondary',
          text: entry.is_dir ? 'Open' : 'View / Edit',
          onclick: () => (entry.is_dir ? loadLaptopFs(entry.path) : openLaptopFile(entry.path)),
        })
      );
    }
    list.appendChild(el('li', { class: 'artifact-item' }, [info, el('div', { class: 'action-row' }, actions)]));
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
  const search = document.getElementById('laptop-proc-filter').value.trim();
  const qs = new URLSearchParams({ limit: '30' });
  if (search) qs.set('search', search);
  const data = await api(`/api/v1/laptop/processes?${qs.toString()}`);
  const list = document.getElementById('laptop-proc-list');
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

/* ── Auth & Boot ──────────────────────────────────────────────── */
async function performLogin(tokenValue) {
  await fetchWithTimeout(
    '/api/v1/auth/login',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: tokenValue.trim() }),
    },
    8000
  ).then(async (res) => {
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || 'Authentication failed');
  });
  state.authenticated = true;
  updateAuthButton();
  const dlg = document.getElementById('auth-dialog');
  if (dlg.open) dlg.close('authenticated');
  await refreshAll();
  showToast('Connected to laptop.');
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
  await api('/api/v1/auth/logout', { method: 'POST' });
  state.authenticated = false;
  clearSensitiveDomState();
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
  await refreshAll();
  showToast('Refreshed status.');
});

document.getElementById('theme-btn').addEventListener('click', () => {
  const root = document.documentElement;
  const next = root.dataset.theme === 'light' ? 'dark' : 'light';
  root.dataset.theme = next;
  localStorage.setItem('strain-theme', next);
});

document.getElementById('inhibit-btn').addEventListener('click', async () => {
  const res = await api('/api/v1/inhibit/toggle', { method: 'POST' });
  document.getElementById('inhibit-btn').setAttribute('aria-checked', res.active ? 'true' : 'false');
  document.getElementById('inhibit-label').textContent = res.active ? 'Awake: On' : 'Awake: Off';
  showToast(res.active ? 'Laptop kept awake.' : 'Idle sleep allowed.');
});

document.getElementById('home-apps-refresh').addEventListener('click', loadHomeApps);

for (const btn of document.querySelectorAll('.quick-act-btn')) {
  btn.addEventListener('click', async () => {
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
    const res = await api('/api/v1/cipher/chat', {
      method: 'POST',
      timeoutMs: 120000,
      body: JSON.stringify({ message: promptText }),
    });
    box.textContent = res.reply || JSON.stringify(res);
    if (['close_app', 'close_window', 'open_app', 'trap_run', 'trap_close'].includes(res.action)) {
      await loadHomeApps();
    }
  } catch (err) {
    box.textContent = err.message;
  }
}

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
document.getElementById('laptop-up-btn').addEventListener('click', () => {
  if (state.laptopParent) loadLaptopFs(state.laptopParent);
});
document.getElementById('laptop-refresh-btn').addEventListener('click', () => loadLaptopFs());
document.getElementById('laptop-hidden-chk').addEventListener('change', () => loadLaptopFs());
for (const btn of document.querySelectorAll('.file-shortcut')) {
  btn.addEventListener('click', () => {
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
  connectTmuxSocket(e.target.value);
});

document.getElementById('capture-btn').addEventListener('click', async () => {
  const sess = document.getElementById('session-select').value;
  if (!sess) return;
  const res = await api(`/api/v1/tmux/sessions/${encodeURIComponent(sess)}/capture`);
  document.getElementById('tmux-output').textContent = res.output || '(empty pane)';
});

document.getElementById('kill-session-btn').addEventListener('click', async () => {
  const sess = document.getElementById('session-select').value;
  if (!sess || !(await confirmAction(`Kill tmux session "${sess}"?`))) return;
  await api(`/api/v1/tmux/sessions/${encodeURIComponent(sess)}`, { method: 'DELETE' });
  await refreshAll();
  showToast(`Killed ${sess}.`);
});

for (const btn of document.querySelectorAll('.key-btn')) {
  btn.addEventListener('click', async () => {
    const sess = document.getElementById('session-select').value;
    if (!sess) return;
    const rawKey = btn.dataset.rawKey;
    const litKey = btn.dataset.literalKey;
    if (state.tmuxSocket?.readyState === WebSocket.OPEN) {
      state.tmuxSocket.send(JSON.stringify({
        type: 'keys',
        keys: rawKey || litKey,
        literal: !rawKey,
        press_enter: Boolean(litKey),
      }));
      return;
    }
    await api(`/api/v1/tmux/sessions/${encodeURIComponent(sess)}/keys`, {
      method: 'POST',
      body: JSON.stringify({ keys: rawKey || litKey, literal: !rawKey, press_enter: Boolean(litKey) }),
    });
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
    state.tmuxSocket.send(JSON.stringify({ type: 'keys', keys: text, literal: true, press_enter: true }));
    return;
  }
  await api(`/api/v1/tmux/sessions/${encodeURIComponent(sess)}/keys`, {
    method: 'POST',
    body: JSON.stringify({ keys: text, literal: true, press_enter: true }),
  });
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
  const started = await api('/api/v1/agy/run', {
    method: 'POST',
    body: JSON.stringify({ workspace, prompt, mode: document.getElementById('launch-mode').value, sandbox: true }),
  });
  state.activeJobId = started.job_id;
  document.getElementById('job-status-pill').textContent = 'running';
  clearInterval(state.jobTimer);
  state.jobTimer = setInterval(async () => {
    const job = await api(`/api/v1/agy/jobs/${encodeURIComponent(state.activeJobId)}`);
    document.getElementById('job-status-pill').textContent = job.status;
    document.getElementById('agy-job-output').textContent = job.lines.join('\n') || '(running...)';
    if (job.status !== 'running') {
      clearInterval(state.jobTimer);
      state.jobTimer = null;
    }
  }, 1000);
});

document.getElementById('diff-refresh-btn').addEventListener('click', loadGitDiff);
document.getElementById('revert-selected-btn').addEventListener('click', async () => {
  const wsPath = document.getElementById('active-workspace').value;
  const paths = [...document.querySelectorAll('#git-files-list input:checked')].map((n) => n.value);
  if (!wsPath || !paths.length) return;
  if (!(await confirmAction(`Revert ${paths.length} selected file(s) back to HEAD?`))) return;
  await api('/api/v1/git/revert', { method: 'POST', body: JSON.stringify({ workspace: wsPath, paths }) });
  await loadGitDiff();
  showToast(`Reverted ${paths.length} file(s).`);
});

/* CIPHER Panel + Verify Loop */
function appendCipherChat(role, text, meta = '') {
  const log = document.getElementById('cipher-chat-log');
  if (log.firstChild && log.firstChild.nodeType === Node.TEXT_NODE) {
    log.replaceChildren();
  }
  const label = role === 'user' ? 'You' : `CIPHER${meta ? ` (${meta})` : ''}`;
  const card = el('div', { class: `chat-msg ${role === 'user' ? 'user' : 'jarvis'}` }, [
    el('strong', { text: `${label}: ` }),
    el('span', { text }),
  ]);
  log.appendChild(card);
  log.scrollTop = log.scrollHeight;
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
            await api(`/api/v1/cipher/loops/${encodeURIComponent(job.id)}/cancel`, { method: 'POST' });
            await loadCipherLoops();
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
  meta.textContent = st.online
    ? `Local Ollama active (${st.health?.local_llm?.chat_model || 'local'}) · 0 third-party cloud`
    : 'CIPHER is offline. Tap "Start CIPHER" to launch locally.';

  if (!st.online) {
    document.getElementById('cipher-traps-list').replaceChildren();
    document.getElementById('cipher-loops-list').replaceChildren();
    return;
  }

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
                const r = await api(`/api/v1/cipher/traps/${encodeURIComponent(key)}/run`, { method: 'POST' });
                showToast(r.reply || `Ran trap ${key}`);
              },
            }),
            el('button', {
              type: 'button',
              class: 'btn secondary',
              text: 'Close',
              onclick: async () => {
                const r = await api(`/api/v1/cipher/traps/${encodeURIComponent(key)}/close`, { method: 'POST' });
                showToast(r.reply || `Closed trap ${key}`);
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

document.getElementById('cipher-chat-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!e.currentTarget.reportValidity()) return;
  const input = document.getElementById('cipher-chat-input');
  const msg = input.value.trim();
  input.value = '';
  appendCipherChat('user', msg);
  try {
    const res = await api('/api/v1/cipher/chat', {
      method: 'POST',
      timeoutMs: 120000,
      body: JSON.stringify({
        message: msg,
        model: document.getElementById('cipher-chat-model').value || null,
      }),
    });
    appendCipherChat('jarvis', res.reply || JSON.stringify(res), res.model || res.action || '');
  } catch (err) {
    appendCipherChat('jarvis', err.message, 'error');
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
document.getElementById('pair-target-auto').addEventListener('click', () => loadPairing('auto'));
document.getElementById('pair-target-lan').addEventListener('click', () => loadPairing('lan'));
document.getElementById('pair-target-wg').addEventListener('click', () => loadPairing('wg'));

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
  await api('/api/v1/wireguard/init', {
    method: 'POST',
    body: JSON.stringify({
      endpoint: document.getElementById('wg-endpoint').value.trim(),
      listen_port: Number(document.getElementById('wg-port').value || 51820),
    }),
  });
  await loadWireguard();
  showToast('WireGuard server settings updated.');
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
  await api('/api/v1/wol/targets', {
    method: 'POST',
    body: JSON.stringify({
      name: document.getElementById('wol-name').value.trim(),
      mac: document.getElementById('wol-mac').value.trim(),
    }),
  });
  e.currentTarget.reset();
  await loadWol();
  showToast('Wake-on-LAN target saved.');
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
    navigator.serviceWorker.register('/sw.js').catch(() => {});
  }

  await loadMeta();
  const pairedFromHash = await handleHashPairing();
  if (!pairedFromHash) {
    try {
      const authRes = await fetchWithTimeout('/api/v1/auth/status', {}, 6000);
      const auth = await authRes.json().catch(() => ({}));
      state.authenticated = Boolean(auth.authenticated);
      updateAuthButton();
      if (state.authenticated) {
        await refreshAll();
      } else {
        openAuthDialog();
      }
    } catch (err) {
      updateAuthButton();
      openAuthDialog();
      document.getElementById('auth-error').textContent = err.message || 'Unable to reach Strain server.';
    }
  }
}

bootstrap().catch((err) => {
  openAuthDialog();
  document.getElementById('auth-error').textContent = err.message;
  showToast(err.message);
});
