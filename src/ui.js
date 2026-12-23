export const DASHBOARD_CSS = `
:root {
  --bg: #f6f7f9;
  --surface: #ffffff;
  --surface-alt: #f0f2f5;
  --border: #d8dee6;
  --text: #141923;
  --text-muted: #5a6577;
  --accent: #1d4ed8;
  --accent-hover: #1e40af;
  --danger: #b91c1c;
  --success: #15803d;
  --warn: #b45309;
  --radius: 8px;
  --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}

[data-theme="dark"] {
  --bg: #0d1117;
  --surface: #161b22;
  --surface-alt: #1f2630;
  --border: #30363d;
  --text: #e6edf3;
  --text-muted: #8b949e;
  --accent: #3b82f6;
  --accent-hover: #2563eb;
  --danger: #f87171;
  --success: #4ade80;
  --warn: #fbbf24;
}

* {
  box-sizing: border-box;
}

body {
  margin: 0;
  font-family: var(--font-sans);
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
}

.hidden {
  display: none !important;
}

.topbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 12px 24px;
  background: var(--surface);
  border-bottom: 1px solid var(--border);
}

.brand {
  display: flex;
  align-items: center;
  gap: 10px;
  font-weight: 700;
  font-size: 16px;
}

.brand-tag {
  font-size: 11px;
  font-weight: 600;
  padding: 2px 6px;
  border-radius: 4px;
  background: var(--surface-alt);
  border: 1px solid var(--border);
  color: var(--text-muted);
}

.topbar-controls {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}

.container {
  max-width: 1160px;
  margin: 0 auto;
  padding: 24px;
}

.grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
  gap: 18px;
  margin-bottom: 18px;
}

.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 18px;
}

.card-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 14px;
}

.card-title {
  margin: 0;
  font-size: 15px;
  font-weight: 600;
}

.muted {
  color: var(--text-muted);
  font-size: 13px;
}

.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  padding: 7px 12px;
  font-size: 13px;
  font-weight: 500;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--surface-alt);
  color: var(--text);
  cursor: pointer;
}

.btn:hover {
  border-color: var(--accent);
}

.btn-primary {
  background: var(--accent);
  border-color: var(--accent);
  color: #ffffff;
}

.btn-primary:hover {
  background: var(--accent-hover);
}

.btn-danger {
  color: var(--danger);
  border-color: var(--danger);
  background: transparent;
}

.input,
.select {
  width: 100%;
  padding: 8px 10px;
  font-size: 13px;
  border: 1px solid var(--border);
  border-radius: 6px;
  background: var(--bg);
  color: var(--text);
}

.select-compact {
  width: auto;
  min-width: 180px;
}

.form-row {
  display: flex;
  gap: 8px;
  margin-bottom: 12px;
}

.field {
  margin-bottom: 12px;
}

.field label {
  display: block;
  font-size: 12px;
  font-weight: 600;
  margin-bottom: 4px;
  color: var(--text-muted);
}

.badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  border: 1px solid var(--border);
  background: var(--surface-alt);
}

.badge-ok {
  color: var(--success);
  border-color: var(--success);
}

.badge-warn {
  color: var(--warn);
  border-color: var(--warn);
}

.stat-grid {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 10px;
  margin-top: 10px;
}

.stat-box {
  padding: 10px;
  border-radius: 6px;
  background: var(--surface-alt);
  border: 1px solid var(--border);
}

.stat-label {
  font-size: 11px;
  color: var(--text-muted);
  text-transform: uppercase;
}

.stat-value {
  font-size: 18px;
  font-weight: 700;
  margin-top: 2px;
}

.table-wrap {
  width: 100%;
  overflow-x: auto;
}

table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}

th,
td {
  text-align: left;
  padding: 8px 10px;
  border-bottom: 1px solid var(--border);
}

th {
  font-size: 11px;
  text-transform: uppercase;
  color: var(--text-muted);
  font-weight: 600;
}

.mono {
  font-family: var(--font-mono);
  font-size: 12px;
}

.secret-banner {
  padding: 10px 12px;
  border-radius: 6px;
  border: 1px solid var(--accent);
  background: var(--surface-alt);
  margin-bottom: 12px;
  word-break: break-all;
}

.alert {
  padding: 10px 12px;
  border-radius: 6px;
  border: 1px solid var(--danger);
  color: var(--danger);
  font-size: 13px;
  margin-bottom: 12px;
}

.modal-backdrop {
  position: fixed;
  inset: 0;
  background: rgba(0, 0, 0, 0.55);
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 16px;
  z-index: 100;
}

.modal {
  width: 100%;
  max-width: 420px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 20px;
}

.tabs {
  display: flex;
  gap: 8px;
  margin-bottom: 16px;
}

.tab-btn {
  flex: 1;
}

.tab-active {
  background: var(--accent);
  border-color: var(--accent);
  color: #ffffff;
}
`;

export const DASHBOARD_JS = `
(() => {
  const state = {
    token: localStorage.getItem('djong_token') || '',
    user: null,
    workspaces: [],
    activeWorkspaceId: localStorage.getItem('djong_workspace') || '',
    authMode: 'login',
    sse: null,
  };

  const els = {
    themeToggle: document.getElementById('theme-toggle'),
    authOpenBtn: document.getElementById('auth-open-btn'),
    logoutBtn: document.getElementById('logout-btn'),
    userEmail: document.getElementById('user-email'),
    workspaceSelect: document.getElementById('workspace-select'),
    authModal: document.getElementById('auth-modal'),
    authCloseBtn: document.getElementById('auth-close-btn'),
    tabLogin: document.getElementById('tab-login'),
    tabRegister: document.getElementById('tab-register'),
    authForm: document.getElementById('auth-form'),
    authNameField: document.getElementById('auth-name-field'),
    authTotpField: document.getElementById('auth-totp-field'),
    authName: document.getElementById('auth-name'),
    authEmail: document.getElementById('auth-email'),
    authPassword: document.getElementById('auth-password'),
    authTotp: document.getElementById('auth-totp'),
    authError: document.getElementById('auth-error'),
    authSubmit: document.getElementById('auth-submit'),
    unauthPanel: document.getElementById('unauth-panel'),
    dashboardPanel: document.getElementById('dashboard-panel'),
    createWsForm: document.getElementById('create-ws-form'),
    wsNameInput: document.getElementById('ws-name-input'),
    planBadge: document.getElementById('plan-badge'),
    planStatus: document.getElementById('plan-status'),
    statMembers: document.getElementById('stat-members'),
    statKeys: document.getElementById('stat-keys'),
    statAudits: document.getElementById('stat-audits'),
    createKeyForm: document.getElementById('create-key-form'),
    keyNameInput: document.getElementById('key-name-input'),
    newKeyBanner: document.getElementById('new-key-banner'),
    newKeyValue: document.getElementById('new-key-value'),
    keysTbody: document.getElementById('keys-tbody'),
    auditTbody: document.getElementById('audit-tbody'),
    sseStatus: document.getElementById('sse-status'),
  };

  function applyTheme(theme) {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('djong_theme', theme);
    els.themeToggle.textContent = theme === 'dark' ? 'Light Theme' : 'Dark Theme';
  }

  applyTheme(localStorage.getItem('djong_theme') || 'dark');

  els.themeToggle.addEventListener('click', () => {
    const current = document.documentElement.getAttribute('data-theme') || 'dark';
    applyTheme(current === 'dark' ? 'light' : 'dark');
  });

  async function api(path, options = {}) {
    const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
    if (state.token) {
      headers.Authorization = 'Bearer ' + state.token;
    }
    const res = await fetch(path, { ...options, headers });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || 'Request failed (' + res.status + ')');
    }
    return data;
  }

  function setAuthMode(mode) {
    state.authMode = mode;
    els.authError.classList.add('hidden');
    if (mode === 'register') {
      els.tabRegister.classList.add('tab-active');
      els.tabLogin.classList.remove('tab-active');
      els.authNameField.classList.remove('hidden');
      els.authTotpField.classList.add('hidden');
      els.authSubmit.textContent = 'Create Account';
    } else {
      els.tabLogin.classList.add('tab-active');
      els.tabRegister.classList.remove('tab-active');
      els.authNameField.classList.add('hidden');
      els.authTotpField.classList.remove('hidden');
      els.authSubmit.textContent = 'Sign In';
    }
  }

  function openAuthModal() {
    els.authModal.classList.remove('hidden');
  }

  function closeAuthModal() {
    els.authModal.classList.add('hidden');
  }

  els.authOpenBtn.addEventListener('click', openAuthModal);
  els.authCloseBtn.addEventListener('click', closeAuthModal);
  els.tabLogin.addEventListener('click', () => setAuthMode('login'));
  els.tabRegister.addEventListener('click', () => setAuthMode('register'));

  els.authForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    els.authError.classList.add('hidden');
    try {
      const endpoint = state.authMode === 'register' ? '/api/auth/register' : '/api/auth/login';
      const payload =
        state.authMode === 'register'
          ? {
              name: els.authName.value.trim(),
              email: els.authEmail.value.trim(),
              password: els.authPassword.value,
            }
          : {
              email: els.authEmail.value.trim(),
              password: els.authPassword.value,
              totpCode: els.authTotp.value.trim() || undefined,
            };
      const result = await api(endpoint, { method: 'POST', body: JSON.stringify(payload) });
      state.token = result.token;
      localStorage.setItem('djong_token', state.token);
      els.authForm.reset();
      closeAuthModal();
      await loadSession();
    } catch (err) {
      els.authError.textContent = err.message;
      els.authError.classList.remove('hidden');
    }
  });

  els.logoutBtn.addEventListener('click', async () => {
    try {
      await api('/api/auth/logout', { method: 'POST' });
    } catch {
      // Ignore logout transport errors
    }
    state.token = '';
    state.user = null;
    state.workspaces = [];
    localStorage.removeItem('djong_token');
    disconnectSse();
    renderAuthState();
  });

  els.workspaceSelect.addEventListener('change', async () => {
    state.activeWorkspaceId = els.workspaceSelect.value;
    localStorage.setItem('djong_workspace', state.activeWorkspaceId);
    await loadWorkspaceData();
  });

  els.createWsForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const name = els.wsNameInput.value.trim();
    if (!name) return;
    const res = await api('/api/workspaces', {
      method: 'POST',
      body: JSON.stringify({ name }),
    });
    els.wsNameInput.value = '';
    state.activeWorkspaceId = res.workspace.id;
    localStorage.setItem('djong_workspace', state.activeWorkspaceId);
    await loadSession();
  });

  els.createKeyForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const name = els.keyNameInput.value.trim();
    if (!name || !state.activeWorkspaceId) return;
    const res = await api('/api/keys', {
      method: 'POST',
      body: JSON.stringify({ workspaceId: state.activeWorkspaceId, name }),
    });
    els.keyNameInput.value = '';
    els.newKeyValue.textContent = res.rawKey;
    els.newKeyBanner.classList.remove('hidden');
    await loadWorkspaceData();
  });

  function renderAuthState() {
    const authed = Boolean(state.user);
    els.unauthPanel.classList.toggle('hidden', authed);
    els.dashboardPanel.classList.toggle('hidden', !authed);
    els.authOpenBtn.classList.toggle('hidden', authed);
    els.logoutBtn.classList.toggle('hidden', !authed);
    els.workspaceSelect.classList.toggle('hidden', !authed);
    els.userEmail.textContent = authed ? state.user.email : 'Not signed in';
  }

  function renderWorkspaces() {
    els.workspaceSelect.innerHTML = '';
    for (const ws of state.workspaces) {
      const opt = document.createElement('option');
      opt.value = ws.id;
      opt.textContent = ws.name + ' (' + ws.role + ')';
      els.workspaceSelect.appendChild(opt);
    }
    if (!state.workspaces.some((w) => w.id === state.activeWorkspaceId) && state.workspaces[0]) {
      state.activeWorkspaceId = state.workspaces[0].id;
    }
    els.workspaceSelect.value = state.activeWorkspaceId;
  }

  function renderKeys(keys) {
    els.keysTbody.innerHTML = '';
    if (!keys.length) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 4;
      td.className = 'muted';
      td.textContent = 'No API keys created yet.';
      tr.appendChild(td);
      els.keysTbody.appendChild(tr);
      return;
    }
    for (const key of keys) {
      const tr = document.createElement('tr');

      const tdName = document.createElement('td');
      tdName.textContent = key.name;
      tr.appendChild(tdName);

      const tdPrefix = document.createElement('td');
      tdPrefix.className = 'mono';
      tdPrefix.textContent = key.key_prefix + '...';
      tr.appendChild(tdPrefix);

      const tdStatus = document.createElement('td');
      tdStatus.textContent = key.revoked_at ? 'Revoked' : 'Active';
      tr.appendChild(tdStatus);

      const tdAction = document.createElement('td');
      if (!key.revoked_at) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-danger';
        btn.textContent = 'Revoke';
        btn.addEventListener('click', async () => {
          await api('/api/keys/' + encodeURIComponent(key.id) + '?workspaceId=' + encodeURIComponent(state.activeWorkspaceId), {
            method: 'DELETE',
          });
          await loadWorkspaceData();
        });
        tdAction.appendChild(btn);
      }
      tr.appendChild(tdAction);
      els.keysTbody.appendChild(tr);
    }
  }

  function appendAuditRow(log, prepend = false) {
    const tr = document.createElement('tr');
    const tdTime = document.createElement('td');
    tdTime.className = 'mono';
    tdTime.textContent = log.created_at || '';
    tr.appendChild(tdTime);

    const tdAction = document.createElement('td');
    tdAction.className = 'mono';
    tdAction.textContent = log.action || '';
    tr.appendChild(tdAction);

    const tdTarget = document.createElement('td');
    tdTarget.textContent = [log.target_type, log.target_id].filter(Boolean).join(': ') || '-';
    tr.appendChild(tdTarget);

    if (prepend && els.auditTbody.firstChild) {
      els.auditTbody.insertBefore(tr, els.auditTbody.firstChild);
    } else {
      els.auditTbody.appendChild(tr);
    }
  }

  function renderAuditLogs(logs) {
    els.auditTbody.innerHTML = '';
    if (!logs.length) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 3;
      td.className = 'muted';
      td.textContent = 'No audit events recorded yet.';
      tr.appendChild(td);
      els.auditTbody.appendChild(tr);
      return;
    }
    for (const log of logs) {
      appendAuditRow(log, false);
    }
  }

  function disconnectSse() {
    if (state.sse) {
      state.sse.close();
      state.sse = null;
    }
    els.sseStatus.textContent = 'Offline';
    els.sseStatus.className = 'badge';
  }

  function connectSse() {
    disconnectSse();
    if (!state.activeWorkspaceId) return;
    const url = '/__djong/live?workspaceId=' + encodeURIComponent(state.activeWorkspaceId);
    const source = new EventSource(url);
    state.sse = source;

    source.onopen = () => {
      els.sseStatus.textContent = 'Live';
      els.sseStatus.className = 'badge badge-ok';
    };

    source.addEventListener('audit.created', (ev) => {
      try {
        const log = JSON.parse(ev.data);
        if (log.workspace_id === state.activeWorkspaceId) {
          appendAuditRow(log, true);
        }
      } catch {
        // Ignore malformed event
      }
    });

    source.onerror = () => {
      els.sseStatus.textContent = 'Reconnecting';
      els.sseStatus.className = 'badge badge-warn';
    };
  }

  async function loadWorkspaceData() {
    if (!state.activeWorkspaceId) return;
    const qs = '?workspaceId=' + encodeURIComponent(state.activeWorkspaceId);
    const [billing, keysRes, auditRes] = await Promise.all([
      api('/api/billing/status' + qs),
      api('/api/keys' + qs),
      api('/api/audit' + qs + '&limit=30'),
    ]);

    els.planBadge.textContent = billing.plan;
    els.planStatus.textContent = 'Status: ' + billing.status + ' (' + billing.provider + ')';
    els.statMembers.textContent = billing.usage.members + ' / ' + billing.limits.maxMembers;
    els.statKeys.textContent = billing.usage.apiKeys + ' / ' + billing.limits.maxApiKeys;
    els.statAudits.textContent = String(billing.usage.auditEvents);

    renderKeys(keysRes.keys || []);
    renderAuditLogs(auditRes.logs || []);
    connectSse();
  }

  async function loadSession() {
    if (!state.token) {
      renderAuthState();
      return;
    }
    try {
      const [me, wsRes] = await Promise.all([api('/api/auth/me'), api('/api/workspaces')]);
      state.user = me.user;
      state.workspaces = wsRes.workspaces || [];
      renderAuthState();
      renderWorkspaces();
      await loadWorkspaceData();
    } catch {
      state.token = '';
      state.user = null;
      localStorage.removeItem('djong_token');
      renderAuthState();
    }
  }

  setAuthMode('login');
  loadSession();
})();
`;

/**
 * Renders the standalone HTML document for the Djong SaaS Kit dashboard UI.
 *
 * @returns {string} Complete HTML5 markup referencing the dashboard stylesheet and script assets.
 */
export function renderDashboardHtml() {
  return `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Djong SaaS Kit</title>
  <link rel="stylesheet" href="/__djong/ui.css" />
</head>
<body>
  <header class="topbar">
    <div class="brand">
      <span>Djong SaaS Kit</span>
      <span class="brand-tag">Zero-Dependency Node 22+</span>
    </div>
    <div class="topbar-controls">
      <select id="workspace-select" class="select select-compact hidden" aria-label="Workspace switcher"></select>
      <span id="user-email" class="muted">Not signed in</span>
      <button id="theme-toggle" type="button" class="btn">Light Theme</button>
      <button id="auth-open-btn" type="button" class="btn btn-primary">Sign In</button>
      <button id="logout-btn" type="button" class="btn hidden">Sign Out</button>
    </div>
  </header>

  <main class="container">
    <section id="unauth-panel" class="card">
      <div class="card-header">
        <h1 class="card-title">Multi-Tenant SaaS Starter</h1>
        <span class="badge">SQLite + SSE + MCP</span>
      </div>
      <p class="muted">
        Sign in or create an account to manage workspaces, RBAC roles, hashed API keys, billing webhooks, and live audit streams.
      </p>
    </section>

    <div id="dashboard-panel" class="hidden">
      <div class="grid">
        <section class="card">
          <div class="card-header">
            <h2 class="card-title">Subscription &amp; Quotas</h2>
            <span id="plan-badge" class="badge">free</span>
          </div>
          <div id="plan-status" class="muted">Status: active</div>
          <div class="stat-grid">
            <div class="stat-box">
              <div class="stat-label">Members</div>
              <div id="stat-members" class="stat-value">0 / 0</div>
            </div>
            <div class="stat-box">
              <div class="stat-label">API Keys</div>
              <div id="stat-keys" class="stat-value">0 / 0</div>
            </div>
            <div class="stat-box">
              <div class="stat-label">Audit Events</div>
              <div id="stat-audits" class="stat-value">0</div>
            </div>
          </div>
        </section>

        <section class="card">
          <div class="card-header">
            <h2 class="card-title">Workspaces</h2>
          </div>
          <p class="muted">Create an additional tenant workspace with isolated keys, billing, and audit logs.</p>
          <form id="create-ws-form" class="form-row">
            <input id="ws-name-input" class="input" type="text" placeholder="New workspace name" required />
            <button type="submit" class="btn btn-primary">Create</button>
          </form>
        </section>
      </div>

      <section class="card">
        <div class="card-header">
          <h2 class="card-title">API Keys</h2>
        </div>
        <form id="create-key-form" class="form-row">
          <input id="key-name-input" class="input" type="text" placeholder="Key label (e.g. Production CI)" required />
          <button type="submit" class="btn btn-primary">Generate Key</button>
        </form>
        <div id="new-key-banner" class="secret-banner hidden">
          <div class="muted">Store this API key now. It will not be displayed again:</div>
          <div id="new-key-value" class="mono"></div>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Prefix</th>
                <th>Status</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody id="keys-tbody"></tbody>
          </table>
        </div>
      </section>

      <section class="card">
        <div class="card-header">
          <h2 class="card-title">Live Audit Log</h2>
          <span id="sse-status" class="badge">Offline</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Action</th>
                <th>Target</th>
              </tr>
            </thead>
            <tbody id="audit-tbody"></tbody>
          </table>
        </div>
      </section>
    </div>
  </main>

  <div id="auth-modal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="auth-modal-title">
    <div class="modal">
      <div class="card-header">
        <h2 id="auth-modal-title" class="card-title">Account Access</h2>
        <button id="auth-close-btn" type="button" class="btn">Close</button>
      </div>
      <div class="tabs">
        <button id="tab-login" type="button" class="btn tab-btn tab-active">Sign In</button>
        <button id="tab-register" type="button" class="btn tab-btn">Register</button>
      </div>
      <div id="auth-error" class="alert hidden"></div>
      <form id="auth-form">
        <div id="auth-name-field" class="field hidden">
          <label for="auth-name">Full Name</label>
          <input id="auth-name" class="input" type="text" autocomplete="name" />
        </div>
        <div class="field">
          <label for="auth-email">Email</label>
          <input id="auth-email" class="input" type="email" autocomplete="email" required />
        </div>
        <div class="field">
          <label for="auth-password">Password</label>
          <input id="auth-password" class="input" type="password" autocomplete="current-password" minlength="8" required />
        </div>
        <div id="auth-totp-field" class="field">
          <label for="auth-totp">TOTP Code (if 2FA enabled)</label>
          <input id="auth-totp" class="input" type="text" inputmode="numeric" placeholder="6-digit code" />
        </div>
        <button id="auth-submit" type="submit" class="btn btn-primary">Sign In</button>
      </form>
    </div>
  </div>

  <script src="/__djong/ui.js" defer></script>
</body>
</html>`;
}
