// VoteShield Admin Panel client logic

const DESKTOP_TOKEN = window.voteShieldDesktop?.desktopToken || '';
const IS_DESKTOP = Boolean(window.voteShieldDesktop?.isDesktop);

const loginView = document.getElementById('login-view');
const adminApp = document.getElementById('admin-app');
const loginForm = document.getElementById('login-form');
const passwordInput = document.getElementById('admin-password');
const loginError = document.getElementById('login-error');

const modePill = document.getElementById('mode-pill');
const autoRefreshCb = document.getElementById('auto-refresh');
const refreshBtn = document.getElementById('refresh-btn');
const openVoteBtn = document.getElementById('open-vote-btn');
const logoutBtn = document.getElementById('logout-btn');

const filterVerdict = document.getElementById('filter-verdict');
const filterLayer = document.getElementById('filter-layer');
const filterSearch = document.getElementById('filter-search');
const attemptsTbody = document.getElementById('attempts-tbody');

const attemptDialog = document.getElementById('attempt-dialog');
const dialogTitle = document.getElementById('dialog-title');
const dialogSubtitle = document.getElementById('dialog-subtitle');
const dialogBody = document.getElementById('dialog-body');

const resetDialog = document.getElementById('reset-dialog');
const openResetDialogBtn = document.getElementById('open-reset-dialog-btn');

const settingsForm = document.getElementById('settings-form');
const layersConfigList = document.getElementById('layers-config-list');
const settingsSavedMsg = document.getElementById('settings-saved-msg');

let layersMeta = [];
let activeTab = 'attempts';
let pollTimer = null;

// --- Dialog progressive fallback for closedby="any" (modern-web-guidance: dialog) ---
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

attemptDialog.addEventListener('close', () => {
  attemptDialog.returnValue = '';
});

resetDialog.addEventListener('close', async () => {
  const action = resetDialog.returnValue;
  resetDialog.returnValue = '';
  if (action === 'confirm') {
    try {
      await apiFetch('/api/admin/reset', { method: 'DELETE' });
      const inspector = document.getElementById('graph-node-inspector');
      if (inspector) inspector.hidden = true;
      await refreshAll();
    } catch {
      // handled by auth redirect or transient network issue
    }
  }
});

// --- API helper ---
async function apiFetch(url, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (DESKTOP_TOKEN) headers['x-desktop-token'] = DESKTOP_TOKEN;
  if (options.body && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  const res = await fetch(url, { ...options, headers, credentials: 'same-origin' });
  if (res.status === 401) {
    showLogin();
    throw new Error('Unauthorized');
  }
  return res.json();
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function formatTime(iso) {
  try {
    return new Date(iso).toLocaleString('ru-RU', {
      day: '2-digit',
      month: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch {
    return iso;
  }
}

const VERDICT_LABELS = {
  accepted: 'Принят',
  flagged: 'Флаг (принят)',
  silent_blocked: 'Тихий блок',
  hard_blocked: 'Явный блок',
};

const LAYER_SHORT_NAMES = {
  network: 'Сеть',
  fingerprint: 'Отпечаток',
  storage: 'Хранилища',
  geo_env: 'Гео/Среда',
  behavior: 'Биометрия',
  email_graph: 'Почта/Граф',
};

// --- Auth ---
function showLogin() {
  stopPolling();
  adminApp.hidden = true;
  loginView.hidden = false;
}

function showAdmin() {
  loginView.hidden = true;
  adminApp.hidden = false;
  if (IS_DESKTOP) logoutBtn.hidden = true;
  startPolling();
}

async function checkSession() {
  try {
    const res = await fetch('/api/admin/session', {
      headers: DESKTOP_TOKEN ? { 'x-desktop-token': DESKTOP_TOKEN } : {},
      credentials: 'same-origin',
    });
    const data = await res.json();
    if (data.authenticated) {
      showAdmin();
      await Promise.all([refreshAll(), loadSettings()]);
    } else {
      showLogin();
    }
  } catch {
    showLogin();
  }
}

const supportsUserInvalid = CSS.supports('selector(:user-invalid)');
const syncPasswordAria = () => {
  const invalid = supportsUserInvalid
    ? passwordInput.matches(':user-invalid')
    : passwordInput.classList.contains('user-invalid-fallback');
  passwordInput.setAttribute('aria-invalid', invalid ? 'true' : 'false');
  const errorId = passwordInput.dataset.error;
  if (errorId) {
    const ids = (passwordInput.getAttribute('aria-describedby') || '').split(/\s+/).filter((id) => id && id !== errorId);
    if (invalid) ids.push(errorId);
    if (ids.length) passwordInput.setAttribute('aria-describedby', ids.join(' '));
  }
};

passwordInput.setAttribute('aria-invalid', 'false');
passwordInput.addEventListener('input', () => {
  if (!supportsUserInvalid) {
    passwordInput.classList.toggle('user-invalid-fallback', !passwordInput.validity.valid);
  }
  syncPasswordAria();
});
passwordInput.addEventListener('blur', () => {
  if (!supportsUserInvalid) {
    passwordInput.classList.toggle('user-invalid-fallback', !passwordInput.validity.valid);
  }
  syncPasswordAria();
});

loginForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  loginError.hidden = true;
  if (!loginForm.checkValidity()) {
    if (!supportsUserInvalid) passwordInput.classList.add('user-invalid-fallback');
    syncPasswordAria();
    passwordInput.setAttribute('aria-invalid', 'true');
    passwordInput.focus();
    return;
  }
  try {
    const res = await fetch('/api/admin/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify({ password: passwordInput.value }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok && data.authenticated) {
      passwordInput.value = '';
      passwordInput.classList.remove('user-invalid-fallback');
      passwordInput.setAttribute('aria-invalid', 'false');
      showAdmin();
      await Promise.all([refreshAll(), loadSettings()]);
    } else {
      loginError.textContent = data.error || 'Неверный пароль';
      loginError.hidden = false;
    }
  } catch {
    loginError.textContent = 'Ошибка соединения с сервером';
    loginError.hidden = false;
  }
});

logoutBtn.addEventListener('click', async () => {
  await fetch('/api/admin/logout', { method: 'POST', credentials: 'same-origin' });
  showLogin();
});

openVoteBtn.addEventListener('click', () => {
  if (window.voteShieldDesktop?.openVotingPage) {
    window.voteShieldDesktop.openVotingPage();
  } else {
    window.open('/', '_blank', 'noopener');
  }
});

// --- Tabs ---
for (const btn of document.querySelectorAll('.tab')) {
  btn.addEventListener('click', () => {
    const target = btn.dataset.tab;
    activeTab = target;
    for (const t of document.querySelectorAll('.tab')) {
      const isAct = t.dataset.tab === target;
      t.classList.toggle('active', isAct);
      t.setAttribute('aria-selected', String(isAct));
    }
    for (const p of document.querySelectorAll('.tab-panel')) {
      p.hidden = p.id !== `tab-${target}`;
      p.classList.toggle('active', p.id === `tab-${target}`);
    }
    if (target === 'graph') loadGraph();
    if (target === 'settings') loadSettings();
  });
}

// --- Dashboard & Attempts ---
async function loadStats() {
  const data = await apiFetch('/api/admin/stats');
  layersMeta = data.layersMeta || [];
  const s = data.stats;

  document.getElementById('kpi-total').textContent = s.totalAttempts;
  document.getElementById('kpi-accepted').textContent = s.accepted + s.flagged;
  document.getElementById('kpi-silent').textContent = s.silentBlocked;
  document.getElementById('kpi-hard').textContent = s.hardBlocked;
  document.getElementById('kpi-avg-risk').textContent = `${s.avgRiskScore} / ${data.activeConfig.riskThreshold}`;

  const isHard = data.activeConfig.blockMode === 'hard_block';
  modePill.textContent = isHard ? 'Режим: Явная блокировка' : 'Режим: Тихая блокировка';
  modePill.classList.toggle('hard', isHard);

  // Layer breakdown chart
  const breakdownEl = document.getElementById('layer-breakdown');
  const maxVal = Math.max(
    1,
    ...layersMeta.map((l) => Math.max(s.layerFailCounts[l.id] || 0, s.blockingLayerCounts[l.id] || 0))
  );

  breakdownEl.innerHTML = layersMeta
    .map((l) => {
      const primaryBlocks = s.blockingLayerCounts[l.id] || 0;
      const fails = s.layerFailCounts[l.id] || 0;
      const passes = s.layerPassCounts[l.id] || 0;
      const pct = Math.round((fails / maxVal) * 100);
      return `
        <div class="bar-item">
          <div class="bar-item-top">
            <span><strong>${escapeHtml(l.title)}</strong></span>
            <span class="muted">Провалов: <strong>${fails}</strong> · Главный блок: <strong>${primaryBlocks}</strong> · Пройдено: ${passes}</span>
          </div>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
        </div>
      `;
    })
    .join('');

  // Top failed checks
  const topChecksEl = document.getElementById('top-checks-list');
  const list = s.topFailedChecksList || [];
  if (!list.length) {
    topChecksEl.innerHTML = '<p class="muted">Сработавших правил пока нет.</p>';
  } else {
    topChecksEl.innerHTML = list
      .slice(0, 7)
      .map(
        (c) => `
          <div class="check-rank-item">
            <div>
              <div>${escapeHtml(c.title)}</div>
              <div class="check-rank-meta">${escapeHtml(LAYER_SHORT_NAMES[c.layerId] || c.layerId)}</div>
            </div>
            <span class="badge ${c.failCount > 0 ? 'badge-hard_blocked' : 'badge-flagged'}">
              ${c.failCount > 0 ? `Провал: ${c.failCount}` : `Внимание: ${c.warnCount}`}
            </span>
          </div>
        `
      )
      .join('');
  }
}

async function loadAttempts() {
  const params = new URLSearchParams({
    verdict: filterVerdict.value,
    layer: filterLayer.value,
    search: filterSearch.value.trim(),
    limit: '100',
  });
  const data = await apiFetch(`/api/admin/attempts?${params.toString()}`);

  if (!data.items.length) {
    attemptsTbody.innerHTML =
      '<tr><td colspan="7" class="empty-cell">Попыток по выбранному фильтру не найдено.</td></tr>';
    return;
  }

  attemptsTbody.innerHTML = data.items
    .map((item) => {
      const isAlias = item.rawEmail.toLowerCase() !== item.canonicalEmail.toLowerCase();
      const riskCls =
        item.riskScore >= item.riskThreshold ? 'risk-high' : item.riskScore >= 25 ? 'risk-med' : 'risk-low';

      const matrixHtml = (item.layerResults || [])
        .map((lr) => {
          const icon = lr.status === 'passed' ? '✓' : lr.status === 'failed' ? '✕' : lr.status === 'warn' ? '!' : '–';
          return `<span class="lm-pill lm-${lr.status}" title="${escapeHtml(lr.title)}: ${lr.weightedScore} балл.">${icon} ${escapeHtml(lr.shortTitle)}</span>`;
        })
        .join('');

      const visibleText =
        item.userVisibleResult === 'accepted' ? 'Увидел: «Голос принят»' : 'Увидел: отказ (403)';

      return `
        <tr>
          <th>
            <span class="email-main">#${item.id} · ${escapeHtml(item.rawEmail)}</span>
            ${isAlias ? `<span class="alias-tag">Алиас → ${escapeHtml(item.canonicalEmail)}</span>` : ''}
            <span class="email-sub">${formatTime(item.createdAt)}</span>
          </th>
          <td>
            <div>${escapeHtml(item.ip)}</div>
            <div class="email-sub">${escapeHtml(item.subnet)}</div>
          </td>
          <td>
            <span class="badge badge-${item.verdict}">${VERDICT_LABELS[item.verdict] || item.verdict}</span>
            <span class="visible-note">${visibleText}</span>
          </td>
          <td>
            <span class="risk-val ${riskCls}">${item.riskScore}</span>
            <span class="email-sub">порог ${item.riskThreshold}</span>
          </td>
          <td><div class="layer-matrix">${matrixHtml}</div></td>
          <td class="reason-cell">${item.blockingReason ? escapeHtml(item.blockingReason) : '<span class="muted">Все защиты пройдены</span>'}</td>
          <td>
            <button type="button" class="btn btn-secondary btn-sm inspect-btn" data-id="${item.id}">Разбор</button>
          </td>
        </tr>
      `;
    })
    .join('');

  for (const btn of attemptsTbody.querySelectorAll('.inspect-btn')) {
    btn.addEventListener('click', () => openAttemptDetail(Number(btn.dataset.id)));
  }
}

async function openAttemptDetail(id) {
  let item;
  try {
    item = await apiFetch(`/api/admin/attempts/${id}`);
  } catch {
    return;
  }
  if (!item || !item.id) return;

  dialogTitle.textContent = `Попытка #${item.id} — ${item.rawEmail}`;
  dialogSubtitle.textContent = `${formatTime(item.createdAt)} · IP: ${item.ip} · Канонический email: ${item.canonicalEmail}`;

  const isBlocked = item.verdict === 'silent_blocked' || item.verdict === 'hard_blocked';
  const bannerHtml = isBlocked
    ? `
      <div class="blocker-banner">
        <strong>На какой защите не удалось накрутить голос (${escapeHtml(LAYER_SHORT_NAMES[item.primaryBlockingLayer] || item.primaryBlockingLayer || 'Совокупный риск')}):</strong>
        <div>${escapeHtml(item.blockingReason || 'Превышен порог суммарного риска')}</div>
        <div class="email-sub" style="margin-top:0.35rem;color:#fecaca;">
          Итог для админа: ${VERDICT_LABELS[item.verdict]} (риск ${item.riskScore} ≥ ${item.riskThreshold}) · Пользователь увидел: ${item.userVisibleResult === 'accepted' ? '«Ваш голос принят» (тихая блокировка)' : 'сообщение об отказе'}
        </div>
      </div>
    `
    : `
      <div class="blocker-banner ok">
        <strong>Голос принят (${VERDICT_LABELS[item.verdict]})</strong>
        <div>Риск-скор ${item.riskScore} ниже порога блокировки ${item.riskThreshold}. Пройдено слоёв: ${item.passedLayers} из ${(item.layerResults || []).length}.</div>
      </div>
    `;

  const metaHtml = `
    <div class="meta-strip">
      <div class="meta-box"><span>IP / Подсеть</span>${escapeHtml(item.ip)} (${escapeHtml(item.subnet)})</div>
      <div class="meta-box"><span>Отпечаток ПК (deviceHash)</span>${escapeHtml(item.deviceHash || 'нет')}</div>
      <div class="meta-box"><span>Токен хранилища</span>${escapeHtml(item.storageToken || 'нет')}</div>
      <div class="meta-box"><span>HttpOnly Cookie</span>${escapeHtml(item.cookieToken || 'нет')}</div>
    </div>
  `;

  const layersHtml = (item.layerResults || [])
    .map((lr) => {
      const statusText =
        lr.status === 'passed'
          ? 'ПРОЙДЕНА'
          : lr.status === 'failed'
            ? 'НЕ ПРОЙДЕНА'
            : lr.status === 'warn'
              ? 'ВНИМАНИЕ'
              : 'ОТКЛЮЧЕНА';
      const badgeCls =
        lr.status === 'passed'
          ? 'badge-accepted'
          : lr.status === 'failed'
            ? 'badge-hard_blocked'
            : 'badge-flagged';

      const checksHtml = (lr.checks || [])
        .map((c) => {
          const icon = c.status === 'pass' ? '✅' : c.status === 'fail' ? '❌' : c.status === 'warn' ? '⚠️' : '⏭️';
          return `
            <li class="check-item ${c.status}">
              <span aria-hidden="true">${icon}</span>
              <div>
                <span class="check-title">${escapeHtml(c.title)}</span>
                <span class="check-detail">${escapeHtml(c.detail)}</span>
              </div>
              <span class="check-pts ${c.score === 0 ? 'zero' : ''}">${c.score > 0 ? `+${c.score}` : '0'}</span>
            </li>
          `;
        })
        .join('');

      return `
        <article class="layer-card">
          <div class="layer-card-head">
            <span class="layer-card-title">${escapeHtml(lr.title)}</span>
            <div>
              <span class="muted" style="margin-right:0.6rem;">Баллы: ${lr.weightedScore} (вес ×${lr.weight})</span>
              <span class="badge ${badgeCls}">${statusText}</span>
            </div>
          </div>
          <ul class="check-list">${checksHtml}</ul>
        </article>
      `;
    })
    .join('');

  const rawTelemetryHtml = `
    <details style="margin-top:1rem;">
      <summary style="cursor:pointer;color:#a5b4fc;font-weight:600;">Сырая телеметрия клиента (JSON)</summary>
      <pre class="json-dump">${escapeHtml(JSON.stringify(item.telemetry, null, 2))}</pre>
    </details>
  `;

  dialogBody.innerHTML = `${bannerHtml}${metaHtml}<div class="layer-cards">${layersHtml}</div>${rawTelemetryHtml}`;
  attemptDialog.showModal();
}

// --- Relation Graph Visualization ---
async function loadGraph() {
  const data = await apiFetch('/api/admin/graph');
  const svg = document.getElementById('graph-svg');
  const hubsEl = document.getElementById('shared-hubs-list');
  const inspector = document.getElementById('graph-node-inspector');
  const inspectorDetails = document.getElementById('graph-node-details');

  if (!data.sharedHubs.length) {
    hubsEl.innerHTML = '<p class="muted">Общих узлов между несколькими аккаунтами пока нет.</p>';
  } else {
    hubsEl.innerHTML = data.sharedHubs
      .slice(0, 12)
      .map(
        (h) => `
          <div class="hub-card">
            <strong>${escapeHtml(h.label)}</strong>
            <div class="email-sub">Тип: ${escapeHtml(h.type)} · Связей с email: ${h.degree}</div>
          </div>
        `
      )
      .join('');
  }

  // Filter out broad subnet/canvas and keep the most connected / most recent 80 nodes legible
  const visibleNodes = data.nodes
    .filter((n) => n.type !== 'subnet' && n.type !== 'canvas')
    .sort((a, b) => (b.degree || 0) - (a.degree || 0) || (b.first_seen_ms || 0) - (a.first_seen_ms || 0))
    .slice(0, 80);
  const visibleSet = new Set(visibleNodes.map((n) => n.id));
  const visibleEdges = data.edges.filter((e) => visibleSet.has(e.source) && visibleSet.has(e.target));

  if (!visibleNodes.length) {
    inspector.hidden = true;
    svg.innerHTML =
      '<text x="450" y="260" text-anchor="middle" fill="#94a3b8" font-size="15">Граф пуст — отправьте несколько голосов для визуализации связей</text>';
    return;
  }

  // Deterministic force-directed layout (80 iterations)
  const W = 900;
  const H = 520;
  const pos = new Map();
  visibleNodes.forEach((n, idx) => {
    const angle = (idx / visibleNodes.length) * Math.PI * 2;
    const radius = n.type === 'email' ? 185 : 95;
    pos.set(n.id, {
      x: W / 2 + Math.cos(angle) * radius,
      y: H / 2 + Math.sin(angle) * radius,
      vx: 0,
      vy: 0,
    });
  });

  for (let iter = 0; iter < 70; iter++) {
    // Repulsion
    for (let i = 0; i < visibleNodes.length; i++) {
      const a = pos.get(visibleNodes[i].id);
      for (let j = i + 1; j < visibleNodes.length; j++) {
        const b = pos.get(visibleNodes[j].id);
        let dx = a.x - b.x;
        let dy = a.y - b.y;
        const dist = Math.hypot(dx, dy) || 1;
        const force = 2200 / (dist * dist);
        dx = (dx / dist) * force;
        dy = (dy / dist) * force;
        a.vx += dx;
        a.vy += dy;
        b.vx -= dx;
        b.vy -= dy;
      }
    }
    // Spring attraction on edges
    for (const e of visibleEdges) {
      const a = pos.get(e.source);
      const b = pos.get(e.target);
      if (!a || !b) continue;
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const dist = Math.hypot(dx, dy) || 1;
      const force = (dist - 105) * 0.04;
      const fx = (dx / dist) * force;
      const fy = (dy / dist) * force;
      a.vx += fx;
      a.vy += fy;
      b.vx -= fx;
      b.vy -= fy;
    }
    // Center gravity & integrate
    for (const n of visibleNodes) {
      const p = pos.get(n.id);
      p.vx += (W / 2 - p.x) * 0.012;
      p.vy += (H / 2 - p.y) * 0.012;
      p.x = Math.max(55, Math.min(W - 55, p.x + p.vx * 0.45));
      p.y = Math.max(40, Math.min(H - 40, p.y + p.vy * 0.45));
      p.vx *= 0.6;
      p.vy *= 0.6;
    }
  }

  const nodeColor = (n) => {
    if (n.type === 'email') {
      return n.verdict && n.verdict.includes('blocked') ? '#ef4444' : '#22c55e';
    }
    if (n.type === 'ip') return '#38bdf8';
    if (n.type === 'device') return '#a855f7';
    if (n.type === 'storage' || n.type === 'cookie') return '#f59e0b';
    return '#94a3b8';
  };

  const edgesSvg = visibleEdges
    .map((e) => {
      const a = pos.get(e.source);
      const b = pos.get(e.target);
      return `<line x1="${a.x.toFixed(1)}" y1="${a.y.toFixed(1)}" x2="${b.x.toFixed(1)}" y2="${b.y.toFixed(1)}" stroke="rgba(148,163,184,0.35)" stroke-width="${Math.min(4, 1 + e.weight * 0.6)}"/>`;
    })
    .join('');

  const nodesSvg = visibleNodes
    .map((n) => {
      const p = pos.get(n.id);
      const r = n.type === 'email' ? 12 : n.degree >= 2 ? 11 : 8;
      const shortLabel = n.label.length > 22 ? `${n.label.slice(0, 20)}…` : n.label;
      return `
        <g class="g-node" data-node-id="${escapeHtml(n.id)}" style="cursor:pointer">
          <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${r}" fill="${nodeColor(n)}" stroke="#0b1020" stroke-width="2"/>
          <text x="${p.x.toFixed(1)}" y="${(p.y + r + 13).toFixed(1)}" text-anchor="middle" fill="#cbd5e1" font-size="11">${escapeHtml(shortLabel)}</text>
        </g>
      `;
    })
    .join('');

  svg.innerHTML = `${edgesSvg}${nodesSvg}`;

  const nodeMap = new Map(visibleNodes.map((n) => [n.id, n]));
  for (const el of svg.querySelectorAll('.g-node')) {
    el.addEventListener('click', () => {
      const node = nodeMap.get(el.dataset.nodeId);
      if (!node) return;
      const connected = visibleEdges
        .filter((e) => e.source === node.id || e.target === node.id)
        .map((e) => (e.source === node.id ? e.target : e.source))
        .map((id) => nodeMap.get(id)?.label || id);

      inspector.hidden = false;
      inspectorDetails.innerHTML = `
        <p><strong>${escapeHtml(node.label)}</strong></p>
        <p class="muted">Тип: ${escapeHtml(node.type)} · Степень: ${node.degree}</p>
        ${node.verdict ? `<p>Вердикт: <span class="badge badge-${node.verdict}">${VERDICT_LABELS[node.verdict] || node.verdict}</span></p>` : ''}
        <p class="muted" style="margin-top:0.5rem;">Связан с:</p>
        <ul style="margin:0.35rem 0 0;padding-left:1.1rem;font-size:0.8rem;">
          ${connected.map((c) => `<li>${escapeHtml(c)}</li>`).join('')}
        </ul>
      `;
    });
  }
}

// --- Settings ---
async function loadSettings() {
  const data = await apiFetch('/api/admin/settings');
  const s = data.settings;
  layersMeta = data.layersMeta || layersMeta;

  document.getElementById('set-blockMode').value = s.blockMode;
  document.getElementById('set-riskThreshold').value = s.riskThreshold;
  document.getElementById('set-flagThreshold').value = s.flagThreshold;
  document.getElementById('set-powDifficulty').value = s.powDifficulty;
  document.getElementById('set-rateLimitWindowSec').value = s.rateLimitWindowSec;
  document.getElementById('set-rateLimitMaxPerIp').value = s.rateLimitMaxPerIp;
  document.getElementById('set-rateLimitMaxPerSubnet').value = s.rateLimitMaxPerSubnet;
  document.getElementById('set-enableDnsMxCheck').checked = Boolean(s.enableDnsMxCheck);
  document.getElementById('set-trustProxyHeaders').checked = Boolean(s.trustProxyHeaders);
  document.getElementById('set-geoApiProvider').value = s.geoApiProvider || 'none';
  document.getElementById('set-geoApiKey').value = s.geoApiKey || '';

  layersConfigList.innerHTML = layersMeta
    .map((l) => {
      const cfg = s.layers?.[l.id] || { enabled: true, weight: 1.0 };
      return `
        <div class="layer-cfg-row" data-layer-id="${l.id}">
          <div>
            <label class="toggle-inline">
              <input type="checkbox" class="layer-enabled" ${cfg.enabled ? 'checked' : ''}>
              <span>${escapeHtml(l.title)}</span>
            </label>
            <span class="layer-cfg-desc">${escapeHtml(l.description)}</span>
          </div>
          <div>
            <label style="font-size:0.74rem;color:var(--muted);">Вес (0–3)</label>
            <input type="number" class="layer-weight" min="0" max="3" step="0.1" value="${cfg.weight}">
          </div>
        </div>
      `;
    })
    .join('');
}

settingsForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  settingsSavedMsg.textContent = '';

  const layers = {};
  for (const row of layersConfigList.querySelectorAll('.layer-cfg-row')) {
    const id = row.dataset.layerId;
    layers[id] = {
      enabled: row.querySelector('.layer-enabled').checked,
      weight: Number(row.querySelector('.layer-weight').value),
    };
  }

  const payload = {
    blockMode: document.getElementById('set-blockMode').value,
    riskThreshold: Number(document.getElementById('set-riskThreshold').value),
    flagThreshold: Number(document.getElementById('set-flagThreshold').value),
    powDifficulty: Number(document.getElementById('set-powDifficulty').value),
    rateLimitWindowSec: Number(document.getElementById('set-rateLimitWindowSec').value),
    rateLimitMaxPerIp: Number(document.getElementById('set-rateLimitMaxPerIp').value),
    rateLimitMaxPerSubnet: Number(document.getElementById('set-rateLimitMaxPerSubnet').value),
    enableDnsMxCheck: document.getElementById('set-enableDnsMxCheck').checked,
    trustProxyHeaders: document.getElementById('set-trustProxyHeaders').checked,
    geoApiProvider: document.getElementById('set-geoApiProvider').value,
    geoApiKey: document.getElementById('set-geoApiKey').value,
    layers,
  };

  try {
    const resp = await apiFetch('/api/admin/settings', {
      method: 'PUT',
      body: JSON.stringify(payload),
    });

    if (resp?.settings) {
      document.getElementById('set-riskThreshold').value = resp.settings.riskThreshold;
      document.getElementById('set-flagThreshold').value = resp.settings.flagThreshold;
    }

    settingsSavedMsg.textContent = 'Настройки сохранены ✓';
    await loadStats();
    setTimeout(() => {
      settingsSavedMsg.textContent = '';
    }, 3000);
  } catch {
    settingsSavedMsg.textContent = 'Ошибка сохранения настроек';
  }
});

openResetDialogBtn.addEventListener('click', () => {
  resetDialog.showModal();
});

// --- Filters & Refresh ---
async function refreshAll() {
  try {
    await Promise.all([loadStats(), loadAttempts()]);
    if (activeTab === 'graph') await loadGraph();
  } catch {
    // auth handler already redirects to login if 401
  }
}

refreshBtn.addEventListener('click', refreshAll);
filterVerdict.addEventListener('change', loadAttempts);
filterLayer.addEventListener('change', loadAttempts);
let searchTimer;
filterSearch.addEventListener('input', () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(loadAttempts, 250);
});

function startPolling() {
  stopPolling();
  pollTimer = setInterval(() => {
    if (autoRefreshCb.checked && !attemptDialog.open && !resetDialog.open && !adminApp.hidden) {
      refreshAll();
    }
  }, 4000);
}

function stopPolling() {
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}

checkSession();
