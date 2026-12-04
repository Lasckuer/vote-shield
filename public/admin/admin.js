// VoteShield Admin Panel client logic
import { createObsidianGraph } from './graph-view.js';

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
const deleteVoteDialog = document.getElementById('delete-vote-dialog');
const deleteVoteDialogDesc = document.getElementById('delete-vote-dialog-desc');
const kpiReviewCard = document.getElementById('kpi-review-card');

const settingsForm = document.getElementById('settings-form');
const layersConfigList = document.getElementById('layers-config-list');
const settingsSavedMsg = document.getElementById('settings-saved-msg');

let layersMeta = [];
let activeTab = 'attempts';
let pollTimer = null;
let pendingDeleteVote = null; // { id, rawEmail, closeDetailAfter }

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

let resetActionHandled = false;
async function handleResetDecision(action) {
  if (resetActionHandled) return;
  resetActionHandled = true;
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
}

resetDialog.querySelector('form')?.addEventListener('submit', (e) => {
  handleResetDecision(e.submitter?.value || resetDialog.returnValue || '');
});

resetDialog.addEventListener('close', () => {
  const action = resetDialog.returnValue;
  resetDialog.returnValue = '';
  handleResetDecision(action);
});

async function handleDeleteVoteDecision(action) {
  const target = pendingDeleteVote;
  if (!target) return;
  pendingDeleteVote = null;
  if (deleteVoteDialog) deleteVoteDialog.returnValue = '';
  if (action === 'confirm') {
    try {
      const resp = await apiFetch(`/api/admin/attempts/${target.id}`, { method: 'DELETE' });
      if (resp?.ok && attemptDialog.open) {
        attemptDialog.close();
      }
      const inspector = document.getElementById('graph-node-inspector');
      if (inspector) inspector.hidden = true;
      await refreshAll();
    } catch {
      // handled by auth redirect or transient network issue
    }
  } else if (target.reopenDetailOnCancel && !attemptDialog.open) {
    setTimeout(() => {
      if (!attemptDialog.open) attemptDialog.showModal();
    }, 0);
  }
}

if (deleteVoteDialog) {
  deleteVoteDialog.querySelector('form')?.addEventListener('submit', (e) => {
    handleDeleteVoteDecision(e.submitter?.value || deleteVoteDialog.returnValue || '');
  });
  deleteVoteDialog.addEventListener('close', () => {
    const action = deleteVoteDialog.returnValue;
    deleteVoteDialog.returnValue = '';
    handleDeleteVoteDecision(action);
  });
}

function promptDeleteVote(id, rawEmail, { closeDetailAfter = false } = {}) {
  const reopenDetailOnCancel = Boolean(closeDetailAfter && attemptDialog.open);
  pendingDeleteVote = { id, rawEmail, reopenDetailOnCancel };
  if (deleteVoteDialogDesc) {
    deleteVoteDialogDesc.textContent = `Голос #${id} (${rawEmail || 'без email'}) и все его связи в графе будут удалены. После удаления можно пройти проверку повторно с тем же email, устройством и IP.`;
  }
  if (reopenDetailOnCancel) {
    // Close detail dialog first and open confirmation on next tick so Chromium's dialog close-event queue stays clean
    attemptDialog.close();
    setTimeout(() => deleteVoteDialog?.showModal(), 0);
  } else {
    deleteVoteDialog?.showModal();
  }
}

async function submitManualReview(id, decision, note = undefined, { reopenDetail = false } = {}) {
  const payload = note === undefined ? { decision } : { decision, note };
  const resp = await apiFetch(`/api/admin/attempts/${id}/review`, {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  if (resp?.ok) {
    await refreshAll();
    if (reopenDetail) {
      await openAttemptDetail(id, { alreadyOpen: attemptDialog.open });
    }
  }
  return resp;
}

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
  manual_review: 'На проверке',
  manual_rejected: 'Отклонён вручную',
  silent_blocked: 'Тихий блок',
  hard_blocked: 'Явный блок',
};

function getVerdictDisplayLabel(item) {
  if (item.verdict === 'accepted' && item.reviewStatus === 'approved') {
    return 'Принят (вручную ✓)';
  }
  return VERDICT_LABELS[item.verdict] || item.verdict;
}

function getUserVisibleLabel(userVisibleResult) {
  if (userVisibleResult === 'rejected') return 'Увидел: отказ (403)';
  if (userVisibleResult === 'pending_review') return 'Увидел: «На проверке»';
  return 'Увидел: «Голос принят»';
}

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
    if (target === 'graph') {
      loadGraph();
      requestAnimationFrame(() => obsidianGraph?.resize());
    }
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
  const reviewCount = Number(s.manualReview || 0);
  const kpiReviewEl = document.getElementById('kpi-review');
  if (kpiReviewEl) kpiReviewEl.textContent = reviewCount;
  if (kpiReviewCard) kpiReviewCard.classList.toggle('has-pending', reviewCount > 0);
  document.getElementById('kpi-silent').textContent = s.silentBlocked;
  document.getElementById('kpi-hard').textContent = s.hardBlocked + Number(s.manualRejected || 0);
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
          const icon =
            lr.status === 'passed'
              ? '✓'
              : lr.status === 'failed'
                ? '✕'
                : lr.status === 'warn'
                  ? '!'
                  : lr.status === 'unverified'
                    ? '?'
                    : '–';
          const unvNote = lr.unverifiedChecks > 0 ? ` · ${lr.unverifiedChecks} не пров.` : '';
          const unvPillTag = lr.status === 'passed' && lr.unverifiedChecks > 0 ? ` (${lr.unverifiedChecks}?)` : '';
          return `<span class="lm-pill lm-${lr.status}" title="${escapeHtml(lr.title)}: ${lr.weightedScore} балл.${unvNote}">${icon} ${escapeHtml(lr.shortTitle)}${unvPillTag}</span>`;
        })
        .join('');

      const visibleText = getUserVisibleLabel(item.userVisibleResult);
      const isPendingReview = item.verdict === 'manual_review';
      const quickReviewBtns = isPendingReview
        ? `
            <button type="button" class="btn btn-success btn-sm btn-icon quick-approve-btn" data-id="${item.id}" title="Одобрить голос вручную" aria-label="Одобрить голос #${item.id}">✓</button>
            <button type="button" class="btn btn-danger btn-sm btn-icon quick-reject-btn" data-id="${item.id}" title="Отклонить голос вручную" aria-label="Отклонить голос #${item.id}">✕</button>
          `
        : '';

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
            <span class="badge badge-${item.verdict}">${escapeHtml(getVerdictDisplayLabel(item))}</span>
            <span class="visible-note">${visibleText}</span>
            ${item.reviewNote ? `<span class="visible-note" title="${escapeHtml(item.reviewNote)}">💬 ${escapeHtml(item.reviewNote.slice(0, 40))}</span>` : ''}
          </td>
          <td>
            <span class="risk-val ${riskCls}">${item.riskScore}</span>
            <span class="email-sub">порог ${item.riskThreshold}</span>
          </td>
          <td><div class="layer-matrix">${matrixHtml}</div></td>
          <td class="reason-cell">${item.blockingReason ? escapeHtml(item.blockingReason) : '<span class="muted">Все защиты пройдены</span>'}</td>
          <td>
            <div class="row-actions">
              <button type="button" class="btn btn-secondary btn-sm inspect-btn" data-id="${item.id}">Разбор</button>
              ${quickReviewBtns}
              <button type="button" class="btn btn-danger-outline btn-sm btn-icon delete-vote-btn" data-id="${item.id}" data-email="${escapeHtml(item.rawEmail)}" title="Удалить голос для повторной проверки" aria-label="Удалить голос #${item.id}">🗑</button>
            </div>
          </td>
        </tr>
      `;
    })
    .join('');

  for (const btn of attemptsTbody.querySelectorAll('.inspect-btn')) {
    btn.addEventListener('click', () => openAttemptDetail(Number(btn.dataset.id)));
  }
  for (const btn of attemptsTbody.querySelectorAll('.quick-approve-btn')) {
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      try {
        await submitManualReview(Number(btn.dataset.id), 'approve');
      } finally {
        btn.disabled = false;
      }
    });
  }
  for (const btn of attemptsTbody.querySelectorAll('.quick-reject-btn')) {
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      try {
        await submitManualReview(Number(btn.dataset.id), 'reject');
      } finally {
        btn.disabled = false;
      }
    });
  }
  for (const btn of attemptsTbody.querySelectorAll('.delete-vote-btn')) {
    btn.addEventListener('click', () => {
      promptDeleteVote(Number(btn.dataset.id), btn.dataset.email || '');
    });
  }
}

async function openAttemptDetail(id, { alreadyOpen = false } = {}) {
  let item;
  try {
    item = await apiFetch(`/api/admin/attempts/${id}`);
  } catch {
    return;
  }
  if (!item || !item.id) return;

  dialogTitle.textContent = `Попытка #${item.id} — ${item.rawEmail}`;
  dialogSubtitle.textContent = `${formatTime(item.createdAt)} · IP: ${item.ip} · Канонический email: ${item.canonicalEmail}`;

  const isBlocked =
    item.verdict === 'silent_blocked' || item.verdict === 'hard_blocked' || item.verdict === 'manual_rejected';
  const isManualReview = item.verdict === 'manual_review';

  let bannerHtml;
  if (isManualReview) {
    bannerHtml = `
      <div class="blocker-banner review">
        <strong>Требуется ручная проверка — защита не уверена на 100%</strong>
        <div>${escapeHtml(item.blockingReason || `Риск-скор ${item.riskScore} находится в серой зоне ниже порога автоблокировки (${item.riskThreshold})`)}</div>
        <div class="email-sub" style="margin-top:0.35rem;color:#e9d5ff;">
          Риск ${item.riskScore} / ${item.riskThreshold} · Пройдено слоёв: ${item.passedLayers}, провалено: ${item.failedLayers} · ${getUserVisibleLabel(item.userVisibleResult)}
        </div>
      </div>
    `;
  } else if (isBlocked) {
    bannerHtml = `
      <div class="blocker-banner">
        <strong>${item.verdict === 'manual_rejected' ? 'Голос отклонён администратором вручную' : `На какой защите не удалось накрутить голос (${escapeHtml(LAYER_SHORT_NAMES[item.primaryBlockingLayer] || item.primaryBlockingLayer || 'Совокупный риск')})`}:</strong>
        <div>${escapeHtml(item.blockingReason || 'Превышен порог суммарного риска')}</div>
        <div class="email-sub" style="margin-top:0.35rem;color:#fecaca;">
          Итог для админа: ${escapeHtml(getVerdictDisplayLabel(item))} (риск ${item.riskScore} / ${item.riskThreshold}) · ${getUserVisibleLabel(item.userVisibleResult)}
        </div>
      </div>
    `;
  } else {
    bannerHtml = `
      <div class="blocker-banner ok">
        <strong>Голос принят (${escapeHtml(getVerdictDisplayLabel(item))})</strong>
        <div>Риск-скор ${item.riskScore} ниже порога блокировки ${item.riskThreshold}. Пройдено слоёв: ${item.passedLayers} из ${(item.layerResults || []).length}.</div>
      </div>
    `;
  }

  const reviewStatusSummary =
    item.reviewStatus === 'pending'
      ? 'Ожидает решения администратора'
      : item.reviewStatus === 'approved'
        ? `Одобрено вручную${item.reviewedAt ? ` (${formatTime(item.reviewedAt)})` : ''}`
        : item.reviewStatus === 'rejected'
          ? `Отклонено вручную${item.reviewedAt ? ` (${formatTime(item.reviewedAt)})` : ''}`
          : 'Автоматическое решение (можно переопределить вручную)';

  const origNote =
    item.originalVerdict && item.originalVerdict !== item.verdict
      ? `<span class="email-sub">Исходный вердикт защиты: ${escapeHtml(VERDICT_LABELS[item.originalVerdict] || item.originalVerdict)}</span>`
      : '';

  const reviewPanelHtml = `
    <div class="review-panel">
      <div class="review-panel-head">
        <div>
          <strong>Ручная проверка и управление голосом</strong>
          <div class="email-sub">${escapeHtml(reviewStatusSummary)}</div>
          ${origNote}
        </div>
        <button type="button" id="detail-delete-vote-btn" class="btn btn-danger-outline btn-sm">🗑 Удалить голос</button>
      </div>
      <div class="review-note-row">
        <input type="text" id="detail-review-note" maxlength="500" placeholder="Комментарий проверки (необязательно)..." value="${escapeHtml(item.reviewNote || '')}">
      </div>
      <div class="review-panel-actions">
        <button type="button" id="detail-approve-btn" class="btn btn-success btn-sm">✓ Принять голос</button>
        <button type="button" id="detail-reject-btn" class="btn btn-danger btn-sm">✕ Отклонить (накрутка)</button>
        ${item.verdict !== 'manual_review' ? '<button type="button" id="detail-reset-review-btn" class="btn btn-secondary btn-sm">↩ Вернуть на проверку</button>' : ''}
        <span id="detail-review-msg" class="saved-msg" role="status" aria-live="polite"></span>
      </div>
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

  const CHECK_STATUS_LABELS = {
    pass: 'Пройдено',
    fail: 'Провал',
    warn: 'Внимание',
    unverified: 'Не проверено',
    skipped: 'Отключено',
  };

  const layersHtml = (item.layerResults || [])
    .map((lr) => {
      const statusText =
        lr.status === 'passed'
          ? lr.unverifiedChecks > 0
            ? `ПРОЙДЕНА (${lr.unverifiedChecks} не пров.)`
            : 'ПРОЙДЕНА'
          : lr.status === 'failed'
            ? 'НЕ ПРОЙДЕНА'
            : lr.status === 'warn'
              ? 'ВНИМАНИЕ'
              : lr.status === 'unverified'
                ? 'НЕ ПРОВЕРЕНА'
                : 'ОТКЛЮЧЕНА';
      const badgeCls =
        lr.status === 'passed'
          ? 'badge-accepted'
          : lr.status === 'failed'
            ? 'badge-hard_blocked'
            : lr.status === 'unverified'
              ? 'badge-unverified'
              : 'badge-flagged';

      const checksHtml = (lr.checks || [])
        .map((c) => {
          const icon =
            c.status === 'pass'
              ? '✅'
              : c.status === 'fail'
                ? '❌'
                : c.status === 'warn'
                  ? '⚠️'
                  : c.status === 'unverified'
                    ? '❓'
                    : '⏭️';
          const stLabel = CHECK_STATUS_LABELS[c.status] || c.status;
          return `
            <li class="check-item ${c.status}">
              <span aria-hidden="true">${icon}</span>
              <div>
                <span class="check-title">${escapeHtml(c.title)}<span class="check-status-tag ${c.status}">${escapeHtml(stLabel)}</span></span>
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

  dialogBody.innerHTML = `${bannerHtml}${reviewPanelHtml}${metaHtml}<div class="layer-cards">${layersHtml}</div>${rawTelemetryHtml}`;

  const noteInput = document.getElementById('detail-review-note');
  const reviewMsg = document.getElementById('detail-review-msg');
  const runDecision = async (decision, btn) => {
    if (btn) btn.disabled = true;
    if (reviewMsg) reviewMsg.textContent = 'Сохранение...';
    try {
      const resp = await submitManualReview(item.id, decision, noteInput?.value || '', { reopenDetail: true });
      if (!resp?.ok && reviewMsg) {
        reviewMsg.style.color = '#fca5a5';
        reviewMsg.textContent = resp?.error || 'Не удалось сохранить решение';
      }
    } catch {
      if (reviewMsg) {
        reviewMsg.style.color = '#fca5a5';
        reviewMsg.textContent = 'Ошибка соединения';
      }
    } finally {
      if (btn) btn.disabled = false;
    }
  };

  document.getElementById('detail-approve-btn')?.addEventListener('click', (e) => runDecision('approve', e.currentTarget));
  document.getElementById('detail-reject-btn')?.addEventListener('click', (e) => runDecision('reject', e.currentTarget));
  document
    .getElementById('detail-reset-review-btn')
    ?.addEventListener('click', (e) => runDecision('reset_pending', e.currentTarget));
  document.getElementById('detail-delete-vote-btn')?.addEventListener('click', () => {
    promptDeleteVote(item.id, item.rawEmail, { closeDetailAfter: true });
  });

  if (!alreadyOpen && !attemptDialog.open) {
    attemptDialog.showModal();
  }
}

// --- Relation Graph Visualization (Obsidian-style Physics Canvas) ---
let obsidianGraph = null;

function ensureGraphInstance() {
  if (obsidianGraph) return obsidianGraph;
  const inspector = document.getElementById('graph-node-inspector');
  const inspectorDetails = document.getElementById('graph-node-details');

  obsidianGraph = createObsidianGraph({
    canvas: document.getElementById('graph-canvas'),
    emptyOverlay: document.getElementById('graph-empty-overlay'),
    searchInput: document.getElementById('graph-search'),
    pauseBtn: document.getElementById('graph-pause-btn'),
    zoomInBtn: document.getElementById('graph-zoom-in'),
    zoomOutBtn: document.getElementById('graph-zoom-out'),
    fitBtn: document.getElementById('graph-fit-btn'),
    resetPhysicsBtn: document.getElementById('graph-reset-physics'),
    sliders: {
      repulsion: document.getElementById('phys-repulsion'),
      repulsionVal: document.getElementById('phys-repulsion-val'),
      linkForce: document.getElementById('phys-link-force'),
      linkForceVal: document.getElementById('phys-link-force-val'),
      linkDistance: document.getElementById('phys-link-dist'),
      linkDistanceVal: document.getElementById('phys-link-dist-val'),
      centerForce: document.getElementById('phys-center-force'),
      centerForceVal: document.getElementById('phys-center-force-val'),
    },
    onSelectNode: (node, neighbors) => {
      if (!node) {
        inspector.hidden = true;
        return;
      }
      inspector.hidden = false;
      inspectorDetails.innerHTML = `
        <p><strong>${escapeHtml(node.label)}</strong></p>
        <p class="muted">Тип: ${escapeHtml(node.type)} · Степень: ${node.degree}${node.pinned ? ' · Закреплён' : ''}</p>
        ${node.verdict ? `<p>Вердикт: <span class="badge badge-${node.verdict}">${VERDICT_LABELS[node.verdict] || node.verdict}</span></p>` : ''}
        ${node.riskScore !== null && node.riskScore !== undefined ? `<p class="muted">Макс. риск: ${node.riskScore}</p>` : ''}
        <p class="muted" style="margin-top:0.5rem;">Связан с (${neighbors.length}):</p>
        <ul style="margin:0.35rem 0 0;padding-left:1.1rem;font-size:0.8rem;">
          ${neighbors
            .map(
              (c) =>
                `<li><button type="button" class="btn btn-ghost btn-sm graph-neighbor-link" data-node-id="${escapeHtml(c.id)}" style="padding:0.12rem 0.35rem;font-size:0.78rem;text-align:left;">${escapeHtml(c.label)}</button></li>`
            )
            .join('')}
        </ul>
      `;
      for (const linkBtn of inspectorDetails.querySelectorAll('.graph-neighbor-link')) {
        linkBtn.addEventListener('click', () => {
          obsidianGraph?.focusNode(linkBtn.dataset.nodeId);
        });
      }
    },
  });
  return obsidianGraph;
}

async function loadGraph() {
  const data = await apiFetch('/api/admin/graph');
  const hubsEl = document.getElementById('shared-hubs-list');
  const graph = ensureGraphInstance();

  if (!data.sharedHubs.length) {
    hubsEl.innerHTML = '<p class="muted">Общих узлов между несколькими аккаунтами пока нет.</p>';
  } else {
    hubsEl.innerHTML = data.sharedHubs
      .slice(0, 12)
      .map(
        (h) => `
          <button type="button" class="hub-card" data-hub-id="${escapeHtml(h.id)}">
            <strong>${escapeHtml(h.label)}</strong>
            <div class="email-sub">Тип: ${escapeHtml(h.type)} · Связей с email: ${h.degree}</div>
          </button>
        `
      )
      .join('');

    for (const card of hubsEl.querySelectorAll('.hub-card')) {
      card.addEventListener('click', () => {
        graph.focusNode(card.dataset.hubId);
      });
    }
  }

  graph.update(data);
}

// --- Settings ---
function syncSettingsVisibility() {
  const smtpMode = document.getElementById('set-smtpMode')?.value || 'smtp';
  const smtpFieldsWrap = document.getElementById('smtp-fields-wrap');
  const devOtpsPanel = document.getElementById('dev-otps-panel');
  if (smtpFieldsWrap) smtpFieldsWrap.hidden = smtpMode === 'dev_log';
  if (devOtpsPanel) devOtpsPanel.hidden = smtpMode !== 'dev_log';

  const emailApiProv = document.getElementById('set-emailApiProvider')?.value || 'none';
  const customWrap = document.getElementById('email-api-custom-wrap');
  if (customWrap) customWrap.hidden = emailApiProv !== 'custom';
}

document.getElementById('set-smtpMode')?.addEventListener('change', () => {
  syncSettingsVisibility();
  if (document.getElementById('set-smtpMode')?.value === 'dev_log') {
    loadDevOtps();
  }
});
document.getElementById('set-emailApiProvider')?.addEventListener('change', syncSettingsVisibility);

async function loadDevOtps() {
  const listEl = document.getElementById('dev-otps-list');
  if (!listEl) return;
  try {
    const data = await apiFetch('/api/admin/dev-otps');
    if (!data.enabled || !data.items?.length) {
      listEl.innerHTML = '<span class="muted">Активных dev-кодов пока нет. Запросите код на странице голосования.</span>';
      return;
    }
    listEl.innerHTML = data.items
      .map((item) => {
        const used = item.consumed_at_ms ? ' (использован)' : '';
        return `
          <div class="dev-otp-row">
            <span>${escapeHtml(item.raw_email)}${used}</span>
            <span class="dev-otp-code">${escapeHtml(item.dev_code)}</span>
          </div>
        `;
      })
      .join('');
  } catch {
    // ignore
  }
}

document.getElementById('refresh-dev-otps-btn')?.addEventListener('click', loadDevOtps);

document.getElementById('smtp-test-btn')?.addEventListener('click', async () => {
  const toInput = document.getElementById('smtp-test-to');
  const msgEl = document.getElementById('smtp-test-msg');
  const btn = document.getElementById('smtp-test-btn');
  const to = toInput?.value?.trim() || '';
  if (!to) {
    msgEl.style.color = '#fca5a5';
    msgEl.textContent = 'Введите email получателя для проверки SMTP.';
    return;
  }
  btn.disabled = true;
  msgEl.style.color = '#cbd5e1';
  msgEl.textContent = 'Отправка тестового письма...';
  try {
    const smtpConfig = {
      smtpMode: document.getElementById('set-smtpMode')?.value || 'smtp',
      smtpHost: document.getElementById('set-smtpHost')?.value || '',
      smtpPort: Number(document.getElementById('set-smtpPort')?.value) || 587,
      smtpSecure: Boolean(document.getElementById('set-smtpSecure')?.checked),
      smtpUser: document.getElementById('set-smtpUser')?.value || '',
      smtpPass: document.getElementById('set-smtpPass')?.value || '',
      smtpFrom: document.getElementById('set-smtpFrom')?.value || '',
    };
    const resp = await apiFetch('/api/admin/smtp/test', {
      method: 'POST',
      body: JSON.stringify({ to, smtpConfig }),
    });
    if (resp?.ok) {
      msgEl.style.color = '#4ade80';
      msgEl.textContent = resp.message || 'Тестовое письмо отправлено ✓';
    } else {
      msgEl.style.color = '#fca5a5';
      msgEl.textContent = resp?.error || 'Не удалось отправить тестовое письмо';
    }
  } catch {
    msgEl.style.color = '#fca5a5';
    msgEl.textContent = 'Ошибка соединения при проверке SMTP';
  } finally {
    btn.disabled = false;
  }
});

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
  document.getElementById('set-manualReviewEnabled').checked = s.manualReviewEnabled !== false;
  document.getElementById('set-strictCrossChecks').checked = s.strictCrossChecks !== false;
  document.getElementById('set-autoDetectLocalExternalIp').checked = Boolean(s.autoDetectLocalExternalIp);
  document.getElementById('set-enableEmailQualityCheck').checked = s.enableEmailQualityCheck !== false;
  document.getElementById('set-enableDnsMxCheck').checked = Boolean(s.enableDnsMxCheck);
  document.getElementById('set-strictEmailDns').checked = Boolean(s.strictEmailDns);
  document.getElementById('set-trustProxyHeaders').checked = Boolean(s.trustProxyHeaders);

  document.getElementById('set-requireEmailOtp').checked = Boolean(s.requireEmailOtp);
  document.getElementById('set-smtpMode').value = s.smtpMode || 'smtp';
  document.getElementById('set-smtpHost').value = s.smtpHost || '';
  document.getElementById('set-smtpPort').value = s.smtpPort || 587;
  document.getElementById('set-smtpSecure').checked = Boolean(s.smtpSecure);
  document.getElementById('set-smtpUser').value = s.smtpUser || '';
  document.getElementById('set-smtpPass').value = '';
  document.getElementById('set-smtpFrom').value = s.smtpFrom || '';
  const smtpHint = document.getElementById('smtp-pass-hint');
  if (smtpHint) {
    smtpHint.textContent = s.smtpPassConfigured ? 'Пароль SMTP сохранён (оставьте пустым, чтобы не менять)' : 'Пароль SMTP пока не задан';
  }

  document.getElementById('set-emailApiProvider').value = s.emailApiProvider || 'none';
  document.getElementById('set-emailApiKey').value = '';
  document.getElementById('set-emailApiCustomUrl').value = s.emailApiCustomUrl || '';
  const emailApiHint = document.getElementById('email-api-key-hint');
  if (emailApiHint) {
    emailApiHint.textContent = s.emailApiKeyConfigured ? 'API-ключ сохранён (оставьте пустым, чтобы не менять)' : '';
  }

  document.getElementById('set-geoApiProvider').value = s.geoApiProvider || 'none';
  document.getElementById('set-geoApiKey').value = s.geoApiKey || '';

  syncSettingsVisibility();
  if ((s.smtpMode || 'smtp') === 'dev_log') {
    loadDevOtps();
  }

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
    manualReviewEnabled: document.getElementById('set-manualReviewEnabled').checked,
    strictCrossChecks: document.getElementById('set-strictCrossChecks').checked,
    autoDetectLocalExternalIp: document.getElementById('set-autoDetectLocalExternalIp').checked,
    enableEmailQualityCheck: document.getElementById('set-enableEmailQualityCheck').checked,
    enableDnsMxCheck: document.getElementById('set-enableDnsMxCheck').checked,
    strictEmailDns: document.getElementById('set-strictEmailDns').checked,
    trustProxyHeaders: document.getElementById('set-trustProxyHeaders').checked,
    requireEmailOtp: document.getElementById('set-requireEmailOtp').checked,
    smtpMode: document.getElementById('set-smtpMode').value,
    smtpHost: document.getElementById('set-smtpHost').value,
    smtpPort: Number(document.getElementById('set-smtpPort').value) || 587,
    smtpSecure: document.getElementById('set-smtpSecure').checked,
    smtpUser: document.getElementById('set-smtpUser').value,
    smtpPass: document.getElementById('set-smtpPass').value,
    smtpFrom: document.getElementById('set-smtpFrom').value,
    emailApiProvider: document.getElementById('set-emailApiProvider').value,
    emailApiKey: document.getElementById('set-emailApiKey').value,
    emailApiCustomUrl: document.getElementById('set-emailApiCustomUrl').value,
    geoApiProvider: document.getElementById('set-geoApiProvider').value,
    geoApiKey: document.getElementById('set-geoApiKey').value,
    layers,
  };

  try {
    const resp = await apiFetch('/api/admin/settings', {
      method: 'PUT',
      body: JSON.stringify(payload),
    });

    if (!resp?.ok) {
      settingsSavedMsg.style.color = '#fca5a5';
      settingsSavedMsg.textContent = resp?.error || 'Ошибка сохранения настроек';
      return;
    }

    if (resp?.settings) {
      document.getElementById('set-riskThreshold').value = resp.settings.riskThreshold;
      document.getElementById('set-flagThreshold').value = resp.settings.flagThreshold;
      document.getElementById('set-smtpPass').value = '';
      document.getElementById('set-emailApiKey').value = '';
      const smtpHint = document.getElementById('smtp-pass-hint');
      if (smtpHint) {
        smtpHint.textContent = resp.settings.smtpPassConfigured
          ? 'Пароль SMTP сохранён (оставьте пустым, чтобы не менять)'
          : 'Пароль SMTP пока не задан';
      }
      const emailApiHint = document.getElementById('email-api-key-hint');
      if (emailApiHint) {
        emailApiHint.textContent = resp.settings.emailApiKeyConfigured
          ? 'API-ключ сохранён (оставьте пустым, чтобы не менять)'
          : '';
      }
      syncSettingsVisibility();
      if (resp.settings.smtpMode === 'dev_log') loadDevOtps();
    }

    settingsSavedMsg.style.color = '#4ade80';
    settingsSavedMsg.textContent = 'Настройки сохранены ✓';
    await loadStats();
    setTimeout(() => {
      settingsSavedMsg.textContent = '';
    }, 3000);
  } catch {
    settingsSavedMsg.style.color = '#fca5a5';
    settingsSavedMsg.textContent = 'Ошибка сохранения настроек';
  }
});

openResetDialogBtn.addEventListener('click', () => {
  resetActionHandled = false;
  resetDialog.showModal();
});

if (kpiReviewCard) {
  kpiReviewCard.addEventListener('click', () => {
    filterVerdict.value = 'manual_review';
    loadAttempts();
  });
}

// --- Filters & Refresh ---
async function refreshAll() {
  try {
    await Promise.all([loadStats(), loadAttempts()]);
    if (activeTab === 'graph') await loadGraph();
    if (activeTab === 'settings' && document.getElementById('set-smtpMode')?.value === 'dev_log') {
      await loadDevOtps();
    }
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
    if (
      autoRefreshCb.checked &&
      !attemptDialog.open &&
      !resetDialog.open &&
      !deleteVoteDialog?.open &&
      !adminApp.hidden
    ) {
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
