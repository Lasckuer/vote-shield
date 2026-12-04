// VoteShield Admin Panel client logic
import { createObsidianGraph } from './graph-view.js';
import { compareAttempts, suggestComparisonTarget } from './compare-utils.js';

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
const dialogBadges = document.getElementById('dialog-badges');
const dialogSubtitle = document.getElementById('dialog-subtitle');
const dialogBody = document.getElementById('dialog-body');

const compareDialog = document.getElementById('compare-dialog');
const compareDialogBody = document.getElementById('compare-dialog-body');
const openCompareBtn = document.getElementById('open-compare-btn');
const compareSelectionBar = document.getElementById('compare-selection-bar');
const compareSelectionText = document.getElementById('compare-selection-text');
const compareSelectedBtn = document.getElementById('compare-selected-btn');
const compareClearBtn = document.getElementById('compare-clear-btn');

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
let cachedAttempts = [];
let selectedCompareIds = []; // max 2 attempt IDs selected in table (persists across table filter/search)
const selectedCompareMeta = new Map(); // id -> rawEmail
let compareFilterMode = 'all'; // 'all' | 'same' | 'diff'
let savedEmailApiSnapshot = { provider: 'none', customUrl: '' };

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

compareDialog?.addEventListener('close', () => {
  compareDialog.returnValue = '';
});

let resetActionHandled = false;
async function handleResetDecision(action) {
  if (resetActionHandled) return;
  resetActionHandled = true;
  resetDialog.returnValue = '';
  if (action === 'confirm') {
    try {
      await apiFetch('/api/admin/reset', { method: 'DELETE' });
      selectedCompareIds = [];
      selectedCompareMeta.clear();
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
      if (resp?.ok) {
        selectedCompareIds = selectedCompareIds.filter((x) => x !== target.id);
        selectedCompareMeta.delete(target.id);
        if (attemptDialog.open) attemptDialog.close();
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

function syncCompareSelectionBar() {
  if (!compareSelectionBar || !compareSelectionText || !compareSelectedBtn) return;
  if (selectedCompareIds.length === 0) {
    compareSelectionBar.hidden = true;
    return;
  }
  compareSelectionBar.hidden = false;
  const chips = selectedCompareIds.map((id) => {
    const found = cachedAttempts.find((a) => a.id === id);
    const email = found?.rawEmail || selectedCompareMeta.get(id) || '';
    const label = email ? `#${id} ${email}` : `#${id}`;
    return `<span class="compare-chip">${escapeHtml(label)}</span>`;
  });
  const hint =
    selectedCompareIds.length === 1
      ? '<span class="muted">Выберите ещё одну почту или нажмите «Сравнить» для автоподбора</span>'
      : '';
  compareSelectionText.innerHTML = `<span>Для сравнения:</span>${chips.join('')}${hint}`;
  compareSelectedBtn.textContent =
    selectedCompareIds.length >= 2 ? '⇄ Сравнить выбранные (2)' : '⇄ Сравнить с похожей';
}

function toggleCompareSelection(id, checked) {
  const numId = Number(id);
  if (checked) {
    const found = cachedAttempts.find((a) => a.id === numId);
    if (found?.rawEmail) selectedCompareMeta.set(numId, found.rawEmail);
    selectedCompareIds = selectedCompareIds.filter((x) => x !== numId);
    selectedCompareIds.push(numId);
    if (selectedCompareIds.length > 2) {
      const dropped = selectedCompareIds.slice(0, -2);
      for (const d of dropped) selectedCompareMeta.delete(d);
      selectedCompareIds = selectedCompareIds.slice(-2);
    }
  } else {
    selectedCompareIds = selectedCompareIds.filter((x) => x !== numId);
    selectedCompareMeta.delete(numId);
  }
  for (const cb of attemptsTbody.querySelectorAll('.compare-check')) {
    const rowId = Number(cb.dataset.id);
    const isSel = selectedCompareIds.includes(rowId);
    cb.checked = isSel;
    cb.closest('tr')?.classList.toggle('is-compare-selected', isSel);
  }
  syncCompareSelectionBar();
}

function renderLayerMatrixHtml(layerResults) {
  return (layerResults || [])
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
}

async function loadAttempts() {
  const params = new URLSearchParams({
    verdict: filterVerdict.value,
    layer: filterLayer.value,
    search: filterSearch.value.trim(),
    limit: '100',
  });
  const data = await apiFetch(`/api/admin/attempts?${params.toString()}`);
  cachedAttempts = Array.isArray(data.items) ? data.items : [];
  for (const item of cachedAttempts) {
    if (selectedCompareIds.includes(item.id)) {
      selectedCompareMeta.set(item.id, item.rawEmail);
    }
  }
  syncCompareSelectionBar();

  if (!data.items.length) {
    attemptsTbody.innerHTML =
      '<tr><td colspan="8" class="empty-cell">Попыток по выбранному фильтру не найдено.</td></tr>';
    return;
  }

  attemptsTbody.innerHTML = data.items
    .map((item) => {
      const isAlias = item.rawEmail.toLowerCase() !== item.canonicalEmail.toLowerCase();
      const riskCls =
        item.riskScore >= item.riskThreshold ? 'risk-high' : item.riskScore >= 25 ? 'risk-med' : 'risk-low';

      const matrixHtml = renderLayerMatrixHtml(item.layerResults);
      const isSelected = selectedCompareIds.includes(item.id);
      const visibleText = getUserVisibleLabel(item.userVisibleResult);
      const isPendingReview = item.verdict === 'manual_review';
      const quickReviewBtns = isPendingReview
        ? `
            <button type="button" class="btn btn-success btn-sm btn-icon quick-approve-btn" data-id="${item.id}" title="Одобрить голос вручную" aria-label="Одобрить голос #${item.id}">✓</button>
            <button type="button" class="btn btn-danger btn-sm btn-icon quick-reject-btn" data-id="${item.id}" title="Отклонить голос вручную" aria-label="Отклонить голос #${item.id}">✕</button>
          `
        : '';

      return `
        <tr class="${isSelected ? 'is-compare-selected' : ''}">
          <td class="col-select">
            <input type="checkbox" class="compare-check" data-id="${item.id}" ${isSelected ? 'checked' : ''} aria-label="Выбрать попытку #${item.id} (${escapeHtml(item.rawEmail)}) для сравнения">
          </td>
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

  for (const cb of attemptsTbody.querySelectorAll('.compare-check')) {
    cb.addEventListener('change', () => toggleCompareSelection(cb.dataset.id, cb.checked));
  }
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

function renderCheckRowHtml(c) {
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
  return `
    <div class="check-row ${c.status}">
      <span aria-hidden="true">${icon}</span>
      <div>
        <span class="check-title">${escapeHtml(c.title)}</span>
        <span class="check-detail">${escapeHtml(c.detail)}</span>
      </div>
      <span class="check-pts ${c.score === 0 ? 'zero' : ''}">${c.score > 0 ? `+${c.score}` : '0'}</span>
    </div>
  `;
}

async function openAttemptDetail(id, { alreadyOpen = false } = {}) {
  let item;
  try {
    item = await apiFetch(`/api/admin/attempts/${id}`);
  } catch {
    return;
  }
  if (!item || !item.id) return;

  const isAlias = item.rawEmail.toLowerCase() !== item.canonicalEmail.toLowerCase();
  const shortPc = item.deviceHash ? ` · ПК: ${item.deviceHash.slice(0, 8)}` : '';
  const riskCls = item.riskScore >= item.riskThreshold ? 'risk-high' : item.riskScore >= 25 ? 'risk-med' : 'risk-low';

  dialogTitle.textContent = `#${item.id} · ${item.rawEmail}`;
  if (dialogBadges) {
    dialogBadges.innerHTML = `
      <span class="badge badge-${item.verdict}">${escapeHtml(getVerdictDisplayLabel(item))}</span>
      <span class="badge" style="background:rgba(15,23,42,0.8);border:1px solid var(--border);">Риск <strong class="${riskCls}" style="margin-left:0.2rem;">${item.riskScore}</strong>/${item.riskThreshold}</span>
    `;
  }
  dialogSubtitle.textContent = `${formatTime(item.createdAt)} · ${item.ip}${shortPc}${isAlias ? ` · → ${item.canonicalEmail}` : ''}`;

  const isBlocked =
    item.verdict === 'silent_blocked' || item.verdict === 'hard_blocked' || item.verdict === 'manual_rejected';
  const isManualReview = item.verdict === 'manual_review';

  let reasonTone = 'ok';
  let reasonText = `Все ${item.passedLayers} из ${(item.layerResults || []).length} слоёв пройдены · ${getUserVisibleLabel(item.userVisibleResult)}`;
  if (isManualReview) {
    reasonTone = 'review';
    reasonText = `На ручной проверке: ${item.blockingReason || 'риск в серой зоне'} · ${getUserVisibleLabel(item.userVisibleResult)}`;
  } else if (isBlocked) {
    reasonTone = 'danger';
    reasonText =
      item.verdict === 'manual_rejected'
        ? `Отклонён вручную${item.reviewNote ? ` (${item.reviewNote})` : ''}`
        : `${item.blockingReason || 'Превышен порог суммарного риска'} · ${getUserVisibleLabel(item.userVisibleResult)}`;
  }

  const hasExistingNote = Boolean(item.reviewNote);

  const layers = item.layerResults || [];
  const failedCount = layers.filter((l) => l.status === 'failed').length;
  const warnCount = layers.filter((l) => l.status === 'warn').length;
  const passedCount = layers.filter((l) => l.status === 'passed').length;

  const layersHtml = layers
    .map((lr) => {
      const checks = lr.checks || [];
      const issueChecks = checks.filter((c) => c.status === 'fail' || c.status === 'warn');
      const otherChecks = checks.filter((c) => c.status !== 'fail' && c.status !== 'warn');
      const hasIssue = lr.status === 'failed' || lr.status === 'warn' || issueChecks.length > 0;

      const statusIcon =
        lr.status === 'failed'
          ? '❌'
          : lr.status === 'warn'
            ? '⚠️'
            : lr.status === 'passed'
              ? '✅'
              : lr.status === 'unverified'
                ? '❓'
                : '⏭️';

      const summaryTag =
        lr.failedChecks > 0
          ? `<span class="badge badge-hard_blocked">${lr.failedChecks} провал.</span>`
          : lr.warnChecks > 0
            ? `<span class="badge badge-flagged">${lr.warnChecks} вним.</span>`
            : lr.status === 'passed'
              ? `<span class="badge badge-accepted">OK${lr.unverifiedChecks > 0 ? ` · ${lr.unverifiedChecks}?` : ''}</span>`
              : lr.status === 'unverified'
                ? '<span class="badge badge-unverified">Не пров.</span>'
                : '<span class="badge badge-unverified">Откл.</span>';

      let bodyHtml;
      if (issueChecks.length > 0) {
        bodyHtml = issueChecks.map(renderCheckRowHtml).join('');
        if (otherChecks.length > 0) {
          bodyHtml += `
            <details class="sub-checks">
              <summary>Показать остальные проверки слоя (${otherChecks.length})</summary>
              <div class="sub-checks-list">${otherChecks.map(renderCheckRowHtml).join('')}</div>
            </details>
          `;
        }
      } else {
        bodyHtml = checks.map(renderCheckRowHtml).join('');
      }

      return `
        <details class="layer-acc status-${lr.status}" ${hasIssue ? 'open' : ''}>
          <summary>
            <span class="layer-acc-left">
              <span class="acc-chevron" aria-hidden="true">▾</span>
              <span aria-hidden="true">${statusIcon}</span>
              <span>${escapeHtml(lr.title)}</span>
            </span>
            <span class="layer-acc-right">
              ${summaryTag}
              <span class="layer-acc-score ${lr.weightedScore > 0 ? 'nonzero' : ''}">${lr.weightedScore > 0 ? `+${lr.weightedScore}` : '0'}</span>
            </span>
          </summary>
          <div class="layer-acc-body">${bodyHtml}</div>
        </details>
      `;
    })
    .join('');

  const allInitiallyOpen = layers.length > 0 && layers.every((lr) => lr.status === 'failed' || lr.status === 'warn');

  dialogBody.innerHTML = `
    <div class="inspector-reason ${reasonTone}">${escapeHtml(reasonText)}</div>

    <div class="inspector-toolbar">
      <div class="inspector-toolbar-group">
        <button type="button" id="detail-approve-btn" class="btn btn-success btn-sm">✓ Принять</button>
        <button type="button" id="detail-reject-btn" class="btn btn-danger btn-sm">✕ Отклонить</button>
        ${item.verdict !== 'manual_review' ? '<button type="button" id="detail-reset-review-btn" class="btn btn-secondary btn-sm">↩ На проверку</button>' : ''}
        <button type="button" id="detail-toggle-note-btn" class="btn btn-ghost btn-sm" aria-expanded="${hasExistingNote ? 'true' : 'false'}">💬 Заметка</button>
        <span id="detail-review-msg" class="saved-msg" role="status" aria-live="polite"></span>
      </div>
      <div class="inspector-toolbar-group">
        <button type="button" id="detail-compare-btn" class="btn btn-outline btn-sm">⇄ Сравнить</button>
        <button type="button" id="detail-delete-vote-btn" class="btn btn-danger-outline btn-sm btn-icon" title="Удалить голос" aria-label="Удалить голос">🗑</button>
      </div>
    </div>

    <div id="detail-note-wrap" class="inspector-note-wrap" ${hasExistingNote ? '' : 'hidden'}>
      <input type="text" id="detail-review-note" maxlength="500" placeholder="Комментарий ручной проверки (сохранится при нажатии Принять/Отклонить)..." value="${escapeHtml(item.reviewNote || '')}">
    </div>

    <div class="inspector-layers-bar">
      <span>Слои: провалов <strong>${failedCount}</strong> · внимания <strong>${warnCount}</strong> · пройдено <strong>${passedCount}</strong></span>
      <button type="button" id="detail-toggle-all-layers" class="btn btn-ghost btn-sm" aria-expanded="${allInitiallyOpen ? 'true' : 'false'}">
        ${allInitiallyOpen ? 'Свернуть все' : 'Раскрыть все'}
      </button>
    </div>

    <div id="detail-layers-accordion" class="layer-accordion">
      ${layersHtml}
    </div>

    <details class="tech-details">
      <summary>Технические идентификаторы и сырая телеметрия (JSON)</summary>
      <div class="tech-details-body">
        <div class="tech-kv-grid">
          <div class="tech-kv"><span>IP / Подсеть</span>${escapeHtml(item.ip)} (${escapeHtml(item.subnet)})</div>
          <div class="tech-kv"><span>deviceHash</span>${escapeHtml(item.deviceHash || 'нет')}</div>
          <div class="tech-kv"><span>storageToken</span>${escapeHtml(item.storageToken || 'нет')}</div>
          <div class="tech-kv"><span>cookieToken</span>${escapeHtml(item.cookieToken || 'нет')}</div>
        </div>
        <pre class="json-dump">${escapeHtml(JSON.stringify(item.telemetry, null, 2))}</pre>
      </div>
    </details>
  `;

  const noteWrap = document.getElementById('detail-note-wrap');
  const noteInput = document.getElementById('detail-review-note');
  const toggleNoteBtn = document.getElementById('detail-toggle-note-btn');
  const reviewMsg = document.getElementById('detail-review-msg');
  let noteDirty = false;
  noteInput?.addEventListener('input', () => {
    noteDirty = true;
  });

  toggleNoteBtn?.addEventListener('click', () => {
    if (!noteWrap) return;
    const willShow = noteWrap.hidden;
    noteWrap.hidden = !willShow;
    toggleNoteBtn.setAttribute('aria-expanded', String(willShow));
    if (willShow) noteInput?.focus();
  });

  const accordionEl = document.getElementById('detail-layers-accordion');
  const toggleAllBtn = document.getElementById('detail-toggle-all-layers');
  const syncToggleAllLabel = () => {
    if (!accordionEl || !toggleAllBtn) return;
    const allDetails = [...accordionEl.querySelectorAll(':scope > details')];
    const allOpen = allDetails.length > 0 && allDetails.every((d) => d.open);
    toggleAllBtn.setAttribute('aria-expanded', String(allOpen));
    toggleAllBtn.textContent = allOpen ? 'Свернуть все' : 'Раскрыть все';
  };
  syncToggleAllLabel();
  toggleAllBtn?.addEventListener('click', () => {
    if (!accordionEl) return;
    const expand = toggleAllBtn.getAttribute('aria-expanded') !== 'true';
    for (const d of accordionEl.querySelectorAll(':scope > details')) {
      d.open = expand;
    }
    syncToggleAllLabel();
  });
  accordionEl?.addEventListener(
    'toggle',
    (e) => {
      if (e.target.parentElement === accordionEl) syncToggleAllLabel();
    },
    { capture: true }
  );

  const runDecision = async (decision, btn) => {
    if (btn) btn.disabled = true;
    if (reviewMsg) {
      reviewMsg.style.color = '#cbd5e1';
      reviewMsg.textContent = 'Сохранение...';
    }
    try {
      const noteVal = noteDirty || (noteWrap && !noteWrap.hidden) ? noteInput?.value || '' : undefined;
      const resp = await submitManualReview(item.id, decision, noteVal, { reopenDetail: true });
      if (!resp?.ok && reviewMsg) {
        reviewMsg.style.color = '#fca5a5';
        reviewMsg.textContent = resp?.error || 'Не удалось сохранить';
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
  document.getElementById('detail-compare-btn')?.addEventListener('click', () => {
    if (attemptDialog.open) attemptDialog.close();
    setTimeout(() => openCompareDialog(item.id, null), 0);
  });

  if (!alreadyOpen && !attemptDialog.open) {
    attemptDialog.showModal();
  }
}

// --- Email Comparison Modal ---
let comparePool = [];
let compareCurrentA = null;
let compareCurrentB = null;

async function ensureComparePool(requiredIds = []) {
  const isFiltered =
    filterVerdict.value !== 'all' || filterLayer.value !== 'all' || Boolean(filterSearch.value.trim());
  const missing = requiredIds.filter((id) => id && !cachedAttempts.some((a) => a.id === id));
  if (!isFiltered && cachedAttempts.length >= 2 && missing.length === 0) {
    comparePool = [...cachedAttempts];
    return;
  }
  const allData = await apiFetch('/api/admin/attempts?limit=200');
  comparePool = Array.isArray(allData?.items) ? allData.items : [...cachedAttempts];
  for (const id of requiredIds) {
    if (id && !comparePool.some((a) => a.id === id)) {
      try {
        const one = await apiFetch(`/api/admin/attempts/${id}`);
        if (one?.id) comparePool.unshift(one);
      } catch {
        // ignore missing
      }
    }
  }
}

function renderCompareDialogContent() {
  if (!compareDialogBody) return;
  if (comparePool.length < 2) {
    compareDialogBody.innerHTML =
      '<p class="muted" style="padding:1rem 0;">Для сравнения нужно минимум 2 попытки голосования в журнале.</p>';
    return;
  }

  const a = comparePool.find((x) => x.id === compareCurrentA) || comparePool[0];
  let b = comparePool.find((x) => x.id === compareCurrentB && x.id !== a.id);
  if (!b) {
    b = suggestComparisonTarget(a, comparePool) || comparePool.find((x) => x.id !== a.id) || comparePool[1];
  }
  compareCurrentA = a.id;
  compareCurrentB = b.id;

  const cmp = compareAttempts(a, b);

  const optionsHtml = (selectedId) =>
    comparePool
      .map(
        (item) =>
          `<option value="${item.id}" ${item.id === selectedId ? 'selected' : ''}>#${item.id} · ${escapeHtml(item.rawEmail)} (${escapeHtml(getVerdictDisplayLabel(item))}, риск ${item.riskScore})</option>`
      )
      .join('');

  const layerStatusesA = (a.layerResults || []).map((l) => `${l.id}:${l.status}`).join('|');
  const layerStatusesB = (b.layerResults || []).map((l) => `${l.id}:${l.status}`).join('|');
  const layerMatrixMatch =
    !layerStatusesA && !layerStatusesB ? 'neutral' : layerStatusesA === layerStatusesB ? 'same' : 'diff';
  const showLayerMatrixRow =
    compareFilterMode === 'all' ||
    (compareFilterMode === 'same' && layerMatrixMatch === 'same') ||
    (compareFilterMode === 'diff' && layerMatrixMatch === 'diff');

  const filteredRows = cmp.rows.filter((row) => {
    if (compareFilterMode === 'same') return row.match === 'same' || row.match === 'partial';
    if (compareFilterMode === 'diff') return row.match === 'diff';
    return true;
  });

  const shownCount = filteredRows.length + (showLayerMatrixRow ? 1 : 0);

  const matchTagHtml = (m) => {
    if (m === 'same') return '<span class="compare-match-tag same">Совпадает</span>';
    if (m === 'partial') return '<span class="compare-match-tag partial">Похоже</span>';
    if (m === 'diff') return '<span class="compare-match-tag diff">Разное</span>';
    return '';
  };

  const rowsHtml = filteredRows
    .map((row) => {
      let cellA = escapeHtml(row.valA);
      let cellB = escapeHtml(row.valB);
      if (row.isVerdictRow) {
        cellA = `<span class="badge badge-${a.verdict}">${escapeHtml(getVerdictDisplayLabel(a))}</span> <span class="muted">риск ${a.riskScore}/${a.riskThreshold}</span>`;
        cellB = `<span class="badge badge-${b.verdict}">${escapeHtml(getVerdictDisplayLabel(b))}</span> <span class="muted">риск ${b.riskScore}/${b.riskThreshold}</span>`;
      } else if (row.isTimeRow) {
        cellA = escapeHtml(formatTime(a.createdAt));
        cellB = escapeHtml(formatTime(b.createdAt));
      }
      return `
        <tr class="match-${row.match}">
          <th scope="row">
            <span class="compare-param-label">${escapeHtml(row.label)}${matchTagHtml(row.match)}</span>
            <span class="compare-param-note">${escapeHtml(row.note)}</span>
          </th>
          <td>${cellA}</td>
          <td>${cellB}</td>
        </tr>
      `;
    })
    .join('');

  const layerMatrixRowHtml = showLayerMatrixRow
    ? `
          <tr class="match-${layerMatrixMatch}">
            <th scope="row">
              <span class="compare-param-label">Матрица 6 защит${matchTagHtml(layerMatrixMatch)}</span>
              <span class="compare-param-note">${layerMatrixMatch === 'same' ? 'Одинаковые статусы слоёв' : 'Слои различаются'}</span>
            </th>
            <td><div class="layer-matrix">${renderLayerMatrixHtml(a.layerResults)}</div></td>
            <td><div class="layer-matrix">${renderLayerMatrixHtml(b.layerResults)}</div></td>
          </tr>
      `
    : '';

  const emptyFilterRowHtml =
    shownCount === 0
      ? `<tr><td colspan="3" class="empty-cell">${compareFilterMode === 'same' ? 'Совпадающих параметров не найдено.' : 'Различающихся параметров не найдено.'}</td></tr>`
      : '';

  const signalsHtml = cmp.sharedSignals.length
    ? cmp.sharedSignals.map((s) => `<span class="signal-pill ${s.tone}">${escapeHtml(s.label)}</span>`).join('')
    : '<span class="muted" style="font-size:0.8rem;">Общих технических идентификаторов не найдено</span>';

  compareDialogBody.innerHTML = `
    <div class="compare-pickers">
      <div class="compare-picker">
        <label for="compare-select-a">Почта A</label>
        <select id="compare-select-a">${optionsHtml(a.id)}</select>
      </div>
      <button type="button" id="compare-swap-btn" class="btn btn-secondary btn-sm" title="Поменять местами" aria-label="Поменять местами A и B">⇄</button>
      <div class="compare-picker">
        <label for="compare-select-b">Почта B</label>
        <select id="compare-select-b">${optionsHtml(b.id)}</select>
      </div>
    </div>

    <div class="compare-summary ${cmp.matchLevel}">
      <div class="compare-summary-top">
        <strong>${escapeHtml(cmp.summary)}</strong>
        <span class="compare-score-pill">Совпадение: ${cmp.matchScore}%</span>
      </div>
      <div class="compare-signals">${signalsHtml}</div>
    </div>

    <div class="compare-filter-bar">
      <div class="compare-filter-tabs" role="group" aria-label="Фильтр параметров сравнения">
        <button type="button" class="btn btn-secondary btn-sm compare-filter-btn ${compareFilterMode === 'all' ? 'active' : ''}" data-mode="all">Все параметры</button>
        <button type="button" class="btn btn-secondary btn-sm compare-filter-btn ${compareFilterMode === 'same' ? 'active' : ''}" data-mode="same">Только совпадения</button>
        <button type="button" class="btn btn-secondary btn-sm compare-filter-btn ${compareFilterMode === 'diff' ? 'active' : ''}" data-mode="diff">Только различия</button>
      </div>
      <span class="muted" style="font-size:0.78rem;">Показано строк: ${shownCount}</span>
    </div>

    <div class="compare-table-wrap">
      <table class="compare-table">
        <thead>
          <tr>
            <th>Параметр</th>
            <th>#${a.id} · ${escapeHtml(a.rawEmail)}</th>
            <th>#${b.id} · ${escapeHtml(b.rawEmail)}</th>
          </tr>
        </thead>
        <tbody>
          ${rowsHtml}
          ${layerMatrixRowHtml}
          ${emptyFilterRowHtml}
        </tbody>
      </table>
    </div>

    <div class="compare-footer-actions">
      <button type="button" id="compare-open-a" class="btn btn-secondary btn-sm">Открыть разбор #${a.id}</button>
      <button type="button" id="compare-open-b" class="btn btn-secondary btn-sm">Открыть разбор #${b.id}</button>
    </div>
  `;

  document.getElementById('compare-select-a')?.addEventListener('change', (e) => {
    const nextA = Number(e.target.value);
    if (nextA === compareCurrentB) compareCurrentB = compareCurrentA;
    compareCurrentA = nextA;
    renderCompareDialogContent();
  });

  document.getElementById('compare-select-b')?.addEventListener('change', (e) => {
    const nextB = Number(e.target.value);
    if (nextB === compareCurrentA) compareCurrentA = compareCurrentB;
    compareCurrentB = nextB;
    renderCompareDialogContent();
  });

  document.getElementById('compare-swap-btn')?.addEventListener('click', () => {
    [compareCurrentA, compareCurrentB] = [compareCurrentB, compareCurrentA];
    renderCompareDialogContent();
  });

  for (const btn of compareDialogBody.querySelectorAll('.compare-filter-btn')) {
    btn.addEventListener('click', () => {
      compareFilterMode = btn.dataset.mode || 'all';
      renderCompareDialogContent();
    });
  }

  document.getElementById('compare-open-a')?.addEventListener('click', () => {
    compareDialog?.close();
    setTimeout(() => openAttemptDetail(a.id), 0);
  });

  document.getElementById('compare-open-b')?.addEventListener('click', () => {
    compareDialog?.close();
    setTimeout(() => openAttemptDetail(b.id), 0);
  });
}

async function openCompareDialog(idA = null, idB = null) {
  if (!compareDialog) return;
  try {
    await ensureComparePool([idA, idB, ...selectedCompareIds]);
  } catch {
    return;
  }

  if (idA) {
    compareCurrentA = idA;
    compareCurrentB = idB || null;
  } else if (selectedCompareIds.length >= 2) {
    compareCurrentA = selectedCompareIds[0];
    compareCurrentB = selectedCompareIds[1];
  } else if (selectedCompareIds.length === 1) {
    compareCurrentA = selectedCompareIds[0];
    compareCurrentB = null;
  } else {
    compareCurrentA = comparePool[0]?.id || null;
    compareCurrentB = null;
  }

  compareFilterMode = 'all';
  renderCompareDialogContent();
  if (!compareDialog.open) compareDialog.showModal();
}

openCompareBtn?.addEventListener('click', () => openCompareDialog());
compareSelectedBtn?.addEventListener('click', () => openCompareDialog());
compareClearBtn?.addEventListener('click', () => {
  selectedCompareIds = [];
  selectedCompareMeta.clear();
  for (const cb of attemptsTbody.querySelectorAll('.compare-check')) {
    cb.checked = false;
    cb.closest('tr')?.classList.remove('is-compare-selected');
  }
  syncCompareSelectionBar();
});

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
    shuffleBtn: document.getElementById('graph-shuffle-btn'),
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
      const emailQuickActions =
        node.type === 'email'
          ? `
            <div style="display:flex;gap:0.4rem;flex-wrap:wrap;margin:0.55rem 0 0.25rem;">
              <button type="button" class="btn btn-secondary btn-sm" id="graph-node-inspect-btn">Разбор</button>
              <button type="button" class="btn btn-outline btn-sm" id="graph-node-compare-btn">⇄ Сравнить</button>
            </div>
          `
          : '';
      inspectorDetails.innerHTML = `
        <p><strong>${escapeHtml(node.label)}</strong></p>
        <p class="muted">Тип: ${escapeHtml(node.type)} · Степень: ${node.degree}${node.pinned ? ' · Закреплён' : ''}</p>
        ${node.verdict ? `<p>Вердикт: <span class="badge badge-${node.verdict}">${VERDICT_LABELS[node.verdict] || node.verdict}</span></p>` : ''}
        ${node.riskScore !== null && node.riskScore !== undefined ? `<p class="muted">Макс. риск: ${node.riskScore}</p>` : ''}
        ${emailQuickActions}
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
      if (node.type === 'email') {
        const resolveAttemptForEmail = async () => {
          const lower = String(node.label || '').toLowerCase();
          let match = cachedAttempts.find(
            (a) => a.canonicalEmail?.toLowerCase() === lower || a.rawEmail?.toLowerCase() === lower
          );
          if (!match) {
            const res = await apiFetch(`/api/admin/attempts?search=${encodeURIComponent(node.label)}&limit=10`);
            match = (res?.items || []).find(
              (a) => a.canonicalEmail?.toLowerCase() === lower || a.rawEmail?.toLowerCase() === lower
            ) || res?.items?.[0];
          }
          return match || null;
        };
        document.getElementById('graph-node-inspect-btn')?.addEventListener('click', async () => {
          const found = await resolveAttemptForEmail();
          if (found?.id) openAttemptDetail(found.id);
        });
        document.getElementById('graph-node-compare-btn')?.addEventListener('click', async () => {
          const found = await resolveAttemptForEmail();
          if (found?.id) openCompareDialog(found.id, null);
        });
      }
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

document.getElementById('email-api-test-btn')?.addEventListener('click', async () => {
  const emailInput = document.getElementById('email-api-test-email');
  const msgEl = document.getElementById('email-api-test-msg');
  const btn = document.getElementById('email-api-test-btn');
  const email = emailInput?.value?.trim() || '';
  if (!email) {
    msgEl.style.color = '#fca5a5';
    msgEl.textContent = 'Введите email для проверки внешнего Email-API.';
    return;
  }
  btn.disabled = true;
  msgEl.style.color = '#cbd5e1';
  msgEl.textContent = 'Запрос к внешнему Email-API...';
  try {
    const emailApiConfig = {
      emailApiProvider: document.getElementById('set-emailApiProvider')?.value || 'none',
      emailApiKey: document.getElementById('set-emailApiKey')?.value || '',
      emailApiCustomUrl: document.getElementById('set-emailApiCustomUrl')?.value || '',
    };
    const resp = await apiFetch('/api/admin/email-api/test', {
      method: 'POST',
      body: JSON.stringify({ email, emailApiConfig }),
    });
    const hasUnsavedDraft =
      emailApiConfig.emailApiProvider !== savedEmailApiSnapshot.provider ||
      Boolean(emailApiConfig.emailApiKey.trim()) ||
      emailApiConfig.emailApiCustomUrl.trim() !== savedEmailApiSnapshot.customUrl;
    const unsavedHint = hasUnsavedDraft && resp?.ok ? ' · Не забудьте нажать «Сохранить настройки»' : '';
    if (resp?.error) {
      msgEl.style.color = '#fca5a5';
      msgEl.textContent = resp.error;
    } else if (resp?.status === 'pass') {
      msgEl.style.color = '#4ade80';
      msgEl.textContent = `✓ ${resp.detail} (${resp.durationMs} мс)${unsavedHint}`;
    } else if (resp?.status === 'warn') {
      msgEl.style.color = '#fcd34d';
      msgEl.textContent = `⚠ ${resp.detail} (${resp.durationMs} мс)${unsavedHint}`;
    } else if (resp?.status === 'fail') {
      msgEl.style.color = '#f87171';
      msgEl.textContent = `✕ ${resp.detail} (${resp.durationMs} мс)${unsavedHint}`;
    } else {
      msgEl.style.color = '#fca5a5';
      msgEl.textContent = `❓ ${resp?.detail || 'Не удалось проверить Email-API'}${resp?.durationMs ? ` (${resp.durationMs} мс)` : ''}`;
    }
  } catch {
    msgEl.style.color = '#fca5a5';
    msgEl.textContent = 'Ошибка соединения при проверке внешнего Email-API';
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
  savedEmailApiSnapshot = {
    provider: s.emailApiProvider || 'none',
    customUrl: (s.emailApiCustomUrl || '').trim(),
  };
  const emailApiHint = document.getElementById('email-api-key-hint');
  if (emailApiHint) {
    emailApiHint.textContent = s.emailApiKeyConfigured
      ? 'API-ключ сохранён (оставьте пустым, чтобы не менять)'
      : 'API-ключ пока не задан';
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
      savedEmailApiSnapshot = {
        provider: resp.settings.emailApiProvider || 'none',
        customUrl: (resp.settings.emailApiCustomUrl || '').trim(),
      };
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
          : 'API-ключ пока не задан';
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
      !compareDialog?.open &&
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
