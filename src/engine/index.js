import { LAYER_MAP, LAYERS } from '../config.js';
import { runNetworkLayer } from './layers/network.js';
import { runFingerprintLayer } from './layers/fingerprint.js';
import { runStorageLayer } from './layers/storage.js';
import { runGeoEnvLayer } from './layers/geoEnv.js';
import { runBehaviorLayer } from './layers/behavior.js';
import { normalizeEmail, runEmailGraphLayer } from './layers/emailGraph.js';
import { recordGraphForVote } from './graph.js';

function finalizeLayerResult(result, layerSettings) {
  const meta = LAYER_MAP[result.id];
  const enabled = layerSettings?.enabled !== false;
  const weight = Number.isFinite(Number(layerSettings?.weight)) ? Math.max(0, Number(layerSettings.weight)) : 1.0;

  if (!enabled) {
    return {
      id: result.id,
      title: meta.title,
      shortTitle: meta.shortTitle,
      enabled: false,
      weight,
      rawScore: 0,
      weightedScore: 0,
      status: 'disabled',
      failedChecks: 0,
      warnChecks: 0,
      passedChecks: 0,
      unverifiedChecks: 0,
      checks: result.checks.map((c) => ({ ...c, status: 'skipped', score: 0 })),
    };
  }

  const failedChecks = result.checks.filter((c) => c.status === 'fail').length;
  const warnChecks = result.checks.filter((c) => c.status === 'warn').length;
  const passedChecks = result.checks.filter((c) => c.status === 'pass').length;
  const unverifiedChecks = result.checks.filter((c) => c.status === 'unverified').length;
  const weightedScore = Math.round(result.rawScore * weight * 10) / 10;

  let status = 'passed';
  if (failedChecks > 0 || weightedScore >= 25) status = 'failed';
  else if (warnChecks > 0 || weightedScore > 0) status = 'warn';
  else if (passedChecks === 0 && unverifiedChecks > 0) status = 'unverified';

  return {
    id: result.id,
    title: meta.title,
    shortTitle: meta.shortTitle,
    enabled: true,
    weight,
    rawScore: result.rawScore,
    weightedScore,
    status,
    failedChecks,
    warnChecks,
    passedChecks,
    unverifiedChecks,
    checks: result.checks,
  };
}

export async function evaluateVoteAttempt({
  req,
  body,
  repo,
  settings,
  secretKey,
  dnsResolver,
  fetchFn = globalThis.fetch,
  issuedCookieId = null,
  emailOtpResult = null,
}) {
  const layerCfg = settings.layers || {};
  const parsedEmail = normalizeEmail(body.email);

  // Execute independent layers in parallel (preserving inter-layer context for geoEnv & emailGraph)
  const [networkRaw, fingerprintRaw, storageRaw] = await Promise.all([
    runNetworkLayer({ req, body, repo, settings, secretKey, parsedEmail, fetchFn }),
    runFingerprintLayer({ body, req, repo }),
    runStorageLayer({ req, body, repo, secretKey, issuedCookieId }),
  ]);
  const [geoEnvRaw, emailGraphRaw] = await Promise.all([
    runGeoEnvLayer({
      req,
      body,
      networkContext: networkRaw.context,
      fingerprintContext: fingerprintRaw.context,
      parsedEmail,
      repo,
      settings,
    }),
    runEmailGraphLayer({
      body,
      repo,
      settings,
      networkContext: networkRaw.context,
      fingerprintContext: fingerprintRaw.context,
      storageContext: storageRaw.context,
      dnsResolver,
      fetchFn,
      emailOtpResult,
    }),
  ]);
  const behaviorRaw = runBehaviorLayer({ body });

  const rawLayers = [networkRaw, fingerprintRaw, storageRaw, geoEnvRaw, behaviorRaw, emailGraphRaw];
  const layerResults = rawLayers.map((r) => finalizeLayerResult(r, layerCfg[r.id]));

  // Total risk score capped at 100
  const totalRawScore = layerResults.reduce((sum, lr) => sum + lr.weightedScore, 0);
  const riskScore = Math.min(100, Math.round(totalRawScore * 10) / 10);
  const riskThreshold = Number(settings.riskThreshold ?? 50);
  const flagThreshold = Number(settings.flagThreshold ?? 25);
  const manualReviewEnabled = settings.manualReviewEnabled !== false;

  const passedLayers = layerResults.filter((l) => l.status === 'passed').length;
  const failedLayers = layerResults.filter((l) => l.status === 'failed').length;

  // Determine verdict & primary blocking layer ("на какой защите не удалось накрутить голос")
  const blocked = riskScore >= riskThreshold;
  const uncertain = !blocked && (riskScore >= flagThreshold || failedLayers > 0);
  let verdict = 'accepted';
  let userVisibleResult = 'accepted';
  let reviewStatus = null;

  if (blocked) {
    if (settings.blockMode === 'hard_block') {
      verdict = 'hard_blocked';
      userVisibleResult = 'rejected';
    } else {
      verdict = 'silent_blocked';
      userVisibleResult = 'accepted'; // Silent block: user still sees "Ваш голос принят"
    }
  } else if (uncertain) {
    if (manualReviewEnabled) {
      verdict = 'manual_review';
      reviewStatus = 'pending';
      userVisibleResult = settings.blockMode === 'hard_block' ? 'pending_review' : 'accepted';
    } else {
      verdict = 'flagged';
      userVisibleResult = 'accepted';
    }
  }

  // Pick the highest-scoring failed/warn layer as primary blocking / review trigger layer
  const rankedLayers = [...layerResults]
    .filter((l) => l.enabled && (l.weightedScore > 0 || l.failedChecks > 0))
    .sort((a, b) => b.weightedScore - a.weightedScore || b.failedChecks - a.failedChecks);

  const primaryLayer = blocked || verdict === 'manual_review' || verdict === 'flagged' ? rankedLayers[0] || null : null;
  const primaryBlockingLayer = blocked && primaryLayer ? primaryLayer.id : null;

  let blockingReason = null;
  if (primaryLayer) {
    const sortedIssues = [...primaryLayer.checks]
      .filter((c) => c.status === 'fail' || c.status === 'warn')
      .sort((a, b) => (b.status === 'fail' ? 1 : 0) - (a.status === 'fail' ? 1 : 0) || b.score - a.score);
    const topFailedCheck = sortedIssues[0] || null;
    blockingReason = topFailedCheck
      ? `[${primaryLayer.title}] ${topFailedCheck.title}: ${topFailedCheck.detail}`
      : `[${primaryLayer.title}] Риск-скор ${primaryLayer.weightedScore}`;
  }

  const nowMs = Date.now();
  const finalParsedEmail = emailGraphRaw.context.parsed;

  const voteRecord = {
    createdAt: new Date(nowMs).toISOString(),
    createdAtMs: nowMs,
    rawEmail: finalParsedEmail.rawEmail || String(body.email || ''),
    canonicalEmail: finalParsedEmail.canonicalEmail || String(body.email || '').toLowerCase(),
    emailDomain: finalParsedEmail.domain || '',
    emailPrefixPattern: finalParsedEmail.prefixPattern || null,
    ip: networkRaw.context.ip,
    subnet: networkRaw.context.subnet,
    deviceHash: fingerprintRaw.context.deviceHash,
    canvasHash: fingerprintRaw.context.canvasHash,
    webglHash: fingerprintRaw.context.webglHash,
    audioHash: fingerprintRaw.context.audioHash,
    storageToken: storageRaw.context.storageToken,
    cookieToken: storageRaw.context.cookieToken,
    verdict,
    originalVerdict: verdict,
    reviewStatus,
    reviewedAt: null,
    reviewNote: null,
    userVisibleResult,
    riskScore,
    riskThreshold,
    primaryBlockingLayer,
    blockingReason,
    passedLayers,
    failedLayers,
    layerResults,
    telemetry: {
      userAgent: String(req.headers?.['user-agent'] || '').slice(0, 240),
      acceptLanguage: String(req.headers?.['accept-language'] || '').slice(0, 100),
      fingerprintSummary: body.fingerprint
        ? {
            screen: body.fingerprint.screen || null,
            hardware: body.fingerprint.hardware || null,
            webgl: body.fingerprint.webgl ? { vendor: body.fingerprint.webgl.vendor, renderer: body.fingerprint.webgl.renderer } : null,
            fontsCount: body.fingerprint.fontsCount ?? null,
          }
        : null,
      geoEnv: body.geoEnv || null,
      behavior: body.behavior || null,
      storage: body.storage
        ? {
            hasLocal: Boolean(body.storage.localStorageId),
            hasSession: Boolean(body.storage.sessionStorageId),
            hasIndexedDb: Boolean(body.storage.indexedDbId),
            hasCache: Boolean(body.storage.cacheId),
            incognitoSuspected: Boolean(body.storage.incognitoSuspected),
            restoredFromBackup: body.storage.restoredFromBackup || null,
          }
        : null,
    },
  };

  const voteId = await repo.insertVote(voteRecord);

  // Record relation graph nodes & edges for valid emails
  if (parsedEmail.valid && emailGraphRaw.context.entities.length > 0) {
    await recordGraphForVote(repo, voteId, emailGraphRaw.context.entities, nowMs);
  }

  return {
    id: voteId,
    ...voteRecord,
    totalLayers: LAYERS.length,
  };
}
