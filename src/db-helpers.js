import { DEFAULT_SETTINGS } from './config.js';

export function mergeSettings(stored) {
  const merged = {
    ...DEFAULT_SETTINGS,
    ...stored,
    layers: { ...DEFAULT_SETTINGS.layers },
  };
  if (stored && stored.layers) {
    for (const [layerId, defaults] of Object.entries(DEFAULT_SETTINGS.layers)) {
      merged.layers[layerId] = {
        ...defaults,
        ...(stored.layers[layerId] || {}),
      };
    }
  }
  return merged;
}

export function hydrateVoteRow(row) {
  let layerResults = [];
  let telemetry = {};
  try {
    layerResults = JSON.parse(row.layer_results_json);
  } catch {
    layerResults = [];
  }
  try {
    telemetry = JSON.parse(row.telemetry_json);
  } catch {
    telemetry = {};
  }
  const fallbackReview = telemetry && typeof telemetry === 'object' ? telemetry._manualReview || null : null;
  const useFallbackReview = row.review_status == null && row.original_verdict == null && Boolean(fallbackReview);
  const reviewStatus = useFallbackReview ? (fallbackReview.reviewStatus ?? null) : (row.review_status ?? null);
  const reviewedAt = useFallbackReview ? (fallbackReview.reviewedAt ?? null) : (row.reviewed_at ?? null);
  const reviewNote = useFallbackReview ? (fallbackReview.reviewNote ?? null) : (row.review_note ?? null);
  const originalVerdict = useFallbackReview ? (fallbackReview.originalVerdict ?? null) : (row.original_verdict ?? null);

  return {
    id: Number(row.id),
    createdAt: row.created_at,
    createdAtMs: Number(row.created_at_ms),
    rawEmail: row.raw_email,
    canonicalEmail: row.canonical_email,
    emailDomain: row.email_domain,
    emailPrefixPattern: row.email_prefix_pattern,
    ip: row.ip,
    subnet: row.subnet,
    deviceHash: row.device_hash,
    canvasHash: row.canvas_hash,
    webglHash: row.webgl_hash,
    audioHash: row.audio_hash,
    storageToken: row.storage_token,
    cookieToken: row.cookie_token,
    verdict: row.verdict,
    originalVerdict,
    reviewStatus,
    reviewedAt,
    reviewNote,
    userVisibleResult: row.user_visible_result,
    riskScore: Number(row.risk_score),
    riskThreshold: Number(row.risk_threshold),
    primaryBlockingLayer: row.primary_blocking_layer,
    blockingReason: row.blocking_reason,
    passedLayers: Number(row.passed_layers),
    failedLayers: Number(row.failed_layers),
    layerResults,
    telemetry,
  };
}

export function summarizeVoteStats(rows) {
  const summary = {
    totalAttempts: rows.length,
    accepted: 0,
    flagged: 0,
    manualReview: 0,
    manuallyApproved: 0,
    manualRejected: 0,
    silentBlocked: 0,
    hardBlocked: 0,
    totalBlocked: 0,
    avgRiskScore: 0,
    blockingLayerCounts: {},
    layerFailCounts: {},
    layerPassCounts: {},
    topFailedChecks: {},
  };

  let riskSum = 0;
  for (const r of rows) {
    riskSum += Number(r.risk_score || 0);
    let effectiveReviewStatus = r.review_status || null;
    if (!effectiveReviewStatus && r.telemetry_json) {
      try {
        const t = JSON.parse(r.telemetry_json);
        effectiveReviewStatus = t?._manualReview?.reviewStatus || null;
      } catch {
        // ignore
      }
    }
    if (effectiveReviewStatus === 'approved') summary.manuallyApproved++;

    if (r.verdict === 'accepted') summary.accepted++;
    else if (r.verdict === 'flagged') summary.flagged++;
    else if (r.verdict === 'manual_review') summary.manualReview++;
    else if (r.verdict === 'manual_rejected') {
      summary.manualRejected++;
      summary.totalBlocked++;
    } else if (r.verdict === 'silent_blocked') {
      summary.silentBlocked++;
      summary.totalBlocked++;
    } else if (r.verdict === 'hard_blocked') {
      summary.hardBlocked++;
      summary.totalBlocked++;
    }

    if (r.primary_blocking_layer) {
      summary.blockingLayerCounts[r.primary_blocking_layer] =
        (summary.blockingLayerCounts[r.primary_blocking_layer] || 0) + 1;
    }

    try {
      const layers = JSON.parse(r.layer_results_json);
      for (const lr of layers) {
        if (lr.status === 'failed') {
          summary.layerFailCounts[lr.id] = (summary.layerFailCounts[lr.id] || 0) + 1;
        } else if (lr.status === 'passed') {
          summary.layerPassCounts[lr.id] = (summary.layerPassCounts[lr.id] || 0) + 1;
        }
        for (const chk of lr.checks || []) {
          if (chk.status === 'fail' || chk.status === 'warn') {
            const key = `${lr.id}:${chk.id}`;
            if (!summary.topFailedChecks[key]) {
              summary.topFailedChecks[key] = {
                layerId: lr.id,
                checkId: chk.id,
                title: chk.title,
                count: 0,
                failCount: 0,
                warnCount: 0,
              };
            }
            summary.topFailedChecks[key].count++;
            if (chk.status === 'fail') summary.topFailedChecks[key].failCount++;
            else summary.topFailedChecks[key].warnCount++;
          }
        }
      }
    } catch {
      // ignore malformed historical row
    }
  }

  summary.avgRiskScore = rows.length ? Math.round((riskSum / rows.length) * 10) / 10 : 0;
  summary.topFailedChecksList = Object.values(summary.topFailedChecks)
    .sort((a, b) => b.failCount - a.failCount || b.count - a.count)
    .slice(0, 12);
  delete summary.topFailedChecks;
  return summary;
}
