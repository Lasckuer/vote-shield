import crypto from 'node:crypto';

const SOFTWARE_RENDERER_REGEX = /swiftshader|llvmpipe|mesa offscreen|software rasterizer|virtualbox|vmware|microsoft basic render/i;

function sha256Short(input) {
  return crypto.createHash('sha256').update(String(input)).digest('hex').slice(0, 24);
}

function cleanSignalHash(val) {
  if (typeof val !== 'string') return null;
  const trimmed = val.trim();
  return trimmed.length >= 4 ? trimmed.slice(0, 32) : null;
}

export function computeDeviceHashes(fp) {
  if (!fp || typeof fp !== 'object') {
    return { deviceHash: null, canvasHash: null, webglHash: null, audioHash: null, fontsHash: null };
  }
  const canvasHash = cleanSignalHash(fp.canvasHash);
  const webglHash = cleanSignalHash(fp.webgl?.hash);
  const audioHash = cleanSignalHash(fp.audioHash);
  const fontsHash = cleanSignalHash(fp.fontsHash);

  // Composite device hash combines stable hardware/graphics/audio/font signals (survives incognito!)
  const stableParts = [
    canvasHash || '',
    webglHash || '',
    fp.webgl?.renderer || '',
    audioHash || '',
    fontsHash || '',
    fp.hardware?.cores ?? '',
    fp.hardware?.memory ?? '',
    fp.hardware?.platform || '',
    fp.screen ? `${fp.screen.width}x${fp.screen.height}x${fp.screen.colorDepth}@${fp.screen.pixelRatio}` : '',
  ].join('|');

  const hasSignal = Boolean(canvasHash || webglHash || audioHash || fontsHash || fp.screen?.width);
  const deviceHash = hasSignal ? sha256Short(stableParts) : null;

  return { deviceHash, canvasHash, webglHash, audioHash, fontsHash };
}

export async function runFingerprintLayer({ body, req, repo }) {
  const checks = [];
  let rawScore = 0;
  const fp = body.fingerprint;
  const ua = String(req.headers?.['user-agent'] || '');

  // 1. Telemetry presence & completeness
  const hashes = computeDeviceHashes(fp);
  const hasGraphicOrAudio = Boolean(hashes.canvasHash || hashes.webglHash || hashes.audioHash || hashes.fontsHash);
  const hasValidScreen = Boolean(
    fp?.screen &&
      Number.isFinite(Number(fp.screen.width)) &&
      Number(fp.screen.width) > 0 &&
      Number.isFinite(Number(fp.screen.height)) &&
      Number(fp.screen.height) > 0
  );

  if (!fp || typeof fp !== 'object' || !hashes.deviceHash || (!hasGraphicOrAudio && !hasValidScreen)) {
    rawScore += 45;
    checks.push({
      id: 'fp_presence',
      title: 'Наличие отпечатка ПК и браузера',
      status: 'fail',
      score: 45,
      detail: 'Клиентский отпечаток отсутствует или пустой (вероятно отключение JS / curl / скрипт)',
      evidence: { received: Boolean(fp), deviceHash: hashes.deviceHash },
    });
    return {
      id: 'fingerprint',
      rawScore: Math.min(100, rawScore),
      checks,
      context: { deviceHash: null, canvasHash: null, webglHash: null, audioHash: null },
    };
  }

  if (!hasGraphicOrAudio) {
    rawScore += 25;
    checks.push({
      id: 'fp_presence',
      title: 'Полнота сигналов отпечатка (Canvas/WebGL/Audio/Fonts)',
      status: 'fail',
      score: 25,
      detail: 'Отсутствуют все аппаратные сигналы (Canvas, WebGL, Audio, Шрифты) — возможна обрезка телеметрии или антидетект',
      evidence: {
        deviceHash: hashes.deviceHash,
        canvasHash: null,
        webglRenderer: fp.webgl?.renderer || null,
        fontsCount: fp.fontsCount ?? 0,
      },
    });
  } else {
    checks.push({
      id: 'fp_presence',
      title: 'Полнота сигналов отпечатка (Canvas/WebGL/Audio/Fonts)',
      status: 'pass',
      score: 0,
      detail: `Собраны сигналы: Canvas=${hashes.canvasHash ? 'да' : 'нет'}, WebGL=${hashes.webglHash ? 'да' : 'нет'}, Audio=${hashes.audioHash ? 'да' : 'нет'}, Шрифты=${fp.fontsCount ?? 0}`,
      evidence: {
        deviceHash: hashes.deviceHash,
        canvasHash: hashes.canvasHash,
        webglRenderer: fp.webgl?.renderer || null,
        fontsCount: fp.fontsCount ?? 0,
      },
    });
  }

  // 2. Automation / WebDriver / Headless / Prototype tampering detection
  const auto = fp.automation || {};
  const autoFlags = [];
  if (auto.webdriver === true) autoFlags.push('navigator.webdriver = true');
  if (Array.isArray(auto.botGlobals) && auto.botGlobals.length > 0) {
    autoFlags.push(`Глобальные маркеры автоматизации: ${auto.botGlobals.join(', ')}`);
  }
  if (auto.zeroOuterDimensions) autoFlags.push('Нулевые внешние размеры окна (outerWidth/Height = 0)');
  if (auto.tamperedPrototypes) autoFlags.push('Подмена нативных функций Canvas/WebGL (anti-detect патч)');
  if (auto.languagesEmpty) autoFlags.push('Пустой navigator.languages');
  if (fp.webgl?.renderer && SOFTWARE_RENDERER_REGEX.test(fp.webgl.renderer)) {
    autoFlags.push(`Программный/виртуальный рендерер WebGL: ${fp.webgl.renderer}`);
  }
  if (fp.hardware?.cores === 0 || fp.hardware?.cores > 128) {
    autoFlags.push(`Аномальное число ядер CPU: ${fp.hardware.cores}`);
  }
  // OS platform vs UA mismatch
  if (fp.hardware?.platform) {
    const plat = String(fp.hardware.platform).toLowerCase();
    if (/windows/i.test(ua) && (plat.includes('linux') || plat.includes('mac'))) {
      autoFlags.push(`Конфликт ОС: UA=Windows, platform=${fp.hardware.platform}`);
    } else if (/iphone|ipad/i.test(ua) && (plat.includes('win') || plat.includes('linux'))) {
      autoFlags.push(`Конфликт ОС: UA=iOS, platform=${fp.hardware.platform}`);
    } else if (/android/i.test(ua) && (plat.includes('win') || plat.includes('mac'))) {
      autoFlags.push(`Конфликт ОС: UA=Android, platform=${fp.hardware.platform}`);
    } else if (/mac os x|macintosh/i.test(ua) && !/iphone|ipad/i.test(ua) && (plat.includes('win') || plat.includes('linux'))) {
      autoFlags.push(`Конфликт ОС: UA=macOS, platform=${fp.hardware.platform}`);
    } else if (/linux/i.test(ua) && !/android/i.test(ua) && (plat.includes('win') || plat.includes('mac'))) {
      autoFlags.push(`Конфликт ОС: UA=Linux, platform=${fp.hardware.platform}`);
    }
  }

  if (autoFlags.length > 0) {
    const severe =
      auto.webdriver === true ||
      (auto.botGlobals && auto.botGlobals.length > 0) ||
      auto.tamperedPrototypes ||
      autoFlags.length >= 2;
    const pts = severe ? 45 : 22;
    rawScore += pts;
    checks.push({
      id: 'automation_headless',
      title: 'Детект автоматизации, headless и спуфинга',
      status: severe ? 'fail' : 'warn',
      score: pts,
      detail: autoFlags.join('; '),
      evidence: { autoFlags, webglRenderer: fp.webgl?.renderer || null },
    });
  } else {
    checks.push({
      id: 'automation_headless',
      title: 'Детект автоматизации, headless и спуфинга',
      status: 'pass',
      score: 0,
      detail: 'Признаков WebDriver, headless-браузера и подмены прототипов не найдено',
      evidence: { webglRenderer: fp.webgl?.renderer || null },
    });
  }

  // 3. Exact device fingerprint reuse across previous votes (catches incognito & new email!)
  const exactMatches = await repo.findVotesByDeviceHash(hashes.deviceHash);
  if (exactMatches.length > 0) {
    const pts = 45;
    rawScore += pts;
    checks.push({
      id: 'device_reuse',
      title: 'Уникальность отпечатка ПК (повторное устройство)',
      status: 'fail',
      score: pts,
      detail: `Точный отпечаток устройства (${hashes.deviceHash.slice(0, 10)}...) уже использовался в ${exactMatches.length} голос(ах) (напр. ${exactMatches[0].raw_email})`,
      evidence: {
        deviceHash: hashes.deviceHash,
        priorCount: exactMatches.length,
        priorEmails: exactMatches.slice(0, 5).map((m) => m.raw_email),
      },
    });
  } else {
    // 4. Fuzzy hardware/Canvas/WebGL/Audio partial match (catches browser-switch or canvas noise)
    const partialMatches = await repo.findVotesByHardwareSignals(hashes);
    let bestOverlap = 0;
    let bestMatch = null;
    for (const m of partialMatches) {
      let overlap = 0;
      if (hashes.canvasHash && m.canvas_hash === hashes.canvasHash) overlap++;
      if (hashes.webglHash && m.webgl_hash === hashes.webglHash) overlap++;
      if (hashes.audioHash && m.audio_hash === hashes.audioHash) overlap++;
      if (overlap > bestOverlap) {
        bestOverlap = overlap;
        bestMatch = m;
      }
    }

    if (bestOverlap >= 2 && bestMatch) {
      const pts = 30;
      rawScore += pts;
      checks.push({
        id: 'device_reuse',
        title: 'Уникальность отпечатка ПК (частичное совпадение)',
        status: 'fail',
        score: pts,
        detail: `Совпали ${bestOverlap} из 3 аппаратных отпечатков (Canvas/WebGL/Audio) с предыдущей попыткой (${bestMatch.raw_email})`,
        evidence: { overlap: bestOverlap, matchedVoteId: bestMatch.id, matchedEmail: bestMatch.raw_email },
      });
    } else {
      checks.push({
        id: 'device_reuse',
        title: 'Уникальность отпечатка ПК',
        status: 'pass',
        score: 0,
        detail: `Новое устройство (${hashes.deviceHash ? hashes.deviceHash.slice(0, 10) : 'n/a'})`,
        evidence: { deviceHash: hashes.deviceHash },
      });
    }
  }

  return {
    id: 'fingerprint',
    rawScore: Math.min(100, rawScore),
    checks,
    context: hashes,
  };
}
