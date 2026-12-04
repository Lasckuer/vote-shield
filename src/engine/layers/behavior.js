// Layer 5: Behavioral Biometrics (mouse/pointer trajectory, keystroke dynamics, dwell time, honeypot, isTrusted).

export function runBehaviorLayer({ body }) {
  const checks = [];
  let rawScore = 0;

  const beh = body.behavior;
  const honeypot = typeof body.website === 'string' ? body.website.trim() : '';

  // 1. Honeypot hidden field trap
  if (honeypot.length > 0) {
    rawScore += 65;
    checks.push({
      id: 'honeypot_trap',
      title: 'Скрытая ловушка для ботов (Honeypot)',
      status: 'fail',
      score: 65,
      detail: `Заполнено скрытое поле-ловушка (длина ${honeypot.length} симв.) — явный признак автозаполнения ботом`,
      evidence: { filled: true, length: honeypot.length },
    });
  } else {
    checks.push({
      id: 'honeypot_trap',
      title: 'Скрытая ловушка для ботов (Honeypot)',
      status: 'pass',
      score: 0,
      detail: 'Скрытое поле не затронуто',
      evidence: { filled: false },
    });
  }

  if (!beh || typeof beh !== 'object') {
    rawScore += 45;
    checks.push({
      id: 'behavior_presence',
      title: 'Наличие поведенческой телеметрии',
      status: 'fail',
      score: 45,
      detail: 'Телеметрия поведения отсутствует (отправка скриптом мимо браузерного UI)',
      evidence: { received: false },
    });
    return {
      id: 'behavior',
      rawScore: Math.min(100, rawScore),
      checks,
      context: {},
    };
  }

  // 2. Time on page (dwellTimeMs)
  const dwellMs = Number(beh.dwellTimeMs);
  if (!Number.isFinite(dwellMs) || dwellMs < 1200) {
    const pts = 35;
    rawScore += pts;
    checks.push({
      id: 'dwell_time',
      title: 'Время на странице до отправки',
      status: 'fail',
      score: pts,
      detail: `Мгновенная отправка формы: ${Number.isFinite(dwellMs) ? Math.round(dwellMs) : 0} мс (порог человека ≥ 1200 мс)`,
      evidence: { dwellTimeMs: Number.isFinite(dwellMs) ? Math.round(dwellMs) : null },
    });
  } else if (dwellMs < 2300) {
    const pts = 12;
    rawScore += pts;
    checks.push({
      id: 'dwell_time',
      title: 'Время на странице до отправки',
      status: 'warn',
      score: pts,
      detail: `Слишком быстрая отправка: ${Math.round(dwellMs)} мс`,
      evidence: { dwellTimeMs: Math.round(dwellMs) },
    });
  } else {
    checks.push({
      id: 'dwell_time',
      title: 'Время на странице до отправки',
      status: 'pass',
      score: 0,
      detail: `Естественное время на странице: ${(dwellMs / 1000).toFixed(1)} сек`,
      evidence: { dwellTimeMs: Math.round(dwellMs) },
    });
  }

  // 3. Trusted events & physical interaction check
  const mouseMoves = Number(beh.mouseMoves || 0);
  const touchEvents = Number(beh.touchEvents || 0);
  const keystrokes = Number(beh.keystrokes || 0);
  const submitTrusted = beh.submitTrusted !== false;
  const clickTrusted = beh.clickTrusted !== false;

  if (!submitTrusted || !clickTrusted) {
    const pts = 40;
    rawScore += pts;
    checks.push({
      id: 'event_trust',
      title: 'Подлинность событий ввода (isTrusted)',
      status: 'fail',
      score: pts,
      detail: `Обнаружены синтетические JS-события (submitTrusted=${submitTrusted}, clickTrusted=${clickTrusted})`,
      evidence: { submitTrusted, clickTrusted },
    });
  } else if (mouseMoves === 0 && touchEvents === 0 && keystrokes < 3) {
    const pts = 30;
    rawScore += pts;
    checks.push({
      id: 'event_trust',
      title: 'Наличие живого взаимодействия (мышь / касания / клавиатура)',
      status: 'fail',
      score: pts,
      detail: `Нет следов взаимодействия пользователя (мышь: ${mouseMoves}, касания: ${touchEvents}, клавиши: ${keystrokes})`,
      evidence: { mouseMoves, touchEvents, keystrokes },
    });
  } else {
    checks.push({
      id: 'event_trust',
      title: 'Подлинность событий и активность пользователя',
      status: 'pass',
      score: 0,
      detail: `События подлинные (isTrusted=true; мышь: ${mouseMoves}, касания: ${touchEvents}, клавиши: ${keystrokes})`,
      evidence: { submitTrusted, clickTrusted, mouseMoves, touchEvents, keystrokes },
    });
  }

  // 4. Keystroke cadence & paste analysis
  const flightStd = typeof beh.keyFlightStdDev === 'number' && Number.isFinite(beh.keyFlightStdDev) ? beh.keyFlightStdDev : null;
  const flightMean = typeof beh.keyFlightMeanMs === 'number' && Number.isFinite(beh.keyFlightMeanMs) ? beh.keyFlightMeanMs : null;
  const pasted = Boolean(beh.pasted);

  if (keystrokes >= 6 && flightStd !== null && flightStd < 6) {
    const pts = 30;
    rawScore += pts;
    checks.push({
      id: 'keystroke_dynamics',
      title: 'Динамика набора на клавиатуре',
      status: 'fail',
      score: pts,
      detail: `Роботизированный ритм печати: СКО интервалов ${flightStd.toFixed(1)} мс (средний ${flightMean?.toFixed(0) ?? '?'} мс на ${keystrokes} клавишах)`,
      evidence: { keystrokes, keyFlightMeanMs: flightMean, keyFlightStdDev: flightStd, pasted },
    });
  } else if (pasted && keystrokes <= 1 && dwellMs < 3500) {
    const pts = 15;
    rawScore += pts;
    checks.push({
      id: 'keystroke_dynamics',
      title: 'Динамика набора на клавиатуре',
      status: 'warn',
      score: pts,
      detail: 'Email вставлен из буфера без набора и быстро отправлен',
      evidence: { keystrokes, pasted, dwellTimeMs: Math.round(dwellMs) },
    });
  } else {
    checks.push({
      id: 'keystroke_dynamics',
      title: 'Динамика набора на клавиатуре',
      status: 'pass',
      score: 0,
      detail:
        flightStd !== null
          ? `Естественная вариативность печати (СКО ${flightStd.toFixed(1)} мс, клавиш: ${keystrokes})`
          : pasted
            ? 'Использована вставка или автозаполнение браузера'
            : `Клавиш: ${keystrokes}`,
      evidence: { keystrokes, keyFlightMeanMs: flightMean, keyFlightStdDev: flightStd, pasted },
    });
  }

  // 5. Mouse / pointer trajectory biometrics
  const straightness = typeof beh.mouseStraightness === 'number' && Number.isFinite(beh.mouseStraightness) ? beh.mouseStraightness : null;
  const speedStd = typeof beh.mouseSpeedStdDev === 'number' && Number.isFinite(beh.mouseSpeedStdDev) ? beh.mouseSpeedStdDev : null;

  if (mouseMoves >= 8 && ((straightness !== null && straightness > 0.996) || (speedStd !== null && speedStd < 0.005))) {
    const pts = 25;
    rawScore += pts;
    checks.push({
      id: 'pointer_trajectory',
      title: 'Биометрия траектории указателя',
      status: 'fail',
      score: pts,
      detail: `Искусственная траектория курсора (прямолинейность ${straightness?.toFixed(4) ?? '?'}, СКО скорости ${speedStd?.toFixed(4) ?? '?'})`,
      evidence: { mouseMoves, straightness, speedStd },
    });
  } else {
    checks.push({
      id: 'pointer_trajectory',
      title: 'Биометрия траектории указателя',
      status: 'pass',
      score: 0,
      detail:
        mouseMoves >= 3
          ? `Траектория естественна (точек: ${mouseMoves}, прямолинейность: ${straightness !== null ? straightness.toFixed(3) : 'n/a'})`
          : touchEvents > 0
            ? `Сенсорный ввод (событий: ${touchEvents})`
            : 'Клавиатурная навигация / минимум движений',
      evidence: { mouseMoves, straightness, speedStd, touchEvents },
    });
  }

  return {
    id: 'behavior',
    rawScore: Math.min(100, rawScore),
    checks,
    context: { dwellTimeMs: Number.isFinite(dwellMs) ? Math.round(dwellMs) : null },
  };
}
