// Layer 5 collector: Passive behavioral biometrics (pointer trajectory, keystroke dynamics, dwell, paste, isTrusted).

function mean(arr) {
  if (!arr.length) return null;
  return arr.reduce((a, b) => a + b, 0) / arr.length;
}

function stdDev(arr) {
  if (arr.length < 2) return null;
  const m = mean(arr);
  const variance = arr.reduce((sum, v) => sum + (v - m) ** 2, 0) / arr.length;
  return Math.sqrt(variance);
}

export function createBehaviorTracker({ formEl, emailInputEl, otpInputEl = null, submitBtnEl }) {
  const startTime = performance.now();
  let firstInteractionTime = null;

  const pointerPoints = [];
  let mouseMoves = 0;
  let touchEvents = 0;

  let keystrokes = 0;
  let pasted = false;
  let focusCount = 0;
  let clickTrusted = true;
  let submitTrusted = false;
  let hadUntrustedSubmit = false;

  const keyDownTimes = new Map();
  const keyDwellTimes = [];
  const keyFlightTimes = [];
  let lastKeyDownTs = null;

  const markInteraction = () => {
    if (firstInteractionTime === null) {
      firstInteractionTime = performance.now();
    }
  };

  const onPointerMove = (e) => {
    markInteraction();
    if (e.pointerType === 'touch') {
      touchEvents++;
      return;
    }
    mouseMoves++;
    const now = performance.now();
    const last = pointerPoints[pointerPoints.length - 1];
    if (!last || now - last.t >= 16 || Math.hypot(e.clientX - last.x, e.clientY - last.y) >= 8) {
      if (pointerPoints.length >= 200) {
        // Keep a representative trajectory across the entire session instead of truncating early on 1000Hz mice
        pointerPoints.shift();
      }
      pointerPoints.push({ x: e.clientX, y: e.clientY, t: now });
    }
  };

  const onTouchStart = () => {
    markInteraction();
    touchEvents++;
  };

  const onKeyDown = (e) => {
    markInteraction();
    if (e.repeat) return;
    if (e.key === 'Shift' || e.key === 'Control' || e.key === 'Alt' || e.key === 'Meta') return;
    const now = performance.now();
    keystrokes++;
    if (lastKeyDownTs !== null) {
      const flight = now - lastKeyDownTs;
      if (flight >= 0 && flight < 4000) keyFlightTimes.push(flight);
    }
    lastKeyDownTs = now;
    keyDownTimes.set(e.code || e.key, now);
  };

  const onKeyUp = (e) => {
    const downTs = keyDownTimes.get(e.code || e.key);
    if (downTs !== undefined) {
      const dwell = performance.now() - downTs;
      if (dwell >= 0 && dwell < 2000) keyDwellTimes.push(dwell);
      keyDownTimes.delete(e.code || e.key);
    }
  };

  const onPaste = () => {
    markInteraction();
    pasted = true;
  };

  const onFocus = () => {
    markInteraction();
    focusCount++;
  };

  const onBtnClick = (e) => {
    markInteraction();
    if (e.isTrusted === false) clickTrusted = false;
  };

  window.addEventListener('pointermove', onPointerMove, { passive: true });
  window.addEventListener('touchstart', onTouchStart, { passive: true });
  emailInputEl.addEventListener('keydown', onKeyDown);
  emailInputEl.addEventListener('keyup', onKeyUp);
  emailInputEl.addEventListener('paste', onPaste);
  emailInputEl.addEventListener('focus', onFocus);
  if (otpInputEl) {
    otpInputEl.addEventListener('keydown', onKeyDown);
    otpInputEl.addEventListener('keyup', onKeyUp);
    otpInputEl.addEventListener('paste', onPaste);
    otpInputEl.addEventListener('focus', onFocus);
  }
  submitBtnEl.addEventListener('click', onBtnClick);

  return {
    recordSubmitEvent(e) {
      if (e && e.isTrusted === false) {
        hadUntrustedSubmit = true;
        submitTrusted = false;
      } else if (e && e.isTrusted === true && !hadUntrustedSubmit) {
        submitTrusted = true;
      }
    },

    snapshot() {
      const now = performance.now();
      const dwellTimeMs = Math.round(now - startTime);
      const interactionTimeMs = firstInteractionTime !== null ? Math.round(now - firstInteractionTime) : 0;

      // Compute pointer trajectory straightness and speed stdDev
      let mousePathLength = 0;
      const speeds = [];
      for (let i = 1; i < pointerPoints.length; i++) {
        const a = pointerPoints[i - 1];
        const b = pointerPoints[i];
        const dist = Math.hypot(b.x - a.x, b.y - a.y);
        const dt = Math.max(1, b.t - a.t);
        mousePathLength += dist;
        if (dist > 0) speeds.push(dist / dt);
      }

      let mouseStraightness = null;
      if (pointerPoints.length >= 2 && mousePathLength > 20) {
        const first = pointerPoints[0];
        const last = pointerPoints[pointerPoints.length - 1];
        const euclidean = Math.hypot(last.x - first.x, last.y - first.y);
        mouseStraightness = Math.min(1, Math.round((euclidean / mousePathLength) * 10000) / 10000);
      }

      const flightMean = mean(keyFlightTimes);
      const flightStd = stdDev(keyFlightTimes);
      const dwellMean = mean(keyDwellTimes);
      const speedStd = stdDev(speeds);

      return {
        dwellTimeMs,
        interactionTimeMs,
        mouseMoves,
        mousePathLength: Math.round(mousePathLength),
        mouseStraightness,
        mouseSpeedStdDev: speedStd !== null ? Math.round(speedStd * 10000) / 10000 : null,
        touchEvents,
        keystrokes,
        keyDwellMeanMs: dwellMean !== null ? Math.round(dwellMean * 10) / 10 : null,
        keyFlightMeanMs: flightMean !== null ? Math.round(flightMean * 10) / 10 : null,
        keyFlightStdDev: flightStd !== null ? Math.round(flightStd * 10) / 10 : null,
        pasted,
        focusCount,
        clickTrusted,
        submitTrusted,
      };
    },
  };
}
