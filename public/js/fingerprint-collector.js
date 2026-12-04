// Layer 2 collector: Canvas 2D, WebGL, AudioContext, Font metrics, Hardware, Automation/Spoofing signals.

async function sha256Hex(str) {
  const data = new TextEncoder().encode(String(str));
  if (globalThis.crypto?.subtle) {
    const hashBuf = await crypto.subtle.digest('SHA-256', data);
    return Array.from(new Uint8Array(hashBuf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  // Lightweight deterministic fallback hash if subtle crypto is unavailable
  let h1 = 0xdeadbeef ^ data.length;
  let h2 = 0x41c6ce57 ^ data.length;
  for (let i = 0; i < data.length; i++) {
    const ch = data[i];
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return ((h2 >>> 0).toString(16).padStart(8, '0') + (h1 >>> 0).toString(16).padStart(8, '0')).repeat(2);
}

async function getCanvasFingerprint() {
  try {
    const canvas = document.createElement('canvas');
    canvas.width = 280;
    canvas.height = 60;
    const ctx = canvas.getContext('2d');
    if (!ctx) return null;

    ctx.textBaseline = 'alphabetic';
    ctx.fillStyle = '#f60';
    ctx.fillRect(100, 1, 62, 20);
    ctx.fillStyle = '#069';
    ctx.font = '14px "Arial", sans-serif';
    ctx.fillText('VoteShield-FP-2026!@#', 4, 18);
    ctx.fillStyle = 'rgba(102, 204, 0, 0.7)';
    ctx.font = '16px "Times New Roman", serif';
    ctx.fillText('Кириллица & Emoji 🛡', 6, 42);
    ctx.beginPath();
    ctx.arc(230, 30, 18, 0, Math.PI * 2);
    ctx.strokeStyle = '#6366f1';
    ctx.stroke();

    const dataUrl = canvas.toDataURL();
    return (await sha256Hex(dataUrl)).slice(0, 24);
  } catch {
    return null;
  }
}

async function getWebGLFingerprint() {
  try {
    const canvas = document.createElement('canvas');
    const gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
    if (!gl) return { supported: false, vendor: null, renderer: null, hash: null };

    const debugInfo = gl.getExtension('WEBGL_debug_renderer_info');
    const vendor = debugInfo ? gl.getParameter(debugInfo.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR);
    const renderer = debugInfo ? gl.getParameter(debugInfo.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER);
    const extensions = (gl.getSupportedExtensions() || []).sort().join(',');
    const maxTex = gl.getParameter(gl.MAX_TEXTURE_SIZE);
    const maxViewport = gl.getParameter(gl.MAX_VIEWPORT_DIMS);
    const raw = `${vendor}|${renderer}|${maxTex}|${maxViewport?.[0]}x${maxViewport?.[1]}|${extensions}`;
    const hash = (await sha256Hex(raw)).slice(0, 24);

    return {
      supported: true,
      vendor: String(vendor || ''),
      renderer: String(renderer || ''),
      extensionsCount: (gl.getSupportedExtensions() || []).length,
      hash,
    };
  } catch {
    return { supported: false, vendor: null, renderer: null, hash: null };
  }
}

async function getAudioFingerprint() {
  try {
    const AudioCtx = window.OfflineAudioContext || window.webkitOfflineAudioContext;
    if (!AudioCtx) return null;
    const ctx = new AudioCtx(1, 4410, 44100);
    const osc = ctx.createOscillator();
    osc.type = 'triangle';
    osc.frequency.setValueAtTime(10000, ctx.currentTime);

    const comp = ctx.createDynamicsCompressor();
    comp.threshold.setValueAtTime(-50, ctx.currentTime);
    comp.knee.setValueAtTime(40, ctx.currentTime);
    comp.ratio.setValueAtTime(12, ctx.currentTime);
    comp.attack.setValueAtTime(0, ctx.currentTime);
    comp.release.setValueAtTime(0.25, ctx.currentTime);

    osc.connect(comp);
    comp.connect(ctx.destination);
    osc.start(0);

    const buffer = await Promise.race([
      ctx.startRendering(),
      new Promise((_, reject) => setTimeout(() => reject(new Error('audio_timeout')), 600)),
    ]);
    const channel = buffer.getChannelData(0);
    let sum = 0;
    for (let i = 1000; i < Math.min(channel.length, 3000); i++) {
      sum += Math.abs(channel[i]);
    }
    if (!Number.isFinite(sum) || sum === 0) return null;
    return (await sha256Hex(sum.toFixed(10))).slice(0, 24);
  } catch {
    return null;
  }
}

async function getFontsFingerprint() {
  const candidates = [
    'Arial', 'Verdana', 'Tahoma', 'Trebuchet MS', 'Times New Roman', 'Georgia',
    'Courier New', 'Segoe UI', 'Calibri', 'Cambria', 'Consolas', 'Impact',
    'Comic Sans MS', 'Helvetica Neue', 'San Francisco', 'Menlo', 'Monaco',
    'Ubuntu', 'Roboto', 'DejaVu Sans', 'Liberation Sans', 'Noto Sans', 'Fira Code',
  ];
  try {
    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('2d');
    if (!ctx) return { count: 0, hash: null };
    const sample = 'mmmmmmmmmmlliWW0123456789';
    ctx.font = '72px monospace';
    const baseMono = ctx.measureText(sample).width;
    ctx.font = '72px sans-serif';
    const baseSans = ctx.measureText(sample).width;

    const detected = [];
    for (const font of candidates) {
      ctx.font = `72px "${font}", monospace`;
      const wMono = ctx.measureText(sample).width;
      ctx.font = `72px "${font}", sans-serif`;
      const wSans = ctx.measureText(sample).width;
      if (Math.abs(wMono - baseMono) > 0.5 || Math.abs(wSans - baseSans) > 0.5) {
        detected.push(font);
      }
    }
    return {
      count: detected.length,
      hash: detected.length > 0 ? (await sha256Hex(detected.join(','))).slice(0, 24) : null,
    };
  } catch {
    return { count: 0, hash: null };
  }
}

function detectAutomationSignals() {
  const botGlobals = [];
  const suspects = [
    '__playwright',
    '__pw_manual',
    '__puppeteer_evaluation_script__',
    '_phantom',
    'callPhantom',
    '__nightmare',
    'domAutomation',
    'domAutomationController',
    '_Selenium_IDE_Recorder',
  ];
  for (const key of suspects) {
    if (key in window) botGlobals.push(key);
  }
  for (const key of Object.keys(window)) {
    if (/^cdc_[a-z0-9]+/i.test(key)) {
      botGlobals.push(key);
      break;
    }
  }

  let tamperedPrototypes = false;
  try {
    const fnStr = Function.prototype.toString.call(HTMLCanvasElement.prototype.toDataURL);
    if (!fnStr.includes('[native code]')) tamperedPrototypes = true;
    if (typeof WebGLRenderingContext !== 'undefined' && WebGLRenderingContext.prototype?.getParameter) {
      const glStr = Function.prototype.toString.call(WebGLRenderingContext.prototype.getParameter);
      if (!glStr.includes('[native code]')) tamperedPrototypes = true;
    }
  } catch {
    tamperedPrototypes = true;
  }

  return {
    webdriver: navigator.webdriver === true,
    botGlobals,
    zeroOuterDimensions: window.outerWidth === 0 && window.outerHeight === 0,
    languagesEmpty: !Array.isArray(navigator.languages) || navigator.languages.length === 0,
    tamperedPrototypes,
  };
}

export async function collectFingerprint() {
  const [canvasHash, webgl, audioHash, fonts] = await Promise.all([
    getCanvasFingerprint(),
    getWebGLFingerprint(),
    getAudioFingerprint(),
    getFontsFingerprint(),
  ]);

  return {
    canvasHash,
    webgl,
    audioHash,
    fontsCount: fonts.count,
    fontsHash: fonts.hash,
    hardware: {
      cores: navigator.hardwareConcurrency ?? null,
      memory: navigator.deviceMemory ?? null,
      platform: navigator.platform || navigator.userAgentData?.platform || '',
      maxTouchPoints: navigator.maxTouchPoints ?? 0,
    },
    screen: {
      width: screen.width,
      height: screen.height,
      availWidth: screen.availWidth,
      availHeight: screen.availHeight,
      colorDepth: screen.colorDepth,
      pixelRatio: window.devicePixelRatio || 1,
    },
    automation: detectAutomationSignals(),
  };
}
