import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const ROOT_DIR = path.resolve(__dirname, '..');

export const LAYERS = [
  {
    id: 'network',
    title: 'Сетевой слой',
    shortTitle: 'Сеть',
    description: 'IP/подсеть, rate-limit, VPN/Proxy/Datacenter, HTTP-заголовки, PoW-челлендж',
  },
  {
    id: 'fingerprint',
    title: 'Отпечаток ПК и браузера',
    shortTitle: 'Отпечаток',
    description: 'Canvas, WebGL, Audio, шрифты, железо, признаки автоматизации и headless',
  },
  {
    id: 'storage',
    title: 'Клиентские хранилища',
    shortTitle: 'Хранилища',
    description: 'HttpOnly cookie, localStorage, sessionStorage, IndexedDB, Cache API, рассинхронизация',
  },
  {
    id: 'geo_env',
    title: 'Геолокация и окружение',
    shortTitle: 'Гео/Среда',
    description: 'Часовой пояс и смещение, локали, WebRTC IP-утечка, GeoIP-соответствие',
  },
  {
    id: 'behavior',
    title: 'Поведенческая биометрия',
    shortTitle: 'Биометрия',
    description: 'Траектория мыши, динамика клавиатуры, время на странице, honeypot, isTrusted',
  },
  {
    id: 'email_graph',
    title: 'Почта и граф связей',
    shortTitle: 'Почта и граф',
    description: 'Проверка реальности почты, 6-значный OTP-код, SPF/DMARC/MX, одноразовые домены и граф связей',
  },
];

export const LAYER_MAP = Object.fromEntries(LAYERS.map((l) => [l.id, l]));

export const DEFAULT_SETTINGS = {
  blockMode: 'silent_block', // 'silent_block' | 'hard_block'
  riskThreshold: 50,
  flagThreshold: 25,
  manualReviewEnabled: true, // send uncertain votes (gray zone / partial fail) to admin manual review queue
  powDifficulty: 3, // leading hex zeros in SHA-256
  rateLimitWindowSec: 60,
  rateLimitMaxPerIp: 3,
  rateLimitMaxPerSubnet: 6,
  strictCrossChecks: true, // fail Layer 1 & Layer 4 when another email reuses same IP or IP/device+geo/env
  autoDetectLocalExternalIp: false, // on localhost, optionally resolve public IP + GeoIP for local testing
  enableDnsMxCheck: true,
  strictEmailDns: false, // reject domains lacking MX (no A-record fallback) or lacking both SPF and DMARC
  enableEmailQualityCheck: true, // detect random/gibberish/junk/typosquat emails
  trustProxyHeaders: true,
  geoApiProvider: 'none', // 'none' | 'ip-api' | 'ipinfo'
  geoApiKey: '',
  emailApiProvider: 'none', // 'none' | 'abstract' | 'kickbox' | 'zerobounce' | 'custom'
  emailApiKey: '',
  emailApiCustomUrl: '',
  requireEmailOtp: false, // require 6-digit verification code sent to email
  smtpMode: 'smtp', // 'smtp' | 'dev_log'
  smtpHost: '',
  smtpPort: 587,
  smtpSecure: false,
  smtpUser: '',
  smtpPass: '',
  smtpFrom: '',
  layers: {
    network: { enabled: true, weight: 1.0 },
    fingerprint: { enabled: true, weight: 1.0 },
    storage: { enabled: true, weight: 1.0 },
    geo_env: { enabled: true, weight: 1.0 },
    behavior: { enabled: true, weight: 1.0 },
    email_graph: { enabled: true, weight: 1.0 },
  },
};

export function getEnvConfig(overrides = {}) {
  return {
    port: Number(overrides.port ?? process.env.PORT ?? 3456),
    host: overrides.host ?? process.env.HOST ?? '127.0.0.1',
    dbPath: overrides.dbPath ?? process.env.DB_PATH ?? path.join(ROOT_DIR, 'data', 'voteshield.db'),
    supabaseUrl: String(
      overrides.supabaseUrl ??
        process.env.SUPABASE_URL ??
        process.env.NEXT_PUBLIC_SUPABASE_URL ??
        ''
    ).trim(),
    supabaseKey: String(
      overrides.supabaseKey ??
        process.env.SUPABASE_SERVICE_ROLE_KEY ??
        process.env.SUPABASE_SECRET_KEY ??
        ''
    ).trim(),
    adminPassword: overrides.adminPassword ?? process.env.ADMIN_PASSWORD ?? 'admin123',
    secretKey:
      overrides.secretKey ??
      process.env.SECRET_KEY ??
      crypto.createHash('sha256').update('vote-shield-local-secret-v1').digest('hex'),
    autoAdminToken: overrides.autoAdminToken ?? process.env.VOTESHIELD_DESKTOP_TOKEN ?? '',
    smtpDefaults: {
      smtpHost: String(overrides.smtpHost ?? process.env.SMTP_HOST ?? '').trim(),
      smtpPort: Number(overrides.smtpPort ?? process.env.SMTP_PORT ?? 587) || 587,
      smtpSecure: String(overrides.smtpSecure ?? process.env.SMTP_SECURE ?? 'false').toLowerCase() === 'true',
      smtpUser: String(overrides.smtpUser ?? process.env.SMTP_USER ?? '').trim(),
      smtpPass: String(overrides.smtpPass ?? process.env.SMTP_PASS ?? ''),
      smtpFrom: String(overrides.smtpFrom ?? process.env.SMTP_FROM ?? '').trim(),
    },
  };
}
