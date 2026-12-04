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
    description: 'Нормализация алиасов, одноразовые домены, MX/DNS, паттерны и кластеры связей',
  },
];

export const LAYER_MAP = Object.fromEntries(LAYERS.map((l) => [l.id, l]));

export const DEFAULT_SETTINGS = {
  blockMode: 'silent_block', // 'silent_block' | 'hard_block'
  riskThreshold: 50,
  flagThreshold: 25,
  powDifficulty: 3, // leading hex zeros in SHA-256
  rateLimitWindowSec: 60,
  rateLimitMaxPerIp: 3,
  rateLimitMaxPerSubnet: 6,
  enableDnsMxCheck: true,
  trustProxyHeaders: true,
  geoApiProvider: 'none', // 'none' | 'ip-api' | 'ipinfo'
  geoApiKey: '',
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
  };
}
