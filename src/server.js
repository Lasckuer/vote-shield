import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import cookieParser from 'cookie-parser';
import { getEnvConfig, ROOT_DIR } from './config.js';
import { initDatabase } from './db.js';
import { createVoteRouter } from './routes/vote.js';
import { createAdminRouter } from './routes/admin.js';

const SERVER_DIR = path.dirname(fileURLToPath(import.meta.url));
const VOTE_INDEX_CANDIDATES = [
  path.join(process.cwd(), 'public', 'index.html'),
  path.join(SERVER_DIR, '..', 'public', 'index.html'),
  path.join(SERVER_DIR, 'public', 'index.html'),
];
const ADMIN_INDEX_CANDIDATES = [
  path.join(process.cwd(), 'public', 'admin', 'index.html'),
  path.join(SERVER_DIR, '..', 'public', 'admin', 'index.html'),
  path.join(SERVER_DIR, 'public', 'admin', 'index.html'),
];

export function createApp(overrides = {}) {
  const cfg = getEnvConfig(overrides);
  const hasSupabase = Boolean(cfg.supabaseUrl && cfg.supabaseKey);
  const isVercelWithoutSupabase = Boolean(process.env.VERCEL) && !overrides.repo && !hasSupabase;

  const repo =
    overrides.repo ||
    (isVercelWithoutSupabase
      ? null
      : initDatabase(
          hasSupabase
            ? { supabaseUrl: cfg.supabaseUrl, supabaseKey: cfg.supabaseKey }
            : { dbPath: cfg.dbPath }
        ));

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.setHeader('Referrer-Policy', 'same-origin');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
    );
    next();
  });

  app.use(express.json({ limit: '256kb' }));
  app.use(cookieParser());

  app.get('/api/health', async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    if (!repo) {
      return res.status(503).json({
        ok: false,
        storage: 'unconfigured',
        error: 'Supabase не настроен: задайте SUPABASE_URL и SUPABASE_SERVICE_ROLE_KEY в переменных окружения.',
      });
    }
    if (req.query.check === 'db') {
      try {
        await repo.getSettings();
        return res.json({ ok: true, storage: repo.backend || 'custom', dbReachable: true });
      } catch (err) {
        console.error('[VoteShield] Health DB check failed:', err);
        return res.status(503).json({
          ok: false,
          storage: repo.backend || 'custom',
          dbReachable: false,
          error: err?.message || 'Ошибка подключения к базе данных',
        });
      }
    }
    return res.json({ ok: true, storage: repo.backend || 'custom' });
  });

  if (!repo) {
    app.use('/api', (req, res) => {
      res.status(503).json({
        ok: false,
        error: 'Supabase не настроен: задайте SUPABASE_URL и SUPABASE_SERVICE_ROLE_KEY в переменных окружения Vercel.',
      });
    });
  } else {
    app.use(
      '/api',
      createVoteRouter({
        repo,
        secretKey: cfg.secretKey,
        dnsResolver: overrides.dnsResolver,
        smtpDefaults: cfg.smtpDefaults,
        mailTransport: overrides.mailTransport || null,
        fetchFn: overrides.fetchFn || globalThis.fetch,
      })
    );
    app.use(
      '/api/admin',
      createAdminRouter({
        repo,
        adminPassword: cfg.adminPassword,
        autoAdminToken: cfg.autoAdminToken,
        smtpDefaults: cfg.smtpDefaults,
        mailTransport: overrides.mailTransport || null,
        fetchFn: overrides.fetchFn || globalThis.fetch,
      })
    );
  }

  const publicDir =
    [
      path.join(ROOT_DIR, 'public'),
      path.join(process.cwd(), 'public'),
      path.join(SERVER_DIR, 'public'),
    ].find((dir) => fs.existsSync(dir)) || path.join(ROOT_DIR, 'public');

  app.use(express.static(publicDir, { extensions: ['html'] }));

  const HTML_EDGE_CACHE = 'public, max-age=0, s-maxage=3600, stale-while-revalidate=86400';

  app.get('/', (req, res) => {
    const file = VOTE_INDEX_CANDIDATES.find((p) => fs.existsSync(p));
    if (file) {
      res.setHeader('Cache-Control', HTML_EDGE_CACHE);
      return res.sendFile(file);
    }
    return res.redirect(307, '/index.html');
  });

  app.get(['/admin', '/admin/'], (req, res) => {
    const file = ADMIN_INDEX_CANDIDATES.find((p) => fs.existsSync(p));
    if (file) {
      res.setHeader('Cache-Control', HTML_EDGE_CACHE);
      return res.sendFile(file);
    }
    return res.redirect(307, '/admin/index.html');
  });

  // JSON error handler
  app.use((err, req, res, _next) => {
    console.error('[VoteShield] Unhandled error:', err);
    if (err?.type === 'entity.parse.failed') {
      return res.status(400).json({ ok: false, error: 'Некорректный JSON в запросе' });
    }
    return res.status(500).json({ ok: false, error: 'Внутренняя ошибка сервера' });
  });

  return { app, repo, config: cfg };
}

export function startServer(overrides = {}) {
  const { app, repo, config } = createApp(overrides);
  return new Promise((resolve, reject) => {
    const server = app.listen(config.port, config.host, () => {
      const addr = server.address();
      const actualPort = typeof addr === 'object' && addr ? addr.port : config.port;
      resolve({
        server,
        app,
        repo,
        config: { ...config, port: actualPort },
        url: `http://${config.host}:${actualPort}`,
      });
    });
    server.on('error', (err) => {
      if (!overrides.repo) {
        try {
          repo.close();
        } catch {
          // ignore close error
        }
      }
      reject(err);
    });
  });
}

const isDirectRun =
  !process.env.VERCEL &&
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectRun) {
  startServer()
    .then(({ url, config }) => {
      console.log(`VoteShield запущен (${config.supabaseUrl && config.supabaseKey ? 'Supabase' : 'SQLite'}):`);
      console.log(`  Страница голосования: ${url}/`);
      console.log(`  Веб-панель админа:    ${url}/admin  (пароль по умолчанию: ${config.adminPassword})`);
    })
    .catch((err) => {
      console.error('Ошибка запуска VoteShield:', err);
      process.exit(1);
    });
}

// Zero-config Express entrypoint for Vercel (lazily initializes DB on first request)
const vercelApp = express();
let cachedApp = null;
vercelApp.use((req, res, next) => {
  try {
    if (!cachedApp) {
      cachedApp = createApp().app;
    }
    return cachedApp(req, res, next);
  } catch (err) {
    console.error('[VoteShield] Initialization error:', err);
    return res.status(500).json({
      ok: false,
      error: `Ошибка инициализации сервера: ${err?.message || 'unknown error'}`,
    });
  }
});

export default vercelApp;
