import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import cookieParser from 'cookie-parser';
import { getEnvConfig, ROOT_DIR } from './config.js';
import { initDatabase } from './db.js';
import { createVoteRouter } from './routes/vote.js';
import { createAdminRouter } from './routes/admin.js';

export function createApp(overrides = {}) {
  const cfg = getEnvConfig(overrides);
  const repo = overrides.repo || initDatabase(cfg.dbPath);

  const app = express();
  app.disable('x-powered-by');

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

  app.use('/api', createVoteRouter({ repo, secretKey: cfg.secretKey, dnsResolver: overrides.dnsResolver }));
  app.use(
    '/api/admin',
    createAdminRouter({
      repo,
      adminPassword: cfg.adminPassword,
      autoAdminToken: cfg.autoAdminToken,
    })
  );

  const publicDir = path.join(ROOT_DIR, 'public');
  app.use(express.static(publicDir, { extensions: ['html'] }));

  app.get('/admin', (req, res) => {
    res.sendFile(path.join(publicDir, 'admin', 'index.html'));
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
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectRun) {
  startServer()
    .then(({ url, config }) => {
      console.log(`VoteShield запущен:`);
      console.log(`  Страница голосования: ${url}/`);
      console.log(`  Веб-панель админа:    ${url}/admin  (пароль по умолчанию: ${config.adminPassword})`);
    })
    .catch((err) => {
      console.error('Ошибка запуска VoteShield:', err);
      process.exit(1);
    });
}
