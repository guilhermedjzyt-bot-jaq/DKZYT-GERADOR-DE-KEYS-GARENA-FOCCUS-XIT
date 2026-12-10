require('dotenv').config();

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');
const { createClient } = require('@libsql/client');

const PORT = Number(process.env.PORT || 3000);
const HOST = '0.0.0.0';
const COOKIE_NAME = 'dkyzt_admin_session';
const SESSION_SECONDS = 12 * 60 * 60;
const INVALID_KEY_MESSAGE = 'Key inválida ou expirada';
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const DURATIONS = Object.freeze({ '1d': 1, '7d': 7, '30d': 30, lifetime: null });
const KEYS_SCHEMA = `CREATE TABLE IF NOT EXISTS keys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  key TEXT NOT NULL UNIQUE,
  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
  created_at TEXT NOT NULL,
  expires_at TEXT,
  hwid TEXT
)`;

function safeEqual(left, right) {
  const a = Buffer.from(String(left));
  const b = Buffer.from(String(right));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function sessionSignature(payload, secret) {
  return crypto.createHmac('sha256', secret).update(payload).digest('base64url');
}

function readAdminSession(req, secret) {
  const cookie = (req.headers.cookie || '').split(';').map((part) => part.trim())
    .find((part) => part.startsWith(`${COOKIE_NAME}=`));
  if (!cookie) return null;
  const token = cookie.slice(COOKIE_NAME.length + 1);
  const splitAt = token.lastIndexOf('.');
  if (splitAt < 1) return null;
  const payload = token.slice(0, splitAt);
  const signature = token.slice(splitAt + 1);
  if (!safeEqual(signature, sessionSignature(payload, secret))) return null;
  try {
    const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!claims || claims.exp <= Math.floor(Date.now() / 1000) || typeof claims.csrf !== 'string') return null;
    return claims;
  } catch {
    return null;
  }
}

function setAdminCookie(res, token, secure) {
  const sameSite = secure ? 'None' : 'Lax';
  res.setHeader('Set-Cookie', `${COOKIE_NAME}=${token}; Path=/; HttpOnly; SameSite=${sameSite}; Max-Age=${SESSION_SECONDS}${secure ? '; Secure' : ''}`);
}

function clearAdminCookie(res, secure) {
  const sameSite = secure ? 'None' : 'Lax';
  res.setHeader('Set-Cookie', `${COOKIE_NAME}=; Path=/; HttpOnly; SameSite=${sameSite}; Max-Age=0${secure ? '; Secure' : ''}`);
}

function makeSession(secret) {
  const claims = {
    exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS,
    csrf: crypto.randomBytes(24).toString('base64url')
  };
  const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
  return { token: `${payload}.${sessionSignature(payload, secret)}`, csrf: claims.csrf };
}

function plainKeyRow(row) {
  if (!row) return null;
  return {
    key: row.key,
    active: Number(row.active),
    created_at: row.created_at,
    expires_at: row.expires_at,
    hwid: row.hwid
  };
}

async function createStore(options = {}) {
  let url = options.url ?? process.env.TURSO_DATABASE_URL ?? '';
  const authToken = options.authToken ?? process.env.TURSO_AUTH_TOKEN ?? '';
  let mode = 'turso';

  if (!url && !authToken) {
    if (process.env.NODE_ENV === 'production') {
      throw new Error('Produção exige TURSO_DATABASE_URL e TURSO_AUTH_TOKEN.');
    }
    const databasePath = options.databasePath || process.env.DATABASE_PATH || path.join(__dirname, 'data', 'keys.sqlite');
    fs.mkdirSync(path.dirname(databasePath), { recursive: true });
    url = `file:${path.resolve(databasePath)}`;
    mode = 'local-libsql';
  }

  const localFileUrl = url.startsWith('file:');
  if (!url || (Boolean(authToken) !== !localFileUrl)) {
    throw new Error('Configure juntos TURSO_DATABASE_URL e TURSO_AUTH_TOKEN; somente file: local dispensa token em desenvolvimento.');
  }
  const client = createClient({ url, ...(authToken ? { authToken } : {}) });
  await client.execute(KEYS_SCHEMA);
  await client.execute('CREATE INDEX IF NOT EXISTS idx_keys_created_at ON keys(created_at DESC)');

  return {
    mode,
    async listKeys() {
      const result = await client.execute('SELECT key, active, created_at, expires_at, hwid FROM keys ORDER BY id DESC');
      return result.rows.map(plainKeyRow);
    },
    async getKey(key) {
      const result = await client.execute({
        sql: 'SELECT key, active, created_at, expires_at, hwid FROM keys WHERE key = ?',
        args: [key]
      });
      return plainKeyRow(result.rows[0]);
    },
    async insertKey(key, createdAt, expiresAt) {
      await client.execute({
        sql: 'INSERT INTO keys (key, active, created_at, expires_at) VALUES (?, 1, ?, ?)',
        args: [key, createdAt, expiresAt]
      });
      return this.getKey(key);
    },
    async bindHwid(key, hwid) {
      await client.execute({ sql: 'UPDATE keys SET hwid = ? WHERE key = ? AND hwid IS NULL', args: [hwid, key] });
      return this.getKey(key);
    },
    async deactivateKey(key) {
      const result = await client.execute({ sql: 'UPDATE keys SET active = 0 WHERE key = ? AND active = 1', args: [key] });
      return Number(result.rowsAffected) > 0;
    },
    async deleteKey(key) {
      const result = await client.execute({ sql: 'DELETE FROM keys WHERE key = ?', args: [key] });
      return Number(result.rowsAffected) > 0;
    },
    async close() {
      if (typeof client.close === 'function') await client.close();
    }
  };
}

function generateKey() {
  const group = () => Array.from({ length: 4 }, () => ALPHABET[crypto.randomInt(ALPHABET.length)]).join('');
  return `DKZYT-${group()}-${group()}`;
}

async function createLicense(store, duration, now = new Date()) {
  if (!Object.prototype.hasOwnProperty.call(DURATIONS, duration)) {
    const error = new Error('Duração inválida.');
    error.statusCode = 400;
    throw error;
  }
  const createdAt = now.toISOString();
  const days = DURATIONS[duration];
  const expiresAt = days === null ? null : new Date(now.getTime() + days * 86400000).toISOString();
  for (let attempt = 0; attempt < 5; attempt += 1) {
    try {
      return await store.insertKey(generateKey(), createdAt, expiresAt);
    } catch (error) {
      if (!String(error.message).toLowerCase().includes('unique')) throw error;
    }
  }
  throw new Error('Não foi possível gerar uma Key única.');
}

async function verifyLicense(store, rawKey, rawHwid, now = new Date()) {
  if (typeof rawKey !== 'string' || typeof rawHwid !== 'string') return { valid: false };
  const key = rawKey.trim().toUpperCase();
  const hwid = rawHwid.trim();
  if (!/^DKZYT-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(key) || hwid.length < 1 || hwid.length > 256) return { valid: false };
  const record = await store.getKey(key);
  if (!record || Number(record.active) !== 1) return { valid: false };
  if (record.expires_at && new Date(record.expires_at).getTime() <= now.getTime()) return { valid: false };
  if (record.hwid && record.hwid !== hwid) return { valid: false };
  const bound = record.hwid ? record : await store.bindHwid(key, hwid);
  if (!bound || bound.hwid !== hwid) return { valid: false };
  return { valid: true, expiresAt: bound.expires_at ? bound.expires_at.slice(0, 10) : null };
}

function createApp({ store, adminPassword, sessionSecret, cookieSecure = true }) {
  if (!store || !adminPassword || !sessionSecret) throw new Error('Store, ADMIN_PASSWORD e ADMIN_SESSION_SECRET são obrigatórios.');
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);
  app.use(helmet({ contentSecurityPolicy: { useDefaults: false, directives: {
    defaultSrc: ["'self'"], scriptSrc: ["'self'"], styleSrc: ["'self'"], imgSrc: ["'self'", 'data:'],
    connectSrc: ["'self'"], objectSrc: ["'none'"], baseUri: ["'self'"], formAction: ["'self'"]
  } } }));
  app.use(express.json({ limit: '12kb' }));
  const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: 'draft-8', legacyHeaders: false });
  const verifyLimiter = rateLimit({ windowMs: 60 * 1000, limit: 60, standardHeaders: 'draft-8', legacyHeaders: false });

  function requireAdmin(req, res, next) {
    const session = readAdminSession(req, sessionSecret);
    if (!session) return res.status(401).json({ status: 'error', message: 'Não autenticado' });
    req.adminSession = session;
    if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method) && !safeEqual(req.get('x-csrf-token') || '', session.csrf)) {
      return res.status(403).json({ status: 'error', message: 'Token de segurança inválido' });
    }
    next();
  }

  app.get('/health', (_req, res) => res.status(200).json({ status: 'ok' }));
  app.get('/', (_req, res) => res.redirect(302, '/admin'));
  app.get('/admin', (_req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

  app.post('/api/admin/login', loginLimiter, (req, res) => {
    const password = req.body && req.body.password;
    if (typeof password !== 'string' || !safeEqual(password, adminPassword)) {
      return res.status(401).json({ status: 'error', message: 'Senha incorreta' });
    }
    const session = makeSession(sessionSecret);
    setAdminCookie(res, session.token, cookieSecure);
    return res.json({ status: 'success', csrf: session.csrf });
  });

  app.use('/api/admin', requireAdmin);
  app.get('/api/admin/session', (req, res) => res.json({ status: 'success', csrf: req.adminSession.csrf }));
  app.post('/api/admin/logout', (_req, res) => {
    clearAdminCookie(res, cookieSecure);
    res.json({ status: 'success' });
  });
  app.get('/api/admin/keys', async (_req, res, next) => {
    try { res.json({ keys: await store.listKeys() }); } catch (error) { next(error); }
  });
  app.post('/api/admin/keys', async (req, res, next) => {
    try {
      const license = await createLicense(store, req.body && req.body.duration);
      res.status(201).json({ key: license.key, created_at: license.created_at, expires_at: license.expires_at });
    } catch (error) {
      if (error.statusCode) return res.status(error.statusCode).json({ status: 'error', message: error.message });
      next(error);
    }
  });
  app.patch('/api/admin/keys/:key/deactivate', async (req, res, next) => {
    try {
      const key = String(req.params.key || '').toUpperCase();
      if (!await store.deactivateKey(key)) return res.status(404).json({ status: 'error', message: 'Key não encontrada ou já desativada' });
      res.json({ status: 'success' });
    } catch (error) { next(error); }
  });
  app.delete('/api/admin/keys/:key', async (req, res, next) => {
    try {
      const key = String(req.params.key || '').toUpperCase();
      if (!await store.deleteKey(key)) return res.status(404).json({ status: 'error', message: 'Key não encontrada' });
      res.json({ status: 'success' });
    } catch (error) { next(error); }
  });

  app.post('/api/verify', verifyLimiter, async (req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    try {
      const result = await verifyLicense(store, req.body && req.body.key, req.body && req.body.hwid);
      if (!result.valid) return res.status(401).json({ status: 'error', message: INVALID_KEY_MESSAGE });
      return res.status(200).json({ status: 'success', message: 'Key válida', expires_at: result.expiresAt });
    } catch (error) { next(error); }
  });

  app.use(express.static(path.join(__dirname, 'public'), { etag: true, maxAge: '1h' }));
  app.use((req, res) => {
    if (req.path.startsWith('/api/')) return res.status(404).json({ status: 'error', message: 'Rota não encontrada' });
    res.status(404).send('Página não encontrada.');
  });
  app.use((error, _req, res, _next) => {
    if (error && error.type === 'entity.parse.failed') return res.status(400).json({ status: 'error', message: 'JSON inválido' });
    console.error('Erro da aplicação:', error && error.message ? error.message : error);
    res.status(500).json({ status: 'error', message: 'Erro interno do servidor' });
  });
  return app;
}

async function startServer() {
  const adminPassword = process.env.ADMIN_PASSWORD || '';
  const sessionSecret = process.env.ADMIN_SESSION_SECRET || '';
  const databaseUrl = process.env.TURSO_DATABASE_URL || '';
  const authToken = process.env.TURSO_AUTH_TOKEN || '';
  if (!adminPassword) throw new Error('Configure ADMIN_PASSWORD no Render.');
  if (!sessionSecret) throw new Error('Configure ADMIN_SESSION_SECRET no Render.');
  if (process.env.NODE_ENV === 'production' && (!databaseUrl || !authToken)) {
    throw new Error('Configure TURSO_DATABASE_URL e TURSO_AUTH_TOKEN no Render.');
  }
  const store = await createStore();
  const app = createApp({ store, adminPassword, sessionSecret, cookieSecure: process.env.COOKIE_SECURE !== 'false' });
  const server = app.listen(PORT, HOST, () => console.log(`DKZYT Keys em ${HOST}:${PORT}; banco=${store.mode}`));
  const shutdown = () => server.close(async () => {
    await store.close();
    process.exit(0);
  });
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

if (require.main === module) {
  startServer().catch((error) => {
    console.error('Falha ao iniciar:', error.message);
    process.exit(1);
  });
}

module.exports = { createApp, createStore, generateKey, verifyLicense };
