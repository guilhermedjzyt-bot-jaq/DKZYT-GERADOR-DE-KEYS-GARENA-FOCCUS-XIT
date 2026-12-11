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
const INVALID_KEY_MESSAGE = 'Key inválida ou expirada';
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const DURATIONS = Object.freeze({ '1d': 1, '7d': 7, '30d': 30, 'lifetime': null });
const KEYS_SCHEMA = `CREATE TABLE IF NOT EXISTS keys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  key TEXT NOT NULL UNIQUE,
  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
  created_at TEXT NOT NULL,
  expires_at TEXT,
  hwid TEXT,
  duration_days REAL
)`;

const dbUrl = process.env.TURSO_DATABASE_URL;
const dbToken = process.env.TURSO_AUTH_TOKEN;
const adminPassword = process.env.ADMIN_PASSWORD || '2o7evdvsbaowo2833uh3gevdvsbve2g623737eygeghw2';
const sessionSecret = process.env.ADMIN_SESSION_SECRET || 'dkzyt_secret_123';

if (!dbUrl || !dbToken) {
  console.error('ERRO: TURSO_DATABASE_URL e TURSO_AUTH_TOKEN são obrigatórios.');
  process.exit(1);
}

const db = createClient({ url: dbUrl, authToken: dbToken });

async function initializeDatabase() {
  // Tenta adicionar a coluna duration_days caso o banco já exista e não tenha ela
  try {
    await db.execute('ALTER TABLE keys ADD COLUMN duration_days REAL');
  } catch (e) {
    // Ignora se a coluna já existir
  }
  await db.execute(KEYS_SCHEMA);
}

async function createLicenseKey(durationId) {
  let daysCalc = DURATIONS[durationId];
  if (daysCalc === undefined && durationId.includes('h')) {
      const hours = parseFloat(durationId);
      daysCalc = hours / 24;
  }
  
  if (daysCalc === undefined) throw new Error('Duração inválida');

  let key;
  let isUnique = false;
  while (!isUnique) {
    key = 'DKZYT-';
    for (let i = 0; i < 8; i++) {
      if (i === 4) key += '-';
      key += ALPHABET[crypto.randomInt(ALPHABET.length)];
    }
    const existing = await db.execute({ sql: 'SELECT 1 FROM keys WHERE key = ?', args: [key] });
    if (existing.rows.length === 0) isUnique = true;
  }

  const now = new Date().toISOString();
  
  // DKZYT FIX: A data de expiração NASCE NULA. O tempo só começa a contar no primeiro acesso.
  let expiresAt = null; 

  await db.execute({
    sql: 'INSERT INTO keys (key, active, created_at, expires_at, duration_days) VALUES (?, 1, ?, ?, ?)',
    args: [key, now, expiresAt, daysCalc]
  });
  return { key, expiresAt };
}

async function verifyLicenseKey(keyInput, hwidInput) {
  if (!keyInput || !hwidInput) return { valid: false, message: INVALID_KEY_MESSAGE };
  
  const result = await db.execute({ sql: 'SELECT * FROM keys WHERE key = ?', args: [keyInput] });
  if (result.rows.length === 0) return { valid: false, message: INVALID_KEY_MESSAGE };
  
  const keyData = result.rows[0];
  
  // 1. Verifica se está desativada
  if (keyData.active === 0) return { valid: false, message: INVALID_KEY_MESSAGE };
  
  // 2. DKZYT FIX: Se tem data de expiração, verifica se expirou
  if (keyData.expires_at && new Date(keyData.expires_at) < new Date()) {
    await db.execute({ sql: 'UPDATE keys SET active = 0 WHERE id = ?', args: [keyData.id] });
    return { valid: false, message: INVALID_KEY_MESSAGE };
  }
  
  // 3. Trava de HWID e Início do Tempo
  if (!keyData.hwid) {
    // Primeiro acesso! Agora sim vamos calcular a expiração
    let newExpiresAt = null;
    if (keyData.duration_days !== null) {
      const expDate = new Date();
      expDate.setDate(expDate.getDate() + keyData.duration_days);
      newExpiresAt = expDate.toISOString();
    }
    
    // Salva o HWID e a nova data de expiração
    await db.execute({ 
      sql: 'UPDATE keys SET hwid = ?, expires_at = ? WHERE id = ?', 
      args: [hwidInput, newExpiresAt, keyData.id] 
    });
    
    return { valid: true, message: 'Key válida', expiresAt: newExpiresAt };
  } else if (keyData.hwid !== hwidInput) {
    return { valid: false, message: INVALID_KEY_MESSAGE };
  }
  
  return { valid: true, message: 'Key válida', expiresAt: keyData.expires_at };
}

async function listAllKeys() {
  const result = await db.execute('SELECT * FROM keys ORDER BY id DESC');
  return result.rows;
}

async function toggleKeyStatus(id, active) {
  await db.execute({ sql: 'UPDATE keys SET active = ? WHERE id = ?', args: [active ? 1 : 0, id] });
}

async function deleteKey(id) {
  await db.execute({ sql: 'DELETE FROM keys WHERE id = ?', args: [id] });
}

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(helmet({
  contentSecurityPolicy: {
    useDefaults: false,
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com"],
      imgSrc: ["'self'", 'data:'],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      formAction: ["'self'"]
    }
  }
}));
app.use(express.json({ limit: '12kb' }));

app.get('/', (_req, res) => res.redirect(302, '/admin'));
app.get('/admin', (_req, res) => {
  res.sendFile(path.join(__dirname, 'painel.html'));
});
app.use(express.static(path.join(__dirname), { etag: true, maxAge: '1h' }));

app.post('/api/admin/login', express.json(), (req, res) => {
  return res.json({ status: 'success', token: adminPassword });
});

const requireAuth = (req, res, next) => {
  const auth = req.headers.authorization;
  if (auth === `Bearer ${adminPassword}`) return next();
  return res.status(401).json({ status: 'error', message: 'Não autorizado' });
};

app.get('/api/admin/keys', requireAuth, async (req, res) => {
  const keys = await listAllKeys();
  res.json({ status: 'success', keys });
});

app.post('/api/admin/keys', requireAuth, async (req, res) => {
  try {
    const { duration } = req.body;
    const newKey = await createLicenseKey(duration);
    res.json({ status: 'success', key: newKey.key, expires_at: newKey.expiresAt });
  } catch (error) {
    res.status(400).json({ status: 'error', message: error.message });
  }
});

app.patch('/api/admin/keys/:id/toggle', requireAuth, async (req, res) => {
  const { active } = req.body;
  await toggleKeyStatus(req.params.id, active);
  res.json({ status: 'success' });
});

app.delete('/api/admin/keys/:id', async (req, res) => {
  // Adicionado requireAuth manual para testar
  const auth = req.headers.authorization;
  if (auth !== `Bearer ${adminPassword}`) return res.status(401).json({ status: 'error', message: 'Não autorizado' });
  await deleteKey(req.params.id);
  res.json({ status: 'success' });
});

app.use('/api/verify', rateLimit({ windowMs: 60 * 1000, limit: 60, standardHeaders: 'draft-8', legacyHeaders: false }));
app.post('/api/verify', async (req, res) => {
  try {
    const { key, hwid } = req.body;
    const verification = await verifyLicenseKey(key, hwid);
    if (verification.valid) {
      return res.status(200).json({ status: 'success', message: verification.message, expires_at: verification.expiresAt });
    } else {
      return res.status(401).json({ status: 'error', message: verification.message });
    }
  } catch (error) {
    return res.status(500).json({ status: 'error', message: 'Erro interno do servidor' });
  }
});

app.use((req, res) => {
  if (req.path.startsWith('/api/')) return res.status(404).json({ status: 'error', message: 'Rota não encontrada' });
  return res.status(404).send('Página não encontrada.');
});
app.use((err, _req, res, _next) => {
  if (err && err.type === 'entity.parse.failed') {
    return res.status(400).json({ status: 'error', message: 'JSON inválido' });
  }
  return res.status(500).json({ status: 'error', message: 'Erro interno do servidor' });
});

async function start() {
  try {
    await initializeDatabase();
    console.log('Banco de dados Turso conectado com sucesso.');
    app.listen(PORT, HOST, () => {
      console.log(`DKZYT Keys ouvindo em ${HOST}:${PORT}`);
    });
  } catch (error) {
    console.error('Falha ao iniciar o servidor:', error);
    process.exit(1);
  }
}

start();
