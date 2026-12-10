const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { after, before, test } = require('node:test');
const request = require('supertest');
const { createApp, createStore } = require('../server');

let tempDir;
let dbPath;
let store;
let app;
let admin;
let csrf;
const password = 'test-password-not-production';
const sessionSecret = 'test-secret-long-and-not-production-1234567890';

before(async () => {
  tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dkyzt-monolith-'));
  dbPath = path.join(tempDir, 'keys.db');
  store = await createStore({ url: `file:${dbPath}` });
  app = createApp({ store, adminPassword: password, sessionSecret, cookieSecure: false });
  admin = request.agent(app);
});

after(async () => {
  if (store) await store.close();
  fs.rmSync(tempDir, { recursive: true, force: true });
});

test('server.js não importa módulos locais e /admin serve o painel', async () => {
  const source = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
  assert.doesNotMatch(source, /require\s*\(\s*['"]\.\.?\//);
  await request(app).get('/admin').expect(200).expect(/Gerenciar Keys/);
  await request(app).get('/').expect(302).expect('Location', '/admin');
});

test('painel exige login e as mutações exigem CSRF', async () => {
  await request(app).get('/api/admin/keys').expect(401);
  await admin.post('/api/admin/login').send({ password: 'errada' }).expect(401);
  const login = await admin.post('/api/admin/login').send({ password }).expect(200);
  csrf = login.body.csrf;
  assert.ok(csrf);
  await admin.get('/api/admin/keys').expect(200);
  await admin.post('/api/admin/keys').send({ duration: '1d' }).expect(403);
});

test('gera Key com prazo, vincula HWID e rejeita segundo aparelho', async () => {
  const created = await admin.post('/api/admin/keys').set('X-CSRF-Token', csrf).send({ duration: '7d' }).expect(201);
  assert.match(created.body.key, /^DKZYT-[A-Z0-9]{4}-[A-Z0-9]{4}$/);
  const valid = await request(app).post('/api/verify').send({ key: created.body.key, hwid: 'PHONE-1' }).expect(200);
  assert.deepEqual(valid.body, {
    status: 'success', message: 'Key válida', expires_at: created.body.expires_at.slice(0, 10)
  });
  await request(app).post('/api/verify').send({ key: created.body.key, hwid: 'PHONE-2' }).expect(401)
    .expect({ status: 'error', message: 'Key inválida ou expirada' });
  await request(app).post('/api/verify').send({ key: created.body.key, hwid: 'PHONE-1' }).expect(200);
});

test('vitalícia, desativação e exclusão funcionam', async () => {
  const created = await admin.post('/api/admin/keys').set('X-CSRF-Token', csrf).send({ duration: 'lifetime' }).expect(201);
  assert.equal(created.body.expires_at, null);
  await request(app).post('/api/verify').send({ key: created.body.key, hwid: 'PHONE-3' }).expect(200);
  await admin.patch(`/api/admin/keys/${encodeURIComponent(created.body.key)}/deactivate`).set('X-CSRF-Token', csrf).send({}).expect(200);
  await request(app).post('/api/verify').send({ key: created.body.key, hwid: 'PHONE-3' }).expect(401);
  await admin.delete(`/api/admin/keys/${encodeURIComponent(created.body.key)}`).set('X-CSRF-Token', csrf).expect(200);
  assert.equal(await store.getKey(created.body.key), null);
});

test('arquivo libSQL local mantém Key após reiniciar conexão', async () => {
  const key = 'DKZYT-SAVE-0001';
  await store.insertKey(key, new Date().toISOString(), null);
  await store.close();
  store = await createStore({ url: `file:${dbPath}` });
  const persisted = await store.getKey(key);
  assert.equal(persisted.key, key);
  assert.equal(persisted.expires_at, null);
});
