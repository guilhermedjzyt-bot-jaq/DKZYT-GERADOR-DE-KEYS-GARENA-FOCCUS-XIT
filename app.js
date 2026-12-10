const loginView = document.querySelector('#login-view');
const adminView = document.querySelector('#admin-view');
const loginForm = document.querySelector('#login-form');
const loginMessage = document.querySelector('#login-message');
const adminMessage = document.querySelector('#admin-message');
const keysList = document.querySelector('#keys-list');
const emptyState = document.querySelector('#empty-state');
const newKeyBox = document.querySelector('#new-key-box');
let csrfToken = '';

async function request(url, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.body) headers['Content-Type'] = 'application/json';
  if (csrfToken && options.method && options.method !== 'GET') headers['X-CSRF-Token'] = csrfToken;
  const response = await fetch(url, { credentials: 'same-origin', ...options, headers });
  let payload = {};
  try { payload = await response.json(); } catch { /* resposta sem JSON */ }
  if (!response.ok) {
    if (response.status === 401 && url !== '/api/admin/login') showLogin();
    throw new Error(payload.message || 'Não foi possível concluir a solicitação.');
  }
  return payload;
}

function showLogin(message = '') {
  csrfToken = '';
  adminView.hidden = true;
  loginView.hidden = false;
  loginMessage.textContent = message;
  document.querySelector('#admin-password').value = '';
}

function showAdmin() {
  loginView.hidden = true;
  adminView.hidden = false;
}

function announce(element, message, kind = '') {
  element.textContent = message;
  element.className = `message ${kind}`.trim();
}

function localDate(value) {
  if (!value) return 'Vitalícia';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '—';
  return new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: value.includes('T') ? 'short' : undefined }).format(date);
}

function makeText(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  node.textContent = text;
  return node;
}

function renderKeys(keys) {
  keysList.replaceChildren();
  const active = keys.filter((item) => Number(item.active) === 1).length;
  document.querySelector('#total-count').textContent = String(keys.length);
  document.querySelector('#active-count').textContent = String(active);
  document.querySelector('#inactive-count').textContent = String(keys.length - active);
  emptyState.hidden = keys.length !== 0;

  for (const item of keys) {
    const card = document.createElement('article');
    card.className = 'key-card panel';
    const top = document.createElement('div');
    top.className = 'key-card-top';
    const code = makeText('code', 'license-key', item.key);
    const isActive = Number(item.active) === 1;
    const status = makeText('span', `status ${isActive ? 'status-active' : 'status-inactive'}`, isActive ? 'Ativa' : 'Desativada');
    top.append(code, status);

    const details = document.createElement('div');
    details.className = 'key-details';
    details.append(
      makeText('span', '', `Criada: ${localDate(item.created_at)}`),
      makeText('span', '', `Expira: ${localDate(item.expires_at)}`),
      makeText('span', 'hwid-detail', `HWID: ${item.hwid || 'Ainda não vinculada'}`)
    );

    const actions = document.createElement('div');
    actions.className = 'key-actions';
    if (isActive) {
      const deactivate = makeText('button', 'button warning small', 'Desativar');
      deactivate.type = 'button';
      deactivate.addEventListener('click', async () => {
        if (!window.confirm(`Desativar a Key ${item.key}?`)) return;
        try {
          await request(`/api/admin/keys/${encodeURIComponent(item.key)}/deactivate`, { method: 'PATCH' });
          announce(adminMessage, 'Key desativada.', 'success');
          await loadKeys();
        } catch (error) { announce(adminMessage, error.message, 'error'); }
      });
      actions.append(deactivate);
    }
    const remove = makeText('button', 'button danger small', 'Excluir');
    remove.type = 'button';
    remove.addEventListener('click', async () => {
      if (!window.confirm(`Excluir permanentemente a Key ${item.key}?`)) return;
      try {
        await request(`/api/admin/keys/${encodeURIComponent(item.key)}`, { method: 'DELETE' });
        announce(adminMessage, 'Key excluída.', 'success');
        await loadKeys();
      } catch (error) { announce(adminMessage, error.message, 'error'); }
    });
    actions.append(remove);
    card.append(top, details, actions);
    keysList.append(card);
  }
}

async function loadKeys() {
  const data = await request('/api/admin/keys');
  renderKeys(data.keys || []);
}

loginForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  const password = new FormData(loginForm).get('password');
  try {
    const data = await request('/api/admin/login', { method: 'POST', body: JSON.stringify({ password }) });
    csrfToken = data.csrf;
    showAdmin();
    await loadKeys();
  } catch (error) { announce(loginMessage, error.message, 'error'); }
});

document.querySelector('#generate-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  newKeyBox.hidden = true;
  try {
    const duration = document.querySelector('#duration').value;
    const data = await request('/api/admin/keys', { method: 'POST', body: JSON.stringify({ duration }) });
    document.querySelector('#new-key-value').textContent = data.key;
    newKeyBox.hidden = false;
    announce(adminMessage, 'Key criada. Copie e guarde-a agora.', 'success');
    await loadKeys();
  } catch (error) { announce(adminMessage, error.message, 'error'); }
});

document.querySelector('#copy-key-button').addEventListener('click', async () => {
  const value = document.querySelector('#new-key-value').textContent;
  try {
    await navigator.clipboard.writeText(value);
    document.querySelector('#copy-key-button').textContent = 'Copiada';
    window.setTimeout(() => { document.querySelector('#copy-key-button').textContent = 'Copiar'; }, 1600);
  } catch { announce(adminMessage, 'Não foi possível copiar automaticamente. Selecione e copie a Key.', 'error'); }
});

document.querySelector('#refresh-button').addEventListener('click', async () => {
  try { await loadKeys(); announce(adminMessage, 'Lista atualizada.', 'success'); }
  catch (error) { announce(adminMessage, error.message, 'error'); }
});

document.querySelector('#logout-button').addEventListener('click', async () => {
  try { await request('/api/admin/logout', { method: 'POST', body: '{}' }); }
  finally { showLogin(); }
});

(async function boot() {
  try {
    const data = await request('/api/admin/session');
    csrfToken = data.csrf;
    showAdmin();
    await loadKeys();
  } catch { showLogin(); }
})();
