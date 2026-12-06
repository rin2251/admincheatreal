'use strict';
const $ = (id) => document.getElementById(id);
let allKeys = [], lastMade = [];

async function call(method, url, body) {
  const r = await fetch(url.replace(/^\/api\/(.+)$/, '/api?r=$1'), { method, headers: { 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  const data = await r.json().catch(() => ({}));
  if (r.status === 401 && url !== '/api/login') { showLogin(); throw new Error('session ended, sign in again'); }
  if (!r.ok) throw new Error(data.error || 'request failed (HTTP ' + r.status + ')');
  return data;
}
const el = (tag, props = {}, ...kids) => { const e = Object.assign(document.createElement(tag), props); e.append(...kids); return e; };
function fmtLeft(ms) {
  const d = Math.floor(ms / 86400e3), h = Math.floor(ms % 86400e3 / 3600e3);
  return d ? `${d}d ${h}h` : `${h}h ${Math.floor(ms % 3600e3 / 60e3)}m`;
}
function showLogin() { $('app').classList.add('hide'); $('login').classList.remove('hide'); $('lp').value = ''; }
function showApp(user) { $('login').classList.add('hide'); $('app').classList.remove('hide'); $('who').textContent = 'signed in as ' + user; loadKeys(); loadAdmins(); }

async function login() {
  $('lerr').textContent = '';
  try { const r = await call('POST', '/api/login', { username: $('lu').value.trim(), password: $('lp').value }); showApp(r.username); }
  catch (e) { $('lerr').textContent = e.message; }
}
async function loadKeys() {
  try { const r = await call('GET', '/api/keys'); allKeys = r.keys;
    $('s1').textContent = r.stats.total; $('s2').textContent = r.stats.active; $('s3').textContent = r.stats.online; renderKeys(); }
  catch (e) { $('gerr').textContent = e.message; }
}
function renderKeys() {
  const q = $('q').value.trim().toLowerCase(), tb = $('rows'); tb.replaceChildren();
  const list = allKeys.filter((k) => !q || [k.key, k.note, k.deviceName, k.deviceId].some((v) => (v || '').toLowerCase().includes(q)));
  if (!list.length) { tb.append(el('tr', {}, el('td', { colSpan: 6, className: 'dim', textContent: 'No keys yet. Generate one above.' }))); return; }
  for (const k of list) {
    const act = (label, cls, fn) => el('button', { className: 'lnk ' + cls, textContent: label, onclick: fn });
    const run = (m, u, ask) => async () => { if (ask && !confirm(ask)) return; try { await call(m, u); loadKeys(); } catch (e) { $('gerr').textContent = e.message; } };
    tb.append(el('tr', {},
      el('td', {}, k.key, el('div', { className: 'dim', textContent: k.days + ' days' })),
      el('td', { className: 'state ' + k.state, textContent: k.state }),
      el('td', {}, fmtLeft(k.timeLeftMs), k.activated ? '' : el('div', { className: 'dim', textContent: 'not used yet' })),
      el('td', {}, k.deviceName || '-', el('div', { className: 'dim', textContent: (k.deviceId || '').slice(0, 14) })),
      el('td', { textContent: k.note || '-' }),
      el('td', {},
        act('COPY', '', () => navigator.clipboard.writeText(k.key)),
        act('UNBIND', '', run('POST', `/api/keys/${k.key}/unbind`)),
        act(k.state === 'banned' ? 'UNBAN' : 'BAN', '', run('POST', `/api/keys/${k.key}/${k.state === 'banned' ? 'unban' : 'ban'}`)),
        act('DEL', 'red', run('DELETE', `/api/keys/${k.key}`, 'Delete ' + k.key + '?')))));
  }
}
async function generate() {
  $('gerr').textContent = '';
  try {
    const r = await call('POST', '/api/keys/generate', { count: Number($('gc').value), days: Number($('gd').value), note: $('gn').value });
    lastMade = r.keys; $('made').textContent = r.keys.length + ' key(s) created\n' + r.keys.join('\n'); $('copyall').classList.remove('hide'); loadKeys();
  } catch (e) { $('gerr').textContent = e.message; }
}
async function loadAdmins() {
  try {
    const r = await call('GET', '/api/admins'), tb = $('admins'); tb.replaceChildren();
    for (const a of r.admins) tb.append(el('tr', {},
      el('td', { textContent: a.username + (a.username === r.me ? ' (you)' : '') }),
      el('td', { className: 'dim', textContent: 'added by ' + a.createdBy + ' · ' + new Date(a.createdAt).toLocaleDateString() }),
      el('td', {}, a.username === r.me ? '' : el('button', { className: 'lnk red', textContent: 'DEL', onclick: async () => {
        if (!confirm('Delete admin ' + a.username + '?')) return;
        try { await call('DELETE', '/api/admins/' + encodeURIComponent(a.username)); loadAdmins(); } catch (e) { $('aerr').textContent = e.message; } } }))));
  } catch (e) { $('aerr').textContent = e.message; }
}
async function addAdmin() {
  $('aerr').textContent = '';
  try { await call('POST', '/api/admins', { username: $('au').value.trim(), password: $('ap').value }); $('au').value = $('ap').value = ''; loadAdmins(); }
  catch (e) { $('aerr').textContent = e.message; }
}

$('lgo').onclick = login;
$('lp').onkeydown = (e) => { if (e.key === 'Enter') login(); };
$('out').onclick = async () => { try { await call('POST', '/api/logout'); } finally { showLogin(); } };
$('gen').onclick = generate; $('ref').onclick = loadKeys; $('q').oninput = renderKeys; $('aadd').onclick = addAdmin;
$('copyall').onclick = () => navigator.clipboard.writeText(lastMade.join('\n'));
call('GET', '/api/me').then((r) => showApp(r.username)).catch(showLogin);
setInterval(() => { if (!$('app').classList.contains('hide')) loadKeys(); }, 30000);
