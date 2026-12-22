/* Homeostat — interface web (SPA sans dépendance) */
'use strict';

const S = { user: null, settings: null, groups: [], timer: null, route: '' };

// ---------------------------------------------------------------------------
// Utilitaires
// ---------------------------------------------------------------------------
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const ROLE_RANK = { viewer: 0, operator: 1, admin: 2 };
const can = (role) => S.user && ROLE_RANK[S.user.role] >= ROLE_RANK[role];

function fmtDate(s) {
  if (!s) return '—';
  const d = new Date(s);
  if (isNaN(d)) return esc(s);
  return d.toLocaleString('fr-FR', { dateStyle: 'short', timeStyle: 'short' });
}
function ago(s) {
  if (!s) return 'jamais';
  const sec = Math.round((Date.now() - new Date(s).getTime()) / 1000);
  if (sec < 60) return `il y a ${Math.max(sec, 0)} s`;
  if (sec < 3600) return `il y a ${Math.round(sec / 60)} min`;
  if (sec < 86400) return `il y a ${Math.round(sec / 3600)} h`;
  return `il y a ${Math.round(sec / 86400)} j`;
}
function fmtSize(n) {
  if (n < 1024) return `${n} o`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} Ko`;
  return `${(n / 1048576).toFixed(1)} Mo`;
}

// Dernière action réelle de l'utilisateur : les rafraîchissements automatiques
// sans interaction récente ne prolongent pas la session (déconnexion après inactivité).
let lastInput = Date.now();
['pointerdown', 'keydown', 'wheel'].forEach(ev => addEventListener(ev, () => { lastInput = Date.now(); }, { passive: true, capture: true }));

async function api(method, path, body) {
  const opts = { method, headers: {}, credentials: 'same-origin' };
  if (S.user && method !== 'GET') opts.headers['X-CSRF-Token'] = S.user.csrf;
  if (method === 'GET' && (document.hidden || Date.now() - lastInput > 60000)) opts.headers['X-Homeostat-Background'] = '1';
  if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const r = await fetch('/api' + path, opts);
  if (r.status === 401 && path !== '/auth/login') {
    S.user = null;
    showLogin();
    throw new Error('Session expirée');
  }
  if (r.status === 204) return null;
  const text = await r.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (!r.ok) throw new Error((data && data.error) || `HTTP ${r.status}`);
  return data;
}

function toast(msg, kind = '') {
  const t = document.createElement('div');
  t.className = `toast ${kind}`;
  t.textContent = msg;
  $('#toasts').appendChild(t);
  setTimeout(() => t.remove(), kind === 'err' ? 7000 : 3500);
}

async function run(fn, okMsg) {
  try {
    const r = await fn();
    if (okMsg) toast(okMsg, 'ok');
    return r;
  } catch (e) {
    toast(e.message, 'err');
    throw e;
  }
}

function modal(title, bodyHtml, { wide = false, foot = '' } = {}) {
  const root = $('#modal-root');
  root.innerHTML = `<div class="modal-bg"><div class="modal ${wide ? 'wide' : ''}">
    <div class="modal-head"><h2>${esc(title)}</h2><button class="x" data-close>&times;</button></div>
    <div class="modal-body">${bodyHtml}</div>${foot ? `<div class="modal-foot">${foot}</div>` : ''}</div></div>`;
  const bg = $('.modal-bg', root);
  const close = () => (root.innerHTML = '');
  bg.addEventListener('mousedown', (e) => { if (e.target === bg) close(); });
  $$('[data-close]', root).forEach((b) => b.addEventListener('click', close));
  document.addEventListener('keydown', function onEsc(e) { if (e.key === 'Escape') { close(); document.removeEventListener('keydown', onEsc); } });
  return { root: $('.modal', root), close };
}

function confirmBox(title, text, danger = true) {
  return new Promise((resolve) => {
    const m = modal(title, `<p>${text}</p>`, {
      foot: `<button class="btn" data-close>Annuler</button><button class="btn ${danger ? 'danger solid' : 'primary'}" id="cf-ok">Confirmer</button>`,
    });
    $('#cf-ok', m.root).onclick = () => { m.close(); resolve(true); };
    $$('[data-close]', m.root).forEach((b) => b.addEventListener('click', () => resolve(false)));
  });
}

function copyBtn(text) {
  const id = 'cp' + Math.random().toString(36).slice(2);
  setTimeout(() => {
    const b = document.getElementById(id);
    if (b) b.onclick = async () => {
      try { await navigator.clipboard.writeText(text); toast('Copié dans le presse-papiers', 'ok'); }
      catch { toast('Copie impossible (contexte non sécurisé) : sélectionnez le texte', 'err'); }
    };
  });
  return `<button class="btn small" id="${id}">Copier</button>`;
}

const osIcon = (os) => `<span class="os"><span class="os-ico ${esc(os)}">${os === 'windows' ? '⊞' : '◉'}</span>${os === 'windows' ? 'Windows' : 'Debian'}</span>`;
const STATE = {
  online: ['ok', 'En ligne'], offline: ['', 'Hors ligne'], error: ['err', 'En erreur'], pending: ['warn', 'Enrôlement en attente'],
};
const statePill = (s) => { const [c, l] = STATE[s] || ['', s]; return `<span class="pill ${c}">${l}</span>`; };
const JOB_STATUS = {
  queued: ['', 'En file'], sent: ['accent', 'Envoyé'], running: ['accent', 'En cours'], success: ['ok', 'Réussi'],
  failed: ['err', 'Échec'], cancelled: ['', 'Annulé'],
};
const jobPill = (s) => { const [c, l] = JOB_STATUS[s] || ['', s]; return `<span class="pill ${c}">${s === 'running' ? '<span class="spin"></span>' : ''}${l}</span>`; };
const KIND = { scan: 'Scan', upgrade: 'Patch', reboot: 'Redémarrage', repair: 'Réparation' };
const TRIGGER = { manual: 'Manuel', instant: 'Instantané', schedule: 'Planifié', system: 'Système' };
const MODE = { manual: 'Manuel', instant: 'Instantané', scheduled: 'Planifié' };
const SOURCE = { apt: 'APT', windows_update: 'Windows Update', winget: 'winget', registry: 'Registre' };
const BLOCK = [
  ['prerelease', 'Bêta / pré-versions', 'alpha, beta, rc, preview, nightly, insider… (winget, APT)', null],
  ['windows_preview', 'Préversions Windows', 'mises à jour cumulatives « Preview » et MAJ facultatives', 'windows'],
  ['drivers', 'Pilotes', 'pilotes distribués par Windows Update', 'windows'],
  ['major', 'Versions majeures', 'changement du premier numéro de version (ex. 7.x → 8.0)', null],
  ['kernel', 'Noyau Linux', 'linux-image, linux-headers, linux-modules…', 'debian'],
  ['backports', 'Backports / testing', 'paquets issus de backports, testing, unstable, sid', 'debian'],
];
const BLOCK_LABEL = Object.fromEntries(BLOCK.map(([k, l]) => [k, l]));
const blockedList = (b) => (Array.isArray(b) ? b : (b || '').split(',')).filter(Boolean);
const DAYS = ['Lun', 'Mar', 'Mer', 'Jeu', 'Ven', 'Sam', 'Dim'];

function policySummary(p) {
  if (!p) return '—';
  let s = MODE[p.mode] || p.mode;
  if (p.mode === 'scheduled') {
    const d = p.days.split(',').map((x) => DAYS[+x - 1]).join(' ');
    s += ` · ${d} à ${p.time} (${p.timezone})`;
  }
  if (p.mode !== 'manual') s += p.update_scope === 'security' ? ' · sécurité' : ' · toutes MAJ';
  return s;
}

// ---------------------------------------------------------------------------
// Authentification
// ---------------------------------------------------------------------------
async function showLogin(error) {
  clearInterval(S.timer);
  $('#app').classList.add('hidden');
  $('#login').classList.remove('hidden');
  try {
    const p = await fetch('/api/auth/providers').then((r) => r.json());
    $('#login-local').classList.toggle('hidden', !(p.local || p.ldap));
    $('#login-ldap-hint').classList.toggle('hidden', !p.ldap);
    $('#login-oidc').classList.toggle('hidden', !p.oidc);
    $('#oidc-btn').textContent = p.oidc_label || 'Connexion SSO';
    if (!(p.local || p.ldap)) $('#login-oidc .sep').classList.add('hidden');
  } catch { /* ignore */ }
  const m = location.hash.match(/error=([^&]+)/);
  const msg = error || (m && decodeURIComponent(m[1]));
  $('#login-error').textContent = msg || '';
  $('#login-error').classList.toggle('hidden', !msg);
}

$('#login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const f = new FormData(e.target);
  try {
    S.user = await api('POST', '/auth/login', { username: f.get('username'), password: f.get('password') });
    e.target.reset();
    if (location.hash.startsWith('#/login')) location.hash = '#/dashboard';
    await enterApp();
  } catch (err) {
    $('#login-error').textContent = err.message;
    $('#login-error').classList.remove('hidden');
  }
});

$('#logout').addEventListener('click', async () => {
  try { await api('POST', '/auth/logout'); } catch { /* ignore */ }
  S.user = null;
  showLogin();
});

// Mot de passe initial ou réinitialisé : rien d'autre n'est accessible avant le changement.
function forcePasswordChange() {
  return new Promise((resolve) => {
    const root = $('#modal-root');
    root.innerHTML = `<div class="modal-bg"><div class="modal">
      <div class="modal-head"><h2>Changement de mot de passe obligatoire</h2></div>
      <form id="fpw" class="modal-body">
        <p>Ce mot de passe est provisoire (compte initial ou réinitialisé). Choisissez-en un nouveau pour continuer.</p>
        <label>Mot de passe actuel<input type="password" name="current" autocomplete="current-password" required></label>
        <label>Nouveau mot de passe <span class="muted small">(12 caractères minimum)</span><input type="password" name="new" autocomplete="new-password" minlength="12" required></label>
        <label>Confirmation<input type="password" name="confirm" autocomplete="new-password" minlength="12" required></label>
        <div class="alert error hidden" id="fpw-err"></div>
        <div class="actions"><button class="btn primary">Changer et continuer</button><button class="btn" type="button" id="fpw-out">Déconnexion</button></div>
      </form></div></div>`;
    const f = $('#fpw', root);
    const err = (m) => { $('#fpw-err', root).textContent = m; $('#fpw-err', root).classList.remove('hidden'); };
    $('#fpw-out', root).onclick = async () => { try { await api('POST', '/auth/logout'); } catch { /* ignore */ } location.reload(); };
    f.onsubmit = async (e) => {
      e.preventDefault();
      if (f.new.value !== f.confirm.value) return err('Les deux mots de passe ne correspondent pas.');
      try {
        await api('POST', '/me/password', { current: f.current.value, new: f.new.value });
      } catch (x) { return err(x.message); }
      root.innerHTML = '';
      S.user.must_change_password = false;
      resolve();
    };
  });
}

async function enterApp() {
  $('#login').classList.add('hidden');
  if (S.user.must_change_password) await forcePasswordChange();
  $('#app').classList.remove('hidden');
  const roleLbl = { admin: 'Administrateur', operator: 'Opérateur', viewer: 'Lecture seule' }[S.user.role];
  $('#whoami').innerHTML = `<b>${esc(S.user.display_name || S.user.username)}</b><br>${roleLbl} · ${esc(S.user.source)}`;
  $$('#nav a[data-min-role]').forEach((a) => a.classList.toggle('hidden', !can(a.dataset.minRole)));
  try { S.settings = await api('GET', '/settings'); } catch { /* ignore */ }
  route();
}

// ---------------------------------------------------------------------------
// Routage
// ---------------------------------------------------------------------------
const ROUTES = [
  [/^#\/dashboard$/, pageDashboard],
  [/^#\/hosts$/, pageHosts],
  [/^#\/hosts\/([\w-]+)$/, pageHost],
  [/^#\/groups$/, pageGroups],
  [/^#\/groups\/(\d+)$/, pageGroup],
  [/^#\/policies$/, pagePolicies],
  [/^#\/software$/, pageSoftware],
  [/^#\/jobs$/, pageJobs],
  [/^#\/jobs\/(\d+)$/, pageJob],
  [/^#\/logs$/, pageLogs],
  [/^#\/users$/, pageUsers],
  [/^#\/settings$/, pageSettings],
];

async function route() {
  if (!S.user) return;
  clearInterval(S.timer);
  let h = location.hash.split('?')[0] || '#/dashboard';
  if (h === '#/' || h === '#' || h.startsWith('#/login')) h = '#/dashboard';
  const top = h.split('/')[1];
  $$('#nav a').forEach((a) => a.classList.toggle('active', a.dataset.route === top));
  for (const [re, fn] of ROUTES) {
    const m = h.match(re);
    if (m) {
      S.route = h;
      try { await fn(...m.slice(1)); } catch (e) { if (S.user) $('#main').innerHTML = `<div class="alert error">${esc(e.message)}</div>`; }
      return;
    }
  }
  location.hash = '#/dashboard';
}
window.addEventListener('hashchange', route);

function autoRefresh(fn, ms = 15000) {
  const r = S.route;
  S.timer = setInterval(() => { if (S.route === r && document.visibilityState === 'visible' && !$('#modal-root').innerHTML) fn(); }, ms);
}

const main = () => $('#main');

// ---------------------------------------------------------------------------
// Dashboard
// ---------------------------------------------------------------------------
async function pageDashboard() {
  const render = async () => {
    const d = await api('GET', '/dashboard');
    const max = Math.max(1, ...d.daily.map((x) => x.applied));
    const days = [];
    for (let i = 13; i >= 0; i--) {
      const dt = new Date(Date.now() - i * 86400000).toISOString().slice(0, 10);
      days.push(d.daily.find((x) => x.date === dt) || { date: dt, applied: 0, failed: 0 });
    }
    main().innerHTML = `
      <div class="page-head"><div><h1>Dashboard</h1><div class="sub muted">Vue d'ensemble du parc — actualisée automatiquement</div></div>
        <div class="actions">${can('operator') ? '<a class="btn primary" href="#/hosts?add=1">+ Ajouter un host</a>' : ''}</div></div>
      <div class="grid kpis">
        <a class="kpi accent" href="#/hosts"><div class="label">Hosts</div><div class="value">${d.hosts_total}</div><div class="hint">${d.by_os.debian || 0} Debian · ${d.by_os.windows || 0} Windows</div></a>
        <a class="kpi ok" href="#/hosts?state=online"><div class="label">En ligne</div><div class="value">${d.hosts_online}</div><div class="hint">${d.hosts_offline} hors ligne · ${d.hosts_pending} en attente</div></a>
        <a class="kpi err" href="#/hosts?state=error"><div class="label">Hosts en erreur</div><div class="value">${d.hosts_error}</div><div class="hint">dernier patch en échec${d.hosts_disk_low ? ` · <b>${d.hosts_disk_low} disque(s) presque plein(s)</b>` : ''}</div></a>
        <div class="kpi warn"><div class="label">MAJ en attente</div><div class="value">${d.updates_pending}</div><div class="hint">${d.updates_security} de sécurité · ${d.hosts_with_updates} host(s)</div></div>
        <div class="kpi ok"><div class="label">MAJ effectuées (30 j)</div><div class="value">${d.updates_applied_30d}</div><div class="hint">${d.updates_applied_total} au total · ${d.patch_jobs_30d} patch(s)</div></div>
        <div class="kpi"><div class="label">Redémarrage requis</div><div class="value">${d.hosts_reboot_required}</div><div class="hint">${d.jobs_failed_7d} job(s) en échec (7 j)</div></div>
      </div>
      <div class="grid two">
        <div class="panel"><div class="page-head" style="margin:0 0 6px"><h2 style="margin:0">Mises à jour appliquées — 14 derniers jours</h2>
          <div class="legend"><span><i style="background:var(--accent)"></i>appliquées</span><span><i style="background:var(--err)"></i>jobs en échec</span></div></div>
          <div class="chart">${days.map((x) => `<div class="bar" title="${x.date} : ${x.applied} MAJ, ${x.failed} échec(s)">
            <span class="val">${x.applied || ''}</span>
            <div class="fill" style="height:${Math.round((x.applied / max) * 120)}px"></div>
            ${x.failed ? `<div class="fill failed" style="height:${Math.min(30, 6 * x.failed)}px"></div>` : ''}
            <span class="lbl">${x.date.slice(8, 10)}/${x.date.slice(5, 7)}</span></div>`).join('')}</div>
        </div>
        <div class="panel flush"><h2>Hosts en erreur</h2>${d.error_hosts.length ? `<table><tbody>${d.error_hosts.map((h) => `
            <tr class="clickable" data-href="#/hosts/${esc(h.id)}"><td><b>${esc(h.name)}</b><div class="small muted">${esc(h.error || '')}</div></td><td class="small muted">${fmtDate(h.at)}</td></tr>`).join('')}</tbody></table>`
            : '<div class="empty">Aucun host en erreur ✔</div>'}</div>
      </div>
      <div class="grid half" style="margin-top:16px">
        <div class="panel flush"><h2>Derniers jobs</h2>${d.recent_jobs.length ? `<table><thead><tr><th>Host</th><th>Type</th><th>Statut</th><th class="num">MAJ</th><th>Date</th></tr></thead><tbody>
          ${d.recent_jobs.map((j) => `<tr class="clickable" data-href="#/jobs/${j.id}"><td>${esc(j.host_name)}</td><td>${KIND[j.kind]} <span class="muted small">${TRIGGER[j.trigger] || ''}</span></td>
          <td>${jobPill(j.status)}</td><td class="num">${j.applied_count || ''}</td><td class="small muted">${fmtDate(j.at)}</td></tr>`).join('')}</tbody></table>` : '<div class="empty">Aucun job pour le moment</div>'}</div>
        <div class="panel flush"><h2>Hosts avec le plus de MAJ en attente</h2>${d.top_hosts.length ? `<table><tbody>
          ${d.top_hosts.map((h) => `<tr class="clickable" data-href="#/hosts/${esc(h.id)}"><td>${osIcon(h.os)}</td><td><b>${esc(h.name)}</b></td>
          <td class="num"><span class="badge warn">${h.pending}</span> ${h.security ? `<span class="badge err" title="sécurité">${h.security}</span>` : ''}</td></tr>`).join('')}</tbody></table>` : '<div class="empty">Tout est à jour ✔</div>'}</div>
      </div>`;
    bindRows();
  };
  await render();
  autoRefresh(render);
}

function bindRows(root = document) {
  $$('tr[data-href]', root).forEach((tr) => tr.addEventListener('click', (e) => {
    if (e.target.closest('input,button,a,select')) return;
    location.hash = tr.dataset.href;
  }));
}

// ---------------------------------------------------------------------------
// Hosts
// ---------------------------------------------------------------------------
async function loadGroups() {
  S.groups = await api('GET', '/groups');
  return S.groups;
}
const groupOptions = (sel, empty = 'Aucun groupe') =>
  `<option value="">${empty}</option>` + S.groups.map((g) => `<option value="${g.id}" ${String(sel) === String(g.id) ? 'selected' : ''}>${esc(g.name)}</option>`).join('');

async function pageHosts() {
  await loadGroups();
  const params = new URLSearchParams(location.hash.split('?')[1] || '');
  main().innerHTML = `
    <div class="page-head"><div><h1>Hosts</h1><div class="sub muted">Machines gérées par un agent Homeostat</div></div>
      <div class="actions">${can('operator') ? '<button class="btn primary" id="add-host">+ Ajouter un host</button>' : ''}</div></div>
    <div class="toolbar">
      <input type="search" id="f-search" placeholder="Rechercher (nom, hostname, IP)…">
      <select id="f-os"><option value="">Tous les OS</option><option value="debian">Debian</option><option value="windows">Windows</option></select>
      <select id="f-group">${groupOptions('', 'Tous les groupes')}</select>
      <select id="f-state"><option value="">Tous les états</option><option value="online">En ligne</option><option value="offline">Hors ligne</option><option value="error">En erreur</option><option value="pending">Enrôlement en attente</option></select>
    </div>
    <div id="bulk" class="bulkbar hidden"><b id="bulk-n"></b>
      <button class="btn small" data-bulk="scan">Scanner</button><button class="btn small primary" data-bulk="upgrade">Patcher</button>
      <button class="btn small danger" data-bulk="reboot">Redémarrer</button></div>
    <div class="panel flush"><div class="table-wrap" id="hosts-table"></div></div>`;
  if (params.get('state')) $('#f-state').value = params.get('state');
  const sel = new Set();
  const render = async () => {
    const q = new URLSearchParams({ search: $('#f-search').value, os: $('#f-os').value, state: $('#f-state').value });
    if ($('#f-group').value) q.set('group', $('#f-group').value);
    const hosts = await api('GET', '/hosts?' + q);
    $('#hosts-table').innerHTML = hosts.length ? `<table><thead><tr>
      ${can('operator') ? '<th style="width:30px"><input type="checkbox" id="sel-all"></th>' : ''}
      <th>Nom</th><th>OS</th><th>Groupe</th><th>État</th><th class="num">MAJ</th><th>Reboot</th><th>Dernier contact</th><th>Agent</th></tr></thead><tbody>
      ${hosts.map((h) => `<tr class="clickable" data-href="#/hosts/${h.id}">
        ${can('operator') ? `<td><input type="checkbox" class="sel" value="${h.id}" ${sel.has(h.id) ? 'checked' : ''} ${h.status !== 'active' ? 'disabled' : ''}></td>` : ''}
        <td><b>${esc(h.name)}</b><div class="small muted">${esc(h.hostname || '')} ${esc(JSON.parse(h.ip_addresses || '[]').slice(0, 2).join(', '))}</div></td>
        <td>${osIcon(h.os)}<div class="small muted">${esc(h.os_name || '')}</div></td>
        <td>${esc(h.group_name || '—')}</td>
        <td>${statePill(h.state)}${h.active_jobs ? ' <span class="pill accent nodot"><span class="spin"></span>job</span>' : ''}${h.disk_alerts && h.disk_alerts.length ? ` <span class="pill warn nodot" title="${esc(h.disk_alerts.join(' ; '))}">disque</span>` : ''}${failedUnits(h).length ? ` <span class="pill warn nodot" title="${esc(failedUnits(h).join(', '))}">services</span>` : ''}${h.reboot_late ? ' <span class="pill warn nodot" title="Redémarrage lancé, machine pas revenue dans le délai">redémarrage</span>' : ''}</td>
        <td class="num">${h.status !== 'active' || !h.last_inventory_at ? '<span class="muted">—</span>' : h.pending_updates ? `<span class="badge warn">${h.pending_updates}</span>` : '<span class="badge ok">0</span>'}
          ${h.security_updates ? `<span class="badge err" title="dont sécurité">${h.security_updates}</span>` : ''}</td>
        <td>${h.reboot_required ? '<span class="pill warn">requis</span>' : '—'}</td>
        <td class="small">${h.status === 'pending' ? 'expire ' + fmtDate(h.enroll_expires_at) : ago(h.last_seen)}</td>
        <td class="small muted">${esc(h.agent_version || '')}</td></tr>`).join('')}</tbody></table>`
      : '<div class="empty">Aucun host. Cliquez sur « Ajouter un host » pour enrôler votre première machine.</div>';
    bindRows($('#hosts-table'));
    const upd = () => { $('#bulk').classList.toggle('hidden', !sel.size); $('#bulk-n').textContent = `${sel.size} host(s) sélectionné(s)`; };
    $$('.sel').forEach((c) => c.addEventListener('change', () => { c.checked ? sel.add(c.value) : sel.delete(c.value); upd(); }));
    const all = $('#sel-all');
    if (all) all.addEventListener('change', () => { $$('.sel:not(:disabled)').forEach((c) => { c.checked = all.checked; all.checked ? sel.add(c.value) : sel.delete(c.value); }); upd(); });
    upd();
  };
  ['#f-os', '#f-group', '#f-state'].forEach((s) => $(s).addEventListener('change', render));
  let deb;
  $('#f-search').addEventListener('input', () => { clearTimeout(deb); deb = setTimeout(render, 250); });
  $$('[data-bulk]').forEach((b) => b.addEventListener('click', async () => {
    const action = b.dataset.bulk;
    if (action !== 'scan' && !(await confirmBox('Action groupée', `Lancer « ${KIND[action]} » sur ${sel.size} host(s) ?`, action === 'reboot'))) return;
    const r = await run(() => api('POST', '/hosts/bulk', { host_ids: [...sel], action }));
    toast(`${r.created.length} job(s) créé(s)${r.skipped.length ? `, ${r.skipped.length} ignoré(s)` : ''}`, 'ok');
    sel.clear(); render();
  }));
  if ($('#add-host')) $('#add-host').onclick = () => addHostModal(render);
  await render();
  if (params.get('add') && can('operator')) addHostModal(render);
  autoRefresh(render, 20000);
}

function enrollView(name, os, e) {
  const cmd = os === 'windows' ? e.commands.windows : e.commands.debian;
  return `<div class="alert ok">Host <b>${esc(name)}</b> créé. Exécutez la commande ci-dessous sur la machine
      (${os === 'windows' ? '<b>PowerShell en administrateur</b>' : 'en <b>root</b> ou via <b>sudo</b>'}).</div>
    <div class="codebox"><pre>${esc(cmd)}</pre>${copyBtn(cmd)}</div>
    <p class="small muted">Jeton à usage unique, valable jusqu'au <b>${fmtDate(e.expires_at)}</b>. Le script vérifie l'identité du serveur
      (empreinte épinglée) puis l'agent génère sa clé localement et obtient un certificat client (mTLS) sur le port 7171.</p>
    <details><summary class="small">Installation manuelle</summary>
      <div class="dl small" style="margin-top:10px">
        <dt>Serveur</dt><dd class="mono">${esc(e.commands.server_url)}</dd>
        <dt>Jeton</dt><dd class="mono">${esc(e.token)}</dd>
        <dt>Empreinte CA</dt><dd class="mono">${esc(e.commands.ca_fingerprint)}</dd>
        <dt>Commande</dt><dd class="mono">homeostat-agent enroll --server ${esc(e.commands.server_url)} --token ${esc(e.token)} --ca-fingerprint ${esc(e.commands.ca_fingerprint)}</dd>
      </div></details>`;
}

function addHostModal(onDone) {
  const m = modal('Ajouter un host', `
    <form id="add-form">
      <label>Nom affiché<input name="name" required placeholder="ex : srv-web-01" autofocus></label>
      <div style="font-weight:600;margin-bottom:6px">Système d'exploitation</div>
      <div class="os-choice">
        <label><input type="radio" name="os" value="debian" checked><span class="os-ico debian">◉</span><div><b>Debian</b><div class="small muted">Debian 13 (Trixie) — apt</div></div></label>
        <label><input type="radio" name="os" value="windows"><span class="os-ico windows">⊞</span><div><b>Windows</b><div class="small muted">10 / 11 / Server — WU + winget</div></div></label>
      </div>
      <label>Groupe<select name="group_id">${groupOptions('')}</select></label>
      <label>Notes<textarea name="notes" placeholder="Rôle, responsable, contraintes de redémarrage…"></textarea></label>
    </form>`, { foot: '<button class="btn" data-close>Annuler</button><button class="btn primary" id="add-ok">Créer et générer la commande</button>' });
  $('#add-ok', m.root).onclick = async () => {
    const f = new FormData($('#add-form', m.root));
    if (!f.get('name')) return toast('Nom requis', 'err');
    const r = await run(() => api('POST', '/hosts', {
      name: f.get('name'), os: f.get('os'), group_id: f.get('group_id') ? +f.get('group_id') : null, notes: f.get('notes'),
    }));
    $('.modal-body', m.root).innerHTML = enrollView(r.host.name, r.host.os, r.enroll);
    $('.modal-foot', m.root).innerHTML = `<a class="btn" href="#/hosts/${r.host.id}">Voir le host</a><button class="btn primary" id="done">Terminer</button>`;
    $('#done', m.root).onclick = m.close;
    $('.modal-foot a', m.root).onclick = m.close;
    if (onDone) onDone();
  };
}

const fmtBytes = (b) => (b >= 10 * 2 ** 30 ? `${Math.round(b / 2 ** 30)} Gio` : b >= 2 ** 30 ? `${(b / 2 ** 30).toFixed(1)} Gio` : `${Math.round(b / 2 ** 20)} Mio`);
function diskList(h) {
  const d = JSON.parse(h.disks || '[]');
  if (!d.length) return '—';
  return d.map((x) => {
    const low = (h.disk_alerts || []).some((a) => a.startsWith(x.mount + ' :'));
    return `<span class="${low ? 'pill warn nodot' : ''}"><span class="mono">${esc(x.mount)}</span> ${fmtBytes(x.free_bytes)} / ${fmtBytes(x.total_bytes)}</span>`;
  }).join(' &nbsp; ');
}

const failedUnits = (h) => JSON.parse(h.failed_units || '[]');
function rebootCheck(h) {
  if (h.reboot_pending_since) return `lancé le ${fmtDate(h.reboot_pending_since)}, retour attendu`;
  const c = h.reboot_check ? JSON.parse(h.reboot_check) : null;
  if (!c) return '—';
  return `${fmtDate(c.boot_time)} <span class="muted small">vérifié en ${esc(c.minutes)} min, ${c.failed_units.length ? `${esc(c.failed_units.length)} service(s) en échec` : 'aucun service en échec'}</span>`;
}

async function pageHost(id) {
  await loadGroups();
  let tab = sessionStorage.getItem('hostTab') || 'updates';
  const render = async () => {
    const { host: h, policy, policy_source, next_run } = await api('GET', `/hosts/${id}`);
    const ips = JSON.parse(h.ip_addresses || '[]');
    const warns = JSON.parse(h.warnings || '[]');
    main().innerHTML = `
      <div class="page-head"><div><div class="small"><a href="#/hosts">← Hosts</a></div>
        <h1>${esc(h.name)} ${statePill(h.state)}</h1><div class="sub muted">${osIcon(h.os)} · ${esc(h.os_name || 'inventaire non reçu')}</div></div>
        <div class="actions">${can('operator') && h.status === 'active' ? `
          <button class="btn" data-act="scan">Scanner</button>
          <button class="btn primary" data-act="upgrade">Patcher maintenant</button>
          <button class="btn danger" data-act="reboot">Redémarrer</button>
          ${h.os === 'debian' ? '<button class="btn" data-act="repair" title="Aperçu puis réparation d\'un système de paquets cassé (dpkg --configure -a, apt-get -f install)">Réparer</button>' : ''}` : ''}
          ${can('operator') ? `<button class="btn" id="regen">${h.status === 'pending' ? 'Commande d\'installation' : 'Réenrôler'}</button>
          <button class="btn danger" id="del">Supprimer</button>` : ''}</div></div>
      ${h.last_patch_status === 'failed' ? `<div class="alert error"><b>Dernier patch en échec</b> (${fmtDate(h.last_patch_at)}) : ${esc(h.last_patch_error || '')}</div>` : ''}
      ${h.update_error ? `<div class="alert error"><b>Liste des mises à jour non rafraîchie depuis le ${fmtDate(h.update_error_since)}</b> — dernière liste connue affichée.<br>${esc(h.update_error)}</div>` : ''}
      ${h.disk_alerts && h.disk_alerts.length ? `<div class="alert warn"><b>Disque presque plein</b> — un patch risque d'échouer faute de place :<br>${h.disk_alerts.map(esc).join('<br>')}</div>` : ''}
      ${h.reboot_late ? `<div class="alert error"><b>Redémarrage non confirmé</b> — lancé le ${fmtDate(h.reboot_pending_since)}${h.reboot_job_id ? ` (job #${esc(h.reboot_job_id)})` : ''}, ${h.state === 'offline' ? 'la machine n\'est pas revenue' : 'la machine répond mais n\'a pas redémarré'}.</div>` : ''}
      ${failedUnits(h).length ? `<div class="alert warn"><b>Service(s) en échec</b> : <span class="mono">${failedUnits(h).map(esc).join(', ')}</span></div>` : ''}
      ${warns.length ? `<div class="alert warn">${warns.map(esc).join('<br>')}</div>` : ''}
      ${h.status === 'pending' ? '<div class="alert warn">Agent pas encore enrôlé : exécutez la commande d\'installation sur la machine.</div>' : ''}
      <div class="grid two">
        <div class="panel"><dl class="dl">
          <dt>Hostname</dt><dd>${esc(h.hostname || '—')}</dd>
          <dt>Adresses IP</dt><dd class="mono">${esc(ips.join(', ') || '—')}</dd>
          <dt>Version OS</dt><dd>${esc(h.os_version || '—')} <span class="muted">(${esc(h.arch || '')})</span></dd>
          <dt>Noyau</dt><dd class="mono">${esc(h.kernel || '—')}</dd>
          <dt>Agent</dt><dd>${esc(h.agent_version || '—')}</dd>
          <dt>Dernier contact</dt><dd>${ago(h.last_seen)} <span class="muted small">${fmtDate(h.last_seen)}</span></dd>
          <dt>Dernier inventaire</dt><dd>${fmtDate(h.last_inventory_at)}</dd>
          <dt>Redémarrage requis</dt><dd>${h.reboot_required ? '<span class="pill warn">oui</span>' : 'non'}</dd>
          <dt>Dernier redémarrage</dt><dd>${rebootCheck(h)}</dd>
          <dt>Espace libre</dt><dd>${diskList(h)}</dd>
          <dt>Groupe</dt><dd>${can('operator') ? `<select id="grp">${groupOptions(h.group_id)}</select>` : esc(h.group_name || '—')}</dd>
        </dl></div>
        <div class="panel"><h3>Politique de mise à jour</h3>
          <p><b>${esc(policySummary(policy))}</b></p>
          <p class="small muted">Source : ${policy_source === 'host' ? 'spécifique à ce host' : policy_source === 'group' ? 'héritée du groupe' : 'politique globale'}
            ${next_run ? `<br>Prochaine exécution : <b>${fmtDate(next_run)}</b>` : ''}
            <br>Redémarrage : ${{ never: 'jamais', if_required: 'si nécessaire', always: 'toujours' }[policy.reboot]}
            ${h.os === 'debian' ? `<br>Nettoyage après patch : ${policy.autoremove ? 'oui (apt-get autoremove)' : 'non'}` : ''}
            <br>Bannies : ${blockedList(policy.blocked).length ? blockedList(policy.blocked).map((b) => `<span class="pill nodot">${esc(BLOCK_LABEL[b] || b)}</span>`).join(' ') : '<span class="muted">aucune catégorie</span>'}
            ${policy.exclusions ? `<br>Exclusions : <span class="mono">${esc(policy.exclusions)}</span>` : ''}</p>
          <label>Notes<textarea id="notes" ${can('operator') ? '' : 'disabled'}>${esc(h.notes)}</textarea></label>
        </div>
      </div>
      <div class="tabs">
        <button data-tab="updates">Mises à jour (${h.pending_updates}${h.banned_updates ? ` + ${h.banned_updates} bannie${h.banned_updates > 1 ? 's' : ''}` : ''}${h.held_updates ? ` + ${h.held_updates} retenue${h.held_updates > 1 ? 's' : ''}` : ''})</button>
        <button data-tab="packages">Applications installées (${h.package_count})</button>
        <button data-tab="jobs">Historique</button>
        <button data-tab="policy">Politique</button>
      </div>
      <div id="tab"></div>`;
    $$('.tabs button').forEach((b) => {
      b.classList.toggle('active', b.dataset.tab === tab);
      b.onclick = () => { tab = b.dataset.tab; sessionStorage.setItem('hostTab', tab); $$('.tabs button').forEach((x) => x.classList.toggle('active', x === b)); renderTab(h); };
    });
    $$('[data-act]').forEach((b) => (b.onclick = () => hostAction(h, b.dataset.act, render)));
    if ($('#grp')) $('#grp').onchange = (e) => run(() => api('PATCH', `/hosts/${id}`, { group_id: e.target.value ? +e.target.value : null }), 'Groupe mis à jour').then(render);
    if ($('#notes') && can('operator')) $('#notes').onchange = (e) => run(() => api('PATCH', `/hosts/${id}`, { notes: e.target.value }), 'Notes enregistrées');
    if ($('#del')) $('#del').onclick = async () => {
      if (!(await confirmBox('Supprimer le host', `Supprimer <b>${esc(h.name)}</b> ? Son certificat agent sera révoqué et son historique effacé.`))) return;
      await run(() => api('DELETE', `/hosts/${id}`), 'Host supprimé');
      location.hash = '#/hosts';
    };
    if ($('#regen')) $('#regen').onclick = async () => {
      if (h.status === 'active' && !(await confirmBox('Réenrôler', 'Générer un nouveau jeton ? L\'agent actuel reste fonctionnel jusqu\'au réenrôlement (option --force).', false))) return;
      const e = await run(() => api('POST', `/hosts/${id}/token`));
      const m = modal('Commande d\'installation', enrollView(h.name, h.os, e), { wide: true });
      void m;
    };
    renderTab(h);
  };

  const renderTab = async (h) => {
    const el = $('#tab');
    if (tab === 'updates') {
      const [ups, bans] = await Promise.all([api('GET', `/hosts/${id}/updates`), api('GET', `/hosts/${id}/bans`)]);
      const op = can('operator');
      const banId = (u) => (u.source === 'windows_update' && u.kb ? u.kb.split(',')[0].trim() : u.id);
      const banOf = (u) => bans.find((b) => [u.id, u.name, ...(u.kb || '').split(',').map((k) => k.trim())].some((x) => x && x.toLowerCase() === b.pattern.toLowerCase()));
      const cats = (u) => (u.categories || []).map((c) => `<span class="pill nodot small">${esc(c.label)}</span>`).join(' ');
      el.innerHTML = `
        ${op && ups.length ? '<div class="toolbar"><button class="btn primary small" id="inst-sel" disabled>Installer la sélection</button><span class="small muted">Les MAJ bannies ne sont jamais installées, même sélectionnées.</span></div>' : ''}
        ${ups.length ? `<div class="panel flush"><div class="table-wrap"><table><thead><tr>${op ? '<th style="width:30px"><input type="checkbox" id="u-all"></th>' : ''}
        <th>Mise à jour</th><th>Source</th><th>Version actuelle</th><th>Nouvelle version</th><th>Type</th>${op ? '<th></th>' : ''}</tr></thead><tbody>
        ${ups.map((u) => { const own = banOf(u); return `<tr class="${u.banned ? 'banned' : ''}">${op ? `<td>${u.banned ? '' : `<input type="checkbox" class="u-sel" value="${esc(u.id)}">`}</td>` : ''}
          <td><b>${esc(u.name)}</b>${u.kb ? ` <span class="muted small">${esc(u.kb)}</span>` : ''} ${cats(u)}
            ${u.held ? '<div class="small"><span class="pill warn nodot">retenue sur la machine</span> <span class="muted">apt-mark hold : jamais installée par Homeostat (<code>apt-mark unhold</code> sur la machine pour la libérer)</span></div>'
              : u.banned ? `<div class="small"><span class="pill err nodot">bannie</span> <span class="muted">${esc(u.banned)}</span></div>` : ''}</td>
          <td>${SOURCE[u.source] || esc(u.source)}${u.origin ? `<div class="muted small">${esc(u.origin)}</div>` : ''}</td>
          <td class="mono">${esc(u.current_version || '')}</td><td class="mono">${esc(u.new_version || '')}</td>
          <td>${u.security ? `<span class="pill err">Sécurité${u.severity && u.source !== 'apt' ? ' · ' + esc(u.severity) : ''}</span>` : '<span class="pill">Standard</span>'}</td>
          ${op ? `<td class="num">${u.held ? '' : own ? `<button class="btn small" data-unban="${own.id}">Autoriser</button>`
            : u.banned ? '' : `<button class="btn small" data-ban="${esc(banId(u))}" data-name="${esc(u.name)}">Bannir</button>`}</td>` : ''}</tr>`; }).join('')}
        </tbody></table></div></div>` : '<div class="panel empty">Aucune mise à jour en attente ✔</div>'}
        <div class="panel" style="margin-top:16px"><h3>Bannissements propres à ce host</h3>
          <p class="small muted">Nom ou Id de paquet, Id winget, ou KB ; <code>*</code> en fin = préfixe. S'ajoute aux catégories et exclusions de la politique (onglet Politique).</p>
          ${bans.length ? `<table><thead><tr><th>Motif</th><th>Note</th><th>Par</th><th>Le</th>${op ? '<th></th>' : ''}</tr></thead><tbody>
            ${bans.map((b) => `<tr><td class="mono">${esc(b.pattern)}</td><td class="small">${esc(b.note)}</td><td class="small">${esc(b.created_by)}</td>
              <td class="small">${fmtDate(b.created_at)}</td>${op ? `<td class="num"><button class="btn small" data-unban="${b.id}">Retirer</button></td>` : ''}</tr>`).join('')}</tbody></table>`
            : '<p class="muted">Aucun.</p>'}
          ${op ? `<form id="ban-form" class="form-row" style="margin-top:10px"><label>Motif<input name="pattern" required maxlength="200" placeholder="ex : firefox*, Mozilla.Firefox, KB5034441"></label>
            <label>Note<input name="note" maxlength="300" placeholder="raison (facultatif)"></label>
            <div style="align-self:end"><button class="btn" type="submit">Bannir</button></div></form>` : ''}
        </div>`;
      const ban = async (pattern, note) => { await run(() => api('POST', `/hosts/${id}/bans`, { pattern, note }), `« ${pattern} » banni sur ce host`); render(); };
      $$('[data-ban]', el).forEach((b) => (b.onclick = async () => {
        if (!(await confirmBox('Bannir la mise à jour', `Ne plus jamais installer <b>${esc(b.dataset.name)}</b> (<span class="mono">${esc(b.dataset.ban)}</span>) sur ce host ? Réversible à tout moment.`, false))) return;
        ban(b.dataset.ban, '');
      }));
      $$('[data-unban]', el).forEach((b) => (b.onclick = async () => { await run(() => api('DELETE', `/hosts/${id}/bans/${b.dataset.unban}`), 'Bannissement retiré'); render(); }));
      if ($('#ban-form')) $('#ban-form').onsubmit = (e) => { e.preventDefault(); const f = e.target; ban(f.pattern.value.trim(), f.note.value.trim()); };
      const btn = $('#inst-sel');
      if (btn) {
        const upd = () => { const n = $$('.u-sel:checked').length; btn.disabled = !n; btn.textContent = n ? `Installer la sélection (${n})` : 'Installer la sélection'; };
        $$('.u-sel').forEach((c) => c.addEventListener('change', upd));
        $('#u-all').onchange = (e) => { $$('.u-sel').forEach((c) => (c.checked = e.target.checked)); upd(); };
        btn.onclick = async () => {
          const only = $$('.u-sel:checked').map((c) => c.value);
          await run(() => api('POST', `/hosts/${id}/actions`, { action: 'upgrade', only }), `Patch de ${only.length} élément(s) demandé`);
          tab = 'jobs'; render();
        };
      }
    } else if (tab === 'packages') {
      el.innerHTML = `<div class="toolbar"><input type="search" id="p-q" placeholder="Filtrer les applications…">
        <select id="p-src"><option value="">Toutes sources</option>${h.os === 'windows' ? '<option value="registry">Registre</option>' : '<option value="apt">APT</option>'}</select></div>
        <div class="panel flush"><div class="table-wrap" id="p-list"></div></div>`;
      const load = async () => {
        const q = new URLSearchParams({ search: $('#p-q').value, source: $('#p-src').value });
        const ps = await api('GET', `/hosts/${id}/packages?${q}`);
        $('#p-list').innerHTML = ps.length ? `<table><thead><tr><th>Nom</th><th>Version</th><th>Éditeur / mainteneur</th><th>Arch.</th><th>Source</th></tr></thead><tbody>
          ${ps.map((p) => `<tr><td><b>${esc(p.name)}</b>${p.user ? ` <span class="pill warn nodot small" title="Installée pour ce seul utilisateur : non mise à jour par Homeostat (winget tourne en SYSTEM)">utilisateur ${esc(p.user)}</span>` : ''}</td><td class="mono">${esc(p.version)}</td><td class="small muted">${esc(p.publisher || '')}</td>
          <td class="small">${esc(p.arch || '')}</td><td class="small">${SOURCE[p.source] || esc(p.source)}</td></tr>`).join('')}</tbody></table>`
          : '<div class="empty">Aucune application (inventaire non reçu ?)</div>';
      };
      let deb;
      $('#p-q').oninput = () => { clearTimeout(deb); deb = setTimeout(load, 250); };
      $('#p-src').onchange = load;
      await load();
    } else if (tab === 'jobs') {
      const jobs = await api('GET', `/jobs?host=${id}&limit=100`);
      el.innerHTML = jobsTable(jobs, false);
      bindJobRows(el);
    } else if (tab === 'policy') {
      const own = await api('GET', `/policies/host/${id}`);
      el.innerHTML = `<div class="panel">${own ? '<div class="alert">Politique <b>spécifique</b> à ce host (prioritaire sur le groupe et la politique globale).</div>'
        : `<div class="alert">Ce host <b>hérite</b> de la politique ${h.group_name ? `du groupe <b>${esc(h.group_name)}</b>` : '<b>globale</b>'}. Enregistrer ci-dessous crée une politique spécifique.</div>`}
        <div id="pol"></div></div>`;
      policyEditor($('#pol'), own || (await api('GET', `/hosts/${id}`)).policy, {
        save: (p) => api('PUT', `/policies/host/${id}`, p),
        reset: own ? () => api('DELETE', `/policies/host/${id}`) : null,
        os: h.os,
        after: render,
      });
    }
  };
  await render();
  autoRefresh(async () => { if (tab !== 'policy' && tab !== 'packages') await render(); }, 20000);
}

async function hostAction(h, act, after) {
  if (act === 'repair') {
    if (!(await confirmBox('Réparer les paquets', `Lancer un <b>aperçu</b> de réparation sur <b>${esc(h.name)}</b> ? Rien n'est modifié : la réparation ne s'applique qu'après validation de l'aperçu (paquets installés et <b>supprimés</b>).`, false))) return;
    const r = await run(() => api('POST', `/hosts/${h.id}/actions`, { action: 'repair' }), 'Aperçu de réparation demandé');
    if (r && r.job_id) location.hash = `#/jobs/${r.job_id}`;
    return;
  }
  if (act === 'upgrade') {
    const m = modal(`Patcher ${h.name}`, `
      <p>Les mises à jour seront appliquées immédiatement selon les options ci-dessous (par défaut celles de la politique).</p>
      <label>Portée<select id="a-scope"><option value="">Selon la politique</option><option value="all">Toutes les mises à jour</option><option value="security">Sécurité uniquement</option></select></label>
      <label>Redémarrage<select id="a-reboot"><option value="">Selon la politique</option><option value="never">Jamais</option><option value="if_required">Si nécessaire</option><option value="always">Toujours</option></select></label>`,
    { foot: '<button class="btn" data-close>Annuler</button><button class="btn primary" id="a-ok">Lancer le patch</button>' });
    $('#a-ok', m.root).onclick = async () => {
      const body = { action: 'upgrade' };
      if ($('#a-scope', m.root).value) body.scope = $('#a-scope', m.root).value;
      if ($('#a-reboot', m.root).value) body.reboot = $('#a-reboot', m.root).value;
      await run(() => api('POST', `/hosts/${h.id}/actions`, body), 'Patch demandé');
      m.close(); after();
    };
    return;
  }
  if (act === 'reboot' && !(await confirmBox('Redémarrer', `Redémarrer <b>${esc(h.name)}</b> dans 60 secondes ?`))) return;
  await run(() => api('POST', `/hosts/${h.id}/actions`, { action: act }), act === 'scan' ? 'Scan demandé' : 'Redémarrage demandé');
  after();
}

// ---------------------------------------------------------------------------
// Éditeur de politique (global / groupe / host)
// ---------------------------------------------------------------------------
function policyEditor(el, p, { save, reset, os, after }) {
  p = p || { mode: 'manual', days: '1,2,3,4,5,6,7', time: '03:00', timezone: 'Europe/Paris', update_scope: 'all', reboot: 'never', exclusions: '', sources: '', scan_interval: 60, blocked: 'drivers' };
  const blocked = blockedList(p.blocked);
  const days = p.days.split(',').map(Number);
  const srcs = p.sources ? p.sources.split(',') : [];
  const tzs = (S.settings && S.settings.timezones) || ['Europe/Paris', 'UTC'];
  const srcOpts = [['apt', 'APT (Debian)'], ['windows_update', 'Windows Update'], ['winget', 'winget']]
    .filter(([k]) => !os || (os === 'debian' ? k === 'apt' : k !== 'apt'));
  const ro = !can('operator');
  el.innerHTML = `<form class="pol-form">
    <div style="font-weight:600;margin-bottom:6px">Déclenchement des mises à jour</div>
    <div class="seg">${Object.entries(MODE).map(([k, v]) => `<label><input type="radio" name="mode" value="${k}" ${p.mode === k ? 'checked' : ''}>${v}</label>`).join('')}</div>
    <p class="small muted mode-help"></p>
    <div class="sched">
      <div style="font-weight:600;margin-bottom:6px">Jours</div>
      <div class="checks">${DAYS.map((d, i) => `<label class="inline"><input type="checkbox" name="day" value="${i + 1}" ${days.includes(i + 1) ? 'checked' : ''}>${d}</label>`).join('')}</div>
      <div class="form-row"><label>Heure<input type="time" name="time" value="${esc(p.time)}"></label>
        <label>Fuseau horaire<input name="timezone" list="tzlist" value="${esc(p.timezone)}"></label>
        <label>Fenêtre de maintenance (minutes)<input type="number" name="window_minutes" min="30" max="1440" value="${p.window_minutes || 120}"></label></div>
      <p class="small muted">Un patch qui n'a pas pu démarrer dans la fenêtre (machine éteinte) n'est pas rejoué plus tard : il attend le créneau suivant.</p>
      <datalist id="tzlist">${tzs.map((t) => `<option value="${esc(t)}">`).join('')}</datalist>
    </div>
    <div class="form-row">
      <label>Portée<select name="update_scope"><option value="all" ${p.update_scope === 'all' ? 'selected' : ''}>Toutes les mises à jour</option><option value="security" ${p.update_scope === 'security' ? 'selected' : ''}>Sécurité uniquement</option></select></label>
      <label>Redémarrage après patch<select name="reboot">
        <option value="never" ${p.reboot === 'never' ? 'selected' : ''}>Jamais (signalé seulement)</option>
        <option value="if_required" ${p.reboot === 'if_required' ? 'selected' : ''}>Si nécessaire</option>
        <option value="always" ${p.reboot === 'always' ? 'selected' : ''}>Toujours</option></select></label>
      <label>Scan d'inventaire (minutes)<input type="number" name="scan_interval" min="5" max="10080" value="${p.scan_interval}"></label>
    </div>
    ${os === 'windows' ? '' : `<label class="inline"><input type="checkbox" name="autoremove" ${p.autoremove ? 'checked' : ''}><span>Nettoyer après un patch réussi
      <br><span class="muted small">Debian : <code>apt-get autoremove</code> supprime les paquets devenus inutiles, dont les anciens noyaux (le noyau en cours et le plus récent sont toujours gardés).</span></span></label>`}
    <div style="font-weight:600;margin-bottom:6px">Sources concernées <span class="muted small">(aucune cochée = toutes)</span></div>
    <div class="checks">${srcOpts.map(([k, v]) => `<label class="inline"><input type="checkbox" name="src" value="${k}" ${srcs.includes(k) ? 'checked' : ''}>${v}</label>`).join('')}</div>
    <div style="font-weight:600;margin-bottom:6px">Catégories bannies <span class="muted small">(jamais installées, même en sélection manuelle)</span></div>
    <div class="checks block-checks">${BLOCK.filter(([, , , o]) => !os || !o || o === os).map(([k, l, d]) => `<label class="inline"><input type="checkbox" name="blk" value="${k}" ${blocked.includes(k) ? 'checked' : ''}><span>${l}<br><span class="muted small">${esc(d)}</span></span></label>`).join('')}</div>
    <label>Exclusions <span class="muted small" style="font-weight:400">— une par ligne ou séparées par des virgules ; <code>*</code> en fin = préfixe (ex : <code>linux-image*</code>, <code>KB5034441</code>, <code>Mozilla.Firefox</code>)</span>
      <textarea name="exclusions">${esc(p.exclusions)}</textarea></label>
    ${ro ? '' : `<div class="actions"><button class="btn primary" type="submit">Enregistrer</button>${reset ? '<button class="btn" type="button" id="pol-reset">Revenir à l\'héritage</button>' : ''}</div>`}
  </form>`;
  const f = $('.pol-form', el);
  if (ro) $$('input,select,textarea', f).forEach((i) => (i.disabled = true));
  const help = {
    manual: 'Aucun patch automatique : les MAJ sont détectées et affichées, l\'application se fait depuis la console.',
    instant: 'Dès qu\'une MAJ éligible est détectée par l\'agent (scan périodique), elle est appliquée immédiatement.',
    scheduled: 'Les MAJ éligibles sont appliquées aux jours et heure choisis (rattrapage possible pendant 59 min).',
  };
  const sync = () => {
    const mode = f.mode.value;
    $('.sched', f).classList.toggle('hidden', mode !== 'scheduled');
    $('.mode-help', f).textContent = help[mode];
  };
  $$('input[name=mode]', f).forEach((r) => r.addEventListener('change', sync));
  sync();
  f.onsubmit = async (e) => {
    e.preventDefault();
    const body = {
      mode: f.mode.value,
      days: $$('input[name=day]:checked', f).map((c) => +c.value),
      time: f.time.value || '03:00',
      timezone: f.timezone.value || 'Europe/Paris',
      update_scope: f.update_scope.value,
      reboot: f.reboot.value,
      exclusions: f.exclusions.value,
      sources: $$('input[name=src]:checked', f).map((c) => c.value),
      // Les catégories masquées (autre OS) sont conservées telles quelles.
      blocked: [...$$('input[name=blk]:checked', f).map((c) => c.value), ...blocked.filter((b) => !$(`input[name=blk][value=${b}]`, f))],
      scan_interval: +f.scan_interval.value || 60,
      window_minutes: +f.window_minutes.value || 120,
      autoremove: f.autoremove ? f.autoremove.checked : !!p.autoremove,
    };
    await run(() => save(body), 'Politique enregistrée');
    if (after) after();
  };
  if ($('#pol-reset', el)) $('#pol-reset', el).onclick = async () => { await run(reset, 'Héritage rétabli'); if (after) after(); };
}

// ---------------------------------------------------------------------------
// Groupes
// ---------------------------------------------------------------------------
async function pageGroups() {
  const groups = await loadGroups();
  main().innerHTML = `
    <div class="page-head"><div><h1>Groupes</h1><div class="sub muted">Regroupez les hosts pour leur appliquer une politique commune</div></div>
      <div class="actions">${can('operator') ? '<button class="btn primary" id="add-group">+ Nouveau groupe</button>' : ''}</div></div>
    <div class="panel flush">${groups.length ? `<table><thead><tr><th>Nom</th><th>Description</th><th class="num">Hosts</th><th>Politique</th></tr></thead><tbody>
      ${groups.map((g) => `<tr class="clickable" data-href="#/groups/${g.id}"><td><b>${esc(g.name)}</b></td><td class="muted">${esc(g.description)}</td>
        <td class="num">${g.host_count}</td><td>${g.policy_mode ? `<span class="pill accent">${MODE[g.policy_mode]}</span>` : '<span class="muted">héritée (globale)</span>'}</td></tr>`).join('')}
      </tbody></table>` : '<div class="empty">Aucun groupe. Exemples : « Production », « Postes Windows », « Serveurs critiques »…</div>'}</div>`;
  bindRows();
  if ($('#add-group')) $('#add-group').onclick = () => groupModal();
}

function groupModal(g) {
  const m = modal(g ? 'Modifier le groupe' : 'Nouveau groupe', `
    <label>Nom<input id="g-name" value="${esc(g ? g.name : '')}"></label>
    <label>Description<input id="g-desc" value="${esc(g ? g.description : '')}"></label>`,
  { foot: '<button class="btn" data-close>Annuler</button><button class="btn primary" id="g-ok">Enregistrer</button>' });
  $('#g-ok', m.root).onclick = async () => {
    const body = { name: $('#g-name', m.root).value, description: $('#g-desc', m.root).value };
    if (g) await run(() => api('PUT', `/groups/${g.id}`, body), 'Groupe modifié');
    else {
      const r = await run(() => api('POST', '/groups', body), 'Groupe créé');
      location.hash = `#/groups/${r.id}`;
    }
    m.close(); route();
  };
}

async function pageGroup(id) {
  await loadGroups();
  const g = S.groups.find((x) => String(x.id) === id);
  if (!g) throw new Error('Groupe introuvable');
  const hosts = await api('GET', `/hosts?group=${id}`);
  const own = await api('GET', `/policies/group/${id}`);
  const global = await api('GET', '/policies/global/0');
  main().innerHTML = `
    <div class="page-head"><div><div class="small"><a href="#/groups">← Groupes</a></div><h1>${esc(g.name)}</h1><div class="sub muted">${esc(g.description)}</div></div>
      <div class="actions">${can('operator') ? `<button class="btn" data-gact="scan">Scanner tout</button><button class="btn primary" data-gact="upgrade">Patcher tout</button>
        <button class="btn" id="g-edit">Modifier</button><button class="btn danger" id="g-del">Supprimer</button>` : ''}</div></div>
    <div class="grid two">
      <div class="panel"><h2>Politique du groupe</h2>${own ? '' : '<div class="alert">Le groupe hérite actuellement de la politique <b>globale</b>. Enregistrer crée une politique de groupe.</div>'}
        <div id="pol"></div></div>
      <div class="panel flush"><h2>Membres (${hosts.length})</h2>${hosts.length ? `<table><tbody>${hosts.map((h) => `
        <tr class="clickable" data-href="#/hosts/${h.id}"><td>${osIcon(h.os)}</td><td><b>${esc(h.name)}</b></td><td>${statePill(h.state)}</td>
        <td class="num">${h.pending_updates ? `<span class="badge warn">${h.pending_updates}</span>` : ''}</td></tr>`).join('')}</tbody></table>`
        : '<div class="empty">Aucun membre. Affectez des hosts depuis leur fiche.</div>'}</div>
    </div>`;
  bindRows();
  policyEditor($('#pol'), own || global, {
    save: (p) => api('PUT', `/policies/group/${id}`, p),
    reset: own ? () => api('DELETE', `/policies/group/${id}`) : null,
    after: route,
  });
  if ($('#g-edit')) $('#g-edit').onclick = () => groupModal(g);
  if ($('#g-del')) $('#g-del').onclick = async () => {
    if (!(await confirmBox('Supprimer le groupe', `Supprimer <b>${esc(g.name)}</b> ? Les hosts ne sont pas supprimés (ils repassent sans groupe).`))) return;
    await run(() => api('DELETE', `/groups/${id}`), 'Groupe supprimé');
    location.hash = '#/groups';
  };
  $$('[data-gact]').forEach((b) => (b.onclick = async () => {
    const action = b.dataset.gact;
    if (action === 'upgrade' && !(await confirmBox('Patcher le groupe', `Appliquer les mises à jour sur les ${hosts.length} host(s) du groupe ?`, false))) return;
    const r = await run(() => api('POST', '/hosts/bulk', { group_id: +id, action }));
    toast(`${r.created.length} job(s) créé(s)${r.skipped.length ? `, ${r.skipped.length} ignoré(s)` : ''}`, 'ok');
  }));
}

// ---------------------------------------------------------------------------
// Planification
// ---------------------------------------------------------------------------
async function pagePolicies() {
  const [list, global] = await Promise.all([api('GET', '/policies'), api('GET', '/policies/global/0')]);
  const overrides = list.filter((x) => x.policy.scope !== 'global');
  main().innerHTML = `
    <div class="page-head"><div><h1>Planification</h1><div class="sub muted">Ordre de priorité : <b>host</b> &gt; <b>groupe</b> &gt; <b>globale</b></div></div></div>
    <div class="grid two">
      <div class="panel"><h2>Politique globale (par défaut)</h2><div id="pol"></div></div>
      <div class="panel flush"><h2>Politiques spécifiques</h2>${overrides.length ? `<table><thead><tr><th>Cible</th><th>Règle</th><th>Prochaine exécution</th></tr></thead><tbody>
        ${overrides.map((o) => `<tr class="clickable" data-href="${o.policy.scope === 'group' ? '#/groups/' : '#/hosts/'}${esc(o.policy.scope_id)}">
          <td><span class="pill nodot ${o.policy.scope === 'group' ? 'accent' : ''}">${o.policy.scope === 'group' ? 'Groupe' : 'Host'}</span> <b>${esc(o.label || '?')}</b></td>
          <td class="small">${esc(policySummary(o.policy))}</td><td class="small">${o.next_run ? fmtDate(o.next_run) : '—'}</td></tr>`).join('')}
        </tbody></table>` : '<div class="empty">Aucune politique spécifique : tous les hosts suivent la politique globale.</div>'}</div>
    </div>`;
  bindRows();
  policyEditor($('#pol'), global, { save: (p) => api('PUT', '/policies/global/0', p), after: route });
}

// ---------------------------------------------------------------------------
// Logiciels
// ---------------------------------------------------------------------------
async function pageSoftware() {
  main().innerHTML = `
    <div class="page-head"><div><h1>Logiciels</h1><div class="sub muted">Inventaire transverse : quelles versions sont installées, et où</div></div></div>
    <div class="toolbar"><input type="search" id="s-q" placeholder="Rechercher un logiciel ou paquet (ex : openssl, Firefox)…"></div>
    <div class="panel flush"><div class="table-wrap" id="s-list"></div></div>`;
  const load = async () => {
    const rows = await api('GET', '/software?q=' + encodeURIComponent($('#s-q').value));
    $('#s-list').innerHTML = rows.length ? `<table><thead><tr><th>Nom</th><th>Source</th><th class="num">Hosts</th><th>Versions</th></tr></thead><tbody>
      ${rows.map((r, i) => `<tr class="clickable" data-i="${i}"><td><b>${esc(r.name)}</b></td><td>${SOURCE[r.source] || esc(r.source)}</td><td class="num">${r.hosts}</td>
      <td class="mono small">${esc((r.versions || '').split(',').slice(0, 4).join(', '))}${(r.versions || '').split(',').length > 4 ? '…' : ''}</td></tr>`).join('')}</tbody></table>`
      : '<div class="empty">Aucun résultat</div>';
    $$('#s-list tr[data-i]').forEach((tr) => (tr.onclick = async () => {
      const r = rows[+tr.dataset.i];
      const hs = await api('GET', `/software?name=${encodeURIComponent(r.name)}&source=${r.source}`);
      modal(r.name, `<table><thead><tr><th>Host</th><th>OS</th><th>Version</th></tr></thead><tbody>${hs.map((h) => `
        <tr><td><a href="#/hosts/${esc(h.host_id)}" data-close>${esc(h.host_name)}</a></td><td>${osIcon(h.os)}</td><td class="mono">${esc(h.version)}</td></tr>`).join('')}</tbody></table>`, { wide: true });
    }));
  };
  let deb;
  $('#s-q').oninput = () => { clearTimeout(deb); deb = setTimeout(load, 300); };
  await load();
}

// ---------------------------------------------------------------------------
// Jobs
// ---------------------------------------------------------------------------
function jobsTable(jobs, withHost = true) {
  return jobs.length ? `<div class="panel flush"><div class="table-wrap"><table><thead><tr><th>#</th>${withHost ? '<th>Host</th>' : ''}<th>Type</th><th>Déclencheur</th>
    <th>Statut</th><th class="num">Appliquées</th><th>Créé</th><th>Terminé</th></tr></thead><tbody>
    ${jobs.map((j) => `<tr class="clickable" data-job="${j.id}"><td class="muted">${j.id}</td>${withHost ? `<td><b>${esc(j.host_name)}</b></td>` : ''}
      <td>${KIND[j.kind]}</td><td class="small">${TRIGGER[j.trigger] || j.trigger}<div class="muted">${esc(j.requested_by)}</div></td>
      <td>${jobPill(j.status)}${j.error ? `<div class="small muted" style="max-width:340px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis" title="${esc(j.error)}">${esc(j.error)}</div>` : ''}</td>
      <td class="num">${j.applied_count || ''}${j.failed_count ? ` <span class="badge err">${j.failed_count}</span>` : ''}</td>
      <td class="small">${fmtDate(j.created_at)}</td><td class="small">${fmtDate(j.finished_at)}</td></tr>`).join('')}
    </tbody></table></div></div>` : '<div class="panel empty">Aucun job</div>';
}
function bindJobRows(root) {
  $$('tr[data-job]', root).forEach((tr) => (tr.onclick = () => (location.hash = `#/jobs/${tr.dataset.job}`)));
}

async function pageJobs() {
  main().innerHTML = `
    <div class="page-head"><div><h1>Jobs</h1><div class="sub muted">Historique des scans, patchs et redémarrages</div></div></div>
    <div class="toolbar">
      <select id="j-status"><option value="">Tous statuts</option>${Object.entries(JOB_STATUS).map(([k, [, l]]) => `<option value="${k}">${l}</option>`).join('')}</select>
      <select id="j-kind"><option value="">Tous types</option><option value="upgrade">Patch</option><option value="scan">Scan</option><option value="reboot">Redémarrage</option><option value="repair">Réparation</option></select>
    </div><div id="j-list"></div>`;
  const load = async () => {
    const q = new URLSearchParams({ status: $('#j-status').value, kind: $('#j-kind').value, limit: 300 });
    $('#j-list').innerHTML = jobsTable(await api('GET', '/jobs?' + q));
    bindJobRows($('#j-list'));
  };
  $('#j-status').onchange = load;
  $('#j-kind').onchange = load;
  await load();
  autoRefresh(load, 10000);
}

async function pageJob(id) {
  const render = async () => {
    const j = await api('GET', `/jobs/${id}`);
    const p = j.params || {};
    main().innerHTML = `
      <div class="page-head"><div><div class="small"><a href="#/jobs">← Jobs</a> · <a href="#/hosts/${esc(j.host_id)}">${esc(j.host_name)}</a></div>
        <h1>Job #${j.id} — ${KIND[j.kind]} ${jobPill(j.status)}</h1></div>
        <div class="actions">${can('operator') && ['queued', 'sent'].includes(j.status) ? '<button class="btn danger" id="cancel">Annuler</button>' : ''}
          ${can('operator') && j.status === 'running' ? '<button class="btn danger" id="abandon">Abandonner</button>' : ''}
          ${can('operator') && j.kind === 'repair' && !p.apply && j.status === 'success' ? '<button class="btn primary" id="repair-apply">Appliquer cette réparation</button>' : ''}</div></div>
      <div class="grid half"><div class="panel"><dl class="dl">
        <dt>Host</dt><dd><a href="#/hosts/${esc(j.host_id)}">${esc(j.host_name)}</a></dd>
        <dt>Déclencheur</dt><dd>${TRIGGER[j.trigger] || j.trigger} (${esc(j.requested_by)})</dd>
        <dt>Créé</dt><dd>${fmtDate(j.created_at)}</dd><dt>Démarré</dt><dd>${fmtDate(j.started_at)}</dd><dt>Terminé</dt><dd>${fmtDate(j.finished_at)}</dd>
        ${j.kind === 'upgrade' ? `<dt>Portée</dt><dd>${p.scope === 'security' ? 'Sécurité uniquement' : 'Toutes'}</dd>
          <dt>Redémarrage</dt><dd>${{ never: 'Jamais', if_required: 'Si nécessaire', always: 'Toujours' }[p.reboot] || '—'}</dd>
          ${p.only && p.only.length ? `<dt>Sélection</dt><dd class="mono small">${esc(p.only.join(', '))}</dd>` : ''}
          ${p.blocked && p.blocked.length ? `<dt>Catégories bannies</dt><dd class="small">${esc(p.blocked.map((b) => BLOCK_LABEL[b] || b).join(', '))}</dd>` : ''}
          ${p.exclusions && p.exclusions.length ? `<dt>Exclusions</dt><dd class="mono small">${esc(p.exclusions.join(', '))}</dd>` : ''}` : ''}
        ${j.kind === 'repair' ? `<dt>Mode</dt><dd>${p.apply ? 'Application' : 'Aperçu (aucune modification)'}</dd>
          <dt>Suppressions</dt><dd class="mono small">${(j.removed || []).length ? `<span style="color:var(--err)">${esc(j.removed.join(', '))}</span>` : 'aucune'}</dd>` : ''}
        ${j.not_after ? `<dt>Fenêtre jusqu'à</dt><dd>${fmtDate(j.not_after)}</dd>` : ''}
        ${j.error ? `<dt>Erreur</dt><dd class="small" style="color:var(--err)">${esc(j.error)}</dd>` : ''}
      </dl></div>
      <div class="panel"><h3>Mises à jour appliquées (${(j.applied || []).length})</h3>${(j.applied || []).length
        ? `<ul class="list-plain mono small">${j.applied.map((a) => `<li>${esc(a)}</li>`).join('')}</ul>` : '<p class="muted">—</p>'}</div></div>
      <div class="panel" style="margin-top:16px"><h2>Journal d'exécution</h2><pre class="log">${esc(j.output || (['queued', 'sent', 'running'].includes(j.status) ? 'En attente du résultat de l\'agent…' : '(vide)'))}</pre></div>`;
    if ($('#cancel')) $('#cancel').onclick = async () => { await run(() => api('POST', `/jobs/${id}/cancel`), 'Job annulé'); render(); };
    if ($('#abandon')) $('#abandon').onclick = async () => {
      if (!(await confirmBox('Abandonner le job', 'Le job passera en échec et un nouveau patch sera possible. <b>L\'agent peut encore être en train de patcher</b> : vérifiez l\'état de la machine (inventaire, « Réparer »).'))) return;
      await run(() => api('POST', `/jobs/${id}/cancel`), 'Job abandonné'); render();
    };
    if ($('#repair-apply')) $('#repair-apply').onclick = async () => {
      const rm = j.removed || [];
      if (!(await confirmBox('Appliquer la réparation', `Exécuter <span class="mono">dpkg --configure -a</span> puis <span class="mono">apt-get -f install</span> sur <b>${esc(j.host_name)}</b> ?`
        + (rm.length ? `<br><br><b style="color:var(--err)">${rm.length} paquet(s) seront SUPPRIMÉS</b> : <span class="mono">${esc(rm.join(', '))}</span>` : '<br><br>Aucun paquet ne sera supprimé.')
        + '<br>Si la réparation réelle devait supprimer d\'autres paquets, l\'agent refusera.'))) return;
      const r = await run(() => api('POST', `/hosts/${j.host_id}/actions`, { action: 'repair', apply: true, from_job: j.id }), 'Réparation lancée');
      if (r && r.job_id) location.hash = `#/jobs/${r.job_id}`;
    };
    return j;
  };
  const j = await render();
  if (['queued', 'sent', 'running'].includes(j.status)) autoRefresh(render, 5000);
}

// ---------------------------------------------------------------------------
// Journaux
// ---------------------------------------------------------------------------
async function pageLogs() {
  let tab = 'audit';
  main().innerHTML = `
    <div class="page-head"><div><h1>Journaux</h1><div class="sub muted">Audit des actions et journal technique du serveur</div></div></div>
    <div class="tabs"><button data-t="audit" class="active">Audit</button>${can('admin') ? '<button data-t="server">Journal serveur</button>' : ''}</div><div id="l-body"></div>`;
  const load = async () => {
    const el = $('#l-body');
    if (tab === 'audit') {
      if (!$('#a-q')) el.innerHTML = '<div class="toolbar"><input type="search" id="a-q" placeholder="Filtrer (utilisateur, action, host…)"></div><div id="a-list"></div>';
      const rows = await api('GET', '/audit?limit=500&q=' + encodeURIComponent($('#a-q').value));
      $('#a-list').innerHTML = `<div class="panel flush"><div class="table-wrap"><table><thead><tr><th>Date</th><th>Acteur</th><th>Action</th><th>Cible</th><th>Détails</th></tr></thead><tbody>
        ${rows.map((r) => `<tr><td class="small">${fmtDate(r.ts)}</td><td><b>${esc(r.actor)}</b></td><td class="mono small">${esc(r.action)}</td><td>${esc(r.target)}</td><td class="small muted">${esc(r.details)}</td></tr>`).join('')}
        </tbody></table></div></div>`;
      let deb;
      $('#a-q').oninput = () => { clearTimeout(deb); deb = setTimeout(load, 300); };
    } else {
      const lines = await api('GET', '/logs?limit=800');
      el.innerHTML = `<p class="small muted">Fichier : ${esc(S.settings?.paths?.log_dir || '')} (rotation quotidienne)</p><pre class="log" id="srvlog">${esc(lines.join('\n') || '(journal vide)')}</pre>`;
      const pre = $('#srvlog'); pre.scrollTop = pre.scrollHeight;
    }
  };
  $$('.tabs button').forEach((b) => (b.onclick = () => { tab = b.dataset.t; $$('.tabs button').forEach((x) => x.classList.toggle('active', x === b)); $('#l-body').innerHTML = ''; load(); }));
  await load();
  autoRefresh(() => { if (tab === 'server') load(); }, 10000);
}

// ---------------------------------------------------------------------------
// Utilisateurs
// ---------------------------------------------------------------------------
const ROLES = { admin: 'Administrateur', operator: 'Opérateur', viewer: 'Lecture seule' };
async function pageUsers() {
  const users = await api('GET', '/users');
  main().innerHTML = `
    <div class="page-head"><div><h1>Utilisateurs</h1><div class="sub muted">Comptes locaux ; les comptes LDAP/OIDC sont créés à la première connexion (rôle issu des groupes)</div></div>
      <div class="actions"><button class="btn primary" id="u-add">+ Compte local</button></div></div>
    <div class="panel flush"><table><thead><tr><th>Identifiant</th><th>Nom</th><th>Source</th><th>Rôle</th><th>État</th><th>Dernière connexion</th><th></th></tr></thead><tbody>
    ${users.map((u) => `<tr><td><b>${esc(u.username)}</b></td><td>${esc(u.display_name)}</td><td><span class="pill nodot">${esc(u.source.toUpperCase())}</span></td>
      <td>${ROLES[u.role]}</td><td>${u.disabled ? '<span class="pill err">désactivé</span>' : '<span class="pill ok">actif</span>'}</td>
      <td class="small">${fmtDate(u.last_login)}</td><td class="num"><button class="btn small" data-edit="${u.id}">Modifier</button></td></tr>`).join('')}
    </tbody></table></div>
    <div class="panel"><h3>Rôles</h3><ul class="list-plain small">
      <li><b>Lecture seule</b> : consultation du dashboard, des hosts, inventaires et jobs.</li>
      <li><b>Opérateur</b> : + ajout/suppression de hosts, groupes, politiques, lancement de scans/patchs/redémarrages, audit.</li>
      <li><b>Administrateur</b> : + gestion des utilisateurs et journal technique du serveur.</li></ul></div>`;
  $('#u-add').onclick = () => {
    const m = modal('Nouveau compte local', `
      <label>Identifiant<input id="n-user"></label><label>Nom affiché<input id="n-name"></label>
      <label>Mot de passe (12 caractères min.)<input id="n-pw" type="password" autocomplete="new-password"></label>
      <label>Rôle<select id="n-role">${Object.entries(ROLES).map(([k, v]) => `<option value="${k}" ${k === 'viewer' ? 'selected' : ''}>${v}</option>`).join('')}</select></label>`,
    { foot: '<button class="btn" data-close>Annuler</button><button class="btn primary" id="n-ok">Créer</button>' });
    $('#n-ok', m.root).onclick = async () => {
      await run(() => api('POST', '/users', { username: $('#n-user', m.root).value, display_name: $('#n-name', m.root).value, password: $('#n-pw', m.root).value, role: $('#n-role', m.root).value }), 'Compte créé');
      m.close(); route();
    };
  };
  $$('[data-edit]').forEach((b) => (b.onclick = () => {
    const u = users.find((x) => String(x.id) === b.dataset.edit);
    const m = modal(`Modifier ${u.username}`, `
      <label>Nom affiché<input id="e-name" value="${esc(u.display_name)}"></label>
      <label>Rôle<select id="e-role">${Object.entries(ROLES).map(([k, v]) => `<option value="${k}" ${k === u.role ? 'selected' : ''}>${v}</option>`).join('')}</select></label>
      ${u.source !== 'local' ? '<p class="small muted">Compte annuaire : le rôle est recalculé depuis les groupes à chaque connexion.</p>' : ''}
      <label class="inline"><input type="checkbox" id="e-dis" ${u.disabled ? 'checked' : ''}> Compte désactivé</label>
      ${u.source === 'local' ? '<label style="margin-top:12px">Nouveau mot de passe (laisser vide pour ne pas changer)<input id="e-pw" type="password" autocomplete="new-password"></label>' : ''}`,
    { foot: `<button class="btn danger" id="e-del">Supprimer</button><span style="flex:1"></span><button class="btn" data-close>Annuler</button><button class="btn primary" id="e-ok">Enregistrer</button>` });
    $('#e-ok', m.root).onclick = async () => {
      const body = { display_name: $('#e-name', m.root).value, role: $('#e-role', m.root).value, disabled: $('#e-dis', m.root).checked };
      const pw = $('#e-pw', m.root);
      if (pw && pw.value) body.password = pw.value;
      await run(() => api('PATCH', `/users/${u.id}`, body), 'Compte modifié');
      m.close(); route();
    };
    $('#e-del', m.root).onclick = async () => {
      m.close();
      if (!(await confirmBox('Supprimer le compte', `Supprimer <b>${esc(u.username)}</b> ?`))) return;
      await run(() => api('DELETE', `/users/${u.id}`), 'Compte supprimé');
      route();
    };
  }));
}

// ---------------------------------------------------------------------------
// Paramètres
// ---------------------------------------------------------------------------
async function pageSettings() {
  const s = (S.settings = await api('GET', '/settings'));
  const a = s.auth;
  main().innerHTML = `
    <div class="page-head"><div><h1>Paramètres</h1><div class="sub muted">Homeostat ${esc(s.version)} — démarré ${ago(s.started_at)}</div></div></div>
    <div class="grid half">
      <div class="panel"><h2>Canal agents (mTLS)</h2><dl class="dl">
        <dt>URL agents</dt><dd class="mono">${esc(s.agent_url)}</dd>
        <dt>Empreinte CA</dt><dd class="mono small">${esc(s.ca_fingerprint)}</dd>
        <dt>SHA-256 cert. 7171</dt><dd class="mono small">${esc(s.server_cert_sha256)}</dd></dl>
        <p class="small muted">Modifiable dans <code>server.toml</code> (<code>[server] public_host</code>, <code>extra_sans</code>, <code>public_agent_port</code>).</p></div>
      <div class="panel"><h2>Authentification</h2><dl class="dl">
        <dt>Comptes locaux</dt><dd>${a.local ? '<span class="pill ok">activés</span>' : '<span class="pill">désactivés</span>'}</dd>
        <dt>LDAP / AD</dt><dd>${a.ldap.enabled ? `<span class="pill ok">activé</span> <span class="mono small">${esc(a.ldap.url)}</span>` : '<span class="pill">désactivé</span>'}</dd>
        <dt>OIDC</dt><dd>${a.oidc.enabled ? `<span class="pill ok">activé</span> <span class="mono small">${esc(a.oidc.issuer)}</span>` : '<span class="pill">désactivé</span>'}</dd>
        <dt>Webhook</dt><dd>${s.notify.webhook ? `<span class="pill ok">activé</span> <span class="small muted">${s.notify.on_failure ? 'échecs' : ''}${s.notify.on_success ? ' + succès' : ''}</span>` : '<span class="pill">désactivé</span>'}</dd></dl>
        <p class="small muted">Configuration dans <code>server.toml</code> sections <code>[auth.ldap]</code>, <code>[auth.oidc]</code>, <code>[notify]</code>.</p></div>
    </div>
    <div class="grid half" style="margin-top:16px">
      <div class="panel"><h2>Agents disponibles au téléchargement</h2>${s.downloads.length ? `<table><tbody>${s.downloads.map((d) => `
        <tr><td class="mono"><a href="/downloads/${encodeURIComponent(d.name)}">${esc(d.name)}</a></td><td class="num small muted">${fmtSize(d.size)}</td></tr>`).join('')}</tbody></table>`
        : `<div class="alert warn">Aucun binaire agent dans ${esc(s.paths?.downloads_dir || 'downloads_dir')}. Les scripts d'installation en ont besoin (voir docs/TECHNIQUE.md).</div>`}</div>
      <div class="panel"><h2>Mon mot de passe</h2>${S.user.source === 'local' ? `
        <form id="pw-form"><label>Mot de passe actuel<input type="password" name="current" autocomplete="current-password" required></label>
        <label>Nouveau mot de passe<input type="password" name="new" autocomplete="new-password" minlength="12" required></label>
        <button class="btn primary">Changer</button></form>` : '<p class="muted">Compte annuaire : mot de passe géré par LDAP / le fournisseur SSO.</p>'}</div>
    </div>
    ${s.paths ? `<div class="panel"><h2>Chemins</h2><dl class="dl"><dt>Données</dt><dd class="mono">${esc(s.paths.data_dir)}</dd>
      <dt>Journaux</dt><dd class="mono">${esc(s.paths.log_dir)}</dd><dt>Téléchargements</dt><dd class="mono">${esc(s.paths.downloads_dir)}</dd></dl></div>` : ''}`;
  const f = $('#pw-form');
  if (f) f.onsubmit = async (e) => {
    e.preventDefault();
    await run(() => api('POST', '/me/password', { current: f.current.value, new: f.new.value }), 'Mot de passe modifié');
    f.reset();
  };
}

// ---------------------------------------------------------------------------
// Démarrage
// ---------------------------------------------------------------------------
(async function boot() {
  try {
    S.user = await api('GET', '/auth/me');
    await enterApp();
  } catch {
    showLogin();
  }
})();
