/* Homeostat — interface web (SPA sans dépendance) */
'use strict';

const S = { user: null, settings: null, groups: [], timer: null, counts: null, redraw: null, route: '' };

// ---------------------------------------------------------------------------
// Utilitaires
// ---------------------------------------------------------------------------
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
// Droits du compte connecté. Le serveur revérifie tout : ici, on ne fait que montrer ce qui sert.
const LEVEL = { none: 0, read: 1, write: 2 };
const atLeast = (have, want) => (LEVEL[have] || 0) >= LEVEL[want];
// Sur une partie du parc au moins, sur tout le parc, sur un host ou un groupe précis.
const can = (area, want = 'write') => !!S.user && atLeast(S.user.access.anywhere[area], want);
const canAll = (area, want = 'write') => !!S.user && atLeast(S.user.access.everywhere[area], want);
const canOn = (x, area, want = 'write') => !!x.rights && atLeast(x.rights[area], want);
const isAdmin = () => !!S.user && S.user.access.admin;

function fmtDate(s) {
  if (!s) return '—';
  const d = new Date(s);
  if (isNaN(d)) return esc(s);
  return d.toLocaleString(I18N.locale, { dateStyle: 'short', timeStyle: 'short' });
}
function ago(s) {
  if (!s) return T('jamais');
  const sec = Math.round((Date.now() - new Date(s).getTime()) / 1000);
  if (sec < 60) return T`il y a ${Math.max(sec, 0)} s`;
  if (sec < 3600) return T`il y a ${Math.round(sec / 60)} min`;
  if (sec < 86400) return T`il y a ${Math.round(sec / 3600)} h`;
  return T`il y a ${Math.round(sec / 86400)} j`;
}
const decimal = (n) => n.toLocaleString(I18N.locale, { minimumFractionDigits: 1, maximumFractionDigits: 1 });
function fmtSize(n) {
  if (n < 1024) return `${n} o`;
  if (n < 1048576) return T`${decimal(n / 1024)} Ko`;
  return T`${decimal(n / 1048576)} Mo`;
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
  if (r.status === 401 && path !== '/auth/login' && path !== '/auth/mfa') {
    S.user = null;
    showLogin();
    throw new Error(T('Session expirée'));
  }
  if (r.status === 204) return null;
  const text = await r.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (!r.ok) throw Object.assign(new Error((data && data.error) || T`HTTP ${r.status}`), { status: r.status });
  return data;
}

// link : [adresse, texte], pour aller au résultat.
function toast(msg, kind = '', link = null) {
  const t = document.createElement('div');
  t.className = `toast ${kind}`;
  t.textContent = msg;
  if (link) {
    const a = document.createElement('a');
    [a.href, a.textContent] = link;
    a.onclick = () => t.remove();
    t.append(' ', a);
  }
  $('#toasts').appendChild(t);
  setTimeout(() => t.remove(), kind === 'err' || link ? 7000 : 3500);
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
  root.innerHTML = T`<div class="modal-bg"><div class="modal ${wide ? 'wide' : ''}">
    <div class="modal-head"><h2>${esc(title)}</h2><button class="icon-btn" data-close title="Fermer" aria-label="Fermer">${ico('x')}</button></div>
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
      foot: T`<button class="btn" data-close>Annuler</button><button class="btn ${danger ? 'danger solid' : 'primary'}" id="cf-ok">Confirmer</button>`,
    });
    $('#cf-ok', m.root).onclick = () => { m.close(); resolve(true); };
    $$('[data-close]', m.root).forEach((b) => b.addEventListener('click', () => resolve(false)));
  });
}

async function copyText(text) {
  try { await navigator.clipboard.writeText(text); toast(T('Copié dans le presse-papiers'), 'ok'); }
  catch { toast(T('Copie impossible sans HTTPS : sélectionnez le texte'), 'err'); }
}
function copyBtn(text) {
  const id = 'cp' + Math.random().toString(36).slice(2);
  setTimeout(() => { const b = document.getElementById(id); if (b) b.onclick = () => copyText(typeof text === 'function' ? text() : text); });
  return T`<button class="btn small" type="button" id="${id}">${ico('copy', 's')}Copier</button>`;
}

// Icônes : sprite Lucide (icons.svg), dans la version de ce script.
const V = (document.currentScript?.src.split('?')[1]) || '';
const ico = (name, cls = '') => `<svg class="i ${cls}" aria-hidden="true"><use href="icons.svg?${V}#${name}"/></svg>`;
const pill = (kind, icon, text, title = '') => `<span class="pill ${kind}"${title ? ` title="${esc(title)}"` : ''}>${icon ? ico(icon, 's') : ''}${text}</span>`;
// Nom d'un groupe, dans sa couleur s'il en a une.
const GROUP_COLOR = { gray: T('Gris'), blue: T('Bleu'), turquoise: T('Turquoise'), green: T('Vert'), yellow: T('Jaune'), orange: T('Orange'), brown: T('Marron'), red: T('Rouge'), pink: T('Rose'), violet: T('Violet') };
// Leur code (style.css), dans l'ordre des teintes. Du clair au foncé : la quantité de blanc ou de noir ajoutée.
const HUES = [['red', '#b32d3a'], ['orange', '#ad5010'], ['brown', '#7a4b2a'], ['yellow', '#f2c21a'], ['green', '#1c7a40'], ['turquoise', '#0b7a75'], ['blue', '#1f63bd'], ['violet', '#7446b8'], ['pink', '#b8327a'], ['gray', '#5c6776']];
const SHADES = [[T('très clair'), 0.65], [T('clair'), 0.35], ['', 0], [T('foncé'), -0.4]];
const toHex = (rgb) => '#' + rgb.map((v) => Math.round(v).toString(16).padStart(2, '0')).join('').toUpperCase();
const toRgb = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16));
const SWATCHES = SHADES.flatMap(([shade, k]) => HUES.map(([hue, hex]) => ({
  hue, hex: toHex(toRgb(hex).map((v) => (k > 0 ? v + (255 - v) * k : v * (1 + k)))), name: GROUP_COLOR[hue] + (shade && `, ${shade}`),
}))).map((x, i) => ({ ...x, value: SHADES[Math.floor(i / HUES.length)][1] ? x.hex : x.hue }));
const hexOf = (c) => (isHex(c) ? c.toUpperCase() : SWATCHES.find((x) => x.value === c)?.hex || '');
// Teinte (0 à 360), saturation et valeur (0 à 1).
function toHsv(hex) {
  const [r, g, b] = toRgb(hex).map((v) => v / 255), max = Math.max(r, g, b), d = max - Math.min(r, g, b);
  const h = !d ? 0 : max === r ? (g - b) / d : max === g ? (b - r) / d + 2 : (r - g) / d + 4;
  return [(h * 60 + 360) % 360, max ? d / max : 0, max];
}
const fromHsv = ([h, s, v]) => toHex([5, 3, 1].map((n) => { const k = (n + h / 60) % 6; return 255 * (v - v * s * Math.max(0, Math.min(k, 4 - k, 1))); }));
const isHex = (c) => /^#[0-9a-f]{6}$/i.test(c || '');
// Noir ou blanc, celui des deux qui contraste le plus avec ce fond (WCAG).
function inkOn(hex) {
  const [r, g, b] = toRgb(hex).map((v) => v / 255).map((v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  const l = 0.2126 * r + 0.7152 * g + 0.0722 * b;
  return (l + 0.05) / 0.05 > 1.05 / (l + 0.05) ? '#000' : '#fff';
}
const groupTag = (name, color) => (GROUP_COLOR[color] ? `<span class="pill group-${color}">${esc(name)}</span>`
  : isHex(color) ? `<span class="pill group-free" style="background:${color};color:${inkOn(color)}">${esc(name)}</span>` : esc(name));
// Nombre et nom accordé, dans la langue de l'interface.
const plural = (n, one, several = one + 's') => `${n} ${T(many(n) ? several : one)}`;

const osName = (h) => esc(h.os_name || (h.os === 'windows' ? 'Windows' : 'Debian'));
const osFamily = (os) => (os === 'windows' ? 'Windows' : 'Debian');
const STATE = {
  online: ['ok', 'wifi', T('En ligne')], offline: ['', 'wifi-off', T('Hors ligne')], error: ['err', 'circle-x', T('En erreur')], pending: ['warn', 'clock', T('À enrôler')],
};
const statePill = (s) => { const [c, i, l] = STATE[s] || ['', '', s]; return pill(c, i, l); };
const JOB_STATUS = {
  queued: ['', 'clock', T('En file')], sent: ['accent', 'clock', T('Envoyé')], running: ['', '', T('En cours')], success: ['ok', 'circle-check', T('Réussi')],
  failed: ['err', 'circle-x', T('Échec')], cancelled: ['', 'ban', T('Annulé')],
};
const jobPill = (s, progress) => {
  if (s === 'running') return T`<span class="live">En cours${progress ? T`, ${progress[0]} sur ${progress[1]}` : ''}</span>`;
  const [c, i, l] = JOB_STATUS[s] || ['', '', s];
  return pill(c, i, l);
};
const KIND = { scan: T('Scan'), upgrade: T('Patch'), reboot: T('Redémarrage'), repair: T('Réparation'), containers: T('Conteneurs'), agent: T('Mise à jour de l\'agent'), check: T('Vérification'), disk_tools: T('Installation de smartmontools') };
const TRIGGER = { manual: T('Manuel'), instant: T('Automatique'), schedule: T('Planifié'), system: T('Système') };
const MODE = { manual: T('Manuel'), instant: T('Automatique'), scheduled: T('Planifié') };
const SOURCE = { apt: 'APT', windows_update: T('Windows Update'), winget: 'winget', registry: T('Registre') };
const BLOCK = [
  ['prerelease', T('Bêta / pré-versions'), T('alpha, beta, rc, preview, nightly, insider… (winget, APT)'), null],
  ['windows_preview', T('Préversions Windows'), T('mises à jour cumulatives « Preview » et MAJ facultatives'), 'windows'],
  ['drivers', T('Pilotes'), T('pilotes distribués par Windows Update'), 'windows'],
  ['major', T('Versions majeures'), T('changement du premier numéro de version (ex. 7.x → 8.0)'), null],
  ['kernel', T('Noyau Linux'), T('linux-image, linux-headers, raspberrypi-kernel, raspi-firmware…'), 'debian'],
  ['backports', T('Backports / testing'), T('paquets issus de backports, testing, unstable, sid'), 'debian'],
];
const BLOCK_LABEL = Object.fromEntries(BLOCK.map(([k, l]) => [k, l]));
const blockedList = (b) => (Array.isArray(b) ? b : (b || '').split(',')).filter(Boolean);
const DAYS = [T('Lun'), T('Mar'), T('Mer'), T('Jeu'), T('Ven'), T('Sam'), T('Dim')];

// Rythme de vérification, en minutes.
const FREQ = [[5, T('5 min')], [30, T('30 min')], [60, '1 h'], [1440, T('1 jour')]];
const every = (min) => (min === 60 ? T('toutes les heures') : min === 1440 ? T('tous les jours') : min % 1440 === 0 ? T`tous les ${min / 1440} jours` : min % 60 === 0 ? T`toutes les ${min / 60} h` : T`toutes les ${min} min`);

function policySummary(p) {
  if (!p) return '—';
  let s = MODE[p.mode] || p.mode;
  if (p.mode === 'instant') s += ` · ${every(p.scan_interval)}`;
  if (p.mode === 'scheduled') {
    const d = p.days.split(',').map((x) => DAYS[+x - 1]).join(' ');
    s += ` · ${d} à ${p.time} (${p.timezone})`;
  }
  if (p.mode !== 'manual') s += p.update_scope === 'security' ? T(' · sécurité') : T(' · toutes MAJ');
  if (p.mode !== 'manual' && p.containers) s += T(' · conteneurs');
  return s;
}

// ---------------------------------------------------------------------------
// Authentification
// ---------------------------------------------------------------------------
async function showLogin(error) {
  clearInterval(S.timer);
  clearInterval(S.counts);
  $('#modal-root').innerHTML = '';
  $('#app').classList.add('hidden');
  $('#login').classList.remove('hidden');
  loginStep(null);
  try {
    const p = await fetch('/api/auth/providers').then((r) => r.json());
    $('#login-local').classList.toggle('hidden', !(p.local || p.ldap));
    $('#login-ldap-hint').classList.toggle('hidden', !p.ldap);
    $('#login-oidc').classList.toggle('hidden', !p.oidc);
    $('#oidc-btn').textContent = p.oidc_label || T('Connexion SSO');
    if (!(p.local || p.ldap)) $('#login-oidc .sep').classList.add('hidden');
  } catch { /* ignore */ }
  const m = location.hash.match(/error=([^&]+)/);
  const msg = error || (m && decodeURIComponent(m[1]));
  $('#login-error').textContent = msg || '';
  $('#login-error').classList.toggle('hidden', !msg);
}

// Seconde étape : le mot de passe est bon, reste le code de l'application.
I18N.page(document.body);
let loginTicket = null;
function loginStep(ticket) {
  loginTicket = ticket;
  $('#login-pass').classList.toggle('hidden', !!ticket);
  $('#login-code').classList.toggle('hidden', !ticket);
  $$('#login-pass input').forEach((i) => (i.disabled = !!ticket));
  const code = $('#login-code input');
  code.disabled = !ticket;
  code.value = '';
  if (ticket) { $('#login-error').classList.add('hidden'); code.focus(); }
}
$('#login-back').addEventListener('click', () => { loginStep(null); $('#login-error').classList.add('hidden'); });

$('#login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const f = new FormData(e.target);
  try {
    const r = loginTicket ? await api('POST', '/auth/mfa', { ticket: loginTicket, code: f.get('code') })
      : await api('POST', '/auth/login', { username: f.get('username'), password: f.get('password') });
    if (r.mfa === true && r.ticket) { $('#login-form [name=password]').value = ''; return loginStep(r.ticket); }
    S.user = r;
    e.target.reset();
    if (location.hash.startsWith('#/login')) location.hash = '#/dashboard';
    await enterApp();
  } catch (err) {
    // Trop d'essais, ou délai dépassé : retour au mot de passe.
    if ([410, 429].includes(err.status)) loginStep(null);
    if (loginTicket) { $('#login-code input').value = ''; $('#login-code input').focus(); }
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
    root.innerHTML = T`<div class="modal-bg"><div class="modal">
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
      if (f.new.value !== f.confirm.value) return err(T('Les deux mots de passe ne correspondent pas.'));
      try {
        await api('POST', '/me/password', { current: f.current.value, new: f.new.value });
      } catch (x) { return err(x.message); }
      root.innerHTML = '';
      S.user.must_change_password = false;
      resolve();
    };
  });
}

// Double authentification imposée : rien d'autre ne répond avant sa mise en place.
function forceMfaSetup() {
  return new Promise((resolve) => {
    const root = $('#modal-root');
    root.innerHTML = T`<div class="modal-bg"><div class="modal"><div class="modal-head"><h2>Double authentification obligatoire</h2></div>
      <div class="modal-body"><p style="margin-top:0">L'administrateur la demande pour votre compte. Il faut une application d'authentification sur votre téléphone.</p><div id="fm"></div></div>
      <div class="modal-foot"><button class="btn" id="fm-out">Déconnexion</button></div></div></div>`;
    $('#fm-out', root).onclick = async () => { try { await api('POST', '/auth/logout'); } catch { /* ignore */ } location.reload(); };
    mfaSetup($('#fm', root), async () => { root.innerHTML = ''; S.user = await api('GET', '/auth/me'); resolve(); });
  });
}

async function enterApp() {
  $('#login').classList.add('hidden');
  if (S.user.must_change_password) await forcePasswordChange();
  // Relu : le changement de mot de passe peut laisser place à cette obligation.
  if (S.user.must_setup_mfa) await forceMfaSetup();
  $('#app').classList.remove('hidden');
  const source = { local: T('compte local'), ldap: 'LDAP', oidc: 'SSO' }[S.user.source] || esc(S.user.source);
  $('#whoami').innerHTML = `${esc(S.user.display_name || S.user.username)}<small>${ROLES[S.user.role][0]}, ${source}</small>`;
  $$('#nav a[data-area]').forEach((a) => a.classList.toggle('hidden', !a.dataset.area.split(' ').some((x) => can(x, 'read'))));
  $('#lang-box').classList.toggle('hidden', !can('settings', 'write'));
  $('#lang').innerHTML = languageOptions();
  $('#lang').onchange = async (e) => {
    try { await api('PUT', '/settings/language', { language: e.target.value }); location.reload(); } catch (err) { toast(err.message, 'err'); e.target.value = I18N.code; }
  };
  // Un titre sans aucune entrée visible disparaît aussi.
  $$('#nav h6').forEach((t) => {
    let e = t.nextElementSibling, shown = false;
    for (; e && e.tagName !== 'H6'; e = e.nextElementSibling) shown ||= !e.classList.contains('hidden');
    t.classList.toggle('hidden', !shown);
  });
  try { S.settings = await api('GET', '/settings'); } catch { /* ignore */ }
  route();
  refreshCounts();
  clearInterval(S.counts);
  S.counts = setInterval(() => { if (S.user && !document.hidden) refreshCounts(); }, 15000);
}

// Chaque langue, écrite dans cette langue ; celle de l'application d'abord choisie.
const languageOptions = () => I18N.all.map(([code, name]) => `<option value="${code}" lang="${code}" ${code === I18N.code ? 'selected' : ''}>${name}</option>`).join('');

// Compteurs du menu.
async function refreshCounts() {
  let c;
  try { c = await api('GET', '/summary'); } catch { return; }
  const set = (k, text, cls = '') => { const e = $(`[data-count=${k}]`); e.textContent = text; e.className = `count ${cls}`; };
  set('hosts', c.hosts || '');
  set('groups', c.groups || '');
  set('running', c.running ? T`${c.running} en cours` : '');
  set('alerts', c.alerts || '', c.critical ? 'bad' : c.alerts ? 'mid' : '');
  $('#version').innerHTML = versionText(c.release);
  // Langue changée depuis un autre poste : la page la reprend, sauf saisie en cours.
  if (c.language !== I18N.code && !$('#modal-root').innerHTML && !/^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName)) location.reload();
  // La vérification lancée à la connexion ne dure que quelques secondes.
  if (c.release.checking) setTimeout(refreshCounts, 2000);
}

// Version du serveur, et si c'est la dernière publiée. Toujours cliquable.
function versionText(v) {
  const known = v.state === 'behind' ? T`<b>${esc(v.latest)} disponible</b>` : v.state === 'current' ? T`à jour ${ico('circle-check')}` : v.checking ? T('vérification…') : T('non vérifiée');
  return T`<button class="link" data-version title="Version installée et dernière version publiée">${esc(v.version)}, ${known}</button>`;
}
addEventListener('click', (e) => { if (e.target.closest('[data-version]')) versionModal(); });

// Ce qui a empêché la vérification, et quoi faire.
function versionProblem(v) {
  if (v.reason === 'hidden') return T`<b>GitHub ne montre aucune version d'Homeostat</b><p>Le dépôt est privé, ou n'est plus à cette adresse.</p>`;
  if (v.reason === 'limit') return T`<b>GitHub limite le nombre de demandes</b><p>Prochaine vérification possible le ${fmtDate(v.retry_at)}.</p>`;
  if (v.reason === 'unreachable') return T`<b>GitHub ne répond pas</b><p>Le serveur doit pouvoir joindre <span class="mono">api.github.com</span> en HTTPS (port 443), directement ou par un proxy.</p><p class="small">${esc(v.error)}</p>`;
  return T`<b>Vérification impossible</b><p>${esc(v.error)}</p>`;
}
// Notes d'une version : le Markdown de CHANGELOG.md (titres, listes, gras, code, liens https), tout le reste en texte.
function markdown(text) {
  const inline = (t) => esc(t).split(/(`[^`]+`)/).map((x, i) => (i % 2 ? `<code>${x.slice(1, -1)}</code>` : x
    .replace(/\[([^\]]+)\]\((https:\/\/[^\s)]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>')
    .replace(/\*\*(.+?)\*\*/g, '<b>$1</b>'))).join('');
  const out = [];
  let items = [];
  const flush = () => { if (items.length) out.push(`<ul>${items.map((x) => `<li>${inline(x)}</li>`).join('')}</ul>`); items = []; };
  for (const line of text.split(/\r?\n/)) {
    const item = line.match(/^\s*[-*] (.*)/), head = line.match(/^#+ (.*)/);
    if (item) items.push(item[1]);
    else if (!line.trim()) flush();
    else if (items.length && /^\s/.test(line)) items[items.length - 1] += ` ${line.trim()}`;
    else { flush(); out.push(head ? `<h4>${inline(head[1])}</h4>` : `<p>${inline(line)}</p>`); }
  }
  flush();
  return out.join('');
}
// Une description de Release contient l'anglais, puis le français sous « ## Français » (packaging/release-notes.sh).
function notesIn(body) {
  const [en, fr] = body.split(/^---\s*^## Français\s*$/m);
  return I18N.code === 'fr' && fr ? fr : en;
}
// Nouveautés des versions plus récentes que celle installée, en français ou en anglais.
const versionNews = (v) => (v.news.length ? `<h3 style="margin:18px 0 8px">${T('Nouveautés')}</h3><div class="news" lang="${I18N.code === 'fr' ? 'fr' : 'en'}" tabindex="0">${v.news.map((n) => `<section><h4>${esc(n.version)}${n.published_at ? ` <span class="muted small">${fmtDate(n.published_at)}</span>` : ''}</h4>${markdown(notesIn(n.body))}</section>`).join('')}</div>` : '');
function versionUpdate(v) {
  if (!v.update || !isAdmin()) return '';
  const where = v.update.kind === 'docker' ? T('Sur la machine Docker, dans le dossier du projet') : T('Sur le serveur, en root');
  return T`<h3 style="margin:18px 0 4px">Mettre à jour</h3><p class="muted small" style="margin:0 0 8px">Faites une <a href="#/settings" data-close>sauvegarde</a> avant. Les agents se mettent à jour ensuite, si les nouveautés le demandent.</p>
    <div class="cmd-head small"><span>${where}</span>${copyBtn(v.update.command)}</div><div class="cmd" id="vs-cmd">${esc(v.update.command)}</div>`;
}
async function versionModal() {
  const m = modal(T('Version d\'Homeostat'), '<div id="vs"></div>', {
    wide: true,
    foot: T`<a class="btn" id="vs-notes" target="_blank" rel="noopener noreferrer">Notes de version</a><button class="btn primary" id="vs-check">Vérifier maintenant</button>`,
  });
  const el = $('#vs', m.root), go = $('#vs-check', m.root);
  const draw = (v) => {
    if (!el.isConnected) return;
    const result = v.checking ? T('vérification…') : !v.tried_at ? T('jamais') : `${fmtDate(v.tried_at)}, ${v.reason ? T('en échec') : T('réussie')}`;
    $('#vs-notes', m.root).href = v.notes;
    el.innerHTML = T`<dl class="dl"><dt>Version installée</dt><dd>${esc(v.version)}</dd>
        <dt>Dernière version publiée</dt><dd>${v.latest ? `${esc(v.latest)} ${v.state === 'behind' ? pill('accent', 'download', T('Disponible')) : v.state === 'current' ? pill('ok', 'circle-check', T('À jour')) : T`<span class="muted">vue le ${fmtDate(v.checked_at)}</span>`}` : T('<span class="muted">inconnue</span>')}</dd>
        <dt>Dernière vérification</dt><dd>${result}</dd></dl>
      ${v.reason && !v.checking ? `<div class="alert warn" style="margin:14px 0 0">${versionProblem(v)}</div>` : ''}
      ${versionUpdate(v)}${versionNews(v)}
      ${isAdmin() ? T`<label class="inline" style="margin:16px 0 0"><input type="checkbox" id="vs-auto" ${v.automatic ? 'checked' : ''}> Vérifier à chaque connexion et une fois par jour</label>` : ''}`;
    $$('[data-close]', el).forEach((x) => { x.onclick = m.close; });
    if ($('#vs-auto', el)) $('#vs-auto', el).onchange = (e) => run(() => api('PUT', '/version', { automatic: e.target.checked }), e.target.checked ? T('Vérification automatique activée') : T('Vérification automatique arrêtée'));
  };
  const check = async () => {
    go.disabled = true;
    try { draw({ ...await api('GET', '/version'), checking: true }); draw(await api('POST', '/version/check')); } catch (e) { toast(e.message, 'err'); }
    go.disabled = false;
    refreshCounts();
  };
  go.onclick = check;
  const load = async () => {
    const v = await api('GET', '/version');
    draw(v);
    if (v.checking && el.isConnected) setTimeout(load, 1000);
  };
  await run(load);
}

// ---------------------------------------------------------------------------
// Thème et recherche globale
// ---------------------------------------------------------------------------
function themeButton() {
  const dark = document.documentElement.dataset.theme === 'dark';
  const b = $('#theme');
  b.innerHTML = ico(dark ? 'sun' : 'moon');
  b.title = dark ? T('Passer en clair') : T('Passer en sombre');
  b.setAttribute('aria-label', b.title);
}
$('#theme').addEventListener('click', () => {
  const t = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem('theme', t); } catch { /* stockage refusé : le choix dure jusqu'au rechargement */ }
  themeButton();
});
themeButton();
$$('[data-ico]').forEach((e) => e.insertAdjacentHTML('afterbegin', ico(e.dataset.ico)));

const Search = {
  seq: 0,
  close() { $('#results').classList.add('hidden'); },
  async run() {
    const q = $('#q').value.trim();
    const seq = ++this.seq;
    if (q.length < 2 && !/^#?\d+$/.test(q)) return this.close();
    let r;
    try { r = await api('GET', '/search?q=' + encodeURIComponent(q)); } catch { return; }
    if (seq !== this.seq) return; // une frappe plus récente a pris le relais
    const part = (title, icon, rows) => (rows.length ? `<b>${title}</b>${rows.map(([href, name, hint]) => `<a href="${href}">${ico(icon, 's')}<span>${esc(name)}</span><span>${esc(hint)}</span></a>`).join('')}` : '');
    const html = part(T('Hosts'), 'server', r.hosts.map((h) => [`#/hosts/${encodeURIComponent(h.id)}`, h.name, h.pending ? T`${h.pending} MAJ en attente` : h.os_name || osFamily(h.os)]))
      + part(T('Paquets'), 'package', r.packages.map((p) => [`#/software?q=${encodeURIComponent(p.name)}`, p.name, `${plural(p.hosts, 'host')}${p.outdated ? T`, ${p.outdated} à mettre à jour` : ''}`]))
      + part(T('Tâches'), 'history', r.jobs.map((j) => [`#/jobs/${j.id}`, T`${KIND[j.kind]} #${j.id} sur ${j.host_name}`, (JOB_STATUS[j.status] || ['', '', j.status])[2].toLowerCase()]));
    $('#results').innerHTML = html || T('<p>Aucun résultat</p>');
    $('#results a')?.classList.add('sel');
    $('#results').classList.remove('hidden');
  },
  move(d) {
    const a = $$('#results a');
    if (!a.length) return;
    const i = (a.findIndex((x) => x.classList.contains('sel')) + d + a.length) % a.length;
    a.forEach((x, k) => x.classList.toggle('sel', k === i));
    a[i].scrollIntoView({ block: 'nearest' });
  },
};
{
  let deb;
  const q = $('#q');
  q.addEventListener('input', () => { clearTimeout(deb); deb = setTimeout(() => Search.run(), 180); });
  q.addEventListener('focus', () => { if (q.value) Search.run(); });
  q.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); Search.move(e.key === 'ArrowDown' ? 1 : -1); }
    else if (e.key === 'Enter') { e.preventDefault(); if (!$('#results').classList.contains('hidden')) $('#results a.sel')?.click(); }
    else if (e.key === 'Escape') { Search.close(); q.blur(); }
  });
  $('#results').addEventListener('click', (e) => { if (e.target.closest('a')) { Search.seq++; Search.close(); q.value = ''; q.blur(); } });
  document.addEventListener('pointerdown', (e) => { if (!e.target.closest('#search')) Search.close(); });
  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k' && S.user && !$('#modal-root').innerHTML) { e.preventDefault(); q.focus(); q.select(); }
  });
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
  [/^#\/alerts$/, pageAlerts],
  [/^#\/logs$/, pageLogs],
  [/^#\/users$/, pageUsers],
  [/^#\/integrations$/, pageIntegrations],
  [/^#\/settings$/, pageSettings],
  [/^#\/account$/, pageAccount],
];

async function route() {
  if (!S.user) return;
  clearInterval(S.timer);
  S.redraw = null;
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
window.addEventListener('hashchange', () => {
  // Une fenêtre ouverte se ferme avec sa page, sauf celles qu'on ne peut pas quitter.
  const x = $('#modal-root [data-close]');
  if (x) x.click();
  route();
});

function autoRefresh(fn, ms = 15000) {
  const r = S.route;
  S.timer = setInterval(() => { if (S.route === r && document.visibilityState === 'visible' && !$('#modal-root').innerHTML) fn(); }, ms);
}

const main = () => $('#main');

// ---------------------------------------------------------------------------
// Dashboard
// ---------------------------------------------------------------------------
// Un problème : icône, titre, détail, date.
const todo = (critical, title, text, when = '') => `<div class="todo">${ico(critical ? 'circle-x' : 'triangle-alert', critical ? 'crit' : 'warn')}<div>${title}<p>${text}</p></div>${when ? `<span>${when}</span>` : ''}</div>`;
const canPick = () => canScan() || can('hosts');
const canScan = () => can('patches') || can('containers');
const hostLink = (id, name) => `<a class="lk" href="#/hosts/${esc(id)}">${esc(name)}</a>`;

async function pageDashboard() {
  let last = '';
  const render = async () => {
    const [d, al] = await Promise.all([api('GET', '/dashboard'), api('GET', '/alerts?limit=4')]);
    // Rien de neuf : on ne redessine qu'une fois par minute (dates relatives).
    const sig = JSON.stringify([d, al, Math.floor(Date.now() / 60000)]);
    if (sig === last || $('#chart .tip:not([hidden])')) return;
    last = sig;
    const patches = d.patch_jobs_30d + d.patches_failed_30d;
    const kpi = (href, icon, label, value, hint) => `<a href="${href}"><span class="l">${ico(icon, 's')}${label}</span><div class="v">${value}</div><span class="h">${hint}</span></a>`;
    const offline = d.hosts_offline ? T`, ${d.hosts_offline} hors ligne` : '';
    main().innerHTML = T`
      <div class="page-head"><div><h1>Vue du parc</h1><div class="sub muted">${d.hosts_total
        ? d.hosts_with_updates ? (many(d.hosts_with_updates) ? T`${d.hosts_with_updates} hosts sur ${d.hosts_total} ont des mises à jour en attente` : T`1 host sur ${d.hosts_total} a des mises à jour en attente`) : T('Aucune mise à jour en attente')
        : can('hosts') ? T('Ajoutez un premier host pour commencer') : T('Aucun host visible avec vos droits')}</div></div>
        <div class="actions">${d.hosts_total && canScan() ? T`<button class="btn" id="scan-all">${ico('refresh-cw', 's')}Tout scanner</button>` : ''}${can('hosts') ? T`<button class="btn primary" id="add-host">${ico('plus', 's')}Ajouter un host</button>` : ''}</div></div>
      <div class="panel strip">
        ${kpi('#/hosts', 'server', T('Hosts en ligne'), d.hosts_online, T`sur ${d.hosts_total}${offline}`)}
        ${kpi('#/hosts?filter=updates', 'package', T('Mises à jour en attente'), d.updates_pending, T`sur ${plural(d.hosts_with_updates, 'host')}${d.containers_pending ? T`, et ${plural(d.containers_pending, 'conteneur')}` : ''}`)}
        ${kpi('#/hosts?filter=security', 'shield-alert', T('De sécurité'), d.updates_security, T`sur ${plural(d.hosts_with_security, 'host')}`)}
        ${kpi('#/hosts?filter=reboot', 'rotate-cw', T('Redémarrages requis'), d.hosts_reboot_required, d.reboot_hosts.length ? esc(d.reboot_hosts.slice(0, 2).join(', ')) + (d.reboot_hosts.length > 2 ? '…' : '') : T('aucun'))}
        ${kpi('#/jobs?kind=upgrade', 'history', T('Patchs réussis, 30 jours'), d.patch_jobs_30d, patches ? T`sur ${patches} terminés` : T('aucun lancé'))}
      </div>
      <div class="grid three">
        <section class="panel"><h2>État du parc</h2>${donut(d)}</section>
        <section class="panel"><h2>Systèmes</h2>${osBars(d.systems)}</section>
        <section class="panel"><div class="panel-head"><h2>Mises à jour en attente, 30 jours</h2><div class="legend"><span><i style="background:var(--s1)"></i>Total</span><span><i style="background:var(--s2)"></i>Sécurité</span></div></div><div id="chart" class="linechart"></div></section>
      </div>
      <div class="grid two">
        <section class="panel flush"><div class="panel-head"><h2>Dernières tâches</h2><a href="#/jobs">Tout voir</a></div>${d.recent_jobs.length ? T`<div class="table-wrap"><table><thead><tr><th>Host</th><th>Opération</th><th>Résultat</th><th class="num">MAJ</th><th>Quand</th></tr></thead><tbody>
          ${d.recent_jobs.slice(0, 7).map((j) => `<tr class="clickable" data-href="#/jobs/${j.id}"><td><a class="lk" href="#/jobs/${j.id}">${esc(j.host_name)}</a></td><td class="muted">${KIND[j.kind]}, ${(TRIGGER[j.trigger] || j.trigger).toLowerCase()}</td>
          <td>${jobPill(j.status, j.progress)}</td><td class="num">${j.progress ? j.progress[0] : j.applied_count || ''}</td><td class="muted nowrap">${j.status === 'running' ? T('maintenant') : ago(j.at)}</td></tr>`).join('')}</tbody></table></div>` : T('<div class="empty">Aucun patch pour le moment</div>')}</section>
        <section class="panel flush"><div class="panel-head"><h2>Alertes ouvertes</h2>${al.open ? `<a href="#/alerts">${al.open > 1 ? T`Les ${al.open} alertes` : T('Voir')}</a>` : ''}</div>${al.alerts.length
          ? al.alerts.map((a) => todo(a.severity === 'critical', hostLink(a.host_id, a.host_name), esc(a.message), ago(a.opened_at))).join('')
          : T('<div class="empty">Aucune alerte ouverte</div>')}</section>
      </div>`;
    lineChart($('#chart'), d.history);
    bindRows();
    if ($('#add-host')) $('#add-host').onclick = async () => { await loadGroups(); addHostModal(render); };
    if ($('#scan-all')) $('#scan-all').onclick = async () => {
      const hosts = (await run(() => api('GET', '/hosts'))).filter((h) => h.status === 'active').map((h) => h.id);
      if (!hosts.length) return toast(T('Aucun host enrôlé'), 'err');
      const r = await run(() => api('POST', '/hosts/bulk', { host_ids: hosts, action: 'scan' }));
      toast(many(r.created.length) ? T`${r.created.length} scans demandés` : T`${r.created.length} scan demandé`, 'ok', r.created.length ? [`#/jobs${r.batch ? `?batch=${r.batch}` : ''}`, T('Voir les tâches')] : null);
    };
  };
  await render();
  autoRefresh(render, 10000);
}

function donut(d) {
  const parts = [[T('À jour'), d.hosts_up_to_date, 'good', 'online'], [T('À patcher'), d.hosts_to_patch, 'warn', 'online'], [T('En erreur'), d.hosts_error, 'crit', 'error'],
    [T('Hors ligne'), d.hosts_offline, 'off', 'offline'], [T('À enrôler'), d.hosts_pending, 's1', 'pending']].filter((p, i) => p[1] || i < 4);
  const R = 52, C = 2 * Math.PI * R, shown = parts.filter((p) => p[1]).length;
  let at = 0;
  const arcs = parts.map(([n, v, k]) => {
    if (!v) return '';
    const len = (v / d.hosts_total) * C;
    const s = `<circle cx="66" cy="66" r="${R}" stroke="var(--${k})" stroke-dasharray="${Math.max(len - (shown > 1 ? 2.5 : 0), 1)} ${C}" stroke-dashoffset="${-at}"><title>${n} : ${v}</title></circle>`;
    at += len;
    return s;
  }).join('');
  return `<div class="donut"><svg viewBox="0 0 132 132" role="img" aria-label="${parts.map(([n, v]) => `${n} : ${v}`).join(', ')}">
    <g transform="rotate(-90 66 66)" fill="none" stroke-width="16">${arcs || `<circle cx="66" cy="66" r="${R}" stroke="var(--grid)"/>`}</g>
    <text class="num" x="66" y="68" text-anchor="middle">${d.hosts_total}</text><text class="unit" x="66" y="84" text-anchor="middle">${many(d.hosts_total) ? 'hosts' : 'host'}</text></svg>
    <div class="leg">${parts.map(([n, v, k, s]) => `<a href="#/hosts?state=${s}${k === 'warn' ? '&filter=updates' : ''}"><span class="dot" style="background:var(--${k})"></span>${n}<b>${v}</b></a>`).join('')}</div></div>`;
}

function osBars(systems) {
  if (!systems.length) return T('<div class="empty">Aucun host</div>');
  // Au-delà de 5 lignes, le reste est regroupé.
  const rows = systems.length > 6 ? [...systems.slice(0, 5), [T('Autres'), systems.slice(5).reduce((n, s) => n + s[1], 0)]] : systems;
  const max = Math.max(...rows.map((r) => r[1]));
  return `<div class="bars">${rows.map(([n, v]) => `<div><span title="${esc(n)}">${esc(n)}</span><span><i style="width:${(v / max) * 100}%"></i></span><b>${v}</b></div>`).join('')}</div>`;
}

// history : [[jour, en attente, dont sécurité], …], un relevé par jour.
function lineChart(el, history) {
  if (!canAll('patches', 'read')) { el.innerHTML = T('<div class="empty">Cette courbe compte tout le parc : elle demande la lecture des tâches sur tous les hosts.</div>'); return; }
  if (history.length < 2) {
    el.innerHTML = `<div class="empty">${history.length ? T`Premier relevé aujourd'hui : ${history[0][1]} en attente, dont ${history[0][2]} de sécurité. La courbe commence demain.` : T('La courbe commence avec le premier inventaire.')}</div>`;
    return;
  }
  const day = (s) => Date.parse(s + 'T12:00:00');
  const label = (t, month = 'short') => new Date(t).toLocaleDateString(I18N.locale, { day: 'numeric', month });
  const pts = history.map(([d, total, sec]) => ({ t: day(d), total, sec }));
  const W = Math.max(el.clientWidth, 280), H = 200, l = 34, r = 88, top = 12, b = 26;
  const t0 = pts[0].t, t1 = pts[pts.length - 1].t;
  const raw = Math.max(4, ...pts.map((p) => p.total));
  const mag = 10 ** Math.floor(Math.log10(raw / 4));
  const tick = Math.max(1, [1, 2, 2.5, 5, 10].map((m) => m * mag).find((m) => m * 4 >= raw && Number.isInteger(m)) || 10 * mag);
  const ticks = [0, 1, 2, 3, 4].map((i) => i * tick).filter((v, i) => i === 0 || v - tick < raw);
  const max = ticks[ticks.length - 1];
  const x = (t) => l + ((t - t0) / (t1 - t0)) * (W - l - r);
  const y = (v) => top + (1 - v / max) * (H - top - b);
  const path = (k) => pts.map((p, i) => `${i ? 'L' : 'M'}${x(p.t).toFixed(1)} ${y(p[k]).toFixed(1)}`).join('');
  const end = pts[pts.length - 1];
  // Étiquettes de fin écartées si les deux courbes se touchent.
  let ya = y(end.total), yb = y(end.sec);
  if (yb - ya < 15) { const m = Math.min(Math.max((ya + yb) / 2, top + 8), H - b - 8); ya = m - 7.5; yb = m + 7.5; }
  const n = Math.min(pts.length, W < 460 ? 3 : 5);
  const marks = [...new Set(Array.from({ length: n }, (_, i) => Math.round((i * (pts.length - 1)) / (n - 1))))];
  el.innerHTML = T`<svg width="${W}" height="${H}" role="img" aria-label="Mises à jour en attente : ${end.total} aujourd'hui, dont ${end.sec} de sécurité">
    ${ticks.map((v) => `<line x1="${l}" x2="${W - r}" y1="${y(v)}" y2="${y(v)}" stroke="var(--grid)"/><text x="${l - 8}" y="${y(v) + 4}" text-anchor="end">${v}</text>`).join('')}
    ${marks.map((i) => `<text x="${x(pts[i].t)}" y="${H - 6}" text-anchor="middle">${label(pts[i].t)}</text>`).join('')}
    <line class="cross" y1="${top}" y2="${H - b}" stroke="var(--ink3)" visibility="hidden"/>
    ${[['total', '--s1'], ['sec', '--s2']].map(([k, c]) => `<path d="${path(k)}" fill="none" stroke="var(${c})" stroke-width="2" stroke-linejoin="round"/><circle cx="${x(end.t)}" cy="${y(end[k])}" r="4.5" fill="var(${c})" stroke="var(--panel)" stroke-width="2"/>`).join('')}
    <text class="end" x="${W - r + 11}" y="${ya + 4}">${end.total} au total</text><text class="end" x="${W - r + 11}" y="${yb + 4}">${end.sec} sécurité</text></svg><div class="tip" hidden></div>`;
  const tip = $('.tip', el), cross = $('.cross', el);
  el.onpointermove = (e) => {
    const px = e.clientX - el.getBoundingClientRect().left;
    const p = pts.reduce((a, c) => (Math.abs(x(c.t) - px) < Math.abs(x(a.t) - px) ? c : a));
    cross.setAttribute('x1', x(p.t)); cross.setAttribute('x2', x(p.t)); cross.setAttribute('visibility', 'visible');
    tip.hidden = false;
    tip.textContent = T`${label(p.t, 'long')} : ${p.total} en attente, dont ${p.sec} de sécurité`;
    tip.style.left = `${Math.max(0, Math.min(W - tip.offsetWidth, x(p.t) - tip.offsetWidth / 2))}px`;
  };
  el.onpointerleave = () => { tip.hidden = true; cross.setAttribute('visibility', 'hidden'); };
  S.redraw = () => { if (el.isConnected) lineChart(el, history); };
}
let redrawTimer;
addEventListener('resize', () => { clearTimeout(redrawTimer); redrawTimer = setTimeout(() => S.redraw && S.redraw(), 150); });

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
const groupOptions = (sel, empty = T('Aucun groupe'), groups = S.groups) =>
  (empty ? `<option value="">${empty}</option>` : '') + groups.map((g) => `<option value="${g.id}" ${String(sel) === String(g.id) ? 'selected' : ''}>${esc(g.name)}</option>`).join('');

// Groupes où ce compte peut ranger un host. Sans groupe : il faut les droits sur tout le parc.
const groupChoices = (sel) => groupOptions(sel, canAll('hosts') ? T('Aucun groupe') : '', S.groups.filter((g) => canOn(g, 'hosts')));

// Conteneurs : grisé dès qu'un des hosts choisis n'est pas géré, avec la raison au survol.
function dockerOnly(box, hosts) {
  const none = hosts.filter((h) => !h.docker).map((h) => h.name);
  $('button', box).disabled = none.length > 0 || !hosts.length;
  const names = `${none.slice(0, 8).join(', ')}${none.length > 8 ? '…' : ''}`;
  box.title = !none.length ? '' : `${none.length > 1 ? T('La gestion Docker n\'est pas activée sur ces hosts :') : T('La gestion Docker n\'est pas activée sur ce host :')} ${names}`;
}
// Résultat d'une action groupée : ce qui part, et pourquoi le reste ne part pas.
function bulkToast(r) {
  const reasons = [...new Set(r.skipped.map((x) => x.reason))].join(' ; ');
  const left = r.skipped.length;
  toast(T`${plural(r.created.length, 'tâche')} en file${!left ? '' : many(left) ? T`, ${left} hosts laissés de côté : ${reasons}` : T`, ${left} host laissé de côté : ${reasons}`}`,
    r.created.length ? 'ok' : 'err', r.created.length ? [`#/jobs${r.batch ? `?batch=${r.batch}` : ''}`, T('Voir les tâches')] : null);
}

// « Actualiser » et l'heure du dernier chargement, sur les listes suivies en direct.
const refreshButton = () => T`<span class="small muted" id="fresh-at"></span><button class="btn" id="fresh">${ico('refresh-cw', 's')}Actualiser</button>`;
const refreshed = () => { $('#fresh-at').textContent = T`Actualisé à ${new Date().toLocaleTimeString(I18N.locale)}`; };
function bindRefresh(load) {
  $('#fresh').onclick = async (e) => {
    const b = e.currentTarget;
    b.disabled = true;
    await run(load).catch(() => {});
    b.disabled = false;
  };
}

// Tableau CSV des machines affichées.
function exportHosts(hosts) {
  if (!hosts.length) return void toast(T('Aucune machine à exporter'), 'err');
  const yes = (x) => (x ? T('oui') : T('non'));
  const patches = (f) => (h) => (canOn(h, 'patches', 'read') ? f(h) : '');
  const hw = (h) => JSON.parse(h.hardware || '{}');
  const gib = (b) => (b ? (b / 2 ** 30).toLocaleString(I18N.locale, { maximumFractionDigits: 1, useGrouping: false }) : '');
  const at = (d) => (d ? new Date(d).toLocaleString(I18N.locale) : '');
  const cols = [[T('Nom'), (h) => h.name], [T('Nom d\'hôte'), (h) => h.hostname], [T('Adresses IP'), (h) => JSON.parse(h.ip_addresses || '[]').join(' ')],
    [T('Groupe'), (h) => h.group_name], [T('État'), (h) => (STATE[h.state] || [])[2]], [T('Système'), (h) => h.os_name || osFamily(h.os)], [T('Version'), (h) => h.os_version], [T('Architecture'), (h) => h.arch],
    [T('Processeur'), (h) => hw(h).cpu], [T('Cœurs'), (h) => hw(h).cores], [T('Threads'), (h) => hw(h).threads], [T('Mémoire (Gio)'), (h) => gib(hw(h).memory_bytes)],
    [T('Mises à jour'), patches((h) => h.pending_updates)], [T('Dont sécurité'), patches((h) => h.security_updates)], [T('Conteneurs à mettre à jour'), (h) => (canOn(h, 'containers', 'read') ? h.pending_containers : '')],
    [T('Redémarrage requis'), (h) => yes(h.reboot_required)], [T('Fin de support'), (h) => (h.support ? day(h.support.end) : '')], [T('Agent'), (h) => h.agent_version], [T('Dernier inventaire'), (h) => at(h.last_inventory_at)], [T('Dernier contact'), (h) => at(h.last_seen)], [T('Notes'), (h) => h.notes]];
  // Excel lit « ; » là où la virgule sert aux décimales. L'apostrophe empêche un texte d'être pris pour une formule.
  const sep = I18N.code === 'en' ? ',' : ';';
  const cell = (v) => `"${String(v ?? '').replace(/^[=+\-@\t\r]/, "'$&").replaceAll('"', '""')}"`;
  const lines = [cols.map(([t]) => cell(t)), ...hosts.map((h) => cols.map(([, f]) => cell(f(h))))].map((l) => l.join(sep));
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([`\ufeff${lines.join('\r\n')}\r\n`], { type: 'text/csv;charset=utf-8' }));
  a.download = `homeostat-${new Date().toLocaleDateString('sv')}.csv`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}

async function pageHosts() {
  await loadGroups();
  const params = new URLSearchParams(location.hash.split('?')[1] || '');
  main().innerHTML = T`
    <div class="page-head"><div><h1>Hosts</h1><div class="sub muted" id="hosts-sub"></div></div>
      <div class="actions">${refreshButton()}<button class="btn" id="csv" title="${T('Les machines affichées, dans un tableau à ouvrir avec Excel ou LibreOffice')}">${ico('download', 's')}Exporter</button>${can('hosts') ? T`<button class="btn primary" id="add-host">${ico('plus', 's')}Ajouter un host</button>` : ''}</div></div>
    <div class="toolbar">
      <input type="search" id="f-search" placeholder="Filtrer par nom ou adresse IP" aria-label="Filtrer">
      <select id="f-state" aria-label="État"><option value="">Tous les états</option><option value="online">En ligne</option><option value="offline">Hors ligne</option><option value="error">En erreur</option><option value="pending">À enrôler</option></select>
      <select id="f-need" aria-label="À faire"><option value="">Tous les besoins</option><option value="updates">Mises à jour en attente</option><option value="security">Mises à jour de sécurité</option><option value="reboot">Redémarrage requis</option></select>
      <select id="f-os" aria-label="Système"><option value="">Tous les systèmes</option><option value="debian">Debian</option><option value="windows">Windows</option></select>
      <select id="f-group" aria-label="Groupe">${groupOptions('', T('Tous les groupes'))}</select>
    </div>
    <div id="bulk" class="bulkbar hidden"><b id="bulk-n"></b>
      ${canScan() ? T('<button class="btn small" data-bulk="scan">Scanner</button>') : ''}${can('patches') ? T('<button class="btn small primary" data-bulk="upgrade">Patcher</button>') : ''}
      ${can('containers') ? T('<span id="bulk-ct"><button class="btn small" data-bulk="containers">Mettre à jour les conteneurs</button></span>') : ''}
      ${can('patches') ? T('<button class="btn small" data-bulk="agent" id="bulk-agent">Mettre à jour l\'agent</button><button class="btn small" data-bulk="disk_tools" id="bulk-disks">Installer smartmontools</button><button class="btn small danger" data-bulk="reboot">Redémarrer</button>') : ''}
      ${can('hosts') ? T('<button class="btn small" id="bulk-group">Changer de groupe</button>') : ''}</div>
    <div class="panel flush"><div class="table-wrap" id="hosts-table"></div></div>`;
  if (params.get('filter')) $('#f-need').value = params.get('filter');
  if (params.get('state')) $('#f-state').value = params.get('state');
  const sel = new Set(), seen = new Map();
  let shown = [];
  const render = async () => {
    const q = new URLSearchParams({ search: $('#f-search').value, os: $('#f-os').value, state: $('#f-state').value });
    if ($('#f-group').value) q.set('group', $('#f-group').value);
    const need = { updates: (h) => h.pending_updates || h.pending_containers, security: (h) => h.security_updates, reboot: (h) => h.reboot_required }[$('#f-need').value];
    const all_ = await api('GET', '/hosts?' + q);
    if (!$('#hosts-table')) return;
    all_.forEach((h) => seen.set(h.id, h));
    refreshed();
    const hosts = shown = need ? all_.filter(need) : all_;
    const filtered = need || [...q.values()].some(Boolean);
    $('#hosts-sub').textContent = `${plural(hosts.length, 'host')}${filtered ? T(' avec ces filtres') : ''}`;
    const top = $('#hosts-table').scrollTop;
    $('#hosts-table').innerHTML = hosts.length ? T`<table><thead><tr>
      ${canPick() ? T('<th class="check"><input type="checkbox" id="sel-all" aria-label="Tout sélectionner"></th>') : ''}
      <th>Host</th><th>Système</th><th>Groupe</th><th>État</th><th>Mises à jour</th><th>À surveiller</th><th>Dernier contact</th><th>Agent</th></tr></thead><tbody>
      ${hosts.map((h) => { const known = h.status === 'active' && h.last_inventory_at; const watch = [
        h.reboot_required && pill('warn', 'rotate-cw', T('Redémarrage requis')),
        h.reboot_late && pill('err', 'rotate-cw', T('Pas revenue'), T('Redémarrage lancé, machine pas revenue dans le délai')),
        h.disk_alerts && h.disk_alerts.length && pill('warn', 'hard-drive', T('Disque'), h.disk_alerts.join(' ; ')),
        failedUnits(h).length && pill('warn', 'triangle-alert', T('Services'), failedUnits(h).join(', ')),
        h.agent_old && pill('', 'circle-arrow-up', T('Agent ancien'), agentOldWhy(h)),
        h.docker_issue && pill('warn', 'container', 'Docker', DOCKER_ISSUE[h.docker_issue]),
        h.container_faults && pill('err', 'container', T('Conteneurs'), h.container_faults),
        !h.container_faults && h.last_containers_status === 'failed' && pill(h.broken_containers ? 'err' : 'warn', 'container', T('Conteneurs'), h.last_containers_error || ''),
        inMaintenance(h),
      ].filter(Boolean); return `<tr class="clickable" data-href="#/hosts/${h.id}">
        ${canPick() ? T`<td class="check"><input type="checkbox" class="sel" value="${h.id}" aria-label="Sélectionner ${esc(h.name)}" ${sel.has(h.id) ? 'checked' : ''} ${canOn(h, 'hosts') || (h.status === 'active' && (canOn(h, 'patches') || canOn(h, 'containers'))) ? '' : 'disabled'}></td>` : ''}
        <td>${hostLink(h.id, h.name)}<div class="small muted">${esc(JSON.parse(h.ip_addresses || '[]').slice(0, 1).join('') || h.hostname || '')}</div></td>
        <td>${osName(h)}</td>
        <td class="muted">${groupTag(h.group_name || '', h.group_color)}</td>
        <td>${h.active_jobs ? T('<span class="live">Au travail</span>') : statePill(h.state)}</td>
        <td class="nowrap">${!known || !canOn(h, 'patches', 'read') ? '' : h.pending_updates ? `${h.pending_updates}${h.security_updates ? ` ${pill('err', 'shield-alert', h.security_updates, T('dont sécurité'))}` : ''}` : h.pending_containers ? '' : T('<span class="muted">à jour</span>')}${known && h.pending_containers ? ` ${pill('', 'container', h.pending_containers, T`${plural(h.pending_containers, 'conteneur')} à mettre à jour`)}` : ''}</td>
        <td><span class="pills" style="margin:0">${watch.join('')}</span></td>
        <td class="muted nowrap">${h.status === 'pending' ? T`jeton jusqu'au ${fmtDate(h.enroll_expires_at)}` : ago(h.last_seen)}</td>
        <td class="muted">${esc(h.agent_version || '')}</td></tr>`; }).join('')}</tbody></table>`
      : `<div class="empty">${filtered ? T('Aucun host ne correspond à ces filtres') : can('hosts') ? T('Aucun host. Ajoutez-en un pour obtenir sa commande d\'installation.') : T('Aucun host visible avec vos droits.')}</div>`;
    $('#hosts-table').scrollTop = top;
    bindRows($('#hosts-table'));
    const upd = () => { $('#bulk').classList.toggle('hidden', !sel.size); $('#bulk-n').textContent = many(sel.size) ? T`${sel.size} hosts sélectionnés` : T`${sel.size} host sélectionné`; if ($('#bulk-agent')) $('#bulk-agent').classList.toggle('hidden', ![...sel].some((x) => seen.get(x)?.agent_old)); if ($('#bulk-disks')) $('#bulk-disks').classList.toggle('hidden', ![...sel].some((x) => seen.get(x)?.disk_health?.tool_missing)); if ($('#bulk-ct')) dockerOnly($('#bulk-ct'), [...sel].map((x) => seen.get(x)).filter(Boolean)); };
    $$('.sel').forEach((c) => c.addEventListener('change', () => { c.checked ? sel.add(c.value) : sel.delete(c.value); upd(); }));
    const all = $('#sel-all');
    if (all) all.addEventListener('change', () => { $$('.sel:not(:disabled)').forEach((c) => { c.checked = all.checked; all.checked ? sel.add(c.value) : sel.delete(c.value); }); upd(); });
    upd();
  };
  ['#f-os', '#f-group', '#f-state', '#f-need'].forEach((s) => $(s).addEventListener('change', render));
  let deb;
  $('#f-search').addEventListener('input', () => { clearTimeout(deb); deb = setTimeout(render, 250); });
  $$('[data-bulk]').forEach((b) => b.addEventListener('click', async () => {
    const action = b.dataset.bulk;
    if (action === 'agent') return void agentBulk([...sel].map((x) => seen.get(x)).filter(Boolean), () => { sel.clear(); render(); });
    if (action !== 'scan' && !(await confirmBox(T('Action groupée'), `${{ upgrade: T('Patcher'), reboot: T('Redémarrer'), containers: T('Mettre à jour les conteneurs de'), disk_tools: T('Installer smartmontools sur') }[action]} ${plural(sel.size, 'host')} ?`, action === 'reboot'))) return;
    const r = await run(() => api('POST', '/hosts/bulk', { host_ids: [...sel], action }));
    bulkToast(r);
    sel.clear(); render();
  }));
  $('#csv').onclick = () => exportHosts(shown);
  if ($('#bulk-group')) $('#bulk-group').onclick = () => moveModal([...sel], () => { sel.clear(); render(); });
  if ($('#add-host')) $('#add-host').onclick = () => addHostModal(render);
  bindRefresh(render);
  await render();
  if (params.get('add') && can('hosts')) addHostModal(render);
  autoRefresh(render, 20000);
}

const agentOldWhy = (h) => (h.self_update ? T`Agent ${h.agent_version}, plus ancien que le serveur` : T`Agent ${h.agent_version} : à mettre à jour une fois avec la commande d'installation`);
// Sélection : un host d'essai par système, puis les autres s'il réussit.
async function agentBulk(hosts, done) {
  const go = hosts.filter((h) => h.agent_old && h.self_update), hand = hosts.filter((h) => h.agent_old && !h.self_update);
  const names = (l) => esc(l.map((h) => h.name).join(', '));
  if (!go.length) return void agentByHand(hand);
  const text = [T`Mettre à jour l'agent de <b>${names(go)}</b> ?`,
    go.length > 1 ? T('Un host par système passe d\'abord. Les autres attendent sa réussite, et sont annulés s\'il échoue.') : T('Si le nouvel agent ne joint pas le serveur, l\'ancien revient tout seul.'),
    hand.length ? T`À faire à la main : ${names(hand)}.` : ''].filter(Boolean).join('<br>');
  if (!(await confirmBox(T('Mettre à jour l\'agent'), text, false))) return;
  const r = await run(() => api('POST', '/hosts/bulk', { host_ids: go.map((h) => h.id), action: 'agent' }));
  bulkToast(r);
  done();
}
function agentByHand(hosts) {
  modal(T('Mettre à jour l\'agent'), T`<p style="margin-top:0">L'agent de <b>${esc(hosts.map((h) => h.name).join(', '))}</b> est trop ancien pour se mettre à jour depuis cette page.</p>
    <p>Une seule fois : ouvrez la fiche du host, <b>Réenrôler</b>, et lancez la commande affichée sur la machine. Le bouton suffira ensuite.</p>`, { foot: T('<button class="btn primary" data-close>Fermer</button>') });
}

// Ce que le changement de groupe entraîne : le mode de mise à jour suit le groupe.
async function policyNote(el, id) {
  const say = (cls, html) => { if (el.isConnected) { el.className = `alert ${cls}`; el.innerHTML = html; } };
  const g = S.groups.find((x) => String(x.id) === String(id));
  if (!g) return say('', T('Sans groupe, ces hosts suivent la politique <b>globale</b>.'));
  if (!canOn(g, 'policies', 'read')) return say('warn', T('Le mode de mise à jour de ces hosts peut changer : il suit la politique du groupe.'));
  if (!g.policy_mode) return say('', T`<b>${esc(g.name)}</b> n'a pas de politique propre : ces hosts suivent la politique <b>globale</b>.`);
  say('warn', T`<b>${esc(g.name)}</b> a sa propre politique : <b>${MODE[g.policy_mode]}</b>. Ces hosts vont la suivre, sauf ceux réglés sur leur fiche.`);
  const p = await api('GET', `/policies/group/${g.id}`).catch(() => null);
  if (p) say('warn', T`<b>${esc(g.name)}</b> a sa propre politique : <b>${esc(policySummary(p))}</b>. Ces hosts vont la suivre, sauf ceux réglés sur leur fiche.`);
}
async function moveHosts(host_ids, group_id) {
  const r = await run(() => api('POST', '/hosts/group', { host_ids, group_id }));
  toast(`${!r.moved.length ? T('Aucun host déplacé') : many(r.moved.length) ? T`${r.moved.length} hosts déplacés` : T`${r.moved.length} host déplacé`}${r.skipped.length ? T`, ${r.skipped.length} hors de vos droits` : ''}`, r.moved.length || !r.skipped.length ? 'ok' : 'err');
  refreshCounts();
}
async function moveModal(ids, done) {
  await loadGroups();
  const m = modal(T`Changer le groupe de ${plural(ids.length, 'host')}`, T`<label>Nouveau groupe<select id="mv-g">${groupChoices('')}</select></label><div id="mv-note" class="alert"></div>`,
    { foot: T('<button class="btn" data-close>Annuler</button><button class="btn primary" id="mv-ok">Déplacer</button>') });
  const s = $('#mv-g', m.root);
  const note = () => policyNote($('#mv-note', m.root), s.value);
  s.onchange = note;
  note();
  $('#mv-ok', m.root).onclick = async () => { await moveHosts(ids, s.value ? +s.value : null); m.close(); done(); };
}
async function addMembersModal(g, done) {
  const hosts = (await api('GET', '/hosts')).filter((h) => h.group_id !== g.id && canOn(h, 'hosts'));
  const m = modal(T`Ajouter des hosts à ${g.name}`, hosts.length ? `<div id="am-note" class="alert"></div>
      ${hosts.length > 8 ? T('<input type="search" id="am-q" placeholder="Filtrer par nom" aria-label="Filtrer">') : ''}
      <div class="pick-list">${hosts.map((h) => `<label data-name="${esc(h.name.toLowerCase())}"><input type="checkbox" value="${esc(h.id)}"><b class="strong">${esc(h.name)}</b>${h.group_name ? (h.group_color ? groupTag(h.group_name, h.group_color) : `<span class="muted small">${esc(h.group_name)}</span>`) : T('<span class="muted small">sans groupe</span>')}</label>`).join('')}</div>`
    : T('<div class="empty">Tous les hosts que vous pouvez déplacer sont déjà dans ce groupe.</div>'),
  { foot: `<button class="btn" data-close>${hosts.length ? T('Annuler') : T('Fermer')}</button>${hosts.length ? T('<button class="btn primary" id="am-ok" disabled>Ajouter</button>') : ''}` });
  if (!hosts.length) return;
  policyNote($('#am-note', m.root), g.id);
  const ok = $('#am-ok', m.root), picked = () => $$('.pick-list input:checked', m.root).map((x) => x.value);
  $('.pick-list', m.root).onchange = () => { const n = picked().length; ok.disabled = !n; ok.textContent = n ? T`Ajouter (${n})` : T('Ajouter'); };
  if ($('#am-q', m.root)) $('#am-q', m.root).oninput = (e) => $$('.pick-list label', m.root).forEach((l) => l.classList.toggle('hidden', !l.dataset.name.includes(e.target.value.trim().toLowerCase())));
  ok.onclick = async () => { await moveHosts(picked(), g.id); m.close(); done(); };
}

// Commande d'installation, puis suivi de l'enrôlement jusqu'au premier inventaire.
// Un nom, et aucune adresse IP pour le remplacer si la machine ne le résout pas.
const onlyByName = (e) => { const n = new URL(e.commands[0].server_url).hostname; return e.commands.length === 1 && !/^[\d.]+$|^\[/.test(n) ? n : ''; };
function enrollView(os, e) {
  const seg = e.commands.length > 1 ? T`<div class="field-title">Joindre le serveur par</div><div class="seg" id="via">${e.commands.map((c, i) => {
    const host = c.server_url.replace('https://', '').replace(/:\d+$/, '');
    return `<label><input type="radio" name="via" value="${i}" ${i ? '' : 'checked'}>${esc(host)}</label>`;
  }).join('')}</div><p class="small muted">Prenez l'adresse IP si la machine ne résout pas le nom. L'agent connaît ensuite les deux et passe de l'une à l'autre.</p>` : '';
  const name = onlyByName(e);
  const alone = name ? T`<div class="alert warn">Aucune adresse de secours : la machine doit résoudre le nom <b>${esc(name)}</b>. ${can('settings') ? T('Pour proposer aussi une adresse IP, ajoutez-la dans <a href="#/settings" data-close>Paramètres, Canal agents</a>.') : T('Un administrateur peut ajouter une adresse IP dans Paramètres, Canal agents.')}</div>` : '';
  return `${seg}${alone}<div id="enroll-cmd"></div><div id="enroll-help"></div><ol class="prog" id="enroll-steps"></ol><div id="enroll-manual"></div>`;
}
function drawEnroll(root, os, e, i) {
  const c = e.commands[i], cmd = os === 'windows' ? c.windows : c.debian;
  $('#enroll-cmd', root).innerHTML = T`<div class="cmd-head"><span>Sur la machine, ${os === 'windows' ? T('dans PowerShell en administrateur') : T('en root ou avec sudo')}</span>${copyBtn(cmd)}</div>
    <div class="cmd">${esc(cmd)}</div>`;
  const { hostname, port } = new URL(c.server_url);
  const late = T('Le jeton de cette commande a expiré ou a déjà servi : prenez-en une nouvelle avec « Réenrôler », sur la fiche du host.');
  $('#enroll-help', root).innerHTML = T`<details style="margin-top:10px"><summary class="small muted">La commande échoue ?</summary><dl class="dl small" style="margin-top:8px">
      ${os === 'windows' ? T`<dt>Nom introuvable</dt><dd>La machine ne résout pas <span class="mono">${esc(hostname)}</span> : corrigez son DNS, ou prenez l'adresse IP.</dd>
      <dt>Connexion impossible</dt><dd>Le port ${esc(port)} n'est pas joignable depuis cette machine : ouvrez-le vers <span class="mono">${esc(hostname)}</span>.</dd>
      <dt>(404)</dt><dd>${late}</dd>`
    : T`<dt class="mono">curl: (6)</dt><dd>La machine ne résout pas <span class="mono">${esc(hostname)}</span> : corrigez son DNS, ou prenez l'adresse IP.</dd>
      <dt class="mono">curl: (7), (28)</dt><dd>Le port ${esc(port)} n'est pas joignable depuis cette machine : ouvrez-le vers <span class="mono">${esc(hostname)}</span>.</dd>
      <dt class="mono">curl: (22) … 404</dt><dd>${late}</dd>`}</dl></details>`;
  $('#enroll-manual', root).innerHTML = T`<details style="margin-top:18px"><summary class="small muted">Installation manuelle</summary>
      <dl class="dl small" style="margin-top:8px">
        <dt>Serveur</dt><dd class="mono">${esc(c.server_url)}</dd>
        <dt>Jeton</dt><dd class="mono">${esc(e.token)}</dd>
        <dt>Empreinte CA</dt><dd class="mono">${esc(c.ca_fingerprint)}</dd>
        <dt>Commande</dt><dd class="mono">homeostat-agent enroll --server ${esc(c.server_url)} --token ${esc(e.token)} --ca-fingerprint ${esc(c.ca_fingerprint)}</dd>
      </dl></details>`;
}

// previous : enrolled_at avant la génération du jeton (réenrôlement d'un host déjà actif).
function followEnroll(id, e, previous, onReady) {
  const box = $('#enroll-steps');
  const step = (cls, icon, title, text) => `<li class="${cls}">${ico(icon)}<div><b>${title}</b><small>${text}</small></div></li>`;
  const tick = async () => {
    if (!box.isConnected) return; // fenêtre fermée
    let h = null;
    try { h = (await api('GET', `/hosts/${id}`)).host; } catch { /* réessayé au tour suivant */ }
    if (!box.isConnected) return;
    if (h) {
      const connected = h.status === 'active' && h.enrolled_at && h.enrolled_at !== previous;
      const ready = connected && h.last_inventory_at && h.last_inventory_at >= h.enrolled_at;
      const expired = !connected && new Date(e.expires_at) < new Date();
      box.innerHTML = step('ok', 'circle-check', T('Jeton prêt'), T`Une seule utilisation, valable jusqu'au ${fmtDate(e.expires_at)}`)
        + (connected ? step('ok', 'circle-check', T('Agent connecté'), T`${esc(h.hostname || '')}, agent ${esc(h.agent_version || '')}`)
          : expired ? step('now', 'circle-x', T('Jeton expiré'), T('Générez une nouvelle commande depuis la fiche du host'))
            : step('now', 'download', T('En attente de l\'agent'), T('Lancez la commande ci-dessus, cette fenêtre se met à jour toute seule')))
        + (ready ? step('ok', 'circle-check', T('Inventaire reçu'), `${plural(h.package_count, 'logiciel')}, ${h.pending_updates ? T`${plural(h.pending_updates, 'mise à jour', 'mises à jour')} en attente` : T('à jour')}`)
          : step(connected ? 'now' : '', connected ? 'refresh-cw' : 'circle', T('Inventaire'), connected ? T('Lecture des paquets et des mises à jour disponibles') : T('Paquets installés et mises à jour disponibles')))
        + (h.docker ? step(!ready ? '' : h.docker_issue ? 'bad' : h.docker_report ? 'ok' : 'now', !ready ? 'circle' : h.docker_issue ? 'triangle-alert' : h.docker_report ? 'circle-check' : 'refresh-cw', !ready ? 'Docker' : h.docker_issue ? DOCKER_ISSUE[h.docker_issue] : 'Docker',
          !ready ? T('Recherche de Docker et de ses conteneurs') : h.docker_issue ? T('La fiche du host explique ce qui manque, avec la solution') : h.docker_report ? `${plural(h.container_count, 'conteneur')}, ${h.pending_containers ? T`${h.pending_containers} à mettre à jour` : T('aucune mise à jour en attente')}` : T('Recherche en cours')) : '')
        + step(ready ? 'ok' : '', ready ? 'circle-check' : 'circle', T('Prêt'), ready ? T`${esc(h.name)} est suivi par Homeostat` : T('Le host apparaît dans le parc'));
      if (ready) { refreshCounts(); if (onReady) onReady(h); return; }
      if (expired) return;
    }
    setTimeout(tick, document.hidden ? 8000 : 2000);
  };
  tick();
}

function enrollModal(h, e, onDone) {
  const m = modal(T`Installer l'agent sur ${h.name}`, enrollView(h.os, e), {
    foot: T`<a class="btn" href="#/hosts/${esc(h.id)}" id="see-host">Voir le host</a><button class="btn" data-close>Fermer</button>`,
  });
  $('#see-host', m.root).onclick = m.close;
  drawEnroll(m.root, h.os, e, 0);
  $$('[name=via]', m.root).forEach((x) => (x.onchange = () => drawEnroll(m.root, h.os, e, +x.value)));
  followEnroll(h.id, e, h.enrolled_at, () => { $('#see-host')?.classList.add('primary'); if (onDone) onDone(); });
}

function addHostModal(onDone) {
  const os = (v, name, hint, on) => `<label><input type="radio" name="os" value="${v}" ${on ? 'checked' : ''}><span><b class="strong">${name}</b><br><span class="small muted">${hint}</span></span></label>`;
  // Architectures dont ce serveur a l'agent.
  const archs = (k) => { const v = S.settings?.agent_archs?.[k] || []; return `<br>${v.length ? T`Agents : ${v.map((a) => (a === 'arm64' ? T('arm64 (Raspberry Pi)') : esc(a))).join(', ')}` : T('Aucun agent sur ce serveur')}`; };
  const m = modal(T('Ajouter un host'), T`
    <form id="add-form">
      <label>Nom affiché<input name="name" required maxlength="100" placeholder="srv-web-01"></label>
      <div class="field-title">Système d'exploitation</div>
      <div class="os-choice">${os('debian', 'Debian', T`12, 13 et dérivées, par APT${archs('debian')}`, true)}${os('windows', 'Windows', T`10, 11, Server, par Windows Update et winget${archs('windows')}`)}</div>
      <label class="inline opt ${can('containers') ? '' : 'gone'}" id="add-docker"><input type="checkbox" name="docker"><span><b class="strong">Cette machine a Docker</b><br>
        <span class="small muted">L'agent cherche Docker et suit les mises à jour des conteneurs Docker Compose. S'il ne le trouve pas, il dit ce qui manque et comment y remédier.</span></span></label>
      <label>Groupe<select name="group_id">${groupChoices('')}</select></label>
      <label>Notes<textarea name="notes" placeholder="Rôle, responsable, contraintes de redémarrage"></textarea></label>
    </form>`, { foot: T('<button class="btn" data-close>Annuler</button><button class="btn primary" id="add-ok" type="submit" form="add-form">Créer et générer la commande</button>') });
  const f = $('#add-form', m.root);
  f.name.focus();
  $$('[name=os]', f).forEach((x) => (x.onchange = () => $('#add-docker', f).classList.toggle('hidden', f.os.value !== 'debian')));
  f.onsubmit = async (ev) => {
    ev.preventDefault();
    const d = new FormData(f);
    const r = await run(() => api('POST', '/hosts', {
      name: d.get('name'), os: d.get('os'), group_id: d.get('group_id') ? +d.get('group_id') : null, notes: d.get('notes'),
      docker: d.get('os') === 'debian' && f.docker.checked,
    }));
    m.close();
    enrollModal(r.host, r.enroll, onDone);
    refreshCounts();
    if (onDone) onDone();
  };
}

const fmtBytes = (b) => (b >= 2 ** 40 ? T`${decimal(b / 2 ** 40)} Tio` : b >= 10 * 2 ** 30 ? T`${Math.round(b / 2 ** 30)} Gio` : b >= 2 ** 30 ? T`${decimal(b / 2 ** 30)} Gio` : T`${Math.round(b / 2 ** 20)} Mio`);
// Processeur et mémoire, relevés à chaque inventaire par un agent 0.3.13.
function hardwareRows(h) {
  const hw = JSON.parse(h.hardware || 'null');
  if (!hw) return h.agent_old ? T('<dt>Processeur, mémoire</dt><dd class="muted">après la mise à jour de l\'agent</dd>') : '';
  const cores = [hw.sockets > 1 && plural(hw.sockets, 'processeur'), hw.cores && plural(hw.cores, 'cœur'), hw.threads && plural(hw.threads, 'thread')].filter(Boolean).join(', ');
  const used = hw.memory_available_bytes ? hw.memory_bytes - hw.memory_available_bytes : 0;
  return T`<dt>Processeur</dt><dd>${esc(hw.cpu || '—')}${cores ? `<div class="small muted">${cores}</div>` : ''}</dd>
    <dt>Mémoire</dt><dd>${hw.memory_bytes ? fmtBytes(hw.memory_bytes) : '—'}${used > 0 ? T`<div class="small muted">${fmtBytes(used)} utilisés au dernier inventaire</div>` : ''}</dd>`;
}
const inMaintenance = (h) => h.maintenance_until && pill('accent', 'wrench', T('Maintenance'), T`Alertes coupées jusqu'au ${fmtDate(h.maintenance_until)}`);
function maintenanceModal(h, done) {
  const at = (n) => { const d = new Date(); d.setDate(d.getDate() + n); d.setHours(8, 0, 0, 0); return d; };
  const until = { h1: () => new Date(Date.now() + 3600000), h4: () => new Date(Date.now() + 4 * 3600000), d1: () => at(1), d7: () => at(7) };
  const m = modal(T('Mettre en maintenance'), T`<p style="margin-top:0">Aucune alerte ni notification pour <b>${esc(h.name)}</b> pendant ce temps. Les patchs planifiés continuent. Ce qui n'est pas réglé à la fin est signalé à ce moment-là.</p>
    <label style="margin:0">Durée<select id="mt-d"><option value="h1">1 heure</option><option value="h4" selected>4 heures</option><option value="d1">Jusqu'à demain 8 h</option><option value="d7">7 jours</option></select></label>`,
  { foot: T('<button class="btn" data-close>Annuler</button><button class="btn primary" id="mt-ok">Mettre en maintenance</button>') });
  $('#mt-ok', m.root).onclick = async () => {
    await run(() => api('POST', `/hosts/${h.id}/maintenance`, { until: until[$('#mt-d', m.root).value]().toISOString() }), T('Alertes coupées'));
    m.close(); done();
  };
}
function renameModal(h, done) {
  const m = modal(T('Renommer la machine'), T`<form id="rn-form"><label>Nom<input name="name" required maxlength="128" autocomplete="off" value="${esc(h.name)}"></label>
      <p class="small muted" style="margin:0">Change le nom affiché dans Homeostat et dans les notifications. Le nom d'hôte de la machine reste le même.</p></form>`,
  { foot: T('<button class="btn" data-close>Annuler</button><button class="btn primary" type="submit" form="rn-form">Renommer</button>') });
  const f = $('#rn-form', m.root);
  f.name.select();
  f.onsubmit = async (e) => {
    e.preventDefault();
    await run(() => api('PATCH', `/hosts/${h.id}`, { name: f.name.value }), T('Machine renommée'));
    m.close(); done();
  };
}
function diskPanel(h) {
  const d = JSON.parse(h.disks || '[]');
  return T`<section class="panel"><h2>Espace disque</h2>${d.length ? d.map((x) => {
    const low = (h.disk_alerts || []).some((a) => a.startsWith(`${x.mount} `) || a.startsWith(`${x.mount}:`));
    return T`<div class="disk ${low ? 'low' : ''}"><p><span class="mono">${esc(x.mount)}</span><span class="muted">${fmtBytes(x.free_bytes)} libres sur ${fmtBytes(x.total_bytes)}</span></p>
      <em><i style="width:${x.total_bytes ? Math.round((1 - x.free_bytes / x.total_bytes) * 100) : 0}%"></i></em></div>`;
  }).join('') : T('<p class="muted">Pas encore relevé.</p>')}</section>`;
}

const day = (d) => new Date(`${d}T12:00:00`).toLocaleDateString(I18N.locale);
function supportText(s) {
  const paid = s.paid_until ? T` Correctifs payants (ESU) possibles jusqu'au ${day(s.paid_until)}.` : '';
  if (s.state === 'ended') return T`${esc(s.name)} n'a plus de correctifs de sécurité depuis le ${day(s.end)}.` + paid;
  if (s.state === 'soon') return T`${esc(s.name)} n'aura plus de correctifs de sécurité après le ${day(s.end)}.` + paid;
  return s.state === 'lts' ? T`jusqu'au ${day(s.end)}, par l'équipe LTS` : T`jusqu'au ${day(s.end)}`;
}
const badDisks = (h) => ((h.disk_health || {}).disks || []).filter((d) => ['worn', 'failing'].includes(d.state));
const diskDevice = (d) => (/^\d+$/.test(d.device) ? T`Disque ${d.device}` : d.device); // un simple numéro sous Windows
const diskName = (d) => (d.model ? `${diskDevice(d)} (${d.model})` : diskDevice(d));
const DISK_STATE = { ok: ['ok', 'circle-check', T('Bon état')], worn: ['warn', 'triangle-alert', T('À surveiller')], failing: ['err', 'circle-x', T('En panne')], unknown: ['', '', T('État inconnu')] };
const DISK_KIND = { hdd: T('disque dur'), ssd: 'SSD', nvme: 'NVMe' };
function healthPanel(h) {
  const r = h.disk_health;
  if (!r) return '';
  const line = (d) => [DISK_KIND[d.kind], d.size_bytes && fmtBytes(d.size_bytes), d.temperature != null && `${d.temperature} °C`, d.hours != null && T`${plural(Math.floor(d.hours / 24), 'jour')} de marche`, d.wear != null && T`usé à ${d.wear} %`].filter(Boolean).join(', ');
  return T`<section class="panel"><h2>Santé des disques</h2>${r.disks.length || r.tool_missing ? '' : T('<p class="muted" style="margin:0">Aucun disque lisible sur cette machine.</p>')}${r.disks.map((d) => `<div class="disk"><p style="margin:0"><span><b>${esc(diskDevice(d))}</b> ${esc(d.model)}</span>${pill(...DISK_STATE[d.state])}</p>
      <div class="small muted">${line(d)}</div>${d.why.length ? `<div class="small">${d.why.map(esc).join(', ')}</div>` : ''}</div>`).join('')}
    ${r.tool_missing ? T`<p class="small muted" style="margin:0">Pour lire l'état des disques, il faut le paquet <code>smartmontools</code> sur la machine.</p>${canOn(h, 'patches') ? T('<div class="actions" style="margin-top:10px"><button class="btn small" data-act="disk_tools">Installer smartmontools</button></div>') : ''}` : r.checked_at ? T`<p class="small muted" style="margin:6px 0 0">Relevé ${ago(r.checked_at)}</p>` : ''}</section>`;
}
function checkText(h) {
  if (!h.has_checks) return T('aucun service à vérifier');
  if (!h.last_check_id) return T('pas encore faite');
  return `<a href="#/jobs/${h.last_check_id}">${h.last_check_status === 'failed' ? T('en échec') : T('tout répond')}</a>, ${ago(h.last_check_at)}`;
}

const failedUnits = (h) => JSON.parse(h.failed_units || '[]');
function ignoredUnits(h) {
  const v = JSON.parse(h.ignored_units || '[]');
  return v.length ? T`<section class="panel"><h2>Services ignorés</h2><p class="small muted" style="margin-top:-6px">Leur échec n'est plus signalé sur ce host.</p>${v.map((x) => `<div class="panel-head" style="margin:6px 0 0"><span class="mono">${esc(x)}</span>${canOn(h, 'alerts') ? T`<button class="btn small" data-unit="${esc(x)}">Signaler de nouveau</button>` : ''}</div>`).join('')}</section>` : '';
}
function rebootCheck(h) {
  if (h.reboot_pending_since) return T`lancé le ${fmtDate(h.reboot_pending_since)}, retour attendu`;
  const c = h.reboot_check ? JSON.parse(h.reboot_check) : null;
  if (!c) return T('aucun depuis Homeostat');
  return T`${fmtDate(c.boot_time)}, vérifié en ${esc(c.minutes)} min, ${c.failed_units.length ? T`${plural(c.failed_units.length, 'service')} en échec` : T('aucun service en échec')}`;
}
function uptime(boot) {
  if (!boot) return '—';
  const h = Math.max(0, Math.floor((Date.now() - new Date(boot)) / 3600000));
  return h < 1 ? T('moins d\'1 heure') : h < 48 ? plural(h, 'heure') : plural(Math.floor(h / 24), 'jour');
}

// Tout ce qui demande une action sur ce host.
function hostProblems(h, late) {
  const v = [];
  if (h.status === 'pending') v.push(todo(false, T('<b class="strong">Agent pas encore enrôlé</b>'), T('Lancez la commande d\'installation sur la machine.')));
  if (h.last_patch_status === 'failed') v.push(todo(true, T`<a class="lk" href="#/jobs/${h.last_patch_id}">Dernier patch en échec</a>`, esc(h.last_patch_error || T('Voir le journal')), ago(h.last_patch_at)));
  if (h.has_checks && h.last_check_status === 'failed') v.push(todo(true, T`<a class="lk" href="#/jobs/${h.last_check_id}">Vérification des services en échec</a>`, esc(h.last_check_error || T('Voir le journal')), ago(h.last_check_at)));
  const bad = badDisks(h);
  if (bad.length) v.push(todo(bad.some((d) => d.state === 'failing'), T('<b class="strong">Disque en mauvais état</b>'), bad.map((d) => T`${esc(diskName(d))} : ${esc(d.why.join(', '))}`).join('<br>')));
  if (h.exploited_updates) v.push(todo(true, T('<b class="strong">Faille activement exploitée</b>'), T`${plural(h.exploited_updates, 'mise à jour en attente corrige', 'mises à jour en attente corrigent')} une faille déjà utilisée par des attaquants.`));
  if (h.support && ['soon', 'ended'].includes(h.support.state)) v.push(todo(false, h.support.state === 'ended' ? T('<b class="strong">Système plus maintenu</b>') : T('<b class="strong">Fin de support proche</b>'), supportText(h.support)));
  if (h.reboot_late) v.push(todo(true, T('<b class="strong">Redémarrage non confirmé</b>'), `${h.state === 'offline' ? T('La machine n\'est pas revenue') : T('La machine répond, mais n\'a pas redémarré')}${h.reboot_job_id ? T` (<a href="#/jobs/${esc(h.reboot_job_id)}">patch #${esc(h.reboot_job_id)}</a>)` : ''}`, ago(h.reboot_pending_since)));
  if (h.update_error) v.push(todo(true, T('<b class="strong">Liste des mises à jour non rafraîchie</b>'), T`${esc(h.update_error)}<br>La dernière liste connue reste affichée.`, ago(h.update_error_since)));
  if (late && h.state !== 'offline') v.push(todo(false, T('<b class="strong">Inventaire en retard</b>'), T`Dernier inventaire reçu ${ago(h.last_inventory_at)}, plus que ce que prévoit la politique : mises à jour, redémarrage requis et durée de marche affichés peuvent être dépassés.${canOn(h, 'patches') || canOn(h, 'containers') ? T(' <button class="link" data-scan>Scanner maintenant</button>') : ''}`));
  if (h.disk_alerts && h.disk_alerts.length) v.push(todo(false, T('<b class="strong">Disque presque plein</b>'), T`Un patch risque d'échouer faute de place. ${h.disk_alerts.map(esc).join('<br>')}`));
  if (failedUnits(h).length) v.push(todo(false, T('<b class="strong">Services en échec</b>'), failedUnits(h).map((x) => `<span class="mono">${esc(x)}</span>${canOn(h, 'alerts') ? T` <button class="link" data-unit="${esc(x)}" data-off="1">Ignorer sur ce host</button>` : ''}`).join('<br>')));
  if (h.docker_issue) v.push(todo(false, `<b class="strong">${DOCKER_ISSUE[h.docker_issue]}</b>`, T('La gestion des conteneurs est activée sur ce host, mais l\'agent ne peut pas les suivre. <button class="link" data-go="containers">Voir ce qui manque et la solution</button>')));
  if (h.container_faults) v.push(todo(true, T('<b class="strong">Conteneur à recréer</b>'), h.container_faults.split('\n').map(esc).join('<br>')));
  if (h.last_containers_status === 'failed') v.push(todo(h.broken_containers > 0, T`<a class="lk" href="#/jobs/${h.last_containers_id}">Mise à jour de conteneurs en échec</a>`, esc(h.last_containers_error || T('Voir le journal')), ago(h.last_containers_at)));
  JSON.parse(h.warnings || '[]').forEach((w) => v.push(todo(false, T('<b class="strong">Avertissement de l\'agent</b>'), esc(w))));
  return v.length ? `<section class="panel flush">${v.join('')}</section>` : '';
}

// Versions publiées sur GitHub que le dépôt ne propose pas encore : une information, pas une mise à jour.
const notOffered = (i) => (i.source === 'apt' ? T('pas encore dans apt') : T('pas encore proposée'));
const ghLink = (r, text) => `<a href="${esc(r.url)}" target="_blank" rel="noopener noreferrer">${text}</a>`;
function releaseNotes(list) {
  if (!list.length) return '';
  return `<section class="panel flush">${list.map((r) => T`<div class="todo">${ico('tag', 'info')}<div><b class="strong">${esc(r.name)} ${esc(r.version)} est publiée sur GitHub, ${notOffered(r.installed[0])}</b>
    <p>Installée : ${[...new Set(r.installed.map((i) => i.version))].map(esc).join(', ')}. ${ghLink(r, T('Voir la version'))}${r.published_at ? T`, publiée le ${new Date(r.published_at).toLocaleDateString(I18N.locale)}` : ''}</p></div>
    ${isAdmin() ? T`<button class="btn small" data-ignore="${r.id}" data-tag="${esc(r.tag)}">Ignorer cette version</button>` : ''}</div>`).join('')}</section>`;
}
function bindIgnore(root, done) {
  $$('[data-ignore]', root).forEach((b) => (b.onclick = async () => {
    await run(() => api('POST', `/integrations/github/projects/${b.dataset.ignore}/ignore`, { tag: b.dataset.tag || null }), b.dataset.tag ? T('Masquée jusqu\'à la version suivante') : T('De nouveau affichée'));
    done();
  }));
}

// Failles corrigées par une mise à jour, la plus grave en tête.
function cvePill(u, i) {
  const l = u.cves || [];
  if (!l.length) return '';
  const top = Math.max(...l.map((c) => c.score ?? 0)), used = l.some((c) => c.exploited);
  return `<button class="pill small as-btn ${used || top >= 9 ? 'err' : top >= 7 ? 'warn' : ''}" data-cves="${i}">${plural(l.length, 'faille')}${used ? T(', exploitée') : ''}</button>`;
}
function cveModal(u, os) {
  const url = os === 'windows' ? 'https://msrc.microsoft.com/update-guide/vulnerability/' : 'https://security-tracker.debian.org/tracker/';
  const grade = (n) => (n == null ? '<span class="muted">—</span>' : pill(n >= 9 ? 'err' : n >= 7 ? 'warn' : '', '', decimal(n)));
  modal(T`Failles corrigées par ${u.name}`, T`<div class="table-wrap"><table><thead><tr><th>Faille</th><th>Gravité</th><th></th></tr></thead><tbody>${u.cves.map((c) => `<tr>
      <td><a class="mono" href="${url}${esc(c.id)}" target="_blank" rel="noopener noreferrer">${esc(c.id)}</a></td><td>${grade(c.score)}</td>
      <td>${c.exploited ? pill('err', 'triangle-alert', T('Exploitée')) : ''}</td></tr>`).join('')}</tbody></table></div>
    <p class="small muted" style="margin:10px 0 0">Gravité : note CVSS sur 10. « Exploitée » : la CISA a constaté des attaques.</p>`, { foot: T('<button class="btn primary" data-close>Fermer</button>') });
}
function reposPanel(h, repos) {
  if (h.os !== 'debian') return '';
  if (!repos) return h.agent_old ? T('<section class="panel"><h2>Sources des mises à jour</h2><p class="muted" style="margin:0">Affichées après la mise à jour de l\'agent.</p></section>') : '';
  const ko = repos.filter((r) => r.error).length;
  return T`<section class="panel flush"><div class="panel-head"><h2>Sources des mises à jour (${repos.length})</h2>${ko ? pill('err', 'circle-x', T`${ko} en erreur`) : repos.length ? pill('ok', 'circle-check', T('Toutes répondent')) : ''}</div>
    ${repos.length ? T`<div class="table-wrap"><table><thead><tr><th>Dépôt</th><th>État</th><th>Contenu</th></tr></thead><tbody>${repos.map((r) => `<tr>
      <td><span class="mono">${esc(r.url)}</span><div class="small muted">${[esc(r.origin || ''), r.file ? `<span class="mono">${esc(r.file)}</span>` : ''].filter(Boolean).join(', ')}</div></td>
      <td>${r.error ? `${pill('err', 'circle-x', T('Ne répond pas'))}<div class="small muted">${esc(r.error)}</div>` : pill('ok', 'circle-check', T('Répond'))}</td>
      <td class="mono small">${esc([r.suite, ...(r.components || [])].join(' '))}</td></tr>`).join('')}</tbody></table></div>`
      : T('<div class="empty">Aucun dépôt configuré sur cette machine.</div>')}</section>`;
}

// ---------------------------------------------------------------------------
// Scripts d'un patch et services à vérifier (groupe ou host, administrateurs)
// ---------------------------------------------------------------------------
const CHECK = { service: [T('Service démarré'), 'name', 'nginx', 'Spooler'], port: [T('Port ouvert'), 'port', '443'], web: [T('Page web qui répond'), 'url', 'https://localhost/'] };
const checkExample = (type, win) => (win && CHECK[type][3]) || CHECK[type][2];
function checkRow(c, win) {
  const key = CHECK[c.type][1], ex = checkExample(c.type, win);
  return T`<div class="check-row"><select aria-label="Type de vérification">${Object.entries(CHECK).map(([k, [l]]) => `<option value="${k}" ${k === c.type ? 'selected' : ''}>${l}</option>`).join('')}</select>
    <input aria-label="Service, port ou adresse" value="${esc(c[key] ?? '')}" placeholder="${ex}" maxlength="1024"><button type="button" class="icon-btn" data-rm title="Retirer" aria-label="Retirer">${ico('x', 's')}</button></div>`;
}
async function hooksEditor(el, scope, id, h, after) {
  const { own, group } = await api('GET', `/hooks/${scope}/${id}`);
  if (!el.isConnected) return;
  const from = own ? null : group && group.hooks, v = own || from || { before: '', after: '', checks: [] };
  const win = !!h && h.os === 'windows';
  const shell = !h ? T('Bash sous Linux, PowerShell sous Windows') : h.os === 'windows' ? 'PowerShell' : 'Bash';
  const note = scope === 'group' ? T('S\'appliquent à toutes les machines du groupe, sauf à celles qui ont leurs propres réglages.')
    : own && group ? T('Réglages <b>propres</b> à ce host : ceux du groupe ne s\'appliquent pas.')
      : own ? '' : from ? T`Hérités du groupe <b>${esc(group.name)}</b>. Enregistrer crée des réglages propres à ce host.` : T('Rien de réglé : le patch se déroule normalement.');
  const old = h && h.hooks == null ? T('<div class="alert warn">L\'agent de cette machine est trop ancien : mettez-le à jour, sinon un patch avec scripts sera refusé.</div>')
    : h && h.hooks === false ? T('<div class="alert warn">Cette machine refuse les scripts (<code>scripts = false</code> dans agent.toml). Un patch avec scripts échouera ; les vérifications fonctionnent.</div>') : '';
  el.innerHTML = T`${old}${note && `<div class="alert">${note}</div>`}<form id="hk">
      <label>Script avant le patch<textarea name="before" class="mono" spellcheck="false" maxlength="65536" placeholder="${win ? T('Stop-Service Spooler') : T('docker stop app')}">${esc(v.before)}</textarea><span class="small muted hint">S'il échoue, le patch est annulé.</span></label>
      <label>Script après le patch<textarea name="after" class="mono" spellcheck="false" maxlength="65536" placeholder="${win ? T('Start-Service Spooler') : T('docker start app')}">${esc(v.after)}</textarea><span class="small muted hint">Lancé même si le patch échoue, avant un éventuel redémarrage. <code>HOMEOSTAT_RESULT</code> vaut success, failed ou cancelled.</span></label>
      <p class="small muted" style="margin:-4px 0 16px">${shell}, avec tous les droits sur la machine, 30 minutes au plus.</p>
      <h3 style="margin:0 0 4px">Vérifier après le patch</h3><p class="small muted" style="margin:0 0 10px">Facultatif. Une alerte s'ouvre si quelque chose ne répond pas dans les 2 minutes ; après un redémarrage, la vérification attend le retour de la machine.</p>
      <div id="hk-checks">${v.checks.map((c) => checkRow(c, win)).join('')}</div>
      <button type="button" class="btn small" id="hk-add">${ico('plus', 's')}Ajouter une vérification</button>
      <div class="actions" style="margin-top:18px"><button class="btn primary" type="submit">Enregistrer</button>${own ? `<button type="button" class="btn" id="hk-reset">${group ? T('Revenir aux réglages du groupe') : T('Tout retirer')}</button>` : ''}</div></form>`;
  const f = $('#hk', el), list = $('#hk-checks', el);
  $('#hk-add', el).onclick = () => { list.insertAdjacentHTML('beforeend', checkRow({ type: 'service' }, win)); $('.check-row:last-child input', list).focus(); };
  list.onclick = (e) => { if (e.target.closest('[data-rm]')) e.target.closest('.check-row').remove(); };
  list.onchange = (e) => { if (e.target.tagName === 'SELECT') { const i = $('input', e.target.parentNode); i.value = ''; i.placeholder = checkExample(e.target.value, win); i.focus(); } };
  f.onsubmit = async (e) => {
    e.preventDefault();
    const checks = $$('.check-row', list).map((row) => {
      const type = $('select', row).value, x = $('input', row).value.trim();
      return x && { type, [CHECK[type][1]]: type === 'port' ? (/^\d{1,5}$/.test(x) && +x < 65536 ? +x : 0) : x };
    }).filter(Boolean);
    await run(() => api('PUT', `/hooks/${scope}/${id}`, { before: f.before.value, after: f.after.value, checks }), T('Scripts et vérifications enregistrés'));
    after();
  };
  if ($('#hk-reset', el)) $('#hk-reset', el).onclick = async () => {
    if (!(await confirmBox(T('Retirer ces réglages'), T('Les scripts et vérifications enregistrés ici seront effacés.')))) return;
    await run(() => api('DELETE', `/hooks/${scope}/${id}`), T('Réglages retirés')); after();
  };
}

const REBOOT = { never: T('jamais'), if_required: T('si nécessaire'), always: T('toujours') };
const POLICY_FROM = { host: T('Politique propre à ce host'), group: T('Politique du groupe'), global: T('Politique globale') };
function nextPatchPanel(h, p, source, next) {
  if (!p) return '';
  const when = p.mode === 'manual' ? T('À la demande') : p.mode === 'instant' ? T`Vérification ${every(p.scan_interval)}` : next ? new Date(next).toLocaleString(I18N.locale, { weekday: 'long', day: 'numeric', month: 'long', hour: '2-digit', minute: '2-digit' }) : '—';
  const bans = blockedList(p.blocked).map((b) => BLOCK_LABEL[b] || b);
  return T`<section class="panel"><div class="panel-head" style="margin-bottom:10px"><h2>Mises à jour automatiques</h2>${canOn(h, 'policies') ? T('<button class="btn small" data-go="policy">Régler</button>') : ''}</div><div class="strong" style="font-size:16px">${esc(when[0].toUpperCase() + when.slice(1))}</div>
    <p class="muted" style="margin:4px 0 0">${POLICY_FROM[source]}${source === 'group' && h.group_name ? ` ${groupTag(h.group_name, h.group_color)}` : ''} : ${p.update_scope === 'security' ? T('sécurité uniquement') : T('toutes les mises à jour')}${p.mode === 'instant' ? T(', installées dès qu\'elles sont trouvées') : ''}${h.docker && p.containers && p.mode !== 'manual' ? T(', conteneurs compris') : ''}, redémarrage ${REBOOT[p.reboot]}${p.mode === 'scheduled' ? T`, fenêtre de ${esc(p.window_minutes)} min` : ''}${h.os === 'debian' && p.autoremove ? T(', nettoyage après patch') : ''}.</p>
    ${bans.length ? T`<p class="small muted" style="margin:8px 0 0">Jamais installés : ${esc(bans.join(', ').toLowerCase())}</p>` : ''}
    ${p.exclusions ? T`<p class="small muted" style="margin:8px 0 0">Exclusions : <span class="mono">${esc(p.exclusions)}</span></p>` : ''}</section>`;
}

async function pageHost(id) {
  await loadGroups();
  const TABS = ['updates', 'containers', 'system', 'network', 'packages', 'jobs', 'policy', 'hooks'];
  let tab = sessionStorage.getItem('hostTab');
  if (!TABS.includes(tab)) tab = 'updates';
  let policyHtml = '', policyNow = null;
  const render = async () => {
    const [{ host: h, policy, policy_source, next_run, inventory_late }, releases] = await Promise.all([api('GET', `/hosts/${id}`), api('GET', `/releases?host=${id}`)]);
    // Page quittée pendant le chargement : ne pas recouvrir la suivante.
    if (S.route !== `#/hosts/${id}`) return;
    policyNow = policy;
    const seen = { updates: canOn(h, 'patches', 'read'), containers: h.os === 'debian' && canOn(h, 'containers', 'read'), system: true, network: true, packages: true,
      jobs: canOn(h, 'patches', 'read') || canOn(h, 'containers', 'read'), policy: canOn(h, 'policies', 'read'), hooks: isAdmin() };
    if (!seen[tab]) tab = TABS.find((t) => seen[t]);
    policyHtml = nextPatchPanel(h, policy, policy_source, next_run);
    const ips = JSON.parse(h.ip_addresses || '[]');
    const patch = canOn(h, 'patches'), manage = canOn(h, 'hosts'), active = h.status === 'active';
    const btn = (act, icon, label, cls = '', title = '') => `<button class="btn ${cls}" data-act="${act}"${title ? ` title="${title}"` : ''}>${ico(icon, 's')}${label}</button>`;
    const tabBtn = (k, icon, label, n = '') => !seen[k] ? '' : `<button data-tab="${k}">${ico(icon, 's')}${label}${n !== '' ? ` <span>${n}</span>` : ''}</button>`;
    // L'onglet affiché reste en place pendant que ses données se rechargent.
    const kept = $('#tab') && $('#tab').dataset.tab === tab ? $('#tab').innerHTML : '';
    const scroll = $('.tabs')?.scrollLeft || 0;
    main().innerHTML = T`
      <div class="page-head"><div><a class="back" href="#/hosts">${ico('arrow-left', 's')}Hosts</a>${h.active_jobs ? T('<span class="live">Tâche en cours</span>') : ''}<h1>${esc(h.name)}${manage ? T`<button class="icon-btn" id="rename" title="Renommer" aria-label="Renommer">${ico('pencil', 's')}</button>` : ''}</h1>
        <div class="pills">${h.state === 'error' ? statePill('online') : statePill(h.state)}
          ${active && h.last_inventory_at && seen.updates ? (h.pending_updates ? pill(h.security_updates ? 'err' : 'warn', h.security_updates ? 'shield-alert' : 'package', `${plural(h.pending_updates, 'mise à jour', 'mises à jour')}${h.security_updates ? T`, dont ${h.security_updates} de sécurité` : ''}`) : pill('ok', 'circle-check', T('À jour'))) : ''}
          ${h.pending_containers ? pill('warn', 'container', T`${plural(h.pending_containers, 'conteneur')} à mettre à jour`) : ''}
          ${h.reboot_required ? pill('warn', 'rotate-cw', T('Redémarrage requis')) : ''}
          ${h.agent_old ? pill('', 'circle-arrow-up', T('Agent ancien'), agentOldWhy(h)) : ''}
          ${h.last_patch_status === 'failed' ? pill('err', 'circle-x', T('Dernier patch en échec')) : ''}${h.maintenance_until ? pill('accent', 'wrench', T`Maintenance jusqu'au ${fmtDate(h.maintenance_until)}`, T('Alertes coupées')) : ''}</div></div>
        <div class="actions">${active && (patch || canOn(h, 'containers')) ? btn('scan', 'refresh-cw', T('Scanner')) : ''}${patch && active ? `${h.has_checks ? btn('check', 'circle-check', T('Vérifier'), '', T('Vérifie les services réglés dans l\'onglet Scripts')) : ''}${btn('reboot', 'rotate-cw', T('Redémarrer'))}${h.os === 'debian' ? btn('repair', 'wrench', T('Réparer'), '', T('Aperçu puis réparation d\'un système de paquets cassé')) : ''}${h.agent_old ? btn('agent', 'circle-arrow-up', T('Mettre à jour l\'agent')) : ''}` : ''}
          ${active && canOn(h, 'alerts') ? `<button class="btn" id="maint">${ico('bell', 's')}${h.maintenance_until ? T('Finir la maintenance') : T('Maintenance')}</button>` : ''}
          ${manage ? T`<button class="btn" id="regen">${ico('key-round', 's')}${active ? T('Réenrôler') : T('Commande d\'installation')}</button><button class="btn danger" id="del">${ico('trash-2', 's')}Supprimer</button>` : ''}
          ${patch && active ? btn('upgrade', 'play', T('Patcher'), 'primary') : ''}</div></div>
      <dl class="panel strip facts"><div><dt>Système</dt><dd>${h.os_name ? esc(h.os_name) : T`${osFamily(h.os)}, inventaire non reçu`}</dd></div><div><dt>En marche depuis</dt><dd>${h.state === 'offline' ? T('hors ligne') : uptime(h.boot_time)}</dd></div>
        <div><dt>Adresse IP</dt><dd>${esc(ips.find((x) => !x.includes(':')) || ips[0] || '—')}</dd></div><div><dt>Groupe</dt><dd>${h.group_id ? `<a href="#/groups/${h.group_id}">${groupTag(h.group_name, h.group_color)}</a>` : T('aucun')}</dd></div><div><dt>Dernier contact</dt><dd>${ago(h.last_seen)}</dd></div></dl>
      ${hostProblems(h, inventory_late)}${releaseNotes(releases)}
      <div class="tabs">${tabBtn('updates', 'package', T('Mises à jour'), h.pending_updates)}${tabBtn('containers', 'container', T('Conteneurs'), (h.docker && !h.docker_issue) || h.container_count ? h.container_count : '')}${tabBtn('system', 'cpu', T('Système'))}${tabBtn('network', 'network', T('Réseau'))}${tabBtn('packages', 'hard-drive', T('Applications'), h.package_count)}${tabBtn('jobs', 'history', T('Tâches'))}${tabBtn('policy', 'calendar-clock', T('Politique'))}${tabBtn('hooks', 'scroll-text', T('Scripts'))}</div>
      <div id="tab" data-tab="${tab}">${kept}</div>`;
    $('.tabs').scrollLeft = scroll;
    $$('.tabs button').forEach((b) => {
      b.classList.toggle('active', b.dataset.tab === tab);
      b.onclick = () => { tab = b.dataset.tab; sessionStorage.setItem('hostTab', tab); $('#tab').dataset.tab = tab; $$('.tabs button').forEach((x) => x.classList.toggle('active', x === b)); renderTab(h); };
    });
    main().onclick = (e) => {
      const unit = e.target.closest('[data-unit]');
      if (unit) return void run(() => api('POST', `/hosts/${id}/units`, { unit: unit.dataset.unit, ignored: !!unit.dataset.off }), unit.dataset.off ? T('Ignoré sur ce host, à retrouver dans l\'onglet Système') : T('De nouveau signalé')).then(() => { refreshCounts(); render(); });
      if (e.target.closest('[data-scan]')) return void hostAction(h, 'scan', render);
      const go = e.target.closest('[data-go]'); if (go) { $(`.tabs [data-tab=${go.dataset.go}]`)?.click(); $('.tabs')?.scrollIntoView({ block: 'nearest' }); }
    };
    $$('[data-act]').forEach((b) => (b.onclick = () => hostAction(h, b.dataset.act, render)));
    bindIgnore(main(), render);
    if ($('#maint')) $('#maint').onclick = async () => {
      if (!h.maintenance_until) return maintenanceModal(h, render);
      await run(() => api('POST', `/hosts/${id}/maintenance`, { until: null }), T('Alertes rétablies'));
      refreshCounts(); render();
    };
    if ($('#rename')) $('#rename').onclick = () => renameModal(h, render);
    if ($('#del')) $('#del').onclick = async () => {
      if (!(await confirmBox(T('Supprimer le host'), T`Supprimer <b>${esc(h.name)}</b> ? Son certificat agent sera révoqué et son historique effacé.`))) return;
      await run(() => api('DELETE', `/hosts/${id}`), T('Host supprimé'));
      refreshCounts();
      location.hash = '#/hosts';
    };
    if ($('#regen')) $('#regen').onclick = async () => {
      if (active && !(await confirmBox(T('Réenrôler'), T('Générer un nouveau jeton ? L\'agent actuel reste fonctionnel jusqu\'au réenrôlement (option --force).'), false))) return;
      enrollModal(h, await run(() => api('POST', `/hosts/${id}/token`)), render);
    };
    await renderTab(h);
  };

  const renderTab = async (h) => {
    const el = $('#tab');
    if (tab === 'system') {
      el.innerHTML = T`<div class="grid two"><section class="panel"><h2>Système</h2><dl class="dl">
          <dt>Distribution</dt><dd>${osName(h)}</dd><dt>Version</dt><dd>${esc(h.os_version || '—')}${h.arch ? `, ${esc(h.arch)}` : ''}</dd>
          <dt>${h.os === 'windows' ? T('Build') : T('Noyau en cours')}</dt><dd class="mono">${esc(h.kernel || '—')}</dd>
          ${hardwareRows(h)}
          <dt>Démarrée le</dt><dd>${fmtDate(h.boot_time)}</dd><dt>Dernier redémarrage</dt><dd>${rebootCheck(h)}</dd>
          <dt>Dernier inventaire</dt><dd>${fmtDate(h.last_inventory_at)}</dd>
          ${h.support ? T`<dt>Correctifs de sécurité</dt><dd>${supportText(h.support)}</dd>` : ''}
          ${canOn(h, 'patches', 'read') && (h.has_checks || isAdmin()) ? T`<dt>Vérification</dt><dd>${checkText(h)}</dd>` : ''}
          <dt>Agent</dt><dd>${esc(h.agent_version || '—')}${h.cert_expires_at ? T`, certificat valable jusqu'au ${new Date(h.cert_expires_at).toLocaleDateString(I18N.locale)}` : ''}</dd></dl></section>
        <div class="stack">${diskPanel(h)}${healthPanel(h)}${ignoredUnits(h)}<section class="panel"><h2>Classement</h2>
          <label>Groupe${canOn(h, 'hosts') ? `<select id="grp">${groupChoices(h.group_id)}</select>` : `<span class="muted">${groupTag(h.group_name || T('aucun'), h.group_color)}</span>`}</label>
          <label style="margin:0">Notes<textarea id="notes" ${canOn(h, 'hosts') ? '' : 'disabled'}>${esc(h.notes)}</textarea></label></section></div></div>`;
      if ($('#grp')) $('#grp').onchange = (e) => run(() => api('PATCH', `/hosts/${id}`, { group_id: e.target.value ? +e.target.value : null }), T('Groupe mis à jour')).then(render);
      if (canOn(h, 'hosts')) $('#notes').onchange = (e) => run(() => api('PATCH', `/hosts/${id}`, { notes: e.target.value }), T('Notes enregistrées')).then(() => { h.notes = e.target.value; });
    } else if (tab === 'containers') {
      await containersTab(el, h, policyNow, render, () => el.isConnected && tab === 'containers');
    } else if (tab === 'network') {
      const ips = JSON.parse(h.ip_addresses || '[]');
      el.innerHTML = T`<section class="panel"><h2>Réseau</h2><dl class="dl"><dt>Nom d'hôte</dt><dd class="mono">${esc(h.hostname || '—')}</dd>
        <dt>Adresses IP</dt><dd class="mono">${ips.map(esc).join('<br>') || '—'}</dd><dt>Dernier contact</dt><dd>${ago(h.last_seen)}, le ${fmtDate(h.last_seen)}</dd>
        <dt>Enrôlé le</dt><dd>${fmtDate(h.enrolled_at)}</dd><dt>Joint le serveur par</dt><dd class="mono">${esc(h.via || '—')}</dd></dl></section>`;
    } else if (tab === 'updates') {
      const [ups, bans, repos] = await Promise.all([api('GET', `/hosts/${id}/updates`), api('GET', `/hosts/${id}/bans`), h.os === 'debian' ? api('GET', `/hosts/${id}/repos`) : null]);
      const op = canOn(h, 'patches'), rule = canOn(h, 'policies');
      const banId = (u) => (u.source === 'windows_update' && u.kb ? u.kb.split(',')[0].trim() : u.id);
      const banOf = (u) => bans.find((b) => [u.id, u.name, ...(u.kb || '').split(',').map((k) => k.trim())].some((x) => x && x.toLowerCase() === b.pattern.toLowerCase()));
      const cats = (u) => (u.categories || []).map((c) => `<span class="pill small">${esc(c.label)}</span>`).join(' ');
      if (!el.isConnected || tab !== 'updates') return;
      const apt = h.os === 'debian';
      el.innerHTML = T`<div class="grid wide"><div class="stack">
        ${ups.length ? T`<section class="panel flush">${op ? T('<div class="panel-head" style="margin-bottom:10px"><span class="small muted">Cochez pour n\'installer qu\'une partie</span><button class="btn small" id="inst-sel" disabled>Installer la sélection</button></div>') : ''}
        <div class="table-wrap"><table><thead><tr>${op ? T('<th class="check"><input type="checkbox" id="u-all" aria-label="Tout sélectionner"></th>') : ''}
        <th>${apt ? T('Paquet') : T('Mise à jour')}</th><th>Installée</th><th>Disponible</th><th></th>${rule ? '<th></th>' : ''}</tr></thead><tbody>
        ${ups.map((u, n) => { const own = banOf(u); return `<tr class="${u.banned ? 'banned' : ''}">${op ? `<td class="check">${u.banned ? '' : T`<input type="checkbox" class="u-sel" value="${esc(u.id)}" aria-label="Sélectionner ${esc(u.name)}">`}</td>` : ''}
          <td><b>${esc(u.name)}</b> ${cvePill(u, n)} ${cats(u)}<div class="small muted">${u.held ? T('<code>apt-mark unhold</code> sur la machine pour le libérer')
            : u.banned ? esc(u.banned) : [apt ? '' : SOURCE[u.source] || esc(u.source), esc(u.kb || ''), esc(u.repo || u.origin || '')].filter(Boolean).join(', ')}</div></td>
          <td class="mono ver muted">${esc(u.current_version || '')}</td><td class="mono ver">${esc(u.new_version || '')}</td>
          <td>${u.held ? pill('', 'lock', T('Retenu sur la machine')) : u.banned ? pill('', 'ban', T('Banni')) : u.security ? pill('err', 'shield-alert', T`Sécurité${u.severity && u.source !== 'apt' ? `, ${esc(u.severity)}` : ''}`) : ''}</td>
          ${rule ? `<td class="num">${u.held ? '' : own ? T`<button class="btn small" data-unban="${own.id}">Autoriser</button>`
            : u.banned ? '' : T`<button class="btn small" data-ban="${esc(banId(u))}" data-name="${esc(u.name)}">Bannir</button>`}</td>` : ''}</tr>`; }).join('')}
        </tbody></table></div></section>` : `<div class="panel empty">${h.last_inventory_at ? T('Aucune mise à jour en attente') : T('Inventaire pas encore reçu')}</div>`}
        ${reposPanel(h, repos)}<section class="panel"><h2>Bannis sur ce host</h2>
          <p class="small muted" style="margin-top:-6px">Nom ou identifiant de paquet, ou numéro de KB ; <code>*</code> à la fin pour un préfixe. S'ajoute à ce que la politique interdit déjà.</p>
          ${bans.length ? T`<table><thead><tr><th>Motif</th><th>Note</th><th>Par</th>${rule ? '<th></th>' : ''}</tr></thead><tbody>
            ${bans.map((b) => `<tr><td class="mono">${esc(b.pattern)}</td><td>${esc(b.note)}</td><td class="muted">${esc(b.created_by)}, ${fmtDate(b.created_at)}</td>
              ${rule ? T`<td class="num"><button class="btn small" data-unban="${b.id}">Retirer</button></td>` : ''}</tr>`).join('')}</tbody></table>`
            : rule ? '' : T('<p class="muted">Aucun.</p>')}
          ${rule ? T`<form id="ban-form" class="ban-row"><label>Motif<input name="pattern" required maxlength="200" placeholder="${apt ? T('firefox*') : 'KB5034441'}"></label>
            <label>Note<input name="note" maxlength="300" placeholder="Raison, facultatif"></label>
            <button class="btn" type="submit">Bannir</button></form>` : ''}
        </section></div><div class="stack">${diskPanel(h)}${policyHtml}</div></div>`;
      $$('[data-cves]', el).forEach((b) => (b.onclick = () => cveModal(ups[+b.dataset.cves], h.os)));
      const ban = async (pattern, note) => { await run(() => api('POST', `/hosts/${id}/bans`, { pattern, note }), T`« ${pattern} » banni sur ce host`); render(); };
      $$('[data-ban]', el).forEach((b) => (b.onclick = async () => {
        if (!(await confirmBox(T('Bannir la mise à jour'), T`Ne plus jamais installer <b>${esc(b.dataset.name)}</b> (<span class="mono">${esc(b.dataset.ban)}</span>) sur ce host ? Réversible à tout moment.`, false))) return;
        ban(b.dataset.ban, '');
      }));
      $$('[data-unban]', el).forEach((b) => (b.onclick = async () => { await run(() => api('DELETE', `/hosts/${id}/bans/${b.dataset.unban}`), T('Bannissement retiré')); render(); }));
      if ($('#ban-form')) $('#ban-form').onsubmit = (e) => { e.preventDefault(); const f = e.target; ban(f.pattern.value.trim(), f.note.value.trim()); };
      const btn = $('#inst-sel');
      if (btn) {
        const upd = () => { const n = $$('.u-sel:checked').length; btn.disabled = !n; btn.textContent = n ? T`Installer la sélection (${n})` : T('Installer la sélection'); btn.classList.toggle('primary', !!n); };
        $$('.u-sel').forEach((c) => c.addEventListener('change', upd));
        $('#u-all').onchange = (e) => { $$('.u-sel').forEach((c) => (c.checked = e.target.checked)); upd(); };
        btn.onclick = async () => {
          const only = $$('.u-sel:checked').map((c) => c.value);
          await run(() => api('POST', `/hosts/${id}/actions`, { action: 'upgrade', only }), T`Patch de ${plural(only.length, 'élément')} demandé`).then((r) => { if (r && r.job_id) location.hash = `#/jobs/${r.job_id}`; else render(); });
        };
      }
    } else if (tab === 'packages') {
      el.innerHTML = T`<div class="toolbar"><input type="search" id="p-q" placeholder="Filtrer les applications" aria-label="Filtrer">
        <select id="p-src"><option value="">Toutes sources</option>${h.os === 'windows' ? T('<option value="registry">Registre</option>') : '<option value="apt">APT</option>'}</select></div>
        <div class="panel flush"><div class="table-wrap" id="p-list"></div></div>`;
      const load = async () => {
        const q = new URLSearchParams({ search: $('#p-q').value, source: $('#p-src').value });
        const ps = await api('GET', `/hosts/${id}/packages?${q}`);
        $('#p-list').innerHTML = ps.length ? T`<table><thead><tr><th>Nom</th><th>Version</th><th>Éditeur / mainteneur</th><th>Arch.</th><th>Source</th></tr></thead><tbody>
          ${ps.map((p) => `<tr><td><b>${esc(p.name)}</b>${p.user ? T` <span class="pill warn small" title="Installée pour ce seul utilisateur : non mise à jour par Homeostat (winget tourne en SYSTEM)">utilisateur ${esc(p.user)}</span>` : ''}</td><td class="mono">${esc(p.version)}</td><td class="small muted">${esc(p.publisher || '')}</td>
          <td class="small">${esc(p.arch || '')}</td><td class="small">${SOURCE[p.source] || esc(p.source)}</td></tr>`).join('')}</tbody></table>`
          : T('<div class="empty">Aucune application (inventaire non reçu ?)</div>');
      };
      let deb;
      $('#p-q').oninput = () => { clearTimeout(deb); deb = setTimeout(load, 250); };
      $('#p-src').onchange = load;
      await load();
    } else if (tab === 'jobs') {
      const jobs = await api('GET', `/jobs?host=${id}&limit=100`);
      el.innerHTML = jobsTable(jobs, false);
      bindJobRows(el);
    } else if (tab === 'hooks') {
      el.innerHTML = T('<section class="panel"><h2>Scripts et vérifications</h2><div id="hooks"></div></section>');
      await hooksEditor($('#hooks', el), 'host', id, h, render);
    } else if (tab === 'policy') {
      const own = await api('GET', `/policies/host/${id}`);
      el.innerHTML = `<div class="panel">${own ? T('<div class="alert">Politique <b>spécifique</b> à ce host (prioritaire sur le groupe et la politique globale).</div>')
        : T`<div class="alert">Ce host <b>hérite</b> de la politique ${h.group_name ? T`du groupe <b>${groupTag(h.group_name, h.group_color)}</b>` : T('<b>globale</b>')}. Enregistrer ci-dessous crée une politique spécifique.</div>`}
        <div id="pol"></div></div>`;
      policyEditor($('#pol'), own || (await api('GET', `/hosts/${id}`)).policy, {
        save: (p) => api('PUT', `/policies/host/${id}`, p),
        reset: own ? () => api('DELETE', `/policies/host/${id}`) : null,
        os: h.os,
        ro: !canOn(h, 'policies'),
        after: render,
      });
    }
  };
  await render();
  // Ne jamais effacer une sélection ou une saisie en cours.
  const busy = () => $('.u-sel:checked') || /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName || '');
  autoRefresh(async () => { if (tab !== 'policy' && tab !== 'hooks' && tab !== 'packages' && !busy()) await render(); }, 20000);
}

// ---------------------------------------------------------------------------
// Conteneurs Docker d'un host
// ---------------------------------------------------------------------------
const DOCKER_ISSUE = {
  not_installed: T('Docker introuvable sur cette machine'), stopped: T('Docker est installé, mais à l\'arrêt'), rootless: T('Docker tourne sans root, sous le compte d\'un utilisateur'),
  compose_missing: T('Docker Compose introuvable'), unknown: T('Docker inutilisable'),
};
// Ce qu'il faut faire, avec les commandes à lancer sur la machine.
function dockerFix(h, noCompose) {
  const trixie = /debian/i.test(h.os_name || '') && parseInt(h.os_version, 10) >= 13;
  const official = [T('Avec le script officiel de Docker, qui installe aussi Compose :'), 'curl -fsSL https://get.docker.com | sh'];
  const compose = [...(trixie ? [[T('Compose, si Docker vient des paquets de Debian :'), 'apt-get install -y docker-compose']] : []), [T('Compose, si Docker vient de docker.com :'), 'apt-get install -y docker-compose-plugin']];
  return {
    not_installed: [T('Installez Docker, puis relancez la recherche. S\'il n\'y a rien à suivre ici, désactivez la gestion Docker.'),
      trixie ? [[T('Avec les paquets de Debian :'), 'apt-get update && apt-get install -y docker.io docker-cli docker-compose'], official] : [official]],
    stopped: [T('Relancez le service, puis la recherche. S\'il s\'arrête de nouveau, son journal donne la cause.'),
      [[T('Relancer Docker et l\'activer au démarrage :'), 'systemctl enable --now docker'], [T('Voir pourquoi il s\'est arrêté :'), T('journalctl -u docker -n 50 --no-pager')], ...(noCompose ? compose : [])]],
    compose_missing: [T('Installez Docker Compose version 2 ou plus récente, puis relancez la recherche. L\'ancien docker-compose 1.x n\'est plus maintenu.'),
compose],
    rootless: [T('L\'agent ne gère que le Docker du système. Lancez vos projets avec celui-ci, ou désactivez la gestion Docker et mettez ces conteneurs à jour depuis le compte qui les lance.'), []],
  }[h.docker_issue] || [T('Mettez le serveur Homeostat à jour : l\'agent signale une cause qu\'il ne connaît pas encore.'), []];
}

// Les stacks de Portainer d'abord, puis ce que l'agent gère.
async function containersTab(el, h, policy, render, shown) {
  const pt = await api('GET', `/hosts/${h.id}/portainer`);
  if (!shown()) return;
  if (!pt) return agentContainers(el, h, policy, render, shown);
  el.innerHTML = '<div class="stack"><div id="pt-stacks"></div><div id="ct-agent"></div></div>';
  portainerStacks($('#pt-stacks', el), h, pt, policy, render);
  // Sans la gestion Docker de l'agent, Portainer suffit : pas de panneau vide.
  if (h.docker || !pt.stacks.length) await agentContainers($('#ct-agent', el), h, policy, render, shown, pt);
}

const ST_STATUS = { 2: T('arrêtée'), 3: T('déploiement en cours'), 4: T('dernier déploiement en échec') };
function portainerStacks(el, h, pt, policy, render) {
  const op = canOn(h, 'containers'), rule = canOn(h, 'policies');
  const ready = pt.stacks.filter((s) => s.ready);
  const one = (c, s) => {
    // La raison d'une stack entière est déjà sous son nom.
    const own = c.note && s.why && c.note.startsWith(s.why) ? c.note.slice(s.why.length).replace(/^\. /, '') : c.note;
    const note = c.fault || c.banned || own;
    return `<div class="pt-c"><div><b>${esc(c.name)}</b>${c.running ? '' : T(' <span class="pill small">à l\'arrêt</span>')}<div class="small muted"><span class="mono">${esc(c.image)}</span>${c.version ? T`, version ${esc(c.version)}` : ''}</div>${note ? `<div class="small muted">${esc(note)}</div>` : ''}</div><div>${containerState(c)}</div></div>`;
  };
  const lead = pt.last_error ? T`<div class="alert error" style="margin:0 18px 12px">${esc(pt.last_error)}, ${ago(pt.error_at)}. L'état affiché date d'avant.</div>` : '';
  el.innerHTML = T`<section class="panel flush"><div class="panel-head"><div><h2>Stacks Portainer</h2><span class="small muted">${esc(pt.name)}, registres interrogés ${ago(pt.registries_at)}</span></div>
      ${op ? T`<div class="actions"><button class="btn small" id="pt-check">${ico('refresh-cw', 's')}Vérifier maintenant</button>${ready.length ? T('<button class="btn small primary" id="pt-go">Tout mettre à jour</button>') : ''}</div>` : ''}</div>${lead}
    ${pt.stacks.length ? T`<div class="table-wrap"><table><thead><tr>${op ? '<th class="check"></th>' : ''}<th>Stack</th><th>Conteneurs</th><th title="La plus petite passe en premier">Ordre</th><th>Automatique</th></tr></thead><tbody>
      ${pt.stacks.map((s) => `<tr>${op ? `<td class="check">${s.ready ? T`<input type="checkbox" class="pt-sel" value="${s.id}" aria-label="Sélectionner ${esc(s.name)}">` : ''}</td>` : ''}
        <td><b>${esc(s.name)}</b>${ST_STATUS[s.status] ? ` <span class="pill small">${ST_STATUS[s.status]}</span>` : ''}${s.why && s.why !== T('à jour') ? `<div class="small muted pt-why">${esc(s.why)}</div>` : ''}</td>
        <td>${s.containers.map((c) => one(c, s)).join('') || T('<span class="muted">aucun</span>')}</td>
        <td>${rule ? T`<input type="number" min="1" max="99" value="${s.rank}" data-rank="${s.id}" aria-label="Ordre de ${esc(s.name)}" style="width:70px">` : s.rank}</td>
        <td>${rule ? T`<input type="checkbox" data-auto="${s.id}" aria-label="Mise à jour automatique de ${esc(s.name)}" ${s.auto ? 'checked' : ''}>` : s.auto ? T('oui') : T('non')}</td></tr>`).join('')}</tbody></table></div>`
    : T('<div class="empty">Aucune stack relevée.</div>')}
    ${pt.others.length ? `<div class="pt-others">${pt.others.map((c) => one(c, {})).join('')}</div>` : ''}
    <p class="small muted" style="margin:0;padding:12px 18px">Automatique : ${!policy || policy.mode === 'manual' ? T('sans effet, la politique de ce host est manuelle') : !policy.containers ? T('sans effet, la politique de ce host ne met pas les conteneurs à jour') : policy.mode === 'instant' ? T('dès qu\'une nouvelle version est trouvée') : T('au créneau planifié de ce host')}. Ordre : de 1 à 99, le plus grand passe en dernier.</p></section>`;
  const patch = async (id, body, msg) => { try { await run(() => api('PATCH', `/portainer/${pt.id}/stacks/${id}`, body), msg); } finally { render(); } };
  $$('[data-rank]', el).forEach((i) => (i.onchange = () => patch(i.dataset.rank, { rank: +i.value }, T('Ordre enregistré'))));
  $$('[data-auto]', el).forEach((i) => (i.onchange = () => patch(i.dataset.auto, { auto: i.checked }, i.checked ? T('Mise à jour automatique activée') : T('Mise à jour manuelle'))));
  if ($('#pt-check', el)) $('#pt-check', el).onclick = async (e) => {
    e.target.disabled = true;
    try { const r = await api('POST', `/portainer/${pt.id}/check`); toast(r.error || T('Portainer relu, registres interrogés'), r.error ? 'err' : 'ok'); } catch (x) { toast(x.message, 'err'); }
    render();
  };
  const go = $('#pt-go', el);
  if (!go) return;
  const picked = () => { const ids = $$('.pt-sel:checked', el).map((c) => +c.value); return ids.length ? ready.filter((s) => ids.includes(s.id)) : ready; };
  $$('.pt-sel', el).forEach((c) => (c.onchange = () => { const n = $$('.pt-sel:checked', el).length; go.textContent = n ? T`Mettre à jour la sélection (${n})` : T('Tout mettre à jour'); }));
  go.onclick = async () => {
    const list = picked();
    const m = modal(T`Mettre à jour ${plural(list.length, 'stack')}`, T`<p style="margin-top:0">Portainer redéploie chaque stack, dans cet ordre. <b>Tous leurs conteneurs sont recréés</b>, même ceux déjà à jour.</p>
      <ul class="pt-list">${list.map((s) => `<li><b>${esc(s.name)}</b><div class="small muted">${s.containers.map((c) => esc(c.name) + (c.state === 'available' ? T(' (nouvelle version)') : '')).join(', ')}</div></li>`).join('')}</ul>
      <p>Portainer relit aussi le dépôt Git : une modification du fichier Compose pas encore déployée le sera en même temps.</p>
      <p style="margin-bottom:0">Si une nouvelle version ne démarre pas, l'ancienne image est remise. Les données déjà converties par une base de données, elles, ne reviennent pas en arrière.</p>`,
    { foot: T('<button class="btn" data-close>Annuler</button><button class="btn primary" id="pt-ok">Mettre à jour</button>') });
    $('#pt-ok', m.root).onclick = async () => {
      const r = await run(() => api('POST', `/portainer/${pt.id}/update`, { stacks: list.map((s) => s.id) }), T('Mise à jour demandée'));
      m.close(); location.hash = `#/jobs/${r.job_id}`;
    };
  };
}

const containerState = (c) => (c.fault ? pill('err', 'circle-x', T('À recréer')) : c.banned ? pill('', 'ban', T('Banni')) : c.rejected ? pill('err', 'circle-x', T('Refusée'), T('La nouvelle version n\'a pas démarré, l\'ancienne a été remise. Elle n\'est plus installée automatiquement, mais vous pouvez la relancer.'))
  : { up_to_date: pill('ok', 'circle-check', T('À jour')), available: pill('warn', 'download', T('Nouvelle version')), unknown: pill('', 'triangle-alert', T('Non vérifié')) }[c.state] || pill('', '', T('Non géré')));

async function agentContainers(el, h, policy, render, shown, pt) {
  const op = canOn(h, 'containers'), rule = canOn(h, 'policies');
  const toggle = async (on) => { await run(() => api('PATCH', `/hosts/${h.id}`, { docker: on }), on ? T('Recherche de Docker demandée') : T('Gestion Docker désactivée')); render(); };
  const scan = async () => { await run(() => api('POST', `/hosts/${h.id}/actions`, { action: 'scan' }), T('Recherche demandée')); render(); };
  const off = T('<button class="btn" id="dk-off">Désactiver la gestion Docker</button>');
  const wire = () => {
    if ($('#dk-on')) $('#dk-on').onclick = () => toggle(true);
    if ($('#dk-scan')) $('#dk-scan').onclick = scan;
    if ($('#dk-off')) $('#dk-off').onclick = async () => {
      if (h.docker_issue || !h.docker_report || await confirmBox(T('Désactiver la gestion Docker'), T`Homeostat ne suivra plus les conteneurs de <b>${esc(h.name)}</b>. Ils continuent de tourner, rien n'est modifié sur la machine.`, false)) toggle(false);
    };
  };
  if (!h.docker) {
    el.innerHTML = T`<div class="panel empty"><b class="strong">Gestion Docker désactivée sur ce host</b><p>Une fois activée, l'agent cherche Docker et suit les mises à jour des conteneurs Docker Compose.</p>${op ? T('<button class="btn primary" id="dk-on">Cette machine a Docker</button>') : ''}</div>`;
    return wire();
  }
  const rep = JSON.parse(h.docker_report || 'null');
  if (!rep) {
    const [maj, min] = (h.agent_version || '').split('.').map(Number);
    const old = h.agent_version && maj === 0 && min < 3;
    el.innerHTML = `<div class="panel empty"><b class="strong">${old ? T('Agent à mettre à jour') : T('Recherche de Docker en cours')}</b><p>${old ? T`L'agent ${esc(h.agent_version)} ne sait pas gérer Docker. Installez le paquet homeostat-agent 0.3.0 ou plus récent sur la machine, sans la réenrôler.` : T('Le résultat arrive avec le prochain inventaire de l\'agent.')}</p>${op ? `<div class="actions" style="justify-content:center">${off}</div>` : ''}</div>`;
    return wire();
  }
  const checks = `<ul class="checklist">${rep.checks.map((c) => `<li class="${c.found ? 'ok' : 'no'}">${ico(c.found ? 'circle-check' : 'circle-x')}<div><b>${esc(c.what)}</b><span class="muted">${esc(c.detail)}</span></div></li>`).join('')}</ul>`;
  if (rep.issue) {
    const [advice, cmds] = dockerFix(h, rep.checks.some((c) => c.what === 'Docker Compose' && !c.found));
    el.innerHTML = T`<div class="grid half"><section class="panel"><h2>Ce que l'agent a cherché</h2>${checks}<p class="small muted" style="margin-bottom:0">Dernière recherche ${ago(h.last_inventory_at)}</p></section>
      <section class="panel"><h2>${DOCKER_ISSUE[rep.issue] || DOCKER_ISSUE.unknown}</h2><p style="margin-top:0">${advice}</p>
        ${cmds.map(([t, c]) => `<div class="cmd-head small"><span>${t}</span>${copyBtn(c)}</div><div class="cmd">${esc(c)}</div>`).join('')}
        ${op ? T`<div class="actions"><button class="btn primary" id="dk-scan">${ico('refresh-cw', 's')}Relancer la recherche</button>${off}</div>` : ''}</section></div>`;
    return wire();
  }
  const [found, bans] = await Promise.all([api('GET', `/hosts/${h.id}/containers`), api('GET', `/hosts/${h.id}/bans`)]);
  const theirs = new Set(pt ? [...pt.others, ...pt.stacks.flatMap((s) => s.containers)].map((c) => c.name) : []);
  const list = found.filter((c) => !theirs.has(c.name));
  if (!shown()) return;
  const banOf = (c) => bans.find((b) => b.pattern.toLowerCase() === `docker:${c.name}`.toLowerCase());
  const todoList = list.filter((c) => c.state === 'available' && !c.banned);
  const auto = policy && policy.mode !== 'manual' && policy.containers;
  el.innerHTML = T`<div class="grid wide"><div class="stack">
    ${list.length ? T`<section class="panel flush">${op && todoList.length ? T`<div class="panel-head" style="margin-bottom:10px"><span class="small muted">${plural(todoList.length, 'conteneur')} à mettre à jour. Chaque service est remplacé l'un après l'autre.</span><button class="btn small primary" id="c-go">Tout mettre à jour</button></div>` : ''}
      <div class="table-wrap"><table><thead><tr>${op ? T('<th class="check"><input type="checkbox" id="u-all" aria-label="Tout sélectionner"></th>') : ''}<th>Conteneur</th><th>Projet</th><th>État</th>${rule ? '<th></th>' : ''}</tr></thead><tbody>
      ${list.map((c) => { const own = banOf(c); return `<tr class="${c.banned ? 'banned' : ''}">${op ? `<td class="check">${todoList.includes(c) ? T`<input type="checkbox" class="u-sel" value="${esc(c.name)}" aria-label="Sélectionner ${esc(c.name)}">` : ''}</td>` : ''}
        <td style="overflow-wrap:anywhere"><b>${esc(c.name)}</b>${c.running ? '' : T` <span class="pill small">à l'arrêt</span>`}<div class="small muted"><span class="mono">${esc(c.image)}</span>${c.version ? T`, version ${esc(c.version)}` : ''}</div>
          ${c.fault ? `<div class="small">${esc(c.fault)}</div>` : ''}${c.banned || c.note ? `<div class="small muted">${esc(c.banned || c.note)}</div>` : ''}</td>
        <td class="muted">${esc(c.project || '')}</td><td>${containerState(c)}</td>
        ${rule ? `<td class="num">${own ? T`<button class="btn small" data-unban="${own.id}">Autoriser</button>` : c.banned || c.state === 'unmanaged' ? '' : T`<button class="btn small" data-cban="${esc(c.name)}">Bannir</button>`}</td>` : ''}</tr>`; }).join('')}
      </tbody></table></div></section>` : `<div class="panel empty">${pt ? T('Aucun autre conteneur sur cette machine') : T('Docker répond, mais aucun conteneur n\'est présent')}</div>`}</div>
    <div class="stack"><section class="panel"><h2>Docker</h2>${checks}<p class="small muted">${rep.checked_at ? T`Registres interrogés ${ago(rep.checked_at)}. « Scanner » les interroge tout de suite.` : T('Registres pas encore interrogés.')}</p>${op ? off : ''}</section>
      <section class="panel"><div class="panel-head" style="margin-bottom:8px"><h2>Mise à jour des conteneurs</h2>${rule ? T('<button class="btn small" data-go="policy">Régler</button>') : ''}</div><p class="muted" style="margin:0">${auto
        ? policy.mode === 'instant' ? T('Automatique, dès qu\'une nouvelle version est trouvée. Les registres sont interrogés au plus une fois par heure : ils limitent les demandes.') : T('Automatique, au créneau planifié, avant le patch du système.')
        : T`À la demande.${!policy || policy.mode === 'manual' ? '' : T(' Le système est mis à jour automatiquement, pas les conteneurs.')}`}</p></section></div></div>`;
  wire();
  $$('[data-cban]', el).forEach((b) => (b.onclick = async () => {
    if (!(await confirmBox(T('Bannir le conteneur'), T`Ne plus jamais mettre à jour <b>${esc(b.dataset.cban)}</b> sur ce host ? Réversible à tout moment.`, false))) return;
    await run(() => api('POST', `/hosts/${h.id}/bans`, { pattern: `docker:${b.dataset.cban}`, note: '' }), T('Conteneur banni')); render();
  }));
  $$('[data-unban]', el).forEach((b) => (b.onclick = async () => { await run(() => api('DELETE', `/hosts/${h.id}/bans/${b.dataset.unban}`), T('Bannissement retiré')); render(); }));
  const go = $('#c-go'), all = $('#u-all');
  if (all && !todoList.length) all.disabled = true;
  if (go) {
    const upd = () => { const n = $$('.u-sel:checked').length; go.textContent = n ? T`Mettre à jour la sélection (${n})` : T('Tout mettre à jour'); };
    $$('.u-sel').forEach((c) => c.addEventListener('change', upd));
    all.onchange = () => { $$('.u-sel').forEach((c) => (c.checked = all.checked)); upd(); };
    go.onclick = async () => {
      const only = $$('.u-sel:checked').map((c) => c.value);
      const r = await run(() => api('POST', `/hosts/${h.id}/actions`, { action: 'containers', only }), T('Mise à jour demandée'));
      if (r && r.job_id) location.hash = `#/jobs/${r.job_id}`; else render();
    };
  }
}

async function hostAction(h, act, after) {
  if (act === 'agent') {
    if (!h.self_update) return void agentByHand([h]);
    if (!(await confirmBox(T('Mettre à jour l\'agent'), T`Mettre à jour l'agent de <b>${esc(h.name)}</b> ? Une tâche en cours se termine d'abord. Si le nouvel agent ne joint pas le serveur, l'ancien revient tout seul.`, false))) return;
    const r = await run(() => api('POST', `/hosts/${h.id}/actions`, { action: 'agent' }), T('Mise à jour de l\'agent demandée'));
    if (r && r.job_id) location.hash = `#/jobs/${r.job_id}`;
    return;
  }
  if (act === 'repair') {
    if (!(await confirmBox(T('Réparer les paquets'), T`Lancer un <b>aperçu</b> de réparation sur <b>${esc(h.name)}</b> ? Rien n'est modifié : la réparation ne s'applique qu'après validation de l'aperçu (paquets installés et <b>supprimés</b>).`, false))) return;
    const r = await run(() => api('POST', `/hosts/${h.id}/actions`, { action: 'repair' }), T('Aperçu de réparation demandé'));
    if (r && r.job_id) location.hash = `#/jobs/${r.job_id}`;
    return;
  }
  if (act === 'upgrade') {
    const m = modal(T`Patcher ${h.name}`, T`
      <p style="margin-top:0">Le patch démarre tout de suite. Sans choix ci-dessous, la politique du host s'applique.</p>
      <label>Portée<select id="a-scope"><option value="">Selon la politique</option><option value="all">Toutes les mises à jour</option><option value="security">Sécurité uniquement</option></select></label>
      <label>Redémarrage<select id="a-reboot"><option value="">Selon la politique</option><option value="never">Jamais</option><option value="if_required">Si nécessaire</option><option value="always">Toujours</option></select></label>`,
    { foot: T('<button class="btn" data-close>Annuler</button><button class="btn primary" id="a-ok">Lancer le patch</button>') });
    $('#a-ok', m.root).onclick = async () => {
      const body = { action: 'upgrade' };
      if ($('#a-scope', m.root).value) body.scope = $('#a-scope', m.root).value;
      if ($('#a-reboot', m.root).value) body.reboot = $('#a-reboot', m.root).value;
      const r = await run(() => api('POST', `/hosts/${h.id}/actions`, body), T('Patch demandé'));
      m.close();
      if (r && r.job_id) location.hash = `#/jobs/${r.job_id}`; else after();
    };
    return;
  }
  if (act === 'reboot' && !(await confirmBox(T('Redémarrer'), T`Redémarrer <b>${esc(h.name)}</b> dans 60 secondes ?`))) return;
  if (act === 'disk_tools' && !(await confirmBox(T('Installer smartmontools'), T`Installer le paquet <code>smartmontools</code> sur <b>${esc(h.name)}</b>, depuis ses dépôts ?`, false))) return;
  const r = await run(() => api('POST', `/hosts/${h.id}/actions`, { action: act }));
  toast(act === 'scan' ? T('Scan demandé') : act === 'check' ? T('Vérification demandée') : act === 'disk_tools' ? T('Installation demandée') : T('Redémarrage demandé'), 'ok', [`#/jobs/${r.job_id}`, T('Voir la tâche')]);
  after();
}

// ---------------------------------------------------------------------------
// Éditeur de politique (global / groupe / host)
// ---------------------------------------------------------------------------
function policyEditor(el, p, { save, reset, os, after, ro = false }) {
  p = p || { mode: 'manual', days: '1,2,3,4,5,6,7', time: '03:00', timezone: T('Europe/Paris'), update_scope: 'all', reboot: 'never', exclusions: '', sources: '', scan_interval: 60, blocked: 'drivers' };
  const blocked = blockedList(p.blocked);
  const days = p.days.split(',').map(Number);
  const srcs = p.sources ? p.sources.split(',') : [];
  const tzs = (S.settings && S.settings.timezones) || [T('Europe/Paris'), 'UTC'];
  const srcOpts = [['apt', T('APT (Debian)')], ['windows_update', T('Windows Update')], ['winget', 'winget']]
    .filter(([k]) => !os || (os === 'debian' ? k === 'apt' : k !== 'apt'));
  el.innerHTML = T`<form class="pol-form">
    <div class="field-title">Déclenchement des mises à jour</div>
    <div class="seg">${Object.entries(MODE).map(([k, v]) => `<label><input type="radio" name="mode" value="${k}" ${p.mode === k ? 'checked' : ''}>${v}</label>`).join('')}</div>
    <p class="small muted mode-help"></p>
    <div class="form-row">
      <label>Fréquence de vérification<select name="freq">${FREQ.map(([m, l]) => `<option value="${m}" ${p.scan_interval === m ? 'selected' : ''}>${l}</option>`).join('')}<option value="" ${FREQ.some(([m]) => m === p.scan_interval) ? '' : 'selected'}>Personnalisé</option></select></label>
      <label class="freq-min">Minutes<input type="number" name="scan_interval" min="5" max="10080" value="${p.scan_interval}"></label>
      <label>Installer<select name="update_scope"><option value="all" ${p.update_scope === 'all' ? 'selected' : ''}>Toutes les mises à jour</option><option value="security" ${p.update_scope === 'security' ? 'selected' : ''}>Sécurité uniquement</option></select></label>
      <label>Redémarrage après patch<select name="reboot">
        <option value="never" ${p.reboot === 'never' ? 'selected' : ''}>Jamais (signalé seulement)</option>
        <option value="if_required" ${p.reboot === 'if_required' ? 'selected' : ''}>Si nécessaire</option>
        <option value="always" ${p.reboot === 'always' ? 'selected' : ''}>Toujours</option></select></label>
    </div>
    <div class="sched">
      <div class="field-title">Jours</div>
      <div class="checks">${DAYS.map((d, i) => `<label class="inline"><input type="checkbox" name="day" value="${i + 1}" ${days.includes(i + 1) ? 'checked' : ''}>${d}</label>`).join('')}</div>
      <div class="form-row"><label>Heure<input type="time" name="time" value="${esc(p.time)}"></label>
        <label>Fuseau horaire<input name="timezone" list="tzlist" value="${esc(p.timezone)}"></label>
        <label>Fenêtre de maintenance (minutes)<input type="number" name="window_minutes" min="30" max="1440" value="${p.window_minutes || 120}"></label></div>
      <p class="small muted">Un patch qui n'a pas pu démarrer dans la fenêtre (machine éteinte) n'est pas rejoué plus tard : il attend le créneau suivant.</p>
      <datalist id="tzlist">${tzs.map((t) => `<option value="${esc(t)}">`).join('')}</datalist>
    </div>
    ${os === 'windows' ? '' : T`<label class="inline docker-auto" style="align-items:flex-start;margin-bottom:14px"><input type="checkbox" name="containers" style="margin-top:2px" ${p.containers ? 'checked' : ''}><span>Mettre aussi à jour les conteneurs
      <br><span class="muted small">Services Docker Compose des hosts où Docker est activé. Une image ne dit pas si elle corrige une faille : « Sécurité uniquement » ne les filtre pas. Si la nouvelle version ne démarre pas, l'ancienne est remise en place.</span></span></label>
    <label class="inline" style="align-items:flex-start;margin-bottom:14px"><input type="checkbox" name="autoremove" style="margin-top:2px" ${p.autoremove ? 'checked' : ''}><span>Nettoyer après un patch réussi
      <br><span class="muted small">Debian : <code>apt-get autoremove</code> supprime les paquets devenus inutiles, dont les anciens noyaux (le noyau en cours et le plus récent sont toujours gardés). Supprime aussi l'ancienne image d'un conteneur mis à jour.</span></span></label>`}
    <div class="field-title">Sources concernées <span class="muted small">(aucune cochée = toutes)</span></div>
    <div class="checks">${srcOpts.map(([k, v]) => `<label class="inline"><input type="checkbox" name="src" value="${k}" ${srcs.includes(k) ? 'checked' : ''}>${v}</label>`).join('')}</div>
    <div class="field-title">Catégories bannies <span class="muted small">(jamais installées, même en sélection manuelle)</span></div>
    <div class="checks block-checks">${BLOCK.filter(([, , , o]) => !os || !o || o === os).map(([k, l, d]) => `<label class="inline"><input type="checkbox" name="blk" value="${k}" ${blocked.includes(k) ? 'checked' : ''}><span>${l}<br><span class="muted small">${esc(d)}</span></span></label>`).join('')}</div>
    <label>Exclusions <span class="muted small" style="font-weight:400">Une par ligne ou séparées par des virgules ; <code>*</code> en fin = préfixe (ex : <code>linux-image*</code>, <code>KB5034441</code>, <code>Mozilla.Firefox</code>). Conteneurs : <code>docker:postgres*</code></span>
      <textarea name="exclusions">${esc(p.exclusions)}</textarea></label>
    ${ro ? '' : T`<div class="actions"><button class="btn primary" type="submit">Enregistrer</button>${reset ? T('<button class="btn" type="button" id="pol-reset">Revenir à l\'héritage</button>') : ''}</div>`}
  </form>`;
  const f = $('.pol-form', el);
  if (ro) $$('input,select,textarea', f).forEach((i) => (i.disabled = true));
  const help = {
    manual: T('Aucun patch automatique : les MAJ sont détectées et affichées, l\'application se fait depuis la console.'),
    instant: T('Le host vérifie au rythme choisi et installe aussitôt ce qu\'il trouve.'),
    scheduled: T('Les MAJ éligibles sont appliquées aux jours et heure choisis (rattrapage possible pendant 59 min).'),
  };
  const sync = () => {
    const mode = f.mode.value;
    $('.sched', f).classList.toggle('hidden', mode !== 'scheduled');
    $('.mode-help', f).textContent = help[mode];
    $('.docker-auto', f)?.classList.toggle('hidden', mode === 'manual');
    $('.freq-min', f).classList.toggle('hidden', f.freq.value !== '');
  };
  $$('input[name=mode]', f).forEach((r) => r.addEventListener('change', sync));
  f.freq.onchange = () => { if (f.freq.value) f.scan_interval.value = f.freq.value; sync(); };
  sync();
  f.onsubmit = async (e) => {
    e.preventDefault();
    const body = {
      mode: f.mode.value,
      days: $$('input[name=day]:checked', f).map((c) => +c.value),
      time: f.time.value || '03:00',
      timezone: f.timezone.value || T('Europe/Paris'),
      update_scope: f.update_scope.value,
      reboot: f.reboot.value,
      exclusions: f.exclusions.value,
      sources: $$('input[name=src]:checked', f).map((c) => c.value),
      // Les catégories masquées (autre OS) sont conservées telles quelles.
      blocked: [...$$('input[name=blk]:checked', f).map((c) => c.value), ...blocked.filter((b) => !$(`input[name=blk][value=${b}]`, f))],
      scan_interval: +f.scan_interval.value || 60,
      window_minutes: +f.window_minutes.value || 120,
      autoremove: f.autoremove ? f.autoremove.checked : !!p.autoremove,
      containers: f.containers ? f.containers.checked : !!p.containers,
    };
    await run(() => save(body), T('Politique enregistrée'));
    if (after) after();
  };
  if ($('#pol-reset', el)) $('#pol-reset', el).onclick = async () => { await run(reset, T('Héritage rétabli')); if (after) after(); };
}

// ---------------------------------------------------------------------------
// Groupes
// ---------------------------------------------------------------------------
async function pageGroups() {
  const groups = await loadGroups();
  main().innerHTML = T`
    <div class="page-head"><div><h1>Groupes</h1><div class="sub muted">Regroupez les hosts pour leur appliquer une politique commune</div></div>
      <div class="actions">${canAll('hosts') ? T('<button class="btn primary" id="add-group">Nouveau groupe</button>') : ''}</div></div>
    <div class="panel flush">${groups.length ? T`<table><thead><tr><th>Nom</th><th>Description</th><th class="num">Hosts</th>${can('policies', 'read') ? T('<th>Politique</th>') : ''}</tr></thead><tbody>
      ${groups.map((g) => `<tr class="clickable" data-href="#/groups/${g.id}"><td><b>${groupTag(g.name, g.color)}</b></td><td class="muted">${esc(g.description)}</td>
        <td class="num">${g.host_count}</td>${!can('policies', 'read') ? '' : `<td>${!canOn(g, 'policies', 'read') ? '' : g.policy_mode ? `<span class="pill accent">${MODE[g.policy_mode]}</span>` : T('<span class="muted">héritée (globale)</span>')}</td>`}</tr>`).join('')}
      </tbody></table>` : T('<div class="empty">Aucun groupe. Exemples : « Production », « Postes Windows », « Serveurs critiques »…</div>')}</div>`;
  bindRows();
  if ($('#add-group')) $('#add-group').onclick = () => groupModal();
}

function groupModal(g) {
  let color = g ? g.color : '', hsv = toHsv(hexOf(color) || '#1F63BD');
  // Groupes qui ont déjà cette couleur.
  const takenBy = (hex) => S.groups.filter((x) => x.id !== g?.id && hex && hexOf(x.color) === hex).map((x) => x.name).join(', ');
  const swatches = SWATCHES.map((x) => {
    const by = takenBy(x.hex), title = by ? T`${x.name}, déjà pris par ${esc(by)}` : x.name;
    return `<label class="${by ? 'taken' : ''}" title="${title}" style="background:${x.hex};color:${inkOn(x.hex)}"><input type="radio" name="g-color" value="${x.value}" aria-label="${title}"></label>`;
  }).join('');
  const m = modal(g ? T('Modifier le groupe') : T('Nouveau groupe'), T`
    <label>Nom<input id="g-name" value="${esc(g ? g.name : '')}"></label>
    <label>Description<input id="g-desc" value="${esc(g ? g.description : '')}"></label>
    <div class="field-title">Couleur</div>
    <div class="palette" role="radiogroup" aria-label="Couleur">${swatches}</div>
    <div class="palette-foot"><span id="g-said" class="small muted" aria-live="polite"></span><button type="button" class="link small" id="g-none">Aucune couleur</button></div>
    <div class="tune"><div><div class="field-title">Réglage fin</div>
        <div id="g-sv" tabindex="0" role="slider" aria-label="Nuance"><i></i></div>
        <input type="range" id="g-hue" min="0" max="359" aria-label="Teinte"></div>
      <div><div class="field-title">Aperçu</div><div class="preview">${[['light', T('Thème clair')], ['dark', T('Thème sombre')]].map(([k, l]) => `<div data-theme="${k}"><small>${l}</small><span></span></div>`).join('')}</div>
        <label class="code">Code, facultatif<input id="g-hex" class="mono" placeholder="#1F63BD" maxlength="7" spellcheck="false" autocomplete="off"></label></div></div>`,
  { foot: T('<button class="btn" data-close>Annuler</button><button class="btn primary" id="g-ok">Enregistrer</button>') });
  const code = $('#g-hex', m.root), sv = $('#g-sv', m.root), hue = $('#g-hue', m.root), radios = $$('[name=g-color]', m.root);
  const show = () => {
    const hex = hexOf(color), same = SWATCHES.find((x) => x.hex === hex), by = takenBy(hex);
    radios.forEach((x) => (x.checked = x.value === same?.value));
    if (document.activeElement !== code) code.value = hex;
    code.classList.remove('bad');
    $('#g-ok', m.root).disabled = false;
    const name = !color ? T('Aucune couleur choisie') : same ? same.name : hex;
    $('#g-said', m.root).textContent = by ? T`${name}, déjà pris par ${by}` : name;
    $('#g-none', m.root).classList.toggle('hidden', !color);
    hue.value = Math.round(hsv[0]) % 360;
    sv.style.setProperty('--hue', `hsl(${hsv[0]} 100% 50%)`);
    sv.firstChild.style.cssText = `left:${hsv[1] * 100}%;top:${(1 - hsv[2]) * 100}%;background:${fromHsv(hsv)}`;
    sv.setAttribute('aria-valuetext', hex || fromHsv(hsv));
    sv.setAttribute('aria-valuenow', Math.round(hsv[2] * 100));
    $$('.preview span', m.root).forEach((x) => (x.innerHTML = groupTag($('#g-name', m.root).value.trim() || T('Nom du groupe'), color)));
  };
  // Un gris ou un noir n'a pas de teinte : la barre garde la sienne.
  const pick = (c) => { color = c; const x = c && toHsv(hexOf(c)); if (x) hsv = x[1] ? x : [hsv[0], x[1], x[2]]; show(); };
  const tune = (h, s, v) => { const in01 = (x) => Math.max(0, Math.min(1, x)); hsv = [h, in01(s), in01(v)]; color = fromHsv(hsv); show(); };
  radios.forEach((x, i) => {
    x.onchange = () => pick(x.value);
    // Haut et bas changent de rang, pas de voisin.
    x.onkeydown = (e) => {
      const to = { ArrowUp: i - HUES.length, ArrowDown: i + HUES.length }[e.key];
      if (to === undefined) return;
      e.preventDefault();
      if (radios[to]) { radios[to].focus(); pick(radios[to].value); }
    };
  });
  $('#g-none', m.root).onclick = () => { pick(''); radios[0].focus(); };
  const drag = (e) => { const b = sv.getBoundingClientRect(); tune(hsv[0], (e.clientX - b.left) / b.width, 1 - (e.clientY - b.top) / b.height); };
  sv.onpointerdown = (e) => { sv.setPointerCapture(e.pointerId); drag(e); };
  sv.onpointermove = (e) => { if (sv.hasPointerCapture(e.pointerId)) drag(e); };
  sv.onkeydown = (e) => {
    const step = e.shiftKey ? 0.1 : 0.02, d = { ArrowLeft: [-step, 0], ArrowRight: [step, 0], ArrowUp: [0, step], ArrowDown: [0, -step] }[e.key];
    if (d) { e.preventDefault(); tune(hsv[0], hsv[1] + d[0], hsv[2] + d[1]); }
  };
  // Sur un gris, changer de teinte ne se verrait pas.
  hue.oninput = () => tune(+hue.value, hsv[1] || 0.7, hsv[2] || 0.7);
  code.oninput = () => {
    const v = code.value.trim().replace(/^#?/, '#');
    if (v === '#' || isHex(v)) return pick(v === '#' ? '' : v.toUpperCase());
    code.classList.add('bad');
    $('#g-ok', m.root).disabled = true;
  };
  code.onblur = show;
  $('#g-name', m.root).oninput = show;
  show();
  $('#g-ok', m.root).onclick = async () => {
    const body = { name: $('#g-name', m.root).value, description: $('#g-desc', m.root).value, color };
    if (g) await run(() => api('PUT', `/groups/${g.id}`, body), T('Groupe modifié'));
    else {
      const r = await run(() => api('POST', '/groups', body), T('Groupe créé'));
      location.hash = `#/groups/${r.id}`;
    }
    m.close(); route();
  };
}

async function pageGroup(id) {
  await loadGroups();
  const g = S.groups.find((x) => String(x.id) === id);
  if (!g) throw new Error(T('Groupe introuvable'));
  const hosts = await api('GET', `/hosts?group=${id}`);
  const sees = canOn(g, 'policies', 'read');
  const [own, global] = sees ? await Promise.all([api('GET', `/policies/group/${id}`), api('GET', '/policies/global/0')]) : [];
  main().innerHTML = T`
    <div class="page-head"><div><a class="back" href="#/groups">${ico('arrow-left', 's')}Groupes</a><h1>${groupTag(g.name, g.color)}</h1><div class="sub muted">${esc(g.description)}</div></div>
      <div class="actions">${canOn(g, 'patches') || canOn(g, 'containers') ? T('<button class="btn" data-gact="scan">Scanner tout</button>') : ''}${canOn(g, 'containers') && hosts.some((h) => h.os === 'debian') ? T('<span id="g-ct"><button class="btn" data-gact="containers">Mettre à jour les conteneurs</button></span>') : ''}${canOn(g, 'patches') ? T('<button class="btn primary" data-gact="upgrade">Patcher tout</button>') : ''}
        ${canOn(g, 'hosts') ? T('<button class="btn" id="g-edit">Modifier</button>') : ''}${canAll('hosts') ? T('<button class="btn danger" id="g-del">Supprimer</button>') : ''}</div></div>
    <div class="grid two">
      ${sees ? T`<div class="panel"><h2>Politique du groupe</h2>${own ? '' : T('<div class="alert">Le groupe hérite actuellement de la politique <b>globale</b>. Enregistrer crée une politique de groupe.</div>')}
        <div id="pol"></div></div>` : ''}
      <div class="stack"><div class="panel flush"><div class="panel-head"><h2>Membres (${hosts.length})</h2>${canOn(g, 'hosts') ? T`<button class="btn small" id="g-add">${ico('plus', 's')}Ajouter des hosts</button>` : ''}</div>${hosts.length ? `<table><tbody>${hosts.map((h) => `
        <tr class="clickable" data-href="#/hosts/${h.id}"><td>${hostLink(h.id, h.name)}</td><td class="muted">${osName(h)}</td><td>${statePill(h.state)}</td>
        <td class="num nowrap">${h.pending_updates ? T`${h.pending_updates} MAJ` : ''}</td></tr>`).join('')}</tbody></table>`
        : T('<div class="empty">Aucun membre.</div>')}</div>
      ${isAdmin() ? T('<section class="panel"><h2>Scripts et vérifications</h2><div id="hooks"></div></section>') : ''}</div>
    </div>`;
  bindRows();
  if (sees) policyEditor($('#pol'), own || global, {
    ro: !canOn(g, 'policies'),
    save: (p) => api('PUT', `/policies/group/${id}`, p),
    reset: own ? () => api('DELETE', `/policies/group/${id}`) : null,
    after: route,
  });
  if ($('#hooks')) hooksEditor($('#hooks'), 'group', id, null, route);
  if ($('#g-ct')) dockerOnly($('#g-ct'), hosts);
  if ($('#g-add')) $('#g-add').onclick = () => addMembersModal(g, route);
  if ($('#g-edit')) $('#g-edit').onclick = () => groupModal(g);
  if ($('#g-del')) $('#g-del').onclick = async () => {
    if (!(await confirmBox(T('Supprimer le groupe'), T`Supprimer <b>${esc(g.name)}</b> ? Les hosts ne sont pas supprimés (ils repassent sans groupe).`))) return;
    await run(() => api('DELETE', `/groups/${id}`), T('Groupe supprimé'));
    location.hash = '#/groups';
  };
  $$('[data-gact]').forEach((b) => (b.onclick = async () => {
    const action = b.dataset.gact;
    if (action === 'containers' && !(await confirmBox(T('Mettre à jour les conteneurs'), T`Mettre à jour les conteneurs de ${plural(hosts.length, 'host')} du groupe ?`, false))) return;
    if (action === 'upgrade' && !(await confirmBox(T('Patcher le groupe'), T`Appliquer les mises à jour sur ${plural(hosts.length, 'host')} du groupe ?`, false))) return;
    const r = await run(() => api('POST', '/hosts/bulk', { group_id: +id, action }));
    bulkToast(r);
  }));
}

// ---------------------------------------------------------------------------
// Planification
// ---------------------------------------------------------------------------
async function pagePolicies() {
  const [list, global] = await Promise.all([api('GET', '/policies'), api('GET', '/policies/global/0')]);
  const overrides = list.filter((x) => x.policy.scope !== 'global');
  main().innerHTML = T`
    <div class="page-head"><div><h1>Planification</h1><div class="sub muted">Ordre de priorité : <b>host</b> &gt; <b>groupe</b> &gt; <b>globale</b></div></div></div>
    <div class="grid two">
      <div class="panel"><h2>Politique globale (par défaut)</h2>${can('policies') && !canAll('policies') ? T('<div class="alert">Elle s\'applique à tout le parc : la modifier demande des droits sur tous les hosts.</div>') : ''}<div id="pol"></div></div>
      <div class="panel flush"><h2>Politiques spécifiques</h2>${overrides.length ? T`<table><thead><tr><th>Cible</th><th>Règle</th><th>Prochaine exécution</th></tr></thead><tbody>
        ${overrides.map((o) => `<tr class="clickable" data-href="${o.policy.scope === 'group' ? '#/groups/' : '#/hosts/'}${esc(o.policy.scope_id)}">
          <td><span class="pill ${o.policy.scope === 'group' ? 'accent' : ''}">${o.policy.scope === 'group' ? T('Groupe') : T('Host')}</span> <b>${groupTag(o.label || '?', o.color)}</b></td>
          <td class="small">${esc(policySummary(o.policy))}</td><td class="small">${o.next_run ? fmtDate(o.next_run) : '—'}</td></tr>`).join('')}
        </tbody></table>` : T('<div class="empty">Aucune politique spécifique : tous les hosts suivent la politique globale.</div>')}</div>
    </div>`;
  bindRows();
  policyEditor($('#pol'), global, { save: (p) => api('PUT', '/policies/global/0', p), after: route, ro: !canAll('policies') });
}

// ---------------------------------------------------------------------------
// Logiciels
// ---------------------------------------------------------------------------
async function pageSoftware() {
  const params = new URLSearchParams(location.hash.split('?')[1] || '');
  main().innerHTML = T`
    <div class="page-head"><div><h1>Logiciels</h1><div class="sub muted">Versions installées sur tout le parc ; cliquez pour voir où</div></div></div>
    <div class="toolbar"><input type="search" id="s-q" placeholder="Filtrer par nom, openssl par exemple" aria-label="Filtrer" value="${esc(params.get('q') || '')}"></div>
    <div class="panel flush"><div class="table-wrap" id="s-list"></div></div>`;
  const load = async () => {
    const [rows, releases] = await Promise.all([api('GET', '/software?q=' + encodeURIComponent($('#s-q').value)), api('GET', '/releases')]);
    const news = (p) => releases.filter((r) => r.installed.some((i) => i.package === p.name && i.source === p.source))
      .map((r) => `<div class="small muted">${ghLink(r, T`${esc(r.version)} publiée sur GitHub`)}, ${notOffered(p)}</div>`).join('');
    $('#s-list').innerHTML = rows.length ? T`<table><thead><tr><th>Nom</th><th>Source</th><th class="num">Hosts</th><th>Versions</th></tr></thead><tbody>
      ${rows.map((r, i) => `<tr class="clickable" data-i="${i}"><td><b>${esc(r.name)}</b>${news(r)}</td><td>${SOURCE[r.source] || esc(r.source)}</td><td class="num">${r.hosts}</td>
      <td class="mono small">${esc((r.versions || '').split(',').slice(0, 4).join(', '))}${(r.versions || '').split(',').length > 4 ? '…' : ''}</td></tr>`).join('')}</tbody></table>`
      : T('<div class="empty">Aucun résultat</div>');
    $$('#s-list a').forEach((a) => (a.onclick = (e) => e.stopPropagation()));
    $$('#s-list tr[data-i]').forEach((tr) => (tr.onclick = async () => {
      const r = rows[+tr.dataset.i];
      const hs = await api('GET', `/software?name=${encodeURIComponent(r.name)}&source=${r.source}`);
      modal(r.name, T`<table><thead><tr><th>Host</th><th>OS</th><th>Version</th></tr></thead><tbody>${hs.map((h) => `
        <tr><td><a href="#/hosts/${esc(h.host_id)}" data-close>${esc(h.host_name)}</a></td><td>${osFamily(h.os)}</td><td class="mono">${esc(h.version)}</td></tr>`).join('')}</tbody></table>`, { wide: true });
    }));
  };
  let deb;
  $('#s-q').oninput = () => { clearTimeout(deb); deb = setTimeout(load, 300); };
  await load();
}

// ---------------------------------------------------------------------------
// Jobs
// ---------------------------------------------------------------------------
function jobRow(j, withHost, inBatch = false) {
  return `<tr class="clickable ${inBatch ? 'sub' : ''}" data-job="${j.id}"><td><a class="${withHost ? 'muted' : 'lk'}" href="#/jobs/${j.id}">${j.id}</a></td>${withHost ? `<td><a class="lk" href="#/jobs/${j.id}">${esc(j.host_name)}</a></td>` : ''}
      <td>${KIND[j.kind]}</td><td class="muted">${jobOrigin(j)}</td>
      <td>${jobPill(j.status, j.progress)}${j.error ? `<div class="small muted clip" title="${esc(j.error)}">${esc(j.error)}</div>` : ''}</td>
      <td class="num">${j.progress ? j.progress[0] : j.applied_count || ''}${j.failed_count ? ` ${pill('err', '', j.failed_count, T('en échec'))}` : ''}</td>
      <td class="nowrap" title="${fmtDate(j.finished_at || j.created_at)}">${ago(j.finished_at || j.started_at || j.created_at)}</td><td class="muted nowrap">${j.finished_at && j.started_at ? duration(j.started_at, j.finished_at) : ''}</td></tr>`;
}
const jobOrigin = (j) => `${TRIGGER[j.trigger] || j.trigger}${j.requested_by && j.requested_by !== 'system' ? `, ${esc(j.requested_by)}` : ''}`;
// Une action sur plusieurs hosts : une ligne, à déplier host par host.
const BATCH = {
  scan: (n) => T`Scan de ${plural(n, 'host')}`, upgrade: (n) => T`Patch de ${plural(n, 'host')}`, reboot: (n) => T`Redémarrage de ${plural(n, 'host')}`,
  containers: (n) => T`Conteneurs de ${plural(n, 'host')}`, repair: (n) => T`Réparation de ${plural(n, 'host')}`,
  agent: (n) => T`Mise à jour de l'agent de ${plural(n, 'host')}`,
};
function batchRow(list, open) {
  const n = (...s) => list.filter((j) => s.includes(j.status)).length;
  const done = n('success'), live = n('running'), wait = n('queued', 'sent'), bad = n('failed'), off = n('cancelled');
  const all = (k) => list.map((j) => j[k]).filter(Boolean).sort(), sum = (k) => list.reduce((a, j) => a + (j[k] || 0), 0);
  const ended = !live && !wait, first = all('started_at')[0], last = all('finished_at').pop();
  const state = [done && pill('ok', 'circle-check', many(done) ? T`${done} terminés` : T`${done} terminé`), live && T`<span class="live">${live} en cours</span>`, wait && pill('', 'clock', T`${wait} en file`),
    bad && pill('err', 'circle-x', T`${bad} en échec`), off && pill('', 'ban', many(off) ? T`${off} annulés` : T`${off} annulé`)].filter(Boolean).join(' ');
  return T`<tr class="clickable batch" data-batch="${list[0].batch}"><td><button class="icon-btn small" aria-expanded="${open}" aria-label="Voir le détail par host">${ico(open ? 'chevron-down' : 'chevron-right', 's')}</button></td>
      <td colspan="2"><b>${BATCH[list[0].kind](list.length)}</b></td><td class="muted">${jobOrigin(list[0])}</td><td><span class="pills" style="margin:0">${state}</span></td>
      <td class="num">${sum('applied_count') || ''}${sum('failed_count') ? ` ${pill('err', '', sum('failed_count'), T('en échec'))}` : ''}</td>
      <td class="nowrap">${ago(ended ? last : list[list.length - 1].created_at)}</td><td class="muted nowrap">${ended && first && last ? duration(first, last) : ''}</td></tr>`;
}
// open : lots dépliés, ou null pour une liste simple.
function jobsTable(jobs, withHost = true, open = null) {
  if (!jobs.length) return T('<div class="panel empty">Aucune tâche</div>');
  const lots = new Map();
  if (open) jobs.forEach((j) => { if (j.batch) lots.set(j.batch, [...(lots.get(j.batch) || []), j]); });
  const shown = new Set();
  const rows = jobs.map((j) => {
    const lot = lots.get(j.batch);
    if (!lot || lot.length < 2) return jobRow(j, withHost);
    if (shown.has(j.batch)) return '';
    shown.add(j.batch);
    const opened = open.has(j.batch);
    return batchRow(lot, opened) + (opened ? lot.map((x) => jobRow(x, withHost, true)).join('') : '');
  });
  return T`<div class="panel flush"><div class="table-wrap"><table><thead><tr><th>#</th>${withHost ? T('<th>Host</th>') : ''}<th>Opération</th><th>Déclenché</th>
    <th>Résultat</th><th class="num">MAJ</th><th>Quand</th><th>Durée</th></tr></thead><tbody>${rows.join('')}</tbody></table></div></div>`;
}
function bindJobRows(root) {
  $$('tr[data-job]', root).forEach((tr) => (tr.onclick = (e) => { if (!e.target.closest('a')) location.hash = `#/jobs/${tr.dataset.job}`; }));
}
function duration(a, b) {
  const s = Math.max(0, Math.round((new Date(b) - new Date(a)) / 1000));
  if (s < 60) return `${s} s`;
  if (s < 3600) return T`${Math.floor(s / 60)} min${s % 60 ? ` ${s % 60} s` : ''}`;
  return `${Math.floor(s / 3600)} h ${String(Math.round((s % 3600) / 60)).padStart(2, '0')}`;
}

async function pageJobs() {
  const params = new URLSearchParams(location.hash.split('?')[1] || '');
  main().innerHTML = T`
    <div class="page-head"><div><h1>Tâches</h1><div class="sub muted">Patchs, conteneurs, scans, redémarrages et réparations. En cours d'abord, puis du plus récent au plus ancien</div></div>
      <div class="actions">${refreshButton()}</div></div>
    <div class="toolbar">
      <select id="j-kind" aria-label="Opération"><option value="">Toutes les opérations</option><option value="upgrade">Patchs</option><option value="scan">Scans</option><option value="reboot">Redémarrages</option><option value="repair">Réparations</option><option value="containers">Conteneurs</option><option value="check">Vérifications</option><option value="disk_tools">Installations de smartmontools</option></select>
      <select id="j-status" aria-label="Résultat"><option value="">Tous les résultats</option>${Object.entries(JOB_STATUS).map(([k, [, , l]]) => `<option value="${k}">${l}</option>`).join('')}</select>
    </div><div id="j-list"></div>`;
  if (params.get('kind')) $('#j-kind').value = params.get('kind');
  const open = new Set(params.get('batch') ? [+params.get('batch')] : []);
  let jobs = [];
  const draw = () => {
    // Avec un filtre sur le résultat, un lot n'aurait plus de total juste : liste simple.
    const html = jobsTable(jobs, true, $('#j-status').value ? null : open);
    const top = $('#j-list .table-wrap')?.scrollTop || 0;
    $('#j-list').innerHTML = html;
    if (top) $('#j-list .table-wrap').scrollTop = top;
    bindJobRows($('#j-list'));
    $$('tr[data-batch]').forEach((tr) => (tr.onclick = () => { const b = +tr.dataset.batch; if (!open.delete(b)) open.add(b); draw(); }));
  };
  const load = async () => {
    const q = new URLSearchParams({ status: $('#j-status').value, kind: $('#j-kind').value, limit: 300 });
    jobs = await api('GET', '/jobs?' + q);
    if (!$('#j-list')) return;
    draw();
    refreshed();
  };
  $('#j-status').onchange = load;
  $('#j-kind').onchange = load;
  bindRefresh(load);
  await load();
  autoRefresh(load, 10000);
}

// Étapes d'un patch : celles relevées par l'agent, puis celles à venir.
const STEP_LABEL = { refresh: T('Recherche'), download: T('Téléchargement'), install: T('Installation'), cleanup: T('Nettoyage') };
// Conteneurs : les étapes reviennent pour chaque service, leurs durées sont additionnées.
function containerSteps(j, live, now) {
  const steps = (live ? live.steps : j.steps) || [];
  const running = j.status === 'running';
  if (!steps.length || (running && !live)) return '';
  const label = { refresh: T('Recherche'), download: T('Téléchargement'), install: T('Remplacement'), cleanup: T('Nettoyage') };
  const spent = {};
  steps.forEach((s, i) => { spent[s.step] = (spent[s.step] || 0) + Math.max(0, new Date(steps[i + 1]?.at || j.finished_at || now) - new Date(s.at)); });
  const current = running && steps[steps.length - 1].step;
  // Une étape trop brève pour être relevée n'est pas annoncée après coup.
  const all = Object.keys(label), last = Math.max(...Object.keys(spent).map((k) => all.indexOf(k)));
  const keys = all.filter((k, i) => k in spent || (running && i > last && (k !== 'cleanup' || j.params?.cleanup)));
  return `<div class="steps">${keys.map((k) => {
    const cls = k === current ? 'now' : !(k in spent) ? '' : k === 'install' && j.failed_count ? 'bad' : 'ok';
    let text = k in spent ? duration(0, spent[k]) : T('à venir');
    if (k === 'install' && running && live.total) text = T`${live.done} sur ${plural(live.total, 'service')}${k in spent ? `, ${text}` : ''}`;
    if (k === 'install' && !running && (j.applied || []).length) text = `${plural(j.applied.length, 'conteneur')}, ${text}`;
    return `<div class="${cls}"><b>${label[k]}</b><small>${text}</small></div>`;
  }).join('')}</div>`;
}
function stepsBar(j, live, now, log) {
  if (j.kind === 'containers') return containerSteps(j, live, now);
  const steps = (live ? live.steps : j.steps) || [];
  if (j.kind !== 'upgrade' || (!steps.length && j.status !== 'running') || (j.status === 'running' && !live)) return '';
  const p = j.params || {};
  const cell = (cls, title, text) => `<div class="${cls}"><b>${title}</b><small>${text}</small></div>`;
  const cells = [];
  steps.forEach((s, i) => {
    const lastOne = i === steps.length - 1;
    const end = lastOne ? j.finished_at : steps[i + 1].at;
    const current = lastOne && j.status === 'running';
    const cls = current ? 'now' : lastOne && j.status === 'failed' ? 'bad' : 'ok';
    let text = duration(s.at, end || now);
    const got = s.step === 'download' && log.match(/^Fetched (\S+) ([kMG]?)B in /m);
    if (got && !current) text = `${(+got[1]).toLocaleString(I18N.locale)} ${got[2]}${T('o')}, ${text}`;
    if (s.step === 'install' && current && live.total) text = T`${live.done} sur ${live.total}, ${text}`;
    if (s.step === 'install' && !current && (j.applied || []).length) text = `${plural(j.applied.length, 'mise à jour', 'mises à jour')}, ${text}`;
    cells.push(cell(cls, STEP_LABEL[s.step] || esc(s.step), text));
  });
  if (j.status === 'running') {
    // Une étape trop brève pour être relevée n'est pas annoncée après coup.
    const all = ['refresh', 'download', 'install', ...(p.autoremove && j.host_os === 'debian' ? ['cleanup'] : [])];
    const last = Math.max(-1, ...steps.map((x) => all.indexOf(x.step)));
    all.slice(last + 1).forEach((x) => cells.push(cell('', STEP_LABEL[x], T('à venir'))));
    if (p.reboot && p.reboot !== 'never') cells.push(cell('', T('Redémarrage'), p.reboot === 'always' ? T('à venir') : T('si nécessaire')));
  }
  const r = j.reboot;
  if (r) {
    if (r.state === 'done') cells.push(cell(r.new_failed_units.length ? 'late' : 'ok', T('Redémarrage'), T`revenue en ${r.minutes} min, ${r.failed_units.length ? T`${plural(r.failed_units.length, 'service')} en échec` : T('services en ordre')}`));
    else cells.push(cell(r.state === 'late' ? 'bad' : 'now', T('Redémarrage'), r.state === 'late' ? T('pas confirmé dans le délai') : T('retour de la machine attendu')));
  }
  return `<div class="steps">${cells.join('')}</div>`;
}

// Journal affiché ligne par ligne ; seule la fin change pendant un patch.
function logLine(l) {
  const cls = l.startsWith('$ ') ? 'k' : /^ERREUR|^E: |^dpkg: error/.test(l) ? 'e' : /^AVERTISSEMENT|^W: /.test(l) ? 'w' : /^Résultat|mise\(s\) à jour éligible/.test(l) ? 'o' : '';
  return cls ? `<span class="${cls}">${esc(l)}</span>` : esc(l);
}
function logView(pre) {
  let rest = '';
  pre.innerHTML = '<span></span><span></span>';
  const [done, tail] = pre.children;
  return {
    reset() { rest = ''; done.textContent = ''; tail.textContent = ''; },
    add(text) {
      const follow = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 40;
      const all = rest + text;
      const cut = all.lastIndexOf('\n') + 1;
      if (cut) done.insertAdjacentHTML('beforeend', all.slice(0, cut - 1).split('\n').map(logLine).join('\n') + '\n');
      rest = all.slice(cut);
      tail.textContent = rest;
      if (follow) pre.scrollTop = pre.scrollHeight;
    },
    text: () => done.textContent + rest,
  };
}

async function pageJob(id) {
  const hash = S.route;
  const j = await api('GET', `/jobs/${id}`);
  const p = j.params || {};
  const active = ['queued', 'sent', 'running'].includes(j.status);
  const op = canOn(j, j.kind === 'containers' ? 'containers' : 'patches');
  const by = j.trigger === 'manual' ? T`Lancé par ${esc(j.requested_by)}` : { instant: T('Déclenché à la détection d\'une mise à jour'), schedule: T('Lancé par la planification'), system: T('Lancé par Homeostat') }[j.trigger] || '';
  const facts = [];
  if (j.kind === 'upgrade') {
    facts.push([T('Portée'), p.scope === 'security' ? T('Sécurité uniquement') : T('Toutes les mises à jour')], [T('Redémarrage'), REBOOT[p.reboot] || '—']);
    if (p.only && p.only.length) facts.push([T('Sélection'), `<span class="mono">${esc(p.only.join(', '))}</span>`]);
    if (p.blocked && p.blocked.length) facts.push([T('Jamais installés'), esc(p.blocked.map((b) => BLOCK_LABEL[b] || b).join(', '))]);
    if (p.exclusions && p.exclusions.length) facts.push([T('Exclusions'), `<span class="mono">${esc(p.exclusions.join(', '))}</span>`]);
  }
  if (j.kind === 'containers') {
    if (p.only && p.only.length) facts.push([T('Conteneurs'), `<span class="mono">${esc(p.only.join(', '))}</span>`]);
    facts.push([T('Ancienne image'), p.cleanup ? T('supprimée après réussite') : T('gardée sur la machine')]);
  }
  if (j.kind === 'check') facts.push([T('Vérifié'), (p.checks || []).map((c) => `${CHECK[c.type][0]} : <span class="mono">${esc(c.name ?? c.port ?? c.url)}</span>`).join('<br>')]);
  if (j.kind === 'agent' && p.version) facts.push([T('Nouvelle version'), esc(p.version)]);
  if (j.after) facts.push([T('Attend'), T`<a href="#/jobs/${j.after.id}">l'essai sur ${esc(j.after.host)}</a>`]);
  if (j.kind === 'repair') facts.push([T('Mode'), p.apply ? T('Application') : T('Aperçu, aucune modification')]);
  if (j.not_after) facts.push([T('Fenêtre jusqu\'à'), fmtDate(j.not_after)]);
  if (j.started_at) facts.push([T('Démarré'), fmtDate(j.started_at)]);
  if (j.finished_at) facts.push([T('Terminé'), `${fmtDate(j.finished_at)}${j.started_at ? T`, en ${duration(j.started_at, j.finished_at)}` : ''}`]);
  const list = (title, items, cls = '') => (items && items.length ? `<section class="panel"><h2>${title} (${items.length})</h2><ul class="list-plain mono scroll ${cls}">${items.map((a) => `<li>${esc(a)}</li>`).join('')}</ul></section>` : '');
  main().innerHTML = T`
    <div class="page-head"><div><a class="back" href="#/hosts/${esc(j.host_id)}">${ico('arrow-left', 's')}${esc(j.host_name)}</a>
      <h1>${j.kind === 'containers' ? T('Mise à jour de conteneurs') : KIND[j.kind]} #${j.id} sur ${esc(j.host_name)}</h1><div class="sub muted">${by} ${ago(j.created_at)}</div>
      <div class="pills">${active && j.status !== 'running' ? pill('', 'clock', j.portainer ? T('En attente de la fin des autres opérations') : j.after ? T('En attente du premier host') : T('En attente de l\'agent')) : active ? '' : jobPill(j.status)}</div></div>
      <div class="actions">${op && ['queued', 'sent'].includes(j.status) ? T('<button class="btn danger" id="cancel">Annuler</button>') : ''}
        ${op && j.status === 'running' && !j.portainer ? T('<button class="btn danger" id="abandon">Abandonner</button>') : ''}
        ${op && j.kind === 'repair' && !p.apply && j.status === 'success' ? T('<button class="btn primary" id="repair-apply">Appliquer cette réparation</button>') : ''}</div></div>
    ${j.error ? `<section class="panel flush">${todo(j.status === 'failed', `<b class="strong">${j.status === 'failed' ? T('Échec') : T('Annulé')}</b>`, esc(j.error))}</section>` : ''}
    <div id="steps"></div>
    <div class="grid wide"><section class="panel flush"><div class="panel-head"><h2>Journal</h2><div class="actions"><span class="live hidden" id="live">En direct</span><button class="btn small" id="copy-log">${ico('copy', 's')}Copier</button></div></div>
        <pre class="log ${active ? 'running' : ''}" id="log" tabindex="0"></pre></section>
      <div class="stack"><section class="panel"><h2>Détails</h2><dl class="dl" style="grid-template-columns:110px minmax(0,1fr)">${facts.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join('')}</dl></section>
        ${list(j.kind === 'containers' ? T('Conteneurs mis à jour') : j.kind === 'check' ? T('Services qui répondent') : j.kind === 'disk_tools' ? T('Paquets installés') : T('Mises à jour appliquées'), j.applied)}${list(j.kind === 'repair' && !p.apply ? T('Paquets à supprimer') : T('Paquets supprimés'), j.removed)}</div></div>`;
  const log = logView($('#log'));
  let shown = j.output || '';
  const wait = $('#log').lastElementChild;
  const drawSteps = (live, now) => { const h = stepsBar(j, live, now, shown); if ($('#steps').innerHTML !== h) $('#steps').innerHTML = h; };
  if (active) {
    let rev = 0, from = 0, got = false;
    const [maj, min] = (j.agent_version || '0.0').split('.').map(Number);
    const tick = async () => {
      if (S.route !== hash || !$('#log')) return;
      let r = null;
      try { if (!document.hidden) r = await api('GET', `/jobs/${id}/live?rev=${rev}&from=${from}`); } catch { if (!S.user) return; }
      if (S.route !== hash || !$('#log')) return;
      if (r) {
        // Changement d'état (démarré, terminé) : la page est redessinée.
        if (r.status !== j.status) { refreshCounts(); return $('#modal-root').innerHTML ? setTimeout(tick, 1500) : pageJob(id); }
        if (r.live) {
          const l = r.live.log;
          if (!got || l.reset) { log.reset(); shown = ''; got = true; }
          if (l.text) { log.add(l.text); shown += l.text; }
          rev = l.rev; from = l.next;
          $('#live').classList.remove('hidden');
        }
        drawSteps(r.live, r.now);
      }
      setTimeout(tick, 1500);
    };
    wait.textContent = j.after ? T`L'agent de ce host sera mis à jour si l'essai sur ${j.after.host} réussit.` : j.status !== 'running' ? T('L\'agent prendra ce travail à son prochain contact.')
      : maj > 0 || min >= 2 || j.kind === 'scan' ? T('En attente des premières lignes…')
        : T`L'agent ${j.agent_version || ''} n'envoie pas de journal en direct : le résultat complet arrivera à la fin. Mettez l'agent à jour pour suivre les patchs en temps réel.`;
    tick();
  } else {
    log.add(shown || T('(journal vide)'));
    drawSteps(null, j.finished_at);
    $('#log').scrollTop = 0;
    // Retour d'un redémarrage : ajouté au journal quand la machine revient.
    if (j.reboot && j.reboot.state === 'pending') setTimeout(() => { if (S.route === hash && !$('#modal-root').innerHTML) pageJob(id); }, 15000);
  }
  $('#copy-log').onclick = () => copyText(log.text());
  if ($('#cancel')) $('#cancel').onclick = async () => { await run(() => api('POST', `/jobs/${id}/cancel`), T('Opération annulée')); pageJob(id); };
  if ($('#abandon')) $('#abandon').onclick = async () => {
    if (!(await confirmBox(T('Abandonner'), T('L\'opération passera en échec et un nouveau patch sera possible. <b>L\'agent peut encore être en train de patcher</b> : vérifiez l\'état de la machine (inventaire, « Réparer »).')))) return;
    await run(() => api('POST', `/jobs/${id}/cancel`), T('Opération abandonnée')); pageJob(id);
  };
  if ($('#repair-apply')) $('#repair-apply').onclick = async () => {
    const rm = j.removed || [];
    if (!(await confirmBox(T('Appliquer la réparation'), T`Exécuter <span class="mono">dpkg --configure -a</span> puis <span class="mono">apt-get -f install</span> sur <b>${esc(j.host_name)}</b> ?`
      + (rm.length ? `<br><br><b style="color:var(--crit-t)">${rm.length > 1 ? T`${rm.length} paquets seront supprimés` : T('1 paquet sera supprimé')}</b> : <span class="mono">${esc(rm.join(', '))}</span>` : T('<br><br>Aucun paquet ne sera supprimé.'))
      + T('<br>Si la réparation réelle devait supprimer d\'autres paquets, l\'agent refusera.')))) return;
    const r = await run(() => api('POST', `/hosts/${j.host_id}/actions`, { action: 'repair', apply: true, from_job: j.id }), T('Réparation lancée'));
    if (r && r.job_id) location.hash = `#/jobs/${r.job_id}`;
  };
}

// ---------------------------------------------------------------------------
// Alertes
// ---------------------------------------------------------------------------
async function pageAlerts() {
  let resolved = false;
  main().innerHTML = T`<div class="page-head"><div><h1>Alertes</h1><div class="sub muted" id="al-sub"></div></div></div>
    <div class="tabs"><button data-r="0" class="active">Ouvertes <span id="al-open"></span></button><button data-r="1">Résolues <span id="al-done"></span></button></div><div id="al-list"></div>`;
  const load = async () => {
    const want = resolved;
    const d = await api('GET', `/alerts?resolved=${want}`);
    if (want !== resolved || !$('#al-list')) return;
    const crit = d.alerts.filter((a) => a.severity === 'critical').length;
    if (!resolved) $('#al-sub').textContent = d.open ? [crit && `${plural(crit, 'critique')}`, d.alerts.length - crit && T`${d.alerts.length - crit} à surveiller`].filter(Boolean).join(', ') : T('Rien à traiter');
    $('#al-open').textContent = d.open;
    $('#al-done').textContent = d.resolved;
    const sev = (a) => (a.resolved_at ? pill('', 'circle-check', T('Résolue')) : a.severity === 'critical' ? pill('err', 'circle-x', T('Critique')) : pill('warn', 'triangle-alert', T('Attention')));
    const text = (a) => `${esc(a.message)}${a.resolved_at ? T` <span class="muted">pendant ${duration(a.opened_at, a.resolved_at)}</span>` : ''}${a.job_id ? T` <a class="nowrap" href="#/jobs/${a.job_id}">voir le journal</a>` : ''}`;
    $('#al-list').innerHTML = d.alerts.length ? T`<div class="panel flush"><div class="table-wrap"><table><thead><tr><th>Gravité</th><th>Host</th><th>Alerte</th><th>${resolved ? T('Résolue') : T('Depuis')}</th><th></th></tr></thead><tbody>
      ${d.alerts.map((a) => `<tr><td>${sev(a)}</td><td>${hostLink(a.host_id, a.host_name)}</td><td style="overflow-wrap:anywhere">${text(a)}</td><td class="muted nowrap" title="${fmtDate(a.resolved_at || a.opened_at)}">${ago(a.resolved_at || a.opened_at)}</td>
        <td class="num nowrap">${a.resolved_at ? `<span class="muted">${a.resolved_by ? T`par ${esc(a.resolved_by)}` : T('d\'elle-même')}</span>` : a.writable ? T`<button class="btn small" data-resolve="${a.id}">Marquer résolue</button>` : ''}</td></tr>`).join('')}</tbody></table></div></div>`
      : `<div class="panel empty">${resolved ? T('Aucune alerte résolue pour le moment') : T('Aucune alerte ouverte. Une alerte s\'ouvre quand un host ne répond plus, qu\'un patch échoue, qu\'un disque se remplit, qu\'un service tombe ou que Docker manque, et se ferme quand le problème disparaît.')}</div>`;
    $$('[data-resolve]').forEach((b) => (b.onclick = async () => { b.disabled = true; try { await run(() => api('POST', `/alerts/${b.dataset.resolve}/resolve`), T('Alerte résolue')); } finally { load(); refreshCounts(); } }));
  };
  $$('.tabs button').forEach((b) => (b.onclick = () => { resolved = b.dataset.r === '1'; $$('.tabs button').forEach((x) => x.classList.toggle('active', x === b)); load(); }));
  await load();
  autoRefresh(load, 15000);
}

// ---------------------------------------------------------------------------
// Journaux
// ---------------------------------------------------------------------------
async function pageLogs() {
  let tab = 'audit';
  main().innerHTML = T`
    <div class="page-head"><div><h1>Journaux</h1><div class="sub muted">Audit des actions et journal technique du serveur</div></div></div>
    <div class="tabs"><button data-t="audit" class="active">Audit</button>${isAdmin() ? T('<button data-t="server">Journal serveur</button>') : ''}</div><div id="l-body"></div>`;
  const load = async () => {
    const el = $('#l-body');
    if (tab === 'audit') {
      if (!$('#a-q')) el.innerHTML = T('<div class="toolbar"><input type="search" id="a-q" placeholder="Filtrer par utilisateur, action ou host" aria-label="Filtrer"></div><div id="a-list"></div>');
      const rows = await api('GET', '/audit?limit=500&q=' + encodeURIComponent($('#a-q').value));
      $('#a-list').innerHTML = T`<div class="panel flush"><div class="table-wrap"><table><thead><tr><th>Date</th><th>Acteur</th><th>Action</th><th>Cible</th><th>Détails</th></tr></thead><tbody>
        ${rows.map((r) => `<tr><td class="small">${fmtDate(r.ts)}</td><td><b>${esc(r.actor)}</b></td><td class="mono small">${esc(r.action)}</td><td>${esc(r.target)}</td><td class="small muted">${esc(r.details)}</td></tr>`).join('')}
        </tbody></table></div></div>`;
      let deb;
      $('#a-q').oninput = () => { clearTimeout(deb); deb = setTimeout(load, 300); };
    } else {
      const lines = await api('GET', '/logs?limit=800');
      el.innerHTML = T`<p class="small muted">Fichier : ${esc(S.settings?.paths?.log_dir || '')} (rotation quotidienne)</p><pre class="log" id="srvlog">${esc(lines.join('\n') || T('(journal vide)'))}</pre>`;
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
const ROLES = {
  admin: [T('Administrateur'), T('Tous les droits, dont les comptes, les groupes d\'utilisateurs, les sauvegardes et le journal du serveur.')],
  operator: [T('Opérateur'), T('Lecture et modification de tout le parc, lecture de l\'audit.')],
  viewer: [T('Lecture seule'), T('Lecture de tout le parc.')],
  custom: [T('Selon ses groupes'), T('Aucun droit de base : seulement ceux de ses groupes d\'utilisateurs.')],
};
// Rubriques : [clé, libellé, ce que donne la modification, limitée aux hosts choisis]
const AREAS = [
  ['hosts', T('Hosts, groupes, logiciels'), T('ajouter, enrôler, classer, supprimer'), true],
  ['patches', T('Tâches'), T('scanner, patcher, réparer, redémarrer'), true],
  ['containers', T('Conteneurs'), T('activer Docker, mettre à jour'), true],
  ['policies', T('Planification et bannissements'), T('décider quoi et quand patcher'), true],
  ['alerts', T('Alertes'), T('marquer résolues'), true],
  ['audit', T('Audit'), T('lecture seulement'), false],
  ['settings', T('Paramètres'), T('notifications, adresses des agents, état des intégrations'), false],
  ['users', T('Comptes'), T('gérer les comptes qui n\'ont pas plus de droits'), false],
];
const LEVELS = [['none', T('Aucun')], ['read', T('Lecture')], ['write', T('Lecture et modification')]];
const roleSelect = (id, role) => T`<label>Rôle<select id="${id}">${Object.entries(ROLES).filter(([k]) => k !== 'admin' || isAdmin() || role === 'admin').map(([k, [l]]) => `<option value="${k}" ${k === role ? 'selected' : ''}>${l}</option>`).join('')}</select><span class="muted small" style="font-weight:400" data-role-help></span></label>`;
const pickList = (name, items, on, none) => (items.length ? `<div class="picks">${items.map(([id, l]) => `<label class="inline"><input type="checkbox" name="${name}" value="${id}" ${on.includes(id) ? 'checked' : ''}>${esc(l)}</label>`).join('')}</div>` : `<p class="small muted">${none}</p>`);
const picked = (root, name) => $$(`[name=${name}]:checked`, root).map((x) => +x.value);

function groupRights(g) {
  const word = { read: T('lecture'), write: T('modification') };
  return AREAS.filter(([k]) => g.rights[k]).map(([k, l]) => `${l} : ${word[g.rights[k]]}`).join(', ');
}

async function pageUsers() {
  const [users, { groups, host_groups: hostGroups }] = await Promise.all([api('GET', '/users'), api('GET', '/user-groups')]);
  const tab = sessionStorage.getItem('usersTab') === 'groups' ? 'groups' : 'users';
  const name = Object.fromEntries(groups.map((g) => [g.id, g.name]));
  const hostGroup = Object.fromEntries(hostGroups.map((g) => [g.id, groupTag(g.name, g.color)]));
  const accounts = T`<div class="panel flush"><div class="table-wrap"><table><thead><tr><th>Identifiant</th><th>Rôle</th><th>Groupes</th><th>Double authentification</th><th>Dernière connexion</th><th></th></tr></thead><tbody>
    ${users.map((u) => `<tr class="${u.disabled ? 'banned' : ''}"><td><b>${esc(u.username)}</b> ${u.source === 'local' ? '' : `<span class="pill small">${esc(u.source.toUpperCase())}</span>`}${u.disabled ? T(' <span class="pill err small">désactivé</span>') : ''}<div class="small muted">${esc(u.display_name)}</div></td>
      <td>${ROLES[u.role][0]}</td><td class="muted">${u.groups.map((g) => esc(name[g] || '')).join(', ')}</td>
      <td>${u.mfa ? pill('ok', 'circle-check', T('Active')) : u.source === 'oidc' ? T('<span class="muted">chez le fournisseur SSO</span>') : T('<span class="muted">non</span>')}</td>
      <td class="small">${fmtDate(u.last_login)}</td><td class="num">${u.manageable ? T`<button class="btn small" data-edit="${u.id}">Modifier</button>` : ''}</td></tr>`).join('')}
    </tbody></table></div></div>
    <p class="small muted">Les comptes LDAP et SSO sont créés à leur première connexion ; leur rôle est recalculé depuis l'annuaire à chaque connexion, leurs groupes Homeostat sont gardés.</p>`;
  const groupList = T`<div class="panel flush">${groups.length ? T`<div class="table-wrap"><table><thead><tr><th>Groupe</th><th>Droits</th><th>Hosts</th><th class="num">Membres</th><th></th></tr></thead><tbody>
    ${groups.map((g) => `<tr><td><b>${esc(g.name)}</b><div class="small muted">${esc(g.description)}</div></td><td class="small">${esc(groupRights(g))}</td>
      <td class="small">${g.all_hosts ? T('Tout le parc') : g.host_groups.map((x) => hostGroup[x] || '').join(', ') || T('<span class="muted">aucun</span>')}</td><td class="num">${g.members.length}</td>
      <td class="num">${isAdmin() ? T`<button class="btn small" data-group="${g.id}">Modifier</button>` : ''}</td></tr>`).join('')}</tbody></table></div>`
    : T`<div class="empty">Aucun groupe d'utilisateurs. Un groupe donne à ses membres la lecture ou la modification de certaines rubriques, sur tout le parc ou sur les groupes de hosts de votre choix.</div>`}</div>
    <p class="small muted">Les droits s'additionnent : rôle du compte et tous ses groupes. Pour n'accorder que ceux des groupes, choisissez le rôle « ${ROLES.custom[0]} ».</p>`;
  main().innerHTML = T`
    <div class="page-head"><div><h1>Utilisateurs</h1></div><div class="actions">${tab === 'groups' ? isAdmin() ? T('<button class="btn primary" id="ug-add">Nouveau groupe</button>') : '' : can('users') ? T('<button class="btn primary" id="u-add">Nouveau compte local</button>') : ''}</div></div>
    <div class="tabs"><button data-t="users">Comptes <span>${users.length}</span></button><button data-t="groups">Groupes d'utilisateurs <span>${groups.length}</span></button></div>
    ${tab === 'groups' ? groupList : accounts}`;
  $$('.tabs button').forEach((b) => { b.classList.toggle('active', b.dataset.t === tab); b.onclick = () => { sessionStorage.setItem('usersTab', b.dataset.t); pageUsers(); }; });
  if ($('#u-add')) $('#u-add').onclick = () => userModal(null, groups);
  if ($('#ug-add')) $('#ug-add').onclick = () => userGroupModal(null, hostGroups, users);
  $$('[data-edit]').forEach((b) => (b.onclick = () => userModal(users.find((x) => String(x.id) === b.dataset.edit), groups)));
  $$('[data-group]').forEach((b) => (b.onclick = () => userGroupModal(groups.find((x) => String(x.id) === b.dataset.group), hostGroups, users)));
}

function userModal(u, groups) {
  const self = u && u.id === S.user.id;
  const m = modal(u ? T`Modifier ${u.username}` : T('Nouveau compte local'), T`<form id="u-form">
      ${u ? '' : T('<label>Identifiant<input id="u-name" required maxlength="64" autocomplete="off"></label>')}
      <label>Nom affiché<input id="u-disp" value="${esc(u ? u.display_name : '')}"></label>
      ${roleSelect('u-role', u ? u.role : isAdmin() ? 'viewer' : 'custom')}
      ${u && u.source !== 'local' ? T('<p class="small muted">Compte annuaire : le rôle est recalculé à chaque connexion.</p>') : ''}
      <div class="field-title">Groupes d'utilisateurs</div>${pickList('ug', groups.map((g) => [g.id, g.name]), u ? u.groups : [], T('Aucun groupe pour le moment.'))}
      ${!u || u.source === 'local' ? T`<label>${u ? T('Nouveau mot de passe') : T('Mot de passe provisoire')}<input id="u-pw" type="password" autocomplete="new-password" minlength="12" ${u ? 'placeholder="inchangé si vide"' : 'required'}><span class="muted small" style="font-weight:400">12 caractères au moins${self ? '' : T(', à changer à la première connexion')}</span></label>` : ''}
      ${u && !self ? T`<label class="inline"><input type="checkbox" id="u-dis" ${u.disabled ? 'checked' : ''}> Compte désactivé</label>` : ''}
      ${u && u.mfa && !self ? T('<p style="margin:14px 0 0"><button class="btn small" type="button" id="u-mfa">Retirer la double authentification</button> <span class="small muted">téléphone perdu, par exemple</span></p>') : ''}</form>`,
  { foot: T`${u && !self ? T('<button class="btn danger" id="u-del">Supprimer</button>') : ''}<span style="flex:1"></span><button class="btn" data-close>Annuler</button><button class="btn primary" type="submit" form="u-form">${u ? T('Enregistrer') : T('Créer')}</button>` });
  const role = $('#u-role', m.root);
  role.disabled = self;
  const help = () => { $('[data-role-help]', m.root).textContent = ROLES[role.value][1]; };
  role.onchange = help; help();
  $('#u-form', m.root).onsubmit = async (e) => {
    e.preventDefault();
    const pw = $('#u-pw', m.root)?.value;
    const body = { display_name: $('#u-disp', m.root).value, role: role.value, groups: picked(m.root, 'ug') };
    if (pw) body.password = pw;
    if (!u) await run(() => api('POST', '/users', { ...body, username: $('#u-name', m.root).value }), T('Compte créé'));
    else {
      if ($('#u-dis', m.root)) body.disabled = $('#u-dis', m.root).checked;
      await run(() => api('PATCH', `/users/${u.id}`, body), T('Compte modifié'));
    }
    m.close(); route();
  };
  if ($('#u-mfa', m.root)) $('#u-mfa', m.root).onclick = async () => {
    m.close();
    if (!(await confirmBox(T('Retirer la double authentification'), T`<b>${esc(u.username)}</b> se connectera avec son seul mot de passe, jusqu'à ce qu'il la réactive. Vérifiez d'abord que la demande vient bien de cette personne.`))) return;
    await run(() => api('DELETE', `/users/${u.id}/mfa`), T('Double authentification retirée')); route();
  };
  if ($('#u-del', m.root)) $('#u-del', m.root).onclick = async () => {
    m.close();
    if (!(await confirmBox(T('Supprimer le compte'), T`Supprimer <b>${esc(u.username)}</b> ?`))) return;
    await run(() => api('DELETE', `/users/${u.id}`), T('Compte supprimé')); route();
  };
}

function userGroupModal(g, hostGroups, users) {
  const rights = g ? g.rights : { hosts: 'read' };
  const row = ([k, l, d]) => `<tr><td><b>${l}</b><div class="small muted">${d}</div></td>${LEVELS.map(([v, n]) => `<td class="lvl">${v === 'write' && k === 'audit' ? '' : `<input type="radio" name="r_${k}" value="${v}" aria-label="${l} : ${n}" ${(rights[k] || 'none') === v ? 'checked' : ''}>`}</td>`).join('')}</tr>`;
  const head = (t) => `<tr><th>${t}</th>${LEVELS.map(([, l]) => `<th class="lvl">${l}</th>`).join('')}</tr>`;
  const all = g ? g.all_hosts : false;
  const m = modal(g ? T`Modifier ${g.name}` : T('Nouveau groupe d\'utilisateurs'), T`<form id="ug-form">
      <div class="form-row"><label>Nom<input name="name" required maxlength="100" value="${esc(g ? g.name : '')}" placeholder="Équipe web"></label><label>Description<input name="description" maxlength="300" value="${esc(g ? g.description : '')}"></label></div>
      <div class="field-title">Hosts concernés</div>
      <div class="seg"><label><input type="radio" name="scope" value="all" ${all ? 'checked' : ''}>Tout le parc</label><label><input type="radio" name="scope" value="some" ${all ? '' : 'checked'}>Certains groupes de hosts</label></div>
      <div id="ug-hosts">${pickList('hg', hostGroups.map((x) => [x.id, x.name]), g ? g.host_groups : [], T('Aucun groupe de hosts : créez-en un dans « Groupes ».'))}</div>
      <div class="table-wrap"><table class="rights"><thead>${head(T('Droits sur ces hosts'))}</thead><tbody>${AREAS.filter((a) => a[3]).map(row).join('')}</tbody>
        <thead>${head(T('Droits sur le serveur'))}</thead><tbody>${AREAS.filter((a) => !a[3]).map(row).join('')}</tbody></table></div>
      <p class="small muted">Tout droit sur des hosts donne aussi leur lecture.</p>
      <div class="field-title">Membres</div>${pickList('mb', users.map((u) => [u.id, u.username]), g ? g.members : [], '')}</form>`,
  { wide: true, foot: T`${g ? T('<button class="btn danger" id="ug-del">Supprimer</button>') : ''}<span style="flex:1"></span><button class="btn" data-close>Annuler</button><button class="btn primary" type="submit" form="ug-form">Enregistrer</button>` });
  const f = $('#ug-form', m.root);
  const sync = () => $('#ug-hosts', f).classList.toggle('hidden', f.scope.value === 'all');
  $$('[name=scope]', f).forEach((x) => (x.onchange = sync));
  sync();
  f.onsubmit = async (e) => {
    e.preventDefault();
    const body = { name: f.name.value, description: f.description.value, all_hosts: f.scope.value === 'all', host_groups: picked(f, 'hg'), members: picked(f, 'mb'),
      rights: Object.fromEntries(AREAS.map(([k]) => [k, f[`r_${k}`].value || 'none'])) };
    await run(() => api(g ? 'PUT' : 'POST', g ? `/user-groups/${g.id}` : '/user-groups', body), T('Groupe enregistré'));
    m.close(); route();
  };
  if ($('#ug-del', m.root)) $('#ug-del', m.root).onclick = async () => {
    m.close();
    if (!(await confirmBox(T('Supprimer le groupe'), T`Supprimer <b>${esc(g.name)}</b> ? Ses ${plural(g.members.length, 'membre')} perdent aussitôt les droits qu'il donne.`))) return;
    await run(() => api('DELETE', `/user-groups/${g.id}`), T('Groupe supprimé')); route();
  };
}

// ---------------------------------------------------------------------------
// Mon compte
// ---------------------------------------------------------------------------
function showCodes(el, codes, done) {
  el.innerHTML = T`<div class="alert ok">Double authentification active.</div>
    <p>Gardez ces codes de secours hors de votre téléphone. Chacun remplace le code de l'application une seule fois. <b>Ils ne seront plus affichés.</b></p>
    <div class="cmd-head"><span class="small muted">${codes.length} codes</span>${copyBtn(codes.join('\n'))}</div><pre class="cmd codes">${codes.map(esc).join('\n')}</pre>
    <div class="actions"><button class="btn primary" id="codes-ok">Je les ai enregistrés</button></div>`;
  $('#codes-ok', el).onclick = done;
}

// Mot de passe, QR code, premier code, codes de secours.
function mfaSetup(el, done) {
  const err = (m) => { const b = $('.alert.error', el); b.textContent = m; b.classList.toggle('hidden', !m); };
  el.innerHTML = T`<form><label>Votre mot de passe<input type="password" name="password" autocomplete="current-password" required></label>
    <div class="alert error hidden"></div><button class="btn primary">Continuer</button></form>`;
  $('form', el).onsubmit = async (e) => {
    e.preventDefault();
    let r;
    try { r = await api('POST', '/me/mfa/setup', { password: e.target.password.value }); } catch (x) { return err(x.message); }
    el.innerHTML = T`<div class="qr-row"><div class="qr">${r.qr}</div><div><p style="margin-top:0">Scannez ce code avec Google Authenticator, Microsoft Authenticator, Aegis, 2FAS, Bitwarden ou une application équivalente.</p>
        <p class="small muted">Sans appareil photo, saisissez cette clé :<br><span class="mono" style="overflow-wrap:anywhere">${esc(r.key.match(/.{1,4}/g).join(' '))}</span></p></div></div>
      <form><label>Code affiché par l'application<input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required></label>
      <div class="alert error hidden"></div><button class="btn primary">Activer</button></form>`;
    $('form input', el).focus();
    $('form', el).onsubmit = async (e2) => {
      e2.preventDefault();
      try { showCodes(el, (await api('POST', '/me/mfa/enable', { code: e2.target.code.value })).recovery_codes, done); } catch (x) { err(x.message); }
    };
  };
}

async function mfaPanel(el) {
  const s = await api('GET', '/me/mfa');
  if (!el.isConnected) return;
  const again = () => mfaPanel(el);
  const head = T('<h2>Double authentification</h2>');
  if (S.user.source === 'oidc') { el.innerHTML = T`${head}<p class="muted">Compte SSO : elle se règle chez votre fournisseur d'identité.</p>`; return; }
  if (!s.since) {
    el.innerHTML = T`${head}<p>En plus du mot de passe, un code à 6 chiffres donné par une application de votre téléphone. Un mot de passe volé ne suffit plus pour entrer.</p><div id="mfa-box"><button class="btn primary" id="mfa-on">Activer</button></div>`;
    $('#mfa-on', el).onclick = () => mfaSetup($('#mfa-box', el), again);
    return;
  }
  const few = s.recovery_codes < 3;
  el.innerHTML = T`${head}<p>${pill('ok', 'circle-check', T('Active'))} depuis le ${fmtDate(s.since)}</p>
    <p class="${few ? 'alert warn' : 'muted'}">${s.recovery_codes ? (many(s.recovery_codes) ? T`${s.recovery_codes} codes de secours restants` : T`${s.recovery_codes} code de secours restant`) : T('Plus aucun code de secours')}${few ? T('. Créez-en de nouveaux.') : ''}</p>
    <div class="actions" style="justify-content:flex-start"><button class="btn" id="mfa-codes">Nouveaux codes de secours</button>${s.required ? '' : T('<button class="btn danger" id="mfa-off">Désactiver</button>')}</div>
    ${s.required ? T('<p class="small muted">Imposée par l\'administrateur pour votre compte.</p>') : ''}`;
  const ask = (title, text, withPw, act) => {
    const m = modal(title, T`<form id="mfa-ask"><p style="margin-top:0">${text}</p>${withPw ? T('<label>Votre mot de passe<input type="password" name="password" autocomplete="current-password" required></label>') : ''}
      <label>Code de l'application, ou code de secours<input name="code" autocomplete="one-time-code" maxlength="24" required></label></form>`,
    { foot: T('<button class="btn" data-close>Annuler</button><button class="btn primary" type="submit" form="mfa-ask">Confirmer</button>') });
    $('#mfa-ask', m.root).onsubmit = async (e) => {
      e.preventDefault();
      const r = await run(() => act({ password: withPw ? e.target.password.value : '', code: e.target.code.value }));
      m.close();
      return r && r.recovery_codes ? showCodes(el, r.recovery_codes, again) : again();
    };
  };
  $('#mfa-codes', el).onclick = () => ask(T('Nouveaux codes de secours'), T('Les anciens cessent de fonctionner.'), false, (b) => api('POST', '/me/mfa/codes', b));
  if ($('#mfa-off', el)) $('#mfa-off', el).onclick = () => ask(T('Désactiver la double authentification'), T('Votre mot de passe suffira de nouveau pour entrer.'), true, (b) => api('POST', '/me/mfa/disable', b));
}

async function pageAccount() {
  main().innerHTML = T`<div class="page-head"><div><h1>Mon compte</h1><div class="sub muted">${esc(S.user.username)}, ${ROLES[S.user.role][0].toLowerCase()}</div></div></div>
    <div class="grid half"><div class="panel" id="mfa"></div>
      <div class="panel"><h2>Mot de passe</h2>${S.user.source === 'local' ? T`
        <form id="pw-form"><label>Mot de passe actuel<input type="password" name="current" autocomplete="current-password" required></label>
        <label>Nouveau mot de passe<input type="password" name="new" autocomplete="new-password" minlength="12" required></label>
        <button class="btn primary">Changer</button></form>` : T('<p class="muted">Compte annuaire : mot de passe géré par LDAP ou le fournisseur SSO.</p>')}</div></div>`;
  const f = $('#pw-form');
  if (f) f.onsubmit = async (e) => {
    e.preventDefault();
    await run(() => api('POST', '/me/password', { current: f.current.value, new: f.new.value }), T('Mot de passe modifié'));
    f.reset();
  };
  await mfaPanel($('#mfa'));
}

// ---------------------------------------------------------------------------
// Notifications (table et API : contacts)
// ---------------------------------------------------------------------------
const TOPICS = [['patch_failed', T('Patch en échec'), T('système ou conteneurs')], ['patch_success', T('Patch réussi'), T('système ou conteneurs')], ['presence', T('Host hors ligne'), T('et retour en ligne')],
  ['disk', T('Disque presque plein'), T('ou en mauvais état')], ['support', T('Fin de support'), T('système bientôt ou déjà sans correctifs')], ['reboot', T('Redémarrage'), T('confirmé ou machine pas revenue')], ['docker', T('Docker introuvable'), T('sur un host où il est attendu')], ['backup', T('Sauvegarde en échec'), T('configuration de ce serveur')],
  ['release', T('Nouvelle version sur GitHub'), T('Homeostat et projets suivis dans Intégrations')], ['weekly', T('Résumé hebdomadaire'), T('patchs faits, échecs, machines à traiter')]];
// Champ : [clé, libellé, type, exemple, aide]
const SECRET = 'password';
const CONTACT = {
  email: { name: T('E-mail'), icon: 'mail', fields: [['host', T('Serveur SMTP'), 'text', 'smtp.example.com'], ['security', T('Chiffrement'), 'security'], ['port', T('Port'), 'number', '587'], ['username', T('Utilisateur'), 'text', T('facultatif')],
    ['password', T('Mot de passe'), SECRET], ['from', T('Expéditeur'), 'text', T('homeostat@example.com')], ['to', T('Destinataires'), 'text', T('moi@example.com, equipe@example.com')]] },
  discord: { name: 'Discord', icon: 'send', fields: [['url', T('URL du webhook'), SECRET, 'https://discord.com/api/webhooks/…', T('Paramètres du salon, Intégrations, Webhooks, Copier l\'URL')]] },
  telegram: { name: 'Telegram', icon: 'send', fields: [['token', T('Jeton du bot'), SECRET, T('123456:ABC…'), T('Donné par @BotFather')], ['chat_id', T('Identifiant de la conversation'), 'text', '-1001234567890', T('Écrivez d\'abord au bot, ou ajoutez-le au groupe')]] },
  ntfy: { name: 'ntfy', icon: 'bell', fields: [['url', T('Serveur'), 'text', 'https://ntfy.sh'], ['topic', T('Sujet'), 'text', 'homeostat-a8f3'], ['token', T('Jeton d\'accès'), SECRET, T('facultatif'), T('Sur ntfy.sh sans compte, quiconque connaît le sujet lit les messages')]] },
  gotify: { name: 'Gotify', icon: 'bell', fields: [['url', T('Serveur'), 'text', 'https://gotify.example.com'], ['token', T('Jeton d\'application'), SECRET, '', T('Dans Gotify : Apps, Create application')]] },
  webhook: { name: 'Webhook', icon: 'network', fields: [['url', 'URL', SECRET, 'https://…', T('Reçoit un POST JSON')]] },
};
const SMTP_PORT = { starttls: 587, tls: 465, none: 25 };

function contactModal(c, done) {
  const t = c ? c.target : { kind: 'email', port: 587, security: 'starttls' };
  const events = c ? c.events : ['patch_failed', 'presence', 'disk', 'docker', 'backup'];
  const m = modal(c ? T`Modifier ${c.name}` : T('Ajouter une notification'), T`<form id="ct-form">
      <div class="form-row"><label>Moyen<select name="kind" ${c ? 'disabled' : ''}>${Object.entries(CONTACT).map(([k, v]) => `<option value="${k}" ${k === t.kind ? 'selected' : ''}>${v.name}</option>`).join('')}</select></label>
        <label>Nom<input name="name" required maxlength="100" value="${esc(c ? c.name : '')}" placeholder="Équipe système"></label></div>
      <div id="ct-fields"></div>
      <div class="field-title">Prévenir pour</div>
      <div class="checks block-checks">${TOPICS.map(([k, l, d]) => `<label class="inline"><input type="checkbox" name="ev" value="${k}" ${events.includes(k) ? 'checked' : ''}><span>${l}${d ? `<br><span class="muted small">${d}</span>` : ''}</span></label>`).join('')}</div>
      ${c ? T`<label class="inline"><input type="checkbox" name="enabled" ${c.enabled ? 'checked' : ''}> Notification active</label>` : ''}
      <div class="alert hidden" id="ct-res" role="status" style="margin:14px 0 0"></div></form>`,
  { foot: T`${c ? T('<button class="btn danger" id="ct-del">Supprimer</button>') : ''}<span style="flex:1"></span><button class="btn" id="ct-test">Envoyer un essai</button><button class="btn primary" type="submit" form="ct-form">Enregistrer</button>` });
  const f = $('#ct-form', m.root);
  const draw = () => {
    const k = f.kind.value, v = k === t.kind ? t : {};
    $('#ct-fields', f).innerHTML = `<div class="form-row">${CONTACT[k].fields.map(([key, label, type, ph = '', help = '']) => {
      const hint = help ? `<span class="muted small" style="font-weight:400">${help}</span>` : '';
      if (type === 'security') return `<label>${label}<select name="f_security">${[['starttls', 'STARTTLS'], ['tls', 'TLS'], ['none', T('Aucun (réseau interne)')]].map(([o, l]) => `<option value="${o}" ${(v.security || 'starttls') === o ? 'selected' : ''}>${l}</option>`).join('')}</select></label>`;
      const saved = type === SECRET && v.has_secret;
      return `<label${key === 'to' ? ' style="grid-column:1/-1"' : ''}>${label}<input name="f_${key}" type="${type}" ${type === SECRET ? 'autocomplete="new-password"' : 'autocomplete="off"'} value="${esc(v[key] ?? (key === 'port' ? 587 : key === 'url' && k === 'ntfy' ? 'https://ntfy.sh' : ''))}" placeholder="${esc(saved ? T('inchangé si vide') : ph)}">${hint}</label>`;
    }).join('')}</div>`;
    if (f.f_security) f.f_security.onchange = () => { if (!f.f_port.value || Object.values(SMTP_PORT).includes(+f.f_port.value)) f.f_port.value = SMTP_PORT[f.f_security.value]; };
  };
  const body = () => {
    const target = { kind: f.kind.value };
    CONTACT[target.kind].fields.forEach(([key, , type]) => { const v = f[`f_${key}`].value; target[key] = type === 'number' ? +v || 0 : type === SECRET && key === 'password' ? v : v.trim(); });
    return { id: c?.id, name: f.name.value.trim(), target, events: $$('[name=ev]:checked', f).map((x) => x.value), enabled: c ? f.enabled.checked : true };
  };
  const say = (cls, text) => { const b = $('#ct-res', f); b.className = `alert ${cls}`; b.textContent = text; };
  f.kind.onchange = draw;
  draw();
  $('#ct-test', m.root).onclick = async (e) => {
    e.target.disabled = true;
    say('', T('Envoi en cours…'));
    try { await api('POST', '/contacts/test', body()); say('ok', T('Message envoyé. Vérifiez qu\'il est bien arrivé.')); } catch (x) { say('error', x.message); } finally { e.target.disabled = false; }
  };
  f.onsubmit = async (e) => {
    e.preventDefault();
    try { await api(c ? 'PUT' : 'POST', c ? `/contacts/${c.id}` : '/contacts', body()); } catch (x) { return say('error', x.message); }
    m.close(); toast(T('Notification enregistrée'), 'ok'); done();
  };
  if ($('#ct-del', m.root)) $('#ct-del', m.root).onclick = async () => {
    m.close();
    if (!(await confirmBox(T('Supprimer la notification'), T`<b>${esc(c.name)}</b> ne recevra plus rien.`))) return;
    await run(() => api('DELETE', `/contacts/${c.id}`), T('Notification supprimée')); done();
  };
}

const WEEK = [T('lundi'), T('mardi'), T('mercredi'), T('jeudi'), T('vendredi'), T('samedi'), T('dimanche')];
function weeklyModal(w, done) {
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone || w.timezone;
  const m = modal(T('Résumé hebdomadaire'), T`<form id="wk-form"><div class="form-row"><label>Jour<select name="day">${WEEK.map((d, i) => `<option value="${i + 1}" ${w.day === i + 1 ? 'selected' : ''}>${d}</option>`).join('')}</select></label>
      <label>Heure<input type="time" name="time" value="${esc(w.time)}" required></label></div><p class="small muted" style="margin:0">Fuseau horaire : ${esc(zone)}</p></form>`,
  { foot: T`${w.wanted ? T('<button class="btn" id="wk-now">Envoyer maintenant</button>') : ''}<span style="flex:1"></span><button class="btn" data-close>Annuler</button><button class="btn primary" type="submit" form="wk-form">Enregistrer</button>` });
  const f = $('#wk-form', m.root);
  f.onsubmit = async (e) => {
    e.preventDefault();
    await run(() => api('PUT', '/contacts/weekly', { day: +f.day.value, time: f.time.value, timezone: zone }), T('Réglage enregistré'));
    m.close(); done();
  };
  if ($('#wk-now', m.root)) $('#wk-now', m.root).onclick = () => run(() => api('POST', '/contacts/weekly/run'), T('Résumé envoyé'));
}

async function contactsPanel(el) {
  const [list, week] = await Promise.all([api('GET', '/contacts'), api('GET', '/contacts/weekly')]);
  if (!el.isConnected) return;
  const label = Object.fromEntries(TOPICS.map(([k, l]) => [k, l]));
  const where = (t) => (t.kind === 'email' ? t.to : t.kind === 'telegram' ? T`conversation ${t.chat_id}` : t.kind === 'ntfy' ? T`${t.url}, sujet ${t.topic}` : t.kind === 'gotify' ? t.url : '');
  el.innerHTML = T`<div class="panel-head"><h2>Notifications</h2>${can('settings') ? T`<button class="btn small" id="ct-add">${ico('plus', 's')}Ajouter</button>` : ''}</div>
    ${list.length ? T`<div class="table-wrap"><table><thead><tr><th>Notification</th><th>Envoyée pour</th><th>Dernier envoi</th><th></th></tr></thead><tbody>${list.map((c) => `<tr class="${c.enabled ? '' : 'banned'}">
      <td><b>${esc(c.name)}</b><div class="small muted" style="overflow-wrap:anywhere">${CONTACT[c.target.kind].name}${where(c.target) ? `, ${esc(where(c.target))}` : ''}</div></td>
      <td class="small muted">${c.events.length === TOPICS.length ? T('Tous les événements') : c.events.map((e) => esc(label[e] || e)).join(', ')}</td>
      <td class="small">${!c.enabled ? pill('', 'ban', T('Désactivé')) : c.last_error ? `${pill('err', 'circle-x', T('Échec'))} <span class="muted">${ago(c.error_at)}</span><div class="muted" style="overflow-wrap:anywhere">${esc(c.last_error)}</div>` : c.last_sent ? `<span class="muted">${ago(c.last_sent)}</span>` : T('<span class="muted">aucun</span>')}</td>
      <td class="num">${can('settings') ? T`<button class="btn small" data-ct="${c.id}">Modifier</button>` : ''}</td></tr>`).join('')}</tbody></table></div>`
      : T('<div class="empty">Aucune notification. Ajoutez-en une par e-mail, Discord, Telegram, ntfy, Gotify ou webhook.</div>')}
    <div class="panel-head" style="margin:12px 0 0"><span class="small muted">${week.wanted ? T`Résumé hebdomadaire : prochain envoi le ${fmtDate(week.next_at)}` : T('Résumé hebdomadaire : cochez cet événement dans une notification pour le recevoir.')}</span>${can('settings') ? T('<button class="btn small" id="wk">Jour et heure</button>') : ''}</div>`;
  const again = () => contactsPanel(el);
  if ($('#wk', el)) $('#wk', el).onclick = () => weeklyModal(week, again);
  if ($('#ct-add', el)) $('#ct-add', el).onclick = () => contactModal(null, again);
  $$('[data-ct]', el).forEach((b) => (b.onclick = () => contactModal(list.find((c) => String(c.id) === b.dataset.ct), again)));
}

// ---------------------------------------------------------------------------
// Intégrations
// ---------------------------------------------------------------------------
async function pageIntegrations() {
  main().innerHTML = T`<div class="page-head"><div><h1>Intégrations</h1><div class="sub muted">Services reliés à ce serveur.</div></div></div>
    <div class="grid half"><div class="panel" id="github"></div><div class="panel" id="zabbix"></div></div><div class="grid half"><div class="panel" id="cve"></div><div class="panel" id="homepage"></div></div><div class="panel flush" id="portainer"></div><div id="gh-projects"></div>`;
  const load = async () => {
    const d = await api('GET', '/integrations');
    if (!$('#github')) return;
    githubCard($('#github'), d.github, load);
    githubProjects($('#gh-projects'), d.github, load);
    zabbixCard($('#zabbix'), d.zabbix, load);
    cveCard($('#cve'), d.cve, load);
    homepageCard($('#homepage'), d.homepage, load);
    portainerCard($('#portainer'), d.portainer, load);
  };
  await load();
  autoRefresh(load, 30000);
}

const integrationHead = (name, i) => `<div class="panel-head" style="margin-bottom:6px"><h2>${name}</h2>${!i.enabled ? pill('', '', T('Désactivée')) : i.last_error ? pill('err', 'circle-x', T('En erreur')) : pill('ok', 'circle-check', T('Activée'))}</div>`;

function githubCard(el, g, again) {
  const admin = isAdmin();
  el.innerHTML = T`${integrationHead('GitHub', g)}<p class="muted" style="margin:0 0 10px">Signale les versions publiées par un projet quand apt ne les propose pas encore. Rien n'est installé.</p>
    <dl class="dl"><dt>Dernier contact</dt><dd>${ago(g.last_ok)}</dd>
      ${g.last_error ? T`<dt>Dernière erreur</dt><dd>${esc(g.last_error)} <span class="muted">${ago(g.error_at)}</span></dd>` : ''}
      <dt>Homeostat</dt><dd>${versionText(g.homeostat)}</dd>
      <dt>Jeton</dt><dd>${g.has_token ? T('enregistré') : T('aucun, 60 demandes par heure')}</dd></dl>
    ${admin ? T`<div class="actions" style="margin-top:12px">${g.enabled ? '' : T('<button class="btn primary" id="gh-on">Activer</button>')}<button class="btn" id="gh-conf">Configurer</button><button class="btn" id="gh-test">Tester</button>${g.enabled ? T('<button class="btn danger" id="gh-off">Désactiver</button>') : ''}</div>
      <div class="alert hidden" id="gh-res" role="status" style="margin:12px 0 0"></div>` : ''}`;
  if (!admin) return;
  const set = (enabled, msg) => run(() => api('PUT', '/integrations/github', { enabled }), msg).then(again);
  if ($('#gh-on', el)) $('#gh-on', el).onclick = () => set(true, T('Intégration GitHub activée'));
  if ($('#gh-off', el)) $('#gh-off', el).onclick = async () => { if (await confirmBox(T('Désactiver GitHub'), T('Plus aucune demande ne partira. Le jeton et les projets suivis sont gardés.'), false)) set(false, T('Intégration GitHub désactivée')); };
  $('#gh-test', el).onclick = (e) => githubTest(e.target, $('#gh-res', el), {});
  $('#gh-conf', el).onclick = () => githubConfig(g, again);
}

async function githubTest(btn, box, body) {
  const say = (cls, text) => { box.className = `alert ${cls}`; box.textContent = text; };
  btn.disabled = true;
  say('', T('Essai en cours…'));
  try {
    const r = await api('POST', '/integrations/github/test', body);
    say('ok', T`GitHub répond${r.token ? T(', jeton accepté') : ''}. Reste ${r.remaining} demandes sur ${r.limit} pour cette heure.`);
  } catch (x) { say('error', x.message); } finally { btn.disabled = false; }
}

function githubConfig(g, again) {
  const m = modal(T('Configurer GitHub'), T`<form id="gh-form">
      <label>Jeton d'accès<input name="token" type="password" autocomplete="new-password" placeholder="${g.has_token ? T('inchangé si vide') : T('facultatif')}">
        <span class="muted small" style="font-weight:400">Nécessaire pour un dépôt privé, et utile pour suivre beaucoup de projets. Sur GitHub : jeton « fine-grained », lecture seule, limité aux dépôts nécessaires (Contents : lecture).</span></label>
      ${g.has_token ? T('<label class="inline"><input type="checkbox" name="drop"> Retirer le jeton enregistré</label>') : ''}
      <div class="alert hidden" id="gh-mres" role="status" style="margin:14px 0 0"></div></form>`,
  { foot: T('<button class="btn" id="gh-mtest">Tester</button><button class="btn primary" type="submit" form="gh-form">Enregistrer</button>') });
  const f = $('#gh-form', m.root);
  const body = () => (f.drop?.checked ? { token: '' } : f.token.value.trim() ? { token: f.token.value.trim() } : {});
  $('#gh-mtest', m.root).onclick = (e) => githubTest(e.target, $('#gh-mres', f), body());
  f.onsubmit = async (e) => {
    e.preventDefault();
    await run(() => api('PUT', '/integrations/github', body()), T('Configuration GitHub enregistrée'));
    m.close(); again();
  };
}

const GH_STATE = {
  behind: ['warn', 'package', T('Pas encore dans le dépôt')], current: ['ok', 'circle-check', T('À jour')], absent: ['', '', T('Paquet non installé')],
  unclear: ['', '', T('À comparer vous-même')], waiting: ['', 'clock', T('Pas encore vérifié')],
};
function githubProjects(el, g, again) {
  if (!isAdmin() || (!g.enabled && !g.projects.length)) { el.innerHTML = ''; return; }
  const versions = (p) => [...new Set(p.installed.map((i) => i.version))].map(esc).join('<br>') || '—';
  const state = (p) => {
    if (p.ignored) return pill('', 'ban', T('Ignorée'));
    const n = new Set(p.installed.filter((x) => x.behind).map((x) => x.host_id)).size;
    return pill(...GH_STATE[p.state]) + (n ? `<div class="small muted">${plural(n, 'host')}</div>` : '');
  };
  el.innerHTML = T`<div class="panel flush"><div class="panel-head"><h2>Projets GitHub suivis</h2><div class="actions">${g.enabled && g.projects.length ? T`<button class="btn small" id="gp-check">${ico('refresh-cw', 's')}Vérifier maintenant</button>` : ''}<button class="btn small" id="gp-add">${ico('plus', 's')}Ajouter</button></div></div>
    ${g.projects.length ? T`<div class="table-wrap"><table><thead><tr><th>Projet</th><th>Installée</th><th>Publiée</th><th>État</th><th>Vérifié</th><th></th></tr></thead><tbody>${g.projects.map((p) => T`<tr>
      <td><b>${esc(p.name)}</b><div class="small muted">${p.packages.map(esc).join(', ')}</div></td><td class="mono small nowrap">${versions(p)}</td>
      <td>${p.tag ? `${ghLink(p, `<span class="mono nowrap">${esc(p.version)}</span>`)}<div class="small muted">${p.published_at ? new Date(p.published_at).toLocaleDateString(I18N.locale) : ''}</div>` : '—'}</td>
      <td>${p.error ? `${pill('err', 'circle-x', T('Échec'))}<div class="small muted">${esc(p.error)}</div>` : state(p)}</td><td class="small muted nowrap">${ago(p.checked_at)}</td>
      <td class="num nowrap">${p.ignored ? T`<button class="btn small" data-ignore="${p.id}" data-tag="">Ne plus ignorer</button>` : p.state === 'behind' ? T`<button class="btn small" data-ignore="${p.id}" data-tag="${esc(p.tag)}">Ignorer</button>` : ''} <button class="btn small" data-gp="${p.id}">Modifier</button></td></tr>`).join('')}</tbody></table></div>`
    : T('<div class="empty">Aucun projet suivi.</div>')}</div>
    ${g.suggestions.length ? T`<div class="panel flush"><div class="panel-head"><div><h2>Projets proposés</h2><span class="small muted">Paquets installés hors des dépôts Debian, Proxmox et Raspberry Pi, dont la page est sur GitHub</span></div></div>
      <div class="table-wrap"><table><thead><tr><th>Projet</th><th>Paquets</th><th>Dépôt apt</th><th class="num">Hosts</th><th></th></tr></thead><tbody>${g.suggestions.map((s, i) => T`<tr><td><b>${esc(s.repo)}</b></td><td class="small">${s.packages.map(esc).join(', ')}</td>
        <td class="small muted">${esc(s.origin) || T('aucun')}</td><td class="num">${s.hosts}</td><td class="num"><button class="btn small" data-gs="${i}">Suivre</button></td></tr>`).join('')}</tbody></table></div></div>` : ''}`;
  bindIgnore(el, again);
  const told = (r) => { if (r && r.error) toast(r.error, 'err'); again(); };
  if ($('#gp-check', el)) $('#gp-check', el).onclick = async (e) => { e.currentTarget.disabled = true; told(await run(() => api('POST', '/integrations/github/check')).catch(() => null)); };
  $('#gp-add', el).onclick = () => githubProject(null, told);
  $$('[data-gp]', el).forEach((b) => (b.onclick = () => githubProject(g.projects.find((p) => String(p.id) === b.dataset.gp), told)));
  $$('[data-gs]', el).forEach((b) => (b.onclick = async () => {
    b.disabled = true;
    const s = g.suggestions[+b.dataset.gs];
    told(await run(() => api('POST', '/integrations/github/projects', { repo: s.repo, packages: s.packages }), T`${s.repo} est suivi`).catch(() => null));
  }));
}

function githubProject(p, done) {
  const m = modal(p ? T`Modifier ${p.name}` : T('Suivre un projet'), T`<form id="gp-form">
      <label>Projet<input name="repo" required value="${esc(p ? p.repo : '')}" placeholder="gnmyt/Nexterm ou son adresse GitHub" spellcheck="false" autocomplete="off"></label>
      <label>Paquets à comparer<input name="packages" required value="${esc(p ? p.packages.join(', ') : '')}" placeholder="nexterm-server, nexterm-engine" spellcheck="false" autocomplete="off">
        <span class="muted small" style="font-weight:400">Noms exacts, tels que dans Logiciels, séparés par des virgules.</span></label>
      <label class="inline"><input type="checkbox" name="pre" ${p && p.prereleases ? 'checked' : ''}> Inclure les préversions</label></form>`,
  { foot: T`${p ? T('<button class="btn danger" id="gp-del" style="margin-right:auto">Ne plus suivre</button>') : ''}<button class="btn primary" type="submit" form="gp-form">Enregistrer</button>` });
  const f = $('#gp-form', m.root);
  f.onsubmit = async (e) => {
    e.preventDefault();
    const body = { repo: f.repo.value, packages: f.packages.value.split(',').map((x) => x.trim()).filter(Boolean), prereleases: f.pre.checked };
    const r = await run(() => api(p ? 'PUT' : 'POST', `/integrations/github/projects${p ? `/${p.id}` : ''}`, body), T('Projet enregistré'));
    m.close(); done(r);
  };
  if (p) $('#gp-del', m.root).onclick = async () => { await run(() => api('DELETE', `/integrations/github/projects/${p.id}`), T`${p.name} n'est plus suivi`); m.close(); done(null); };
}

function cveCard(el, c, again) {
  const name = (p) => (p === 'windows' ? 'Windows' : `Debian ${p.split(':')[1]}`);
  el.innerHTML = T`${integrationHead(T('Failles (CVE)'), c)}<p class="muted" style="margin:0 0 10px">Montre les failles corrigées par chaque mise à jour en attente. Une fois activé, le serveur télécharge chaque jour les listes de Debian, de Microsoft et de la CISA ; rien de votre parc n'est envoyé.</p>
    ${c.enabled ? '' : T('<p class="small muted" style="margin:0 0 10px">Environ 100 Mo par jour avec des machines Debian. Avec des machines Windows, environ 200 Mo la première fois, puis 50 Mo par jour.</p>')}
    <dl class="dl"><dt>Dernier contact</dt><dd>${c.running ? T('<span class="live">Téléchargement en cours</span>') : ago([c.last_ok, ...c.lists.map((l) => l.at)].filter(Boolean).sort().pop())}</dd>
      ${c.last_error ? T`<dt>Dernière erreur</dt><dd>${esc(c.last_error)} <span class="muted">${ago(c.error_at)}</span></dd>` : ''}
      <dt>Listes</dt><dd>${c.lists.map((l) => T`${name(l.product)} : ${l.count.toLocaleString(I18N.locale)} failles <span class="muted">(${ago(l.at)})</span>`).join('<br>') || T('<span class="muted">aucune pour le moment</span>')}</dd>
      <dt>Conservation</dt><dd>${plural(c.keep_days, 'jour')} au plus</dd></dl>
    ${isAdmin() && c.enabled ? T`<form id="cve-keep" style="display:flex;margin-top:12px;align-items:flex-end;gap:8px"><label style="margin:0">Garder les listes (jours)<input type="number" name="days" min="1" max="90" required value="${c.keep_days}" style="width:110px"></label><button class="btn">Enregistrer</button></form>
      <p class="small muted" style="margin:6px 0 0">Chaque téléchargement remplace la liste précédente. Une liste qui n'a pas pu être renouvelée dans ce délai est effacée, comme celle d'un système qui n'est plus dans le parc.</p>` : ''}
    ${isAdmin() ? T`<div class="actions" style="margin-top:12px">${c.enabled ? T('<button class="btn" id="cve-now">Télécharger maintenant</button><button class="btn danger" id="cve-off">Désactiver</button>') : T('<button class="btn primary" id="cve-on">Activer</button>')}</div>` : ''}`;
  const set = (enabled, msg) => run(() => api('PUT', '/integrations/cve', { enabled }), msg).then(again);
  if ($('#cve-keep', el)) $('#cve-keep', el).onsubmit = (e) => { e.preventDefault(); run(() => api('PUT', '/integrations/cve', { enabled: true, keep_days: +e.target.days.value }), T('Durée enregistrée')).then(again); };
  if ($('#cve-on', el)) $('#cve-on', el).onclick = async () => { if (await confirmBox(T('Activer les failles'), T('Le premier téléchargement part tout de suite : environ 100 Mo pour Debian, 200 Mo pour Windows, selon les machines du parc. Ensuite, 100 et 50 Mo par jour. Le serveur utilise environ 100 Mo de mémoire en plus pendant le téléchargement, 20 Mo ensuite, et 100 Mo de disque le temps de lire les listes.'), false)) set(true, T('Recherche des failles activée')); };
  if ($('#cve-off', el)) $('#cve-off', el).onclick = async () => { if (await confirmBox(T('Désactiver les failles'), T('Les listes téléchargées sont effacées et les failles ne sont plus affichées.'), false)) set(false, T('Recherche des failles désactivée')); };
  if ($('#cve-now', el)) $('#cve-now', el).onclick = () => run(() => api('POST', '/integrations/cve/check'), T('Téléchargement lancé')).then(again);
}

function zabbixCard(el, z, again) {
  el.innerHTML = T`${integrationHead('Zabbix', z)}<p class="muted" style="margin:0 0 10px">Importez le modèle de votre version, liez « Homeostat natif » ou « Homeostat conteneur » au host du serveur, puis remplissez ses deux macros. Zabbix lit cette adresse depuis son serveur ou son proxy : le port 7272 doit leur être ouvert.</p>
    <dl class="dl"><dt class="mono small">{$HOMEOSTAT.URL}</dt><dd class="mono small">${esc(z.url.replace(/\/api\/monitoring$/, ''))}</dd>
      <dt class="mono small">{$HOMEOSTAT.TOKEN}</dt><dd>${z.enabled ? T('créé') : T('pas de jeton')}</dd>
      <dt>Dernière lecture</dt><dd>${z.last_read ? ago(z.last_read) : T('<span class="muted">aucune depuis le démarrage du serveur</span>')}</dd></dl>
    <div class="actions" style="margin-top:12px"><label class="inline">Langue du modèle<select id="zb-lang">${languageOptions()}</select></label>
      ${['7.0', '8.0'].map((v) => `<a class="btn" data-zabbix="${v}">${ico('download', 's')}${v === '7.0' ? T('Modèle 7.0 LTS') : T('Modèle 8.0')}</a>`).join('')}
      ${isAdmin() ? `<button class="btn" id="mon-new">${z.enabled ? T('Remplacer le jeton') : T('Créer le jeton')}</button>${z.enabled ? T('<button class="btn danger" id="mon-del">Désactiver</button>') : ''}` : ''}</div>`;
  const links = () => $$('[data-zabbix]', el).forEach((a) => { const l = $('#zb-lang', el).value; a.href = `/api/monitoring/templates/zabbix-${a.dataset.zabbix}${l === 'fr' ? '' : `-${l}`}.yaml`; });
  $('#zb-lang', el).onchange = links;
  links();
  if ($('#mon-new', el)) $('#mon-new', el).onclick = async () => {
    if (z.enabled && !(await confirmBox(T('Remplacer le jeton'), T('L\'ancien jeton cesse de fonctionner tout de suite : Zabbix ne lira plus rien tant que la macro n\'est pas changée.'), false))) return;
    const r = await run(() => api('POST', '/monitoring/token'));
    modal(T('Jeton de supervision'), T`<p style="margin-top:0">À copier maintenant, il ne sera plus affiché. Il ne donne qu'un accès en lecture à l'état du parc.</p>
      <div class="cmd-head"><span class="mono small">{$HOMEOSTAT.TOKEN}</span>${copyBtn(r.token)}</div><div class="cmd">${esc(r.token)}</div>`, { foot: T('<button class="btn primary" data-close>Fermer</button>') });
    again();
  };
  if ($('#mon-del', el)) $('#mon-del', el).onclick = async () => {
    if (!(await confirmBox(T('Désactiver Zabbix'), T('Le jeton est révoqué : la supervision ne pourra plus lire l\'état du parc.')))) return;
    await run(() => api('DELETE', '/monitoring/token'), T('Jeton révoqué')); again();
  };
}

// Objets, listes, textes et nombres : de quoi écrire un réglage à coller.
function toYaml(v, pad = '') {
  const deep = (x) => x && typeof x === 'object';
  if (Array.isArray(v)) return v.map((x) => `${pad}- ${toYaml(x, `${pad}  `).trimStart()}`).join('\n');
  return Object.entries(v).map(([k, x]) => `${pad}${k}:${deep(x) ? `\n${toYaml(x, `${pad}  `)}` : ` ${JSON.stringify(x)}`}`).join('\n');
}
// Bloc à coller dans services.yaml. Homepage montre quatre cases au plus.
function homepageYaml(url, token) {
  const widget = (more) => ({ type: 'customapi', url: `${url}/api/homepage`, refreshInterval: 60000, headers: { Authorization: `Bearer ${token}` }, ...more });
  const boxes = [['security', T('Sécurité')], ['updates', T('Mises à jour')], ['reboot', T('À redémarrer')], ['problems', T('Problèmes')]];
  return `${toYaml([{ Homeostat: [{ Homeostat: { href: url, icon: 'mdi-shield-sync', description: T('Mises à jour du parc'), widgets: [
    widget({ mappings: boxes.map(([field, label]) => ({ field, label, format: 'number' })) }),
    widget({ display: 'dynamic-list', mappings: { items: 'todo', name: 'name', label: 'what', limit: 8, target: `${url}/#/hosts/{id}` } }),
  ] } }] }])}\n`;
}
function homepageCard(el, p, again) {
  el.innerHTML = T`${integrationHead('Homepage', p)}<p class="muted" style="margin:0 0 10px">Ajoute à votre page Homepage quatre compteurs, en nombre de machines (sécurité, mises à jour, à redémarrer, problèmes), et la liste des machines à traiter. Un problème : machine hors ligne, dernier patch en échec ou disque presque plein, sauf en maintenance.</p>
    <dl class="dl"><dt>Adresse</dt><dd class="mono small">${esc(`${p.url}/api/homepage`)}</dd><dt>Jeton</dt><dd>${p.enabled ? T('créé') : T('pas de jeton')}</dd>
      <dt>Dernière lecture</dt><dd>${p.last_read ? ago(p.last_read) : T('<span class="muted">aucune depuis le démarrage du serveur</span>')}</dd></dl>
    ${isAdmin() ? `<div class="actions" style="margin-top:12px"><button class="btn ${p.enabled ? '' : 'primary'}" id="hp-new">${p.enabled ? T('Refaire le bloc à coller') : T('Créer le bloc à coller')}</button>${p.enabled ? T('<button class="btn danger" id="hp-del">Désactiver</button>') : ''}</div>` : ''}`;
  if ($('#hp-new', el)) $('#hp-new', el).onclick = async () => {
    if (p.enabled && !(await confirmBox(T('Refaire le bloc à coller'), T('Un nouveau jeton remplace l\'ancien : Homepage ne lira plus rien tant que son bloc n\'est pas remplacé.'), false))) return;
    const r = await run(() => api('POST', '/homepage/token'));
    const file = 'services.yaml', yaml = () => homepageYaml(url.value.trim().replace(/\/+$/, '') || p.url, r.token);
    const m = modal(T('Bloc pour Homepage'), T`<p style="margin-top:0">À ajouter dans ${file}, à copier maintenant : le jeton ne sera plus affiché. Il ne donne qu'un accès en lecture à ces compteurs et à cette liste.</p>
      <label>Adresse d'Homeostat, vue depuis Homepage<input type="url" id="hp-url" value="${esc(p.url)}" spellcheck="false" autocomplete="off"><span class="small muted hint">Si les compteurs restent à « - », Homepage ne joint pas cette adresse : mettez le nom ou l'adresse IP du serveur sur votre réseau.</span></label>
      <div class="cmd-head"><span class="mono small">${file}</span>${copyBtn(() => yaml())}</div><div class="cmd" id="hp-yaml" style="max-height:40vh;overflow:auto"></div>`, { wide: true, foot: T('<button class="btn primary" data-close>Fermer</button>') });
    const url = $('#hp-url', m.root), show = () => { $('#hp-yaml', m.root).textContent = yaml(); };
    url.oninput = show;
    show();
    again();
  };
  if ($('#hp-del', el)) $('#hp-del', el).onclick = async () => {
    if (!(await confirmBox(T('Désactiver Homepage'), T('Le jeton est révoqué : Homepage ne pourra plus lire ces compteurs.')))) return;
    await run(() => api('DELETE', '/homepage/token'), T('Jeton révoqué')); again();
  };
}

function portainerCard(el, list, again) {
  if (!isAdmin()) { el.remove(); return; }
  const row = (p) => T`<tr><td><b>${esc(p.name)}</b><div class="small muted mono">${esc(p.url)}</div></td><td>${p.host ? `<a href="#/hosts/${p.host_id}">${esc(p.host)}</a>` : T('<span class="muted">host supprimé</span>')}</td>
      <td>${!p.enabled ? pill('', '', T('Désactivé')) : p.last_error ? pill('err', 'circle-x', T('En erreur')) : pill('ok', 'circle-check', T('Activé'))}${p.enabled && p.last_error ? `<div class="small muted">${esc(p.last_error)}</div>` : ''}</td>
      <td class="nowrap">${p.version ? `${esc(p.version)}<div class="small muted">${plural(p.stacks, 'stack')}</div>` : '—'}</td><td class="small muted nowrap">${ago(p.last_ok)}</td>
      <td class="num nowrap"><button class="btn small" data-pc="${p.id}">Configurer</button> <button class="btn small" data-pt="${p.id}">Tester</button> <button class="btn small ${p.enabled ? 'danger' : ''}" data-po="${p.id}">${p.enabled ? T('Désactiver') : T('Activer')}</button></td></tr>`;
  el.innerHTML = T`<div class="panel-head"><div><h2>Portainer</h2><span class="small muted">Voit les nouvelles images des stacks déployées depuis Git, et demande à Portainer de les redéployer</span></div><button class="btn small" id="po-add">${ico('plus', 's')}Ajouter</button></div>
    ${list.length ? T`<div class="table-wrap"><table><thead><tr><th>Portainer</th><th>Host</th><th>État</th><th>Version</th><th>Dernier contact</th><th></th></tr></thead><tbody>${list.map(row).join('')}</tbody></table></div>` : T('<div class="empty">Aucun Portainer relié.</div>')}`;
  const of = (id) => list.find((p) => p.id === +id);
  $('#po-add', el).onclick = () => portainerForm(null, again);
  $$('[data-pc]', el).forEach((b) => (b.onclick = () => portainerForm(of(b.dataset.pc), again)));
  $$('[data-pt]', el).forEach((b) => (b.onclick = async () => {
    const p = of(b.dataset.pt);
    b.disabled = true;
    try {
      const r = await api('POST', '/integrations/portainer/test', { id: p.id, url: p.url, fingerprint: p.pinned });
      if (r.untrusted) toast(r.changed ? T('Le certificat a changé : ouvrez « Configurer » pour le vérifier') : T('Certificat non reconnu : ouvrez « Configurer » pour l\'accepter'), 'err');
      else toast(T`Portainer ${r.version} répond, clé acceptée`, 'ok');
    } catch (e) { toast(e.message, 'err'); }
    b.disabled = false;
  }));
  $$('[data-po]', el).forEach((b) => (b.onclick = async () => {
    const p = of(b.dataset.po);
    if (p.enabled && !(await confirmBox(T('Désactiver ce Portainer'), T`Homeostat ne contacte plus <b>${esc(p.name)}</b> et ne suit plus ses stacks. La clé et les réglages sont gardés.`, false))) return;
    const r = await run(() => api('POST', `/integrations/portainer/${p.id}/enable`, { enabled: !p.enabled }), p.enabled ? T('Portainer désactivé') : T('Portainer activé'));
    if (r.error) toast(r.error, 'err');
    again();
  }));
}

async function portainerForm(p, again) {
  const hosts = (await api('GET', '/hosts')).filter((h) => h.os === 'debian' && h.status === 'active');
  const m = modal(p ? T`Configurer ${p.name}` : T('Ajouter un Portainer'), T`<form id="po-form">
      <label>Nom<input name="name" required maxlength="60" value="${esc(p?.name || '')}"></label>
      <label>Host où il tourne<select name="host" required>${hosts.map((h) => `<option value="${h.id}" ${p?.host_id === h.id ? 'selected' : ''}>${esc(h.name)}</option>`).join('')}</select></label>
      <label>Adresse<input name="url" required placeholder="https://portainer.example.lan:9443" value="${esc(p?.url || '')}"></label>
      <label>Clé API<input name="key" type="password" autocomplete="new-password" placeholder="${p ? T('inchangée si vide') : ''}" ${p ? '' : 'required'}>
        <span class="muted small" style="font-weight:400">Dans Portainer : Mon compte, Jetons d'accès. Elle est chiffrée ici et n'est plus jamais affichée.</span></label>
      <div class="hidden" id="po-env"></div><div class="hidden" id="po-res" role="status" style="margin:14px 0 0"></div></form>`,
  { foot: T`${p ? T('<button class="btn danger" id="po-del" style="margin-right:auto">Supprimer</button>') : ''}<button class="btn" id="po-test">Tester</button><button class="btn primary" type="submit" form="po-form">Enregistrer</button>` });
  const f = $('#po-form', m.root), res = $('#po-res', f), envs = $('#po-env', f);
  // Rien n'est enregistré sans un essai réussi avec cette adresse, cette clé et ce certificat.
  let pin = p?.pinned || null, env = p?.env_id || 0, tested = null;
  const now = () => JSON.stringify([f.url.value.trim(), f.key.value, pin]);
  const show = (kind, html) => { res.className = `alert ${kind}`; res.innerHTML = html; };
  const test = async () => {
    if (!f.reportValidity()) return false;
    show('', T('Essai en cours…'));
    try {
      const r = await api('POST', '/integrations/portainer/test', { id: p?.id, url: f.url.value.trim(), key: f.key.value, fingerprint: pin });
      if (r.untrusted) {
        show('warn', T`<b>${r.changed ? T('Le certificat de ce Portainer a changé') : T('Certificat non reconnu')}</b><p>${r.changed ? T('Soit il a été renouvelé, soit quelqu\'un se fait passer pour lui.') : T('Portainer utilise par défaut un certificat auto-signé.')} La clé n'a pas été envoyée. Comparez cette empreinte SHA-256 avec celle que votre navigateur affiche pour la même adresse :</p><p class="mono small" style="overflow-wrap:anywhere">${esc(r.untrusted.replace('sha256:', ''))}</p><button type="button" class="btn small" id="po-pin">C'est la bonne, accepter ce certificat</button>`);
        $('#po-pin', res).onclick = () => { pin = r.untrusted; test(); };
        return false;
      }
      if (!r.environments.length) { show('error', T('Cette clé ne donne accès à aucun environnement Docker.')); return false; }
      if (!r.environments.some((e) => e.id === env)) env = r.environments[0].id;
      envs.className = r.environments.length > 1 ? '' : 'hidden';
      envs.innerHTML = T`<label>Environnement de ce host<select>${r.environments.map((e) => `<option value="${e.id}" ${e.id === env ? 'selected' : ''}>${esc(e.name)}</option>`).join('')}</select></label>`;
      $('select', envs).onchange = (e) => (env = +e.target.value);
      show('ok', T`Portainer ${esc(r.version)} répond, clé acceptée.${r.admin ? T('<br>C\'est la clé d\'un administrateur : elle donne tous les droits sur ce Portainer, donc sur la machine. Homeostat ne s\'en sert que pour lire les conteneurs et redéployer les stacks choisies.') : T('<br>Ce n\'est pas la clé d\'un administrateur : Homeostat ne verra que les stacks de ce compte.')}${/^http:/i.test(f.url.value.trim()) ? T('<br><b>Adresse en http : la clé circule en clair sur le réseau.</b>') : ''}`);
      tested = now();
      return true;
    } catch (e) { show('error', esc(e.message)); return false; }
  };
  $('#po-test', m.root).onclick = test;
  f.onsubmit = async (e) => {
    e.preventDefault();
    if (tested !== now() && !(await test())) return;
    const body = { name: f.name.value, url: f.url.value.trim(), key: f.key.value, fingerprint: pin, host_id: f.host.value, env_id: env };
    const r = await run(() => (p ? api('PUT', `/integrations/portainer/${p.id}`, body) : api('POST', '/integrations/portainer', body)), T('Portainer enregistré'));
    if (r.error) toast(r.error, 'err');
    m.close(); again();
  };
  if ($('#po-del', m.root)) $('#po-del', m.root).onclick = async () => {
    if (!(await confirmBox(T('Supprimer ce Portainer'), T`Sa clé et les réglages de ses stacks sont effacés d'Homeostat. Rien ne change dans <b>${esc(p.name)}</b> ni sur la machine.`))) return;
    await run(() => api('DELETE', `/integrations/portainer/${p.id}`), T('Portainer supprimé')); again();
  };
}

// ---------------------------------------------------------------------------
// Sauvegarde et restauration
// ---------------------------------------------------------------------------
async function backupPanel(el) {
  const b = await api('GET', '/backups');
  if (!el.isConnected) return;
  const c = b.config, st = b.state;
  const tzs = (S.settings && S.settings.timezones) || [T('Europe/Paris'), 'UTC'];
  const status = st.last_error ? T`<div class="alert error"><b>Dernière sauvegarde en échec</b>, ${ago(st.last_attempt)} : ${esc(st.last_error)}</div>`
    : st.last_ok ? `<p style="margin-top:0">${pill('ok', 'circle-check', T('Dernière sauvegarde'))} ${ago(st.last_ok)}</p>`
      : T('<div class="alert warn">Aucune sauvegarde pour le moment. Sans elle, un disque perdu oblige à réenrôler toutes les machines.</div>');
  el.innerHTML = T`<h2>Sauvegarde de la configuration</h2>${status}
    <p class="muted">Base, comptes, politiques, historique et autorité de certification des agents, dans un fichier chiffré.</p>
    <form id="bk-form">
      <label class="inline"><input type="checkbox" name="enabled" ${c.enabled ? 'checked' : ''}> Sauvegarder chaque jour</label>
      <div class="form-row" id="bk-when"><label>Heure<input type="time" name="time" value="${esc(c.time)}" required></label>
        <label>Fuseau horaire<input name="timezone" list="bk-tz" value="${esc(st.slot ? c.timezone : Intl.DateTimeFormat().resolvedOptions().timeZone || c.timezone)}" required></label></div>
      <datalist id="bk-tz">${tzs.map((t) => `<option value="${esc(t)}">`).join('')}</datalist>
      <div class="form-row"><label style="flex:3">Dossier sur le serveur<input name="dir" value="${esc(c.dir || '')}" placeholder="${esc(b.default_dir)}" spellcheck="false"></label>
        <label>Fichiers gardés<input type="number" name="keep" min="1" max="365" value="${c.keep}" required></label></div>
      ${b.dir_error ? `<div class="alert error">${esc(b.dir_error)}</div>` : b.same_disk && c.dir ? T('<div class="alert warn">Ce dossier est sur le même disque que le serveur. Si vous attendiez un partage réseau, il n\'est pas monté.</div>') : b.same_disk ? T('<p class="small muted">Ce dossier est sur le même disque que le serveur : si ce disque meurt, les sauvegardes aussi. Préférez un partage réseau monté sur le serveur, ou téléchargez-en une de temps en temps.</p>') : ''}
      <div id="bk-pw">${b.has_password ? T('<p class="small"><button class="link" type="button" id="bk-chg">Changer le mot de passe des sauvegardes</button></p>') : ''}</div>
      <div class="actions" style="justify-content:flex-start"><button class="btn primary">Enregistrer</button><button class="btn" type="button" id="bk-run" ${b.has_password ? '' : 'disabled'}>Sauvegarder maintenant</button><button class="btn" type="button" id="bk-imp">Importer une sauvegarde</button></div>
    </form>
    ${b.files.length ? T`<div class="table-wrap bk-files"><table><thead><tr><th>Sauvegarde</th><th>Version</th><th class="num">Taille</th><th></th></tr></thead><tbody>${b.files.map((x) => T`<tr><td>${fmtDate(x.created_at)}<div class="small muted">${esc(x.host)}</div></td><td class="muted">${esc(x.version)}</td><td class="num nowrap">${fmtSize(x.size)}</td>
      <td class="num nowrap"><a class="btn small" href="/api/backups/files/${encodeURIComponent(x.name)}" title="Télécharger" aria-label="Télécharger">${ico('download', 's')}</a> <button class="btn small" data-rst="${esc(x.name)}">Restaurer</button> <button class="btn small danger" data-bdel="${esc(x.name)}" title="Supprimer" aria-label="Supprimer">${ico('trash-2', 's')}</button></td></tr>`).join('')}</tbody></table></div>` : ''}`;
  const f = $('#bk-form', el), again = () => backupPanel(el);
  const askPw = () => {
    $('#bk-pw', el).innerHTML = T`<div class="form-row"><label>Mot de passe des sauvegardes<input type="password" name="password" autocomplete="new-password" minlength="12" required></label>
        <label>Confirmation<input type="password" name="password2" autocomplete="new-password" minlength="12" required></label></div>
      ${S.user.source === 'oidc' ? '' : T('<label>Mot de passe de votre compte<input type="password" name="account" autocomplete="current-password" required></label>')}
      <div class="alert warn">Notez-le ailleurs que sur ce serveur : sans lui, personne ne pourra ouvrir les sauvegardes.${b.has_password ? T(' Les fichiers déjà faits gardent l\'ancien.') : ''}</div>`;
  };
  if (!b.has_password) askPw(); else $('#bk-chg', el).onclick = askPw;
  const sync = () => $('#bk-when', el).classList.toggle('hidden', !f.enabled.checked);
  f.enabled.onchange = sync; sync();
  f.onsubmit = async (e) => {
    e.preventDefault();
    if (f.password && f.password.value !== f.password2.value) return toast(T('Les deux mots de passe ne correspondent pas'), 'err');
    const put = (accept_dir) => api('PUT', '/backups/config', { enabled: f.enabled.checked, time: f.time.value, timezone: f.timezone.value, dir: f.dir.value.trim() || null, keep: +f.keep.value,
      password: f.password ? f.password.value : null, account_password: f.account ? f.account.value : '', accept_dir });
    try { await put(false); } catch (x) {
      if (x.status !== 409) return toast(x.message, 'err');
      if (!(await confirmBox(T('Utiliser ce dossier quand même ?'), T`${esc(x.message)}<br><br>Vérifiez d\'abord que le bon partage est monté. Ne confirmez que si vous avez changé de disque ou vidé ce dossier.`))) return;
      await run(() => put(true));
    }
    toast(T('Sauvegarde réglée'), 'ok');
    again();
  };
  $('#bk-run', el).onclick = async (e) => {
    e.target.disabled = true; e.target.textContent = T('Sauvegarde en cours…');
    try { await run(() => api('POST', '/backups/run'), T('Sauvegarde terminée')); } catch { /* affiché */ }
    again();
  };
  $('#bk-imp', el).onclick = () => restoreModal(null);
  $$('[data-rst]', el).forEach((x) => (x.onclick = () => restoreModal(b.files.find((y) => y.name === x.dataset.rst))));
  $$('[data-bdel]', el).forEach((x) => (x.onclick = async () => {
    const y = b.files.find((z) => z.name === x.dataset.bdel);
    if (!(await confirmBox(T('Supprimer la sauvegarde'), T`Supprimer celle du <b>${fmtDate(y.created_at)}</b> ? Elle ne pourra pas être récupérée.`))) return;
    await run(() => api('DELETE', `/backups/files/${encodeURIComponent(y.name)}`), T('Sauvegarde supprimée')); again();
  }));
}

// Fichier et mot de passe, puis contenu et avertissement, puis redémarrage.
function restoreModal(file) {
  const m = modal(file ? T`Restaurer la sauvegarde du ${fmtDate(file.created_at)}` : T('Importer une sauvegarde'), T`<form id="rs-form">
      ${file ? '' : T('<label>Fichier .hbk<input type="file" name="file" accept=".hbk" required></label>')}
      <label>Mot de passe des sauvegardes<input type="password" name="password" autocomplete="off" required><span class="muted small" style="font-weight:400">Celui en vigueur quand elle a été faite</span></label>
      <div class="alert error hidden" id="rs-err"></div><p class="small muted" style="margin-bottom:0">Rien n'est modifié à cette étape : le fichier est vérifié, puis son contenu vous est montré.</p></form>`,
  { foot: T('<button class="btn" data-close>Annuler</button><button class="btn primary" id="rs-go" type="submit" form="rs-form">Vérifier</button>') });
  const f = $('#rs-form', m.root), go = $('#rs-go', m.root);
  f.onsubmit = async (e) => {
    e.preventDefault();
    const fail = (t) => { $('#rs-err', f).textContent = t; $('#rs-err', f).classList.remove('hidden'); go.disabled = false; go.textContent = T('Vérifier'); };
    go.disabled = true; go.textContent = T('Vérification…');
    try {
      if (!file) {
        const r = await fetch('/api/backups/import', { method: 'POST', credentials: 'same-origin', headers: { 'X-CSRF-Token': S.user.csrf }, body: f.file.files[0] });
        if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || T`HTTP ${r.status}`);
      }
      const s = await api('POST', '/backups/open', { name: file ? file.name : null, password: f.password.value });
      // Fenêtre fermée pendant la vérification : on abandonne.
      if (!f.isConnected) return api('DELETE', '/backups/restore').catch(() => {});
      restoreConfirm(s);
    } catch (x) { fail(x.message); }
  };
}

function restoreConfirm(s) {
  const m = modal(T('Remplacer la configuration actuelle ?'), T`<dl class="dl"><dt>Sauvegarde du</dt><dd>${fmtDate(s.created_at)} (${ago(s.created_at)})</dd><dt>Serveur</dt><dd>${esc(s.host)}, version ${esc(s.version)}</dd>
      <dt>Contenu</dt><dd>${plural(s.hosts, 'host')}</dd><dt>Comptes</dt><dd>${s.users.map(esc).join(', ')}</dd></dl>
    <div class="alert error" style="margin-top:14px"><b>Tout ce qui a changé depuis sera perdu</b> : hosts, groupes, politiques, comptes, historique. Les mots de passe et la double authentification redeviennent ceux de la sauvegarde.</div>
    ${s.lost_hosts.length ? T`<div class="alert warn"><b>${plural(s.lost_hosts.length, 'host')} à réenrôler ensuite</b>. Absents de cette sauvegarde : ${s.lost_hosts.map(esc).join(', ')}</div>` : ''}
    <p class="small muted">Le serveur redémarre et tout le monde est déconnecté. La configuration remplacée est gardée sur le serveur, dans un dossier <code>before-restore-…</code>.${s.config_differs ? T(' <code>server.toml</code> n\'est pas remplacé : celui de la sauvegarde, différent, est posé à côté des données sous le nom <code>server.toml.restored</code>.') : ''}</p>
    <label class="inline"><input type="checkbox" id="rc-ok"> J'ai compris, remplacer la configuration actuelle</label>`,
  { foot: T('<button class="btn" id="rc-no">Annuler</button><button class="btn danger solid" id="rc-go" disabled>Restaurer et redémarrer</button>') });
  // Fermée sans confirmer : la copie déchiffrée est effacée du serveur.
  const cancel = () => { m.close(); api('DELETE', '/backups/restore').catch(() => {}); };
  $('#rc-no', m.root).onclick = cancel;
  $('[data-close]', m.root).onclick = cancel;
  $('#rc-ok', m.root).onchange = (e) => { $('#rc-go', m.root).disabled = !e.target.checked; };
  $('#rc-go', m.root).onclick = async () => {
    await run(() => api('POST', '/backups/restore', { id: s.id }));
    clearInterval(S.timer); clearInterval(S.counts);
    $('#modal-root').innerHTML = T`<div class="modal-bg"><div class="modal"><div class="modal-head"><h2>Restauration en cours</h2></div><div class="modal-body"><p id="rw" style="margin:0">Le serveur redémarre, cette page se rechargera toute seule.</p></div></div></div>`;
    const t0 = Date.now();
    const wait = async () => {
      try { if ((await fetch('/healthz', { cache: 'no-store' })).ok) return location.reload(); } catch { /* pas encore revenu */ }
      if (Date.now() - t0 > 45000) $('#rw').textContent = T('Le serveur ne répond pas encore. Rechargez la page : si le navigateur signale un nouveau certificat, c\'est celui de la sauvegarde. Sinon, regardez le journal du service.');
      setTimeout(wait, 1500);
    };
    setTimeout(wait, 4000);
  };
}

// ---------------------------------------------------------------------------
// Paramètres
// ---------------------------------------------------------------------------
function agentsPanel(el, s) {
  const a = s.agents, rw = can('settings');
  el.innerHTML = T`<h2>Canal agents</h2><dl class="dl">
      <dt>Adresse principale</dt><dd class="mono">${esc(a.main)}</dd>
      ${rw ? '' : T`<dt>Secours</dt><dd class="mono">${a.fallbacks.map(esc).join('<br>') || T('aucune')}</dd>`}
      <dt>Empreinte CA</dt><dd class="mono small">${esc(s.ca_fingerprint)}</dd>
      <dt>SHA-256 cert. 7171</dt><dd class="mono small">${esc(s.server_cert_sha256)}</dd></dl>
    ${rw ? T`<form id="ad-form"><label>Adresses de secours<textarea name="list" rows="2" class="mono" spellcheck="false" placeholder="10.0.0.5">${esc(a.fallbacks.join('\n'))}</textarea><span class="muted small" style="font-weight:400">Une par ligne, IP ou nom, port facultatif. Utilisées quand l'adresse principale ne répond pas. Vide : seulement l'adresse principale.${a.automatic && a.detected ? T(' Actuellement, l\'IP détectée de ce serveur.') : ''}</span></label>
      <div class="actions" style="justify-content:flex-start"><button class="btn">Enregistrer</button>${a.automatic || !a.detected ? '' : T`<button class="btn" type="button" id="ad-auto">Reprendre l'IP détectée (${esc(a.detected)})</button>`}</div></form>` : ''}
    <p class="small muted">Nom ou IP, l'agent n'accepte que ce serveur : il vérifie sa CA interne, pas le certificat de l'interface web. L'adresse principale se change dans <code>server.toml</code> (<code>public_host</code>).</p>`;
  const save = async (fallbacks) => { await run(() => api('PUT', '/settings/addresses', { fallbacks }), T('Adresses enregistrées, transmises aux agents à leur prochain contact')); route(); };
  if ($('#ad-form')) $('#ad-form').onsubmit = (e) => { e.preventDefault(); save(e.target.list.value.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean)); };
  if ($('#ad-auto')) $('#ad-auto').onclick = () => save(null);
}

async function pageSettings() {
  const s = (S.settings = await api('GET', '/settings'));
  if (!s.auth) throw new Error(T('Droits insuffisants'));
  const a = s.auth;
  const MFA = [['none', T('Facultative, chacun choisit')], ['write', T('Obligatoire pour les comptes qui peuvent modifier')], ['all', T('Obligatoire pour tous')]];
  main().innerHTML = T`
    <div class="page-head"><div><h1>Paramètres</h1><div class="sub muted">Homeostat ${esc(s.version)}, démarré ${ago(s.started_at)}</div></div></div>
    <div class="grid half"><div class="stack">
      ${isAdmin() ? '<div class="panel" id="backup"></div>' : ''}
      <div class="panel" id="contacts"></div>
      <div class="panel"><h2>Agents disponibles au téléchargement</h2>${s.downloads.length ? `<table><tbody>${s.downloads.map((d) => `
        <tr><td class="mono">${isAdmin() ? `<a href="/downloads/${encodeURIComponent(d.name)}">${esc(d.name)}</a>` : esc(d.name)}</td><td class="num small muted">${fmtSize(d.size)}</td></tr>`).join('')}</tbody></table>`
        : T`<div class="alert warn">Aucun binaire agent dans ${esc(s.paths?.downloads_dir || 'downloads_dir')}. Les scripts d'installation en ont besoin (voir docs/TECHNIQUE.md).</div>`}</div>
    </div><div class="stack">
      <div class="panel" id="agents"></div>
      <div class="panel"><h2>Authentification</h2>
        <label>Double authentification${isAdmin() ? `<select id="mfa-req">${MFA.map(([k, l]) => `<option value="${k}" ${k === s.mfa_required ? 'selected' : ''}>${l}</option>`).join('')}</select>` : `<span class="muted" style="font-weight:400">${MFA.find(([k]) => k === s.mfa_required)[1]}</span>`}</label>
        <dl class="dl">
        <dt>Comptes locaux</dt><dd>${a.local ? T('<span class="pill ok">activés</span>') : T('<span class="pill">désactivés</span>')}</dd>
        <dt>LDAP / AD</dt><dd>${a.ldap.enabled ? T`<span class="pill ok">activé</span> <span class="mono small">${esc(a.ldap.url)}</span>` : T('<span class="pill">désactivé</span>')}</dd>
        <dt>OIDC</dt><dd>${a.oidc.enabled ? T`<span class="pill ok">activé</span> <span class="mono small">${esc(a.oidc.issuer)}</span>` : T('<span class="pill">désactivé</span>')}</dd>
        <dt>Webhook de server.toml</dt><dd>${s.notify.webhook ? T`<span class="pill ok">activé</span> <span class="small muted">${s.notify.on_failure ? T('échecs') : ''}${s.notify.on_success ? T(' + succès') : ''}</span>` : T('<span class="pill">désactivé</span>')}</dd></dl>
        <p class="small muted">Annuaire, SSO et webhook se règlent dans <code>server.toml</code>, sections <code>[auth.ldap]</code>, <code>[auth.oidc]</code>, <code>[notify]</code>.</p></div>
    </div></div>
    ${s.paths ? T`<div class="panel"><h2>Chemins</h2><dl class="dl"><dt>Données</dt><dd class="mono">${esc(s.paths.data_dir)}</dd>
      <dt>Journaux</dt><dd class="mono">${esc(s.paths.log_dir)}</dd><dt>Téléchargements</dt><dd class="mono">${esc(s.paths.downloads_dir)}</dd></dl></div>` : ''}`;
  agentsPanel($('#agents'), s);
  const req = $('#mfa-req');
  if (req) req.onchange = async () => {
    const self = !S.user.mfa && S.user.source !== 'oidc';
    if (req.value !== 'none' && !(await confirmBox(T('Imposer la double authentification'), T`Les comptes concernés ne pourront plus rien faire avant de l'avoir activée.${self ? T(' <b>Le vôtre aussi</b> : préparez votre téléphone.') : ''}`, false))) { req.value = s.mfa_required; return; }
    await run(() => api('PUT', '/settings/mfa', { required: req.value }), T('Réglage enregistré'));
    S.user = await api('GET', '/auth/me');
    if (S.user.must_setup_mfa) await forceMfaSetup();
    route();
  };
  const show = (fn, sel) => fn($(sel)).catch((e) => toast(e.message, 'err'));
  show(contactsPanel, '#contacts');
  if (isAdmin()) show(backupPanel, '#backup');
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
