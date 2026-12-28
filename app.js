import { createClient } from 'https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2/+esm';

const cfg = window.LAMMA_CONFIG || {};
const sb = createClient(cfg.supabaseUrl, cfg.supabaseAnonKey, {
  auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: false },
});

const state = {
  user: null,
  profile: null,
  rooms: [],
  room: null,
  members: [],
  messages: [],           // {id, sender_id, body, image_path, created_at, _state}
  pendingJoin: null,
  channel: null,
  signed: new Map(),      // image path -> {url, exp}
  previewBlob: null,
  refreshing: false,
  lastDay: null,
};

const $ = (id) => document.getElementById(id);
const el = {
  boot: $('boot'),
  name: $('name-screen'),
  nameForm: $('name-form'),
  nameInput: $('name-input'),
  nameError: $('name-error'),
  home: $('home-screen'),
  roomList: $('room-list'),
  emptyState: $('empty-state'),
  offline: $('offline-banner'),
  chat: $('chat-screen'),
  chatTitle: $('chat-title'),
  chatSubtitle: $('chat-subtitle'),
  chatAvatar: $('chat-avatar'),
  messages: $('messages'),
  composer: $('composer'),
  messageInput: $('message-input'),
  sendBtn: $('btn-send'),
  fileInput: $('file-input'),
  preview: $('image-preview'),
  previewImg: $('preview-img'),
  backdrop: $('sheet-backdrop'),
  sheetMenu: $('sheet-menu'),
  sheetInvite: $('sheet-invite'),
  sheetJoin: $('sheet-join'),
  sheetGroup: $('sheet-group'),
  inviteCode: $('invite-code'),
  inviteTitle: $('invite-title'),
  inviteNote: $('invite-note'),
  joinForm: $('join-form'),
  joinInput: $('join-input'),
  joinError: $('join-error'),
  groupForm: $('group-form'),
  groupInput: $('group-input'),
  groupError: $('group-error'),
  toast: $('toast'),
  login: $('login-screen'),
  loginForm: $('login-form'),
  loginPhone: $('login-phone'),
  loginPass: $('login-pass'),
  loginError: $('login-error'),
  phoneInput: $('phone-input'),
  passInput: $('pass-input'),
  sheetSecure: $('sheet-secure'),
  secureForm: $('secure-form'),
  securePhone: $('secure-phone'),
  securePass: $('secure-pass'),
  secureError: $('secure-error'),
  sheetSettings: $('sheet-settings'),
  settingsName: $('settings-name'),
  settingsPhone: $('settings-phone'),
  pwForm: $('pw-form'),
  pwCurrent: $('pw-current'),
  pwNew: $('pw-new'),
  pwError: $('pw-error'),
  recovery: $('recovery-screen'),
  recoveryForm: $('recovery-form'),
  recPhone: $('rec-phone'),
  recCodeInput: $('rec-code-input'),
  recNewPass: $('rec-newpass'),
  recoveryError: $('recovery-error'),
  sheetRecCode: $('sheet-recovery-code'),
  recCode: $('rec-code'),
  recStatus: $('rec-status'),
};

/* ------------------------------------------------------------ accounts */

const PHONE_DOMAIN = 'phone.lamma.app';

// Accepts 01012345678, +201012345678, 00201012345678, 201012345678, with spaces or dashes.
function normalizePhone(raw) {
  let d = String(raw || '').replace(/[^0-9]/g, '');
  if (!d) return null;
  if (d.startsWith('00')) d = d.slice(2);
  if (d.length === 11 && d.startsWith('0')) d = '20' + d.slice(1);
  else if (d.length === 10 && d.startsWith('1')) d = '20' + d;
  else if (d.length === 12 && d.startsWith('20')) d = d;
  else if (d.length === 13 && d.startsWith('200')) d = '20' + d.slice(3);
  if (!/^20(10|11|12|15)[0-9]{8}$/.test(d)) return null;
  return d;
}

function phoneEmail(digits) { return digits + '@' + PHONE_DOMAIN; }

const REC_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

function newRecoveryCode() {
  const bytes = crypto.getRandomValues(new Uint8Array(8));
  let out = '';
  for (const b of bytes) out += REC_ALPHABET[b % REC_ALPHABET.length];
  return out;
}

function prettyCode(code) {
  return code.slice(0, 4) + '-' + code.slice(4);
}

async function issueRecoveryCode() {
  const code = newRecoveryCode();
  const { error } = await sb.rpc('set_recovery_code', { p_code: code });
  if (error) { console.error(error); toast('مش عارفين نعمل كود الاستعادة — جرّب تاني'); return null; }
  return code;
}

function showRecoveryCode(code) {
  el.recCode.textContent = prettyCode(code);
  openSheet(el.sheetRecCode);
}

function displayPhone(digits) {
  if (!digits) return '';
  return '0' + digits.slice(2);
}

function currentPhoneDigits() {
  const email = (state.user && state.user.email) || '';
  const at = email.indexOf('@' + PHONE_DOMAIN);
  return at > 0 ? email.slice(0, at) : null;
}

function authErrorText(error) {
  const m = (error && (error.message || error.error_description)) || '';
  const code = (error && error.code) || '';
  if (/already registered|already been registered|email_exists|User already registered/i.test(m) || code === 'user_already_exists') {
    return 'الرقم دا معمول بيه حساب بالفعل — ادخل بيه من «عندك حساب؟ ادخل»';
  }
  if (/Invalid login credentials|invalid_credentials/i.test(m)) return 'الرقم أو كلمة السر غلط';
  if (/Password should be at least|weak_password/i.test(m)) return 'كلمة السر قصيرة — 8 حروف على الأقل';
  if (/For security purposes/i.test(m)) return 'استنى ثانية وجرّب تاني';
  return 'حصلت مشكلة — جرّب تاني';
}

async function signUpWithPhone({ name, phone, password }) {
  const digits = normalizePhone(phone);
  if (!digits) return { error: 'الرقم مش صح — اكتبه زي 01012345678' };
  if ((password || '').length < 8) return { error: 'كلمة السر لازم 8 حروف على الأقل' };

  // upgrading an anonymous session keeps the same user id, so profile and rooms stay
  const { error: upErr } = await sb.auth.updateUser({ email: phoneEmail(digits), password });
  if (upErr) return { error: authErrorText(upErr) };

  const { data: sess } = await sb.auth.getSession();
  state.user = sess.session.user;
  state.isAnonymous = false;

  let createdNew = false;
  if (!state.profile) {
    const { data, error } = await sb.from('profiles')
      .insert({ id: state.user.id, display_name: name })
      .select('id, display_name').single();
    if (error && error.code !== '23505') return { error: 'مش عارفين نحفظ الاسم — جرّب تاني' };
    if (data) state.profile = data; else await loadProfile();
    createdNew = true;
  } else if (name && name !== state.profile.display_name) {
    await sb.from('profiles').update({ display_name: name }).eq('id', state.user.id);
    state.profile = { ...state.profile, display_name: name };
  }
  return { ok: true, createdNew };
}

async function signInWithPhone({ phone, password }) {
  const digits = normalizePhone(phone);
  if (!digits) return { error: 'الرقم مش صح — اكتبه زي 01012345678' };
  await sb.auth.signOut();
  const { data, error } = await sb.auth.signInWithPassword({ email: phoneEmail(digits), password });
  if (error) return { error: authErrorText(error) };
  state.user = data.user;
  state.isAnonymous = false;
  await loadProfile();
  return { ok: true };
}

/* ------------------------------------------------------------------ utils */

function show(screen) {
  for (const s of [el.boot, el.name, el.home, el.chat, el.recovery]) s.classList.add('hidden');
  screen.classList.remove('hidden');
}

let toastTimer;
function toast(msg) {
  el.toast.textContent = msg;
  el.toast.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.toast.classList.add('hidden'), 2600);
}

function initials(name) {
  const t = (name || '?').trim();
  return t ? t.slice(0, 2) : '?';
}

function hueFor(text) {
  let h = 0;
  for (const ch of text || '') h = (h * 31 + ch.charCodeAt(0)) % 360;
  return h;
}

function avatarColor(seed) {
  const h = hueFor(seed);
  return `linear-gradient(160deg, hsl(${h} 45% 42%), hsl(${(h + 28) % 360} 52% 34%))`;
}

function timeShort(iso) {
  const d = new Date(iso);
  return d.toLocaleTimeString('ar-EG', { hour: 'numeric', minute: '2-digit' });
}

function dayLabel(iso) {
  const d = new Date(iso);
  const today = new Date();
  const y = new Date(); y.setDate(today.getDate() - 1);
  const same = (a, b) => a.toDateString() === b.toDateString();
  if (same(d, today)) return 'النهاردة';
  if (same(d, y)) return 'امبارح';
  return d.toLocaleDateString('ar-EG', { day: 'numeric', month: 'long', year: 'numeric' });
}

function relativeDay(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  const today = new Date();
  if (d.toDateString() === today.toDateString()) return timeShort(iso);
  const y = new Date(); y.setDate(today.getDate() - 1);
  if (d.toDateString() === y.toDateString()) return 'امبارح';
  return d.toLocaleDateString('ar-EG', { day: 'numeric', month: 'numeric' });
}

function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function randomId() {
  return (crypto.randomUUID && crypto.randomUUID()) ||
    'tmp-' + Date.now() + '-' + Math.random().toString(16).slice(2);
}

/* ---------------------------------------------------------------- auth */

async function boot() {
  show(el.boot);
  try {
    let { data: { session } } = await sb.auth.getSession();
    if (!session) {
      const { data, error } = await sb.auth.signInAnonymously();
      if (error) throw error;
      session = data.session;
    }
    state.user = session.user;
    state.isAnonymous = !!session.user.is_anonymous;
    await loadProfile();
  } catch (err) {
    console.error(err);
    toast('حصلت مشكلة في الاتصال — جرّب تحديث الصفحة');
    show(el.boot);
    return;
  }
  route();
}

async function loadProfile() {
  const { data, error } = await sb.from('profiles')
    .select('id, display_name').eq('id', state.user.id).maybeSingle();
  if (error) { console.error(error); return; }
  state.profile = data || null;
}

function route() {
  const hash = location.hash || '';
  const m = hash.match(/^#\/join\/([A-Za-z0-9]+)/);
  if (m) state.pendingJoin = m[1].toLowerCase();

  if (!state.profile) {
    show(el.name);
    el.nameInput.focus();
    return;
  }
  if (state.isAnonymous) {
    openHome();
    openSheet(el.sheetSecure);
    return;
  }
  if (state.pendingJoin) {
    const code = state.pendingJoin;
    state.pendingJoin = null;
    history.replaceState(null, '', location.pathname + location.search);
    joinWithCode(code);
    return;
  }
  openHome();
}

el.nameForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const name = el.nameInput.value.trim();
  el.nameError.classList.add('hidden');
  if (name.length < 2) {
    el.nameError.textContent = 'اكتب اسم من حرفين على الأقل';
    el.nameError.classList.remove('hidden');
    return;
  }
  const btn = el.nameForm.querySelector('button');
  btn.disabled = true;
  const res = await signUpWithPhone({ name, phone: el.phoneInput.value, password: el.passInput.value });
  btn.disabled = false;
  if (res.error) {
    el.nameError.textContent = res.error;
    el.nameError.classList.remove('hidden');
    return;
  }
  el.passInput.value = '';
  if (res.createdNew) {
    const code = await issueRecoveryCode();
    if (code) { route(); showRecoveryCode(code); return; }
  }
  route();
});

$('btn-go-login').addEventListener('click', () => {
  show(el.login);
  el.loginPhone.focus();
});

$('btn-go-signup').addEventListener('click', () => {
  show(el.name);
  el.nameInput.focus();
});

el.loginForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  el.loginError.classList.add('hidden');
  const btn = el.loginForm.querySelector('button');
  btn.disabled = true;
  const res = await signInWithPhone({ phone: el.loginPhone.value, password: el.loginPass.value });
  btn.disabled = false;
  if (res.error) {
    el.loginError.textContent = res.error;
    el.loginError.classList.remove('hidden');
    return;
  }
  el.loginPass.value = '';
  route();
});

$('btn-forgot').addEventListener('click', () => {
  el.recoveryError.classList.add('hidden');
  show(el.recovery);
  el.recPhone.value = el.loginPhone.value || '';
  el.recPhone.focus();
});

$('btn-rec-back').addEventListener('click', () => {
  show(el.login);
  el.loginPhone.focus();
});

$('btn-rec-copy').addEventListener('click', async () => {
  const text = el.recCode.textContent;
  try { await navigator.clipboard.writeText(text); toast('اتنسخ الكود'); }
  catch { toast('انسخ الكود من فوق'); }
});

$('btn-rec-done').addEventListener('click', closeSheets);

$('btn-rec-gen').addEventListener('click', async () => {
  const has = !el.recStatus.textContent.includes('مفيش');
  if (has && !confirm('كود جديد هيلغي القديم. متأكد؟')) return;
  const code = await issueRecoveryCode();
  if (!code) return;
  el.recStatus.textContent = 'مفعّل';
  closeSheets();
  showRecoveryCode(code);
});

el.recoveryForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  el.recoveryError.classList.add('hidden');
  const digits = normalizePhone(el.recPhone.value);
  if (!digits) {
    el.recoveryError.textContent = 'الرقم مش صح — اكتبه زي 01012345678';
    el.recoveryError.classList.remove('hidden');
    return;
  }
  if (el.recNewPass.value.length < 8) {
    el.recoveryError.textContent = 'كلمة السر الجديدة لازم 8 حروف على الأقل';
    el.recoveryError.classList.remove('hidden');
    return;
  }
  const btn = el.recoveryForm.querySelector('button');
  btn.disabled = true;
  const { data: status, error } = await sb.rpc('reset_password_with_code', {
    p_phone: digits,
    p_code: el.recCodeInput.value.replace(/[^A-Za-z0-9]/g, ''),
    p_new_password: el.recNewPass.value,
  });
  if (error || status !== 'ok') {
    btn.disabled = false;
    el.recoveryError.textContent =
      status === 'too_many_attempts' ? 'محاولات كتير غلط — استنى ربع ساعة وجرّب تاني'
      : status === 'no_recovery_code' ? 'الحساب دا معملش كود استعادة — كلّم مسؤول التطبيق'
      : status === 'weak_password' ? 'كلمة السر قصيرة — 8 حروف على الأقل'
      : 'الكود أو الرقم مش صح';
    el.recoveryError.classList.remove('hidden');
    if (error) console.error(error);
    return;
  }
  const res = await signInWithPhone({ phone: digits, password: el.recNewPass.value });
  btn.disabled = false;
  if (res.error) {
    el.recoveryError.textContent = 'اتغيرت كلمة السر — ادخل بيها من شاشة الدخول';
    el.recoveryError.classList.remove('hidden');
    show(el.login);
    return;
  }
  el.recoveryError.classList.add('hidden');
  el.recCodeInput.value = '';
  el.recNewPass.value = '';
  toast('اتغيرت كلمة السر ودخلت');
  route();
});

el.secureForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  el.secureError.classList.add('hidden');
  const btn = el.secureForm.querySelector('button[type="submit"]');
  btn.disabled = true;
  const res = await signUpWithPhone({
    name: state.profile ? state.profile.display_name : '',
    phone: el.securePhone.value,
    password: el.securePass.value,
  });
  btn.disabled = false;
  if (res.error) {
    el.secureError.textContent = res.error;
    el.secureError.classList.remove('hidden');
    return;
  }
  el.securePass.value = '';
  closeSheets();
  toast('اتثبت الحساب — محادثاتك زي ما هي');
});

$('btn-secure-later').addEventListener('click', closeSheets);

/* --------------------------------------------------------------- home */

async function openHome() {
  show(el.home);
  const anonBanner = $('anon-banner');
  if (anonBanner) anonBanner.classList.toggle('hidden', !state.isAnonymous);
  subscribeRealtime();
  await refreshRooms();
}

let refreshTimer;
function refreshRoomsSoon() {
  clearTimeout(refreshTimer);
  refreshTimer = setTimeout(refreshRooms, 400);
}

async function refreshRooms() {
  if (state.refreshing) return;
  state.refreshing = true;
  try {
    const { data, error } = await sb.rpc('room_overview');
    if (error) throw error;
    state.rooms = data || [];
    renderRooms();
  } catch (err) {
    console.error(err);
  } finally {
    state.refreshing = false;
  }
}

function roomDisplay(room) {
  if (room.kind === 'group') return { title: room.title || 'مجموعة', seed: 'g:' + room.room_id };
  const others = (room.member_names || []).filter((_, i) =>
    (room.member_ids || [])[i] !== state.user.id);
  const name = others[0] || 'محادثة';
  return { title: name, seed: 'u:' + ((room.member_ids || []).find(id => id !== state.user.id) || name) };
}

function renderRooms() {
  const list = state.rooms.filter(r => r.last_at || r.kind === 'group');
  el.roomList.innerHTML = '';
  if (!state.rooms.length) {
    el.emptyState.classList.remove('hidden');
    el.roomList.classList.add('hidden');
    return;
  }
  el.emptyState.classList.add('hidden');
  el.roomList.classList.remove('hidden');

  const sorted = [...state.rooms].sort((a, b) => {
    const ta = a.last_at ? new Date(a.last_at).getTime() : 0;
    const tb = b.last_at ? new Date(b.last_at).getTime() : 0;
    return tb - ta;
  });

  for (const room of sorted) {
    const { title, seed } = roomDisplay(room);
    const preview = room.last_body
      ? (room.last_sender_id === state.user.id ? 'إنت: ' : (room.kind === 'group' && room.last_sender_name ? room.last_sender_name + ': ' : '')) + room.last_body
      : (room.last_has_image ? '📷 صورة' : (room.kind === 'group' ? 'مجموعة جديدة — ابعت الكود لأصحابك' : 'ابدأ الكلام'));

    const div = document.createElement('div');
    div.className = 'room';
    div.dataset.room = room.room_id;
    div.innerHTML = `
      <div class="avatar" style="background:${avatarColor(seed)}">${esc(initials(title))}</div>
      <div class="room-main">
        <div class="room-top">
          <span class="room-name">${esc(title)}</span>
          <span class="room-time">${room.last_at ? esc(relativeDay(room.last_at)) : ''}</span>
        </div>
        <div class="room-preview">${esc(preview).slice(0, 120)}</div>
      </div>
      ${room.unread > 0 ? `<div class="badge">${room.unread}</div>` : ''}
    `;
    div.addEventListener('click', () => openRoom(room.room_id));
    el.roomList.appendChild(div);
  }
}

/* -------------------------------------------------------------- sheets */

function openSheet(sheet) {
  el.backdrop.classList.remove('hidden');
  sheet.classList.remove('hidden');
}
function closeSheets() {
  el.backdrop.classList.add('hidden');
  for (const s of [el.sheetMenu, el.sheetInvite, el.sheetJoin, el.sheetGroup, el.sheetSecure, el.sheetSettings, el.sheetRecCode]) s.classList.add('hidden');
}
el.backdrop.addEventListener('click', closeSheets);

$('fab').addEventListener('click', () => openSheet(el.sheetMenu));
$('btn-empty-invite').addEventListener('click', () => openInvite());

el.sheetMenu.addEventListener('click', async (e) => {
  const item = e.target.closest('.sheet-item');
  if (!item) return;
  const action = item.dataset.action;
  closeSheets();
  if (action === 'invite') openInvite();
  if (action === 'join') openSheet(el.sheetJoin);
  if (action === 'group') openSheet(el.sheetGroup);
});

let currentInvite = null;   // {code, link, title, note}

async function openInvite() {
  if (state.room && state.room.kind === 'group') {
    const code = state.room.invite_code;
    showInvite({
      code,
      link: inviteLink(code),
      title: 'دعوة للمجموعة',
      note: 'ابعت الكود أو اللينك لأصحابك، وأول ما يدخلوا هيلاقوا المجموعة عندهم.',
    });
    return;
  }
  const { data, error } = await sb.rpc('my_invite_code');
  if (error) { toast('مش عارفين نجيب الكود — جرّب تاني'); console.error(error); return; }
  showInvite({
    code: data,
    link: inviteLink(data),
    title: 'كود الدعوة بتاعك',
    note: 'ابعت الكود أو اللينك لصاحبك، وأول ما يدخل هتفتح بينكم محادثة.',
  });
}

function inviteLink(code) {
  return `${location.origin}${location.pathname}#/join/${code}`;
}

function showInvite({ code, link, title, note }) {
  currentInvite = { code, link };
  el.inviteTitle.textContent = title;
  el.inviteNote.textContent = note;
  el.inviteCode.textContent = code;
  openSheet(el.sheetInvite);
}

$('btn-copy-link').addEventListener('click', async () => {
  if (!currentInvite) return;
  try {
    await navigator.clipboard.writeText(currentInvite.link);
    toast('اتنسخ اللينك');
  } catch {
    const ta = document.createElement('textarea');
    ta.value = currentInvite.link;
    document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); toast('اتنسخ اللينك'); }
    catch { toast('انسخ اللينك من الكود فوق'); }
    ta.remove();
  }
});

$('btn-share-link').addEventListener('click', async () => {
  if (!currentInvite) return;
  const text = `تعالى على لمّة — كود الدعوة: ${currentInvite.code}\n${currentInvite.link}`;
  if (navigator.share) {
    try { await navigator.share({ title: 'لمّة', text }); return; } catch {}
  }
  try { await navigator.clipboard.writeText(text); toast('اتنسخ الكود واللينك'); }
  catch { toast('انسخ الكود من فوق'); }
});

el.joinForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const code = el.joinInput.value.trim().toLowerCase();
  el.joinError.classList.add('hidden');
  if (!code) return;
  const btn = el.joinForm.querySelector('button');
  btn.disabled = true;
  const roomId = await redeem(code);
  btn.disabled = false;
  if (roomId) {
    closeSheets();
    el.joinInput.value = '';
    await refreshRooms();
    openRoom(roomId);
  }
});

async function redeem(code) {
  const { data, error } = await sb.rpc('join_with_code', { p_code: code });
  if (error) {
    const msg = (error.message || '').includes('code_not_found') ? 'الكود غلط أو مش موجود'
      : (error.message || '').includes('own_code') ? 'دا كودك إنت — ابعته لصاحبك'
      : 'مش عارفين ننضم — جرّب تاني';
    el.joinError.textContent = msg;
    el.joinError.classList.remove('hidden');
    console.error(error);
    return null;
  }
  return data;
}

async function joinWithCode(code) {
  show(el.boot);
  const roomId = await redeem(code);
  if (!roomId) { openHome(); openSheet(el.sheetJoin); el.joinInput.value = code; return; }
  await refreshRooms();
  openRoom(roomId);
}

el.groupForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const name = el.groupInput.value.trim();
  el.groupError.classList.add('hidden');
  if (!name) return;
  const btn = el.groupForm.querySelector('button');
  btn.disabled = true;
  const { data, error } = await sb.rpc('create_group', { p_name: name });
  btn.disabled = false;
  if (error) {
    el.groupError.textContent = 'مش عارفين نعمل المجموعة — جرّب تاني';
    el.groupError.classList.remove('hidden');
    console.error(error);
    return;
  }
  el.groupInput.value = '';
  closeSheets();
  await refreshRooms();
  await openRoom(data);
  openInvite();
});

/* ---------------------------------------------------------------- chat */

async function openRoom(roomId) {
  let room = state.rooms.find(r => r.room_id === roomId);
  if (!room) { await refreshRooms(); room = state.rooms.find(r => r.room_id === roomId); }
  state.room = room || { room_id: roomId, kind: 'direct', member_ids: [], member_names: [] };
  state.messages = [];
  el.messages.innerHTML = '';
  renderChatHeader();
  show(el.chat);
  el.messageInput.value = '';
  autoGrow();

  const { data, error } = await sb.from('messages')
    .select('id, room_id, sender_id, body, image_path, created_at')
    .eq('room_id', roomId)
    .order('created_at', { ascending: false })
    .limit(120);
  if (error) { console.error(error); toast('مش عارفين نجيب الرسايل'); return; }

  state.messages = (data || []).slice().reverse().map(m => ({ ...m, _state: 'sent' }));
  await ensureSignedUrls(state.messages);
  renderMessages(true);
  markRead();
  requestAnimationFrame(() => { el.messages.scrollTop = el.messages.scrollHeight; });
  el.messageInput.focus();
}

function renderChatHeader() {
  const room = state.room;
  const { title, seed } = roomDisplay(room);
  el.chatTitle.textContent = title;
  el.chatAvatar.textContent = initials(title);
  el.chatAvatar.style.background = avatarColor(seed);
  if (room.kind === 'group') {
    const count = (room.member_ids || []).length || 1;
    el.chatSubtitle.textContent = count === 1 ? 'عضو واحد' : count === 2 ? 'عضوان' : count <= 10 ? `${count} أعضاء` : `${count} عضو`;
  } else {
    el.chatSubtitle.textContent = 'محادثة خاصة';
  }
}

async function markRead() {
  if (!state.room) return;
  const { error } = await sb.from('room_members')
    .update({ last_read_at: new Date().toISOString() })
    .eq('room_id', state.room.room_id)
    .eq('user_id', state.user.id);
  if (error) console.error(error);
  const r = state.rooms.find(x => x.room_id === state.room.room_id);
  if (r) r.unread = 0;
}

async function ensureSignedUrls(list) {
  const paths = [...new Set(list.filter(m => m.image_path).map(m => m.image_path))]
    .filter(p => {
      const c = state.signed.get(p);
      return !c || c.exp < Date.now() + 60000;
    });
  if (!paths.length) return;
  const { data, error } = await sb.storage.from('chat-images').createSignedUrls(paths, 3600 * 6);
  if (error) { console.error(error); return; }
  for (const item of data || []) {
    if (item.signedUrl && item.path) state.signed.set(item.path, { url: item.signedUrl, exp: Date.now() + 3600 * 1000 * 5.5 });
  }
}

function senderName(senderId) {
  const idx = (state.room.member_ids || []).indexOf(senderId);
  if (idx >= 0 && state.room.member_names) return state.room.member_names[idx];
  if (senderId === state.user.id) return state.profile ? state.profile.display_name : 'إنت';
  return 'عضو';
}

function renderMessages(scroll) {
  el.messages.innerHTML = '';
  let lastDay = null;
  state.lastDay = null;
  for (const m of state.messages) {
    const day = dayLabel(m.created_at);
    if (day !== lastDay) {
      const d = document.createElement('div');
      d.className = 'msg-day';
      d.textContent = day;
      el.messages.appendChild(d);
      lastDay = day;
      state.lastDay = day;
    }
    el.messages.appendChild(messageNode(m));
  }
  if (scroll) requestAnimationFrame(() => { el.messages.scrollTop = el.messages.scrollHeight; });
}

function messageNode(m) {
  const mine = m.sender_id === state.user.id;
  const row = document.createElement('div');
  row.className = 'msg-row ' + (mine ? 'mine' : 'theirs');
  row.dataset.id = m.id;

  const bubble = document.createElement('div');
  bubble.className = 'bubble';

  if (!mine && state.room.kind === 'group') {
    const s = document.createElement('div');
    s.className = 'sender';
    s.textContent = senderName(m.sender_id);
    bubble.appendChild(s);
  }

  if (m.image_path) {
    const img = document.createElement('img');
    img.className = 'msg-img';
    img.alt = 'صورة';
    const signed = state.signed.get(m.image_path);
    if (signed) img.src = signed.url;
    else {
      img.style.minHeight = '120px';
      sb.storage.from('chat-images').createSignedUrl(m.image_path, 3600 * 6).then(({ data }) => {
        if (data && data.signedUrl) {
          state.signed.set(m.image_path, { url: data.signedUrl, exp: Date.now() + 3600 * 1000 * 5.5 });
          img.src = data.signedUrl;
        }
      });
    }
    img.addEventListener('click', () => {
      if (img.src) window.open(img.src, '_blank');
    });
    bubble.appendChild(img);
  }

  if (m.body) {
    const b = document.createElement('div');
    b.className = 'body';
    b.textContent = m.body;
    bubble.appendChild(b);
  }

  const meta = document.createElement('div');
  meta.className = 'meta';
  const time = document.createElement('span');
  time.textContent = timeShort(m.created_at);
  meta.appendChild(time);
  if (mine) {
    const st = document.createElement('span');
    st.className = 'state ' + (m._state || 'sent');
    st.textContent = m._state === 'sending' ? '⏳' : m._state === 'failed' ? '⚠ فشلت — اضغط للإعادة' : '✓';
    if (m._state === 'failed') st.addEventListener('click', () => retryMessage(m));
    meta.appendChild(st);
  }
  bubble.appendChild(meta);
  row.appendChild(bubble);
  return row;
}

function appendMessage(m) {
  state.messages.push(m);
  const nearBottom = el.messages.scrollHeight - el.messages.scrollTop - el.messages.clientHeight < 160;
  const day = dayLabel(m.created_at);
  if (state.lastDay !== day) {
    const d = document.createElement('div');
    d.className = 'msg-day';
    d.textContent = day;
    el.messages.appendChild(d);
    state.lastDay = day;
  }
  el.messages.appendChild(messageNode(m));
  if (nearBottom) el.messages.scrollTop = el.messages.scrollHeight;
}

function replaceMessage(id, next) {
  const i = state.messages.findIndex(m => m.id === id);
  if (i >= 0) state.messages[i] = next;
  const old = el.messages.querySelector(`[data-id="${CSS.escape(id)}"]`);
  if (old) old.replaceWith(messageNode(next));
}

/* ------------------------------------------------------------- sending */

el.composer.addEventListener('submit', async (e) => {
  e.preventDefault();
  const body = el.messageInput.value.trim();
  if (!body || !state.room) return;
  el.messageInput.value = '';
  autoGrow();
  await sendMessage({ body });
});

async function sendMessage({ body, imagePath }) {
  if (!state.room) return;
  const temp = {
    id: randomId(),
    room_id: state.room.room_id,
    sender_id: state.user.id,
    body: body || null,
    image_path: imagePath || null,
    created_at: new Date().toISOString(),
    _state: 'sending',
  };
  appendMessage(temp);
  el.messages.scrollTop = el.messages.scrollHeight;

  const { data, error } = await sb.from('messages')
    .insert({ room_id: temp.room_id, sender_id: state.user.id, body: temp.body, image_path: temp.image_path })
    .select('id, room_id, sender_id, body, image_path, created_at')
    .single();

  if (error) {
    console.error(error);
    temp._state = 'failed';
    replaceMessage(temp.id, temp);
    toast('الرسالة مابعتتش — اضغط على ⚠ لإعادة المحاولة');
    return;
  }
  replaceMessage(temp.id, { ...data, _state: 'sent' });
  refreshRoomsSoon();
}

async function retryMessage(m) {
  const i = state.messages.findIndex(x => x.id === m.id);
  if (i < 0) return;
  const retry = { ...m, _state: 'sending' };
  state.messages[i] = retry;
  replaceMessage(m.id, retry);
  const { data, error } = await sb.from('messages')
    .insert({ room_id: retry.room_id, sender_id: state.user.id, body: retry.body, image_path: retry.image_path })
    .select('id, room_id, sender_id, body, image_path, created_at')
    .single();
  if (error) {
    console.error(error);
    retry._state = 'failed';
    replaceMessage(retry.id, retry);
    return;
  }
  replaceMessage(retry.id, { ...data, _state: 'sent' });
}

/* -------------------------------------------------------------- images */

$('btn-image').addEventListener('click', () => el.fileInput.click());

el.fileInput.addEventListener('change', async () => {
  const file = el.fileInput.files && el.fileInput.files[0];
  el.fileInput.value = '';
  if (!file) return;
  try {
    const blob = await compressImage(file);
    state.previewBlob = blob;
    el.previewImg.src = URL.createObjectURL(blob);
    el.preview.classList.remove('hidden');
  } catch (err) {
    console.error(err);
    toast('مش عارفين نقرا الصورة دي');
  }
});

$('preview-cancel').addEventListener('click', () => {
  state.previewBlob = null;
  el.preview.classList.add('hidden');
  el.previewImg.src = '';
});

$('preview-send').addEventListener('click', async () => {
  const blob = state.previewBlob;
  if (!blob || !state.room) return;
  const btn = $('preview-send');
  btn.disabled = true;
  try {
    const ext = blob.type === 'image/png' ? 'png' : 'jpg';
    const path = `${state.room.room_id}/${randomId()}.${ext}`;
    const { error } = await sb.storage.from('chat-images')
      .upload(path, blob, { contentType: blob.type || 'image/jpeg', upsert: false });
    if (error) throw error;
    const { data } = await sb.storage.from('chat-images').createSignedUrl(path, 3600 * 6);
    if (data && data.signedUrl) state.signed.set(path, { url: data.signedUrl, exp: Date.now() + 3600 * 1000 * 5.5 });
    state.previewBlob = null;
    el.preview.classList.add('hidden');
    el.previewImg.src = '';
    await sendMessage({ imagePath: path });
  } catch (err) {
    console.error(err);
    toast('الصورة مابعتتش — جرّب تاني');
  } finally {
    btn.disabled = false;
  }
});

async function compressImage(file) {
  const maxSide = 1600;
  const bitmap = await createImageBitmap(file);
  const scale = Math.min(1, maxSide / Math.max(bitmap.width, bitmap.height));
  const w = Math.round(bitmap.width * scale);
  const h = Math.round(bitmap.height * scale);
  const canvas = document.createElement('canvas');
  canvas.width = w; canvas.height = h;
  canvas.getContext('2d').drawImage(bitmap, 0, 0, w, h);
  const blob = await new Promise(res => canvas.toBlob(res, 'image/jpeg', 0.85));
  return blob || file;
}

/* ------------------------------------------------------------ realtime */

function subscribeRealtime() {
  if (state.channel) return;
  state.channel = sb.channel('lamma')
    .on('postgres_changes', { event: 'INSERT', schema: 'public', table: 'messages' }, (payload) => {
      onIncoming(payload.new);
    })
    .on('postgres_changes', { event: 'INSERT', schema: 'public', table: 'room_members' }, () => refreshRoomsSoon())
    .subscribe((status) => console.log('[lamma] realtime', status));

  if (new URLSearchParams(location.search).has('debug')) {
    window.__lamma = { state, sb, refreshRooms, onIncoming };
  }
}

async function onIncoming(row) {
  if (!row || !row.id) return;
  if (state.room && row.room_id === state.room.room_id) {
    if (state.messages.some(m => m.id === row.id)) return;
    await ensureSignedUrls([row]);
    appendMessage({ ...row, _state: 'sent' });
    if (row.sender_id !== state.user.id) markRead();
    refreshRoomsSoon();
  } else {
    refreshRoomsSoon();
  }
}

/* ------------------------------------------------------------- account */

$('btn-settings').addEventListener('click', () => {
  el.settingsName.textContent = state.profile ? state.profile.display_name : '';
  const digits = currentPhoneDigits();
  el.settingsPhone.textContent = digits ? displayPhone(digits) : 'من غير رقم';
  el.pwError.classList.add('hidden');
  el.pwCurrent.value = '';
  el.pwNew.value = '';
  el.recStatus.textContent = '…';
  openSheet(el.sheetSettings);
  sb.rpc('has_recovery_code').then(({ data }) => {
    el.recStatus.textContent = data ? 'مفعّل' : 'مفيش كود للاستعادة';
  }).catch(() => { el.recStatus.textContent = ''; });
});

$('anon-banner').addEventListener('click', () => openSheet(el.sheetSecure));

el.pwForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  el.pwError.classList.add('hidden');
  const digits = currentPhoneDigits();
  if (!digits) {
    el.pwError.textContent = 'ثبّت حسابك الأول برقمك';
    el.pwError.classList.remove('hidden');
    return;
  }
  const btn = el.pwForm.querySelector('button');
  btn.disabled = true;
  const check = await sb.auth.signInWithPassword({
    email: phoneEmail(digits), password: el.pwCurrent.value,
  });
  if (check.error) {
    btn.disabled = false;
    el.pwError.textContent = 'كلمة السر الحالية غلط';
    el.pwError.classList.remove('hidden');
    return;
  }
  const { error } = await sb.auth.updateUser({ password: el.pwNew.value });
  btn.disabled = false;
  if (error) {
    el.pwError.textContent = authErrorText(error);
    el.pwError.classList.remove('hidden');
    return;
  }
  el.pwCurrent.value = '';
  el.pwNew.value = '';
  toast('اتغيرت كلمة السر');
});

$('btn-logout').addEventListener('click', async () => {
  if (!confirm('تسجيل الخروج؟ محادثاتك محفوظة على حسابك وهترجعها بالرقم وكلمة السر.')) return;
  await sb.auth.signOut();
  location.reload();
});

/* ---------------------------------------------------------------- misc */

el.messageInput.addEventListener('input', autoGrow);
el.messageInput.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
    e.preventDefault();
    el.composer.requestSubmit();
  }
});

function autoGrow() {
  el.messageInput.style.height = 'auto';
  el.messageInput.style.height = Math.min(el.messageInput.scrollHeight, 120) + 'px';
}

$('btn-back').addEventListener('click', () => {
  state.room = null;
  state.messages = [];
  openHome();
});

$('btn-chat-invite').addEventListener('click', () => openInvite());

document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible' && state.profile && !state.room) refreshRooms();
});

window.addEventListener('online', () => el.offline.classList.add('hidden'));
window.addEventListener('offline', () => el.offline.classList.remove('hidden'));
if (!navigator.onLine) el.offline.classList.remove('hidden');

window.addEventListener('hashchange', route);

if ('serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('sw.js').catch(() => {});
  });
}

boot();
