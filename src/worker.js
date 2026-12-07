// 삼성물산 P5 FAB1 자재 입고검사 — Cloudflare Worker (화면 파일 + API) + Upstash Redis
// Cloudflare [Settings > Variables and Secrets]에 Secret으로 넣을 값
//   UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN : Upstash 콘솔의 REST API 항목에서 복사
// 첫 관리자 계정: 계정이 하나도 없을 때 아이디 admin / 비밀번호 1234로 로그인하면 만들어집니다.
//                 로그인 후 [설정 > 비밀번호 변경]에서 바로 바꾸세요.
let ENV = {};

const TZ = 'Asia/Seoul';
const SESSION_DAYS = 30;
const FIELDS = [['date', '검사일'], ['time', '시간'], ['item', '검사항목'], ['location', '위치'], ['contactName', '담당자'], ['contactPhone', '연락처'], ['note', '비고']];
const REQUIRED = ['date', 'time', 'item', 'location', 'contactName'];
const FIRST_ID = 'admin', FIRST_PW = '1234';
const ID_RE = /^[가-힣a-z0-9_.-]{2,20}$/;
const normId = v => clean(v, 20).normalize('NFC').toLowerCase();
const LOCK_TRIES = 5, LOCK_SEC = 1800;
const REQ_RE = /^[a-f0-9]{8,32}$/;

class UserError extends Error { constructor(m, code) { super(m); this.code = code || 400; } }
const fail = (m, code) => { throw new UserError(m, code); };

/* ---------- Redis (Upstash REST) ---------- */
// 연결할 때 붙인 접두사(KV_, STORAGE_ 등)와 상관없이 *_REST_API_URL / *_REST_API_TOKEN 짝을 찾습니다
function creds() {
  const env = ENV;
  const pairs = [['KV_REST_API_URL', 'KV_REST_API_TOKEN'], ['UPSTASH_REDIS_REST_URL', 'UPSTASH_REDIS_REST_TOKEN']];
  for (const k of Object.keys(env)) {
    if (/REST_API_URL$/.test(k)) pairs.push([k, k.replace(/URL$/, 'TOKEN')]);
    if (/REDIS_REST_URL$/.test(k)) pairs.push([k, k.replace(/URL$/, 'TOKEN')]);
  }
  for (const [u, t] of pairs) if (env[u] && env[t] && /^https:\/\//.test(env[u])) return { url: env[u], token: env[t] };
  return null;
}
async function redis(...cmd) {
  const c = creds();
  if (!c) {
    const seen = Object.keys(ENV).filter(k => /KV|REDIS|UPSTASH|STORAGE/i.test(k));
    fail('저장소가 연결되지 않았습니다. Cloudflare의 Settings > Variables and Secrets에 UPSTASH_REDIS_REST_URL과 UPSTASH_REDIS_REST_TOKEN을 넣고 Deploy하세요. ' +
      '(서버가 찾은 저장소 관련 환경 변수: ' + (seen.length ? seen.join(', ') : '없음') + ')', 500);
  }
  let r, j;
  try {
    r = await fetch(c.url.trim().replace(/\/+$/, ''), { method: 'POST', headers: { Authorization: 'Bearer ' + c.token.trim(), 'Content-Type': 'application/json' }, body: JSON.stringify(cmd) });
  } catch (e) {
    fail('저장소 주소에 연결할 수 없습니다. UPSTASH_REDIS_REST_URL 값(https://…upstash.io)을 확인하세요.', 500);
  }
  try { j = await r.json(); } catch (e) {
    fail(`저장소 응답을 읽을 수 없습니다 (HTTP ${r.status}). UPSTASH_REDIS_REST_URL이 Upstash의 REST URL이 맞는지 확인하세요.`, 500);
  }
  if (j && j.error) {
    const m = String(j.error);
    if (r.status === 401 || /WRONGPASS|auth|token/i.test(m)) fail('저장소 토큰이 맞지 않습니다. UPSTASH_REDIS_REST_TOKEN 값을 다시 복사해 넣으세요. (' + m.slice(0, 80) + ')', 500);
    if (/NOPERM|read ?only/i.test(m)) fail('읽기 전용(Read Only) 토큰이 들어가 있습니다. Upstash의 일반(Standard) 토큰으로 바꿔 넣으세요.', 500);
    throw new Error('Redis: ' + m);
  }
  return j.result;
}
const getJSON = async k => { const v = await redis('GET', k); return v ? JSON.parse(v) : null; };
const putJSON = (k, o) => redis('SET', k, JSON.stringify(o));
const mgetJSON = async keys => keys.length ? (await redis('MGET', ...keys)).filter(Boolean).map(v => JSON.parse(v)) : [];

/* ---------- 도구 ---------- */
function fmt(d, withTime) {
  const p = Object.fromEntries(new Intl.DateTimeFormat('en-CA', { timeZone: TZ, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).formatToParts(d).map(x => [x.type, x.value]));
  return `${p.year}-${p.month}-${p.day}` + (withTime ? ` ${p.hour}:${p.minute}` : '');
}
const now = () => fmt(new Date(), true);
const today = () => fmt(new Date(), false);
const clean = (v, max) => String(v == null ? '' : v).replace(/[\r\n]+/g, ' ').trim().slice(0, max || 100);
// Web Crypto (Cloudflare 무료 플랜의 요청당 CPU 10ms 안에서 동작하도록 SHA-256 사용)
const randHex = n => [...crypto.getRandomValues(new Uint8Array(n))].map(b => b.toString(16).padStart(2, '0')).join('');
async function hashPw(pw, salt) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(salt + '|' + String(pw)));
  return btoa(String.fromCharCode(...new Uint8Array(d)));
}
function safeEq(a, b) { a = String(a); b = String(b); if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; }
async function checkPw(u, pw) {
  if (!u || !pw) return false;
  if (u.alg === 's256') return safeEq(await hashPw(pw, u.salt), u.pwHash);
  return !!u.pwView && safeEq(pw, u.pwView); // 이전 방식으로 만든 계정은 한 번 로그인하면 새 방식으로 바뀝니다
}
async function newPw(pw) {
  if (!/^\d{4}$/.test(String(pw || ''))) fail('비밀번호는 숫자 4자리로 입력하세요.');
  const salt = randHex(16);
  return { salt, pwHash: await hashPw(pw, salt), alg: 's256' };
}
function cleanContacts(list) {
  return (Array.isArray(list) ? list : []).map(c => ({ name: clean(c && c.name, 30), phone: clean(c && c.phone, 30) })).filter(c => c.name).slice(0, 20);
}
const nameOf = u => u.name || u.id;
const profile = u => ({ id: u.id, name: nameOf(u), role: u.role, company: nameOf(u), contacts: u.contacts || [], defaultPw: !!u.defaultPw });
const label = u => nameOf(u) + (u.role === 'admin' ? ' (관리자)' : '');
async function siteName() { const s = await getJSON('settings'); return (s && s.site) || ''; }

/* ---------- 세션 ---------- */
async function session(token) {
  if (!token || !/^[a-f0-9]{48}$/.test(token)) fail('로그인이 필요합니다.', 401);
  const val = await redis('GET', 'sess:' + token);
  const [uid, gen] = String(val || '').split('|');
  const u = uid && await getJSON('user:' + uid);
  // 비밀번호를 바꾸면 gen이 올라가 그 전에 로그인한 모든 기기가 로그아웃됩니다
  if (!u || Number(gen || 0) !== Number(u.gen || 0)) fail('로그인이 만료되었습니다. 다시 로그인하세요.', 401);
  return u;
}
const needAdmin = u => { if (u.role !== 'admin') fail('관리자만 할 수 있습니다.', 403); };

/* ---------- 신청 ---------- */
const canEdit = (u, o) => u.role === 'admin' || o.createdBy === u.id;
// 승인 권한: 관리자 계정이 담당자로 지정되면 그 담당자만, 미지정·담당자 협의면 모든 관리자
const canApprove = (u, o) => u.role === 'admin' && (!o.assignee || o.assignee.type !== 'admin' || o.assignee.id === u.id);
function pub(o, u) {
  const x = Object.assign({}, o), own = canEdit(u, o);
  x.canEdit = own; x.mine = o.createdBy === u.id;
  if (!own) x.contactPhone = '';
  if (o.pending) {
    x.pending = own ? Object.assign({}, o.pending) : { type: o.pending.type };
    x.canApprove = canApprove(u, o);
  }
  return x;
}
// 신청자에게 보내는 알림 ([수정/취소] 탭에 표시, 최근 100건 보관)
async function notify(o, u, type, extra) {
  if (!o.createdBy || o.createdBy === u.id) return;
  const k = 'notes:' + o.createdBy, list = (await getJSON(k)) || [];
  list.unshift(Object.assign({ id: randHex(6), type, by: label(u), at: now(), read: false,
    reqId: o.id, company: o.company, date: o.date, time: o.time, item: o.item || '' }, extra || {}));
  await putJSON(k, list.slice(0, 100));
}
// 업체명: 사용자는 계정 아이디로 고정, 관리자는 직접 입력
function companyFor(u, v) {
  if (u.role !== 'admin') return nameOf(u);
  const c = clean(v && v.company, 60);
  if (!c) fail('필수 항목이 비어 있습니다: 업체명');
  return c;
}
// 수정 내용을 신청에 반영
async function applyEdit(o, x) {
  const oldDate = o.date;
  Object.assign(o, x);
  if (today() === o.date || today() === oldDate) o.sameDay = true;
  if (oldDate !== o.date) { await redis('SREM', 'date:' + oldDate, o.id); await redis('SADD', 'date:' + o.date, o.id); }
}
function validate(v, contacts) {
  const out = {};
  for (const [k] of FIELDS) out[k] = clean(v && v[k], k === 'note' ? 300 : 100);
  for (const k of REQUIRED) if (!out[k]) fail('필수 항목이 비어 있습니다: ' + FIELDS.find(f => f[0] === k)[1]);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(out.date)) fail('검사일 형식이 올바르지 않습니다.');
  if (!/^([01]\d|2[0-3]):(00|30)$/.test(out.time)) fail('시간은 30분 단위로 선택하세요.');
  return out;
}
async function findReq(id) {
  if (!REQ_RE.test(String(id))) fail('신청을 찾을 수 없습니다.');
  const o = await getJSON('req:' + id);
  if (!o) fail('신청을 찾을 수 없습니다. 새로고침해 주세요.');
  return o;
}
const addHist = (o, by, txt) => { o.history = (o.history || []).concat([{ at: now(), by, txt }]).slice(-30); };

const CONSULT = '__consult__';
async function adminList() {
  const ids = (await redis('SMEMBERS', 'users')) || [];
  return (await mgetJSON(ids.map(i => 'user:' + i))).filter(x => x.role === 'admin').map(x => ({ id: x.id, name: nameOf(x) })).sort((a, b) => a.name.localeCompare(b.name, 'ko'));
}

// 담당자별 목록(asg:<아이디>)이 생기기 전에 지정된 신청을 한 번만 채워 넣습니다
async function backfillAssignIndex() {
  if (await redis('GET', 'asgidx')) return;
  let cursor = '0', n = 0;
  do {
    const [next, keys] = await redis('SCAN', cursor, 'MATCH', 'req:*', 'COUNT', 1000);
    cursor = String(next);
    for (const r of await mgetJSON(keys || [])) {
      if (r.assignee && r.assignee.type === 'admin') await redis('SADD', 'asg:' + r.assignee.id, r.id);
    }
  } while (cursor !== '0' && ++n < 20);
  await redis('SET', 'asgidx', '1');
}

/* ---------- API ---------- */
const PUBLIC = {
  async status() {
    return { setup: Number(await redis('SCARD', 'users')) === 0, site: await siteName() };
  },

  async login(id, pw) {
    id = normId(id);
    const fk = 'fail:login:' + id;
    if (Number(await redis('GET', fk)) >= LOCK_TRIES) fail('비밀번호를 여러 번 틀려 30분 동안 잠겼습니다. 관리자에게 문의하세요.');
    let u = ID_RE.test(id) ? await getJSON('user:' + id) : null;
    if (!u && id === FIRST_ID && Number(await redis('SCARD', 'users')) === 0 && safeEq(pw || '', FIRST_PW)) {
      u = Object.assign({ id: FIRST_ID, role: 'admin', contacts: [], createdAt: now(), defaultPw: true, pwView: FIRST_PW }, await newPw(pw));
      await putJSON('user:' + FIRST_ID, u); await redis('SADD', 'users', FIRST_ID);
    }
    if (!(await checkPw(u, pw))) {
      await redis('INCR', fk); await redis('EXPIRE', fk, LOCK_SEC);
      fail('아이디 또는 비밀번호가 맞지 않습니다.');
    }
    await redis('DEL', fk);
    if (u.alg !== 's256') { Object.assign(u, await newPw(pw)); await putJSON('user:' + u.id, u); }
    const token = randHex(24);
    await redis('SET', 'sess:' + token, u.id + '|' + (u.gen || 0), 'EX', SESSION_DAYS * 86400);
    return { token, me: profile(u), site: await siteName() };
  }
};

const PRIVATE = {
  async me(u) { return { me: profile(u), site: await siteName() }; },

  async logout(u, _a, token) { await redis('DEL', 'sess:' + token); return true; },

  async getDay(u, date) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(String(date))) fail('날짜 형식이 올바르지 않습니다.');
    const ids = (await redis('SMEMBERS', 'date:' + date)) || [];
    const rows = (await mgetJSON(ids.map(i => 'req:' + i))).filter(r => r.date === date).map(r => pub(r, u));
    const out = { rows, site: await siteName(), admins: [], pendingCount: 0, noticeCount: ((await getJSON('notes:' + u.id)) || []).filter(n => !n.read).length };
    if (u.role === 'admin') { out.admins = await adminList(); out.pendingCount = (await PRIVATE.pendingList(u)).length; }
    return out;
  },

  async getMine(u) {
    const ids = (await redis('SMEMBERS', 'mine:' + u.id)) || [];
    return (await mgetJSON(ids.slice(0, 500).map(i => 'req:' + i))).filter(r => r.createdBy === u.id).map(r => pub(r, u));
  },

  async submit(u, v) {
    const x = validate(v);
    if (x.date < today()) fail('지난 날짜로는 신청할 수 없습니다.');
    const o = Object.assign(x, {
      company: companyFor(u, v), id: randHex(6), status: '신청', sameDay: false,
      createdBy: u.id, createdAt: now(), updatedAt: now(), history: []
    });
    addHist(o, label(u), '신청');
    await putJSON('req:' + o.id, o);
    await redis('SADD', 'date:' + o.date, o.id);
    await redis('SADD', 'mine:' + u.id, o.id);
    return pub(o, u);
  },

  // 관리자: 바로 반영 / 신청한 사용자: 담당자 승인 요청으로 등록
  async edit(u, id, v) {
    const x = validate(v), o = await findReq(id);
    if (!canEdit(u, o)) fail('신청한 계정과 관리자만 수정할 수 있습니다.', 403);
    if (o.status === '취소') fail('취소된 신청은 수정할 수 없습니다.');
    if (x.date !== o.date && x.date < today()) fail('지난 날짜로는 옮길 수 없습니다.');
    if (u.role === 'admin') x.company = companyFor(u, v);
    const diff = (u.role === 'admin' ? [['company', '업체'], ...FIELDS] : FIELDS).filter(([k]) => x[k] !== undefined && (o[k] || '') !== x[k]).map(([k, n]) => `${n}: ${o[k] || '-'}→${x[k] || '-'}`);
    if (!diff.length) fail('바뀐 내용이 없습니다.');
    o.updatedAt = now();
    if (u.role === 'admin') {
      await applyEdit(o, x);
      addHist(o, label(u), '수정 · ' + diff.join(', '));
      await notify(o, u, 'edit', { diff });
    } else {
      o.pending = { type: 'edit', v: x, diff, by: label(u), at: now() };
      addHist(o, label(u), '수정 요청 · ' + diff.join(', '));
      await redis('SADD', 'pending', o.id);
    }
    await putJSON('req:' + o.id, o);
    return pub(o, u);
  },

  async cancel(u, id) {
    const o = await findReq(id);
    if (!canEdit(u, o)) fail('신청한 계정과 관리자만 취소할 수 있습니다.', 403);
    if (o.status === '취소') return pub(o, u);
    o.updatedAt = now();
    if (u.role === 'admin') {
      o.status = '취소'; delete o.pending; await redis('SREM', 'pending', o.id);
      addHist(o, label(u), '신청 취소');
      await notify(o, u, 'cancel');
    } else {
      o.pending = { type: 'cancel', by: label(u), at: now() };
      addHist(o, label(u), '취소 요청');
      await redis('SADD', 'pending', o.id);
    }
    await putJSON('req:' + o.id, o);
    return pub(o, u);
  },

  async notices(u) { return (await getJSON('notes:' + u.id)) || []; },

  async ackNotice(u, id) {
    const k = 'notes:' + u.id, list = (await getJSON(k)) || [];
    let n = 0;
    for (const x of list) if (!x.read && (id === 'all' || x.id === id)) { x.read = true; n++; }
    if (n) await putJSON(k, list);
    return list;
  },

  async pendingList(u) {
    needAdmin(u);
    const ids = (await redis('SMEMBERS', 'pending')) || [];
    const list = (await mgetJSON(ids.map(i => 'req:' + i))).filter(o => o.pending && o.status !== '취소');
    return list.filter(o => canApprove(u, o)).map(o => pub(o, u))
      .sort((a, b) => String(a.pending.at).localeCompare(String(b.pending.at)));
  },

  async decide(u, id, ok, reason) {
    needAdmin(u);
    const o = await findReq(id);
    if (!o.pending) fail('이미 처리된 요청입니다. 새로고침해 주세요.');
    if (!canApprove(u, o)) fail('지정된 검사 담당자만 승인할 수 있습니다.', 403);
    const p = o.pending, kind = p.type === 'cancel' ? '취소' : '수정';
    if (ok) {
      if (p.type === 'cancel') o.status = '취소';
      else {
        if (p.v.date !== o.date && p.v.date < today()) fail('요청한 날짜가 이미 지났습니다. 반려 후 다시 요청하게 하세요.');
        await applyEdit(o, p.v);
      }
      addHist(o, label(u), `${kind} 승인`);
      await notify(o, u, 'approved', { kind, diff: p.diff || [] });
    } else {
      const why = clean(reason, 200);
      addHist(o, label(u), `${kind} 반려` + (why ? ' · ' + why : ''));
      await notify(o, u, 'rejected', { kind, diff: p.diff || [] });
    }
    delete o.pending; o.updatedAt = now();
    await putJSON('req:' + o.id, o);
    await redis('SREM', 'pending', o.id);
    return pub(o, u);
  },

  async assign(u, id, who) {
    needAdmin(u);
    const o = await findReq(id);
    if (o.status === '취소') fail('취소된 신청에는 담당자를 지정할 수 없습니다.');
    who = String(who || '');
    let a = null;
    if (who === CONSULT) a = { type: 'consult', name: '담당자 협의' };
    else if (who) {
      const t = ID_RE.test(who) && await getJSON('user:' + who);
      if (!t || t.role !== 'admin') fail('관리자 계정 중에서만 지정할 수 있습니다.');
      a = { type: 'admin', id: t.id, name: nameOf(t) };
    }
    const before = o.assignee ? o.assignee.name : '미지정', after = a ? a.name : '미지정';
    if (before === after && (o.assignee && o.assignee.id) === (a && a.id)) return pub(o, u);
    const oldId = o.assignee && o.assignee.type === 'admin' ? o.assignee.id : '';
    o.assignee = a; o.updatedAt = now();
    addHist(o, label(u), `검사 담당자 ${before} → ${after}`);
    await putJSON('req:' + o.id, o);
    if (oldId && oldId !== (a && a.id)) await redis('SREM', 'asg:' + oldId, o.id);
    if (a && a.type === 'admin') await redis('SADD', 'asg:' + a.id, o.id);
    return pub(o, u);
  },

  // [내 검사] 탭: 내가 검사담당자로 지정된 신청 (지난 신청 포함, 최근 500건)
  async myAssigned(u) {
    needAdmin(u);
    await backfillAssignIndex();
    const ids = (await redis('SMEMBERS', 'asg:' + u.id)) || [];
    return (await mgetJSON(ids.slice(0, 500).map(i => 'req:' + i)))
      .filter(r => r.assignee && r.assignee.type === 'admin' && r.assignee.id === u.id)
      .map(r => pub(r, u));
  },

  async saveProfile(u, p) {
    u.contacts = cleanContacts(p && p.contacts);
    await putJSON('user:' + u.id, u);
    return profile(u);
  },

  async changePw(u, oldPw, pw) {
    if (!(await checkPw(u, oldPw))) fail('현재 비밀번호가 맞지 않습니다.');
    if (String(pw) === String(oldPw)) fail('새 비밀번호가 현재 비밀번호와 같습니다.');
    Object.assign(u, await newPw(pw), { pwView: String(pw), gen: (u.gen || 0) + 1 }); delete u.defaultPw;
    await putJSON('user:' + u.id, u);
    return true;
  },

  /* ----- 관리자 ----- */
  async adminData(u) {
    needAdmin(u);
    const ids = (await redis('SMEMBERS', 'users')) || [];
    const users = (await mgetJSON(ids.map(i => 'user:' + i))).map(x => ({ id: x.id, name: nameOf(x), role: x.role, pw: x.pwView || '', createdAt: x.createdAt || '' }))
      .sort((a, b) => (a.role === b.role ? a.id.localeCompare(b.id) : a.role === 'admin' ? -1 : 1));
    return { site: await siteName(), users };
  },

  async saveSite(u, site) {
    needAdmin(u);
    const s = (await getJSON('settings')) || {};
    s.site = clean(site, 60);
    await putJSON('settings', s);
    return s.site;
  },

  async createUser(u, p) {
    needAdmin(u);
    const id = normId(p && p.id), name = clean(p && p.id, 20).normalize('NFC');
    if (!ID_RE.test(id)) fail('아이디는 한글·영문·숫자로 2~20자입니다. (띄어쓰기 불가)');
    if (await redis('EXISTS', 'user:' + id)) fail('이미 있는 아이디입니다.');
    const role = p.role === 'admin' ? 'admin' : 'user';
    const nu = Object.assign({ id, name, role, contacts: [], createdAt: now(), pwView: String(p.pw) }, await newPw(p.pw));
    await putJSON('user:' + id, nu); await redis('SADD', 'users', id);
    return { id, name, role, createdAt: nu.createdAt };
  },

  async setRole(u, id, role) {
    needAdmin(u);
    id = normId(id);
    if (id === u.id) fail('내 계정의 권한은 바꿀 수 없습니다.');
    const t = ID_RE.test(id) && await getJSON('user:' + id);
    if (!t) fail('계정을 찾을 수 없습니다.');
    t.role = role === 'admin' ? 'admin' : 'user';
    await putJSON('user:' + id, t);
    return { id: t.id, name: nameOf(t), role: t.role };
  },

  async deleteUser(u, id) {
    needAdmin(u);
    id = normId(id);
    if (id === u.id) fail('지금 로그인한 계정은 삭제할 수 없습니다.');
    await redis('DEL', 'user:' + id); await redis('SREM', 'users', id);
    return true;
  }
};

/* ---------- 요청 처리 ---------- */
const json = (obj, status) => new Response(JSON.stringify(obj), { status: status || 200, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } });

async function handleApi(request) {
  if (request.method !== 'POST') return json({ error: 'POST만 지원합니다.' }, 405);
  try {
    const body = await request.json().catch(() => ({}));
    const args = Array.isArray(body.args) ? body.args : [];
    const name = String(body.fn || '');
    const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
    let result;
    if (own(PUBLIC, name)) result = await PUBLIC[name](...args);
    else if (own(PRIVATE, name)) {
      const token = String(request.headers.get('authorization') || '').replace(/^Bearer\s+/i, '');
      const u = await session(token);
      result = await PRIVATE[name](u, ...(name === 'logout' ? [null, token] : args));
    } else return json({ error: '알 수 없는 요청입니다.' }, 400);
    return json({ result });
  } catch (e) {
    if (e instanceof UserError) return json({ error: e.message }, e.code);
    console.error(e);
    return json({ error: '서버 오류가 발생했습니다. 잠시 후 다시 시도하세요. (원인: ' + String(e && e.message || e).slice(0, 160) + ')' }, 500);
  }
}

export default {
  async fetch(request, env) {
    ENV = env || {};
    const url = new URL(request.url);
    if (url.pathname === '/api/rpc') return handleApi(request);
    return env.ASSETS ? env.ASSETS.fetch(request) : new Response('Not found', { status: 404 });
  }
};
