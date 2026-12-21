// worker.js - خادم نقاط دامة تركية (Cloudflare Worker)

const DEFAULTS = {
  ai: {
    easy:   { win: 5,  draw: 3 },
    medium: { win: 10, draw: 5 },
    hard:   { win: 15, draw: 8 },
    elite:  { win: 20, draw: 10 },
    legend: { win: 25, draw: 12 },
  },
  antiCheat: { minMovesToWin: 35, minSecondsToWin: 90, dailyCapCoins: 300, dailyCapMissionCoins: 150 },
};
const RANK = { easy: 1, medium: 2, hard: 3, elite: 4, legend: 5 };
const MAX_SESSION_SEC = 4 * 3600;

const enc = new TextEncoder();
const b64uToBytes = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const b64uJson = (s) => JSON.parse(new TextDecoder().decode(b64uToBytes(s)));
const bytesToB64u = (buf) =>
  btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const inc = (n) => ({ '.sv': { increment: n } });
const today = () => new Date().toISOString().slice(0, 10);

let jwksCache = { keys: [], exp: 0 };
async function getJwks() {
  if (Date.now() < jwksCache.exp) return jwksCache.keys;
  const r = await fetch('https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com');
  const j = await r.json();
  jwksCache = { keys: j.keys || [], exp: Date.now() + 3600000 };
  return jwksCache.keys;
}
async function verifyIdToken(token, env) {
  const parts = (token || '').split('.');
  if (parts.length !== 3) throw 'bad_token';
  const [h, p, s] = parts;
  let head, pay;
  try { head = b64uJson(h); pay = b64uJson(p); } catch { throw 'bad_token'; }
  const now = Math.floor(Date.now() / 1000);
  if (head.alg !== 'RS256') throw 'bad_token';
  if (pay.aud !== env.PROJECT_ID || pay.iss !== 'https://securetoken.google.com/' + env.PROJECT_ID) throw 'bad_token';
  if (!pay.sub || pay.exp < now || pay.iat > now + 60) throw 'expired_token';
  const jwk = (await getJwks()).find((k) => k.kid === head.kid);
  if (!jwk) throw 'bad_token';
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64uToBytes(s), enc.encode(h + '.' + p));
  if (!ok) throw 'bad_token';
  return pay.sub;
}

let saCache = { token: '', exp: 0 };
async function getAccessToken(env) {
  if (Date.now() < saCache.exp) return saCache.token;
  const acct = JSON.parse(env.SERVICE_ACCOUNT_JSON);
  const now = Math.floor(Date.now() / 1000);
  const head = bytesToB64u(enc.encode(JSON.stringify({ alg: 'RS256', typ: 'JWT' })));
  const claim = bytesToB64u(enc.encode(JSON.stringify({
    iss: acct.client_email,
    scope: 'https://www.googleapis.com/auth/firebase.database https://www.googleapis.com/auth/userinfo.email',
    aud: 'https://oauth2.googleapis.com/token',
    iat: now, exp: now + 3600,
  })));
  const pem = acct.private_key.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  const key = await crypto.subtle.importKey('pkcs8', Uint8Array.from(atob(pem), (c) => c.charCodeAt(0)),
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, enc.encode(head + '.' + claim));
  const r = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=' + head + '.' + claim + '.' + bytesToB64u(sig),
  });
  const j = await r.json();
  if (!j.access_token) throw 'server_auth_failed';
  saCache = { token: j.access_token, exp: Date.now() + (j.expires_in - 120) * 1000 };
  return saCache.token;
}

async function dbFetch(env, method, path, body, headers) {
  const t = await getAccessToken(env);
  return fetch(env.DB_URL + '/' + path + '.json', {
    method,
    headers: { Authorization: 'Bearer ' + t, 'Content-Type': 'application/json', ...(headers || {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}
const dbGet = async (env, path) => (await dbFetch(env, 'GET', path)).json();
const dbPatchRoot = (env, updates) => dbFetch(env, 'PATCH', '', updates);
async function dbGetEtag(env, path) {
  const r = await dbFetch(env, 'GET', path, undefined, { 'X-Firebase-ETag': 'true' });
  return { value: await r.json(), etag: r.headers.get('ETag') };
}

let cfgCache = { v: null, exp: 0 };
async function getCfg(env) {
  if (cfgCache.v && Date.now() < cfgCache.exp) return cfgCache.v;
  let c = null;
  try { c = await dbGet(env, 'config'); } catch {}
  const ai = { ...DEFAULTS.ai };
  const cai = c && c.rewards && c.rewards.ai;
  if (cai) for (const k of Object.keys(cai)) ai[k] = { ...(ai[k] || {}), ...cai[k] };
  const v = {
    ai,
    anti: { ...DEFAULTS.antiCheat, ...((c && c.antiCheat) || {}) },
    missions: ((c && c.missions && c.missions.list) || []).filter(Boolean),
  };
  cfgCache = { v, exp: Date.now() + 60000 };
  return v;
}

async function credit(env, uid, amount, extra) {
  const [pts, maxPts] = await Promise.all([dbGet(env, `players/${uid}/points`), dbGet(env, `players/${uid}/maxPoints`)]);
  const total = (Number(pts) || 0) + amount;
  const up = {
    [`players/${uid}/points`]: inc(amount),
    [`players/${uid}/pointsStamp`]: { '.sv': 'timestamp' },
    [`players/${uid}/maxPoints`]: Math.max(Number(maxPts) || 0, total),
    ...(extra || {}),
  };
  const r = await dbPatchRoot(env, up);
  if (!r.ok) throw 'server_write_failed';
  return total;
}

async function handleStart(env, uid, body) {
  const cfg = await getCfg(env);
  const level = ({ mid: 'medium', expert: 'hard' })[body.level] || body.level;
  if (!cfg.ai[level]) throw 'bad_level';
  const last = Number(await dbGet(env, `srvStats/${uid}/lastStart`)) || 0;
  if (Date.now() - last < 5000) throw 'too_many_requests';
  const sid = crypto.randomUUID();
  await dbPatchRoot(env, {
    [`pointSessions/${sid}`]: { uid, level, t0: Date.now() },
    [`srvStats/${uid}/lastStart`]: Date.now(),
  });
  return { ok: true, sid };
}

async function handleFinish(env, uid, body) {
  const cfg = await getCfg(env);
  const { value: s, etag } = await dbGetEtag(env, `pointSessions/${body.sid}`);
  if (!s) throw 'no_session';
  if (s.uid !== uid) throw 'bad_session';
  const del = await dbFetch(env, 'DELETE', `pointSessions/${body.sid}`, undefined, { 'if-match': etag });
  if (!del.ok) throw 'session_used';

  const result = body.result;
  if (result !== 'win' && result !== 'draw') throw 'bad_result';
  const moves = Math.floor(Number(body.moves) || 0);
  const elapsed = (Date.now() - s.t0) / 1000;
  if (elapsed > MAX_SESSION_SEC) throw 'session_expired';
  if (elapsed < cfg.anti.minSecondsToWin) throw 'too_fast';
  if (moves < cfg.anti.minMovesToWin) throw 'too_short';

  const rw = cfg.ai[s.level];
  const want = Number(result === 'win' ? rw.win : rw.draw) || 0;
  const day = today();
  const used = Number(await dbGet(env, `pointDaily/${uid}/${day}/coins`)) || 0;
  const room = Math.max(0, Number(cfg.anti.dailyCapCoins) - used);
  const add = Math.min(want, room);

  const extra = { [`srvStats/${uid}/playAI`]: inc(1) };
  let winsNow = null;
  if (result === 'win') {
    extra[`srvStats/${uid}/winAI_${RANK[s.level] || 2}`] = inc(1);
    if (add > 0) {
      winsNow = (Number(await dbGet(env, `players/${uid}/wins`)) || 0) + 1;
      extra[`players/${uid}/wins`] = inc(1);
      extra[`players/${uid}/winsStamp`] = { '.sv': 'timestamp' };
    }
  }
  if (add > 0) {
    extra[`pointDaily/${uid}/${day}/coins`] = inc(add);
    const total = await credit(env, uid, add, extra);
    return { ok: true, added: add, total, wins: winsNow, capped: add < want };
  }
  await dbPatchRoot(env, extra);
  return { ok: true, added: 0, capped: true };
}

async function handleClaim(env, uid, body) {
  const cfg = await getCfg(env);
  const id = Number(body.id);
  const m = cfg.missions.find((x) => Number(x.id) === id);
  if (!m) throw 'bad_mission';
  const claims = (await dbGet(env, `missionClaims/${uid}`)) || {};
  if (claims[id]) throw 'already_claimed';
  const active = cfg.missions.filter((x) => !claims[x.id]).slice(0, 5);
  if (!active.some((x) => Number(x.id) === id)) throw 'not_active';
  const st = (await dbGet(env, `srvStats/${uid}`)) || {};
  if (m.kind === 'playAI' && (st.playAI || 0) < m.goal) throw 'not_done';
  if (m.kind === 'winAI') {
    let n = 0;
    for (let r = m.minAiLevel || 1; r <= 5; r++) n += st['winAI_' + r] || 0;
    if (n < m.goal) throw 'not_done';
  }
  const day = today();
  const used = Number(await dbGet(env, `pointDaily/${uid}/${day}/missionCoins`)) || 0;
  if (used + m.reward > Number(cfg.anti.dailyCapMissionCoins)) throw 'daily_cap';
  const lock = await dbGetEtag(env, `missionClaims/${uid}/${id}`);
  const put = await dbFetch(env, 'PUT', `missionClaims/${uid}/${id}`, Date.now(), { 'if-match': lock.etag });
  if (!put.ok) throw 'already_claimed';
  const total = await credit(env, uid, m.reward, { [`pointDaily/${uid}/${day}/missionCoins`]: inc(m.reward) });
  return { ok: true, added: m.reward, total };
}

const json = (obj, status, cors) =>
  new Response(JSON.stringify(obj), { status, headers: { 'Content-Type': 'application/json', ...cors } });

export default {
  async fetch(req, env) {
    const origin = req.headers.get('Origin') || '';
    const list = String(env.ALLOWED_ORIGINS || '').split(',').map((x) => x.trim()).filter(Boolean);
    const okOrigin = list.length === 0 || list.includes(origin);
    const cors = {
      'Access-Control-Allow-Origin': okOrigin ? (origin || 'null') : list[0],
      'Access-Control-Allow-Headers': 'Authorization, Content-Type',
      'Access-Control-Allow-Methods': 'POST, OPTIONS',
      Vary: 'Origin',
    };
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    try {
      if (req.method !== 'POST') throw 'method_not_allowed';
      const path = new URL(req.url).pathname;
      const auth = req.headers.get('Authorization') || '';
      const uid = await verifyIdToken(auth.replace(/^Bearer\s+/i, ''), env);
      const body = await req.json().catch(() => ({}));
      if (path === '/start') return json(await handleStart(env, uid, body), 200, cors);
      if (path === '/finish') return json(await handleFinish(env, uid, body), 200, cors);
      if (path === '/claim') return json(await handleClaim(env, uid, body), 200, cors);
      throw 'not_found';
    } catch (e) {
      const known = typeof e === 'string';
      if (!known) console.error(e);
      return json({ ok: false, error: known ? e : 'server_error' }, known ? 400 : 500, cors);
    }
  },
};
