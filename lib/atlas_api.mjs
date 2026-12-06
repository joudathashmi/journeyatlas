// Sector Journey Atlas: sign-in and user list service on plain PostgreSQL.
// Sign-in is by email and password. A new user gets a temporary password from the
// administrator and must choose their own at first sign-in. Passwords are stored hashed (scrypt).
// Settings come from the environment (never from the code):
//   DATABASE_URL     postgres://user:password@host:5432/dbname   (required)
//   ATLAS_SECRET     optional extra secret used when hashing session tokens
// First start on an empty database (no SQL to run by hand): also set
//   ATLAS_OWNER_EMAIL, ATLAS_OWNER_NAME, ATLAS_OWNER_PASSWORD (first password, changed at first sign-in), ATLAS_DATA_KEY
//   PGSSL=require    only if the database insists on SSL and the address does not say so
import pg from 'pg';
import crypto from 'node:crypto';
import { promisify } from 'node:util';
import { SCHEMA } from './schema.mjs';
import { KEY_SHA256 } from './keycheck.mjs';
import { ENC_IV, ENC_CT } from './atlas_enc.mjs';

const MAX_ATTEMPTS = 5, LOCK_MINUTES = 15, SESSION_HOURS = 12, IDLE_MINUTES = 120, MIN_PASSWORD = 10, TEMP_DAYS = 7;
const IP_WINDOW_MINUTES = 15, IP_LIMIT = +process.env.ATLAS_IP_LIMIT || 20;
const COOKIE = 'atlas_s';
const scrypt = promisify(crypto.scrypt);
let pool = null;
function db() {
  if (!pool) {
    const cs = process.env.DATABASE_URL;
    if (!cs) throw Object.assign(new Error('The database is not set up yet.'), { status: 503 });
    const ssl = process.env.PGSSL === 'require' ? { rejectUnauthorized: false } : undefined;
    pool = new pg.Pool({ connectionString: cs, max: +process.env.PG_POOL_MAX || 3, idleTimeoutMillis: 10000, connectionTimeoutMillis: 8000, ...(ssl ? { ssl } : {}) });
    pool.on('error', () => {});
  }
  return pool;
}
const q = (text, params) => db().query(text, params);
const pepper = () => process.env.ATLAS_SECRET || 'atlas';
const hash = s => crypto.createHmac('sha256', pepper()).update(String(s)).digest('hex');
const same = (a, b) => { const x = Buffer.from(a), y = Buffer.from(b); return x.length === y.length && crypto.timingSafeEqual(x, y) };
const cleanEmail = e => String(e || '').trim().toLowerCase();
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
const err = (status, error, message) => Object.assign(new Error(message || error), { status, code: error });
const FIELDS = ['email', 'full_name', 'username', 'department', 'organisation', 'contact', 'role', 'active'];
const COLS = 'email, full_name, username, department, organisation, contact, role, active, is_owner, created_at, created_by, updated_at, last_sign_in';

async function audit(c, actor, action, target, detail) {
  try { await (c || db()).query('insert into atlas_audit(actor, action, target, detail) values ($1,$2,$3,$4)', [actor || null, action, target || null, detail || null]) } catch (_) { }
}

// ---- passwords --------------------------------------------------------------
async function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const h = await scrypt(String(pw), salt, 32, { N: 16384, r: 8, p: 1 });
  return 'scrypt$' + salt.toString('base64') + '$' + h.toString('base64');
}
async function checkPassword(pw, stored) {
  const parts = String(stored || '').split('$');
  if (parts[0] === 'scrypt' && parts.length === 3) {
    const h = await scrypt(String(pw), Buffer.from(parts[1], 'base64'), 32, { N: 16384, r: 8, p: 1 });
    return same(h.toString('base64'), parts[2]);
  }
  if (parts[0] === 'sha256' && parts.length === 3) {   // written only by the setup script, for the first sign-in
    return same(crypto.createHash('sha256').update(parts[1] + String(pw), 'utf8').digest('hex'), parts[2]);
  }
  return false;
}
const COMMON = ['password', 'passw0rd', 'welcome', 'letmein', 'iloveyou', 'admin123', 'qwerty', 'monkey', 'dragon', 'football', 'changeme', 'riyadh', 'saudi', 'atlas', 'misa20', 'invest'];
const DUMMY = 'scrypt$' + Buffer.alloc(16, 7).toString('base64') + '$' + Buffer.alloc(32, 9).toString('base64');
const ABC = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function tempPassword() { let o = ''; for (let i = 0; i < 12; i++) { if (i && i % 4 === 0) o += '-'; o += ABC[crypto.randomInt(0, ABC.length)] } return o }
function passwordProblem(pw, email) {
  pw = String(pw || '');
  if (pw.length < MIN_PASSWORD) return `Use at least ${MIN_PASSWORD} characters.`;
  if (pw.length > 200) return 'That password is too long.';
  if (!/[A-Za-z]/.test(pw) || !/\d/.test(pw)) return 'Use at least one letter and one number.';
  const low = pw.toLowerCase(), who = email.split('@')[0];
  if (low === email || (who.length >= 4 && low.includes(who))) return 'Do not use your email or name in the password.';
  if (COMMON.some(w => low.includes(w)) || new Set(low).size < 5 || /(0123|1234|2345|3456|4567|5678|6789|abcd|qwer|asdf)/.test(low)) return 'That password is too easy to guess. Choose a less common one.';
  return '';
}

// ---- sessions ---------------------------------------------------------------
async function sessionUser(req, allowMustChange) {
  const m = new RegExp('(?:^|;\\s*)' + COOKIE + '=([A-Za-z0-9_-]{20,})(?:;|$)').exec(String(req.headers.cookie || ''));
  if (!m) throw err(401, 'signed-out', 'Please sign in.');
  const r = await q(`select ${COLS.split(', ').map(c => 'u.' + c).join(', ')}, coalesce(p.must_change, true) as must_change
                     from atlas_sessions s join atlas_users u on u.email = s.email left join atlas_passwords p on p.email = u.email
                     where s.token_hash = $1 and s.expires_at > now() and s.last_seen > now() - ($2 || ' minutes')::interval`, [hash('s:' + m[1]), String(IDLE_MINUTES)]);
  const me = r.rows[0];
  if (!me) throw err(401, 'signed-out', 'Your sign-in has ended. Please sign in again.');
  if (!me.active) throw err(403, 'not-listed', 'This email has been blocked.');
  q(`update atlas_sessions set last_seen = now() where token_hash = $1 and last_seen < now() - interval '1 minute'`, [hash('s:' + m[1])]).catch(() => {});
  const must = me.must_change; delete me.must_change;
  if (must && !allowMustChange) throw err(403, 'must-change', 'Choose your own password first.');
  return { me, token: m[1], must };
}
async function theKey() { const r = await q('select k from atlas_secret where id = 1'); if (!r.rows[0]) throw err(503, 'no-key', 'The portal key is not set up yet.'); return r.rows[0].k }

// The journey data is decrypted on the server and sent only to a signed-in user. The key never leaves the server.
let appCache = null;
async function appCode(req) {
  await sessionUser(req);
  const k = await theKey();
  if (!appCache || appCache.k !== k) {
    const d = crypto.createDecipheriv('aes-256-gcm', Buffer.from(k, 'base64'), Buffer.from(ENC_IV, 'base64'));
    const ct = Buffer.from(ENC_CT, 'base64'); d.setAuthTag(ct.subarray(ct.length - 16));
    appCache = { k, gz: Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]) };
  }
  return { raw: appCache.gz, headers: { 'Content-Type': 'text/javascript; charset=utf-8', 'Content-Encoding': 'gzip' } };
}
function cookieFor(req, token, maxAge) {
  const https = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'https' || process.env.ATLAS_SECURE_COOKIE === '1';
  return `${COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${https ? '; Secure' : ''}`;
}
// too many failed tries from one address: slow everyone at that address down
async function ipCheck(req) {
  const n = +(await q(`select count(*) as n from atlas_attempts where ip = $1 and at > now() - ($2 || ' minutes')::interval`, [req.ip, String(IP_WINDOW_MINUTES)])).rows[0].n;
  if (n >= IP_LIMIT) throw err(429, 'slow-down', `Too many failed tries from this network. Wait ${IP_WINDOW_MINUTES} minutes and try again.`);
}
async function ipFail(req) { try { await q('insert into atlas_attempts(ip) values ($1)', [req.ip]); if (Math.random() < 0.05) await q(`delete from atlas_attempts where at < now() - interval '1 day'`) } catch (_) { } }

// ---- routes -----------------------------------------------------------------
async function login(req) {
  await ipCheck(req);
  const email = cleanEmail(req.body.email), pw = String(req.body.password || '');
  const bad = () => err(401, 'bad-login', 'The email or the password is not right.');
  if (!EMAIL_RE.test(email) || !pw || pw.length > 200) throw bad();
  const c = await db().connect();
  try {
    await c.query('begin');
    const r = (await c.query(`select u.active, p.pw_hash, p.must_change, p.failed, p.locked_until > now() as locked, p.changed_at < now() - interval '${TEMP_DAYS} days' as stale
                              from atlas_users u left join atlas_passwords p on p.email = u.email where u.email = $1 for update of u`, [email])).rows[0];
    if (!r || !r.active || !r.pw_hash) { await checkPassword(pw, DUMMY); await audit(c, email, 'sign-in refused', email, 'not on the list, from ' + req.ip); await c.query('commit'); await ipFail(req); throw bad() }
    if (r.locked) { await c.query('commit'); throw err(429, 'locked', `Too many wrong tries. Wait ${LOCK_MINUTES} minutes, or ask the administrator to reset your password.`) }
    if (!(await checkPassword(pw, r.pw_hash))) {
      const lock = r.failed + 1 >= MAX_ATTEMPTS;
      await c.query(`update atlas_passwords set failed = case when $2 then 0 else failed + 1 end, locked_until = case when $2 then now() + ($3 || ' minutes')::interval else locked_until end where email = $1`, [email, lock, String(LOCK_MINUTES)]);
      await audit(c, email, lock ? 'sign-in locked' : 'sign-in refused', email, 'wrong password, from ' + req.ip); await c.query('commit'); await ipFail(req); throw bad();
    }
    const must = r.must_change || !r.pw_hash.startsWith('scrypt$');
    if (must && r.stale) { await audit(c, email, 'sign-in refused', email, 'temporary password expired'); await c.query('commit'); throw err(401, 'temp-expired', `That temporary password has expired (it lasts ${TEMP_DAYS} days). Ask the administrator for a new one.`) }
    await c.query('update atlas_passwords set failed = 0, locked_until = null, must_change = $2 where email = $1', [email, must]);
    const token = crypto.randomBytes(32).toString('base64url');
    await c.query(`insert into atlas_sessions(token_hash, email, expires_at) values ($1,$2, now() + ($3 || ' hours')::interval)`, [hash('s:' + token), email, String(SESSION_HOURS)]);
    await c.query('delete from atlas_sessions where expires_at < now()');
    await c.query('update atlas_users set last_sign_in = now() where email = $1', [email]);
    await audit(c, email, 'sign-in', email, 'from ' + req.ip);
    const me = (await c.query(`select ${COLS} from atlas_users where email = $1`, [email])).rows[0];
    await c.query('commit');
    // the session travels in a cookie that page scripts cannot read; the atlas opens only once the person has their own password
    return { me, must_change: must, setCookie: cookieFor(req, token, SESSION_HOURS * 3600) };
  } catch (e) { try { await c.query('rollback') } catch (_) { } throw e } finally { c.release() }
}
async function changePassword(req) {
  const { me, token } = await sessionUser(req, true);
  const cur = String(req.body.current || ''), nw = String(req.body.new || '');
  const row = (await q('select pw_hash from atlas_passwords where email = $1', [me.email])).rows[0];
  await ipCheck(req);
  if (!row || !(await checkPassword(cur, row.pw_hash))) { await ipFail(req); throw err(400, 'bad-current', 'The current password is not right.') }
  const prob = passwordProblem(nw, me.email); if (prob) throw err(400, 'weak', prob);
  if (nw === cur) throw err(400, 'same', 'Choose a password that is different from the current one.');
  await q('update atlas_passwords set pw_hash = $2, must_change = false, failed = 0, locked_until = null, changed_at = now() where email = $1', [me.email, await hashPassword(nw)]);
  await q('delete from atlas_sessions where email = $1 and token_hash <> $2', [me.email, hash('s:' + token)]);   // sign out everywhere else
  await audit(null, me.email, 'password changed', me.email);
  return { ok: true, me };
}
async function session(req) { const { me } = await sessionUser(req); return { me } }
async function logout(req) { try { const { token } = await sessionUser(req, true); await q('delete from atlas_sessions where token_hash = $1', [hash('s:' + token)]) } catch (_) { } return { ok: true, setCookie: cookieFor(req, 'x', 0) } }

function rowFrom(body, allowEmail) {
  const out = {};
  for (const f of FIELDS) {
    if (!(f in body) || (f === 'email' && !allowEmail)) continue;
    let v = body[f];
    if (f === 'active') v = v === true || v === 'true';
    else { v = v == null ? null : String(v).trim().slice(0, 200); if (v === '' && !['email', 'full_name', 'username', 'role'].includes(f)) v = null; if (f === 'email' && v) v = v.toLowerCase() }
    out[f] = v;
  }
  return out;
}
async function asActor(actor, fn) {
  const c = await db().connect();
  try { await c.query('begin'); await c.query(`select set_config('atlas.actor', $1, true)`, [actor]); const r = await fn(c); await c.query('commit'); return r }
  catch (e) { try { await c.query('rollback') } catch (_) { } throw e } finally { c.release() }
}
async function users(req) {
  const { me } = await sessionUser(req);
  const admin = me.role === 'admin';
  const target = cleanEmail(req.query.email);
  if (req.method === 'GET') {
    if (!admin) return [me];                                   // a normal user sees only their own row
    return (await q(`select ${COLS} from atlas_users order by lower(full_name)`)).rows;
  }
  if (!admin) throw err(403, 'forbidden', 'permission denied');
  if (req.method === 'POST') {
    const row = rowFrom(req.body, true);
    if (!row.email || !row.full_name || !row.username) throw err(400, 'required', 'Full name, user name and email are required.');
    const keys = Object.keys(row);
    return asActor(me.email, async c => {
      const r = await c.query(`insert into atlas_users(${keys.join(', ')}) values (${keys.map((_, i) => '$' + (i + 1)).join(', ')}) returning ${COLS}`, keys.map(k => row[k]));
      const temp = tempPassword();
      await c.query('insert into atlas_passwords(email, pw_hash, must_change) values ($1,$2,true)', [r.rows[0].email, await hashPassword(temp)]);
      await audit(c, me.email, 'user added', r.rows[0].email, r.rows[0].role);
      return [{ ...r.rows[0], temp_password: temp }];        // shown once to the administrator, never stored in plain form
    });
  }
  if (!EMAIL_RE.test(target)) throw err(400, 'bad-email', 'Choose a user first.');
  if (req.method === 'PATCH' && req.body.reset_password === true) {
    return asActor(me.email, async c => {
      const u = (await c.query(`select ${COLS} from atlas_users where email = $1`, [target])).rows[0];
      if (!u) throw err(404, 'not-found', 'That user is no longer on the list.');
      if (u.email === me.email) throw err(409, 'rule', 'To change your own password, use Change Password.');
      if (u.is_owner) throw err(409, 'rule', 'Only the owner can change the owner password.');
      const temp = tempPassword();
      await c.query(`insert into atlas_passwords(email, pw_hash, must_change) values ($1,$2,true)
                     on conflict (email) do update set pw_hash = excluded.pw_hash, must_change = true, failed = 0, locked_until = null, changed_at = now()`, [target, await hashPassword(temp)]);
      await c.query('delete from atlas_sessions where email = $1', [target]);
      await audit(c, me.email, 'password reset', target);
      return [{ ...u, temp_password: temp }];
    });
  }
  if (req.method === 'PATCH') {
    const row = rowFrom(req.body, false), keys = Object.keys(row);
    if (!keys.length) throw err(400, 'nothing', 'Nothing to change.');
    return asActor(me.email, async c => {
      const r = await c.query(`update atlas_users set ${keys.map((k, i) => `${k} = $${i + 2}`).join(', ')} where email = $1 returning ${COLS}`, [target, ...keys.map(k => row[k])]);
      if (!r.rows[0]) throw err(404, 'not-found', 'That user is no longer on the list.');
      await audit(c, me.email, 'user changed', target, keys.join(',')); return r.rows;
    });
  }
  if (req.method === 'DELETE') {
    return asActor(me.email, async c => {
      const r = await c.query(`delete from atlas_users where email = $1 returning email`, [target]);
      if (!r.rows[0]) throw err(404, 'not-found', 'That user is no longer on the list.');
      await audit(c, me.email, 'user removed', target); return r.rows;
    });
  }
  throw err(405, 'method', 'Not allowed.');
}

const MIGRATE = `
  alter table atlas_sessions add column if not exists last_seen timestamptz not null default now();
  create table if not exists atlas_attempts (ip text not null, at timestamptz not null default now());
  create index if not exists atlas_attempts_ip on atlas_attempts (ip, at);`;
// ---- first start: create the tables and the owner from the settings ---------------
let ready = null;
async function setup() {
  const has = (await q(`select to_regclass('atlas_users') is not null and to_regclass('atlas_passwords') is not null and to_regclass('atlas_audit') is not null as ok`)).rows[0].ok;
  if (!has) await q(SCHEMA);
  await q(MIGRATE);
  const E = process.env, key = (E.ATLAS_DATA_KEY || '').trim();
  if (key.length >= 40) await q(`insert into atlas_secret(id, k) values (1, $1) on conflict (id) do update set k = excluded.k where atlas_secret.k <> excluded.k`, [key]);
  const email = cleanEmail(E.ATLAS_OWNER_EMAIL);
  if (EMAIL_RE.test(email) && !(await q('select 1 from atlas_users where is_owner')).rows[0]) {
    await q(`insert into atlas_users(email, full_name, username, role, active, is_owner, created_by) values ($1,$2,$3,'admin',true,true,'setup')
             on conflict (email) do update set role = 'admin', active = true, is_owner = true`, [email, (E.ATLAS_OWNER_NAME || 'Administrator').trim(), (E.ATLAS_OWNER_USER || 'admin').trim()]);
  }
  // Owner recovery: set ATLAS_OWNER_RECOVERY to any new word. Once per word, the owner password is cleared, the owner is signed out,
  // and the site shows the setup screen again, where a new password is set with the portal key. The owner email is written to the server log.
  const rec = (E.ATLAS_OWNER_RECOVERY || '').trim();
  if (rec) {
    await q('create table if not exists atlas_meta (key text primary key, value text)');
    const last = (await q(`select value from atlas_meta where key = 'owner_recovery'`)).rows[0];
    if (!last || last.value !== rec) {
      const o = (await q('select email from atlas_users where is_owner')).rows[0];
      if (o) {
        await q('delete from atlas_passwords where email = $1', [o.email]); await q('delete from atlas_sessions where email = $1', [o.email]);
        await audit(null, 'recovery', 'owner recovery', o.email, 'password cleared by server setting');
        console.log('OWNER RECOVERY APPLIED. Owner sign-in email: ' + o.email + ' . Open the site and set a new password with the portal key.');
      }
      await q(`insert into atlas_meta(key, value) values ('owner_recovery', $1) on conflict (key) do update set value = excluded.value`, [rec]);
    }
  }
  // Owner temporary login: set ATLAS_OWNER_TEMP_LOGIN to any new word. Once per word, the owner gets a new temporary password,
  // written to the server log together with the owner email. It must be changed at first sign-in and lasts 7 days.
  const tl = (E.ATLAS_OWNER_TEMP_LOGIN || '').trim();
  if (tl) {
    await q('create table if not exists atlas_meta (key text primary key, value text)');
    const last = (await q(`select value from atlas_meta where key = 'owner_temp_login'`)).rows[0];
    if (!last || last.value !== tl) {
      const o = (await q('select email from atlas_users where is_owner')).rows[0];
      if (o) {
        const temp = tempPassword();
        await q(`insert into atlas_passwords(email, pw_hash, must_change) values ($1,$2,true)
                 on conflict (email) do update set pw_hash = excluded.pw_hash, must_change = true, failed = 0, locked_until = null, changed_at = now()`, [o.email, await hashPassword(temp)]);
        await q('delete from atlas_sessions where email = $1', [o.email]);
        await audit(null, 'recovery', 'owner temporary login', o.email, 'temporary password issued by server setting');
        console.log('OWNER TEMPORARY LOGIN. Sign-in email: ' + o.email + ' . Temporary password: ' + temp + ' . It must be changed at first sign-in and lasts 7 days.');
      }
      await q(`insert into atlas_meta(key, value) values ('owner_temp_login', $1) on conflict (key) do update set value = excluded.value`, [tl]);
    }
  }
  const pw = E.ATLAS_OWNER_PASSWORD || '';
  if (pw.length >= MIN_PASSWORD) {   // only when the owner has no password yet; never overwrites one
    const o = (await q(`select u.email from atlas_users u left join atlas_passwords p on p.email = u.email where u.is_owner and p.email is null`)).rows[0];
    if (o) await q('insert into atlas_passwords(email, pw_hash, must_change) values ($1,$2,true) on conflict (email) do nothing', [o.email, await hashPassword(pw)]);
  }
}
function ensureReady() { if (!ready) ready = setup().catch(e => { ready = null; throw e }); return ready }
async function health() {
  await ensureReady();
  const r = (await q(`select (select count(*) from atlas_secret) as k, (select count(*) from atlas_users where is_owner) as o,
                             (select count(*) from atlas_passwords p join atlas_users u on u.email = p.email where u.is_owner) as p`)).rows[0];
  const missing = []; if (!+r.k) missing.push('ATLAS_DATA_KEY'); if (!+r.o) missing.push('ATLAS_OWNER_EMAIL'); if (!+r.p) missing.push('ATLAS_OWNER_PASSWORD');
  return missing.length ? { ok: false, database: true, missing } : { ok: true };
}

// ---- first run in the browser: whoever holds the portal key creates the owner account ----
async function setupNeeded() {
  const r = (await q(`select (select count(*) from atlas_secret) as k, (select count(*) from atlas_users where is_owner) as o,
                             (select count(*) from atlas_passwords p join atlas_users u on u.email = p.email where u.is_owner) as p`)).rows[0];
  return !+r.k || !+r.o || !+r.p;
}
async function setupStatus() { const needed = await setupNeeded(); const recovery = needed && !!(await q('select 1 from atlas_users where is_owner')).rows[0]; return { needed, recovery } }
async function setupRun(req) {
  if (!(await setupNeeded())) throw err(409, 'done', 'The administrator is already set up.');
  await ipCheck(req);
  const email = cleanEmail(req.body.email), name = String(req.body.full_name || '').trim().slice(0, 160), pw = String(req.body.password || ''), key = String(req.body.key || '').trim();
  if (!same(crypto.createHash('sha256').update(key).digest('hex'), KEY_SHA256)) { await audit(null, email, 'setup refused', email, 'wrong key, from ' + req.ip); await ipFail(req); throw err(403, 'bad-key', 'That portal key is not right.') }
  const existing = (await q('select email from atlas_users where is_owner')).rows[0];
  if (!existing) { if (!EMAIL_RE.test(email)) throw err(400, 'bad-email', 'Enter a full email address.'); if (!name) throw err(400, 'required', 'Enter your full name.') }
  const prob = passwordProblem(pw, existing ? existing.email : email); if (prob) throw err(400, 'weak', prob);
  const c = await db().connect();
  try {
    await c.query('begin'); await c.query('lock table atlas_secret in exclusive mode');
    const again = (await c.query(`select (select count(*) from atlas_secret) as k, (select count(*) from atlas_passwords p join atlas_users u on u.email = p.email where u.is_owner) as p`)).rows[0];
    if (+again.k && +again.p) { await c.query('commit'); throw err(409, 'done', 'The administrator is already set up.') }
    await c.query(`insert into atlas_secret(id, k) values (1, $1) on conflict (id) do update set k = excluded.k`, [key]);
    let owner = (await c.query('select email from atlas_users where is_owner')).rows[0];
    if (!owner) {
      const uname = (email.split('@')[0].replace(/[^a-z0-9._-]/g, '') || 'admin').slice(0, 40);
      await c.query(`insert into atlas_users(email, full_name, username, role, active, is_owner, created_by) values ($1,$2,$3,'admin',true,true,'setup')
                     on conflict (email) do update set role = 'admin', active = true, is_owner = true, full_name = excluded.full_name`, [email, name, uname]);
      owner = { email };
    }
    await c.query(`insert into atlas_passwords(email, pw_hash, must_change) values ($1,$2,false)
                   on conflict (email) do update set pw_hash = excluded.pw_hash, must_change = false, failed = 0, locked_until = null`, [owner.email, await hashPassword(pw)]);
    const token = crypto.randomBytes(32).toString('base64url');
    await c.query(`insert into atlas_sessions(token_hash, email, expires_at) values ($1,$2, now() + ($3 || ' hours')::interval)`, [hash('s:' + token), owner.email, String(SESSION_HOURS)]);
    await c.query('update atlas_users set last_sign_in = now() where email = $1', [owner.email]);
    await audit(c, owner.email, 'setup completed', owner.email);
    const me = (await c.query(`select ${COLS} from atlas_users where email = $1`, [owner.email])).rows[0];
    await c.query('commit');
    return { me, must_change: false, setCookie: cookieFor(req, token, SESSION_HOURS * 3600) };
  } catch (e) { try { await c.query('rollback') } catch (_) { } throw e } finally { c.release() }
}

const ROUTES = { 'GET app': appCode, 'GET setup/status': setupStatus, 'POST setup': setupRun, 'POST auth/login': login, 'POST auth/password': changePassword, 'GET session': session, 'POST auth/logout': logout,
  'GET users': users, 'POST users': users, 'PATCH users': users, 'DELETE users': users, 'GET health': health };

function clientIp(h, fallback) {
  const real = String(h['x-real-ip'] || '').trim(); if (real) return real.slice(0, 64);
  const xff = String(h['x-forwarded-for'] || '').split(',').map(s => s.trim()).filter(Boolean);
  return (xff.length ? xff[xff.length - 1] : (fallback || 'unknown')).slice(0, 64);
}
// req = { method, path (after /api/), query {}, headers {}, body {}, ip }  ->  { status, body | raw, headers }
export async function handle(req) {
  try {
    const fn = ROUTES[req.method + ' ' + req.path.replace(/^\/+|\/+$/g, '')];
    if (!fn) return { status: 404, body: { error: 'not-found', message: 'Not found.' } };
    // Requests must come from the atlas page itself: a custom header (which other sites cannot send) and, when present, a matching origin.
    if (req.path.replace(/^\/+|\/+$/g, '') !== 'health') {
      if (req.headers['x-atlas-request'] !== '1') return { status: 403, body: { error: 'forbidden', message: 'Not allowed.' } };
      const origin = String(req.headers.origin || ''), host = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
      if (origin && host && origin.replace(/^https?:\/\//, '') !== host) return { status: 403, body: { error: 'forbidden', message: 'Not allowed.' } };
      const site = String(req.headers['sec-fetch-site'] || ''); if (site && site !== 'same-origin' && site !== 'none') return { status: 403, body: { error: 'forbidden', message: 'Not allowed.' } };
    }
    req.body = req.body && typeof req.body === 'object' ? req.body : {};
    req.ip = clientIp(req.headers, req.ip);
    await ensureReady();
    const out = await fn(req);
    if (out && out.raw) return { status: 200, raw: out.raw, headers: out.headers || {} };
    const headers = {}; if (out && out.setCookie) { headers['Set-Cookie'] = out.setCookie; delete out.setCookie }
    return { status: 200, body: out, headers };
  } catch (e) {
    if (e && e.status) return { status: e.status, body: { error: e.code || 'error', message: e.message } };
    // database rule messages (unique, check, owner guard) are safe to show; anything else is not
    if (e && ['23505', '23514', '23502', 'P0001'].includes(e.code)) return { status: 409, body: { error: 'rule', message: e.message } };
    console.error('atlas api error', e && e.code, String(e && e.message).slice(0, 300));
    return { status: 500, body: { error: 'server', message: 'The service had a problem. Try again in a moment.' } };
  }
}
export async function readBody(nodeReq) {
  if (nodeReq.body && typeof nodeReq.body === 'object') return nodeReq.body;
  if (typeof nodeReq.body === 'string') { try { return JSON.parse(nodeReq.body) } catch (_) { return {} } }
  const chunks = []; let n = 0;
  for await (const ch of nodeReq) { n += ch.length; if (n > 20000) break; chunks.push(ch) }
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') } catch (_) { return {} }
}
export async function nodeHandler(nodeReq, nodeRes) {
  const u = new URL(nodeReq.url, 'http://x');
  const path = (u.searchParams.get('__p') || u.pathname.replace(/^\/api\/?/, ''));
  const body = ['POST', 'PATCH'].includes(nodeReq.method) ? await readBody(nodeReq) : {};
  const r = await handle({ method: nodeReq.method, path, query: Object.fromEntries(u.searchParams), headers: nodeReq.headers, body, ip: nodeReq.socket && nodeReq.socket.remoteAddress });
  nodeRes.statusCode = r.status;
  nodeRes.setHeader('Cache-Control', 'no-store');
  for (const [k, v] of Object.entries(r.headers || {})) nodeRes.setHeader(k, v);
  if (r.raw) return nodeRes.end(r.raw);
  nodeRes.setHeader('Content-Type', 'application/json; charset=utf-8');
  nodeRes.end(JSON.stringify(r.body));
}
