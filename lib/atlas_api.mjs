// Sector Journey Atlas: sign-in and user list service on plain PostgreSQL.
// Settings come from the environment (never from the code):
//   DATABASE_URL     postgres://user:password@host:5432/dbname   (required)
//   ATLAS_SITE_URL   the portal address, used in the sign-in email link (recommended)
//   Mail, one of:    SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, MAIL_FROM
//                    or RESEND_API_KEY and MAIL_FROM
//   ATLAS_SECRET     optional extra secret used when hashing codes and sessions
import pg from 'pg';
import crypto from 'node:crypto';
import fs from 'node:fs';

const CODE_MINUTES = 10, RESEND_SECONDS = 60, MAX_ATTEMPTS = 5, SESSION_HOURS = 12;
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

// ---- mail -------------------------------------------------------------------
function mailReady() { return !!(process.env.ATLAS_MAIL_FILE || process.env.RESEND_API_KEY || process.env.SMTP_HOST) }
async function sendMail(to, subject, text, html) {
  const from = process.env.MAIL_FROM || process.env.SMTP_USER || 'no-reply@localhost';
  if (process.env.ATLAS_MAIL_FILE) {            // test mode only: write the email to a file instead of sending it
    fs.appendFileSync(process.env.ATLAS_MAIL_FILE, JSON.stringify({ to, subject, text }) + '\n'); return;
  }
  if (process.env.RESEND_API_KEY) {
    const r = await fetch('https://api.resend.com/emails', { method: 'POST', headers: { Authorization: 'Bearer ' + process.env.RESEND_API_KEY, 'Content-Type': 'application/json' }, body: JSON.stringify({ from, to: [to], subject, text, html }) });
    if (!r.ok) throw new Error('mail ' + r.status); return;
  }
  const nodemailer = (await import('nodemailer')).default;
  const port = +process.env.SMTP_PORT || 587;
  const t = nodemailer.createTransport({ host: process.env.SMTP_HOST, port, secure: port === 465, auth: process.env.SMTP_USER ? { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS } : undefined });
  await t.sendMail({ from, to, subject, text, html });
}
function siteUrl(req) {
  const s = (process.env.ATLAS_SITE_URL || '').trim().replace(/\/+$/, '');
  if (s) return s;
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
  if (!/^[a-z0-9.-]+(:\d+)?$/i.test(host)) return '';
  const proto = String(req.headers['x-forwarded-proto'] || (/^(localhost|127\.)/.test(host) ? 'http' : 'https')).split(',')[0].trim();
  return proto + '://' + host;
}

// ---- sessions ---------------------------------------------------------------
async function sessionUser(req) {
  const m = /^Bearer\s+([A-Za-z0-9_-]{20,})$/.exec(String(req.headers.authorization || ''));
  if (!m) throw err(401, 'signed-out', 'Please sign in.');
  const r = await q(`select ${COLS.split(', ').map(c => 'u.' + c).join(', ')} from atlas_sessions s join atlas_users u on u.email = s.email
                     where s.token_hash = $1 and s.expires_at > now()`, [hash('s:' + m[1])]);
  const me = r.rows[0];
  if (!me) throw err(401, 'signed-out', 'Your sign-in has ended. Please sign in again.');
  if (!me.active) throw err(403, 'not-listed', 'This email has been blocked.');
  return { me, token: m[1] };
}
async function theKey() { const r = await q('select k from atlas_secret where id = 1'); if (!r.rows[0]) throw err(503, 'no-key', 'The portal key is not set up yet.'); return r.rows[0].k }

// ---- routes -----------------------------------------------------------------
async function authRequest(req) {
  const email = cleanEmail(req.body.email);
  if (!EMAIL_RE.test(email)) throw err(400, 'bad-email', 'Enter a full email address.');
  const u = (await q('select email, full_name, active from atlas_users where email = $1', [email])).rows[0];
  if (!u || !u.active) { await audit(null, email, 'sign-in refused', email, 'not on the list'); throw err(403, 'not-listed', 'This email is not on the access list.') }
  if (!mailReady()) throw err(503, 'no-mail', 'The email service is not set up yet.');
  const last = (await q('select extract(epoch from now() - sent_at) as age from atlas_codes where email = $1', [email])).rows[0];
  if (last && +last.age < RESEND_SECONDS) throw err(429, 'wait', 'A code was sent a moment ago. Wait a minute and try again.');
  const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
  await q(`insert into atlas_codes(email, code_hash, sent_at, expires_at, attempts) values ($1,$2,now(),now() + ($3 || ' minutes')::interval,0)
           on conflict (email) do update set code_hash = excluded.code_hash, sent_at = excluded.sent_at, expires_at = excluded.expires_at, attempts = 0`,
    [email, hash('c:' + email + ':' + code), String(CODE_MINUTES)]);
  const site = siteUrl(req), link = site ? `${site}/#signin=${encodeURIComponent(email)}:${code}` : '';
  const text = `Your sign-in code for the Sector Journey Atlas is ${code}\n\nIt works for ${CODE_MINUTES} minutes and can be used once.` + (link ? `\n\nOr open this link on the same device:\n${link}` : '') + `\n\nIf you did not ask for this, ignore this email.`;
  const html = `<div style="font-family:Segoe UI,Arial,sans-serif;font-size:15px;color:#16241f"><p>Your sign-in code for the Sector Journey Atlas is</p><p style="font-size:28px;letter-spacing:6px;font-weight:700;color:#00714D">${code}</p><p>It works for ${CODE_MINUTES} minutes and can be used once.</p>${link ? `<p><a href="${link}" style="color:#00714D">Or open the atlas with this link</a> on the same device.</p>` : ''}<p style="color:#667">If you did not ask for this, ignore this email.</p></div>`;
  try { await sendMail(email, 'Your Sign-In Code: Sector Journey Atlas', text, html) }
  catch (e) { await q('delete from atlas_codes where email = $1', [email]); console.error('mail failed', String(e && e.message).slice(0, 200)); throw err(502, 'mail-failed', 'The sign-in email could not be sent.') }
  return { ok: true, minutes: CODE_MINUTES };
}
async function authVerify(req) {
  const email = cleanEmail(req.body.email), code = String(req.body.code || '').replace(/\s+/g, '');
  const bad = () => err(401, 'bad-code', 'That code did not work.');
  if (!EMAIL_RE.test(email) || !/^\d{6}$/.test(code)) throw bad();
  const c = await db().connect();
  try {
    await c.query('begin');
    const r = (await c.query(`select c.code_hash, c.attempts, c.expires_at > now() as live, u.active from atlas_codes c join atlas_users u on u.email = c.email where c.email = $1 for update of c`, [email])).rows[0];
    if (!r || !r.active || !r.live || r.attempts >= MAX_ATTEMPTS) { if (r) await c.query('delete from atlas_codes where email = $1', [email]); await c.query('commit'); throw bad() }
    if (!same(r.code_hash, hash('c:' + email + ':' + code))) { await c.query('update atlas_codes set attempts = attempts + 1 where email = $1', [email]); await c.query('commit'); throw bad() }
    await c.query('delete from atlas_codes where email = $1', [email]);
    const token = crypto.randomBytes(32).toString('base64url');
    await c.query(`insert into atlas_sessions(token_hash, email, expires_at) values ($1,$2, now() + ($3 || ' hours')::interval)`, [hash('s:' + token), email, String(SESSION_HOURS)]);
    await c.query('delete from atlas_sessions where expires_at < now()');
    await c.query('update atlas_users set last_sign_in = now() where email = $1', [email]);
    await audit(c, email, 'sign-in', email);
    const me = (await c.query(`select ${COLS} from atlas_users where email = $1`, [email])).rows[0];
    await c.query('commit');
    return { token, expires_in: SESSION_HOURS * 3600, me, k: await theKey() };
  } catch (e) { try { await c.query('rollback') } catch (_) { } throw e } finally { c.release() }
}
async function session(req) { const { me } = await sessionUser(req); return { me, k: await theKey() } }
async function logout(req) { try { const { token } = await sessionUser(req); await q('delete from atlas_sessions where token_hash = $1', [hash('s:' + token)]) } catch (_) { } return { ok: true } }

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
      await audit(c, me.email, 'user added', r.rows[0].email, r.rows[0].role); return r.rows;
    });
  }
  if (!EMAIL_RE.test(target)) throw err(400, 'bad-email', 'Choose a user first.');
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

const ROUTES = { 'POST auth/request': authRequest, 'POST auth/verify': authVerify, 'GET session': session, 'POST auth/logout': logout,
  'GET users': users, 'POST users': users, 'PATCH users': users, 'DELETE users': users, 'GET health': async () => { await q('select 1'); return { ok: true, mail: mailReady() } } };

// req = { method, path (after /api/), query {}, headers {}, body {} }  ->  { status, body }
export async function handle(req) {
  try {
    const fn = ROUTES[req.method + ' ' + req.path.replace(/^\/+|\/+$/g, '')];
    if (!fn) return { status: 404, body: { error: 'not-found', message: 'Not found.' } };
    req.body = req.body && typeof req.body === 'object' ? req.body : {};
    return { status: 200, body: await fn(req) };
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
  const r = await handle({ method: nodeReq.method, path, query: Object.fromEntries(u.searchParams), headers: nodeReq.headers, body });
  nodeRes.statusCode = r.status;
  nodeRes.setHeader('Content-Type', 'application/json; charset=utf-8');
  nodeRes.setHeader('Cache-Control', 'no-store');
  nodeRes.end(JSON.stringify(r.body));
}
