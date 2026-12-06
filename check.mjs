// Pre-flight check:  npm run check
// Tells you exactly what is installed, what is missing, and what to do next. Changes nothing.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const here = path.dirname(fileURLToPath(import.meta.url));
try { for (const line of fs.readFileSync(path.join(here, '.env'), 'utf8').split(/\r?\n/)) { const m = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/.exec(line); if (!m || line.trim().startsWith('#')) continue; let v = m[2].trim(); if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) v = v.slice(1, -1); if (process.env[m[1]] === undefined) process.env[m[1]] = v } } catch (_) { }
let bad = 0; const ok = (m) => console.log('  OK    ' + m), no = (m, fix) => { bad++; console.log('  FAIL  ' + m + (fix ? '\n        Fix: ' + fix : '')) }, note = (m) => console.log('  NOTE  ' + m);
console.log('\nSector Journey Atlas: pre-flight check\n');
const [maj, min] = process.versions.node.split('.').map(Number);
(maj > 20 || (maj === 20 && min >= 0)) ? ok('Node.js ' + process.versions.node) : no('Node.js ' + process.versions.node + ' is too old', 'install Node.js 20 or later from https://nodejs.org');
for (const f of ['server.mjs', 'lib/atlas_api.mjs', 'lib/atlas_enc.mjs', 'lib/keycheck.mjs', 'lib/schema.mjs', 'public/index.html']) fs.existsSync(path.join(here, f)) ? null : no('missing file ' + f, 'download the repository again');
if (!bad) ok('all program files are present');
let pg = null;
try { pg = (await import('pg')).default; ok('database driver is installed') } catch (_) { no('packages are not installed', 'run: npm install') }
const url = process.env.DATABASE_URL;
if (!url || /user:password@host/.test(url)) no('DATABASE_URL is not set', 'copy .env.example to .env and put your PostgreSQL address in DATABASE_URL (or use "npm run local", which needs no database)');
else if (pg) {
  const c = new pg.Client({ connectionString: url, connectionTimeoutMillis: 8000, ...(process.env.PGSSL === 'require' ? { ssl: { rejectUnauthorized: false } } : {}) });
  try {
    await c.connect(); const v = (await c.query('show server_version')).rows[0].server_version; ok('connected to PostgreSQL ' + v);
    if (parseInt(v, 10) < 13) no('PostgreSQL ' + v + ' is too old', 'use PostgreSQL 13 or later');
    const can = (await c.query(`select has_database_privilege(current_database(), 'CREATE') as c`)).rows[0].c;
    can ? ok('this database user may create tables') : no('this database user may not create tables', 'grant it ownership of the database, or run db/atlas_postgres_setup.sql as an administrator');
    const t = (await c.query(`select to_regclass('atlas_users') is not null as t`)).rows[0].t;
    if (!t) note('tables do not exist yet. They are created automatically the first time the server starts.');
    else {
      const r = (await c.query(`select (select count(*) from atlas_users) as users, (select count(*) from atlas_users where is_owner) as owner, (select count(*) from atlas_secret) as key`)).rows[0];
      ok(`tables exist: ${r.users} user(s)`);
      (+r.owner && +r.key) ? ok('administrator and portal key are set up') : note('no administrator yet. Open the site and complete the Set Up The Administrator screen (you need the portal key).');
    }
  } catch (e) { no('cannot connect to the database: ' + String(e.message).slice(0, 140), 'check DATABASE_URL (user, password, host, port, database name) and that PostgreSQL is running and reachable') }
  finally { try { await c.end() } catch (_) { } }
}
console.log(bad ? `\n${bad} problem(s) to fix before starting.\n` : `\nReady. Start it with:  npm start   then open http://localhost:${process.env.PORT || 8080}\n`);
process.exit(bad ? 1 : 0);
