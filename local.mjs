// Run the whole system on one computer with one command:  npm install && npm run local
// It starts its own private PostgreSQL (kept in the .localdb folder) and the atlas server. Nothing else needs installing.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const here = path.dirname(fileURLToPath(import.meta.url));
const dir = path.join(here, '.localdb'), DBPORT = +process.env.ATLAS_LOCAL_DB_PORT || 54329, PORT = +process.env.PORT || 8080;
let EmbeddedPostgres;
try { EmbeddedPostgres = (await import('embedded-postgres')).default }
catch (_) { console.error('\nRun "npm install" first (it downloads the local database).\n'); process.exit(1) }
const first = !fs.existsSync(path.join(dir, 'PG_VERSION'));
const pg = new EmbeddedPostgres({ databaseDir: dir, user: 'atlas', password: 'atlas-local-only', port: DBPORT, persistent: true, createPostgresUser: !!(process.getuid && process.getuid() === 0), onLog: () => {}, onError: e => { if (process.env.ATLAS_DEBUG) console.error(String(e).slice(0, 300)) } });
console.log(first ? 'First run: creating the local database (about a minute).' : 'Starting the local database.');
if (first) await pg.initialise();
await pg.start();
if (first) await pg.createDatabase('atlas');
process.env.DATABASE_URL = `postgres://atlas:atlas-local-only@127.0.0.1:${DBPORT}/atlas`;
process.env.PORT = String(PORT);
process.env.ATLAS_HOST = process.env.ATLAS_HOST || '127.0.0.1';      // this computer only; set ATLAS_HOST=0.0.0.0 to share on the network
const stop = async () => { try { await pg.stop() } catch (_) { } process.exit(0) };
process.on('SIGINT', stop); process.on('SIGTERM', stop);
await import('./server.mjs');
console.log(`\nOpen  http://localhost:${PORT}  in your browser.\nFirst time: fill in the Set Up The Administrator screen (it asks for the portal key).\nTo stop: press Ctrl+C in this window. Your users and passwords are kept in the .localdb folder.\n`);
