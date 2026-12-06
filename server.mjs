// Run the Sector Journey Atlas on your own server:  DATABASE_URL=... node server.mjs
// Serves the portal page and the sign-in service from one place. Port: PORT (default 8080).
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const here = path.dirname(fileURLToPath(import.meta.url));
// Read settings from a .env file in this folder, if there is one. Real environment variables win.
(function loadEnv() { try { for (const line of fs.readFileSync(path.join(here, '.env'), 'utf8').split(/\r?\n/)) { const m = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/.exec(line); if (!m || line.trim().startsWith('#')) continue; let v = m[2].trim(); if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) v = v.slice(1, -1); if (process.env[m[1]] === undefined) process.env[m[1]] = v } } catch (_) { } })();
const { nodeHandler } = await import('./lib/atlas_api.mjs');
const FORCE_HTTPS = process.env.ATLAS_FORCE_HTTPS === '1' || (process.env.ATLAS_FORCE_HTTPS !== '0' && !!process.env.RAILWAY_ENVIRONMENT_NAME);
const HEAD = JSON.parse(fs.readFileSync(path.join(here, 'vercel.json'), 'utf8')).headers[0].headers;
http.createServer(async (req, res) => {
  try {
    const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
    // HSTS only over HTTPS; the HTTP to HTTPS redirect only where HTTPS is known to exist (Railway, or ATLAS_FORCE_HTTPS=1)
    for (const h of HEAD) if (h.key !== 'Strict-Transport-Security' || proto === 'https') res.setHeader(h.key, h.value);
    if (FORCE_HTTPS && proto === 'http' && req.url !== '/healthz') { res.statusCode = 308; res.setHeader('Location', 'https://' + String(req.headers.host || '') + req.url); return res.end() }
    if (req.url.startsWith('/api/')) return await nodeHandler(req, res);
    if (req.method !== 'GET' && req.method !== 'HEAD') { res.statusCode = 405; return res.end() }
    const p = req.url.split('?')[0];
    if (p === '/healthz') { res.setHeader('Content-Type', 'text/plain'); return res.end('ok') }
    if (p !== '/' && p !== '/index.html') { res.statusCode = 404; return res.end('Not found') }
    res.setHeader('Content-Type', 'text/html; charset=utf-8'); res.setHeader('Cache-Control', 'no-cache');
    fs.createReadStream(path.join(here, 'public', 'index.html')).pipe(res);
  } catch (e) { res.statusCode = 500; res.end('Server error') }
}).listen(+process.env.PORT || 8080, process.env.ATLAS_HOST || '0.0.0.0', () => console.log('Sector Journey Atlas running on port ' + (+process.env.PORT || 8080) + (process.env.DATABASE_URL ? '' : '  WARNING: DATABASE_URL is not set, sign-in will not work')));
process.on('unhandledRejection', e => console.error('error', String(e && e.message).slice(0, 300)));
