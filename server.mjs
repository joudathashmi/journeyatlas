// Run the Sector Journey Atlas on your own server:  DATABASE_URL=... node server.mjs
// Serves the portal page and the sign-in service from one place. Port: PORT (default 8080).
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { nodeHandler } from './lib/atlas_api.mjs';
const here = path.dirname(fileURLToPath(import.meta.url));
const HEAD = JSON.parse(fs.readFileSync(path.join(here, 'vercel.json'), 'utf8')).headers[0].headers;
http.createServer(async (req, res) => {
  try {
    for (const h of HEAD) res.setHeader(h.key, h.value);
    if (String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'http' && req.url !== '/healthz') { res.statusCode = 308; res.setHeader('Location', 'https://' + String(req.headers.host || '') + req.url); return res.end() }
    if (req.url.startsWith('/api/')) return await nodeHandler(req, res);
    if (req.method !== 'GET' && req.method !== 'HEAD') { res.statusCode = 405; return res.end() }
    const p = req.url.split('?')[0];
    if (p === '/healthz') { res.setHeader('Content-Type', 'text/plain'); return res.end('ok') }
    if (p !== '/' && p !== '/index.html') { res.statusCode = 404; return res.end('Not found') }
    res.setHeader('Content-Type', 'text/html; charset=utf-8'); res.setHeader('Cache-Control', 'no-cache');
    fs.createReadStream(path.join(here, 'public', 'index.html')).pipe(res);
  } catch (e) { res.statusCode = 500; res.end('Server error') }
}).listen(+process.env.PORT || 8080, process.env.ATLAS_HOST || '0.0.0.0', () => console.log('Sector Journey Atlas running on port ' + (+process.env.PORT || 8080)));
