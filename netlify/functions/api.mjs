// Netlify entry point: every /api/* request comes here.
import { handle } from '../../lib/atlas_api.mjs';
export default async (request, context) => {
  const u = new URL(request.url);
  let body = {};
  if (['POST', 'PATCH'].includes(request.method)) { try { const t = await request.text(); body = t.length < 20000 ? JSON.parse(t || '{}') : {} } catch (_) { body = {} } }
  const r = await handle({ method: request.method, path: u.pathname.replace(/^\/api\/?/, ''), query: Object.fromEntries(u.searchParams), headers: Object.fromEntries(request.headers), body, ip: context && context.ip });
  const headers = { 'Cache-Control': 'no-store', ...(r.headers || {}) };
  if (r.raw) return new Response(r.raw, { status: r.status, headers });
  return new Response(JSON.stringify(r.body), { status: r.status, headers: { ...headers, 'Content-Type': 'application/json; charset=utf-8' } });
};
export const config = { path: '/api/*' };
