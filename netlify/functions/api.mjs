// Netlify entry point: every /api/* request comes here.
import { handle } from '../../lib/atlas_api.mjs';
export default async (request) => {
  const u = new URL(request.url);
  let body = {};
  if (['POST', 'PATCH'].includes(request.method)) { try { const t = await request.text(); body = t.length < 20000 ? JSON.parse(t || '{}') : {} } catch (_) { body = {} } }
  const r = await handle({ method: request.method, path: u.pathname.replace(/^\/api\/?/, ''), query: Object.fromEntries(u.searchParams), headers: Object.fromEntries(request.headers), body });
  return new Response(JSON.stringify(r.body), { status: r.status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } });
};
export const config = { path: '/api/*' };
