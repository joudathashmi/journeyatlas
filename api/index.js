// Vercel entry point: every /api/* request comes here (see vercel.json).
import { nodeHandler } from '../lib/atlas_api.mjs';
export default async function handler(req, res) { return nodeHandler(req, res) }
