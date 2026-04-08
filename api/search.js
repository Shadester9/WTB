// api/search.js — Perplexity API proxy
// Protected: origin check · bot filter · 20 req/IP/hour rate limit

import { rateLimit, getClientIP, isBot, checkOrigin } from '../lib/rateLimit.js';

const PPLX_KEY = process.env.PPLX_KEY;
const PPLX_URL = 'https://api.perplexity.ai/chat/completions';

export default async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin',  process.env.ALLOWED_ORIGIN || '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') return res.status(200).end();
  if (req.method !== 'POST')   return res.status(405).end();

  if (!checkOrigin(req))  return res.status(403).json({ error: 'Forbidden' });
  if (isBot(req))         return res.status(403).json({ error: 'Forbidden' });

  const ip = getClientIP(req);
  const rl = rateLimit(ip, { windowMs: 60 * 60 * 1000, max: 20 }); // 20/hour per IP
  if (!rl.ok) {
    return res.status(429).json({
      error:   'rate_limited',
      message: `Too many requests. Try again in ${Math.ceil(rl.waitSec / 60)} min.`,
    });
  }

  let body;
  try { body = req.body; } catch(e) { return res.status(400).end(); }
  if (!body?.messages?.length) return res.status(400).json({ error: 'Invalid request' });

  const userMsg = body.messages.find(m => m.role === 'user')?.content || '';
  if (userMsg.length > 500) return res.status(400).json({ error: 'Query too long' });

  try {
    const upstream = await fetch(PPLX_URL, {
      method:  'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + PPLX_KEY },
      body: JSON.stringify({
        model:         body.model || 'sonar',
        messages:      body.messages,
        temperature:   body.temperature ?? 0.2,
        max_tokens:    Math.min(body.max_tokens || 1400, 2000),
        return_images: body.return_images ?? false,
      }),
    });
    const data = await upstream.json();
    return res.status(upstream.status).json(data);
  } catch(e) {
    return res.status(502).json({ error: 'Upstream error' });
  }
}
