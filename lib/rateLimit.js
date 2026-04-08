// lib/rateLimit.js — shared in-memory rate limiter for all API routes
// Resets on Vercel cold start — good for soft abuse prevention without Upstash

const ipBuckets = new Map();

/**
 * @param {string} ip
 * @param {object} opts
 * @param {number} opts.windowMs   — sliding window in ms (default 60 000 = 1 min)
 * @param {number} opts.max        — max requests per window (default 10)
 * @returns {{ ok: boolean, waitSec: number }}
 */
export function rateLimit(ip, { windowMs = 60_000, max = 10 } = {}) {
  const now = Date.now();
  let bucket = ipBuckets.get(ip) || { ts: [] };

  // Prune timestamps outside the window
  bucket.ts = bucket.ts.filter(t => now - t < windowMs);

  if (bucket.ts.length >= max) {
    const waitSec = Math.ceil((windowMs - (now - bucket.ts[0])) / 1000);
    return { ok: false, waitSec };
  }

  bucket.ts.push(now);
  ipBuckets.set(ip, bucket);

  // Prevent unbounded memory growth
  if (ipBuckets.size > 20_000) {
    const oldest = [...ipBuckets.entries()]
      .sort((a, b) => (a[1].ts[0] || 0) - (b[1].ts[0] || 0))
      .slice(0, 5000)
      .map(e => e[0]);
    oldest.forEach(k => ipBuckets.delete(k));
  }

  return { ok: true, waitSec: 0 };
}

export function getClientIP(req) {
  return (
    req.headers['x-forwarded-for']?.split(',')[0].trim() ||
    req.headers['x-real-ip'] ||
    req.socket?.remoteAddress ||
    'unknown'
  );
}

export function isBot(req) {
  const ua = req.headers['user-agent'] || '';
  return !ua || /curl|wget|python|scrapy|bot|crawl|spider|headless/i.test(ua);
}

export function checkOrigin(req) {
  const allowed = process.env.ALLOWED_ORIGIN || '';
  if (!allowed) return true; // not configured — open
  const origin = req.headers.origin || req.headers.referer || '';
  return origin.includes(allowed);
}
