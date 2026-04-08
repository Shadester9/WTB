// api/amazon.js — Amazon PA-API v5 · SearchItems
// Returns { images: string[], affiliateUrl: string|null }
// Protected: origin check · bot filter · 15 req/IP/min rate limit

import crypto from 'crypto';
import { rateLimit, getClientIP, isBot, checkOrigin } from '../lib/rateLimit.js';

// ── Config (set all in Vercel Environment Variables) ─────────────────────────
const ACCESS_KEY  = process.env.AMAZON_ACCESS_KEY;
const SECRET_KEY  = process.env.AMAZON_SECRET_KEY;
const PARTNER_TAG = process.env.AMAZON_PARTNER_TAG || 'wtb0d5-20';
const REGION      = process.env.AMAZON_REGION      || 'us-east-1';
const HOST        = process.env.AMAZON_HOST        || 'webservices.amazon.com';
const MARKETPLACE = process.env.AMAZON_MARKETPLACE || 'www.amazon.com';

// ── AWS Signature V4 ──────────────────────────────────────────────────────────
function hmac(key, data, enc) {
  return crypto.createHmac('sha256', key).update(data, 'utf8').digest(enc || undefined);
}
function hash(data) {
  return crypto.createHash('sha256').update(data, 'utf8').digest('hex');
}

function signedRequest(payload) {
  const now     = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '').slice(0, 15) + 'Z';
  const dateStr  = amzDate.slice(0, 8);
  const path     = '/paapi5/searchitems';
  const bodyStr  = JSON.stringify(payload);

  const headers = {
    'content-encoding': 'amz-1.0',
    'content-type':     'application/json; charset=UTF-8',
    'host':             HOST,
    'x-amz-date':       amzDate,
    'x-amz-target':     'com.amazon.paapi5.v1.ProductAdvertisingAPIv1.SearchItems',
  };

  const signedHeaders = Object.keys(headers).sort().join(';');
  const canonicalHeaders = Object.keys(headers).sort()
    .map(k => `${k}:${headers[k]}\n`).join('');
  const canonicalRequest = [
    'POST', path, '',
    canonicalHeaders, signedHeaders, hash(bodyStr),
  ].join('\n');

  const credScope  = `${dateStr}/${REGION}/ProductAdvertisingAPI/aws4_request`;
  const strToSign  = `AWS4-HMAC-SHA256\n${amzDate}\n${credScope}\n${hash(canonicalRequest)}`;
  const signingKey = hmac(hmac(hmac(hmac('AWS4' + SECRET_KEY, dateStr), REGION), 'ProductAdvertisingAPI'), 'aws4_request');
  const signature  = hmac(signingKey, strToSign, 'hex');

  headers['Authorization'] =
    `AWS4-HMAC-SHA256 Credential=${ACCESS_KEY}/${credScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

  return { headers, bodyStr };
}

// ── Handler ───────────────────────────────────────────────────────────────────
export default async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin',  process.env.ALLOWED_ORIGIN || '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') return res.status(200).end();
  if (req.method !== 'POST')   return res.status(405).end();

  // ── Guards ───────────────────────────────────────────────────────────────
  if (!checkOrigin(req))  return res.status(403).json({ error: 'Forbidden' });
  if (isBot(req))         return res.status(403).json({ error: 'Forbidden' });

  const ip = getClientIP(req);
  const rl = rateLimit(ip, { windowMs: 60_000, max: 15 }); // 15/min per IP
  if (!rl.ok) {
    return res.status(429).json({
      error:   'rate_limited',
      message: `Too many requests — try again in ${Math.ceil(rl.waitSec / 60)} min.`,
    });
  }

  if (!ACCESS_KEY || !SECRET_KEY) {
    return res.status(200).json({ images: [], affiliateUrl: null });
  }

  const { query, productName } = req.body || {};
  if (!query && !productName) return res.status(400).json({ images: [], affiliateUrl: null });

  const searchTerm = (productName || query || '').trim().slice(0, 200);

  try {
    const payload = {
      Keywords:        searchTerm,
      PartnerTag:      PARTNER_TAG,
      PartnerType:     'Associates',
      Marketplace:     MARKETPLACE,
      Resources: [
        'Images.Primary.Large',
        'Images.Variants.Large',
        'ItemInfo.Title',
        'Offers.Listings.Price',
      ],
      SearchIndex: 'All',
      ItemCount:   3,
    };

    const { headers, bodyStr } = signedRequest(payload);
    const upstream = await fetch(`https://${HOST}/paapi5/searchitems`, {
      method:  'POST',
      headers,
      body:    bodyStr,
      signal:  AbortSignal.timeout(8000),
    });

    if (!upstream.ok) return res.status(200).json({ images: [], affiliateUrl: null });

    const data  = await upstream.json();
    const items = data?.SearchResult?.Items || [];
    if (!items.length) return res.status(200).json({ images: [], affiliateUrl: null });

    const best   = items[0];
    const asin   = best.ASIN;
    const images = [];

    // Primary image
    const pri = best.Images?.Primary?.Large?.URL;
    if (pri) images.push(pri);

    // Variant images (up to 4 more)
    for (const v of (best.Images?.Variants || [])) {
      if (images.length >= 5) break;
      const u = v?.Large?.URL;
      if (u && !images.includes(u)) images.push(u);
    }

    // Affiliate URL — search URL only (never /dp/ — avoids stale-ASIN 404s)
    const affiliateUrl = asin
      ? `https://${MARKETPLACE}/s?k=${encodeURIComponent(searchTerm)}&tag=${PARTNER_TAG}`
      : null;

    return res.status(200).json({ images, affiliateUrl });

  } catch (e) {
    return res.status(200).json({ images: [], affiliateUrl: null });
  }
}
