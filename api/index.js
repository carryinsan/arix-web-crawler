'use strict';

// Pillar 5 Thin Vercel Proxy for Arix Engine (Rust Backend Single Source of Truth)
// Routes /v1/*, /api/*, /mcp/*, /health, and /metrics transparently to ARIX_BACKEND_URL.

const crypto = require('crypto');
const http = require('http');
const https = require('https');
const net = require('net');

const MAX_BODY_BYTES = 1024 * 1024; // 1 MB request body cap
const DEFAULT_TIMEOUT_MS = 25000;
const REQUEST_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const PROXY_ROUTE_RE = /^\/(?:health|metrics|(?:v1|api|mcp)(?:\/.*)?)$/;

const FORWARDED_REQ_HEADERS = [
  ['authorization', 'Authorization'], ['x-api-key', 'x-api-key'], ['cookie', 'Cookie'],
  ['content-type', 'Content-Type'], ['accept', 'Accept'], ['x-arix-mode', 'X-Arix-Mode'],
];
const FORWARDED_RES_HEADERS = new Set([
  'content-type', 'content-encoding', 'cache-control', 'retry-after', 'content-disposition',
  'etag', 'last-modified', 'x-accel-buffering',
]);
const EXPOSED_CORS_HEADERS = [
  'X-Request-Id', 'X-RateLimit-Limit-Month', 'X-RateLimit-Remaining-Month',
  'X-RateLimit-Limit-Day', 'X-RateLimit-Remaining-Day', 'X-RateLimit-Limit-Minute',
  'X-RateLimit-Remaining-Minute', 'Retry-After', 'Set-Cookie',
].join(', ');

function isPrivateIpv4(ip) {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b, c] = p;
  return (
    a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) || (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19))
  );
}

function isDisallowedHost(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!h || h === 'localhost' || h === 'metadata' || h === 'metadata.google.internal' ||
      h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) return true;
  if (net.isIPv4(h)) return isPrivateIpv4(h);
  if (net.isIPv6(h)) {
    const clean = h.split('%')[0];
    if (clean === '::' || clean === '::1' || /^(fc|fd|fe[89ab]|ff)/i.test(clean)) return true;
    const v4Dec = clean.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
    if (v4Dec) return isPrivateIpv4(v4Dec[1]);
    const v4Hex = clean.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
    if (v4Hex) {
      const hi = parseInt(v4Hex[1], 16), lo = parseInt(v4Hex[2], 16);
      return isPrivateIpv4(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`);
    }
  }
  return false;
}

function parseAndValidateBackendUrl() {
  const raw = (process.env.ARIX_BACKEND_URL || '').trim();
  if (!raw) return { ok: false, status: 503, code: 'BACKEND_NOT_CONFIGURED' };
  let parsed;
  try { parsed = new URL(raw); } catch { return { ok: false, status: 500, code: 'INVALID_BACKEND_URL' }; }
  if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || parsed.username || parsed.password) {
    return { ok: false, status: 500, code: 'INVALID_BACKEND_URL' };
  }
  if (process.env.ARIX_ALLOW_LOCAL_BACKEND !== 'true' && isDisallowedHost(parsed.hostname)) {
    return { ok: false, status: 500, code: 'INVALID_BACKEND_URL' };
  }
  return { ok: true, url: parsed };
}

function getRequestId(req) {
  const raw = req.headers && req.headers['x-request-id'];
  const val = Array.isArray(raw) ? raw[0] : raw;
  const trimmed = typeof val === 'string' ? val.trim() : '';
  return REQUEST_ID_RE.test(trimmed) ? trimmed : crypto.randomUUID();
}

function setCorsHeaders(req, res, requestId) {
  const origin = req.headers && req.headers.origin;
  if (origin) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Vary', 'Origin');
  } else {
    res.setHeader('Access-Control-Allow-Origin', '*');
  }
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Accept, Authorization, x-api-key, X-Arix-Mode, X-Request-Id');
  res.setHeader('Access-Control-Expose-Headers', EXPOSED_CORS_HEADERS);
  res.setHeader('X-Request-Id', requestId);
}

function sendJson(res, status, payload) {
  if (res.headersSent) return res.end();
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(payload));
}

function readRequestBody(req) {
  return new Promise((resolve, reject) => {
    const method = (req.method || 'GET').toUpperCase();
    if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') return resolve(null);
    const cl = Number(req.headers && req.headers['content-length']);
    if (Number.isFinite(cl) && cl > MAX_BODY_BYTES) return reject(Object.assign(new Error('413'), { statusCode: 413 }));
    if (req.body !== undefined) {
      const buf = Buffer.isBuffer(req.body) ? req.body : Buffer.from(typeof req.body === 'string' ? req.body : JSON.stringify(req.body), 'utf8');
      return buf.length > MAX_BODY_BYTES ? reject(Object.assign(new Error('413'), { statusCode: 413 })) : resolve(buf);
    }
    if (req.readableEnded) return resolve(null);
    const chunks = [];
    let total = 0, settled = false;
    req.on('data', (chunk) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      if ((total += buf.length) > MAX_BODY_BYTES) {
        settled = true;
        if (typeof req.resume === 'function') req.resume();
        return reject(Object.assign(new Error('413'), { statusCode: 413 }));
      }
      chunks.push(buf);
    });
    req.on('end', () => { if (!settled) { settled = true; resolve(chunks.length ? Buffer.concat(chunks) : null); } });
    req.on('error', (err) => { if (!settled) { settled = true; reject(err); } });
  });
}

async function handler(req, res) {
  const requestId = getRequestId(req);
  setCorsHeaders(req, res, requestId);
  if ((req.method || 'GET').toUpperCase() === 'OPTIONS') { res.statusCode = 204; return res.end(); }

  const parsedUrl = new URL(req.url || '/', 'https://arix.local');
  const pathname = parsedUrl.pathname.replace(/\/+$/, '') || '/';
  if (!PROXY_ROUTE_RE.test(pathname)) {
    return sendJson(res, 404, { ok: false, error: { code: 'NOT_FOUND', message: `Unknown route: ${pathname}` }, request_id: requestId });
  }

  const backend = parseAndValidateBackendUrl();
  if (!backend.ok) {
    return sendJson(res, backend.status, {
      ok: false,
      error: backend.status === 503
        ? {
            code: 'BACKEND_NOT_CONFIGURED',
            message: 'ARIX_BACKEND_URL is not configured. Deploy the Rust Arix Engine backend (Fly.io via `fly deploy` or Docker via `docker compose up`) and set ARIX_BACKEND_URL in your Vercel environment variables.',
          }
        : { code: 'INVALID_BACKEND_URL', message: 'Invalid or disallowed ARIX_BACKEND_URL configuration' },
      request_id: requestId,
    });
  }

  let bodyBuf;
  try { bodyBuf = await readRequestBody(req); } catch (err) {
    return err && err.statusCode === 413
      ? sendJson(res, 413, { ok: false, error: { code: 'PAYLOAD_TOO_LARGE', message: 'Request body exceeds 1 MB limit' }, request_id: requestId })
      : sendJson(res, 400, { ok: false, error: { code: 'INVALID_BODY', message: 'Failed to read request body' }, request_id: requestId });
  }

  const basePath = backend.url.pathname.replace(/\/+$/, '');
  const targetUrl = new URL(`${basePath}${pathname}${parsedUrl.search}`, backend.url.origin);
  const proxyHeaders = { 'X-Request-Id': requestId };
  for (const [inKey, outKey] of FORWARDED_REQ_HEADERS) {
    const val = req.headers && req.headers[inKey];
    if (val !== undefined && val !== '') proxyHeaders[outKey] = Array.isArray(val) ? val.join('; ') : String(val);
  }
  const secret = (process.env.ARIX_INTERNAL_PROXY_SECRET || '').trim();
  if (secret) proxyHeaders['X-Arix-Internal-Secret'] = secret;
  if (bodyBuf) proxyHeaders['Content-Length'] = String(bodyBuf.length);

  const timeoutMs = Math.max(10, Number(process.env.ARIX_PROXY_TIMEOUT_MS) || DEFAULT_TIMEOUT_MS);
  const transport = targetUrl.protocol === 'https:' ? https : http;

  await new Promise((resolve) => {
    let timedOut = false, finished = false;
    const done = () => { if (!finished) { finished = true; resolve(); } };
    const upstreamReq = transport.request(targetUrl, { method: req.method || 'GET', headers: proxyHeaders }, (upstreamRes) => {
      clearTimeout(timer);
      const upStatus = upstreamRes.statusCode || 502;
      const upCt = String(upstreamRes.headers['content-type'] || '').toLowerCase();
      const upCl = Number(upstreamRes.headers['content-length']);
      if (upStatus === 404 && !upCt.includes('application/json') && (upCl === 0 || Number.isNaN(upCl)) && (pathname.startsWith('/v1/auth/') || pathname === '/v1/usage')) {
        upstreamRes.resume();
        sendJson(res, 404, {
          ok: false,
          error: {
            code: 'AUTH_ROUTE_NOT_FOUND_ON_BACKEND',
            message: `Your ARIX_BACKEND_URL returned 404 for ${pathname}. Redeploy your Rust backend with the latest arix-v4-unified.zip so /v1/auth/signup, /v1/auth/signin, and /v1/usage routes are active.`,
          },
          request_id: requestId,
        });
        return done();
      }
      res.statusCode = upStatus;
      for (const [k, v] of Object.entries(upstreamRes.headers)) {
        if (v === undefined) continue;
        const lk = k.toLowerCase();
        if (lk === 'set-cookie') res.setHeader('Set-Cookie', v);
        else if (FORWARDED_RES_HEADERS.has(lk) || lk.startsWith('x-ratelimit-')) res.setHeader(k, v);
      }
      res.setHeader('X-Request-Id', requestId);
      if (typeof res.flushHeaders === 'function') res.flushHeaders();
      if (typeof res.once === 'function') {
        res.once('finish', done);
        res.once('close', done);
      } else {
        upstreamRes.on('end', done);
      }
      upstreamRes.pipe(res);
      upstreamRes.on('error', () => { if (!res.writableEnded) res.end(); done(); });
    });
    const timer = setTimeout(() => { timedOut = true; upstreamReq.destroy(new Error('TIMEOUT')); }, timeoutMs);
    upstreamReq.on('error', () => {
      clearTimeout(timer);
      sendJson(res, timedOut ? 504 : 502, {
        ok: false,
        error: timedOut
          ? { code: 'GATEWAY_TIMEOUT', message: 'Upstream Arix backend timed out' }
          : { code: 'UPSTREAM_UNAVAILABLE', message: 'Upstream Arix backend is unavailable' },
        request_id: requestId,
      });
      done();
    });
    if (typeof res.on === 'function') res.on('close', () => { if (!res.writableEnded) upstreamReq.destroy(); });
    if (bodyBuf) upstreamReq.write(bodyBuf);
    upstreamReq.end();
  });
}

handler.config = { api: { bodyParser: false } };
module.exports = handler;
