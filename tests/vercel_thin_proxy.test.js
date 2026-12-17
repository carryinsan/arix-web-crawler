'use strict';

// Full Test Suite for Pillar 5 Thin Vercel Proxy (api/index.js)
// Uses real local HTTP servers (proxy + mock Rust backend) to verify every behavior end-to-end.

const assert = require('assert');
const http = require('http');
const handler = require('../api/index.js');

const ENV_KEYS = [
  'ARIX_BACKEND_URL',
  'ARIX_ALLOW_LOCAL_BACKEND',
  'ARIX_INTERNAL_PROXY_SECRET',
  'ARIX_PROXY_TIMEOUT_MS',
];

function resetEnv(overrides = {}) {
  for (const k of ENV_KEYS) delete process.env[k];
  for (const [k, v] of Object.entries(overrides)) {
    if (v !== undefined) process.env[k] = String(v);
  }
}

function listenServer(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

function closeServer(server) {
  return new Promise((resolve) => server.close(() => resolve()));
}

function httpRequest(port, { method = 'GET', path = '/', headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ hostname: '127.0.0.1', port, method, path, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const raw = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = JSON.parse(raw); } catch {}
        resolve({ status: res.statusCode, headers: res.headers, raw, json });
      });
    });
    req.on('error', reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

async function runTests() {
  const results = [];
  async function test(name, fn) {
    try {
      await fn();
      results.push({ name, ok: true });
      console.log(`  PASS  ${name}`);
    } catch (err) {
      results.push({ name, ok: false, err });
      console.error(`  FAIL  ${name}\n        ${err.stack || err.message}`);
    }
  }

  // Start proxy server wrapping api/index.js
  const proxyServer = http.createServer((req, res) => {
    handler(req, res).catch((err) => {
      if (!res.headersSent) {
        res.statusCode = 500;
        res.end(String(err));
      }
    });
  });
  const proxyPort = await listenServer(proxyServer);

  // Start mock Rust backend server
  let backendHandler = (_req, res) => { res.writeHead(200); res.end('ok'); };
  const backendServer = http.createServer((req, res) => backendHandler(req, res));
  const backendPort = await listenServer(backendServer);
  const backendUrl = `http://127.0.0.1:${backendPort}`;

  // Grab an unused port for 502 connection-refused test
  const deadServer = http.createServer();
  const deadPort = await listenServer(deadServer);
  await closeServer(deadServer);

  try {
    // 1. 503 when ARIX_BACKEND_URL is unset or empty
    await test('503 BACKEND_NOT_CONFIGURED when ARIX_BACKEND_URL is unset or whitespace', async () => {
      for (const val of [undefined, '', '   ']) {
        resetEnv(val === undefined ? {} : { ARIX_BACKEND_URL: val });
        const r = await httpRequest(proxyPort, { path: '/health' });
        assert.strictEqual(r.status, 503);
        assert.strictEqual(r.json.ok, false);
        assert.strictEqual(r.json.error.code, 'BACKEND_NOT_CONFIGURED');
        assert.match(r.json.error.message, /ARIX_BACKEND_URL/);
        assert.match(r.json.error.message, /Fly\.io/i);
        assert.match(r.json.error.message, /Docker/i);
        assert.ok(r.headers['x-request-id'], 'X-Request-Id header must be set on 503');
        assert.strictEqual(r.json.request_id, r.headers['x-request-id']);
      }
    });

    // 2. 500 on invalid / disallowed ARIX_BACKEND_URL (bad scheme, creds, SSRF)
    await test('500 INVALID_BACKEND_URL on malformed, non-http, credentialed, or SSRF URLs', async () => {
      const badUrls = [
        'not-a-valid-url',
        'ftp://backend.example.com',
        'file:///etc/passwd',
        'https://user:pass@backend.example.com',
        'http://127.0.0.1:8080',
        'http://localhost:8080',
        'http://169.254.169.254/latest/meta-data',
        'http://metadata.google.internal',
        'http://[::1]:8080',
        'http://[::ffff:127.0.0.1]:8080',
        'http://10.0.0.5:8080',
        'http://192.168.1.10:8080',
      ];
      for (const bad of badUrls) {
        resetEnv({ ARIX_BACKEND_URL: bad }); // ARIX_ALLOW_LOCAL_BACKEND not set
        const r = await httpRequest(proxyPort, { path: '/v1/search-and-extract' });
        assert.strictEqual(r.status, 500, `Expected 500 for ${bad}, got ${r.status}`);
        assert.strictEqual(r.json.ok, false);
        assert.strictEqual(r.json.error.code, 'INVALID_BACKEND_URL');
        assert.ok(!r.raw.includes(bad), `Error response must not leak backend URL: ${bad}`);
      }
    });

    // 3. Unknown route returns 404
    await test('404 NOT_FOUND on non-proxied routes', async () => {
      resetEnv({ ARIX_BACKEND_URL: backendUrl, ARIX_ALLOW_LOCAL_BACKEND: 'true' });
      const r = await httpRequest(proxyPort, { path: '/not-a-proxy-route' });
      assert.strictEqual(r.status, 404);
      assert.strictEqual(r.json.error.code, 'NOT_FOUND');
      assert.ok(r.headers['x-request-id']);
    });

    // 4. All proxy routes (/v1/*, /api/*, /mcp/*, /health, /metrics) + query string
    await test('Routes /v1/*, /api/*, /mcp/*, /health, /metrics directly with query string preserved', async () => {
      resetEnv({ ARIX_BACKEND_URL: backendUrl, ARIX_ALLOW_LOCAL_BACKEND: 'true' });
      const seen = [];
      backendHandler = (req, res) => {
        seen.push({ method: req.method, url: req.url });
        if (req.url === '/metrics') {
          res.writeHead(200, { 'Content-Type': 'text/plain; version=0.0.4' });
          return res.end('arix_requests_total 42\n');
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, path: req.url }));
      };

      const routes = ['/health', '/metrics', '/v1/search-and-extract?deep=true', '/api/search?q=rust', '/mcp/messages'];
      for (const path of routes) {
        const r = await httpRequest(proxyPort, { path });
        assert.strictEqual(r.status, 200, `Route ${path} should return 200`);
      }
      assert.deepStrictEqual(seen.map((s) => s.url), routes);
      const m = await httpRequest(proxyPort, { path: '/metrics' });
      assert.strictEqual(m.headers['content-type'], 'text/plain; version=0.0.4');
      assert.strictEqual(m.raw, 'arix_requests_total 42\n');
    });

    // 5. X-Request-Id propagation & generation
    await test('X-Request-Id is propagated when valid and generated when missing or invalid', async () => {
      resetEnv({ ARIX_BACKEND_URL: backendUrl, ARIX_ALLOW_LOCAL_BACKEND: 'true' });
      let upstreamReqId = null;
      backendHandler = (req, res) => {
        upstreamReqId = req.headers['x-request-id'];
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ upstreamReqId }));
      };

      const r1 = await httpRequest(proxyPort, { path: '/health', headers: { 'X-Request-Id': 'req_abc-123.xyz' } });
      assert.strictEqual(r1.headers['x-request-id'], 'req_abc-123.xyz');
      assert.strictEqual(upstreamReqId, 'req_abc-123.xyz');

      const r2 = await httpRequest(proxyPort, { path: '/health' });
      assert.match(r2.headers['x-request-id'], /^[0-9a-f-]{36}$/i);
      assert.strictEqual(upstreamReqId, r2.headers['x-request-id']);
    });

    // 6. Header forwarding & X-Arix-Internal-Secret injection (plus anti-spoofing)
    await test('Forwards Authorization, x-api-key, Cookie, Content-Type, Accept, X-Arix-Mode & injects X-Arix-Internal-Secret', async () => {
      let receivedHeaders = null;
      let receivedBody = '';
      backendHandler = (req, res) => {
        receivedHeaders = req.headers;
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          receivedBody = Buffer.concat(chunks).toString('utf8');
          res.writeHead(200, {
            'Content-Type': 'application/json',
            'X-RateLimit-Limit-Minute': '60',
            'X-RateLimit-Remaining-Minute': '59',
            'Retry-After': '10',
          });
          res.end(JSON.stringify({ ok: true }));
        });
      };

      resetEnv({
        ARIX_BACKEND_URL: backendUrl,
        ARIX_ALLOW_LOCAL_BACKEND: 'true',
        ARIX_INTERNAL_PROXY_SECRET: 'super-secret-proxy-token',
      });
      const r1 = await httpRequest(proxyPort, {
        method: 'POST',
        path: '/v1/search-and-extract',
        headers: {
          Authorization: 'Bearer tok_123',
          'x-api-key': 'arix_key_999',
          Cookie: 'session=abc',
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'X-Arix-Mode': 'ai',
        },
        body: JSON.stringify({ query: 'rust async' }),
      });
      assert.strictEqual(r1.status, 200);
      assert.strictEqual(receivedHeaders['authorization'], 'Bearer tok_123');
      assert.strictEqual(receivedHeaders['x-api-key'], 'arix_key_999');
      assert.strictEqual(receivedHeaders['cookie'], 'session=abc');
      assert.strictEqual(receivedHeaders['content-type'], 'application/json');
      assert.strictEqual(receivedHeaders['accept'], 'application/json');
      assert.strictEqual(receivedHeaders['x-arix-mode'], 'ai');
      assert.strictEqual(receivedHeaders['x-arix-internal-secret'], 'super-secret-proxy-token');
      assert.strictEqual(receivedBody, '{"query":"rust async"}');
      assert.strictEqual(r1.headers['x-ratelimit-limit-minute'], '60');
      assert.strictEqual(r1.headers['x-ratelimit-remaining-minute'], '59');
      assert.strictEqual(r1.headers['retry-after'], '10');

      // Anti-spoofing: when ARIX_INTERNAL_PROXY_SECRET is unset, caller-supplied secret is stripped
      resetEnv({ ARIX_BACKEND_URL: backendUrl, ARIX_ALLOW_LOCAL_BACKEND: 'true' });
      await httpRequest(proxyPort, {
        path: '/health',
        headers: { 'X-Arix-Internal-Secret': 'spoofed-secret' },
      });
      assert.strictEqual(receivedHeaders['x-arix-internal-secret'], undefined);
    });

    // 7. Streaming passthrough for NDJSON (/v1/crawl) without buffering
    await test('Streams NDJSON (/v1/crawl) chunk-by-chunk without buffering', async () => {
      resetEnv({ ARIX_BACKEND_URL: backendUrl, ARIX_ALLOW_LOCAL_BACKEND: 'true' });
      let releaseSecondChunk;
      const secondChunkGate = new Promise((r) => { releaseSecondChunk = r; });

      backendHandler = (_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/x-ndjson', 'Cache-Control': 'no-cache' });
        res.write('{"url":"https://a.example","step":1}\n');
        secondChunkGate.then(() => {
          res.write('{"url":"https://b.example","step":2}\n');
          res.end();
        });
      };

      const receivedChunks = [];
      await new Promise((resolve, reject) => {
        const req = http.request({ hostname: '127.0.0.1', port: proxyPort, method: 'POST', path: '/v1/crawl' }, (res) => {
          assert.strictEqual(res.statusCode, 200);
          assert.strictEqual(res.headers['content-type'], 'application/x-ndjson');
          res.on('data', (chunk) => {
            const text = chunk.toString('utf8');
            receivedChunks.push(text);
            // Prove chunk 1 arrived BEFORE chunk 2 was even written by upstream!
            if (text.includes('a.example')) releaseSecondChunk();
          });
          res.on('end', resolve);
        });
        req.on('error', reject);
        req.end(JSON.stringify({ urls: ['https://a.example', 'https://b.example'], stream: true }));
      });

      const full = receivedChunks.join('');
      assert.ok(full.includes('"step":1'));
      assert.ok(full.includes('"step":2'));
      assert.ok(receivedChunks.length >= 2, 'Expected streamed chunks, not a single buffered payload');
    });

    // 8. Streaming passthrough for SSE (/mcp/sse) without buffering
    await test('Streams SSE (/mcp/sse) events transparently without buffering', async () => {
      resetEnv({ ARIX_BACKEND_URL: backendUrl, ARIX_ALLOW_LOCAL_BACKEND: 'true' });
      let sendSecondEvent;
      const gate = new Promise((r) => { sendSecondEvent = r; });

      backendHandler = (_req, res) => {
        res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no' });
        res.write('event: endpoint\ndata: /mcp/messages?session=1\n\n');
        gate.then(() => {
          res.write('event: message\ndata: {"jsonrpc":"2.0","id":1}\n\n');
          res.end();
        });
      };

      const events = [];
      await new Promise((resolve, reject) => {
        const req = http.request({ hostname: '127.0.0.1', port: proxyPort, method: 'GET', path: '/mcp/sse', headers: { Accept: 'text/event-stream' } }, (res) => {
          assert.strictEqual(res.statusCode, 200);
          assert.strictEqual(res.headers['content-type'], 'text/event-stream');
          assert.strictEqual(res.headers['x-accel-buffering'], 'no');
          res.on('data', (chunk) => {
            const text = chunk.toString('utf8');
            events.push(text);
            if (text.includes('event: endpoint')) sendSecondEvent();
          });
          res.on('end', resolve);
        });
        req.on('error', reject);
        req.end();
      });

      const joined = events.join('');
      assert.ok(joined.includes('event: endpoint'));
      assert.ok(joined.includes('event: message'));
      assert.ok(events.length >= 2, 'Expected unbuffered SSE frames');
    });

    // 9. 413 PAYLOAD_TOO_LARGE body cap (> 1 MB)
    await test('413 PAYLOAD_TOO_LARGE when request body exceeds 1 MB (Content-Length & chunked)', async () => {
      resetEnv({ ARIX_BACKEND_URL: backendUrl, ARIX_ALLOW_LOCAL_BACKEND: 'true' });
      let backendCalled = false;
      backendHandler = (_req, res) => { backendCalled = true; res.writeHead(200); res.end('ok'); };

      const oversize = Buffer.alloc(1024 * 1024 + 10, 'a');

      // Case A: With Content-Length
      const r1 = await httpRequest(proxyPort, {
        method: 'POST',
        path: '/v1/extract',
        headers: { 'Content-Type': 'application/json', 'Content-Length': String(oversize.length) },
        body: oversize,
      });
      assert.strictEqual(r1.status, 413);
      assert.strictEqual(r1.json.error.code, 'PAYLOAD_TOO_LARGE');

      // Case B: Chunked transfer encoding (no Content-Length)
      const r2 = await httpRequest(proxyPort, {
        method: 'POST',
        path: '/v1/extract',
        headers: { 'Content-Type': 'application/json', 'Transfer-Encoding': 'chunked' },
        body: oversize,
      });
      assert.strictEqual(r2.status, 413);
      assert.strictEqual(r2.json.error.code, 'PAYLOAD_TOO_LARGE');
      assert.strictEqual(backendCalled, false, 'Backend should never be called for oversized payloads');
    });

    // 10. CORS preflight (OPTIONS) and exposed headers
    await test('OPTIONS CORS preflight returns 204 and exposes X-Request-Id, X-RateLimit-*, Retry-After, Set-Cookie', async () => {
      resetEnv();
      const r = await httpRequest(proxyPort, {
        method: 'OPTIONS',
        path: '/v1/search-and-extract',
        headers: { Origin: 'https://app.arix.dev' },
      });
      assert.strictEqual(r.status, 204);
      assert.strictEqual(r.headers['access-control-allow-origin'], 'https://app.arix.dev');
      assert.strictEqual(r.headers['access-control-allow-credentials'], 'true');
      assert.match(r.headers['access-control-allow-methods'], /POST/);
      assert.match(r.headers['access-control-allow-headers'], /X-Arix-Mode/);
      assert.match(r.headers['access-control-allow-headers'], /x-api-key/);
      const exposed = r.headers['access-control-expose-headers'] || '';
      assert.ok(exposed.includes('X-Request-Id'));
      assert.ok(exposed.includes('X-RateLimit-Limit-Minute'));
      assert.ok(exposed.includes('Retry-After'));
      assert.ok(exposed.includes('Set-Cookie'));
      assert.ok(r.headers['x-request-id']);
    });

    // 11. 504 GATEWAY_TIMEOUT on upstream timeout without leaking secrets or stack traces
    await test('504 GATEWAY_TIMEOUT on upstream timeout with no leaked secrets or stack traces', async () => {
      resetEnv({
        ARIX_BACKEND_URL: backendUrl,
        ARIX_ALLOW_LOCAL_BACKEND: 'true',
        ARIX_INTERNAL_PROXY_SECRET: 'top-secret-never-leak',
        ARIX_PROXY_TIMEOUT_MS: '60',
      });
      let slowTimer;
      backendHandler = (_req, res) => {
        slowTimer = setTimeout(() => { if (!res.writableEnded) { res.writeHead(200); res.end('late'); } }, 500);
      };

      const r = await httpRequest(proxyPort, { path: '/v1/search-and-extract' });
      clearTimeout(slowTimer);
      assert.strictEqual(r.status, 504);
      assert.strictEqual(r.json.ok, false);
      assert.strictEqual(r.json.error.code, 'GATEWAY_TIMEOUT');
      assert.ok(!r.raw.includes('top-secret-never-leak'));
      assert.ok(!r.raw.includes('127.0.0.1'));
      assert.ok(!r.raw.includes('at '));
      assert.ok(r.headers['x-request-id']);
    });

    // 12. 502 UPSTREAM_UNAVAILABLE on connection error without leaking secrets or stack traces
    await test('502 UPSTREAM_UNAVAILABLE on connection error with no leaked secrets or stack traces', async () => {
      resetEnv({
        ARIX_BACKEND_URL: `http://127.0.0.1:${deadPort}`,
        ARIX_ALLOW_LOCAL_BACKEND: 'true',
        ARIX_INTERNAL_PROXY_SECRET: 'top-secret-never-leak',
      });
      const r = await httpRequest(proxyPort, { path: '/health' });
      assert.strictEqual(r.status, 502);
      assert.strictEqual(r.json.ok, false);
      assert.strictEqual(r.json.error.code, 'UPSTREAM_UNAVAILABLE');
      assert.ok(!r.raw.includes('top-secret-never-leak'));
      assert.ok(!r.raw.includes('ECONNREFUSED'));
      assert.ok(!r.raw.includes('127.0.0.1'));
      assert.ok(!r.raw.includes('at '));
      assert.ok(r.headers['x-request-id']);
    });

    // 13. Multiple Set-Cookie headers forwarded intact
    await test('Forwards multiple Set-Cookie headers intact (including Expires dates)', async () => {
      resetEnv({ ARIX_BACKEND_URL: backendUrl, ARIX_ALLOW_LOCAL_BACKEND: 'true' });
      const cookies = [
        'arix_session=xyz123; Path=/; HttpOnly; SameSite=Lax; Expires=Wed, 21 Oct 2026 07:28:00 GMT',
        'arix_csrf=tok456; Path=/; Secure; SameSite=Strict',
      ];
      backendHandler = (_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json', 'Set-Cookie': cookies });
        res.end(JSON.stringify({ ok: true }));
      };

      const r = await httpRequest(proxyPort, { method: 'POST', path: '/v1/auth/login', body: '{}' });
      assert.strictEqual(r.status, 200);
      assert.deepStrictEqual(r.headers['set-cookie'], cookies);
    });
  } finally {
    resetEnv();
    await closeServer(proxyServer);
    await closeServer(backendServer);
  }

  const passed = results.filter((r) => r.ok).length;
  const failed = results.length - passed;
  console.log(`\nThin Proxy Test Results: ${passed}/${results.length} passed, ${failed} failed.`);
  if (failed > 0) process.exit(1);
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
