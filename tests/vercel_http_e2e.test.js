// HTTP-Level E2E Test Suite for Vercel Serverless Handler (api/index.js)
// Exercises real handler(req, res) HTTP routing, JSON & NDJSON streaming,
// /v1/search-and-extract, /v1/extract (FlateDecode PDF + HTML lang), /v1/compress,
// /v1/decompress, /health, /mcp/messages, and T1-T18 query handling with zero env vars.

const assert = require('assert');
const dns = require('dns').promises;
const zlib = require('zlib');

// Mock DNS to return a public IP for test domains (no external network required)
const origLookup = dns.lookup;
dns.lookup = async () => [{ address: '93.184.216.34', family: 4 }];

const handler = require('../api/index.js');

function makeFlatePdf(title, creationDate, bodyText) {
  const pdfContent = `BT /F1 12 Tf 72 720 Td (${bodyText}) Tj ET`;
  const compressed = zlib.deflateSync(Buffer.from(pdfContent, 'latin1'));
  const header = Buffer.from(
    `%PDF-1.4\n1 0 obj << /Title (${title}) /CreationDate (D:${creationDate}) >> endobj\n` +
      `2 0 obj << /Length ${compressed.length} /Filter /FlateDecode >>\nstream\n`,
    'latin1'
  );
  const trailer = Buffer.from('\nendstream\nendobj\n%%EOF', 'latin1');
  return Buffer.concat([header, compressed, trailer]);
}

function makeMockResponse(body, contentType = 'text/html; charset=utf-8', status = 200) {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8');
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: {
      get: (k) => (k.toLowerCase() === 'content-type' ? contentType : null),
    },
    text: async () => buf.toString('utf8'),
    arrayBuffer: async () => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength),
    body: null,
  };
}

function invokeHandler(method, urlPath, bodyObj = null, extraHeaders = {}) {
  return new Promise((resolve, reject) => {
    const req = {
      method,
      url: urlPath,
      headers: { 'content-type': 'application/json', accept: 'application/json', ...extraHeaders },
      body: bodyObj,
      socket: { remoteAddress: extraHeaders['x-real-ip'] || '198.51.100.10' },
    };
    const resHeaders = {};
    let statusCode = 200;
    const res = {
      headersSent: false,
      setHeader(k, v) { resHeaders[k.toLowerCase()] = v; },
      status(code) { statusCode = code; return res; },
      json(data) { res.headersSent = true; resolve({ status: statusCode, headers: resHeaders, json: data }); return res; },
      send(data) { res.headersSent = true; resolve({ status: statusCode, headers: resHeaders, text: String(data) }); return res; },
      end() { res.headersSent = true; resolve({ status: statusCode, headers: resHeaders }); return res; },
    };
    Promise.resolve(handler(req, res)).catch(reject);
  });
}

// Install deterministic mock fetch covering search surfaces + HTML/PDF target pages
const origFetch = global.fetch;
global.fetch = async (url) => {
  const u = String(url);

  // Mock Bing RSS search surface
  if (u.includes('bing.com/search') && u.includes('format=rss')) {
    if (u.includes('token%20bucket')) {
      return makeMockResponse(`<?xml version="1.0"?><rss><channel>
        <item>
          <title>Building a Production Rate Limiter in Rust</title>
          <link>https://blog.example.org/rate-limiter</link>
          <description>A practical guide to API rate limiting and congestion control.</description>
          <pubDate>Sat, 01 Feb 2025 12:00:00 GMT</pubDate>
        </item>
      </channel></rss>`, 'application/rss+xml');
    }
    if (u.includes('filetype%3Apdf')) {
      return makeMockResponse(`<?xml version="1.0"?><rss><channel>
        <item>
          <title>Web Search Engine Architecture [PDF]</title>
          <link>https://papers.example.org/search-engine-architecture.pdf</link>
          <description>Comprehensive web search engine architecture design paper.</description>
          <pubDate>Sun, 12 May 2024 10:00:00 GMT</pubDate>
        </item>
      </channel></rss>`, 'application/rss+xml');
    }
    if (u.includes('lang%3Atr')) {
      return makeMockResponse(`<?xml version="1.0"?><rss><channel>
        <item>
          <title>Açık Kaynak Arama Motoru</title>
          <link>https://tr.example.org/arama</link>
          <description>Web arama motoru açık kaynak mimarisi.</description>
          <pubDate>Mon, 10 Feb 2025 10:00:00 GMT</pubDate>
        </item>
        <item>
          <title>Open Source Arama Motoru English</title>
          <link>https://en.example.org/arama</link>
          <description>Web arama motoru açık kaynak guide in English.</description>
          <pubDate>Mon, 10 Feb 2025 10:00:00 GMT</pubDate>
        </item>
      </channel></rss>`, 'application/rss+xml');
    }
    return makeMockResponse(`<?xml version="1.0"?><rss><channel>
      <item>
        <title>RFC 9110: HTTP Semantics</title>
        <link>https://www.rfc-editor.org/rfc/rfc9110.html</link>
        <description>RFC 9110 defines HTTP semantics, caching, foo, python programming, rust web crawler, and asyncio.</description>
        <pubDate>Wed, 01 Jun 2022 10:00:00 GMT</pubDate>
      </item>
      <item>
        <title>RFC 9110 Mirror - IETF Datatracker</title>
        <link>https://datatracker.ietf.org/doc/html/rfc9110</link>
        <description>Official mirror of RFC 9110 HTTP semantics, foo, and caching rules.</description>
        <pubDate>Thu, 02 Jun 2022 10:00:00 GMT</pubDate>
      </item>
    </channel></rss>`, 'application/rss+xml');
  }

  // Mock target pages
  if (u === 'https://blog.example.org/rate-limiter') {
    return makeMockResponse(`<html lang="en"><head><title>Building a Production Rate Limiter in Rust</title><meta property="article:published_time" content="2025-02-01"></head><body><main><h1>Rate Limiter Architecture</h1><p>This production rate limiter uses the token bucket algorithm to smooth burst traffic across distributed API gateways with deterministic latency guarantees.</p></main></body></html>`);
  }
  if (u === 'https://papers.example.org/search-engine-architecture.pdf') {
    const pdf = makeFlatePdf(
      'Web Search Engine Architecture',
      '20240512100000Z',
      'Web search engine architecture uses inverted indexes, BM25F ranking, and distributed crawling pipelines.'
    );
    return makeMockResponse(pdf, 'application/pdf');
  }
  if (u === 'https://tr.example.org/arama') {
    return makeMockResponse(`<html lang="tr-TR"><head><title>Açık Kaynak Arama Motoru</title></head><body><main><p>Açık kaynak web arama motoru mimarisi, indeksleme ve hızlı sorgu motoru tasarımı hakkında kapsamlı teknik rehber.</p></main></body></html>`);
  }
  if (u === 'https://en.example.org/arama') {
    return makeMockResponse(`<html lang="en-US"><head><title>Open Source Arama Motoru English</title></head><body><main><p>This English article discusses arama motoru concepts for international readers in English.</p></main></body></html>`);
  }
  if (u === 'https://www.rfc-editor.org/rfc/rfc9110.html') {
    return makeMockResponse(`<html lang="en"><head><title>RFC 9110: HTTP Semantics</title><meta property="article:published_time" content="2022-06-01"></head><body><main><p>RFC 9110 defines HTTP semantics, caching directives, status codes, foo, and modern web crawler standards for reliable clients.</p></main></body></html>`);
  }
  if (u === 'https://datatracker.ietf.org/doc/html/rfc9110') {
    return makeMockResponse(`<html lang="en"><head><title>RFC 9110 Mirror - IETF Datatracker</title><meta property="article:published_time" content="2022-06-02"></head><body><main><p>Official IETF Datatracker mirror of https://www.rfc-editor.org/rfc/rfc9110.html covering HTTP semantics, caching, and foo.</p></main></body></html>`);
  }

  return makeMockResponse('', 'text/plain', 404);
};

async function run() {
  console.log('Running Arix v4 Vercel HTTP-Level E2E Suite...');
  let passed = 0;
  async function test(name, fn) {
    await fn();
    console.log(`  [PASS] ${name}`);
    passed++;
  }

  await test('GET /health returns 200 with zero-env vercel-serverless runtime', async () => {
    const r = await invokeHandler('GET', '/health');
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.json.ok, true);
    assert.strictEqual(r.json.runtime, 'vercel-serverless');
    assert.strictEqual(r.json.ai_dependencies, 0);
  });

  await test('POST /v1/search-and-extract body-only quoted phrase ("token bucket" rate limiter) + CP-ESC certificate', async () => {
    const r = await invokeHandler('POST', '/v1/search-and-extract', {
      query: '"token bucket" rate limiter',
      count: 5,
      debug: true,
    });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.json.ok, true);
    assert.strictEqual(r.json.results.length, 1);
    assert.strictEqual(r.json.results[0].url, 'https://blog.example.org/rate-limiter');
    assert.ok(r.json.results[0].exactness_certificate);
    assert.strictEqual(r.json.results[0].exactness_certificate.predicate_pass, true);
    assert.strictEqual(r.json.results[0].exactness_certificate.extraction_verified, true);
    assert.ok(r.json.cpesc_summary && r.json.cpesc_summary.replay_hash);
  });

  await test('POST /v1/search-and-extract filetype:pdf inflates real /FlateDecode PDF over HTTP', async () => {
    const r = await invokeHandler('POST', '/v1/search-and-extract', {
      query: 'filetype:pdf web search engine architecture',
      count: 5,
    });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.json.ok, true);
    assert.strictEqual(r.json.results.length, 1);
    assert.strictEqual(r.json.results[0].method, 'serverless_pdf_native_flate');
    assert.strictEqual(r.json.results[0].published_at, '2024-05-12');
    assert.ok(r.json.results[0].text.includes('inverted indexes'));
  });

  await test('POST /v1/search-and-extract lang:tr enforces HTML <html lang="tr-TR"> over HTTP', async () => {
    const r = await invokeHandler('POST', '/v1/search-and-extract', {
      query: 'arama motoru lang:tr',
      count: 5,
      debug: true,
    });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.json.results.length, 1);
    assert.strictEqual(r.json.results[0].url, 'https://tr.example.org/arama');
    assert.strictEqual(r.json.results[0].language, 'tr');
  });

  await test('POST /v1/search-and-extract Boolean foo OR (bar AND baz) + Provenance Primary vs OfficialMirror + NDJSON stream', async () => {
    const r = await invokeHandler('POST', '/v1/search-and-extract', {
      query: 'foo OR (bar AND baz)',
      count: 5,
      stream: true,
      debug: true,
    });
    assert.strictEqual(r.status, 200);
    assert.ok(r.headers['content-type'].includes('application/x-ndjson'));
    const events = r.text.trim().split('\n').map((l) => JSON.parse(l));
    assert.strictEqual(events[0].event, 'plan');
    const sources = events.filter((e) => e.event === 'source').map((e) => e.source);
    assert.strictEqual(sources.length, 2);
    assert.strictEqual(sources[0].exactness_certificate.provenance_role, 'Primary');
    assert.strictEqual(sources[1].exactness_certificate.provenance_role, 'OfficialMirror');
    const complete = events.find((e) => e.event === 'complete');
    assert.ok(complete && complete.cpesc_summary && complete.cpesc_summary.canonical_clusters === 1);
  });

  await test('POST /v1/compress & /v1/decompress round-trip over HTTP with honest SHA-256', async () => {
    const sample = 'Arix Engine HTTP lossless compression verification string https://docs.rs/arix '.repeat(8);
    const c = await invokeHandler('POST', '/v1/compress', { text: sample });
    assert.strictEqual(c.status, 200);
    assert.strictEqual(c.json.compression.digest_alg, 'sha256');
    const d = await invokeHandler('POST', '/v1/decompress', {
      payload: c.json.compressed_payload,
      expected_sha256: c.json.compression.sha256_hex,
    });
    assert.strictEqual(d.status, 200);
    assert.strictEqual(d.json.verified, true);
    assert.strictEqual(d.json.text, sample);
  });

  await test('POST /mcp/messages initialize & tools/list over HTTP', async () => {
    const init = await invokeHandler('POST', '/mcp/messages', { jsonrpc: '2.0', id: 1, method: 'initialize' });
    assert.strictEqual(init.status, 200);
    assert.strictEqual(init.json.result.serverInfo.name, 'Arix Engine');
    const list = await invokeHandler('POST', '/mcp/messages', { jsonrpc: '2.0', id: 2, method: 'tools/list' });
    assert.strictEqual(list.status, 200);
    assert.ok(list.json.result.tools.length >= 5);
  });


  await test('POST /v1/zfba-lhc/encode & /v1/zfba-lhc/decode lossless HTTP round-trip (Algorithm 7)', async () => {
    const repeated = 'Algorithm 7 ZFBA-LHC separates evidence-gated bloat filtering from bijective LLM-native compression.\n'.repeat(10);
    const enc = await invokeHandler('POST', '/v1/zfba-lhc/encode', { text: repeated });
    assert.strictEqual(enc.status, 200);
    assert.strictEqual(enc.json.ok, true);
    assert.strictEqual(enc.json.report.byte_equal_verified, true);
    assert.strictEqual(enc.json.report.digest_verified, true);
    assert.ok(enc.json.report.lossless_saved_tokens > 0);

    const dec = await invokeHandler('POST', '/v1/zfba-lhc/decode', { payload: enc.json.payload });
    assert.strictEqual(dec.status, 200);
    assert.strictEqual(dec.json.ok, true);
    assert.strictEqual(dec.json.verified, true);
    assert.strictEqual(dec.json.text, repeated);
  });


  await test('Free Tier Auth: signup, disposable-email block, IP 3/day guard, signin, signout, key create/rotate/revoke', async () => {
    handler._internals.resetMemoryStore();

    // Disposable email blocked
    const disp = await invokeHandler('POST', '/v1/auth/signup', { email: 'bot@mailinator.com', password: 'password1234' }, { 'x-real-ip': '203.0.113.1' });
    assert.strictEqual(disp.status, 400);
    assert.strictEqual(disp.json.error.code, 'DISPOSABLE_EMAIL_BLOCKED');

    // Weak password blocked
    const weak = await invokeHandler('POST', '/v1/auth/signup', { email: 'dev@example.org', password: '123' }, { 'x-real-ip': '203.0.113.1' });
    assert.strictEqual(weak.status, 400);
    assert.strictEqual(weak.json.error.code, 'WEAK_PASSWORD');

    // Valid signup issues instant arix_live_ key + session token + HttpOnly cookie
    const s1 = await invokeHandler('POST', '/v1/auth/signup', { email: 'alice@example.org', password: 'strongpassword1' }, { 'x-real-ip': '203.0.113.1' });
    assert.strictEqual(s1.status, 201);
    assert.strictEqual(s1.json.ok, true);
    assert.ok(s1.json.api_key.startsWith('arix_live_'));
    assert.ok(s1.json.session_token.startsWith('arix_sess_'));
    assert.ok(String(s1.headers['set-cookie'] || '').includes('HttpOnly'));

    // Duplicate email -> 409
    const dup = await invokeHandler('POST', '/v1/auth/signup', { email: 'ALICE@example.org', password: 'strongpassword1' }, { 'x-real-ip': '203.0.113.1' });
    assert.strictEqual(dup.status, 409);
    assert.strictEqual(dup.json.error.code, 'EMAIL_EXISTS');

    // IP limit: 2nd & 3rd signups succeed, 4th from same IP returns 429
    const s2 = await invokeHandler('POST', '/v1/auth/signup', { email: 'bob@example.org', password: 'strongpassword2' }, { 'x-real-ip': '203.0.113.1' });
    assert.strictEqual(s2.status, 201);
    const s3 = await invokeHandler('POST', '/v1/auth/signup', { email: 'carol@example.org', password: 'strongpassword3' }, { 'x-real-ip': '203.0.113.1' });
    assert.strictEqual(s3.status, 201);
    const s4 = await invokeHandler('POST', '/v1/auth/signup', { email: 'dave@example.org', password: 'strongpassword4' }, { 'x-real-ip': '203.0.113.1' });
    assert.strictEqual(s4.status, 429);
    assert.strictEqual(s4.json.error.code, 'SIGNUP_RATE_LIMIT');
    assert.ok(Number(s4.headers['retry-after']) > 0);

    // Wrong password signin -> 401; valid signin -> 200
    const badLogin = await invokeHandler('POST', '/v1/auth/signin', { email: 'alice@example.org', password: 'wrongpassword' });
    assert.strictEqual(badLogin.status, 401);
    const goodLogin = await invokeHandler('POST', '/v1/auth/signin', { email: 'alice@example.org', password: 'strongpassword1' });
    assert.strictEqual(goodLogin.status, 200);
    const sessTok = goodLogin.json.session_token;

    // Create 2nd active key -> 201; create 3rd active key -> 400 MAX_ACTIVE_KEYS
    const k2 = await invokeHandler('POST', '/v1/auth/keys/create', {}, { authorization: `Bearer ${sessTok}` });
    assert.strictEqual(k2.status, 201);
    assert.ok(k2.json.api_key.startsWith('arix_live_'));
    const k3 = await invokeHandler('POST', '/v1/auth/keys/create', {}, { authorization: `Bearer ${sessTok}` });
    assert.strictEqual(k3.status, 400);
    assert.strictEqual(k3.json.error.code, 'MAX_ACTIVE_KEYS');

    // Rotate 1st key -> old key revoked immediately, new key works
    const rot = await invokeHandler('POST', '/v1/auth/keys/rotate', { key_prefix: s1.json.key_prefix }, { authorization: `Bearer ${sessTok}` });
    assert.strictEqual(rot.status, 200);
    assert.strictEqual(rot.json.revoked_prefix, s1.json.key_prefix);
    assert.ok(rot.json.api_key.startsWith('arix_live_'));

    // Old revoked key returns 401 API_KEY_REVOKED
    const revUse = await invokeHandler('POST', '/v1/compress', { text: 'hello' }, { authorization: `Bearer ${s1.json.api_key}` });
    assert.strictEqual(revUse.status, 401);
    assert.strictEqual(revUse.json.error.code, 'API_KEY_REVOKED');

    // Signout invalidates session
    const so = await invokeHandler('POST', '/v1/auth/signout', {}, { authorization: `Bearer ${sessTok}` });
    assert.strictEqual(so.status, 200);
    const afterSo = await invokeHandler('GET', '/v1/usage', null, { authorization: `Bearer ${sessTok}` });
    assert.strictEqual(afterSo.status, 401);
  });

  await test('Free Tier Quotas, X-RateLimit-* headers, deep=true cost=3, 429 burst rollback & /v1/usage analytics', async () => {
    handler._internals.resetMemoryStore();
    const s = await invokeHandler('POST', '/v1/auth/signup', { email: 'quota@example.org', password: 'strongpassword9' }, { 'x-real-ip': '203.0.113.55' });
    const apiKey = s.json.api_key;

    // Standard call via x-api-key header (cost=1)
    const r1 = await invokeHandler('POST', '/v1/compress', { text: 'hello world '.repeat(20) }, { 'x-api-key': apiKey });
    assert.strictEqual(r1.status, 200);
    assert.strictEqual(r1.headers['x-ratelimit-limit-month'], '5000');
    assert.strictEqual(r1.headers['x-ratelimit-remaining-month'], '4999');
    assert.strictEqual(r1.headers['x-ratelimit-limit-day'], '250');
    assert.strictEqual(r1.headers['x-ratelimit-remaining-day'], '249');
    assert.strictEqual(r1.headers['x-ratelimit-limit-minute'], undefined, 'Per-minute burst limit must be removed');

    // Deep search costs 3 requests (4999 - 3 = 4996, day 249 - 3 = 246)
    const rDeep = await invokeHandler('POST', '/v1/search-and-extract?deep=true', { query: '"token bucket" rate limiter', count: 5 }, { authorization: `Bearer ${apiKey}` });
    assert.strictEqual(rDeep.status, 200);
    assert.strictEqual(rDeep.headers['x-ratelimit-remaining-month'], '4996');
    assert.strictEqual(rDeep.headers['x-ratelimit-remaining-day'], '246');

    // Ultra-lean AI-minimal output enforced automatically for API key callers: ONLY [{url, content}]
    const leanArr = JSON.parse(rDeep.text);
    assert.ok(Array.isArray(leanArr) && leanArr.length >= 1, 'API key search must return lean JSON array');
    for (const item of leanArr) {
      assert.deepStrictEqual(Object.keys(item).sort(), ['content', 'url'], 'AI-minimal items must have ONLY url and content keys');
      assert.ok(typeof item.url === 'string' && item.url.startsWith('http'));
      assert.ok(typeof item.content === 'string' && item.content.length > 0);
    }

    // Rapid burst of 20 requests in the same minute must ALL succeed (no 15/min burst limit!)
    for (let i = 0; i < 20; i++) {
      const okCall = await invokeHandler('POST', '/v1/compress', { text: 'ping' }, { authorization: `Bearer ${apiKey}` });
      assert.strictEqual(okCall.status, 200);
    }

    // GET /v1/usage returns live analytics, 14-day history, endpoint breakdown, recent logs, and masked keys only
    const usage = await invokeHandler('GET', '/v1/usage', null, { authorization: `Bearer ${apiKey}` });
    assert.strictEqual(usage.status, 200);
    assert.strictEqual(usage.json.email, 'quota@example.org');
    assert.strictEqual(usage.json.quota.used_month, 24);
    assert.strictEqual(usage.json.quota.remaining_month, 4976);
    assert.strictEqual(usage.json.quota.limit_minute, null);
    assert.strictEqual(usage.json.analytics.daily_history.length, 14);
    assert.ok(usage.json.analytics.endpoint_breakdown.length >= 1);
    assert.ok(usage.json.analytics.recent_logs.length >= 1);
    assert.strictEqual(usage.json.keys.length, 1);
    assert.ok(!JSON.stringify(usage.json).includes(apiKey), 'Raw API key must NEVER appear in /v1/usage');
  });

  await test('AI-Minimal on MCP tools/call and Proxy X-Arix-Internal-Secret forwarding', async () => {
    handler._internals.resetMemoryStore();
    // MCP tools/call arix_extract returns lean [{url, content}] by default
    const mcp = await invokeHandler('POST', '/mcp/messages', {
      jsonrpc: '2.0',
      id: 99,
      method: 'tools/call',
      params: { name: 'arix_extract', arguments: { urls: ['https://docs.example.org/rate-limiter'] } },
    });
    assert.strictEqual(mcp.status, 200);
    const parsedMcp = JSON.parse(mcp.json.result.content[0].text);
    assert.ok(Array.isArray(parsedMcp) && parsedMcp.length === 1);
    assert.deepStrictEqual(Object.keys(parsedMcp[0]).sort(), ['content', 'url']);

    // Proxy forwards X-Arix-Internal-Secret when ARIX_BACKEND_URL + ARIX_INTERNAL_PROXY_SECRET are set
    let seenSecret = null;
    let seenMode = null;
    const prevFetch = global.fetch;
    global.fetch = async (url, opts) => {
      if (String(url).startsWith('https://mock-rust.fly.dev')) {
        seenSecret = opts?.headers?.['X-Arix-Internal-Secret'] || null;
        seenMode = opts?.headers?.['X-Arix-Mode'] || null;
        return makeMockResponse(JSON.stringify([{ url: 'https://a.test', content: 'ok' }]), 'application/json', 200);
      }
      return prevFetch(url, opts);
    };
    process.env.ARIX_BACKEND_URL = 'https://mock-rust.fly.dev';
    process.env.ARIX_INTERNAL_PROXY_SECRET = 'super-secret-xyz';
    try {
      const prox = await invokeHandler('POST', '/v1/extract', { urls: ['https://a.test'], ai_minimal: true });
      assert.strictEqual(prox.status, 200);
      assert.strictEqual(seenSecret, 'super-secret-xyz');
      assert.strictEqual(seenMode, 'ai');
    } finally {
      delete process.env.ARIX_BACKEND_URL;
      delete process.env.ARIX_INTERNAL_PROXY_SECRET;
      global.fetch = prevFetch;
    }
  });


  await test('Red-Team Regressions: session-only key mgmt, user-scoped RL across rotation, malformed cookie, 400 rollback, lean NDJSON', async () => {
    handler._internals.resetMemoryStore();
    const s = await invokeHandler('POST', '/v1/auth/signup', { email: 'rt@example.org', password: 'strongpassword9' }, { 'x-real-ip': '198.51.100.77' });
    assert.strictEqual(s.status, 201);
    const key1 = s.json.api_key;
    const sess = s.json.session_token;
    assert.strictEqual(s.json.key_prefix.length, 18, 'Key prefix must be 18 chars (48 bits entropy)');

    // 1. Data-plane API key cannot manage keys (401 SESSION_REQUIRED)
    const privEsc = await invokeHandler('POST', '/v1/auth/keys/create', {}, { authorization: `Bearer ${key1}` });
    assert.strictEqual(privEsc.status, 401);
    assert.strictEqual(privEsc.json.error.code, 'SESSION_REQUIRED');

    // 2. Nonexistent explicit key_prefix in rotate returns 404 KEY_NOT_FOUND
    const badRot = await invokeHandler('POST', '/v1/auth/keys/rotate', { key_prefix: 'arix_live_NOPE1234' }, { authorization: `Bearer ${sess}` });
    assert.strictEqual(badRot.status, 404);
    assert.strictEqual(badRot.json.error.code, 'KEY_NOT_FOUND');

    // 3. Malformed cookie does not throw URIError 500
    const badCookie = await invokeHandler('GET', '/v1/usage', null, { cookie: 'bad=%ZZ; arix_session=' + sess });
    assert.strictEqual(badCookie.status, 200);

    // 4. Use 5 credits on key1, rotate to key2 -> daily/monthly counter stays user-scoped (no bypass!)
    for (let i = 0; i < 5; i++) {
      const r = await invokeHandler('POST', '/v1/compress', { text: 'hello' }, { authorization: `Bearer ${key1}` });
      assert.strictEqual(r.status, 200);
    }
    const rot = await invokeHandler('POST', '/v1/auth/keys/rotate', {}, { authorization: `Bearer ${sess}` });
    assert.strictEqual(rot.status, 200);
    const key2 = rot.json.api_key;
    const afterRot = await invokeHandler('POST', '/v1/compress', { text: 'hello' }, { authorization: `Bearer ${key2}` });
    assert.strictEqual(afterRot.status, 200);
    assert.strictEqual(afterRot.headers['x-ratelimit-remaining-day'], '244', 'Rotation must NOT reset per-user daily limit');

    // 5. Invalid 400 deep search rolls back all 3 credits; /mcp/sse & initialize charge 0 credits
    const bad400 = await invokeHandler('POST', '/v1/search-and-extract?deep=true', { query: '' }, { authorization: `Bearer ${key2}` });
    assert.strictEqual(bad400.status, 400);
    const sse = await invokeHandler('GET', '/mcp/sse', null, { authorization: `Bearer ${key2}` });
    assert.strictEqual(sse.status, 200);
    const init = await invokeHandler('POST', '/mcp/messages', { jsonrpc: '2.0', id: 1, method: 'initialize' }, { authorization: `Bearer ${key2}` });
    assert.strictEqual(init.status, 200);
    const u = await invokeHandler('GET', '/v1/usage', null, { authorization: `Bearer ${sess}` });
    assert.strictEqual(u.json.quota.used_month, 6, '400 validation error and MCP control calls must not burn quota');

    // 6. stream: true with API key emits lean NDJSON only ({url, content})
    const st = await invokeHandler('POST', '/v1/search-and-extract', { query: '"token bucket" rate limiter', stream: true, count: 3 }, { authorization: `Bearer ${key2}` });
    assert.strictEqual(st.status, 200);
    const lines = st.text.trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
    assert.ok(lines.length >= 1);
    for (const obj of lines) {
      assert.deepStrictEqual(Object.keys(obj).sort(), ['content', 'url']);
    }
  });

  await test('Resilient Proxy Fallback (502/5xx/Empty-200 -> Local Serverless) & AI-Minimal Normalization', async () => {
    handler._internals.resetMemoryStore();
    const s = await invokeHandler('POST', '/v1/auth/signup', { email: 'proxyfb@example.org', password: 'strongpassword9' }, { 'x-real-ip': '198.51.100.88' });
    assert.strictEqual(s.status, 201);
    const key = s.json.api_key;
    const prevFetch2 = global.fetch;
    process.env.ARIX_BACKEND_URL = 'https://mock-rust.fly.dev';
    try {
      // Case A: Fly.io throws socket reset / 502 -> local serverless engine returns 200 with real results
      global.fetch = async (url, opts) => {
        if (String(url).startsWith('https://mock-rust.fly.dev')) throw new Error('ECONNRESET');
        return prevFetch2(url, opts);
      };
      const fb502 = await invokeHandler('POST', '/v1/search-and-extract', { query: '"token bucket" rate limiter', count: 5 }, { authorization: `Bearer ${key}` });
      assert.strictEqual(fb502.status, 200, 'Fly.io socket reset must fall back to local engine instead of 502');
      const fb502Arr = JSON.parse(fb502.text);
      assert.ok(Array.isArray(fb502Arr) && fb502Arr.length >= 1, 'Fallback search must return real [{url, content}] results');

      // Case B: Fly.io returns 200 with empty results: [] -> falls back to local engine
      global.fetch = async (url, opts) => {
        if (String(url).startsWith('https://mock-rust.fly.dev')) {
          return makeMockResponse(JSON.stringify({ ok: true, results: [] }), 'application/json', 200);
        }
        return prevFetch2(url, opts);
      };
      const fbEmpty = await invokeHandler('POST', '/v1/search-and-extract', { query: '"token bucket" rate limiter', count: 5 }, { authorization: `Bearer ${key}` });
      assert.strictEqual(fbEmpty.status, 200);
      const fbEmptyArr = JSON.parse(fbEmpty.text);
      assert.ok(Array.isArray(fbEmptyArr) && fbEmptyArr.length >= 1, 'Empty backend 200 must fall back to local engine');

      // Case C: Older Fly.io returns full-envelope JSON -> normalized to lean [{url, content}] & logs real urls_count
      global.fetch = async (url, opts) => {
        if (String(url).startsWith('https://mock-rust.fly.dev')) {
          return makeMockResponse(JSON.stringify({
            ok: true,
            results: [{ url: 'https://rust-lang.org/2026', text: 'Rust 2026 release notes' }],
            zfba_lhc_summary: { lossless_saved_tokens: 42, phase_a_bloat_removed_tokens: 18 }
          }), 'application/json', 200);
        }
        return prevFetch2(url, opts);
      };
      const normRes = await invokeHandler('POST', '/v1/search-and-extract', { query: 'rust 2026', count: 5 }, { authorization: `Bearer ${key}` });
      assert.strictEqual(normRes.status, 200);
      const normArr = JSON.parse(normRes.text);
      assert.deepStrictEqual(normArr, [{ url: 'https://rust-lang.org/2026', content: 'Rust 2026 release notes' }]);

      const uRes = await invokeHandler('GET', '/v1/usage', null, { authorization: `Bearer ${key}` });
      assert.strictEqual(uRes.status, 200);
      assert.ok(uRes.json.analytics.recent_logs[0].urls_count >= 1, 'Recent log must record real urls_count instead of null');
      assert.strictEqual(uRes.json.analytics.recent_logs[0].tokens_saved, 60);
    } finally {
      delete process.env.ARIX_BACKEND_URL;
      global.fetch = prevFetch2;
    }
  });

  // Restore mocks
  global.fetch = origFetch;
  dns.lookup = origLookup;

  console.log(`\nAll ${passed}/${passed} Vercel HTTP-Level E2E tests PASSED!`);
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
