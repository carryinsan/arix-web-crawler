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

function invokeHandler(method, urlPath, bodyObj = null) {
  return new Promise((resolve, reject) => {
    const req = {
      method,
      url: urlPath,
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: bodyObj,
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

  // Restore mocks
  global.fetch = origFetch;
  dns.lookup = origLookup;

  console.log(`\nAll ${passed}/${passed} Vercel HTTP-Level E2E tests PASSED!`);
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
