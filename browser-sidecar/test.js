'use strict';

const assert = require('assert');
const http = require('http');
const {
  createSidecarServer,
  constantTimeTokenEquals,
  isBlockedIP,
  isBlockedTrackerDomain,
  validateUrlForSSRF,
} = require('./server');

function httpRequest(port, { method = 'GET', path = '/', headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const payload = body !== null ? JSON.stringify(body) : null;
    const reqHeaders = { ...headers };
    if (payload !== null) {
      reqHeaders['Content-Type'] = 'application/json';
      reqHeaders['Content-Length'] = Buffer.byteLength(payload);
    }
    const req = http.request({ hostname: '127.0.0.1', port, method, path, headers: reqHeaders }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try {
          json = JSON.parse(text);
        } catch {
          // non-JSON response (e.g. /metrics)
        }
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

/**
 * Create a mock Playwright browser launcher that supports simulating
 * subrequests/redirects through page.route(glob, handler), delays, timeouts,
 * context lifecycle tracking, and browser restart tracking.
 */
function createMockPlaywright(opts = {}) {
  const state = {
    launches: 0,
    browserCloses: 0,
    contextsCreated: 0,
    contextsClosed: 0,
    activeContexts: 0,
    peakActiveContexts: 0,
    lastContextOptions: null,
    lastCookiesAdded: null,
    scrollEvaluations: 0,
    waitedSelectors: [],
    routeDecisions: [],
  };

  async function launchBrowser() {
    state.launches += 1;
    const browserId = state.launches;

    return {
      _id: browserId,
      async newContext(contextOptions) {
        state.contextsCreated += 1;
        state.activeContexts += 1;
        state.peakActiveContexts = Math.max(state.peakActiveContexts, state.activeContexts);
        state.lastContextOptions = contextOptions;
        let storedCookies = [];

        return {
          async addCookies(c) {
            state.lastCookiesAdded = c;
            storedCookies = [...c];
          },
          async cookies() {
            return [...storedCookies, { name: 'sid', value: 'abc', domain: 'example.com' }];
          },
          async newPage() {
            let routeHandler = null;
            let currentUrl = '';
            const mainFrameObj = { _main: true };

            return {
              mainFrame() {
                return mainFrameObj;
              },
              url() {
                return currentUrl;
              },
              async route(pattern, handler) {
                assert.strictEqual(pattern, '**/*');
                routeHandler = handler;
              },
              async goto(url) {
                currentUrl = url;

                if (opts.hangMs) {
                  await new Promise((r) => setTimeout(r, opts.hangMs));
                }
                if (opts.delayMs) {
                  await new Promise((r) => setTimeout(r, opts.delayMs));
                }

                // Replay simulated subrequests / redirects through the registered route handler
                const simulatedRequests =
                  typeof opts.simulatedRequests === 'function'
                    ? opts.simulatedRequests(url)
                    : opts.simulatedRequests || [];

                for (const sim of simulatedRequests) {
                  let decision = null;
                  const mockRoute = {
                    request() {
                      return {
                        url: () => sim.url,
                        resourceType: () => sim.resourceType || 'document',
                        isNavigationRequest: () => Boolean(sim.isNavigation),
                        frame: () => (sim.isNavigation ? mainFrameObj : { _sub: true }),
                      };
                    },
                    async abort(reason) {
                      decision = { url: sim.url, action: 'abort', reason };
                      state.routeDecisions.push(decision);
                    },
                    async continue() {
                      decision = { url: sim.url, action: 'continue' };
                      state.routeDecisions.push(decision);
                    },
                  };

                  if (routeHandler) {
                    await routeHandler(mockRoute);
                  }

                  if (sim.isNavigation && decision && decision.action === 'abort') {
                    throw new Error('net::ERR_BLOCKED_BY_CLIENT');
                  }
                  if (sim.isNavigation && decision && decision.action === 'continue') {
                    currentUrl = sim.url;
                  }
                }

                return { status: () => (opts.httpStatus !== undefined ? opts.httpStatus : 200) };
              },
              async waitForSelector(selector) {
                state.waitedSelectors.push(selector);
              },
              async evaluate(fn) {
                state.scrollEvaluations += 1;
                fn();
              },
              async content() {
                return opts.html || '<html><body><main>Rendered SPA Content</main></body></html>';
              },
            };
          },
          async close() {
            state.contextsClosed += 1;
            state.activeContexts = Math.max(0, state.activeContexts - 1);
          },
        };
      },
      async close() {
        state.browserCloses += 1;
      },
    };
  }

  return { launchBrowser, state };
}

function makeMockDns(overrides = {}) {
  return async (hostname) => {
    if (Object.prototype.hasOwnProperty.call(overrides, hostname)) {
      const val = overrides[hostname];
      if (val instanceof Error) throw val;
      return val;
    }
    return [{ address: '93.184.216.34', family: 4 }];
  };
}

async function startServer(options) {
  const sidecar = createSidecarServer(options);
  await new Promise((resolve) => sidecar.server.listen(0, '127.0.0.1', resolve));
  const { port } = sidecar.server.address();
  return { sidecar, port };
}

const tests = [];
function test(name, fn) {
  tests.push({ name, fn });
}

// ---------------------------------------------------------------------------
// 1. Unit tests: Constant-time auth & SSRF IPv4/IPv6 + Tracker Domain Guard
// ---------------------------------------------------------------------------
test('constantTimeTokenEquals handles exact, wrong, and different-length tokens', () => {
  assert.strictEqual(constantTimeTokenEquals('secret-123', 'secret-123'), true);
  assert.strictEqual(constantTimeTokenEquals('secret-124', 'secret-123'), false);
  assert.strictEqual(constantTimeTokenEquals('short', 'secret-123'), false);
  assert.strictEqual(constantTimeTokenEquals('', 'secret-123'), false);
  assert.strictEqual(constantTimeTokenEquals(null, 'secret-123'), false);
});

test('SSRF blocks all private/loopback/link-local/CGNAT IPv4 and IPv6 ranges', () => {
  const blocked = [
    // IPv4 private / loopback / link-local / CGNAT / unspecified
    '10.0.0.1',
    '10.255.255.254',
    '172.16.0.1',
    '172.31.255.254',
    '192.168.0.1',
    '192.168.1.100',
    '127.0.0.1',
    '127.0.0.2',
    '169.254.169.254',
    '100.64.0.1',
    '100.127.255.254',
    '0.0.0.0',
    '0.1.2.3',
    // IPv6 ULA, link-local, loopback, unspecified, IPv4-mapped private
    '::1',
    '::',
    'fc00::1',
    'fd12:3456:789a::1',
    'fe80::1',
    'febf::abcd',
    '::ffff:127.0.0.1',
    '::ffff:10.0.0.1',
    '::ffff:172.16.5.4',
    '::ffff:192.168.1.1',
    '::ffff:169.254.169.254',
    '::ffff:100.64.0.1',
    '::ffff:7f00:1',
    '::ffff:a00:1',
  ];

  for (const ip of blocked) {
    assert.strictEqual(isBlockedIP(ip), true, `Expected IP ${ip} to be blocked`);
  }

  const allowed = [
    '93.184.216.34',
    '1.1.1.1',
    '8.8.8.8',
    '172.15.255.255',
    '172.32.0.1',
    '100.63.255.255',
    '100.128.0.1',
    '2606:2800:220:1:248:1893:25c8:1946',
    '2001:4860:4860::8888',
    '::ffff:93.184.216.34',
  ];

  for (const ip of allowed) {
    assert.strictEqual(isBlockedIP(ip), false, `Expected public IP ${ip} to be allowed`);
  }
});

test('validateUrlForSSRF blocks non-HTTP schemes, localhost, and private DNS resolutions', async () => {
  const dns = makeMockDns({
    'internal.corp': [{ address: '10.20.30.40', family: 4 }],
    'ipv6-ula.corp': [{ address: 'fd00::42', family: 6 }],
    'public.example': [{ address: '93.184.216.34', family: 4 }],
  });

  assert.strictEqual((await validateUrlForSSRF('file:///etc/passwd', dns)).ok, false);
  assert.strictEqual((await validateUrlForSSRF('ftp://public.example/a', dns)).ok, false);
  assert.strictEqual((await validateUrlForSSRF('http://localhost:8080', dns)).ok, false);
  assert.strictEqual((await validateUrlForSSRF('http://169.254.169.254/latest/meta-data/', dns)).ok, false);
  assert.strictEqual((await validateUrlForSSRF('http://[::1]:3001/metrics', dns)).ok, false);
  assert.strictEqual((await validateUrlForSSRF('https://internal.corp/secret', dns)).ok, false);
  assert.strictEqual((await validateUrlForSSRF('https://ipv6-ula.corp/secret', dns)).ok, false);
  assert.strictEqual((await validateUrlForSSRF('https://public.example/page', dns)).ok, true);
});

test('isBlockedTrackerDomain matches exact and subdomain tracker hosts', () => {
  const blocked = [
    'doubleclick.net',
    'stats.g.doubleclick.net',
    'www.googletagmanager.com',
    'google-analytics.com',
    'connect.facebook.net',
    'static.hotjar.com',
    'cdn.segment.io',
    'api-js.mixpanel.com',
  ];
  for (const h of blocked) {
    assert.strictEqual(isBlockedTrackerDomain(h), true, `Expected tracker ${h} to be blocked`);
  }
  assert.strictEqual(isBlockedTrackerDomain('example.com'), false);
  assert.strictEqual(isBlockedTrackerDomain('notdoubleclick.net'), false);
});

// ---------------------------------------------------------------------------
// 2. HTTP integration tests: Auth, SSRF pre-flight & route-level, Asset Blocking
// ---------------------------------------------------------------------------
test('HTTP auth enforces x-arix-browser-token when ARIX_BROWSER_TOKEN is set', async () => {
  const pw = createMockPlaywright();
  const { sidecar, port } = await startServer({
    token: 'super-secret-token',
    dnsLookup: makeMockDns(),
    launchBrowser: pw.launchBrowser,
  });

  try {
    // Missing token -> 401
    const r1 = await httpRequest(port, {
      method: 'POST',
      path: '/render',
      body: { url: 'https://example.com' },
    });
    assert.strictEqual(r1.status, 401);
    assert.strictEqual(r1.json.error, 'unauthorized');

    // Wrong token -> 401
    const r2 = await httpRequest(port, {
      method: 'POST',
      path: '/render',
      headers: { 'x-arix-browser-token': 'wrong-token' },
      body: { url: 'https://example.com' },
    });
    assert.strictEqual(r2.status, 401);

    // Valid token -> 200
    const r3 = await httpRequest(port, {
      method: 'POST',
      path: '/render',
      headers: { 'x-arix-browser-token': 'super-secret-token' },
      body: {
        url: 'https://example.com/spa',
        wait_for_selector: 'main',
        scroll_steps: 2,
        cookies: [{ name: 'pref', value: 'dark', domain: 'example.com', path: '/' }],
        proxy_url: 'http://proxy.example:8080',
      },
    });
    assert.strictEqual(r3.status, 200);
    assert.strictEqual(r3.json.final_url, 'https://example.com/spa');
    assert.strictEqual(r3.json.status, 200);
    assert.ok(r3.json.html.includes('Rendered SPA Content'));
    assert.ok(Array.isArray(r3.json.cookies) && r3.json.cookies.length >= 2);
    assert.strictEqual(typeof r3.json.render_ms, 'number');
    assert.strictEqual(pw.state.contextsClosed, 1);
    assert.strictEqual(pw.state.scrollEvaluations, 2);
    assert.deepStrictEqual(pw.state.waitedSelectors, ['main']);
    assert.deepStrictEqual(pw.state.lastContextOptions.proxy, { server: 'http://proxy.example:8080' });
  } finally {
    await sidecar.shutdown();
  }
});

test('HTTP SSRF blocks pre-dispatch private IPs and route-level redirect/subrequest SSRF', async () => {
  const pw = createMockPlaywright({
    simulatedRequests: (url) => {
      if (url.includes('redirect-ssrf')) {
        return [
          {
            url: 'http://169.254.169.254/latest/meta-data/',
            resourceType: 'document',
            isNavigation: true,
          },
        ];
      }
      return [
        { url: 'https://example.com/app.js', resourceType: 'script', isNavigation: false },
        { url: 'http://127.0.0.1:8080/internal-api', resourceType: 'xhr', isNavigation: false },
        { url: 'http://[fc00::1]/secret', resourceType: 'fetch', isNavigation: false },
      ];
    },
  });

  const { sidecar, port } = await startServer({
    token: '',
    dnsLookup: makeMockDns({
      'evil-dns.test': [{ address: '192.168.1.50', family: 4 }],
    }),
    launchBrowser: pw.launchBrowser,
  });

  try {
    // Pre-dispatch SSRF block
    const pre = await httpRequest(port, {
      method: 'POST',
      path: '/render',
      body: { url: 'https://evil-dns.test/admin' },
    });
    assert.strictEqual(pre.status, 403);
    assert.strictEqual(pre.json.error, 'ssrf_blocked');
    assert.strictEqual(pw.state.contextsCreated, 0, 'Pre-dispatch SSRF must not create a context');

    // Route-level main-frame redirect SSRF block -> 403
    const redir = await httpRequest(port, {
      method: 'POST',
      path: '/render',
      body: { url: 'https://example.com/redirect-ssrf' },
    });
    assert.strictEqual(redir.status, 403);
    assert.strictEqual(redir.json.error, 'ssrf_blocked');
    assert.strictEqual(pw.state.contextsClosed, pw.state.contextsCreated);

    // Route-level subrequest SSRF aborted while public script continues
    const sub = await httpRequest(port, {
      method: 'POST',
      path: '/render',
      body: { url: 'https://example.com/page', block_assets: false },
    });
    assert.strictEqual(sub.status, 200);
    assert.strictEqual(sub.json.blocked_requests, 2);
  } finally {
    await sidecar.shutdown();
  }
});

test('Asset and tracker blocking works when block_assets !== false and can be disabled', async () => {
  const simulatedRequests = [
    { url: 'https://example.com/main.js', resourceType: 'script' },
    { url: 'https://example.com/hero.png', resourceType: 'image' },
    { url: 'https://example.com/inter.woff2', resourceType: 'font' },
    { url: 'https://example.com/video.mp4', resourceType: 'media' },
    { url: 'https://stats.g.doubleclick.net/collect', resourceType: 'xhr' },
    { url: 'https://www.googletagmanager.com/gtm.js', resourceType: 'script' },
    { url: 'https://www.google-analytics.com/analytics.js', resourceType: 'script' },
    { url: 'https://connect.facebook.net/en_US/fbevents.js', resourceType: 'script' },
    { url: 'https://static.hotjar.com/c/hotjar.js', resourceType: 'script' },
    { url: 'https://cdn.segment.io/analytics.js', resourceType: 'script' },
    { url: 'https://cdn.mixpanel.com/libs/mixpanel.min.js', resourceType: 'script' },
  ];

  const pw = createMockPlaywright({ simulatedRequests });
  const { sidecar, port } = await startServer({
    token: '',
    dnsLookup: makeMockDns(),
    launchBrowser: pw.launchBrowser,
  });

  try {
    // Default (block_assets omitted => true): blocks 3 asset types + 7 trackers = 10
    const r1 = await httpRequest(port, {
      method: 'POST',
      path: '/render',
      body: { url: 'https://example.com/' },
    });
    assert.strictEqual(r1.status, 200);
    assert.strictEqual(r1.json.blocked_requests, 10);

    // Explicit block_assets: false => 0 blocked
    const r2 = await httpRequest(port, {
      method: 'POST',
      path: '/render',
      body: { url: 'https://example.com/', block_assets: false },
    });
    assert.strictEqual(r2.status, 200);
    assert.strictEqual(r2.json.blocked_requests, 0);
  } finally {
    await sidecar.shutdown();
  }
});

// ---------------------------------------------------------------------------
// 3. Concurrency cap & Auto-restart at N renders
// ---------------------------------------------------------------------------
test('Concurrency semaphore enforces max concurrent contexts and queues excess requests', async () => {
  const pw = createMockPlaywright({ delayMs: 40 });
  const { sidecar, port } = await startServer({
    token: '',
    concurrency: 2,
    restartEvery: 100,
    dnsLookup: makeMockDns(),
    launchBrowser: pw.launchBrowser,
  });

  try {
    const reqs = Array.from({ length: 5 }, (_, i) =>
      httpRequest(port, {
        method: 'POST',
        path: '/render',
        body: { url: `https://example.com/item-${i}` },
      })
    );

    // Briefly sample queue depth while in flight
    await new Promise((r) => setTimeout(r, 10));
    const observedQueue = sidecar.semaphore.queueDepth;
    const responses = await Promise.all(reqs);

    for (const r of responses) {
      assert.strictEqual(r.status, 200);
    }
    assert.ok(observedQueue >= 1, `Expected queue depth >= 1 while 5 requests ran on cap=2, got ${observedQueue}`);
    assert.strictEqual(pw.state.peakActiveContexts, 2, 'Peak active contexts must not exceed concurrency=2');
    assert.strictEqual(pw.state.activeContexts, 0);
    assert.strictEqual(pw.state.contextsClosed, 5);
  } finally {
    await sidecar.shutdown();
  }
});

test('Auto-restart closes and relaunches browser every N renders', async () => {
  const pw = createMockPlaywright();
  const { sidecar, port } = await startServer({
    token: '',
    concurrency: 1,
    restartEvery: 3,
    dnsLookup: makeMockDns(),
    launchBrowser: pw.launchBrowser,
  });

  try {
    for (let i = 0; i < 7; i++) {
      const r = await httpRequest(port, {
        method: 'POST',
        path: '/render',
        body: { url: `https://example.com/r/${i}` },
      });
      assert.strictEqual(r.status, 200);
    }

    // Renders 1-3 => browser #1 (retired after 3), 4-6 => browser #2 (retired after 6), 7 => browser #3
    assert.strictEqual(pw.state.launches, 3);
    assert.strictEqual(pw.state.browserCloses, 2);
    assert.strictEqual(sidecar.browserManager.restartsTotal, 2);
  } finally {
    await sidecar.shutdown();
  }
});

// ---------------------------------------------------------------------------
// 4. Prometheus /metrics, /health, and 504 Timeout Handling
// ---------------------------------------------------------------------------
test('GET /metrics exposes all required Prometheus metrics and GET /health returns ok', async () => {
  const pw = createMockPlaywright({
    simulatedRequests: [{ url: 'https://example.com/pic.jpg', resourceType: 'image' }],
  });
  const { sidecar, port } = await startServer({
    token: '',
    concurrency: 4,
    restartEvery: 2,
    dnsLookup: makeMockDns(),
    launchBrowser: pw.launchBrowser,
  });

  try {
    await httpRequest(port, { method: 'POST', path: '/render', body: { url: 'https://example.com/1' } });
    await httpRequest(port, { method: 'POST', path: '/render', body: { url: 'https://example.com/2' } });

    const health = await httpRequest(port, { method: 'GET', path: '/health' });
    assert.strictEqual(health.status, 200);
    assert.strictEqual(health.json.status, 'ok');
    assert.strictEqual(health.json.renders_total, 2);
    assert.strictEqual(health.json.restarts_total, 1);

    const metricsRes = await httpRequest(port, { method: 'GET', path: '/metrics' });
    assert.strictEqual(metricsRes.status, 200);
    assert.ok(metricsRes.headers['content-type'].includes('text/plain'));

    const requiredMetrics = [
      'arix_browser_queue_depth',
      'arix_browser_active_contexts',
      'arix_browser_renders_total',
      'arix_browser_restarts_total',
      'arix_browser_render_p95_ms',
      'arix_browser_blocked_requests_total',
    ];
    for (const metric of requiredMetrics) {
      const re = new RegExp(`^${metric} [0-9]+(?:\\.[0-9]+)?$`, 'm');
      assert.ok(re.test(metricsRes.text), `Missing or malformed Prometheus metric: ${metric}`);
    }
    assert.ok(/^arix_browser_renders_total 2$/m.test(metricsRes.text));
    assert.ok(/^arix_browser_restarts_total 1$/m.test(metricsRes.text));
    assert.ok(/^arix_browser_blocked_requests_total 2$/m.test(metricsRes.text));
  } finally {
    await sidecar.shutdown();
  }
});

test('Render timeout returns graceful 504 JSON and destroys context without hanging', async () => {
  const pw = createMockPlaywright({ hangMs: 5000 });
  const { sidecar, port } = await startServer({
    token: '',
    dnsLookup: makeMockDns(),
    launchBrowser: pw.launchBrowser,
  });

  try {
    const t0 = Date.now();
    const res = await httpRequest(port, {
      method: 'POST',
      path: '/render',
      body: { url: 'https://example.com/slow', timeout_ms: 60 },
    });
    const elapsed = Date.now() - t0;

    assert.strictEqual(res.status, 504);
    assert.strictEqual(res.json.error, 'render_timeout');
    assert.strictEqual(res.json.timeout_ms, 60);
    assert.ok(elapsed < 1000, `Expected fast 504 timeout, took ${elapsed}ms`);
    assert.strictEqual(pw.state.contextsClosed, 1, 'Context must be closed in finally on timeout');
    assert.strictEqual(sidecar.semaphore.activeCount, 0, 'Semaphore must be released on timeout');
  } finally {
    await sidecar.shutdown();
  }
});

test('Docker egress firewall entrypoint.sh blocks RFC1918/IMDS/IPv6-ULA and drops to pwuser', async () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const { execFileSync } = require('node:child_process');

  const entrypointPath = path.join(__dirname, 'entrypoint.sh');
  const composePath = path.join(__dirname, '..', 'docker-compose.yml');
  const script = fs.readFileSync(entrypointPath, 'utf8');
  const compose = fs.readFileSync(composePath, 'utf8');

  // Verify valid bash syntax
  execFileSync('bash', ['-n', entrypointPath], { stdio: 'pipe' });

  for (const required of [
    '10.0.0.0/8',
    '172.16.0.0/12',
    '192.168.0.0/16',
    '169.254.0.0/16',
    '100.64.0.0/10',
    'fc00::/7',
    'fe80::/10',
    '::ffff:169.254.0.0/112',
    'exec gosu pwuser',
  ]) {
    assert.ok(script.includes(required), `entrypoint.sh missing required rule: ${required}`);
  }

  assert.ok(compose.includes('arix-internal:'), 'docker-compose.yml must define arix-internal');
  assert.ok(compose.includes('internal: true'), 'arix-internal must set internal: true');
  assert.ok(compose.includes('NET_ADMIN'), 'browser-sidecar must have NET_ADMIN for boot iptables');
});

// ---------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------
(async () => {
  let passed = 0;
  let failed = 0;

  for (const t of tests) {
    try {
      await t.fn();
      passed += 1;
      console.log(`  PASS  ${t.name}`);
    } catch (err) {
      failed += 1;
      console.error(`  FAIL  ${t.name}`);
      console.error(`        ${err && err.stack ? err.stack : err}`);
    }
  }

  console.log(`\nSummary: ${passed} passed, ${failed} failed (${tests.length} total)`);
  process.exit(failed > 0 ? 1 : 0);
})();
