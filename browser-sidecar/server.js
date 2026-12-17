'use strict';

const http = require('http');
const dns = require('dns');
const net = require('net');
const crypto = require('crypto');

const BLOCKED_RESOURCE_TYPES = new Set(['image', 'font', 'media']);

const BLOCKED_TRACKER_DOMAINS = [
  'doubleclick.net',
  'googletagmanager.com',
  'google-analytics.com',
  'facebook.net',
  'hotjar.com',
  'segment.io',
  'mixpanel.com',
];

const ALLOWED_WAIT_UNTIL = new Set(['load', 'domcontentloaded', 'networkidle', 'commit']);
const MAX_BODY_BYTES = 1024 * 1024; // 1 MB
const P95_WINDOW_SIZE = 1000;

/**
 * Clamp an integer value into [min, max].
 */
function clampInt(val, fallback, min, max) {
  const n = Number.parseInt(val, 10);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, n));
}

/**
 * Constant-time token comparison using SHA-256 digests so length differences
 * never throw or leak timing information.
 */
function constantTimeTokenEquals(provided, expected) {
  if (typeof provided !== 'string' || typeof expected !== 'string') {
    return false;
  }
  const a = crypto.createHash('sha256').update(provided, 'utf8').digest();
  const b = crypto.createHash('sha256').update(expected, 'utf8').digest();
  return crypto.timingSafeEqual(a, b);
}

/**
 * Parse a canonical IPv4 dotted-quad string into an unsigned 32-bit integer, or null.
 */
function parseIPv4ToUint32(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let result = 0;
  for (let i = 0; i < 4; i++) {
    if (!/^\d{1,3}$/.test(parts[i])) return null;
    const octet = Number(parts[i]);
    if (octet < 0 || octet > 255) return null;
    result = ((result << 8) | octet) >>> 0;
  }
  return result;
}

/**
 * Check if an IPv4 address (dotted-quad) falls in any blocked private, loopback,
 * link-local, CGNAT, unspecified, or multicast/reserved range.
 */
function isBlockedIPv4(ip) {
  const n = parseIPv4ToUint32(ip);
  if (n === null) return true; // Fail closed on unparseable IP

  const a = (n >>> 24) & 0xff;
  const b = (n >>> 16) & 0xff;

  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local / metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a >= 224) return true; // 224.0.0.0/4 multicast & 240.0.0.0/4 reserved

  return false;
}

/**
 * Expand an IPv6 address string (including IPv4-embedded suffix) into an array
 * of 8 16-bit integers, or return null if invalid.
 */
function expandIPv6(rawIp) {
  let ip = rawIp.toLowerCase();
  const zoneIdx = ip.indexOf('%');
  if (zoneIdx !== -1) ip = ip.slice(0, zoneIdx);

  // Handle embedded IPv4 suffix (e.g. ::ffff:127.0.0.1)
  const lastColon = ip.lastIndexOf(':');
  if (lastColon !== -1 && ip.slice(lastColon + 1).includes('.')) {
    const v4Part = ip.slice(lastColon + 1);
    const v4Int = parseIPv4ToUint32(v4Part);
    if (v4Int === null) return null;
    const hi = ((v4Int >>> 16) & 0xffff).toString(16);
    const lo = (v4Int & 0xffff).toString(16);
    ip = `${ip.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const halves = ip.split('::');
  if (halves.length > 2) return null;

  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];

  if (halves.length === 1 && left.length !== 8) return null;
  if (halves.length === 2 && left.length + right.length >= 8) return null;

  const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  const groups = [...left, ...Array(missing).fill('0'), ...right];
  if (groups.length !== 8) return null;

  const out = new Array(8);
  for (let i = 0; i < 8; i++) {
    if (!/^[0-9a-f]{1,4}$/.test(groups[i])) return null;
    out[i] = Number.parseInt(groups[i], 16);
  }
  return out;
}

/**
 * Check if an IPv6 address falls in loopback (::1), unspecified (::),
 * ULA (fc00::/7), link-local (fe80::/10), multicast (ff00::/8),
 * or embeds a blocked IPv4 address (::ffff:0:0/96, ::/96, 64:ff9b::/96).
 */
function isBlockedIPv6(ip) {
  const g = expandIPv6(ip);
  if (!g) return true; // Fail closed

  const allZeroFirst6 =
    g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0;
  const allZeroFirst5 = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0;

  // Unspecified :: or loopback ::1
  if (allZeroFirst6 && g[6] === 0 && (g[7] === 0 || g[7] === 1)) {
    return true;
  }

  // IPv4-mapped ::ffff:0:0/96
  if (allZeroFirst5 && g[5] === 0xffff) {
    const v4 = `${(g[6] >>> 8) & 0xff}.${g[6] & 0xff}.${(g[7] >>> 8) & 0xff}.${g[7] & 0xff}`;
    return isBlockedIPv4(v4);
  }

  // Deprecated IPv4-compatible ::/96 (excluding :: and ::1 already handled)
  if (allZeroFirst6) {
    const v4 = `${(g[6] >>> 8) & 0xff}.${g[6] & 0xff}.${(g[7] >>> 8) & 0xff}.${g[7] & 0xff}`;
    return isBlockedIPv4(v4);
  }

  // NAT64 well-known prefix 64:ff9b::/96
  if (
    g[0] === 0x0064 &&
    g[1] === 0xff9b &&
    g[2] === 0 &&
    g[3] === 0 &&
    g[4] === 0 &&
    g[5] === 0
  ) {
    const v4 = `${(g[6] >>> 8) & 0xff}.${g[6] & 0xff}.${(g[7] >>> 8) & 0xff}.${g[7] & 0xff}`;
    return isBlockedIPv4(v4);
  }

  // Unique Local Address fc00::/7 (0xfc00 - 0xfdff)
  if ((g[0] & 0xfe00) === 0xfc00) {
    return true;
  }

  // Link-Local fe80::/10 (0xfe80 - 0xfebf)
  if ((g[0] & 0xffc0) === 0xfe80) {
    return true;
  }

  // Deprecated Site-Local fec0::/10 (0xfec0 - 0xfeff)
  if ((g[0] & 0xffc0) === 0xfec0) {
    return true;
  }

  // 6to4 2002::/16 (embeds IPv4 in g[1..2])
  if (g[0] === 0x2002) {
    const v4 = `${(g[1] >>> 8) & 0xff}.${g[1] & 0xff}.${(g[2] >>> 8) & 0xff}.${g[2] & 0xff}`;
    if (isBlockedIPv4(v4)) return true;
  }

  // Teredo 2001:0000::/32
  if (g[0] === 0x2001 && g[1] === 0x0000) {
    return true;
  }

  // NAT64 local-use 64:ff9b:1::/48
  if (g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0x0001) {
    return true;
  }

  // Multicast ff00::/8
  if ((g[0] & 0xff00) === 0xff00) {
    return true;
  }

  return false;
}

/**
 * Determine whether any IP literal (IPv4 or IPv6) is blocked by SSRF policy.
 */
function isBlockedIP(rawIp) {
  if (!rawIp || typeof rawIp !== 'string') return true;
  const ip = rawIp.trim().replace(/^\[|\]$/g, '');
  const version = net.isIP(ip);
  if (version === 4) return isBlockedIPv4(ip);
  if (version === 6) return isBlockedIPv6(ip);
  return true; // Unrecognized IP -> fail closed
}

/**
 * Check whether a hostname matches any blocked tracker/ad domain.
 */
function isBlockedTrackerDomain(hostname) {
  if (!hostname) return false;
  const host = hostname.toLowerCase().replace(/\.+$/, '');
  for (const domain of BLOCKED_TRACKER_DOMAINS) {
    if (host === domain || host.endsWith('.' + domain)) {
      return true;
    }
  }
  return false;
}

/**
 * Default DNS lookup returning all A / AAAA addresses.
 */
function defaultDnsLookup(hostname) {
  return dns.promises.lookup(hostname, { all: true, verbatim: true });
}

/**
 * Validate a URL against the SSRF policy by checking scheme, literal IPs,
 * and DNS-resolving hostnames. Returns { ok: true, url, ips } or { ok: false, reason }.
 */
async function validateUrlForSSRF(rawUrl, dnsLookup = defaultDnsLookup) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return { ok: false, reason: 'missing_or_invalid_url' };
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, reason: 'malformed_url' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, reason: `disallowed_scheme:${parsed.protocol}` };
  }

  const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (!host) {
    return { ok: false, reason: 'empty_hostname' };
  }

  if (host === 'localhost' || host.endsWith('.localhost')) {
    return { ok: false, reason: 'blocked_localhost' };
  }

  // Direct IP literal (note: URL() already normalizes hex/octal/decimal IPv4 literals)
  if (net.isIP(host)) {
    if (isBlockedIP(host)) {
      return { ok: false, reason: `blocked_ip:${host}` };
    }
    return { ok: true, url: parsed, ips: [host] };
  }

  let records;
  try {
    records = await dnsLookup(host);
  } catch (err) {
    return { ok: false, reason: `dns_resolution_failed:${err && err.code ? err.code : 'error'}` };
  }

  if (!Array.isArray(records) || records.length === 0) {
    return { ok: false, reason: 'dns_no_records' };
  }

  const ips = [];
  for (const rec of records) {
    const addr = typeof rec === 'string' ? rec : rec && rec.address;
    if (!addr || isBlockedIP(addr)) {
      return { ok: false, reason: `blocked_resolved_ip:${addr || 'unknown'}` };
    }
    ips.push(addr);
  }

  return { ok: true, url: parsed, ips };
}

/**
 * Async semaphore with FIFO queue and live depth/active tracking.
 */
class ConcurrencySemaphore {
  constructor(limit) {
    this.limit = limit;
    this.active = 0;
    this.queue = [];
  }

  get queueDepth() {
    return this.queue.length;
  }

  get activeCount() {
    return this.active;
  }

  acquire() {
    if (this.active < this.limit) {
      this.active += 1;
      return Promise.resolve();
    }
    return new Promise((resolve) => {
      this.queue.push(resolve);
    });
  }

  release() {
    if (this.queue.length > 0) {
      const next = this.queue.shift();
      next();
    } else {
      this.active = Math.max(0, this.active - 1);
    }
  }
}

/**
 * Rolling p95 latency calculator over the last N render durations.
 */
class RollingP95 {
  constructor(maxSamples = P95_WINDOW_SIZE) {
    this.maxSamples = maxSamples;
    this.samples = [];
  }

  record(ms) {
    if (!Number.isFinite(ms) || ms < 0) return;
    if (this.samples.length >= this.maxSamples) {
      this.samples.shift();
    }
    this.samples.push(ms);
  }

  p95() {
    if (this.samples.length === 0) return 0;
    const sorted = [...this.samples].sort((a, b) => a - b);
    const idx = Math.min(sorted.length - 1, Math.ceil(sorted.length * 0.95) - 1);
    return Number(sorted[idx].toFixed(2));
  }
}

/**
 * Manages a single shared Playwright Chromium browser instance with
 * automatic restart every `restartEvery` renders and safe refcounted cleanup
 * of retiring browser instances.
 */
class BrowserManager {
  constructor({ launchBrowser, restartEvery }) {
    this.launchBrowser = launchBrowser;
    this.restartEvery = restartEvery;
    this.current = null; // { browser, activeContexts, retired }
    this.launchPromise = null;
    this.rendersSinceRestart = 0;
    this.restartsTotal = 0;
  }

  async _ensureBrowser() {
    if (this.current && !this.current.retired) {
      return this.current;
    }
    if (!this.launchPromise) {
      this.launchPromise = (async () => {
        const browser = await this.launchBrowser();
        const holder = { browser, activeContexts: 0, retired: false };
        this.current = holder;
        this.rendersSinceRestart = 0;
        return holder;
      })().finally(() => {
        this.launchPromise = null;
      });
    }
    return this.launchPromise;
  }

  async acquireBrowser() {
    const holder = await this._ensureBrowser();
    holder.activeContexts += 1;
    return holder;
  }

  async releaseBrowser(holder) {
    holder.activeContexts = Math.max(0, holder.activeContexts - 1);
    this.rendersSinceRestart += 1;

    if (holder === this.current && !holder.retired && this.rendersSinceRestart >= this.restartEvery) {
      holder.retired = true;
      this.current = null;
      this.restartsTotal += 1;
    }

    if (holder.retired && holder.activeContexts === 0) {
      try {
        await holder.browser.close();
      } catch {
        // Ignore close errors on retired browser
      }
    }
  }

  async shutdown() {
    const holder = this.current;
    this.current = null;
    if (holder) {
      holder.retired = true;
      try {
        await holder.browser.close();
      } catch {
        // Ignore close errors during shutdown
      }
    }
  }
}

function defaultLaunchBrowser() {
  const { chromium } = require('playwright');
  return chromium.launch({
    headless: true,
    args: [
      '--no-sandbox',
      '--disable-setuid-sandbox',
      '--disable-dev-shm-usage',
      '--disable-gpu',
      '--disable-background-networking',
      '--disable-default-apps',
      '--disable-extensions',
      '--disable-sync',
      '--metrics-recording-only',
      '--mute-audio',
      '--no-first-run',
    ],
  });
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('payload_too_large'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(Object.assign(new Error('invalid_json'), { statusCode: 400 }));
      }
    });
    req.on('error', (err) => reject(err));
  });
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

/**
 * Create the Arix browser sidecar HTTP server and runtime controller.
 */
function createSidecarServer(options = {}) {
  const token =
    options.token !== undefined ? options.token : process.env.ARIX_BROWSER_TOKEN || '';
  const concurrency = clampInt(
    options.concurrency !== undefined ? options.concurrency : process.env.ARIX_BROWSER_CONCURRENCY,
    6,
    1,
    8
  );
  const restartEvery = clampInt(
    options.restartEvery !== undefined
      ? options.restartEvery
      : process.env.ARIX_BROWSER_RESTART_EVERY,
    250,
    1,
    100000
  );
  const dnsLookup = options.dnsLookup || defaultDnsLookup;
  const launchBrowser = options.launchBrowser || defaultLaunchBrowser;

  const semaphore = new ConcurrencySemaphore(concurrency);
  const browserManager = new BrowserManager({ launchBrowser, restartEvery });
  const latencyTracker = new RollingP95(P95_WINDOW_SIZE);

  const metrics = {
    rendersTotal: 0,
    blockedRequestsTotal: 0,
  };

  function formatMetrics() {
    const lines = [
      '# HELP arix_browser_queue_depth Current number of render requests waiting for a concurrency slot.',
      '# TYPE arix_browser_queue_depth gauge',
      `arix_browser_queue_depth ${semaphore.queueDepth}`,
      '# HELP arix_browser_active_contexts Current number of active browser contexts.',
      '# TYPE arix_browser_active_contexts gauge',
      `arix_browser_active_contexts ${semaphore.activeCount}`,
      '# HELP arix_browser_renders_total Total number of completed render attempts.',
      '# TYPE arix_browser_renders_total counter',
      `arix_browser_renders_total ${metrics.rendersTotal}`,
      '# HELP arix_browser_restarts_total Total number of Chromium browser auto-restarts.',
      '# TYPE arix_browser_restarts_total counter',
      `arix_browser_restarts_total ${browserManager.restartsTotal}`,
      '# HELP arix_browser_render_p95_ms Rolling 95th-percentile render duration in milliseconds.',
      '# TYPE arix_browser_render_p95_ms gauge',
      `arix_browser_render_p95_ms ${latencyTracker.p95()}`,
      '# HELP arix_browser_blocked_requests_total Total number of blocked asset/tracker/SSRF requests.',
      '# TYPE arix_browser_blocked_requests_total counter',
      `arix_browser_blocked_requests_total ${metrics.blockedRequestsTotal}`,
      '',
    ];
    return lines.join('\n');
  }

  async function handleRender(req, res) {
    // 1. Auth check (constant-time)
    if (token) {
      const provided = req.headers['x-arix-browser-token'];
      if (!constantTimeTokenEquals(typeof provided === 'string' ? provided : '', token)) {
        return sendJson(res, 401, { error: 'unauthorized' });
      }
    }

    // 2. Parse body
    let body;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      return sendJson(res, err.statusCode || 400, { error: err.message || 'bad_request' });
    }

    const {
      url,
      wait_until = 'domcontentloaded',
      wait_for_selector = null,
      scroll_steps = 0,
      timeout_ms = 15000,
      cookies = null,
      proxy_url = null,
      block_assets = true,
    } = body || {};

    if (!url || typeof url !== 'string') {
      return sendJson(res, 400, { error: 'missing_url' });
    }

    const waitUntil = ALLOWED_WAIT_UNTIL.has(wait_until) ? wait_until : 'domcontentloaded';
    const timeoutMs = clampInt(timeout_ms, 15000, 10, 60000);
    const scrollSteps = clampInt(scroll_steps, 0, 0, 20);
    const shouldBlockAssets = block_assets !== false;

    // 3. Pre-dispatch SSRF validation
    const preflight = await validateUrlForSSRF(url, dnsLookup);
    if (!preflight.ok) {
      metrics.blockedRequestsTotal += 1;
      return sendJson(res, 403, { error: 'ssrf_blocked', reason: preflight.reason });
    }

    // 4. Acquire concurrency slot
    await semaphore.acquire();
    const startHr = process.hrtime.bigint();
    let holder = null;
    let context = null;
    let blockedRequests = 0;
    let mainFrameSsrfReason = null;

    try {
      holder = await browserManager.acquireBrowser();

      const contextOptions = {
        ignoreHTTPSErrors: false,
        javaScriptEnabled: true,
      };
      if (typeof proxy_url === 'string' && proxy_url.trim()) {
        let parsedProxy;
        try {
          parsedProxy = new URL(proxy_url.trim());
        } catch {
          return sendJson(res, 400, { error: 'invalid_proxy_url' });
        }
        if (!['http:', 'https:', 'socks5:', 'socks5h:'].includes(parsedProxy.protocol)) {
          return sendJson(res, 400, { error: 'unsupported_proxy_scheme' });
        }
        const proxyCheck = await validateUrlForSSRF(
          `http://${parsedProxy.hostname}:${parsedProxy.port || 80}/`,
          dnsLookup
        );
        if (!proxyCheck.ok) {
          return sendJson(res, 403, { error: 'proxy_ssrf_blocked', reason: proxyCheck.reason });
        }
        const proxyObj = { server: `${parsedProxy.protocol}//${parsedProxy.host}` };
        if (parsedProxy.username) proxyObj.username = decodeURIComponent(parsedProxy.username);
        if (parsedProxy.password) proxyObj.password = decodeURIComponent(parsedProxy.password);
        contextOptions.proxy = proxyObj;
      }

      context = await holder.browser.newContext(contextOptions);

      if (Array.isArray(cookies) && cookies.length > 0 && typeof context.addCookies === 'function') {
        await context.addCookies(cookies);
      }

      const page = await context.newPage();

      // 5. Route-level SSRF & asset/tracker blocking for all requests, redirects, and subrequests
      await page.route('**/*', async (route) => {
        const request = route.request();
        const reqUrl = request.url();
        const resourceType =
          typeof request.resourceType === 'function' ? request.resourceType() : '';

        // Asset & tracker blocking
        if (shouldBlockAssets) {
          if (BLOCKED_RESOURCE_TYPES.has(resourceType)) {
            blockedRequests += 1;
            metrics.blockedRequestsTotal += 1;
            return route.abort('blockedbyclient');
          }
          try {
            const parsedReq = new URL(reqUrl);
            if (isBlockedTrackerDomain(parsedReq.hostname)) {
              blockedRequests += 1;
              metrics.blockedRequestsTotal += 1;
              return route.abort('blockedbyclient');
            }
          } catch {
            // Fall through to SSRF check which will fail closed
          }
        }

        // Strict SSRF check on every redirect & subrequest
        const check = await validateUrlForSSRF(reqUrl, dnsLookup);
        if (!check.ok) {
          blockedRequests += 1;
          metrics.blockedRequestsTotal += 1;
          const isMainNav =
            typeof request.isNavigationRequest === 'function' &&
            request.isNavigationRequest() &&
            (typeof request.frame !== 'function' ||
              typeof page.mainFrame !== 'function' ||
              request.frame() === page.mainFrame());
          if (isMainNav && !mainFrameSsrfReason) {
            mainFrameSsrfReason = check.reason;
          }
          return route.abort('blockedbyclient');
        }

        return route.continue();
      });

      // 6. Execute render with hard deadline timeout (never hang)
      let timeoutHandle = null;
      const timeoutPromise = new Promise((_, reject) => {
        timeoutHandle = setTimeout(() => {
          reject(Object.assign(new Error('Render timed out'), { code: 'RENDER_TIMEOUT' }));
        }, timeoutMs);
      });

      const renderTask = (async () => {
        const response = await page.goto(url, {
          waitUntil,
          timeout: timeoutMs,
        });

        if (wait_for_selector && typeof wait_for_selector === 'string') {
          await page.waitForSelector(wait_for_selector, { timeout: timeoutMs });
        }

        if (scrollSteps > 0) {
          for (let i = 0; i < scrollSteps; i++) {
            await page.evaluate(() => {
              if (typeof window !== 'undefined' && typeof document !== 'undefined') {
                window.scrollBy(0, window.innerHeight || 800);
              }
            });
          }
        }

        const html = await page.content();
        const finalUrl = typeof page.url === 'function' ? page.url() : url;
        const status = response && typeof response.status === 'function' ? response.status() : 200;
        const outCookies = typeof context.cookies === 'function' ? await context.cookies() : [];

        return { finalUrl, status, html, outCookies };
      })();

      let result;
      try {
        result = await Promise.race([renderTask, timeoutPromise]);
      } finally {
        if (timeoutHandle) clearTimeout(timeoutHandle);
        // Prevent unhandled rejection if renderTask rejects after timeout won
        renderTask.catch(() => {});
      }

      // Final URL SSRF sanity check (defense in depth)
      if (result.finalUrl && result.finalUrl !== url) {
        const finalCheck = await validateUrlForSSRF(result.finalUrl, dnsLookup);
        if (!finalCheck.ok) {
          return sendJson(res, 403, { error: 'ssrf_blocked', reason: finalCheck.reason });
        }
      }

      const renderMs = Number(process.hrtime.bigint() - startHr) / 1e6;
      const roundedMs = Math.round(renderMs * 100) / 100;
      metrics.rendersTotal += 1;
      latencyTracker.record(roundedMs);

      return sendJson(res, 200, {
        final_url: result.finalUrl,
        status: result.status,
        html: result.html,
        cookies: result.outCookies,
        render_ms: roundedMs,
        blocked_requests: blockedRequests,
      });
    } catch (err) {
      const renderMs = Math.round((Number(process.hrtime.bigint() - startHr) / 1e6) * 100) / 100;
      metrics.rendersTotal += 1;
      latencyTracker.record(renderMs);

      if (mainFrameSsrfReason) {
        return sendJson(res, 403, { error: 'ssrf_blocked', reason: mainFrameSsrfReason });
      }

      const isTimeout =
        (err && err.code === 'RENDER_TIMEOUT') ||
        (err && err.name === 'TimeoutError') ||
        (err && typeof err.message === 'string' && /timeout/i.test(err.message));

      if (isTimeout) {
        return sendJson(res, 504, {
          error: 'render_timeout',
          timeout_ms: timeoutMs,
          render_ms: renderMs,
        });
      }

      return sendJson(res, 502, {
        error: 'render_failed',
        message: String(err && err.message ? err.message : 'unknown_error').replace(/([a-z][a-z0-9+.-]*:\/\/)([^@\s/]+)@/gi, '$1***:***@'),
        render_ms: renderMs,
      });
    } finally {
      if (context) {
        try {
          await context.close();
        } catch {
          // Ignore close errors
        }
      }
      if (holder) {
        await browserManager.releaseBrowser(holder);
      }
      semaphore.release();
    }
  }

  const server = http.createServer((req, res) => {
    const method = req.method || 'GET';
    const path = (req.url || '/').split('?')[0];

    if (method === 'GET' && path === '/health') {
      return sendJson(res, 200, {
        status: 'ok',
        concurrency,
        restart_every: restartEvery,
        active_contexts: semaphore.activeCount,
        queue_depth: semaphore.queueDepth,
        renders_total: metrics.rendersTotal,
        restarts_total: browserManager.restartsTotal,
      });
    }

    if (method === 'GET' && path === '/metrics') {
      const text = formatMetrics();
      res.writeHead(200, {
        'Content-Type': 'text/plain; version=0.0.4; charset=utf-8',
        'Content-Length': Buffer.byteLength(text),
      });
      res.end(text);
      return;
    }

    if (method === 'POST' && path === '/render') {
      handleRender(req, res).catch((err) => {
        if (!res.headersSent) {
          sendJson(res, 500, { error: 'internal_error', message: err.message });
        }
      });
      return;
    }

    sendJson(res, 404, { error: 'not_found' });
  });

  return {
    server,
    semaphore,
    browserManager,
    metrics,
    shutdown: async () => {
      await browserManager.shutdown();
      await new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

if (require.main === module) {
  const port = clampInt(process.env.PORT, 3001, 1, 65535);
  const host = process.env.HOST || '0.0.0.0';
  const sidecar = createSidecarServer();

  sidecar.server.listen(port, host, () => {
    console.log(`[arix-browser-sidecar] listening on http://${host}:${port}`);
  });

  const gracefulExit = async () => {
    await sidecar.shutdown();
    process.exit(0);
  };
  process.on('SIGINT', gracefulExit);
  process.on('SIGTERM', gracefulExit);
}

module.exports = {
  createSidecarServer,
  constantTimeTokenEquals,
  isBlockedIPv4,
  isBlockedIPv6,
  isBlockedIP,
  isBlockedTrackerDomain,
  validateUrlForSSRF,
  BLOCKED_RESOURCE_TYPES,
  BLOCKED_TRACKER_DOMAINS,
};
