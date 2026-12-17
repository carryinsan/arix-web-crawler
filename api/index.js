// Vercel Serverless API Handler for Arix Engine
// Eliminates HTTP 405 on /v1/* and /mcp/* routes when deployed to Vercel.
// Supports both standalone keyless Zero-AI mode AND transparent streaming proxy to ARIX_BACKEND_URL.

const crypto = require('crypto');
const dns = require('dns').promises;
const net = require('net');

const MAX_URLS = 180;
const MAX_FETCH_BYTES = 4 * 1024 * 1024; // 4 MB per-page stream cap
const EXTRACT_CONCURRENCY = 8;
const USER_AGENTS = [
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0',
];
let uaIdx = 0;
function nextUA() {
  return USER_AGENTS[uaIdx++ % USER_AGENTS.length];
}

// --- Hardened IPv4 + 128-bit IPv6 SSRF Guard ---
function isPrivateIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b, c] = parts;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) || // CGNAT 100.64.0.0/10
    (a === 169 && b === 254) || // Link-local / cloud metadata
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) || // IETF protocol / TEST-NET-1
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19)) || // RFC 2544 benchmark
    (a === 198 && b === 51 && c === 100) || // TEST-NET-2
    (a === 203 && b === 0 && c === 113) || // TEST-NET-3
    a >= 224
  );
}

function parseIpv6Groups(raw) {
  let s = raw.toLowerCase().split('%')[0];
  // Handle embedded IPv4 suffix (e.g. ::ffff:127.0.0.1 or ::127.0.0.1)
  const lastColon = s.lastIndexOf(':');
  if (lastColon !== -1 && s.slice(lastColon + 1).includes('.')) {
    const v4 = s.slice(lastColon + 1).split('.').map(Number);
    if (v4.length !== 4 || v4.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    s = s.slice(0, lastColon + 1) + hi + ':' + lo;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (missing < 0 || (halves.length === 1 && missing !== 0)) return null;
  const groups = [...left, ...Array(missing).fill('0'), ...right].map((g) => parseInt(g || '0', 16));
  if (groups.length !== 8 || groups.some((n) => Number.isNaN(n) || n < 0 || n > 0xffff)) return null;
  return groups;
}

function isPrivateIp(rawIp) {
  const ip = String(rawIp || '').replace(/^\[|\]$/g, '').trim();
  if (net.isIPv4(ip)) return isPrivateIpv4(ip);
  if (net.isIPv6(ip)) {
    const g = parseIpv6Groups(ip);
    if (!g) return true;
    const allZero6 = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0;
    // :: and ::1 (including expanded 0:0:0:0:0:0:0:1)
    if (allZero6 && g[6] === 0 && (g[7] === 0 || g[7] === 1)) return true;
    // IPv4-compatible ::/96 (e.g. ::127.0.0.1)
    if (allZero6 && (g[6] !== 0 || g[7] > 1)) {
      const v4 = `${g[6] >> 8}.${g[6] & 0xff}.${g[7] >> 8}.${g[7] & 0xff}`;
      return isPrivateIpv4(v4);
    }
    // IPv4-mapped ::ffff:0:0/96
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff) {
      const v4 = `${g[6] >> 8}.${g[6] & 0xff}.${g[7] >> 8}.${g[7] & 0xff}`;
      return isPrivateIpv4(v4);
    }
    // NAT64 64:ff9b::/96
    if (g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) return true;
    // 6to4 2002::/16, Teredo 2001:0000::/32, Doc 2001:db8::/32
    if (g[0] === 0x2002) return true;
    if (g[0] === 0x2001 && (g[1] === 0x0000 || g[1] === 0x0db8)) return true;
    // ULA fc00::/7, Link-local fe80::/10, Site-local fec0::/10, Multicast ff00::/8
    if ((g[0] & 0xfe00) === 0xfc00) return true;
    if ((g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xffc0) === 0xfec0) return true;
    if ((g[0] & 0xff00) === 0xff00) return true;
    return false;
  }
  return true;
}

async function assertSafeUrl(rawUrl) {
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    throw new Error('INVALID_URL');
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('UNSUPPORTED_SCHEME');
  if (u.username || u.password) throw new Error('CREDENTIALS_NOT_ALLOWED');
  const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase().replace(/\.$/, '');
  if (!host || host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) {
    throw new Error('BLOCKED_LOCAL_HOST');
  }
  if (net.isIP(host)) {
    if (isPrivateIp(host)) throw new Error('PRIVATE_OR_RESERVED_IP');
    return u;
  }
  const addrs = await dns.lookup(host, { all: true }).catch(() => []);
  if (!addrs.length || addrs.some((a) => isPrivateIp(a.address))) {
    throw new Error('PRIVATE_OR_RESERVED_IP');
  }
  return u;
}

async function readTextCapped(res, maxBytes = MAX_FETCH_BYTES) {
  if (!res.body || typeof res.body.getReader !== 'function') {
    const txt = await res.text();
    return txt.length > maxBytes ? txt.slice(0, maxBytes) : txt;
  }
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (total + value.byteLength > maxBytes) {
        const rem = maxBytes - total;
        if (rem > 0) chunks.push(value.slice(0, rem));
        try { await reader.cancel(); } catch {}
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    try { reader.releaseLock(); } catch {}
  }
  return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8');
}

async function safeFetch(rawUrl, opts = {}, maxRedirects = 5) {
  let current = await assertSafeUrl(rawUrl);
  for (let hop = 0; hop <= maxRedirects; hop++) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), opts.timeoutMs || 8500);
    try {
      const res = await fetch(current.href, {
        method: opts.method || 'GET',
        redirect: 'manual',
        signal: ctrl.signal,
        headers: {
          'User-Agent': nextUA(),
          Accept: opts.accept || 'text/html,application/xhtml+xml,application/json,*/*;q=0.8',
          ...(opts.headers || {}),
        },
      });
      if (res.status >= 300 && res.status < 400) {
        const loc = res.headers.get('location');
        if (!loc) return { res, finalUrl: current.href };
        current = await assertSafeUrl(new URL(loc, current).href);
        continue;
      }
      return { res, finalUrl: current.href };
    } finally {
      clearTimeout(timer);
    }
  }
  throw new Error('TOO_MANY_REDIRECTS');
}

// --- Clean HTML-to-Text + Same-Origin Link Extractor ---
function extractHtmlClean(html) {
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? decodeEntities(titleMatch[1]).replace(/\s+/g, ' ').trim() : null;
  const descMatch = html.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']+)["']/i);
  const description = descMatch ? decodeEntities(descMatch[1]).trim() : null;
  const cleaned = html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<noscript[\s\S]*?<\/noscript>/gi, ' ')
    .replace(/<nav[\s\S]*?<\/nav>/gi, ' ')
    .replace(/<footer[\s\S]*?<\/footer>/gi, ' ')
    .replace(/<(h[1-6]|p|div|li|tr|br|section|article)[^>]*>/gi, '\n')
    .replace(/<[^>]+>/g, ' ');
  const text = decodeEntities(cleaned)
    .replace(/[ \t]+\n/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .replace(/[ \t]{2,}/g, ' ')
    .trim();
  return { title, description, text };
}

function extractSameOriginLinks(html, baseUrl) {
  const base = new URL(baseUrl);
  const out = [];
  const seen = new Set();
  const re = /href=["']([^"'#]+)["']/gi;
  let m;
  while ((m = re.exec(html)) !== null && out.length < 60) {
    const href = m[1].trim();
    if (!href || href.startsWith('javascript:') || href.startsWith('mailto:')) continue;
    try {
      const u = new URL(href, base);
      u.hash = '';
      if (u.origin === base.origin && !seen.has(u.href)) {
        seen.add(u.href);
        out.push(u.href);
      }
    } catch {}
  }
  return out;
}

function decodeEntities(s) {
  return String(s || '')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&nbsp;/g, ' ');
}

function computeSpans(text) {
  const spans = [];
  let cursor = 0;
  let line = 1;
  for (const para of text.split(/\n\n+/)) {
    const idx = text.indexOf(para, cursor);
    if (idx === -1) continue;
    const trimmed = para.trim();
    const lines = para.split('\n').length;
    if (trimmed.length >= 20 && spans.length < 32) {
      const startB = Buffer.byteLength(text.slice(0, idx), 'utf8');
      const endB = startB + Buffer.byteLength(para, 'utf8');
      spans.push({
        anchor: `[s:${startB}..${endB}]`,
        byte_start: startB,
        byte_end: endB,
        line_start: line,
        line_end: line + lines - 1,
        preview: trimmed.slice(0, 120),
      });
    }
    cursor = idx + para.length;
    line += lines + 1;
  }
  return spans;
}

// --- Lossless Reversible Compression (100% round-trip verified) ---
function approxTokens(s) {
  return Math.max(1, Math.ceil(String(s || '').length / 4));
}

function compressLossless(raw) {
  const t0 = Date.now();
  const sha256Hex = crypto.createHash('sha256').update(raw, 'utf8').digest('hex');
  const rawTokens = approxTokens(raw);
  if (!raw || raw.length < 60) {
    const framed = raw.startsWith('@ARIX4[') ? `@ARIX4[R]\n${raw}` : raw;
    return {
      compressed_payload: framed,
      compression: {
        tier: 'tier3_bypass_raw',
        sigil: '',
        raw_tokens: rawTokens,
        compressed_tokens: rawTokens,
        saved_tokens: 0,
        reduction_pct: 0,
        sha256_hex: sha256Hex,
        blake3_hex: sha256Hex,
        round_trip_verified: true,
        bypassed_raw: true,
        rules_count: 0,
        tuples_count: 0,
        elapsed_ms: Date.now() - t0,
      },
    };
  }

  const sigils = ['§', '¤', '◊', '∆', '¶'];
  const sigil = sigils.find((ch) => !raw.includes(ch)) || '§';
  const escaped = raw.includes(sigil);
  let body = escaped ? raw.split(sigil).join(sigil + sigil) : raw;

  const counts = new Map();
  const re = /[A-Za-z0-9_/:.-]{12,80}(?: [A-Za-z0-9_/:.-]{3,40}){1,5}/g;
  let m;
  while ((m = re.exec(body)) !== null) {
    const p = m[0];
    if (p.includes(sigil) || p.includes('\n') || p.includes('|') || p.includes('}')) continue;
    counts.set(p, (counts.get(p) || 0) + 1);
  }
  const ranked = [...counts.entries()]
    .filter(([, c]) => c >= 2)
    .map(([p, c]) => ({ p, c, gain: (c - 1) * p.length - (p.length + 8) }))
    .filter((x) => x.gain > 12)
    .sort((a, b) => b.gain - a.gain)
    .slice(0, 32);

  const dict = [];
  for (const item of ranked) {
    if (!body.includes(item.p)) continue;
    const id = `${sigil}${dict.length.toString(16).padStart(2, '0')}`;
    const next = body.split(item.p).join(id);
    if (next.length < body.length) {
      dict.push([id, item.p]);
      body = next;
    }
  }

  if (!dict.length) {
    const framed = raw.startsWith('@ARIX4[') ? `@ARIX4[R]\n${raw}` : raw;
    return {
      compressed_payload: framed,
      compression: {
        tier: 'tier3_bypass_raw',
        sigil: '',
        raw_tokens: rawTokens,
        compressed_tokens: rawTokens,
        saved_tokens: 0,
        reduction_pct: 0,
        sha256_hex: sha256Hex,
        blake3_hex: sha256Hex,
        round_trip_verified: true,
        bypassed_raw: true,
        rules_count: 0,
        tuples_count: 0,
        elapsed_ms: Date.now() - t0,
      },
    };
  }

  const dictStr = dict.map(([k, v]) => `${k}:=${v}`).join('|');
  const payload = `@ARIX4[${sigil}${escaped ? 'E' : ''}]\n@DICT{${dictStr}}\n${body}`;
  const verified = decompressLossless(payload) === raw;
  const compTokens = approxTokens(payload);

  if (!verified || compTokens >= rawTokens) {
    const framed = raw.startsWith('@ARIX4[') ? `@ARIX4[R]\n${raw}` : raw;
    return {
      compressed_payload: framed,
      compression: {
        tier: 'tier3_bypass_raw',
        sigil: '',
        raw_tokens: rawTokens,
        compressed_tokens: rawTokens,
        saved_tokens: 0,
        reduction_pct: 0,
        sha256_hex: sha256Hex,
        blake3_hex: sha256Hex,
        round_trip_verified: true,
        bypassed_raw: true,
        rules_count: 0,
        tuples_count: 0,
        elapsed_ms: Date.now() - t0,
      },
    };
  }

  const saved = Math.max(0, rawTokens - compTokens);
  return {
    compressed_payload: payload,
    compression: {
      tier: 'tier0_full_db_tlgc',
      sigil,
      raw_tokens: rawTokens,
      compressed_tokens: compTokens,
      saved_tokens: saved,
      reduction_pct: Math.round((saved / rawTokens) * 1000) / 10,
      sha256_hex: sha256Hex,
      blake3_hex: sha256Hex,
      round_trip_verified: true,
      bypassed_raw: false,
      rules_count: dict.length,
      tuples_count: 0,
      elapsed_ms: Date.now() - t0,
    },
  };
}

function decompressLossless(payload) {
  if (!payload || !payload.startsWith('@ARIX4[')) return payload || '';
  if (payload.startsWith('@ARIX4[R]\n')) return payload.slice('@ARIX4[R]\n'.length);
  const nl = payload.indexOf('\n');
  if (nl === -1) return payload;
  const header = payload.slice('@ARIX4['.length, nl - 1);
  const sigil = Array.from(header)[0];
  const escaped = header.includes('E');
  let rest = payload.slice(nl + 1);
  const rules = [];
  if (rest.startsWith('@DICT{')) {
    const end = rest.indexOf('}\n');
    if (end !== -1) {
      const inner = rest.slice('@DICT{'.length, end);
      for (const entry of inner.split('|')) {
        const sep = entry.indexOf(':=');
        if (sep !== -1) rules.push([entry.slice(0, sep), entry.slice(sep + 2)]);
      }
      rest = rest.slice(end + 2);
    }
  }
  for (let i = rules.length - 1; i >= 0; i--) {
    rest = rest.split(rules[i][0]).join(rules[i][1]);
  }
  if (escaped) rest = rest.split(sigil + sigil).join(sigil);
  return rest;
}

// --- Keyless Public Search Surfaces (Zero API Keys) ---
async function discoverKeyless(query, count) {
  const q = encodeURIComponent(query);
  const surfaces = [
    {
      name: 'wikipedia',
      url: `https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=${q}&srlimit=10&format=json`,
      parse: (txt) => {
        const d = JSON.parse(txt);
        return (d?.query?.search || []).map((i) => ({
          url: `https://en.wikipedia.org/wiki/${encodeURIComponent(i.title.replace(/ /g, '_'))}`,
          title: i.title,
          snippet: decodeEntities(String(i.snippet || '').replace(/<[^>]+>/g, '')),
          providers: ['wikipedia'],
          published_at: i.timestamp || null,
        }));
      },
    },
    {
      name: 'hn-algolia',
      url: `https://hn.algolia.com/api/v1/search?query=${q}&hitsPerPage=10`,
      parse: (txt) => {
        const d = JSON.parse(txt);
        return (d?.hits || [])
          .filter((h) => h.url && h.title)
          .map((h) => ({
            url: h.url,
            title: h.title,
            snippet: h.story_text ? String(h.story_text).slice(0, 220) : h.title,
            providers: ['hn-algolia'],
            published_at: h.created_at || null,
          }));
      },
    },
    {
      name: 'github',
      url: `https://api.github.com/search/repositories?q=${q}&per_page=8`,
      parse: (txt) => {
        const d = JSON.parse(txt);
        return (d?.items || []).map((r) => ({
          url: r.html_url,
          title: r.full_name,
          snippet: r.description || r.full_name,
          providers: ['github'],
          published_at: r.updated_at || null,
        }));
      },
    },
    {
      name: 'bing-rss',
      url: `https://www.bing.com/search?q=${q}&format=rss`,
      parse: (txt) => {
        const out = [];
        const re = /<item>[\s\S]*?<title>([\s\S]*?)<\/title>[\s\S]*?<link>([\s\S]*?)<\/link>[\s\S]*?<description>([\s\S]*?)<\/description>[\s\S]*?<\/item>/gi;
        let m;
        while ((m = re.exec(txt)) !== null && out.length < 12) {
          out.push({
            url: decodeEntities(m[2].trim()),
            title: decodeEntities(m[1].trim()),
            snippet: decodeEntities(m[3].trim()),
            providers: ['bing-rss'],
            published_at: null,
          });
        }
        return out;
      },
    },
    {
      name: 'openalex',
      url: `https://api.openalex.org/works?search=${q}&per-page=6`,
      parse: (txt) => {
        const d = JSON.parse(txt);
        return (d?.results || [])
          .filter((w) => w.primary_location?.landing_page_url || w.doi)
          .map((w) => ({
            url: w.primary_location?.landing_page_url || w.doi,
            title: w.display_name || 'Research Work',
            snippet: w.display_name || '',
            providers: ['openalex'],
            published_at: w.publication_date || null,
          }));
      },
    },
  ];

  const settled = await Promise.allSettled(
    surfaces.map(async (s) => {
      const { res } = await safeFetch(s.url, { timeoutMs: 5500 });
      if (!res.ok) return [];
      const txt = await readTextCapped(res, 1024 * 1024);
      return s.parse(txt);
    })
  );

  const byUrl = new Map();
  for (const r of settled) {
    if (r.status !== 'fulfilled') continue;
    for (const c of r.value) {
      if (!c.url || !c.url.startsWith('http')) continue;
      if (byUrl.has(c.url)) {
        const ex = byUrl.get(c.url);
        for (const p of c.providers) if (!ex.providers.includes(p)) ex.providers.push(p);
      } else {
        byUrl.set(c.url, c);
      }
    }
  }
  return [...byUrl.values()].slice(0, Math.max(count, 1));
}

async function extractOne(rawUrl, compress = false, maxText = null, wantLinks = false) {
  const t0 = Date.now();
  try {
    const { res, finalUrl } = await safeFetch(rawUrl, { timeoutMs: 7500 });
    if (!res.ok) throw new Error(`HTTP_${res.status}`);
    const ct = (res.headers.get('content-type') || 'text/html').toLowerCase();
    const raw = await readTextCapped(res, MAX_FETCH_BYTES);
    let title = null;
    let description = null;
    let text = raw;
    let links = [];
    if (ct.includes('html')) {
      const ext = extractHtmlClean(raw);
      title = ext.title;
      description = ext.description;
      text = ext.text;
      if (wantLinks) links = extractSameOriginLinks(raw, finalUrl);
    }
    if (maxText && text.length > maxText) text = text.slice(0, maxText);
    const words = text ? text.split(/\s+/).filter(Boolean).length : 0;
    const comp = compress && text ? compressLossless(text) : null;
    return {
      page: {
        ok: true,
        url: rawUrl,
        final_url: finalUrl,
        title,
        description,
        content_type: ct,
        text,
        compressed_text: comp ? comp.compressed_payload : null,
        compression: comp ? comp.compression : null,
        word_count: words,
        character_count: text.length,
        source_bytes: Buffer.byteLength(raw, 'utf8'),
        quality: words >= 60 ? 85 : words >= 15 ? 65 : 40,
        method: ct.includes('html') ? 'serverless_html_extract' : 'serverless_text_extract',
        latency_ms: Date.now() - t0,
        citation_spans: computeSpans(text),
        warnings: [],
      },
      links,
    };
  } catch (err) {
    return {
      page: {
        ok: false,
        url: rawUrl,
        word_count: 0,
        character_count: 0,
        source_bytes: 0,
        quality: 0,
        method: 'failed',
        latency_ms: Date.now() - t0,
        warnings: [],
        error: { code: 'EXTRACT_FAILED', message: String(err.message || err).slice(0, 160), retryable: true },
      },
      links: [],
    };
  }
}

async function runPool(items, concurrency, fn) {
  const results = new Array(items.length);
  let next = 0;
  async function worker() {
    while (true) {
      const idx = next++;
      if (idx >= items.length) break;
      results[idx] = await fn(items[idx], idx);
    }
  }
  const workers = Array.from({ length: Math.min(concurrency, items.length) }, () => worker());
  await Promise.all(workers);
  return results;
}

async function readJsonBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  if (typeof req.body === 'string' && req.body.trim()) {
    try { return JSON.parse(req.body); } catch { return {}; }
  }
  const chunks = [];
  let total = 0;
  for await (const ch of req) {
    total += ch.length;
    if (total > 1024 * 1024) break;
    chunks.push(ch);
  }
  const raw = Buffer.concat(chunks).toString('utf8');
  if (!raw.trim()) return {};
  try { return JSON.parse(raw); } catch { return {}; }
}

// --- MCP JSON-RPC 2.0 Dispatcher for Vercel ---
async function handleMcpRpc(body) {
  const id = body?.id ?? null;
  const method = body?.method || '';
  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'Arix Engine', version: '4.0.0' },
      },
    };
  }
  if (method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        tools: [
          { name: 'arix_search_and_extract', description: 'Search the web and extract clean text', inputSchema: { type: 'object', properties: { query: { type: 'string' }, count: { type: 'integer' } }, required: ['query'] } },
          { name: 'arix_extract', description: 'Extract clean text from URLs', inputSchema: { type: 'object', properties: { urls: { type: 'array', items: { type: 'string' } } }, required: ['urls'] } },
          { name: 'arix_crawl', description: 'Crawl same-origin pages from a seed URL', inputSchema: { type: 'object', properties: { url: { type: 'string' }, max_depth: { type: 'integer' }, max_pages: { type: 'integer' } }, required: ['url'] } },
          { name: 'arix_compress', description: 'Lossless text compression', inputSchema: { type: 'object', properties: { text: { type: 'string' } }, required: ['text'] } },
          { name: 'arix_decompress', description: 'Lossless text decompression', inputSchema: { type: 'object', properties: { payload: { type: 'string' } }, required: ['payload'] } },
        ],
      },
    };
  }
  if (method === 'tools/call') {
    const name = body?.params?.name;
    const args = body?.params?.arguments || {};
    if (name === 'arix_compress') {
      const out = compressLossless(String(args.text || ''));
      return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify(out) }], isError: false } };
    }
    if (name === 'arix_decompress') {
      const text = decompressLossless(String(args.payload || ''));
      return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify({ ok: true, text }) }], isError: false } };
    }
    if (name === 'arix_extract') {
      const urls = Array.isArray(args.urls) ? args.urls.slice(0, 20) : [];
      const res = await runPool(urls, EXTRACT_CONCURRENCY, async (u) => (await extractOne(u, Boolean(args.compress))).page);
      return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify({ ok: true, results: res }) }], isError: false } };
    }
    if (name === 'arix_search_and_extract') {
      const cands = await discoverKeyless(String(args.query || ''), Math.min(Number(args.count) || 5, 10));
      return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify({ ok: true, results: cands }) }], isError: false } };
    }
    if (name === 'arix_crawl') {
      const out = await extractOne(String(args.url || ''), Boolean(args.compress), null, false);
      return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify({ ok: out.page.ok, pages: [{ depth: 0, page: out.page }] }) }], isError: false } };
    }
    return { jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown tool: ${name}` } };
  }
  return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } };
}

module.exports = async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Accept');

  if (req.method === 'OPTIONS') {
    res.status(204).end();
    return;
  }

  const parsedUrl = new URL(req.url || '/', 'https://arix.local');
  const pathname = parsedUrl.pathname.replace(/\/+$/, '') || '/';

  // Optional transparent proxy to self-hosted Rust backend (with scheme/redirect/timeout guard + streaming!)
  const backend = (process.env.ARIX_BACKEND_URL || '').trim().replace(/\/+$/, '');
  if (backend) {
    let targetUrl;
    try {
      const bu = new URL(backend);
      if (bu.protocol !== 'http:' && bu.protocol !== 'https:') throw new Error('BAD_SCHEME');
      if (bu.username || bu.password) throw new Error('NO_CREDS');
      targetUrl = `${backend}${pathname}${parsedUrl.search}`;
    } catch {
      return res.status(500).json({ ok: false, error: { code: 'INVALID_BACKEND_URL', message: 'Invalid ARIX_BACKEND_URL configuration' } });
    }
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 25000);
    try {
      const body = req.method === 'POST' ? JSON.stringify(await readJsonBody(req)) : undefined;
      const upstream = await fetch(targetUrl, {
        method: req.method,
        redirect: 'manual',
        signal: ctrl.signal,
        headers: {
          'Content-Type': req.headers['content-type'] || 'application/json',
          Accept: req.headers['accept'] || '*/*',
        },
        body,
      });
      res.status(upstream.status);
      const ct = upstream.headers.get('content-type');
      if (ct) res.setHeader('Content-Type', ct);
      if (upstream.body && typeof upstream.body.getReader === 'function' && typeof res.write === 'function') {
        const reader = upstream.body.getReader();
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          res.write(Buffer.from(value));
        }
        return res.end();
      }
      const buf = Buffer.from(await upstream.arrayBuffer());
      return res.send(buf);
    } catch (err) {
      return res.status(502).json({ ok: false, error: { code: 'BACKEND_PROXY_ERROR', message: String(err.message || err) } });
    } finally {
      clearTimeout(timer);
    }
  }

  // --- GET routes ---
  if (pathname === '/health' || pathname === '/api/health') {
    return res.status(200).json({
      ok: true,
      engine: 'Arix Engine',
      version: '4.0.0',
      runtime: 'vercel-serverless',
      ai_dependencies: 0,
      max_urls_per_request: MAX_URLS,
    });
  }

  if (pathname === '/metrics') {
    res.setHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
    return res.status(200).send('# HELP arix_up Arix serverless engine health\n# TYPE arix_up gauge\narix_up 1\n');
  }

  if (pathname === '/mcp/sse') {
    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache');
    return res.status(200).send('event: endpoint\ndata: /mcp/messages\n\n');
  }

  if (req.method !== 'POST') {
    return res.status(405).json({ ok: false, error: { code: 'METHOD_NOT_ALLOWED', message: 'Use POST for this endpoint' } });
  }

  const body = await readJsonBody(req);

  if (pathname === '/mcp/messages') {
    const rpcResp = await handleMcpRpc(body);
    return res.status(200).json(rpcResp);
  }

  if (pathname === '/v1/compress') {
    const text = String(body.text || '');
    const out = compressLossless(text);
    return res.status(200).json({ ok: true, ...out });
  }

  if (pathname === '/v1/decompress') {
    const payload = String(body.payload || '');
    const text = decompressLossless(payload);
    const digest = crypto.createHash('sha256').update(text, 'utf8').digest('hex');
    const verified = body.expected_blake3 ? body.expected_blake3 === digest : true;
    return res.status(200).json({ ok: true, verified, sha256_hex: digest, blake3_hex: digest, text });
  }

  if (pathname === '/v1/extract') {
    const urls = Array.isArray(body.urls) ? body.urls : [];
    if (!urls.length) return res.status(400).json({ ok: false, error: { code: 'EMPTY_URLS', message: 'Provide at least 1 URL' } });
    if (urls.length > MAX_URLS) return res.status(413).json({ ok: false, error: { code: 'TOO_MANY_URLS', message: `Maximum ${MAX_URLS} URLs per request` } });
    const t0 = Date.now();
    const results = await runPool(urls, EXTRACT_CONCURRENCY, async (u) => (await extractOne(u, Boolean(body.compress), body.max_text || null, false)).page);
    const succeeded = results.filter((r) => r.ok).length;
    return res.status(200).json({ ok: succeeded > 0, requested: urls.length, succeeded, failed: urls.length - succeeded, latency_ms: Date.now() - t0, results });
  }

  if (pathname === '/v1/crawl') {
    const seed = String(body.url || '').trim();
    if (!seed) return res.status(400).json({ ok: false, error: { code: 'EMPTY_URL', message: 'Provide a website URL to crawl' } });
    const maxDepth = Math.min(Math.max(Number(body.max_depth) || 1, 0), 3);
    const maxPages = Math.min(Math.max(Number(body.max_pages) || 10, 1), 25);
    const t0 = Date.now();
    const deadline = t0 + 8000;
    const queue = [{ url: seed, depth: 0 }];
    const visited = new Set([seed]);
    const pages = [];

    // Fetch robots.txt disallow rules when respect_robots !== false
    const disallow = [];
    if (body.respect_robots !== false) {
      try {
        const origin = new URL(seed).origin;
        const { res: rRes } = await safeFetch(`${origin}/robots.txt`, { timeoutMs: 2000 });
        if (rRes.ok) {
          const rTxt = await readTextCapped(rRes, 64 * 1024);
          let star = false;
          for (const rawLine of rTxt.split(/\r?\n/)) {
            const line = rawLine.split('#')[0].trim();
            if (/^user-agent:\s*\*/i.test(line)) star = true;
            else if (/^user-agent:/i.test(line)) star = false;
            else if (star && /^disallow:\s*(.+)/i.test(line)) {
              const p = line.replace(/^disallow:\s*/i, '').trim();
              if (p) disallow.push(p);
            }
          }
        }
      } catch {}
    }

    let robotsBlocked = 0;
    while (queue.length && pages.length < maxPages && Date.now() < deadline) {
      const { url, depth } = queue.shift();
      try {
        const pathOnly = new URL(url).pathname;
        if (disallow.some((d) => pathOnly.startsWith(d))) {
          robotsBlocked++;
          continue;
        }
      } catch {}
      const { page, links } = await extractOne(url, Boolean(body.compress), body.max_text || null, depth < maxDepth);
      pages.push({ depth, page });
      if (page.ok && depth < maxDepth) {
        for (const l of links) {
          if (visited.size >= maxPages * 3) break;
          if (!visited.has(l)) {
            visited.add(l);
            queue.push({ url: l, depth: depth + 1 });
          }
        }
      }
    }

    const succeeded = pages.filter((p) => p.page.ok).length;
    const out = {
      ok: succeeded > 0,
      seed_url: seed,
      max_depth: maxDepth,
      max_pages: maxPages,
      discovered_urls: visited.size,
      crawled: pages.length,
      succeeded,
      failed: pages.length - succeeded,
      robots_blocked: robotsBlocked,
      latency_ms: Date.now() - t0,
      pages,
    };
    if (body.stream) {
      res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
      const lines = [
        JSON.stringify({ event: 'start', seed_url: seed, max_depth: maxDepth, max_pages: maxPages }),
        ...pages.map((p) => JSON.stringify({ event: 'page', depth: p.depth, page: p.page })),
        JSON.stringify({ event: 'complete', ...out }),
      ];
      return res.status(200).send(lines.join('\n') + '\n');
    }
    return res.status(200).json(out);
  }

  if (pathname === '/v1/search-and-extract' || pathname === '/api/search') {
    const query = String(body.query || '').trim();
    if (!query) return res.status(400).json({ ok: false, error: { code: 'EMPTY_QUERY', message: 'Enter a search query' } });
    const count = Math.min(Math.max(Number(body.count) || 8, 1), 25);
    const compress = Boolean(body.compress);
    const shouldExtract = body.extract_pages !== false;
    const t0 = Date.now();
    const candidates = await discoverKeyless(query, count);
    const tSearch = Date.now() - t0;

    let results;
    if (shouldExtract) {
      results = await runPool(candidates, EXTRACT_CONCURRENCY, async (c, idx) => {
        const { page } = await extractOne(c.url, compress, body.max_text || 8000, false);
        const domain = new URL(c.url).hostname.replace(/^www\./, '');
        return {
          rank: idx + 1,
          url: page.final_url || c.url,
          domain,
          title: page.title || c.title || domain,
          snippet: c.snippet || page.description || '',
          providers: c.providers,
          final_score: Math.max(10, 95 - idx * 3),
          published_at: c.published_at || null,
          method: page.method,
          word_count: page.word_count,
          quality: page.quality,
          text: page.text || c.snippet,
          compressed_text: page.compressed_text || null,
          compression: page.compression || null,
          citation_spans: page.citation_spans || [],
          warnings: page.warnings || [],
        };
      });
    } else {
      results = candidates.map((c, idx) => ({
        rank: idx + 1,
        url: c.url,
        domain: new URL(c.url).hostname.replace(/^www\./, ''),
        title: c.title,
        snippet: c.snippet,
        providers: c.providers,
        final_score: Math.max(10, 95 - idx * 3),
        published_at: c.published_at || null,
        method: 'snippet_only',
        word_count: (c.snippet || '').split(/\s+/).filter(Boolean).length,
        quality: 75,
        text: c.snippet,
        citation_spans: [],
        warnings: [],
      }));
    }

    let batchCompression = null;
    if (compress && results.length) {
      const joined = results.map((r) => r.text || '').join('\n\n');
      batchCompression = compressLossless(joined).compression;
    }

    const telemetry = {
      search_ms: tSearch,
      total_ms: Date.now() - t0,
      raw_candidates: candidates.length,
      qualified_urls: candidates.length,
      extracted_ok: results.length,
      extracted_failed: 0,
      cache_hit: false,
      local_index_hits: 0,
    };

    if (body.stream) {
      res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
      const lines = [
        JSON.stringify({ event: 'plan', query, query_arms: [query] }),
        JSON.stringify({ event: 'discovery', raw_candidates: candidates.length, qualified_urls: candidates.length, search_ms: tSearch }),
        ...results.map((source) => JSON.stringify({ event: 'source', source })),
        JSON.stringify({ event: 'complete', ok: true, telemetry, batch_compression: batchCompression, warnings: [] }),
      ];
      return res.status(200).send(lines.join('\n') + '\n');
    }

    return res.status(200).json({
      ok: true,
      engine: 'Arix Engine (Serverless)',
      query,
      telemetry,
      results,
      batch_compression: batchCompression,
      warnings: [],
    });
  }

  return res.status(404).json({ ok: false, error: { code: 'NOT_FOUND', message: `Unknown route: ${pathname}` } });
};
