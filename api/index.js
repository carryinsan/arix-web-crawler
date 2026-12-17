// Vercel Serverless API Handler for Arix Engine v4 (Zero-AI)
// Full-parity serverless engine: Query AST, 14+ keyless operator/language-aware providers,
// URL unwrapping/canonicalization, Pre-Crawl Gatekeeper, DOM-aware HTML extraction + full entity decoding,
// Post-Extraction Operator Enforcement, BM25F + Proximity + Phrase-Order + SimHash + Greedy MMR Ranking,
// Truthful Extraction Telemetry, and optional transparent streaming proxy to ARIX_BACKEND_URL.

const crypto = require('crypto');
const dns = require('dns').promises;
const net = require('net');
const zlib = require('zlib');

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
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) ||
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) ||
    a >= 224
  );
}

function parseIpv6Groups(raw) {
  let s = raw.toLowerCase().split('%')[0];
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
    if (allZero6 && g[6] === 0 && (g[7] === 0 || g[7] === 1)) return true;
    if (allZero6 && (g[6] !== 0 || g[7] > 1)) {
      const v4 = `${g[6] >> 8}.${g[6] & 0xff}.${g[7] >> 8}.${g[7] & 0xff}`;
      return isPrivateIpv4(v4);
    }
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff) {
      const v4 = `${g[6] >> 8}.${g[6] & 0xff}.${g[7] >> 8}.${g[7] & 0xff}`;
      return isPrivateIpv4(v4);
    }
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0xffff && g[5] === 0) {
      const v4 = `${g[6] >> 8}.${g[6] & 0xff}.${g[7] >> 8}.${g[7] & 0xff}`;
      return isPrivateIpv4(v4);
    }
    if (g[0] === 0x0064 && g[1] === 0xff9b && ((g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) || g[2] === 1)) return true;
    if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true;
    if (g[0] === 0x2002) return true;
    if (g[0] === 0x2001 && (g[1] === 0x0000 || g[1] === 0x0db8)) return true;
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

async function readBufferCapped(res, maxBytes = MAX_FETCH_BYTES) {
  if (!res.body || typeof res.body.getReader !== 'function') {
    const ab = await res.arrayBuffer();
    const buf = Buffer.from(ab);
    return buf.length > maxBytes ? buf.subarray(0, maxBytes) : buf;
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
        if (rem > 0) chunks.push(Buffer.from(value.slice(0, rem)));
        try { await reader.cancel(); } catch {}
        break;
      }
      chunks.push(Buffer.from(value));
      total += value.byteLength;
    }
  } finally {
    try { reader.releaseLock(); } catch {}
  }
  return Buffer.concat(chunks);
}

async function readTextCapped(res, maxBytes = MAX_FETCH_BYTES) {
  if (!res.body || typeof res.body.getReader !== 'function') {
    const txt = await res.text();
    return txt.length > maxBytes ? txt.slice(0, maxBytes) : txt;
  }
  const buf = await readBufferCapped(res, maxBytes);
  return buf.toString('utf8');
}

async function safeFetch(rawUrl, opts = {}, maxRedirects = 5) {
  let current = await assertSafeUrl(rawUrl);
  for (let hop = 0; hop <= maxRedirects; hop++) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), opts.timeoutMs || 8000);
    try {
      const res = await fetch(current.href, {
        method: opts.method || 'GET',
        redirect: 'manual',
        signal: ctrl.signal,
        headers: {
          'User-Agent': nextUA(),
          Accept: opts.accept || 'text/html,application/xhtml+xml,application/json,*/*;q=0.8',
          'Accept-Language': opts.acceptLanguage || 'en-US,en;q=0.9',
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

// --- Full HTML Entity Decoder & DOM-Aware Main-Content Extractor ---
const NAMED_ENTITIES = {
  amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ',
  mdash: '\u2014', ndash: '\u2013', hellip: '\u2026', lsquo: '\u2018', rsquo: '\u2019',
  ldquo: '\u201C', rdquo: '\u201D', bull: '\u2022', middot: '\u00B7', copy: '\u00A9',
  reg: '\u00AE', trade: '\u2122', euro: '\u20AC', pound: '\u00A3', yen: '\u00A5',
  deg: '\u00B0', plusmn: '\u00B1', times: '\u00D7', divide: '\u00F7', laquo: '\u00AB',
  raquo: '\u00BB', shy: '', zwnj: '', zwj: '', lrm: '', rlm: '',
};

function decodeEntities(s) {
  return String(s || '').replace(/&(#x[0-9a-fA-F]{1,6}|#\d{1,7}|[a-zA-Z]{2,12});/g, (full, ent) => {
    if (ent[0] === '#') {
      const code = ent[1] === 'x' || ent[1] === 'X'
        ? parseInt(ent.slice(2), 16)
        : parseInt(ent.slice(1), 10);
      if (Number.isFinite(code) && code > 0 && code <= 0x10ffff) {
        try { return String.fromCodePoint(code); } catch { return full; }
      }
      return full;
    }
    const mapped = NAMED_ENTITIES[ent.toLowerCase()];
    return mapped !== undefined ? mapped : full;
  });
}

function extractPublishedDateFromHtml(html) {
  const patterns = [
    /<meta[^>]+(?:property|name)=["'](?:article:published_time|datePublished|publishdate|pubdate|DC\.date\.issued|date)["'][^>]+content=["']([^"']{4,40})["']/i,
    /<meta[^>]+content=["']([^"']{4,40})["'][^>]+(?:property|name)=["'](?:article:published_time|datePublished|publishdate|pubdate|DC\.date\.issued)["']/i,
    /"datePublished"\s*:\s*"([^"]{4,40})"/i,
    /"dateModified"\s*:\s*"([^"]{4,40})"/i,
    /<time[^>]+datetime=["']([^"']{4,40})["']/i,
  ];
  for (const re of patterns) {
    const m = html.match(re);
    if (m && m[1]) {
      const iso = extractIsoDate(m[1]);
      if (iso) return iso;
    }
  }
  return null;
}

function extractHeadingsFromHtml(html) {
  const headings = [];
  const re = /<h[1-3][^>]*>([\s\S]*?)<\/h[1-3]>/gi;
  let m;
  while ((m = re.exec(html)) !== null && headings.length < 24) {
    const clean = decodeEntities(m[1].replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();
    if (clean.length >= 2 && clean.length <= 200) headings.push(clean);
  }
  return headings;
}

function extractMainHtmlFragment(html) {
  const bodyMatch = html.match(/<body[^>]*>([\s\S]*?)<\/body>/i);
  const body = bodyMatch ? bodyMatch[1] : html;
  const candidates = [
    body.match(/<main[^>]*>([\s\S]*?)<\/main>/i)?.[1],
    body.match(/<article[^>]*>([\s\S]*?)<\/article>/i)?.[1],
    body.match(/<div[^>]+id=["']mw-content-text["'][^>]*>([\s\S]*?)<\/div>\s*<div[^>]+(?:class=["']printfooter|id=["']catlinks)/i)?.[1],
    body.match(/<div[^>]+role=["']main["'][^>]*>([\s\S]*?)<\/div>/i)?.[1],
  ].filter(Boolean);

  for (const frag of candidates) {
    const plainLen = frag.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim().length;
    if (plainLen >= 220) return frag;
  }
  return body;
}

function extractHtmlClean(html) {
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? decodeEntities(titleMatch[1]).replace(/\s+/g, ' ').trim() : null;
  const descMatch =
    html.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']+)["']/i) ||
    html.match(/<meta[^>]+content=["']([^"']+)["'][^>]+name=["']description["']/i);
  const description = descMatch ? decodeEntities(descMatch[1]).replace(/\s+/g, ' ').trim() : null;
  const canonMatch = html.match(/<link[^>]+rel=["']canonical["'][^>]+href=["']([^"']+)["']/i);
  const canonical_url = canonMatch ? canonMatch[1].trim() : null;
  const published_at = extractPublishedDateFromHtml(html);

  const mainFrag = extractMainHtmlFragment(html);
  const headings = extractHeadingsFromHtml(mainFrag);

  const cleaned = mainFrag
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<(script|style|noscript|svg|template|iframe|nav|footer|header|aside|form)[^>]*>[\s\S]*?<\/\1>/gi, ' ')
    .replace(/<(div|span|table|section)[^>]+(?:class|id)=["'][^"']*(?:mw-editsection|navbox|reflist|toc|catlinks|mw-jump-link|cookie|consent|breadcrumb|sidebar)[^"']*["'][^>]*>[\s\S]*?<\/\1>/gi, ' ')
    .replace(/<(h[1-6]|p|div|li|tr|br|section|article|blockquote|pre)[^>]*>/gi, '\n')
    .replace(/<[^>]+>/g, ' ');

  const text = decodeEntities(cleaned)
    .replace(/[ \t]+\n/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .replace(/[ \t]{2,}/g, ' ')
    .trim();

  const language = extractLanguageFromHtml(html, text);

  return { title, description, canonical_url, published_at, language, headings, text };
}

function extractLanguageFromHtml(html, text = '') {
  const htmlLangM = html.match(/<html[^>]+\blang=(?:["']([a-zA-Z]{2,3}(?:[-_][a-zA-Z0-9]{1,8})*)["']|([a-zA-Z]{2,3}(?:[-_][a-zA-Z0-9]{1,8})*))/i);
  const candidates = [
    htmlLangM && (htmlLangM[1] || htmlLangM[2]),
    html.match(/<meta[^>]+http-equiv=["']content-language["'][^>]+content=["']([a-zA-Z]{2,3}(?:[-_][a-zA-Z0-9]{1,8})*)["']/i)?.[1],
    html.match(/<meta[^>]+content=["']([a-zA-Z]{2,3}(?:[-_][a-zA-Z0-9]{1,8})*)["'][^>]+http-equiv=["']content-language["']/i)?.[1],
    html.match(/<meta[^>]+property=["']og:locale["'][^>]+content=["']([a-zA-Z]{2,3}(?:[-_][a-zA-Z0-9]{1,8})*)["']/i)?.[1],
    html.match(/<meta[^>]+name=["']language["'][^>]+content=["']([a-zA-Z]{2,3}(?:[-_][a-zA-Z0-9]{1,8})*)["']/i)?.[1],
  ].filter(Boolean);
  for (const rawLang of candidates) {
    const sub = String(rawLang).trim().split(/[-_]/)[0].toLowerCase();
    if (/^[a-z]{2,3}$/.test(sub)) return sub;
  }
  if (text && text.length >= 24) {
    const det = detectQueryLanguage(text.slice(0, 1500));
    if (det) return det;
    const asciiWords = (text.slice(0, 1000).match(/\b(the|and|for|that|with|from|this|have|are|was|were)\b/gi) || []).length;
    if (asciiWords >= 3) return 'en';
  }
  return null;
}

// --- Problem 5: Pure Node.js Native PDF Extractor (/FlateDecode + BT/ET + Tj/TJ + UTF-16BE + Zip-Bomb Cap) ---
const MAX_PDF_STREAM_DECOMP = 10 * 1024 * 1024;
const MAX_PDF_TOTAL_DECOMP = 24 * 1024 * 1024;

function decodePdfLiteralString(raw) {
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === '\\' && i + 1 < raw.length) {
      const next = raw[++i];
      if (next === 'n') out += '\n';
      else if (next === 'r') out += '\r';
      else if (next === 't') out += '\t';
      else if (next === 'b') out += '\b';
      else if (next === 'f') out += '\f';
      else if (next === '(' || next === ')' || next === '\\') out += next;
      else if (next === '\r' || next === '\n') {
        if (next === '\r' && raw[i + 1] === '\n') i++;
      } else if (/[0-7]/.test(next)) {
        let oct = next;
        if (i + 1 < raw.length && /[0-7]/.test(raw[i + 1])) oct += raw[++i];
        if (i + 1 < raw.length && /[0-7]/.test(raw[i + 1])) oct += raw[++i];
        out += String.fromCharCode(parseInt(oct, 8) & 0xff);
      } else {
        out += next;
      }
    } else {
      out += ch;
    }
  }
  // Handle UTF-16BE BOM (\xFE\xFF) inside literal string
  if (out.length >= 2 && out.charCodeAt(0) === 0xfe && out.charCodeAt(1) === 0xff) {
    let u16 = '';
    for (let i = 2; i + 1 < out.length; i += 2) {
      u16 += String.fromCharCode((out.charCodeAt(i) << 8) | out.charCodeAt(i + 1));
    }
    return u16;
  }
  return out;
}

function decodePdfHexString(hexRaw) {
  const clean = hexRaw.replace(/\s+/g, '');
  const padded = clean.length % 2 === 1 ? clean + '0' : clean;
  const bytes = [];
  for (let i = 0; i < padded.length; i += 2) {
    const b = parseInt(padded.slice(i, i + 2), 16);
    if (!Number.isNaN(b)) bytes.push(b);
  }
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    let out = '';
    for (let i = 2; i + 1 < bytes.length; i += 2) {
      out += String.fromCharCode((bytes[i] << 8) | bytes[i + 1]);
    }
    return out;
  }
  return Buffer.from(bytes).toString('latin1');
}

function extractTextOpsFromPdfContent(content) {
  // Linear string-aware BT..ET scanner so literal strings like "(Meeting at 3pm ET)" never truncate blocks
  const blocks = [];
  const n = content.length;
  let i = 0;
  let inBt = false;
  let btStart = 0;
  const isDelim = (c) => !c || /[\s()<>[\]{}/%]/.test(c);

  while (i < n) {
    const ch = content[i];
    if (ch === '(') {
      let depth = 1;
      i++;
      while (i < n && depth > 0) {
        if (content[i] === '\\') { i += 2; continue; }
        if (content[i] === '(') depth++;
        else if (content[i] === ')') depth--;
        i++;
      }
      continue;
    }
    if (ch === '<' && content[i + 1] === '<') {
      i += 2;
      continue;
    }
    if (ch === '<') {
      const end = content.indexOf('>', i + 1);
      i = end !== -1 ? end + 1 : i + 1;
      continue;
    }
    if (!inBt && ch === 'B' && content[i + 1] === 'T' && isDelim(content[i - 1]) && isDelim(content[i + 2])) {
      inBt = true;
      btStart = i + 2;
      i += 2;
      continue;
    }
    if (inBt && ch === 'E' && content[i + 1] === 'T' && isDelim(content[i - 1]) && isDelim(content[i + 2])) {
      blocks.push(content.slice(btStart, i));
      inBt = false;
      i += 2;
      continue;
    }
    i++;
  }

  const pieces = [];
  for (const block of blocks) {
    let p = 0;
    const len = block.length;
    const lineParts = [];
    while (p < len) {
      const ch = block[p];
      if (ch === '<' && block[p + 1] === '<') {
        const end = block.indexOf('>>', p + 2);
        p = end !== -1 ? end + 2 : p + 2;
      } else if (ch === '(') {
        let depth = 1;
        let j = p + 1;
        while (j < len && depth > 0) {
          if (block[j] === '\\') { j += 2; continue; }
          if (block[j] === '(') depth++;
          else if (block[j] === ')') depth--;
          j++;
        }
        const lit = decodePdfLiteralString(block.slice(p + 1, j - 1));
        if (lit.trim().length > 0) lineParts.push(lit);
        p = j;
      } else if (ch === '<') {
        const end = block.indexOf('>', p + 1);
        if (end !== -1) {
          const hexCandidate = block.slice(p + 1, end);
          if (/^[0-9a-fA-F\s]+$/.test(hexCandidate)) {
            const decoded = decodePdfHexString(hexCandidate);
            if (decoded.trim().length > 0) lineParts.push(decoded);
          }
          p = end + 1;
        } else {
          p++;
        }
      } else if (ch === '[') {
        let j = p + 1;
        const arrParts = [];
        while (j < len && block[j] !== ']') {
          if (block[j] === '(') {
            let depth = 1;
            let k = j + 1;
            while (k < len && depth > 0) {
              if (block[k] === '\\') { k += 2; continue; }
              if (block[k] === '(') depth++;
              else if (block[k] === ')') depth--;
              k++;
            }
            arrParts.push(decodePdfLiteralString(block.slice(j + 1, k - 1)));
            j = k;
          } else if (block[j] === '<' && block[j + 1] !== '<') {
            const end = block.indexOf('>', j + 1);
            if (end !== -1) {
              const hexCandidate = block.slice(j + 1, end);
              if (/^[0-9a-fA-F\s]+$/.test(hexCandidate)) {
                arrParts.push(decodePdfHexString(hexCandidate));
              }
              j = end + 1;
            } else {
              j++;
            }
          } else if (block[j] === '-' || /[0-9]/.test(block[j])) {
            let k = j + 1;
            while (k < len && /[0-9.]/.test(block[k])) k++;
            const num = parseFloat(block.slice(j, k));
            if (Number.isFinite(num) && num < -120) arrParts.push(' ');
            j = k;
          } else {
            j++;
          }
        }
        const after = block.slice(j + 1, j + 12).trimStart();
        if (after.startsWith('TJ') && arrParts.length) {
          lineParts.push(arrParts.join(''));
        }
        p = j + 1;
      } else {
        p++;
      }
    }
    const joined = lineParts.join(' ').replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, ' ').replace(/\s+/g, ' ').trim();
    if (joined.length >= 2) pieces.push(joined);
  }
  return pieces;
}

function extractPdfPureNode(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 16) return { title: null, published_at: null, text: '' };
  const latin = buf.toString('latin1');
  if (!latin.slice(0, 1024).includes('%PDF-')) return { title: null, published_at: null, text: '' };

  // Metadata: /Title and /CreationDate
  let title = null;
  const titleM = latin.match(/\/Title\s*\(([^()\\]{2,200})\)/);
  if (titleM) title = decodePdfLiteralString(titleM[1]).replace(/\s+/g, ' ').trim() || null;

  let published_at = null;
  const dateM = latin.match(/\/CreationDate\s*\(D:(\d{4})(\d{2})?(\d{2})?/);
  if (dateM) {
    published_at = `${dateM[1]}-${dateM[2] || '01'}-${dateM[3] || '01'}`;
  }

  // Scan stream ... endstream blocks with strict zip-bomb caps
  const allPieces = [];
  let totalDecomp = 0;
  let pos = 0;
  const streamToken = Buffer.from('stream');
  const endStreamToken = Buffer.from('endstream');

  while (pos < buf.length && totalDecomp < MAX_PDF_TOTAL_DECOMP && allPieces.length < 4000) {
    const sIdx = buf.indexOf(streamToken, pos);
    if (sIdx === -1) break;
    // Bound dictionary strictly to the current PDF object (never bleeding across endobj/endstream)
    const objBoundary = Math.max(latin.lastIndexOf('endobj', sIdx), latin.lastIndexOf('endstream', sIdx));
    const dictStart = Math.max(0, objBoundary, sIdx - 512);
    const dictSlice = latin.slice(dictStart, sIdx);
    let dataStart = sIdx + 6;
    if (buf[dataStart] === 0x0d && buf[dataStart + 1] === 0x0a) dataStart += 2;
    else if (buf[dataStart] === 0x0a || buf[dataStart] === 0x0d) dataStart += 1;
    else { pos = sIdx + 6; continue; }

    const eIdx = buf.indexOf(endStreamToken, dataStart);
    if (eIdx === -1) break;
    // Honor /Length N when valid, otherwise strip at most ONE EOL so Adler-32 bytes ending in 0x0a/0x0d stay intact
    let dataEnd = eIdx;
    const lenM = dictSlice.match(/\/Length\s+(\d+)\b/);
    const declaredLen = lenM ? parseInt(lenM[1], 10) : -1;
    if (declaredLen > 0 && dataStart + declaredLen <= eIdx && eIdx - (dataStart + declaredLen) <= 4) {
      dataEnd = dataStart + declaredLen;
    } else if (dataEnd >= dataStart + 2 && buf[dataEnd - 2] === 0x0d && buf[dataEnd - 1] === 0x0a) {
      dataEnd -= 2;
    } else if (dataEnd > dataStart && (buf[dataEnd - 1] === 0x0a || buf[dataEnd - 1] === 0x0d)) {
      dataEnd -= 1;
    }

    const rawStream = buf.subarray(dataStart, dataEnd);
    const isFlate = /\/FlateDecode\b/.test(dictSlice);
    const isImage = /\/Subtype\s*\/Image\b/.test(dictSlice);

    if (!isImage && rawStream.length > 0 && rawStream.length <= 4 * 1024 * 1024) {
      let decodedStr = null;
      if (isFlate) {
        const cap = Math.min(MAX_PDF_STREAM_DECOMP, MAX_PDF_TOTAL_DECOMP - totalDecomp);
        if (cap > 0) {
          try {
            const inf = zlib.inflateSync(rawStream, { maxOutputLength: cap });
            totalDecomp += inf.length;
            decodedStr = inf.toString('latin1');
          } catch (err) {
            if (err && err.code === 'ERR_BUFFER_TOO_LARGE') {
              totalDecomp += cap;
            } else {
              try {
                const infRaw = zlib.inflateRawSync(rawStream, { maxOutputLength: cap });
                totalDecomp += infRaw.length;
                decodedStr = infRaw.toString('latin1');
              } catch (err2) {
                if (err2 && err2.code === 'ERR_BUFFER_TOO_LARGE') totalDecomp += cap;
              }
            }
          }
        }
      } else {
        totalDecomp += rawStream.length;
        decodedStr = rawStream.toString('latin1');
      }
      if (decodedStr && decodedStr.includes('BT')) {
        const ops = extractTextOpsFromPdfContent(decodedStr);
        for (const p of ops) allPieces.push(p);
      }
    }
    pos = eIdx + 9;
  }

  let text = allPieces.join('\n').replace(/\n{3,}/g, '\n\n').trim();
  if (!text) {
    // Fallback for simple uncompressed PDFs without BT..ET wrappers
    const runs = [];
    for (const m of latin.matchAll(/\(([^()\\]{4,200})\)/g)) {
      const cleaned = decodePdfLiteralString(m[1]).replace(/[^\x20-\x7E]/g, ' ').replace(/\s+/g, ' ').trim();
      if (cleaned.length >= 4 && /[A-Za-z]{3,}/.test(cleaned)) runs.push(cleaned);
      if (runs.length >= 400) break;
    }
    text = runs.join(' ');
  }
  return { title, published_at, text };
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

// --- URL Unwrapping, Canonicalization & Spam/Wrapper Filtering ---
const TRACKING_PARAMS = new Set([
  'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content',
  'fbclid', 'gclid', 'msclkid', 'mc_cid', 'mc_eid', 'yclid', 'ref_src', 'ref_url',
]);

const SPAM_OR_WRAPPER_HOSTS = new Set([
  'www.bing.com', 'bing.com', 'search.brave.com', 'html.duckduckgo.com', 'duckduckgo.com',
  'www.google.com', 'google.com', 'pinterest.com', 'www.pinterest.com',
]);

function normalizeHost(u) {
  return u.hostname.replace(/^\[|\]$/g, '').toLowerCase().replace(/^www\./, '').replace(/\.$/, '');
}

function unwrapAndCanonicalizeUrl(rawUrl, baseUrl = null) {
  let u;
  try {
    u = baseUrl ? new URL(rawUrl, baseUrl) : new URL(rawUrl);
  } catch {
    return null;
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;

  // Unwrap Bing /ck/a?...&u=a1<base64url>
  if ((u.hostname === 'www.bing.com' || u.hostname === 'bing.com') && u.pathname.startsWith('/ck/a')) {
    const encU = u.searchParams.get('u');
    if (encU && encU.startsWith('a1')) {
      try {
        const b64 = encU.slice(2).replace(/-/g, '+').replace(/_/g, '/');
        const decoded = Buffer.from(b64, 'base64').toString('utf8');
        if (decoded.startsWith('http://') || decoded.startsWith('https://')) {
          return unwrapAndCanonicalizeUrl(decoded);
        }
      } catch {}
    }
  }

  // Unwrap DuckDuckGo /l/?uddg=...
  if (u.hostname.endsWith('duckduckgo.com') && u.pathname.startsWith('/l/')) {
    const uddg = u.searchParams.get('uddg');
    if (uddg && (uddg.startsWith('http://') || uddg.startsWith('https://'))) {
      return unwrapAndCanonicalizeUrl(uddg);
    }
  }

  // Unwrap Google /url?q=...
  if ((u.hostname === 'www.google.com' || u.hostname === 'google.com') && u.pathname === '/url') {
    const q = u.searchParams.get('q') || u.searchParams.get('url');
    if (q && (q.startsWith('http://') || q.startsWith('https://'))) {
      return unwrapAndCanonicalizeUrl(q);
    }
  }

  u.hash = '';
  for (const k of [...u.searchParams.keys()]) {
    if (TRACKING_PARAMS.has(k.toLowerCase()) || k.toLowerCase().startsWith('utm_')) {
      u.searchParams.delete(k);
    }
  }
  return u;
}

function dedupeKey(u) {
  const host = normalizeHost(u);
  const path = u.pathname.replace(/\/+$/, '') || '/';
  const qs = u.searchParams.toString();
  return `${host}${path}${qs ? '?' + qs : ''}`;
}

// --- Shared Query AST Parser (Full Operator + Multilingual Parity with Rust) ---
const STOPWORDS = new Set([
  'a', 'an', 'the', 'and', 'or', 'not', 'of', 'to', 'in', 'on', 'for', 'with', 'from', 'by',
  'as', 'at', 'is', 'are', 'was', 'were', 'be', 'been', 'being', 'this', 'that', 'these',
  'those', 'what', 'when', 'where', 'how', 'why', 'who', 'which', 'about', 'into', 'near',
  'over', 'under', 'than', 'then', 'during', 'through', 'please', 'show', 'find', 'give',
  'tell', 'me', 'can', 'you', 'i', 'we', 'it', 'its', 'their', 'our', 'your', 'my', 'more',
  'information', 'info', 'details', 'best', 'all', 'some', 'does', 'do', 'did', 'explain',
  'explained', 'need', 'want', 'using', 'use', 'vs', 'versus', 'compare', 'comparison',
]);

function normalizeUnicodeLower(s) {
  return String(s || '').replace(/İ/g, 'i').toLowerCase().replace(/\u0307/g, '');
}

function tokenizeNormalized(s) {
  const matches = normalizeUnicodeLower(s).match(/[\p{L}\p{N}]+/gu) || [];
  return matches.filter((t) => t.length > 1);
}

function normalizeIsoDate(raw, isBefore = true) {
  const parts = String(raw || '').split('-');
  if (parts.length === 1) return isBefore ? `${parts[0]}-01-01` : `${parts[0]}-12-31`;
  if (parts.length === 2) return isBefore ? `${parts[0]}-${parts[1]}-01` : `${parts[0]}-${parts[1]}-31`;
  return raw;
}

function extractIsoDate(raw) {
  const s = String(raw || '').trim();
  if (s.length < 4) return null;
  const isoFull = s.match(/^(\d{4}-\d{2}-\d{2})/);
  if (isoFull) return isoFull[1];
  const isoYm = s.match(/^(\d{4}-\d{2})\b/);
  if (isoYm) return `${isoYm[1]}-01`;
  const months = {
    jan: '01', feb: '02', mar: '03', apr: '04', may: '05', jun: '06',
    jul: '07', aug: '08', sep: '09', oct: '10', nov: '11', dec: '12',
  };
  const parts = s.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  const yr = parts.find((p) => /^\d{4}$/.test(p) && Number(p) >= 1990 && Number(p) <= 2035);
  if (yr) {
    const monKey = parts.find((p) => months[p.slice(0, 3)]);
    const mon = monKey ? months[monKey.slice(0, 3)] : '01';
    const dayStr = parts.find((p) => /^\d{1,2}$/.test(p) && Number(p) >= 1 && Number(p) <= 31);
    const day = dayStr ? dayStr.padStart(2, '0') : '01';
    return `${yr}-${mon}-${day}`;
  }
  return null;
}

function detectQueryLanguage(text) {
  const s = String(text || '');
  if (/[\u0400-\u04FF]/.test(s)) return 'ru';
  if (/[\u0600-\u06FF]/.test(s)) return 'ar';
  if (/[\u0900-\u097F]/.test(s)) return 'hi';
  if (/[\u3040-\u30FF]/.test(s)) return 'ja';
  if (/[\uAC00-\uD7AF]/.test(s)) return 'ko';
  if (/[\u4E00-\u9FFF]/.test(s)) return 'zh';

  const lower = s.toLowerCase();
  const toks = new Set(lower.match(/[\p{L}\p{N}]+/gu) || []);
  const trWords = ['arama', 'motoru', 'nedir', 'nasıl', 'için', 'açık', 'kaynak', 'veya', 'türkçe', 'örnek', 'hakkında', 'veri', 'tarayıcı'];
  if (/[ğĞşŞıİ]/.test(s) || trWords.filter((w) => toks.has(w)).length >= 2) return 'tr';
  if (/ß/.test(s) || ['über', 'für', 'und', 'wie', 'nicht', 'oder'].filter((w) => toks.has(w)).length >= 2) return 'de';
  if (['pour', 'avec', 'dans', 'comment', 'moteur', 'recherche', 'français'].filter((w) => toks.has(w)).length >= 2) return 'fr';
  if (/[ñÑ¿¡]/.test(s) || ['para', 'como', 'cómo', 'sobre', 'buscador', 'español'].filter((w) => toks.has(w)).length >= 2) return 'es';
  return null;
}

const MAX_BOOL_DEPTH = 32;

function tokenizeBooleanExpr(s) {
  const tokens = [];
  let i = 0;
  while (i < s.length) {
    const ch = s[i];
    if (/\s/.test(ch)) { i++; continue; }
    if (ch === '(') { tokens.push({ type: 'LPAREN' }); i++; continue; }
    if (ch === ')') { tokens.push({ type: 'RPAREN' }); i++; continue; }
    if (ch === '!') { tokens.push({ type: 'NOT' }); i++; continue; }
    if (ch === '"') {
      i++;
      const start = i;
      while (i < s.length && s[i] !== '"') i++;
      const phrase = normalizeUnicodeLower(s.slice(start, i).trim());
      if (i < s.length && s[i] === '"') i++;
      if (phrase) tokens.push({ type: 'TERM', value: phrase });
      continue;
    }
    const start = i;
    while (i < s.length && !/[\s()"]/.test(s[i])) i++;
    const raw = s.slice(start, i);
    if (raw === 'AND' || raw === '&&') tokens.push({ type: 'AND' });
    else if (raw === 'OR' || raw === '||') tokens.push({ type: 'OR' });
    else if (raw === 'NOT' || raw === '!') tokens.push({ type: 'NOT' });
    else {
      const norm = normalizeUnicodeLower(raw.replace(/^[^\p{L}\p{N}]+|[^\p{L}\p{N}+#]+$/gu, ''));
      if (norm.length >= 2 && !STOPWORDS.has(norm)) {
        tokens.push({ type: 'TERM', value: norm });
      }
    }
  }
  return tokens;
}

function parseBooleanExpr(s) {
  const tokens = tokenizeBooleanExpr(s);
  const hasExplicitOp = tokens.some((t) => t.type === 'AND' || t.type === 'OR' || t.type === 'NOT');
  if (!hasExplicitOp) return null;

  let pos = 0;
  function peek() { return tokens[pos] || null; }

  function parseOr(depth) {
    if (depth > MAX_BOOL_DEPTH) return null;
    let left = parseAnd(depth + 1);
    if (!left) return null;
    while (peek() && peek().type === 'OR') {
      pos++;
      const right = parseAnd(depth + 1);
      if (!right) break;
      left = { type: 'OR', left, right };
    }
    return left;
  }

  function parseAnd(depth) {
    if (depth > MAX_BOOL_DEPTH) return null;
    let left = parseNot(depth + 1);
    if (!left) return null;
    while (peek()) {
      const t = peek().type;
      if (t === 'AND') {
        pos++;
        const right = parseNot(depth + 1);
        if (!right) break;
        left = { type: 'AND', left, right };
      } else if (t === 'TERM' || t === 'LPAREN' || t === 'NOT') {
        const right = parseNot(depth + 1);
        if (!right) break;
        left = { type: 'AND', left, right };
      } else {
        break;
      }
    }
    return left;
  }

  function parseNot(depth) {
    if (depth > MAX_BOOL_DEPTH) return null;
    if (peek() && peek().type === 'NOT') {
      pos++;
      const inner = parseNot(depth + 1);
      if (!inner) return null;
      return { type: 'NOT', inner };
    }
    return parsePrimary(depth + 1);
  }

  function parsePrimary(depth) {
    if (depth > MAX_BOOL_DEPTH) return null;
    const t = peek();
    if (!t) return null;
    if (t.type === 'LPAREN') {
      pos++;
      const inner = parseOr(depth + 1);
      if (peek() && peek().type === 'RPAREN') pos++;
      return inner;
    }
    if (t.type === 'TERM') {
      pos++;
      return { type: 'TERM', value: t.value };
    }
    pos++;
    return parsePrimary(depth + 1);
  }

  let root = parseOr(0);
  while (pos < tokens.length) {
    if (peek() && peek().type === 'RPAREN') { pos++; continue; }
    const op = peek() && (peek().type === 'OR' || peek().type === 'AND') ? tokens[pos++].type : 'AND';
    const next = parseOr(0);
    if (!next) break;
    root = root ? { type: op, left: root, right: next } : next;
  }
  return root;
}

function collectNegatedTerms(expr, underNot = false, out = new Set()) {
  if (!expr) return out;
  if (expr.type === 'NOT') collectNegatedTerms(expr.inner, true, out);
  else if (expr.type === 'AND' || expr.type === 'OR') {
    collectNegatedTerms(expr.left, underNot, out);
    collectNegatedTerms(expr.right, underNot, out);
  } else if (expr.type === 'TERM' && underNot) {
    out.add(expr.value);
    for (const tok of tokenizeNormalized(expr.value)) out.add(tok);
  }
  return out;
}

function evalBooleanExpr(expr, textLower, tokens) {
  if (!expr) return true;
  if (expr.type === 'TERM') return containsTermOrPhrase(textLower, tokens, expr.value);
  if (expr.type === 'NOT') return !evalBooleanExpr(expr.inner, textLower, tokens);
  if (expr.type === 'AND') return evalBooleanExpr(expr.left, textLower, tokens) && evalBooleanExpr(expr.right, textLower, tokens);
  if (expr.type === 'OR') return evalBooleanExpr(expr.left, textLower, tokens) || evalBooleanExpr(expr.right, textLower, tokens);
  return true;
}

function collectOrBranchTerms(expr, inOr = false, out = new Set()) {
  if (!expr) return out;
  if (expr.type === 'OR') {
    collectOrBranchTerms(expr.left, true, out);
    collectOrBranchTerms(expr.right, true, out);
  } else if (expr.type === 'AND') {
    collectOrBranchTerms(expr.left, inOr, out);
    collectOrBranchTerms(expr.right, inOr, out);
  } else if (expr.type === 'NOT') {
    collectOrBranchTerms(expr.inner, true, out);
  } else if (expr.type === 'TERM' && inOr) {
    out.add(expr.value);
  }
  return out;
}

function parseQueryAst(raw, mode = 'auto', contentType = 'mixed', explicitRegion = null) {
  const trimmed = String(raw || '').trim();
  const lower = trimmed.toLowerCase();

  // 1. intitle:"..." and intitle:word (require start-of-string or whitespace so -intitle: is not inverted)
  const intitleConstraints = [];
  let work = trimmed.replace(/(^|\s)intitle:"([^"]{1,120})"/gi, (_, sp, p) => {
    const v = normalizeUnicodeLower(p.trim());
    if (v && !intitleConstraints.includes(v)) intitleConstraints.push(v);
    return sp;
  });
  work = work.replace(/(^|\s)intitle:([^\s"()]{1,60})/gi, (_, sp, p) => {
    const v = normalizeUnicodeLower(p.trim());
    if (v && !intitleConstraints.includes(v)) intitleConstraints.push(v);
    return sp;
  });

  // 2. -"excluded phrase"
  const exclusions = [];
  work = work.replace(/(^|\s)-"([^"]{2,120})"/g, (_, sp, p) => {
    const v = normalizeUnicodeLower(p.trim());
    if (v && !exclusions.includes(v)) exclusions.push(v);
    return sp;
  });

  // 3. Quoted phrases
  const rawQuotedPhrases = [];
  for (const m of work.matchAll(/"([^"]{2,120})"/g)) {
    const p = m[1].trim();
    if (p && !rawQuotedPhrases.includes(p)) rawQuotedPhrases.push(p);
  }

  // 4. site:, filetype:/ext:, before:, after:, lang:/language: (start/whitespace bounded)
  const siteConstraints = [];
  for (const m of trimmed.matchAll(/(?:^|\s)site:([a-z0-9.-]+)/gi)) {
    const s = m[1].toLowerCase().replace(/\.+$/, '').replace(/^www\./, '');
    if (s && !siteConstraints.includes(s)) siteConstraints.push(s);
  }

  let filetypeConstraint = null;
  const ftM = trimmed.match(/(?:^|\s)(?:filetype|ext):([a-z0-9]{2,8})/i);
  if (ftM) filetypeConstraint = ftM[1].toLowerCase();
  if (!filetypeConstraint && String(contentType).toLowerCase() === 'doc') {
    filetypeConstraint = 'pdf';
  }

  const beforeM = trimmed.match(/(?:^|\s)before:(\d{4}(?:-\d{2}(?:-\d{2})?)?)/i);
  const afterM = trimmed.match(/(?:^|\s)after:(\d{4}(?:-\d{2}(?:-\d{2})?)?)/i);
  const beforeDate = beforeM ? normalizeIsoDate(beforeM[1], true) : null;
  const afterDate = afterM ? normalizeIsoDate(afterM[1], false) : null;

  const CODE_LANGS = new Set(['rust', 'python', 'javascript', 'typescript', 'go', 'golang', 'java', 'cpp', 'c++', 'csharp', 'c#', 'ruby', 'php', 'swift', 'kotlin', 'scala', 'zig', 'elixir', 'haskell', 'sql', 'shell', 'bash']);
  let explicitLang = null;
  let codeLanguage = null;
  for (const langM of trimmed.matchAll(/(?:^|\s)(lang|language):([a-z0-9+#.-]{1,20})(?=\s|$)/gi)) {
    const key = langM[1].toLowerCase();
    const val = langM[2].toLowerCase();
    if (key === 'language' && CODE_LANGS.has(val)) {
      codeLanguage = val;
    } else {
      const sub = val.split(/[-_]/)[0];
      if (/^[a-z]{2,3}$/.test(sub)) explicitLang = sub;
    }
  }

  // 5. Unquoted Unicode -term exclusions (skip negated operators like -site:foo)
  const unquotedWork = work.replace(/"([^"]{2,120})"/g, ' ');
  for (const m of unquotedWork.matchAll(/(?:^|\s)-([^\s"()]{2,40})/g)) {
    const v = normalizeUnicodeLower(m[1]);
    if (v && !v.includes(':') && !exclusions.includes(v)) exclusions.push(v);
  }

  // 6. Strip operators for cleaned_query & Boolean parsing (preserving quoted phrases verbatim)
  let stripped = work
    .replace(/(^|\s)site:[a-z0-9.-]+/gi, '$1')
    .replace(/(^|\s)(?:filetype|ext):[a-z0-9]{2,8}/gi, '$1')
    .replace(/(^|\s)before:\d{4}(?:-\d{2}(?:-\d{2})?)?/gi, '$1')
    .replace(/(^|\s)after:\d{4}(?:-\d{2}(?:-\d{2})?)?/gi, '$1')
    .replace(/(^|\s)(?:lang|language):[a-z0-9+#.-]{1,20}(?=\s|$)/gi, '$1');
  // Strip unquoted -term only outside quotes
  stripped = stripped.replace(/"[^"]*"|(^|\s)-[^\s"()]{2,40}/g, (match, sp) => (match.startsWith('"') ? match : (sp || '')));

  const booleanExpr = parseBooleanExpr(stripped);
  const orBranches = collectOrBranchTerms(booleanExpr);
  const quotedPhrases = rawQuotedPhrases.filter((p) => !orBranches.has(normalizeUnicodeLower(p)));

  const cleanedQuery = stripped
    .replace(/[()]/g, ' ')
    .split(/\s+/)
    .filter((w) => w && w !== 'AND' && w !== 'OR' && w !== 'NOT')
    .join(' ');

  const language = explicitLang || detectQueryLanguage(cleanedQuery);

  // Mandatory anchors (CVE, RFC, version, explicit years in cleanedQuery NOT before:/after:)
  const mandatoryAnchors = [];
  for (const m of cleanedQuery.matchAll(/\b(?:CVE-\d{4}-\d{4,7}|RFC\s?\d{3,5}|v?\d+\.\d+(?:\.\d+)?|202\d|2030)\b/gi)) {
    const a = m[0];
    if (!orBranches.has(normalizeUnicodeLower(a)) && !mandatoryAnchors.includes(a)) mandatoryAnchors.push(a);
  }

  const negatedTerms = collectNegatedTerms(booleanExpr);
  const coreTerms = [];
  const seenTerms = new Set();
  for (const t of tokenizeNormalized(cleanedQuery)) {
    if (!STOPWORDS.has(t) && !negatedTerms.has(t) && !seenTerms.has(t)) {
      seenTerms.add(t);
      coreTerms.push(t);
    }
  }
  for (const it of intitleConstraints) {
    for (const t of tokenizeNormalized(it)) {
      if (!STOPWORDS.has(t) && !seenTerms.has(t)) {
        seenTerms.add(t);
        coreTerms.push(t);
      }
    }
  }

  // Intent classification
  const modeL = String(mode || 'auto').toLowerCase();
  const ctL = String(contentType || 'mixed').toLowerCase();
  const intent = { general: 0.35, news: 0, docs_code: 0, academic: 0, gov: 0, pdf: 0 };
  if (ctL === 'news' || beforeDate || afterDate || /\b(latest|today|recent|breaking|news|202[4-9])\b/i.test(lower)) intent.news += 0.65;
  if (ctL === 'doc' || modeL === 'doc' || filetypeConstraint === 'pdf' || /\b(pdf|whitepaper|manual)\b/i.test(lower)) intent.pdf += 0.75;
  if (modeL === 'gov' || ctL === 'gov' || /\b(government|regulation|statute|ministry|policy|gov)\b/i.test(lower)) intent.gov += 0.70;
  if (/\b(paper|arxiv|theorem|algorithm|benchmark|citation|study|journal|doi)\b/i.test(lower)) intent.academic += 0.70;
  if (/\b(rust|python|javascript|typescript|api|sdk|docs|documentation|github|rfc|cve-|crate|npm|error|compiler|crawler)\b/i.test(lower)) intent.docs_code += 0.75;
  const sum = Object.values(intent).reduce((a, b) => a + b, 0) || 1;
  for (const k of Object.keys(intent)) intent[k] = Math.round((intent[k] / sum) * 1000) / 1000;

  let regionCode = null;
  if (explicitRegion && /^[a-z]{2}$/i.test(String(explicitRegion).trim())) {
    regionCode = String(explicitRegion).trim().toLowerCase();
  }

  return {
    rawQuery: trimmed,
    cleanedQuery,
    quotedPhrases,
    exclusions,
    siteConstraints,
    filetypeConstraint,
    intitleConstraints,
    beforeDate,
    afterDate,
    booleanExpr,
    explicitLanguage: explicitLang,
    codeLanguage,
    language,
    mandatoryAnchors,
    coreTerms,
    intent,
    regionCode,
  };
}

function containsTermOrPhrase(textLower, tokens, needle) {
  const n = normalizeUnicodeLower(String(needle || '').trim());
  if (!n) return false;
  if (/[^\p{L}\p{N}]/u.test(n)) return textLower.includes(n);
  return tokens.includes(n);
}

function matchesSiteConstraints(host, siteConstraints) {
  if (!siteConstraints || !siteConstraints.length) return true;
  const h = String(host || '').toLowerCase().replace(/\.+$/, '').replace(/^www\./, '');
  return siteConstraints.some((s) => h === s || h.endsWith(`.${s}`));
}

function siteAllows(ast, domain) {
  if (!ast.siteConstraints.length) return true;
  const d = String(domain || '').toLowerCase().replace(/\.+$/, '').replace(/^www\./, '');
  return ast.siteConstraints.some((rawS) => {
    const s = String(rawS || '').toLowerCase().replace(/\.+$/, '').replace(/^www\./, '');
    return d === s || d.endsWith(`.${s}`);
  });
}

// --- Pre-Crawl Gatekeeper (Matches Rust Algorithm 1 Stage 4) ---
function domainAuthority(domain) {
  const d = String(domain || '').toLowerCase();
  if (
    /\.(gov|gov\.in|gov\.uk|edu|ac\.uk|ac\.in)$/.test(d) ||
    ['arxiv.org', 'ietf.org', 'w3.org', 'developer.mozilla.org', 'docs.rs', 'github.com', 'nature.com', 'ieee.org', 'acm.org', 'who.int', 'un.org', 'europa.eu'].includes(d)
  ) return 1.0;
  if (d.startsWith('docs.') || d.endsWith('.org')) return 0.8;
  return 0.55;
}

function applyPreCrawlGatekeeper(ast, rawCandidates, requestedCount) {
  const maxUrls = Math.min(Math.max(Number(requestedCount) || 10, 1), MAX_URLS);
  const mergedMap = new Map();
  const rawTotal = rawCandidates.length;

  for (const cand of rawCandidates) {
    const u = unwrapAndCanonicalizeUrl(cand.url);
    if (!u) continue;
    if (SPAM_OR_WRAPPER_HOSTS.has(u.hostname.toLowerCase())) continue;
    const key = dedupeKey(u);
    if (mergedMap.has(key)) {
      const ex = mergedMap.get(key);
      for (const p of cand.providers || []) {
        if (!ex.providers.includes(p)) ex.providers.push(p);
      }
      if ((cand.title || '').length > (ex.title || '').length) ex.title = cand.title;
      if ((cand.snippet || '').length > (ex.snippet || '').length) ex.snippet = cand.snippet;
      if (!ex.published_at && cand.published_at) ex.published_at = cand.published_at;
    } else {
      mergedMap.set(key, {
        url: u.href,
        title: String(cand.title || '').trim(),
        snippet: String(cand.snippet || '').trim(),
        providers: [...(cand.providers || [])],
        published_at: cand.published_at || null,
        pre_crawl_score: 0,
      });
    }
  }

  let dropped = Math.max(0, rawTotal - mergedMap.size);
  const metaDocs = [];

  for (const cand of mergedMap.values()) {
    let u;
    try { u = new URL(cand.url); } catch { dropped++; continue; }
    const host = normalizeHost(u);

    if (!matchesSiteConstraints(host, ast.siteConstraints)) { dropped++; continue; }

    if (ast.filetypeConstraint) {
      const ft = ast.filetypeConstraint;
      const pathL = u.pathname.toLowerCase();
      const qL = u.search.toLowerCase();
      const tL = cand.title.toLowerCase();
      const ftMatch =
        pathL.endsWith(`.${ft}`) ||
        pathL.includes(`.${ft}/`) ||
        (ft === 'pdf' && pathL.includes('/pdf/')) ||
        qL.includes(`.${ft}`) ||
        qL.includes(`=${ft}`) ||
        tL.includes(`[${ft}]`);
      if (!ftMatch) { dropped++; continue; }
    }

    if ((ast.beforeDate || ast.afterDate) && cand.published_at) {
      const iso = extractIsoDate(cand.published_at);
      if (iso) {
        if (ast.beforeDate && iso >= ast.beforeDate) { dropped++; continue; }
        if (ast.afterDate && iso <= ast.afterDate) { dropped++; continue; }
      }
    }

    const titleLower = normalizeUnicodeLower(cand.title);
    const titleToks = tokenizeNormalized(cand.title);
    if (ast.intitleConstraints.length && titleLower) {
      if (ast.intitleConstraints.some((it) => !containsTermOrPhrase(titleLower, titleToks, it))) { dropped++; continue; }
    }
    const slugToks = tokenizeNormalized(u.pathname);
    const snippetToks = tokenizeNormalized(cand.snippet);
    const allMetaToks = [...titleToks, ...slugToks, ...snippetToks];
    const metaSet = new Set(allMetaToks);
    const combinedLower = `${titleLower} ${cand.snippet.toLowerCase()} ${u.pathname.toLowerCase()}`;

    if (ast.exclusions.some((ex) => containsTermOrPhrase(combinedLower, allMetaToks, ex))) {
      dropped++;
      continue;
    }

    if (ast.coreTerms.length) {
      const overlap = ast.coreTerms.filter((t) => metaSet.has(t) || combinedLower.includes(t)).length;
      if (overlap === 0) { dropped++; continue; }
    }

    // Problem 2 Fix: Do NOT prematurely drop candidates pre-crawl for missing quoted phrases,
    // mandatory anchors, or Boolean clauses in truncated snippets. Reward metadata matches in S_pre
    // and enforce hard predicates post-extraction against full extracted body in ZFP-RNE + CP-ESC Stage 1.
    const boolMetaHit = ast.booleanExpr ? evalBooleanExpr(ast.booleanExpr, combinedLower, allMetaToks) : false;

    metaDocs.push({ cand, host, titleToks, slugToks, metaSet, combinedLower, boolMetaHit });
  }

  if (!metaDocs.length) return { qualified: [], raw_total: rawTotal, dropped };

  const nDocs = metaDocs.length;
  const avgTitle = Math.max(1, metaDocs.reduce((a, d) => a + d.titleToks.length, 0) / nDocs);
  const avgSlug = Math.max(1, metaDocs.reduce((a, d) => a + d.slugToks.length, 0) / nDocs);
  const dfMap = new Map();
  for (const term of ast.coreTerms) {
    dfMap.set(term, metaDocs.filter((d) => d.metaSet.has(term)).length);
  }

  const scored = metaDocs.map((d) => {
    let bm25Title = 0;
    let bm25Slug = 0;
    for (const term of ast.coreTerms) {
      const df = dfMap.get(term) || 0;
      const idf = Math.log((nDocs - df + 0.5) / (df + 0.5) + 1);
      const tfT = d.titleToks.filter((x) => x === term).length;
      if (tfT > 0) bm25Title += idf * (tfT * 2.2) / (tfT + 1.2 * (0.4 + 0.6 * (d.titleToks.length / avgTitle)));
      const tfS = d.slugToks.filter((x) => x === term).length;
      if (tfS > 0) bm25Slug += idf * (tfS * 2.2) / (tfS + 1.2 * (0.5 + 0.5 * (d.slugToks.length / avgSlug)));
    }
    const anchors = [...ast.quotedPhrases, ...ast.mandatoryAnchors];
    const anchorHits = anchors.filter((a) => d.combinedLower.includes(normalizeUnicodeLower(a))).length;
    const boolBonus = d.boolMetaHit ? 6.0 : 0.0;
    const consensus = Math.log1p(d.cand.providers.length);
    const authBonus = domainAuthority(d.host) * 8.0;
    const spamPen = d.cand.title.length < 8 || d.cand.url.length > 260 ? 6.0 : 0.0;
    const sPre = 18 * bm25Title + 10 * bm25Slug + 14 * (anchorHits / (1 + anchorHits)) + 9 * consensus + authBonus + boolBonus - spamPen;
    d.cand.pre_crawl_score = Math.round(sPre * 100) / 100;
    return { cand: d.cand, host: d.host };
  });

  scored.sort((a, b) => b.cand.pre_crawl_score - a.cand.pre_crawl_score);

  const explicitWiki = ast.siteConstraints.some((s) => s.includes('wikipedia.org'));
  const domainCounts = new Map();
  const qualified = [];
  for (const { cand, host } of scored) {
    if (qualified.length >= maxUrls) { dropped++; continue; }
    const cap = ast.siteConstraints.length ? maxUrls : (!explicitWiki && host.endsWith('wikipedia.org') ? 2 : 4);
    const cnt = domainCounts.get(host) || 0;
    if (cnt >= cap) { dropped++; continue; }
    domainCounts.set(host, cnt + 1);
    qualified.push(cand);
  }

  return { qualified, raw_total: rawTotal, dropped };
}

// --- Post-Extraction Ranking Engine (BM25F + Proximity + Phrase Order + SimHash + Greedy MMR) ---
function fnv1a64(str) {
  let h = 0xcbf29ce484222325n;
  const buf = Buffer.from(str, 'utf8');
  for (const b of buf) {
    h ^= BigInt(b);
    h = (h * 0x100000001b3n) & 0xffffffffffffffffn;
  }
  return h;
}

function computeSimhash4Gram(text) {
  const norm = String(text || '').toLowerCase().replace(/[^\p{L}\p{N}\s]/gu, '');
  if (norm.length < 4) return fnv1a64(norm);
  const weights = new Int32Array(64);
  const limit = Math.min(norm.length - 3, 2500);
  for (let i = 0; i < limit; i++) {
    const h = fnv1a64(norm.slice(i, i + 4));
    for (let bit = 0; bit < 64; bit++) {
      if ((h >> BigInt(bit)) & 1n) weights[bit]++;
      else weights[bit]--;
    }
  }
  let fp = 0n;
  for (let bit = 0; bit < 64; bit++) {
    if (weights[bit] > 0) fp |= 1n << BigInt(bit);
  }
  return fp;
}

function hammingDistance64(a, b) {
  let x = a ^ b;
  let c = 0;
  while (x > 0n) {
    x &= x - 1n;
    c++;
  }
  return c;
}

function minSpanProximityScore(docTokens, queryTerms) {
  if (!queryTerms.length || !docTokens.length) return 0;
  const uniqueQ = [...new Set(queryTerms)];
  const target = Math.max(1, Math.ceil(uniqueQ.length * 0.7));
  const qSet = new Set(uniqueQ);
  const counts = new Map();
  let matched = 0;
  let left = 0;
  let minWin = Infinity;

  for (let right = 0; right < docTokens.length; right++) {
    const tok = docTokens[right];
    if (qSet.has(tok)) {
      const c = counts.get(tok) || 0;
      if (c === 0) matched++;
      counts.set(tok, c + 1);
    }
    while (matched >= target && left <= right) {
      minWin = Math.min(minWin, right - left + 1);
      const ltok = docTokens[left];
      if (counts.has(ltok)) {
        const c = counts.get(ltok) - 1;
        counts.set(ltok, c);
        if (c === 0) matched--;
      }
      left++;
    }
  }
  if (!Number.isFinite(minWin)) return 0;
  return Math.exp(-Math.max(0, minWin - target) / 40.0);
}

function computePhraseOrderScore(titleToks, bodyToks, queryTerms) {
  if (queryTerms.length < 2) return 0;
  const lead = bodyToks.slice(0, 600);
  const hasSeq = (arr, seq) => {
    for (let i = 0; i <= arr.length - seq.length; i++) {
      let ok = true;
      for (let j = 0; j < seq.length; j++) {
        if (arr[i + j] !== seq[j]) { ok = false; break; }
      }
      if (ok) return true;
    }
    return false;
  };
  let biTotal = 0; let biHit = 0;
  for (let i = 0; i < queryTerms.length - 1; i++) {
    biTotal++;
    const w = [queryTerms[i], queryTerms[i + 1]];
    if (hasSeq(titleToks, w) || hasSeq(lead, w)) biHit++;
  }
  let triTotal = 0; let triHit = 0;
  for (let i = 0; i < queryTerms.length - 2; i++) {
    triTotal++;
    const w = [queryTerms[i], queryTerms[i + 1], queryTerms[i + 2]];
    if (hasSeq(titleToks, w) || hasSeq(lead, w)) triHit++;
  }
  const bi = biHit / Math.max(1, biTotal);
  const tri = triTotal > 0 ? triHit / triTotal : bi;
  return Math.min(1, Math.max(0, 0.6 * bi + 0.4 * tri));
}

function structuralIntegrityScore(page) {
  const text = page.text || '';
  const words = page.word_count || 0;
  if (words === 0) return 0;
  const lower = text.toLowerCase();
  let score = 1.0;
  if (/(page not found|404 not found|error 404|cannot be found)/.test(lower) && words < 200) score -= 0.65;
  if (/(checking your browser|verify you are human|enable javascript and cookies|just a moment\.\.\.)/.test(lower)) score -= 0.70;
  const sentences = text.split(/[.!?\n]+/).map((s) => s.trim()).filter((s) => s.length >= 20);
  if (sentences.length >= 5) {
    const uniq = new Set(sentences).size;
    if (uniq / sentences.length < 0.40) score -= 0.45;
  }
  if (words < 25) score -= 0.40;
  return Math.min(1, Math.max(0, score));
}

function checkPostExtractionOperators(ast, cand, titleToks, bodyToks) {
  const effectiveUrl = cand.page.final_url || cand.url;
  let parsedFinal = null;
  try { parsedFinal = new URL(effectiveUrl); } catch {}
  const finalHost = parsedFinal ? normalizeHost(parsedFinal) : '';

  if (!matchesSiteConstraints(finalHost, ast.siteConstraints)) {
    return 'OPERATOR_SITE_MISMATCH';
  }

  if (ast.filetypeConstraint) {
    const method = String(cand.page.method || '').toLowerCase();
    if (method !== 'discovery_metadata_only') {
      const ft = ast.filetypeConstraint;
      const ctEssence = String(cand.page.content_type || '').toLowerCase().split(';')[0].trim();
      const isHtml = ctEssence === 'text/html' || ctEssence === 'application/xhtml+xml';
      const pathL = parsedFinal ? parsedFinal.pathname.toLowerCase() : '';
      let mimeOk = false;
      if (ft === 'pdf') {
        mimeOk = ctEssence === 'application/pdf' || method.includes('pdf') || (pathL.endsWith('.pdf') && !isHtml);
      } else if (ft === 'csv') {
        mimeOk = ctEssence === 'text/csv' || (pathL.endsWith('.csv') && !isHtml);
      } else if (ft === 'json') {
        mimeOk = ctEssence === 'application/json' || (pathL.endsWith('.json') && !isHtml);
      } else if (ft === 'xml') {
        mimeOk = (ctEssence === 'application/xml' || ctEssence === 'text/xml') || (pathL.endsWith('.xml') && !isHtml);
      } else {
        const subtype = ctEssence.split('/')[1] || '';
        mimeOk = subtype === ft || (pathL.endsWith(`.${ft}`) && !isHtml);
      }
      if (!mimeOk) return 'OPERATOR_FILETYPE_MIME_MISMATCH';
    }
  }

  const titleStr = cand.page.title || cand.title || '';
  const titleLower = normalizeUnicodeLower(titleStr);
  const bodyStr = cand.page.text || '';
  const fullLower = `${titleLower} ${normalizeUnicodeLower(bodyStr)}`;
  const allToks = [...titleToks, ...bodyToks];

  if (ast.intitleConstraints.length) {
    if (ast.intitleConstraints.some((it) => !containsTermOrPhrase(titleLower, titleToks, it))) {
      return 'OPERATOR_INTITLE_MISMATCH';
    }
  }

  if (ast.quotedPhrases.length) {
    if (ast.quotedPhrases.some((p) => !fullLower.includes(normalizeUnicodeLower(p)))) {
      return 'OPERATOR_QUOTED_PHRASE_MISSING';
    }
  }

  if (ast.mandatoryAnchors.length) {
    if (ast.mandatoryAnchors.some((a) => !fullLower.includes(normalizeUnicodeLower(a)))) {
      return 'OPERATOR_MANDATORY_ANCHOR_MISSING';
    }
  }

  if (ast.exclusions.length) {
    if (ast.exclusions.some((ex) => containsTermOrPhrase(fullLower, allToks, ex))) {
      return 'OPERATOR_EXCLUSION_VIOLATION';
    }
  }

  if (ast.booleanExpr) {
    if (!evalBooleanExpr(ast.booleanExpr, fullLower, allToks)) {
      return 'OPERATOR_BOOLEAN_MISMATCH';
    }
  }

  if (ast.explicitLanguage) {
    const pageLang = String(cand.page.language || '').trim().split(/[-_]/)[0].toLowerCase();
    if (!pageLang) return 'OPERATOR_LANGUAGE_MISSING';
    if (pageLang !== ast.explicitLanguage) return 'OPERATOR_LANGUAGE_MISMATCH';
  }

  if (ast.beforeDate || ast.afterDate) {
    const rawDate = cand.page.published_at || cand.published_at;
    const iso = rawDate ? extractIsoDate(rawDate) : null;
    if (!iso) return 'OPERATOR_DATE_MISSING';
    if (ast.beforeDate && iso >= ast.beforeDate) return 'OPERATOR_BEFORE_DATE_VIOLATION';
    if (ast.afterDate && iso <= ast.afterDate) return 'OPERATOR_AFTER_DATE_VIOLATION';
  }

  return null;
}

function round2(v) {
  return Math.round(v * 100) / 100;
}

function rankAndFilterZfpRne(ast, candidates, maxResults, debug = false) {
  const debugTraces = [];
  let rejectedNoise = 0;
  const preDocs = [];

  for (const cand of candidates) {
    const titleStr = cand.page.title || cand.title || '';
    const headingsStr = (cand.page.headings || []).join(' ');
    const bodyStr = cand.page.text || '';
    let urlPath = '';
    try { urlPath = new URL(cand.page.final_url || cand.url).pathname; } catch {}

    const titleToks = tokenizeNormalized(titleStr);
    const headingToks = tokenizeNormalized(headingsStr);
    const bodyToks = tokenizeNormalized(bodyStr);

    const opErr = checkPostExtractionOperators(ast, cand, titleToks, bodyToks);
    if (opErr) {
      rejectedNoise++;
      if (debug) {
        debugTraces.push({
          url: cand.url,
          decision: 'rejected',
          reason: opErr,
          s_pre: round2(cand.pre_crawl_score || 0),
          final_score: 0,
        });
      }
      continue;
    }

    const leadToks = bodyToks.slice(0, 250);
    const urlToks = tokenizeNormalized(urlPath);
    const lead500Set = new Set([...titleToks, ...headingToks, ...bodyToks.slice(0, 500)]);
    const simhash = computeSimhash4Gram(bodyStr);
    preDocs.push({ cand, titleToks, headingToks, leadToks, urlToks, bodyToks, lead500Set, simhash });
  }

  if (!preDocs.length) {
    return {
      ranked: [],
      rejected_noise: rejectedNoise,
      collapsed_duplicates: 0,
      debug_trace: debug ? { traces: debugTraces } : undefined,
    };
  }

  const nDocs = preDocs.length;
  const avgT = Math.max(1, preDocs.reduce((a, d) => a + d.titleToks.length, 0) / nDocs);
  const avgH = Math.max(1, preDocs.reduce((a, d) => a + d.headingToks.length, 0) / nDocs);
  const avgL = Math.max(1, preDocs.reduce((a, d) => a + d.leadToks.length, 0) / nDocs);
  const avgU = Math.max(1, preDocs.reduce((a, d) => a + d.urlToks.length, 0) / nDocs);
  const avgB = Math.max(1, preDocs.reduce((a, d) => a + d.bodyToks.length, 0) / nDocs);

  const queryTerms = ast.coreTerms;
  const dfMap = new Map();
  for (const term of queryTerms) {
    dfMap.set(term, preDocs.filter((d) => d.lead500Set.has(term) || d.bodyToks.includes(term)).length);
  }

  const countTf = (toks) => {
    const m = new Map();
    for (const t of toks) m.set(t, (m.get(t) || 0) + 1);
    return m;
  };

  const normTf = (tf, w, len, avg, b) => (tf === 0 ? 0 : (w * tf) / ((1 - b) + b * (len / avg)));

  const survivors = [];
  for (const pre of preDocs) {
    const tfT = countTf(pre.titleToks);
    const tfH = countTf(pre.headingToks);
    const tfL = countTf(pre.leadToks);
    const tfU = countTf(pre.urlToks);
    const tfB = countTf(pre.bodyToks);

    let bm25f = 0; let fT = 0; let fH = 0; let fL = 0; let fU = 0; let fB = 0;
    for (const term of queryTerms) {
      const df = dfMap.get(term) || 0;
      const idf = Math.log((nDocs - df + 0.5) / (df + 0.5) + 1);
      const nt = normTf(tfT.get(term) || 0, 4.5, pre.titleToks.length, avgT, 0.5);
      const nh = normTf(tfH.get(term) || 0, 3.0, pre.headingToks.length, avgH, 0.5);
      const nl = normTf(tfL.get(term) || 0, 2.5, pre.leadToks.length, avgL, 0.4);
      const nu = normTf(tfU.get(term) || 0, 2.0, pre.urlToks.length, avgU, 0.3);
      const nb = normTf(tfB.get(term) || 0, 1.0, pre.bodyToks.length, avgB, 0.65);
      fT += nt; fH += nh; fL += nl; fU += nu; fB += nb;
      const pseudo = nt + nh + nl + nu + nb;
      if (pseudo > 0) bm25f += idf * (pseudo / (1.2 + pseudo));
    }

    const minSpan = minSpanProximityScore(pre.bodyToks, queryTerms);
    const phraseOrder = computePhraseOrderScore(pre.titleToks, pre.bodyToks, queryTerms);
    const lScore = Math.min(1, Math.max(0, Math.min(1, bm25f / (Math.max(1, queryTerms.length) * 1.4)) * 0.58 + minSpan * 0.27 + phraseOrder * 0.15));
    const qStruct = structuralIntegrityScore(pre.cand.page);
    const entityHits = queryTerms.filter((t) => pre.lead500Set.has(t)).length;

    let domain = '';
    try { domain = normalizeHost(new URL(pre.cand.page.final_url || pre.cand.url)); } catch {}

    const dualFail = lScore < 0.18 && qStruct < 0.55;
    const topicMismatch = queryTerms.length > 0 && entityHits === 0;

    if (dualFail || topicMismatch) {
      rejectedNoise++;
      if (debug) {
        debugTraces.push({
          url: pre.cand.url,
          decision: 'rejected',
          reason: topicMismatch ? 'NEYMAN_PEARSON_TOPIC_MISMATCH_ZERO_LEAD_HITS' : 'NEYMAN_PEARSON_DUAL_THRESHOLD_FAIL',
          s_pre: round2(pre.cand.pre_crawl_score || 0),
          bm25f_fields: { title: round2(fT), h1_h3: round2(fH), lead500: round2(fL), body: round2(fB), url: round2(fU) },
          w_min: round2(minSpan),
          phrase_order: round2(phraseOrder),
          final_score: 0,
        });
      }
      continue;
    }

    let authority = domainAuthority(domain) * 0.6;
    if ((pre.cand.url || '').startsWith('https://')) authority += 0.1;
    if (pre.cand.page.canonical_url) authority += 0.08;
    authority += Math.min(0.12, Math.max(0, (pre.cand.providers.length - 1) * 0.06));
    authority = Math.min(1, authority);

    let freshness = 0.45;
    const isoDate = extractIsoDate(pre.cand.page.published_at || pre.cand.published_at);
    if (isoDate) {
      const yr = Number(isoDate.slice(0, 4));
      const curYr = new Date().getUTCFullYear();
      freshness = Math.max(0.2, Math.min(1, 1 / (1 + 0.25 * Math.max(0, curYr - yr))));
    }

    const combined =
      lScore * 56.0 +
      qStruct * 16.0 +
      authority * 12.0 +
      freshness * 6.0 +
      Math.min(100, pre.cand.pre_crawl_score || 0) * 0.1;

    survivors.push({
      pre,
      bm25f,
      fields: { title: round2(fT), h1_h3: round2(fH), lead500: round2(fL), body: round2(fB), url: round2(fU) },
      minSpan,
      phraseOrder,
      lScore,
      qStruct,
      authority,
      freshness,
      combined,
      domain,
    });
  }

  survivors.sort((a, b) => b.combined - a.combined);

  // 64-bit 4-gram SimHash Near-Duplicate Collapse (Hamming <= 3)
  const deduped = [];
  let collapsedDuplicates = 0;
  for (const doc of survivors) {
    const leader = deduped.find((k) => hammingDistance64(k.pre.simhash, doc.pre.simhash) <= 3);
    if (leader) {
      collapsedDuplicates++;
      if (debug) {
        debugTraces.push({
          url: doc.pre.cand.url,
          decision: 'collapsed_duplicate',
          reason: 'SIMHASH_HAMMING_LE_3',
          final_score: round2(doc.combined),
          simhash_cluster_leader: leader.pre.cand.url,
        });
      }
    } else {
      deduped.push(doc);
    }
  }

  // Greedy MMR Domain-Diversity Reranking (lambda = 0.78, Wikipedia cap <= 2, domain cap <= 3)
  const LAMBDA = 0.78;
  const explicitWiki = ast.siteConstraints.some((s) => s.includes('wikipedia.org'));
  const maxScore = Math.max(1e-6, deduped[0]?.combined || 1);
  const remaining = deduped.map((d) => d);
  const domainCounts = new Map();
  const selected = [];

  while (selected.length < maxResults) {
    let bestIdx = -1;
    let bestMmr = -Infinity;
    for (let i = 0; i < remaining.length; i++) {
      const doc = remaining[i];
      if (!doc) continue;
      const seen = domainCounts.get(doc.domain) || 0;
      if (doc.domain.endsWith('wikipedia.org') && !explicitWiki && seen >= 2) continue;
      if (!ast.siteConstraints.length && seen >= 3) continue;
      const rel = doc.combined / maxScore;
      const sim = seen === 0 ? 0 : Math.min(1, seen / (seen + 1));
      const mmr = LAMBDA * rel - (1 - LAMBDA) * sim;
      if (mmr > bestMmr) { bestMmr = mmr; bestIdx = i; }
    }
    if (bestIdx === -1) break;
    const doc = remaining[bestIdx];
    remaining[bestIdx] = null;
    domainCounts.set(doc.domain, (domainCounts.get(doc.domain) || 0) + 1);

    const rank = selected.length + 1;
    if (debug) {
      debugTraces.push({
        url: doc.pre.cand.url,
        decision: `ranked_${rank}`,
        reason: 'PASSED_ZFP_RNE_AND_MMR',
        s_pre: round2(doc.pre.cand.pre_crawl_score || 0),
        bm25f_fields: doc.fields,
        w_min: round2(doc.minSpan),
        phrase_order: round2(doc.phraseOrder),
        authority: round2(doc.authority),
        freshness: round2(doc.freshness),
        final_score: round2(doc.combined),
      });
    }

    const p = doc.pre.cand.page;
    selected.push({
      rank,
      url: doc.pre.cand.url,
      final_url: p.final_url || doc.pre.cand.url,
      domain: doc.domain,
      title: p.title || doc.pre.cand.title || doc.domain,
      snippet: doc.pre.cand.snippet || p.description || '',
      providers: doc.pre.cand.providers,
      pre_crawl_score: round2(doc.pre.cand.pre_crawl_score || 0),
      bm25f_score: round2(doc.bm25f),
      min_span_score: round2(doc.minSpan),
      lexical_proximity: round2(doc.lScore),
      structural_integrity: round2(doc.qStruct),
      phrase_order_score: round2(doc.phraseOrder),
      authority_score: round2(doc.authority),
      freshness_score: round2(doc.freshness),
      final_score: round2(doc.combined),
      simhash: doc.pre.simhash.toString(16).padStart(16, '0'),
      published_at: p.published_at || doc.pre.cand.published_at || null,
      language: p.language || null,
      content_type: p.content_type || null,
      method: p.method,
      word_count: p.word_count,
      quality: p.quality,
      text: p.text,
      compressed_text: p.compressed_text || null,
      compression: p.compression || null,
      citation_spans: p.citation_spans || [],
      warnings: p.warnings || [],
    });
  }

  return {
    ranked: selected,
    rejected_noise: rejectedNoise,
    collapsed_duplicates: collapsedDuplicates,
    debug_trace: debug ? { traces: debugTraces } : undefined,
  };
}


// =============================================================================
// Algorithm 6: Canonical Provenance & Exact-Source Consensus Engine (CP-ESC)
// Strictly additive post-retrieval layer preserving ZFP-RNE (Algorithms 1-5).
// =============================================================================
const CPESC_RM3_MU = 1000.0;
const CPESC_RM3_LAMBDA = 0.65;
const CPESC_RM3_DRIFT_TAU = 0.45;
const CPESC_PPR_DAMPING = 0.85;
const CPESC_PPR_MAX_ITERS = 30;
const CPESC_MC_ALPHA = 0.15;
const CPESC_MC_MAX_ITERS = 40;

const CPESC_AGGREGATORS = [
  'news.ycombinator.com', 'reddit.com', 'medium.com', 'dev.to',
  'stackoverflow.com', 'stackexchange.com', 'quora.com',
  'towardsdatascience.com', 'geeksforgeeks.org', 'wikipedia.org',
];

function providerFamily(provider) {
  const p = String(provider || '').toLowerCase();
  if (p === 'bing' || p === 'bing-rss' || p === 'bing-html') return 'bing_family';
  if (p === 'brave' || p === 'brave-html') return 'brave_family';
  if (p === 'ddg' || p === 'ddg-html' || p === 'duckduckgo') return 'ddg_family';
  if (p === 'google-news' || p === 'google') return 'google_family';
  if (p === 'github' || p === 'github-repos') return 'github_family';
  if (['arxiv', 'crossref', 'openalex', 'semanticscholar', 'pubmed'].includes(p)) return 'academic_family';
  if (p === 'wikipedia' || p === 'wiki') return 'wiki_family';
  if (['hn-algolia', 'hackernews', 'stackexchange'].includes(p)) return 'community_family';
  if (['mdn', 'pypi', 'crates', 'crates-io', 'npm', 'rfc-editor', 'w3c', 'ietf'].includes(p)) return 'registry_docs_family';
  if (p === 'commoncrawl' || p === 'common-crawl') return 'archive_family';
  return p || 'unknown_family';
}

function resolveCanonicalId(src) {
  const urlL = String(src.final_url || src.url || '').toLowerCase();
  const titleL = String(src.title || '').toLowerCase();
  const lead = String(src.text || src.snippet || '').slice(0, 1200).toLowerCase();

  const rfcM = urlL.match(/\brfc[\s\-_#]*(\d{3,5})\b/) || titleL.match(/\brfc[\s\-_#]*(\d{3,5})\b/);
  if (rfcM) return `rfc:${rfcM[1]}`;

  const arxivM =
    urlL.match(/(?:arxiv[:/]|\/abs\/|\/pdf\/)(\d{4}\.\d{4,5})(?:v\d+)?/) ||
    titleL.match(/(?:arxiv[:/]|\/abs\/|\/pdf\/)(\d{4}\.\d{4,5})(?:v\d+)?/) ||
    lead.match(/(?:arxiv[:/]|\/abs\/|\/pdf\/)(\d{4}\.\d{4,5})(?:v\d+)?/);
  if (arxivM) return `arxiv:${arxivM[1]}`;

  const doiM =
    urlL.match(/\b(10\.\d{4,9}\/[^\s"'<>\]\)]+)/) ||
    lead.match(/\b(10\.\d{4,9}\/[^\s"'<>\]\)]+)/);
  if (doiM) return `doi:${doiM[1].replace(/[.,;)]+$/, '')}`;

  const ghM = urlL.match(/github\.com\/([a-z0-9_.-]+\/[a-z0-9_.-]+)/);
  if (ghM) {
    const clean = ghM[1].replace(/\.git$/, '');
    if (!clean.startsWith('search/') && !clean.startsWith('topics/')) return `github:${clean}`;
  }
  return null;
}

function parseIsoDays(iso) {
  const clean = extractIsoDate(iso);
  if (!clean) return null;
  const parts = clean.split('-').map(Number);
  if (parts.length !== 3 || parts.some(Number.isNaN)) return null;
  return parts[0] * 365 + parts[1] * 30 + parts[2];
}

function verifySourceDfa(ast, src) {
  const method = String(src.method || '').toLowerCase();
  const extractionVerified = (src.word_count || 0) > 0 && method !== 'failed' && method !== 'discovery_metadata_only';
  const isoDate = extractIsoDate(src.published_at);
  const dateConfidence = isoDate ? (extractionVerified ? 'Verified' : 'Metadata') : 'Missing';

  const titleLower = normalizeUnicodeLower(src.title || '');
  const bodyText = src.text || src.snippet || '';
  const fullLower = `${titleLower} ${normalizeUnicodeLower(bodyText)}`;
  const titleToks = tokenizeNormalized(src.title || '');
  const bodyToks = tokenizeNormalized(bodyText);
  const allToks = [...titleToks, ...bodyToks];

  const anchors = [...(ast.quotedPhrases || []), ...(ast.mandatoryAnchors || [])];
  if (!anchors.length) anchors.push(...(ast.coreTerms || []));
  const anchorCoverage = anchors.length
    ? Math.round((anchors.filter((a) => containsTermOrPhrase(fullLower, allToks, a)).length / anchors.length) * 1000) / 1000
    : 1.0;

  let finalHost = src.domain || '';
  try { finalHost = normalizeHost(new URL(src.final_url || src.url)); } catch {}
  if (!matchesSiteConstraints(finalHost, ast.siteConstraints)) {
    return { status: 'Reject', reason: 'SITE_MISMATCH', anchorCoverage, extractionVerified: true, dateConfidence };
  }
  if (ast.intitleConstraints.length && ast.intitleConstraints.some((it) => !containsTermOrPhrase(titleLower, titleToks, it))) {
    return { status: 'Reject', reason: 'INTITLE_MISMATCH', anchorCoverage, extractionVerified: true, dateConfidence };
  }
  if (ast.quotedPhrases.some((p) => !fullLower.includes(normalizeUnicodeLower(p)))) {
    return { status: 'Reject', reason: 'QUOTED_PHRASE_MISSING', anchorCoverage, extractionVerified: true, dateConfidence };
  }
  if (ast.mandatoryAnchors.some((a) => !fullLower.includes(normalizeUnicodeLower(a)))) {
    return { status: 'Reject', reason: 'MANDATORY_ANCHOR_MISSING', anchorCoverage, extractionVerified: true, dateConfidence };
  }
  if (ast.exclusions.some((ex) => containsTermOrPhrase(fullLower, allToks, ex))) {
    return { status: 'Reject', reason: 'EXCLUSION_VIOLATION', anchorCoverage, extractionVerified: true, dateConfidence };
  }
  if (ast.booleanExpr && !evalBooleanExpr(ast.booleanExpr, fullLower, allToks)) {
    return { status: 'Reject', reason: 'BOOLEAN_MISMATCH', anchorCoverage, extractionVerified: true, dateConfidence };
  }
  if (ast.explicitLanguage) {
    const pageLang = String(src.language || '').trim().split(/[-_]/)[0].toLowerCase();
    if (!pageLang) return { status: 'Unknown', reason: 'LANGUAGE_UNKNOWN', anchorCoverage, extractionVerified: true, dateConfidence };
    if (pageLang !== ast.explicitLanguage) return { status: 'Reject', reason: 'LANGUAGE_MISMATCH', anchorCoverage, extractionVerified: true, dateConfidence };
  }
  if (ast.beforeDate || ast.afterDate) {
    if (!isoDate) return { status: 'Unknown', reason: 'DATE_UNKNOWN', anchorCoverage, extractionVerified: true, dateConfidence };
    if (ast.beforeDate && isoDate >= ast.beforeDate) return { status: 'Reject', reason: 'BEFORE_DATE_VIOLATION', anchorCoverage, extractionVerified: true, dateConfidence };
    if (ast.afterDate && isoDate <= ast.afterDate) return { status: 'Reject', reason: 'AFTER_DATE_VIOLATION', anchorCoverage, extractionVerified: true, dateConfidence };
  }

  if (!extractionVerified) {
    return { status: 'Unverified', reason: 'EXTRACTION_UNVERIFIED', anchorCoverage, extractionVerified: false, dateConfidence };
  }
  return { status: 'Pass', reason: null, anchorCoverage, extractionVerified: true, dateConfidence };
}

function computeRm3Expansion(ast, sources) {
  const verified = sources.filter((s) => verifySourceDfa(ast, s).status === 'Pass').slice(0, 5);
  if (verified.length < 3 || !ast.coreTerms.length) {
    return { triggered: false, drift_ok: true, drift_js: null, expansion_terms: [], pass2_query: null };
  }

  const origSet = new Set(ast.coreTerms);
  const quotedToks = new Set((ast.quotedPhrases || []).flatMap((p) => tokenizeNormalized(p)));
  const docToks = [];
  const collTf = new Map();
  let totalCollLen = 0;

  for (const doc of verified) {
    const toks = tokenizeNormalized(`${doc.title || ''} ${doc.text || doc.snippet || ''}`);
    totalCollLen += toks.length;
    for (const t of toks) collTf.set(t, (collTf.get(t) || 0) + 1);
    docToks.push(toks);
  }
  if (totalCollLen === 0) {
    return { triggered: false, drift_ok: true, drift_js: null, expansion_terms: [], pass2_query: null };
  }

  const logLiks = docToks.map((toks) => {
    const dLen = toks.length;
    const tfMap = new Map();
    for (const t of toks) tfMap.set(t, (tfMap.get(t) || 0) + 1);
    let ll = 0;
    for (const qt of ast.coreTerms) {
      const tf = tfMap.get(qt) || 0;
      const pC = ((collTf.get(qt) || 0) + 0.5) / (totalCollLen + 1.0);
      const pD = (tf + CPESC_RM3_MU * pC) / (dLen + CPESC_RM3_MU);
      ll += Math.log(Math.max(1e-12, pD));
    }
    return ll;
  });

  const maxLl = Math.max(...logLiks);
  const expW = logLiks.map((ll) => Math.exp(ll - maxLl));
  const sumW = expW.reduce((a, b) => a + b, 0) || 1e-12;
  const docWeights = expW.map((w) => w / sumW);

  const rm1 = new Map();
  const techRe = /^(?:rfc\d+|cve-\d{4}-\d+|v?\d+\.\d+(?:\.\d+)?|[a-z0-9]+[-_][a-z0-9]+)$/i;
  docToks.forEach((toks, idx) => {
    const dLen = Math.max(1, toks.length);
    const tfMap = new Map();
    for (const t of toks) {
      if (t.length < 3 || STOPWORDS.has(t)) continue;
      if (/^\d+$/.test(t) && t.length !== 4) continue;
      tfMap.set(t, (tfMap.get(t) || 0) + 1);
    }
    for (const [term, tf] of tfMap.entries()) {
      const boost = techRe.test(term) ? 1.35 : 1.0;
      rm1.set(term, (rm1.get(term) || 0) + docWeights[idx] * (tf / dLen) * boost);
    }
  });

  const rm1Sum = [...rm1.values()].reduce((a, b) => a + b, 0) || 1e-12;
  for (const [k, v] of rm1.entries()) rm1.set(k, v / rm1Sum);

  const pOrig = new Map();
  const ow = 1.0 / ast.coreTerms.length;
  for (const qt of ast.coreTerms) pOrig.set(qt, (pOrig.get(qt) || 0) + ow);

  const rm1Sorted = [...rm1.entries()].sort((a, b) => (b[1] - a[1]) || a[0].localeCompare(b[0]));
  const topRm1 = new Map(rm1Sorted.slice(0, 12));
  const topRm1Sum = [...topRm1.values()].reduce((a, b) => a + b, 0) || 1e-12;

  const vocab = new Set([...pOrig.keys(), ...topRm1.keys()]);
  let js = 0;
  for (const w of vocab) {
    const po = pOrig.get(w) || 0;
    const pr = (topRm1.get(w) || 0) / topRm1Sum;
    const p = pr;
    const q = po;
    const m = 0.5 * (p + q);
    if (p > 1e-12 && m > 1e-12) js += 0.5 * p * Math.log(p / m);
    if (q > 1e-12 && m > 1e-12) js += 0.5 * q * Math.log(q / m);
  }
  const jsNorm = Math.round(Math.min(1, Math.max(0, js / Math.LN2)) * 10000) / 10000;

  if (jsNorm > CPESC_RM3_DRIFT_TAU) {
    return { triggered: false, drift_ok: false, drift_js: jsNorm, expansion_terms: [], pass2_query: null };
  }

  const expansionTerms = rm1Sorted
    .filter(([t]) => !origSet.has(t) && !quotedToks.has(t))
    .slice(0, 3)
    .map(([t]) => t);

  if (!expansionTerms.length) {
    return { triggered: false, drift_ok: true, drift_js: jsNorm, expansion_terms: [], pass2_query: null };
  }
  return {
    triggered: true,
    drift_ok: true,
    drift_js: jsNorm,
    expansion_terms: expansionTerms,
    pass2_query: `${ast.cleanedQuery} ${expansionTerms.join(' ')}`,
  };
}

function isKnownAggregatorDomain(domain) {
  const d = String(domain || '').toLowerCase();
  return CPESC_AGGREGATORS.some((a) => d === a || d.endsWith(`.${a}`));
}

function isKnownOfficialMirrorDomain(domain, cid) {
  const d = String(domain || '').toLowerCase();
  if (d === 'datatracker.ietf.org' || d === 'doi.org' || d === 'dx.doi.org' || d.startsWith('mirror.')) return true;
  if (cid && cid.startsWith('rfc:') && d.includes('ietf.org') && d !== 'rfc-editor.org') return true;
  return false;
}

function isCanonicalAuthorityDomain(domain, cid) {
  const d = String(domain || '').toLowerCase();
  if (cid) {
    if (cid.startsWith('rfc:') && (d === 'rfc-editor.org' || d.endsWith('.rfc-editor.org'))) return true;
    if (cid.startsWith('arxiv:') && (d === 'arxiv.org' || d.endsWith('.arxiv.org'))) return true;
    if (cid.startsWith('github:') && d === 'github.com') return true;
  }
  return d.startsWith('docs.') || d.endsWith('.gov') || d.endsWith('.edu') || d === 'developer.mozilla.org' || d === 'doc.rust-lang.org' || d === 'w3.org';
}

function computeReplayHash(query, fallbackTier, items) {
  const h = crypto.createHash('sha256');
  h.update(String(query || ''));
  h.update(`|tier:${fallbackTier}`);
  for (const it of items) {
    h.update(`|${it.rank}:${it.role}:${it.url}`);
  }
  return h.digest('hex').slice(0, 16);
}

function runCpesc(ast, zfpRanked, rm3Plan = null, pass2Used = false, debug = false) {
  const tTotal = Date.now();
  const timings = {
    stage1_dfa_ms: 0,
    stage2_rm3_ms: 0,
    stage3_provenance_ms: 0,
    stage4_consensus_ms: 0,
    stage5_certificate_ms: 0,
    total_cpesc_ms: 0,
  };

  if (!zfpRanked || !zfpRanked.length) {
    return {
      results: [],
      summary: {
        enabled: true,
        fallback_tier: 3,
        verification_status: 'verification_unavailable',
        pass2_triggered: pass2Used,
        pass2_drift_js: rm3Plan ? rm3Plan.drift_js : null,
        pass2_expansion_terms: rm3Plan ? rm3Plan.expansion_terms : [],
        canonical_clusters: 0,
        provider_families_count: 0,
        stage_timings_ms: timings,
        replay_hash: computeReplayHash(ast.rawQuery, 3, []),
        audit_trace: [],
      },
    };
  }

  // Stage 1: DFA-Strict
  const t1 = Date.now();
  const stage1 = [];
  let anyUnknownOrUnverified = false;
  for (const src of zfpRanked) {
    const v = verifySourceDfa(ast, src);
    if (v.status === 'Reject') continue;
    if (v.status !== 'Pass') anyUnknownOrUnverified = true;
    stage1.push({ src, ...v });
  }
  timings.stage1_dfa_ms = Date.now() - t1;

  if (!stage1.length) {
    timings.total_cpesc_ms = Date.now() - tTotal;
    return {
      results: [],
      summary: {
        enabled: true,
        fallback_tier: 3,
        verification_status: 'verification_unavailable',
        pass2_triggered: pass2Used,
        pass2_drift_js: rm3Plan ? rm3Plan.drift_js : null,
        pass2_expansion_terms: rm3Plan ? rm3Plan.expansion_terms : [],
        canonical_clusters: 0,
        provider_families_count: 0,
        stage_timings_ms: timings,
        replay_hash: computeReplayHash(ast.rawQuery, 3, []),
        audit_trace: [],
      },
    };
  }

  const t2 = Date.now();
  const effectiveRm3 = rm3Plan || computeRm3Expansion(ast, stage1.map((i) => i.src));
  timings.stage2_rm3_ms = Date.now() - t2;

  const n = stage1.length;

  // Stage 3: OrigSource-Flow + Canonical Identity Resolver + Evidence-Based Classification
  const t3 = Date.now();
  const canonicalIds = stage1.map((it) => resolveCanonicalId(it.src));
  const parsedDates = stage1.map((it) => parseIsoDays(it.src.published_at));
  const simhashes = stage1.map((it) => {
    try { return BigInt('0x' + (it.src.simhash || '0')); } catch { return 0n; }
  });

  const clusterId = Array.from({ length: n }, (_, i) => i);
  for (let i = 0; i < n; i++) {
    for (let j = i + 1; j < n; j++) {
      const sameCid = canonicalIds[i] && canonicalIds[i] === canonicalIds[j];
      const nearSim = simhashes[i] !== 0n && simhashes[j] !== 0n && hammingDistance64(simhashes[i], simhashes[j]) <= 6;
      if (sameCid || nearSim) {
        const target = clusterId[i];
        const old = clusterId[j];
        for (let k = 0; k < n; k++) if (clusterId[k] === old) clusterId[k] = target;
      }
    }
  }
  const canonicalClusters = new Set(clusterId).size;

  const clusterSizes = new Map();
  for (const c of clusterId) clusterSizes.set(c, (clusterSizes.get(c) || 0) + 1);
  const clusterMinDate = new Map();
  for (let i = 0; i < n; i++) {
    if (parsedDates[i] !== null) {
      const cur = clusterMinDate.get(clusterId[i]);
      if (cur === undefined || parsedDates[i] < cur) clusterMinDate.set(clusterId[i], parsedDates[i]);
    }
  }

  const edges = Array.from({ length: n }, () => []);
  const inDegree = new Array(n).fill(0);
  let totalEdges = 0;
  for (let u = 0; u < n; u++) {
    const uBody = String(stage1[u].src.text || stage1[u].src.snippet || '').toLowerCase();
    for (let v = 0; v < n; v++) {
      if (u === v) continue;
      const vUrlL = String(stage1[v].src.final_url || stage1[v].src.url || '').toLowerCase();
      const vDomL = String(stage1[v].src.domain || '').toLowerCase();
      let cites = false;
      if (vUrlL.length > 12 && uBody.includes(vUrlL)) cites = true;
      if (!cites && clusterId[u] === clusterId[v]) {
        const vAuth = isCanonicalAuthorityDomain(vDomL, canonicalIds[v]);
        const uAuth = isCanonicalAuthorityDomain(stage1[u].src.domain, canonicalIds[u]);
        if (vAuth && !uAuth) cites = true;
        else if (parsedDates[u] !== null && parsedDates[v] !== null && parsedDates[v] < parsedDates[u]) cites = true;
      }
      if (!cites && isKnownAggregatorDomain(stage1[u].src.domain) && !isKnownAggregatorDomain(vDomL) && vDomL.length > 4 && uBody.includes(vDomL)) {
        cites = true;
      }
      if (cites) {
        edges[u].push(v);
        inDegree[v]++;
        totalEdges++;
      }
    }
  }

  let ppr = new Array(n).fill(1.0 / n);
  if (n > 1 && totalEdges > 0) {
    const prior = new Array(n).fill(1.0);
    for (let i = 0; i < n; i++) {
      if (isCanonicalAuthorityDomain(stage1[i].src.domain, canonicalIds[i])) prior[i] += 1.5;
      const tMin = clusterMinDate.get(clusterId[i]);
      if (parsedDates[i] !== null && tMin !== undefined) {
        prior[i] += Math.exp(-Math.max(0, parsedDates[i] - tMin) / 365.0);
      }
    }
    const pSum = prior.reduce((a, b) => a + b, 0) || 1e-12;
    for (let i = 0; i < n; i++) prior[i] /= pSum;

    for (let iter = 0; iter < CPESC_PPR_MAX_ITERS; iter++) {
      const next = new Array(n).fill(0);
      let dangling = 0;
      for (let u = 0; u < n; u++) {
        if (!edges[u].length) dangling += ppr[u];
        else {
          const share = (CPESC_PPR_DAMPING * ppr[u]) / edges[u].length;
          for (const v of edges[u]) next[v] += share;
        }
      }
      let diff = 0;
      for (let i = 0; i < n; i++) {
        next[i] += (1 - CPESC_PPR_DAMPING) * prior[i] + CPESC_PPR_DAMPING * dangling * prior[i];
        diff += Math.abs(next[i] - ppr[i]);
      }
      ppr = next;
      if (diff < 1e-5) break;
    }
  }

  const maxPpr = Math.max(1e-9, ...ppr);
  const roles = [];
  const originConfidences = [];
  for (let i = 0; i < n; i++) {
    const dom = stage1[i].src.domain || '';
    const cid = canonicalIds[i];
    const normPpr = Math.min(1, Math.max(0, ppr[i] / maxPpr));
    const tMin = clusterMinDate.get(clusterId[i]);
    const temporalOrig = parsedDates[i] !== null && tMin !== undefined
      ? Math.exp(-Math.max(0, parsedDates[i] - tMin) / 180.0)
      : 0.5;

    let role = 'Unknown';
    if (isKnownOfficialMirrorDomain(dom, cid)) role = 'OfficialMirror';
    else if (isKnownAggregatorDomain(dom)) role = 'Aggregator';
    else if (isCanonicalAuthorityDomain(dom, cid) || (inDegree[i] > 0 && !edges[i].length)) role = 'Primary';
    else if (edges[i].length) role = 'Secondary';
    else if (cid || ((clusterSizes.get(clusterId[i]) || 1) >= 2 && parsedDates[i] !== null)) role = temporalOrig >= 0.95 ? 'Primary' : 'Secondary';

    const roleBase = role === 'Primary' ? 0.85 : role === 'OfficialMirror' ? 0.78 : role === 'Secondary' ? 0.52 : role === 'Aggregator' ? 0.35 : 0.40;
    const conf = Math.round(Math.min(1, Math.max(0, 0.50 * roleBase + 0.30 * normPpr + 0.20 * temporalOrig)) * 1000) / 1000;
    roles.push(role);
    originConfidences.push(conf);
  }
  timings.stage3_provenance_ms = Date.now() - t3;

  // Stage 4: Correlated-Family Markov Chain Consensus (KF-Consensus)
  const t4 = Date.now();
  const itemFamilies = stage1.map((it) => [...new Set((it.src.providers || []).map(providerFamily))].sort());
  const allFamilies = [...new Set(itemFamilies.flat())];
  const maxZfp = Math.max(1e-6, ...stage1.map((it) => it.src.final_score || 0));

  const itemStrength = stage1.map((it, i) => {
    const zfpNorm = (it.src.final_score || 0) / maxZfp;
    const famBonus = Math.log1p(itemFamilies[i].length) * 0.12;
    const origBonus = roles[i] === 'Primary' ? 0.08 * originConfidences[i] : roles[i] === 'OfficialMirror' ? 0.05 * originConfidences[i] : roles[i] === 'Aggregator' ? -0.04 : 0;
    const passBonus = it.status === 'Pass' ? 0.05 : 0;
    return Math.max(0.001, zfpNorm + famBonus + origBonus + passBonus);
  });

  let pi = new Array(n).fill(1.0 / n);
  if (n > 1) {
    const trans = Array.from({ length: n }, () => new Array(n).fill(0));
    for (let i = 0; i < n; i++) {
      let rowSum = 0;
      let selfWins = 0;
      for (let j = 0; j < n; j++) {
        if (i === j) continue;
        let winsJ = 0;
        let winsI = 0;
        for (const fam of allFamilies) {
          const iIn = itemFamilies[i].includes(fam);
          const jIn = itemFamilies[j].includes(fam);
          if (jIn && !iIn) winsJ += 0.5;
          else if (iIn && !jIn) winsI += 0.5;
          else if (iIn && jIn) {
            if (itemStrength[j] > itemStrength[i]) winsJ += 0.75;
            else if (itemStrength[i] > itemStrength[j]) winsI += 0.75;
          }
        }
        if (itemStrength[j] > itemStrength[i]) winsJ += 1.5 + 2.0 * (itemStrength[j] - itemStrength[i]);
        else if (itemStrength[i] > itemStrength[j]) winsI += 1.5 + 2.0 * (itemStrength[i] - itemStrength[j]);
        if (winsJ > winsI) {
          const net = winsJ - winsI;
          trans[i][j] = net;
          rowSum += net;
        } else {
          selfWins += Math.max(0.5, winsI - winsJ);
        }
      }
      trans[i][i] = Math.max(0.5, selfWins);
      rowSum += trans[i][i];
      for (let j = 0; j < n; j++) trans[i][j] = (1 - CPESC_MC_ALPHA) * (trans[i][j] / rowSum) + CPESC_MC_ALPHA / n;
    }
    for (let iter = 0; iter < CPESC_MC_MAX_ITERS; iter++) {
      const next = new Array(n).fill(0);
      for (let i = 0; i < n; i++) {
        for (let j = 0; j < n; j++) next[j] += pi[i] * trans[i][j];
      }
      const s = next.reduce((a, b) => a + b, 0) || 1e-12;
      let diff = 0;
      for (let j = 0; j < n; j++) {
        next[j] /= s;
        diff += Math.abs(next[j] - pi[j]);
      }
      pi = next;
      if (diff < 1e-6) break;
    }
  }

  const order = Array.from({ length: n }, (_, i) => i).sort((a, b) =>
    (pi[b] - pi[a]) || ((stage1[b].src.final_score || 0) - (stage1[a].src.final_score || 0)) || String(stage1[a].src.url).localeCompare(String(stage1[b].src.url))
  );
  timings.stage4_consensus_ms = Date.now() - t4;

  // Stage 5: Exactness Certificate (10 fields) + 4-Tier Fallback Ladder + Deterministic Audit/Replay
  const t5 = Date.now();
  const driftOk = effectiveRm3 ? effectiveRm3.drift_ok : true;
  const fallbackTier = !driftOk ? 2 : (totalEdges === 0 && canonicalIds.every((c) => !c)) ? 1 : 0;
  const verificationStatus = anyUnknownOrUnverified ? 'partial_unknown' : 'verified';

  const finalResults = [];
  const auditTrace = [];
  const replayItems = [];

  order.forEach((idx, pos) => {
    const consensusRank = pos + 1;
    const nextPi = pos + 1 < order.length ? pi[order[pos + 1]] : 0;
    const consensusMargin = Math.round(Math.max(0, pi[idx] - nextPi) * 10000) / 10000;
    const cert = {
      predicate_pass: stage1[idx].status === 'Pass',
      anchor_coverage: stage1[idx].anchorCoverage,
      provenance_role: roles[idx],
      origin_confidence: originConfidences[idx],
      consensus_rank: consensusRank,
      consensus_margin: consensusMargin,
      pass2_used: pass2Used,
      pass2_drift_ok: driftOk,
      extraction_verified: stage1[idx].extractionVerified,
      date_confidence: stage1[idx].dateConfidence,
    };
    const outSrc = { ...stage1[idx].src, rank: consensusRank, exactness_certificate: cert };
    replayItems.push({ url: outSrc.url, role: roles[idx], rank: consensusRank });
    if (debug) {
      auditTrace.push({
        url: outSrc.url,
        predicate_status: stage1[idx].reason ? `${stage1[idx].status}:${stage1[idx].reason}` : stage1[idx].status,
        canonical_id: canonicalIds[idx],
        provenance_role: roles[idx],
        origin_ppr: Math.round(ppr[idx] * 10000) / 10000,
        consensus_prob: Math.round(pi[idx] * 10000) / 10000,
        provider_families: itemFamilies[idx],
      });
    }
    finalResults.push(outSrc);
  });

  timings.stage5_certificate_ms = Date.now() - t5;
  timings.total_cpesc_ms = Date.now() - tTotal;

  return {
    results: finalResults,
    summary: {
      enabled: true,
      fallback_tier: fallbackTier,
      verification_status: verificationStatus,
      pass2_triggered: pass2Used,
      pass2_drift_js: effectiveRm3 ? effectiveRm3.drift_js : null,
      pass2_expansion_terms: effectiveRm3 ? effectiveRm3.expansion_terms : [],
      canonical_clusters: canonicalClusters,
      provider_families_count: allFamilies.length,
      stage_timings_ms: timings,
      replay_hash: computeReplayHash(ast.rawQuery, fallbackTier, replayItems),
      audit_trace: debug ? auditTrace : [],
    },
  };
}


// ============================================================================
// Algorithm 7: ZFBA-LHC (Evidence-Gated Bloat Filter & LLM-Native Lossless Hyper-Compressor)
// Strictly additive to Algorithms 1–6. Zero env vars, zero external npm packages.
// ============================================================================
const ZFBA_MAGIC_PREFIX = '@ARIX7[';
const ZFBA_MAX_DECODE_BYTES = 64 * 1024 * 1024;
const ZFBA_MAX_ALIAS_DEPTH = 2;
const ZFBA_SIGIL_CANDIDATES = ['§', '¤', '¦', '¬', '¶', '◊', '‡', '†', '~', '^'];
const ZFBA_IMMUNE_TECH_RE = /\b(?:RFC\s?\d{3,5}|CVE-\d{4}-\d{4,7}|arXiv:\d{4}\.\d{4,5}|10\.\d{4,9}\/[^\s]+|v\d+\.\d+(?:\.\d+)?)\b/i;
const ZFBA_BOILERPLATE_PHRASES = [
  'accept all cookies', 'cookie policy', 'cookie settings', 'we use cookies',
  'privacy preferences', 'manage consent', 'subscribe to our newsletter',
  'sign up for our newsletter', 'all rights reserved', 'terms of service',
  'share this article', 'follow us on', 'log in to continue',
  'create a free account', 'advertisement', 'sponsored content',
];
const ZFBA_BOILERPLATE_ATTRS = [
  'ad-slot', 'adsbox', 'advert', 'cookie-banner', 'cookie-consent', 'gdpr',
  'consent-modal', 'social-share', 'share-buttons', 'breadcrumb', 'toc-widget',
  'newsletter', 'paywall', 'sidebar-ad', 'promo-banner',
];
const ZFBA_STOPWORDS = new Set([
  'the', 'and', 'for', 'that', 'with', 'this', 'from', 'are', 'was', 'were',
  'have', 'has', 'had', 'not', 'but', 'can', 'will', 'into', 'when', 'where',
  'which', 'their', 'there', 'about', 'more', 'than', 'also', 'been', 'being',
  'such', 'only', 'most', 'using', 'used', 'must', 'should', 'shall', 'may',
  'each', 'between', 'through', 'over', 'under', 'after', 'before', 'during',
]);

function zfbaCountTokens(text) {
  if (!text) return 0;
  // Deterministic subword-aware estimator (honestly reported as o200k_base_heuristic_js)
  const parts = String(text).match(/[A-Za-z0-9]+|[^\sA-Za-z0-9]|\s+/g);
  if (!parts) return 0;
  let toks = 0;
  for (const p of parts) {
    if (/^\s+$/.test(p)) {
      if (p.includes('\n')) toks += (p.match(/\n/g) || []).length;
    } else if (/^[A-Za-z0-9]+$/.test(p)) {
      toks += Math.max(1, Math.ceil(p.length / 4.5));
    } else {
      toks += 1;
    }
  }
  return Math.max(1, toks);
}

function zfbaSha256(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

function zfbaFnv1a64Hex(str) {
  let h = 0xcbf29ce484222325n;
  const prime = 0x100000001b3n;
  const mask = 0xffffffffffffffffn;
  const buf = Buffer.from(str, 'utf8');
  for (let i = 0; i < buf.length; i++) {
    h ^= BigInt(buf[i]);
    h = (h * prime) & mask;
  }
  return h.toString(16).padStart(16, '0');
}

function zfbaShannonEntropy(text) {
  const counts = new Map();
  let total = 0;
  for (const ch of text) {
    counts.set(ch, (counts.get(ch) || 0) + 1);
    total++;
  }
  if (total === 0 || counts.size <= 1) return 0;
  let h = 0;
  for (const c of counts.values()) {
    const p = c / total;
    h -= p * Math.log2(p);
  }
  const maxH = Math.max(1, Math.log2(Math.min(64, counts.size)));
  return Math.max(0, Math.min(1, h / maxH));
}

function zfbaSyntaxScore(text) {
  const words = text.split(/\s+/).filter(Boolean);
  if (!words.length) return 0;
  let stopHits = 0;
  let sepHits = 0;
  for (const w of words) {
    const clean = w.replace(/^[^A-Za-z0-9]+|[^A-Za-z0-9]+$/g, '').toLowerCase();
    if (ZFBA_STOPWORDS.has(clean)) stopHits++;
    if (w === '|' || w === '•' || w === '·' || w === '/' || w === '»') sepHits++;
  }
  const stopRatio = stopHits / words.length;
  const sepRatio = sepHits / words.length;
  const hasPunct = /[.?!:]/.test(text);
  if (sepRatio >= 0.15 && stopRatio < 0.05 && !hasPunct) return 0.05;
  return Math.max(0, Math.min(1, Math.min(0.75, stopRatio * 2.4) + (hasPunct ? 0.25 : 0) - sepRatio * 1.5));
}

function extractDomBlocks(html) {
  const s = String(html || '');
  const len = s.length;
  const VOID_TAGS = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr']);
  const SKIP_TAGS = new Set(['script', 'style', 'noscript', 'template', 'svg', 'iframe', 'head']);
  const BLOCK_TAGS = new Set(['nav', 'footer', 'aside', 'dialog', 'form', 'pre', 'code', 'math', 'table', 'article', 'main', 'blockquote', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'p', 'li', 'div', 'section', 'figcaption', 'dt', 'dd']);
  const ATOMIC_TAGS = new Set(['pre', 'code', 'math', 'table']);
  const CHROME_TAGS = new Set(['nav', 'footer', 'aside', 'dialog', 'form']);

  const stack = [{ tag: 'root', ariaRole: null, classId: '', hidden: false, skip: false, inLink: false, isAtomic: false, inCodeOrTable: false, textParts: [], linkChars: 0, hasInlineCode: false }];
  const rawBlocks = [];

  const flushFrameText = (frame) => {
    if (!frame.textParts.length) return;
    const raw = frame.textParts.join('');
    frame.textParts = [];
    const linkChars = frame.linkChars;
    frame.linkChars = 0;
    const isCode = frame.isAtomic || frame.inCodeOrTable || frame.hasInlineCode;
    const text = (frame.tag === 'pre' || frame.tag === 'code')
      ? decodeEntities(raw)
      : decodeEntities(raw).replace(/\s+/g, ' ').trim();
    if (!text.trim()) return;
    rawBlocks.push({
      tag: frame.tag === 'root' ? 'div' : frame.tag,
      ariaRole: frame.ariaRole,
      classId: frame.classId,
      text,
      linkChars: Math.min(linkChars, text.length),
      totalChars: text.length,
      isCodeOrTable: isCode,
    });
  };

  let i = 0;
  while (i < len) {
    const lt = s.indexOf('<', i);
    const textEnd = lt === -1 ? len : lt;
    if (textEnd > i) {
      const top = stack[stack.length - 1];
      if (!top.hidden && !top.skip) {
        const chunk = s.slice(i, textEnd);
        top.textParts.push(chunk);
        if (top.inLink) {
          const tLen = decodeEntities(chunk).replace(/\s+/g, ' ').trim().length;
          top.linkChars += tLen;
        }
      }
    }
    if (lt === -1) break;

    // HTML comment <!-- ... -->
    if (s.startsWith('<!--', lt)) {
      const endC = s.indexOf('-->', lt + 4);
      i = endC === -1 ? len : endC + 3;
      continue;
    }

    const gt = s.indexOf('>', lt + 1);
    if (gt === -1) break;
    const rawTag = s.slice(lt + 1, gt).trim();
    i = gt + 1;
    if (!rawTag || rawTag[0] === '!' || rawTag[0] === '?') continue;

    const isClose = rawTag[0] === '/';
    const selfClose = !isClose && rawTag.endsWith('/');
    const nameMatch = rawTag.match(/^\/?\s*([A-Za-z][A-Za-z0-9:-]*)/);
    if (!nameMatch) continue;
    const tag = nameMatch[1].toLowerCase();

    if (isClose) {
      // Find matching frame on stack
      let matchIdx = -1;
      for (let k = stack.length - 1; k >= 1; k--) {
        if (stack[k].tag === tag) { matchIdx = k; break; }
      }
      if (matchIdx !== -1) {
        while (stack.length > matchIdx) {
          const popped = stack.pop();
          if (popped.isBlock) {
            flushFrameText(popped);
          } else if (!popped.hidden && !popped.skip && popped.textParts.length) {
            const parent = stack[stack.length - 1];
            parent.textParts.push(...popped.textParts);
            parent.linkChars += popped.linkChars;
            if (popped.hasInlineCode || popped.tag === 'code' || popped.tag === 'math') {
              parent.hasInlineCode = true;
            }
          }
        }
      }
      continue;
    }

    if (VOID_TAGS.has(tag) || selfClose) continue;

    const parent = stack[stack.length - 1];
    const attrs = rawTag.slice(nameMatch[0].length);
    const hidden = parent.hidden || /\bhidden\b/i.test(attrs) || /aria-hidden\s*=\s*["']?true["']?/i.test(attrs);
    const skip = parent.skip || SKIP_TAGS.has(tag);
    const roleM = attrs.match(/\brole\s*=\s*["']?([A-Za-z0-9_-]+)["']?/i);
    const ariaRole = roleM ? roleM[1].toLowerCase() : null;
    const classM = attrs.match(/\bclass\s*=\s*["']([^"']*)["']/i);
    const idM = attrs.match(/\bid\s*=\s*["']([^"']*)["']/i);
    const ownClassId = `${classM ? classM[1] : ''} ${idM ? idM[1] : ''}`.trim();
    const classId = ownClassId || parent.classId;
    const inLink = parent.inLink || tag === 'a' || tag === 'button';

    // Inside atomic <pre>/<table> or chrome container without nested block flush, keep text grouped
    const insideAtomic = parent.isAtomic || parent.inCodeOrTable;
    const isAtomic = ATOMIC_TAGS.has(tag) && !(tag === 'code' && parent.tag !== 'pre' && parent.isBlock && !insideAtomic);
    const isInlineCode = (tag === 'code' || tag === 'math') && parent.isBlock && !ATOMIC_TAGS.has(parent.tag);
    const isBlock = !insideAtomic && !isInlineCode && BLOCK_TAGS.has(tag) && !CHROME_TAGS.has(parent.tag);

    if (isBlock && !parent.hidden && !parent.skip) {
      flushFrameText(parent);
    }

    stack.push({
      tag,
      ariaRole: ariaRole || (CHROME_TAGS.has(parent.tag) ? parent.ariaRole : null),
      classId,
      hidden,
      skip,
      inLink,
      isAtomic: insideAtomic || isAtomic,
      inCodeOrTable: insideAtomic || isAtomic || tag === 'code' || tag === 'math',
      isBlock,
      textParts: [],
      linkChars: 0,
      hasInlineCode: isInlineCode,
    });
  }

  while (stack.length > 0) {
    const popped = stack.pop();
    flushFrameText(popped);
  }

  const blocks = [];
  let byteCursor = 0;
  for (let idx = 0; idx < rawBlocks.length; idx++) {
    const b = rawBlocks[idx];
    if (blocks.length > 0) byteCursor += 2;
    const byteLen = Buffer.byteLength(b.text, 'utf8');
    const normKey = `${b.tag}:${b.text.replace(/\s+/g, ' ').trim().toLowerCase()}`;
    blocks.push({
      block_id: `b${idx}`,
      tag: b.tag,
      aria_role: b.ariaRole,
      class_id: b.classId,
      text: b.text,
      link_chars: b.linkChars,
      total_chars: b.totalChars,
      is_code_or_table: b.isCodeOrTable,
      byte_offset: byteCursor,
      byte_len: byteLen,
      hash_64: zfbaFnv1a64Hex(normKey),
      content_sha256: zfbaSha256(b.text),
    });
    byteCursor += byteLen;
  }
  return blocks;
}

function phaseAFilterBlocks(blocks, queryAnchors = [], sameHostHashCounts = new Map()) {
  const extractedBefore = blocks.map((b) => b.text).join('\n\n');
  const lowerAnchors = (queryAnchors || []).map((a) => String(a || '').trim().toLowerCase()).filter((a) => a.length >= 2);
  const canonicalParts = [];
  const sourceMap = [];
  const recoverySidecar = [];
  let keptBlocks = 0;
  let quarantinedBlocks = 0;
  let droppedBlocks = 0;
  let canonicalCursor = 0;

  for (const b of blocks) {
    const lower = b.text.toLowerCase();
    const classIdLower = (b.class_id || '').toLowerCase();
    const hasAnchor = lowerAnchors.some((a) => lower.includes(a));
    const hasTechId = ZFBA_IMMUNE_TECH_RE.test(b.text);
    const immune = Boolean(b.is_code_or_table || hasAnchor || hasTechId);

    let sB = 0.55;
    if (['main', 'article', 'pre', 'code', 'table', 'blockquote'].includes(b.tag)) sB = 0.92;
    else if (/^h[1-6]$/.test(b.tag)) sB = 0.85;
    else if (['p', 'section', 'dd', 'dt', 'figcaption'].includes(b.tag)) sB = 0.78;
    else if (b.tag === 'li') sB = 0.65;
    else if (['nav', 'footer', 'aside', 'dialog', 'form'].includes(b.tag)) sB = 0.12;

    if (b.aria_role === 'main' || b.aria_role === 'article') sB = Math.max(sB, 0.90);
    else if (['navigation', 'banner', 'contentinfo', 'dialog', 'menu', 'complementary'].includes(b.aria_role)) {
      sB = Math.min(sB, 0.15);
    }

    const boilerplateAttr = ZFBA_BOILERPLATE_ATTRS.some((t) => classIdLower.includes(t));
    const boilerplatePhrase = ZFBA_BOILERPLATE_PHRASES.some((p) => lower.includes(p));
    if (boilerplateAttr) sB = Math.max(0.05, sB - 0.45);
    if (boilerplatePhrase) sB = Math.max(0.05, sB - 0.35);

    const rhoLink = b.link_chars / Math.max(1, b.total_chars);
    const entropy = zfbaShannonEntropy(b.text);
    const words = b.text.split(/\s+/).filter(Boolean);
    const uniqRatio = new Set(words).size / Math.max(1, words.length);
    const syntax = zfbaSyntaxScore(b.text);
    const iB = Math.max(0, Math.min(1, (1 - rhoLink) * 0.45 + entropy * 0.25 + uniqRatio * 0.15 + syntax * 0.15));
    const sameHostFreq = (sameHostHashCounts instanceof Map ? sameHostHashCounts.get(b.hash_64) : sameHostHashCounts?.[b.hash_64]) || 1;

    let decision = 'KEEP_EXACT';
    let reason = 'verified_content';
    if (immune) {
      decision = 'KEEP_EXACT';
      reason = 'immune_lock';
    } else {
      const hardStructFail = sB < 0.25 && (
        boilerplateAttr || boilerplatePhrase ||
        ['nav', 'footer', 'aside', 'dialog', 'form'].includes(b.tag) ||
        ['navigation', 'banner', 'contentinfo', 'dialog', 'menu'].includes(b.aria_role)
      );
      const hardDensityFail = iB < 0.35 || (rhoLink > 0.65 && syntax < 0.30);

      if (hardStructFail && hardDensityFail) {
        decision = 'DROP_BLOAT';
        reason = `dual_proof_bloat(S=${sB.toFixed(2)},I=${iB.toFixed(2)},link=${rhoLink.toFixed(2)})`;
      } else if (sameHostFreq >= 3) {
        decision = 'QUARANTINE';
        reason = `same_host_repeated(freq=${sameHostFreq})`;
      } else if (hardStructFail || hardDensityFail || (boilerplateAttr && !boilerplatePhrase) || (boilerplatePhrase && sB >= 0.25)) {
        decision = 'QUARANTINE';
        reason = `ambiguous_single_axis(S=${sB.toFixed(2)},I=${iB.toFixed(2)})`;
      }
    }

    if (decision === 'KEEP_EXACT') {
      if (canonicalParts.length > 0) canonicalCursor += 2;
      sourceMap.push({
        block_id: b.block_id,
        original_byte_offset: b.byte_offset,
        canonical_byte_offset: canonicalCursor,
        byte_len: b.byte_len,
      });
      canonicalCursor += b.byte_len;
      canonicalParts.push(b.text);
      keptBlocks++;
    } else {
      if (decision === 'QUARANTINE') quarantinedBlocks++;
      else droppedBlocks++;
      recoverySidecar.push({
        block_id: b.block_id,
        classification: decision,
        reason,
        tag: b.tag,
        structural_score: Math.round(sB * 1000) / 1000,
        density_score: Math.round(iB * 1000) / 1000,
        syntax_score: Math.round(syntax * 1000) / 1000,
        same_host_freq: sameHostFreq,
        byte_offset: b.byte_offset,
        byte_len: b.byte_len,
        content_sha256: b.content_sha256,
        content: b.text,
      });
    }
  }

  return {
    extracted_before_phase_a: extractedBefore,
    canonical_content: canonicalParts.join('\n\n'),
    kept_blocks: keptBlocks,
    quarantined_blocks: quarantinedBlocks,
    dropped_blocks: droppedBlocks,
    source_map: sourceMap,
    recovery_sidecar: recoverySidecar,
  };
}

function restoreBlocksFromSidecar(phaseA, restoreIds = []) {
  const want = new Set(restoreIds);
  const canonicalBuf = Buffer.from(phaseA.canonical_content || '', 'utf8');
  const entries = [];
  for (const span of phaseA.source_map || []) {
    const slice = canonicalBuf.subarray(span.canonical_byte_offset, span.canonical_byte_offset + span.byte_len).toString('utf8');
    entries.push([span.original_byte_offset, slice]);
  }
  for (const rec of phaseA.recovery_sidecar || []) {
    if (want.has(rec.block_id)) entries.push([rec.byte_offset, rec.content]);
  }
  entries.sort((a, b) => a[0] - b[0]);
  return entries.map((e) => e[1]).join('\n\n');
}

function zfbaSelectSigil(input) {
  let bestAbsent = null;
  let bestPresent = null;
  for (const ch of ZFBA_SIGIL_CANDIDATES) {
    const cost = zfbaCountTokens(`${ch}0 ${ch}u(a)`);
    let freq = 0;
    let pos = -1;
    while ((pos = input.indexOf(ch, pos + 1)) !== -1) freq++;
    if (freq === 0) {
      if (!bestAbsent || cost < bestAbsent.cost) bestAbsent = { ch, cost };
    } else if (!bestPresent || freq < bestPresent.freq || (freq === bestPresent.freq && cost < bestPresent.cost)) {
      bestPresent = { ch, freq, cost };
    }
  }
  if (bestAbsent) return { sigil: bestAbsent.ch, escaped: false };
  if (bestPresent) return { sigil: bestPresent.ch, escaped: true };
  return { sigil: '§', escaped: true };
}

function zfbaEscapeTupleField(s) {
  return String(s).replace(/\\/g, '\\\\').replace(/\|/g, '\\p').replace(/;/g, '\\s').replace(/\]/g, '\\b').replace(/\n/g, '\\n').replace(/\r/g, '\\r');
}

function zfbaUnescapeTupleField(s) {
  let out = '';
  for (let i = 0; i < s.length; i++) {
    if (s[i] === '\\') {
      const n = s[++i];
      if (n === '\\') out += '\\';
      else if (n === 'p') out += '|';
      else if (n === 's') out += ';';
      else if (n === 'b') out += ']';
      else if (n === 'n') out += '\n';
      else if (n === 'r') out += '\r';
      else throw new Error('invalid tuple escape');
    } else out += s[i];
  }
  return out;
}

function zfbaEscapeDictVal(s) {
  return String(s).replace(/\\/g, '\\\\').replace(/;/g, '\\s').replace(/\}/g, '\\c').replace(/\n/g, '\\n').replace(/\r/g, '\\r');
}

function zfbaUnescapeDictVal(s) {
  let out = '';
  for (let i = 0; i < s.length; i++) {
    if (s[i] === '\\') {
      const n = s[++i];
      if (n === '\\') out += '\\';
      else if (n === 's') out += ';';
      else if (n === 'c') out += '}';
      else if (n === 'n') out += '\n';
      else if (n === 'r') out += '\r';
      else throw new Error('invalid dict escape');
    } else out += s[i];
  }
  return out;
}

function zfbaStage1(body, sigil) {
  // 1a. Self-links [https://x](https://x) -> σu(https://x)
  let out = '';
  let i = 0;
  while (i < body.length) {
    if (body[i] === '[') {
      const mid = body.indexOf('](', i + 1);
      if (mid !== -1) {
        const url = body.slice(i + 1, mid);
        if ((url.startsWith('http://') || url.startsWith('https://')) && !/[\s()\r\n]/.test(url) && !url.includes(sigil)) {
          const s2 = mid + 2;
          if (body.slice(s2, s2 + url.length) === url && body[s2 + url.length] === ')') {
            out += `${sigil}u(${url})`;
            i = s2 + url.length + 1;
            continue;
          }
        }
      }
    }
    out += body[i++];
  }

  // 1b. Exact leading space indentation (>= 8 spaces) + 1c. Markdown table space padding (>= 5 spaces)
  const lines = out.match(/[^\n]*\n|[^\n]+/g) || [];
  let res = '';
  for (const line of lines) {
    let sp = 0;
    while (sp < line.length && line[sp] === ' ') sp++;
    let cur = sp >= 8 ? `${sigil}I${sp}:${line.slice(sp)}` : line;
    if (cur.includes('|')) {
      cur = cur.replace(/ {5,}/g, (m) => `${sigil}W${m.length}:`);
    }
    res += cur;
  }
  return res;
}

function zfbaScanJsonString(s, start) {
  if (s[start] !== '"') return -1;
  let i = start + 1;
  while (i < s.length) {
    if (s[i] === '\\') i += 2;
    else if (s[i] === '"') return i + 1;
    else i++;
  }
  return -1;
}

function zfbaScanJsonValue(s, start) {
  const ch = s[start];
  if (!ch) return -1;
  if (ch === '"') return zfbaScanJsonString(s, start);
  if (ch === '{' || ch === '[') {
    let i = start;
    let depth = 0;
    while (i < s.length) {
      if (s[i] === '"') {
        i = zfbaScanJsonString(s, i);
        if (i === -1) return -1;
      } else if (s[i] === '{' || s[i] === '[') { depth++; i++; }
      else if (s[i] === '}' || s[i] === ']') {
        depth--; i++;
        if (depth === 0) return i;
        if (depth < 0) return -1;
      } else i++;
    }
    return -1;
  }
  let i = start;
  while (i < s.length && !/[,}\]\s]/.test(s[i])) i++;
  return i > start ? i : -1;
}

function zfbaTryHoistLexicalJsonArray(s, start, sigil) {
  if (s[start] !== '[') return null;
  let i = start + 1;
  const scanWs = () => {
    const st = i;
    while (i < s.length && (s[i] === ' ' || s[i] === '\t' || s[i] === '\n' || s[i] === '\r')) i++;
    return s.slice(st, i);
  };
  const ws0 = scanWs();
  if (s[i] !== '{') return null;
  const objects = [];
  const objSeps = [];

  while (true) {
    if (s[i] !== '{') return null;
    i++;
    const openWs = scanWs();
    if (s[i] === '}') return null;
    const fields = [];
    const fseps = [];
    while (true) {
      const ks = i;
      const ke = zfbaScanJsonString(s, i);
      if (ke === -1) return null;
      const rawKey = s.slice(ks, ke);
      i = ke;
      const preColon = scanWs();
      if (s[i] !== ':') return null;
      i++;
      const postColon = scanWs();
      const vs = i;
      const ve = zfbaScanJsonValue(s, i);
      if (ve === -1) return null;
      const rawVal = s.slice(vs, ve);
      i = ve;
      const postVal = scanWs();
      if (rawKey.includes(sigil) || rawVal.includes(sigil) || rawKey.includes('\x1e') || rawKey.includes('\x1f') || rawVal.includes('\x1e') || rawVal.includes('\x1f')) return null;
      fields.push({ k: `${rawKey}${preColon}:${postColon}`, v: rawVal, pw: postVal });
      if (s[i] === ',') {
        i++;
        fseps.push(',' + scanWs());
      } else if (s[i] === '}') {
        i++;
        break;
      } else return null;
    }
    objects.push({ fields, openWs, fseps: fseps.join('\x1f') });
    const afterObj = scanWs();
    if (s[i] === ',') {
      i++;
      objSeps.push(`${afterObj},${scanWs()}`);
    } else if (s[i] === ']') {
      const closeWs = afterObj;
      i++;
      if (objects.length < 3 || objects[0].fields.length < 2) return null;
      const tKeys = objects[0].fields.map((f) => f.k);
      const tPw = objects[0].fields.map((f) => f.pw);
      const tOpen = objects[0].openWs;
      const tFseps = objects[0].fseps;
      const tObjSep = objSeps[0];
      if (objSeps.some((x) => x !== tObjSep)) return null;
      for (const obj of objects) {
        if (obj.openWs !== tOpen || obj.fseps !== tFseps || obj.fields.length !== tKeys.length) return null;
        for (let c = 0; c < tKeys.length; c++) {
          if (obj.fields[c].k !== tKeys[c] || obj.fields[c].pw !== tPw[c]) return null;
        }
      }
      const fsepEnc = tFseps ? tFseps.split('\x1f').map(zfbaEscapeTupleField).join('\x1f') : '';
      const meta = [ws0, closeWs, tOpen, tObjSep, fsepEnc].map(zfbaEscapeTupleField).join('|');
      const keysStr = tKeys.map((k, idx) => `${zfbaEscapeTupleField(k)}\x1e${zfbaEscapeTupleField(tPw[idx])}`).join('|');
      const rowsStr = objects.map((obj) => obj.fields.map((f) => zfbaEscapeTupleField(f.v)).join('|')).join(';');
      const enc = `${sigil}J[${meta};${keysStr};${rowsStr}]`;
      return enc.length < (i - start) ? { end: i, encoded: enc } : null;
    } else return null;
  }
}

function zfbaStage3Hoist(body, sigil) {
  let out = '';
  let i = 0;
  while (i < body.length) {
    if (body[i] === '[') {
      const h = zfbaTryHoistLexicalJsonArray(body, i, sigil);
      if (h) {
        out += h.encoded;
        i = h.end;
        continue;
      }
    }
    out += body[i++];
  }
  return out;
}

function zfbaHarvestPhrases(corpus, limits, sigil) {
  if (Buffer.byteLength(corpus, 'utf8') > limits.maxInputBytes) throw new Error('input_exceeds_max_bytes');
  let estMem = Math.min(corpus.length * 2 + 2, limits.maxSamStates) * 32;
  if (estMem > limits.maxWorkingMemBytes) throw new Error('working_memory_cap_exceeded');

  const bounds = [];
  let inWord = false;
  for (let i = 0; i < corpus.length; i++) {
    const isWs = /\s/.test(corpus[i]);
    if (!isWs && !inWord) { bounds.push(i); inWord = true; }
    else if (isWs) inWord = false;
  }
  bounds.push(corpus.length);

  const counts = new Map();
  for (let w = 0; w < bounds.length - 1; w++) {
    const st = bounds[w];
    for (let span = 2; span <= 12; span++) {
      if (w + span >= bounds.length) break;
      const cand = corpus.slice(st, bounds[w + span]).trimEnd();
      if (cand.length < 10 || cand.length > 160) continue;
      if (cand.includes(sigil) || /[\n\r\x1e\x1f]/.test(cand)) continue;
      counts.set(cand, (counts.get(cand) || 0) + 1);
      estMem += 48;
      if (estMem > limits.maxWorkingMemBytes) throw new Error('working_memory_cap_exceeded');
    }
  }
  return [...counts.entries()]
    .filter(([, f]) => f >= 2)
    .sort((a, b) => (b[1] * b[0].length) - (a[1] * a[0].length) || a[0].localeCompare(b[0]))
    .slice(0, 200);
}

function zfbaLiteralSpansOutsideDirectives(s, sigil) {
  const spans = [];
  let i = 0;
  let segStart = 0;
  while (i < s.length) {
    if (s[i] !== sigil) { i++; continue; }
    const sigPos = i;
    const op = s[i + 1];
    if (!op) break;
    if (sigPos > segStart) spans.push([segStart, sigPos]);
    if (op === sigil) {
      i = sigPos + 2;
    } else if (op === 'u' && s[sigPos + 2] === '(') {
      const end = s.indexOf(')', sigPos + 3);
      i = end === -1 ? s.length : end + 1;
    } else if ((op === 'I' || op === 'W') && s.indexOf(':', sigPos + 2) !== -1) {
      i = s.indexOf(':', sigPos + 2) + 1;
    } else if (op === 'J' && s[sigPos + 2] === '[') {
      const end = s.indexOf(']', sigPos + 3);
      i = end === -1 ? s.length : end + 1;
    } else {
      i = sigPos + 2;
    }
    segStart = i;
  }
  if (segStart < s.length) spans.push([segStart, s.length]);
  return spans;
}

function zfbaStage2Repair(body, sharedCands, sigil, limits, t0) {
  let cands = sharedCands ? sharedCands.slice() : zfbaHarvestPhrases(body, limits, sigil);
  if (sharedCands) {
    try {
      const local = zfbaHarvestPhrases(body, limits, sigil);
      const seen = new Set(cands.map((c) => c[0]));
      for (const item of local) if (!seen.has(item[0])) cands.push(item);
    } catch { /* keep shared */ }
  }
  const keys = '0123456789ABCDEFGHKLMNOPQRSTVXYZabcd';
  let cur = body;
  const dict = [];
  let maxDepth = 0;
  const maxEntries = Math.min(limits.maxDictEntries, keys.length);

  for (const [phrase] of cands) {
    if (dict.length >= maxEntries || Date.now() - t0 >= limits.budgetMs) break;
    if (phrase.includes(sigil)) continue;
    const keyCh = keys[dict.length];
    const spans = zfbaLiteralSpansOutsideDirectives(cur, sigil);
    let freq = 0;
    for (const [a, b] of spans) {
      freq += cur.slice(a, b).split(phrase).length - 1;
    }
    if (freq < 2) continue;
    const alias = `${sigil}${keyCh}`;
    const pTok = zfbaCountTokens(phrase);
    const aTok = zfbaCountTokens(alias);
    const defTok = zfbaCountTokens(`${keyCh}:=${zfbaEscapeDictVal(phrase)};`);
    if (freq * Math.max(0, pTok - aTok) > defTok + 1) {
      let next = '';
      let cursor = 0;
      for (const [a, b] of spans) {
        if (a > cursor) next += cur.slice(cursor, a);
        next += cur.slice(a, b).split(phrase).join(alias);
        cursor = b;
      }
      if (cursor < cur.length) next += cur.slice(cursor);
      cur = next;
      dict.push([keyCh, phrase]);
      maxDepth = Math.max(maxDepth, 1);
    }
  }
  return { body: cur, dict, maxDepth };
}

function decodeZfbaLhc(payload) {
  if (!payload || !payload.startsWith(ZFBA_MAGIC_PREFIX)) {
    return { text: payload || '', expectedHash: zfbaSha256(payload || '') };
  }
  const nl = payload.indexOf('\n');
  if (nl === -1) throw new Error('malformed ARIX7 header: missing newline');
  const headerLine = payload.slice(0, nl);
  if (!headerLine.endsWith(']')) throw new Error('malformed ARIX7 header: missing ]');
  const inner = headerLine.slice(ZFBA_MAGIC_PREFIX.length, -1);
  let sigil = null;
  let expectedHash = null;
  let isRawFrame = false;
  for (const part of inner.split(',')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const k = part.slice(0, eq);
    const v = part.slice(eq + 1);
    if (k === 'v' && v !== '1') throw new Error(`unsupported ARIX7 version: ${v}`);
    if (k === 'raw' && v === '1') isRawFrame = true;
    if (k === 'sig') {
      if (v.length !== 1 || /[\uD800-\uDFFF]/.test(v)) throw new Error('invalid ARIX7 sigil (must be single BMP char)');
      sigil = v;
    }
    if (k === 'h') expectedHash = v;
  }
  if (!expectedHash || expectedHash.length < 16) {
    throw new Error('missing or short h digest in ARIX7 header');
  }
  let rest = payload.slice(nl + 1);
  if (isRawFrame) {
    const actual = zfbaSha256(rest);
    if (!actual.startsWith(expectedHash)) throw new Error('SHA-256 integrity mismatch');
    return { text: rest, expectedHash };
  }
  if (!sigil) throw new Error('missing ARIX7 sigil');

  const RESERVED_OPS = new Set(['I', 'J', 'W', 'u', sigil]);
  const rawDict = new Map();
  if (rest.startsWith('@DICT{')) {
    const endIdx = rest.indexOf('}\n');
    if (endIdx === -1) throw new Error('malformed @DICT block');
    const innerDict = rest.slice('@DICT{'.length, endIdx);
    if (innerDict) {
      for (const entry of innerDict.split(';')) {
        if (rawDict.size >= 36) throw new Error('@DICT entry count exceeded limit');
        const sep = entry.indexOf(':=');
        if (sep === -1) throw new Error('malformed @DICT entry');
        const k = entry.slice(0, sep);
        if (k.length !== 1 || /[\uD800-\uDFFF]/.test(k)) throw new Error('invalid @DICT key');
        if (RESERVED_OPS.has(k)) throw new Error(`reserved directive char in @DICT key: ${k}`);
        rawDict.set(k, zfbaUnescapeDictVal(entry.slice(sep + 2)));
      }
    }
    rest = rest.slice(endIdx + 2);
  }

  const expandEntry = (val, depth) => {
    if (depth > ZFBA_MAX_ALIAS_DEPTH) throw new Error('dictionary alias nesting depth exceeded');
    if (!val.includes(sigil)) return val;
    let out = '';
    for (let i = 0; i < val.length; i++) {
      if (val[i] === sigil) {
        const k = val[++i];
        if (!k) throw new Error('dangling sigil in dict');
        if (k === sigil) out += sigil;
        else if (rawDict.has(k)) out += expandEntry(rawDict.get(k), depth + 1);
        else throw new Error(`unknown nested dict key: ${k}`);
      } else out += val[i];
      if (Buffer.byteLength(out, 'utf8') > 262144) throw new Error('dict expansion cap exceeded');
    }
    return out;
  };
  const resolvedDict = new Map();
  let totalDictBytes = 0;
  for (const [k, v] of rawDict.entries()) {
    const exp = expandEntry(v, 0);
    totalDictBytes += Buffer.byteLength(exp, 'utf8');
    if (totalDictBytes > 1024 * 1024) throw new Error('total @DICT expansion exceeded 1 MiB cap');
    resolvedDict.set(k, exp);
  }

  const outChunks = [];
  let outBytes = 0;
  const pushChunk = (chunk) => {
    const b = Buffer.byteLength(chunk, 'utf8');
    outBytes += b;
    if (outBytes > ZFBA_MAX_DECODE_BYTES) throw new Error('decode cap exceeded');
    outChunks.push(chunk);
  };

  for (let i = 0; i < rest.length; i++) {
    const ch = rest[i];
    if (ch !== sigil) {
      let end = rest.indexOf(sigil, i);
      if (end === -1) end = rest.length;
      pushChunk(rest.slice(i, end));
      i = end - 1;
      continue;
    }
    const op = rest[++i];
    if (!op) throw new Error('dangling escape sigil');
    if (op === sigil) {
      pushChunk(sigil);
    } else if (op === 'u') {
      if (rest[i + 1] !== '(') throw new Error('malformed σu');
      const end = rest.indexOf(')', i + 2);
      if (end === -1) throw new Error('unterminated σu');
      const url = rest.slice(i + 2, end);
      pushChunk(`[${url}](${url})`);
      i = end;
    } else if (op === 'I' || op === 'W') {
      const colon = rest.indexOf(':', i + 1);
      if (colon === -1) throw new Error(`malformed σ${op}`);
      const n = Number(rest.slice(i + 1, colon));
      if (!Number.isInteger(n) || n < 0 || n > 4096) throw new Error(`invalid σ${op} count`);
      pushChunk(' '.repeat(n));
      i = colon;
    } else if (op === 'J') {
      if (rest[i + 1] !== '[') throw new Error('malformed σJ');
      const end = rest.indexOf(']', i + 2);
      if (end === -1) throw new Error('unterminated σJ');
      const spec = rest.slice(i + 2, end);
      const s1 = spec.indexOf(';');
      const s2 = s1 !== -1 ? spec.indexOf(';', s1 + 1) : -1;
      if (s1 === -1 || s2 === -1) throw new Error('malformed σJ sections');
      const meta = spec.slice(0, s1).split('|').map(zfbaUnescapeTupleField);
      if (meta.length !== 5) throw new Error('malformed σJ meta');
      const [ws0, closeWs, openWs, objSep, fsepsJoined] = meta;
      const fseps = fsepsJoined ? fsepsJoined.split('\x1f').map(zfbaUnescapeTupleField) : [];
      const keysSpec = spec.slice(s1 + 1, s2).split('|').map((kp) => {
        const sep = kp.indexOf('\x1e');
        if (sep === -1) throw new Error('malformed σJ key');
        return [zfbaUnescapeTupleField(kp.slice(0, sep)), zfbaUnescapeTupleField(kp.slice(sep + 1))];
      });
      if (fseps.length !== keysSpec.length - 1) throw new Error('malformed σJ field separators');
      const rows = spec.slice(s2 + 1).split(';');
      pushChunk(`[${ws0}`);
      rows.forEach((row, rIdx) => {
        if (rIdx > 0) pushChunk(objSep);
        pushChunk(`{${openWs}`);
        const vals = row.split('|');
        if (vals.length !== keysSpec.length) throw new Error('σJ column mismatch');
        vals.forEach((v, cIdx) => {
          if (cIdx > 0) pushChunk(fseps[cIdx - 1]);
          pushChunk(keysSpec[cIdx][0] + zfbaUnescapeTupleField(v) + keysSpec[cIdx][1]);
        });
        pushChunk('}');
      });
      pushChunk(`${closeWs}]`);
      i = end;
    } else if (resolvedDict.has(op)) {
      pushChunk(resolvedDict.get(op));
    } else {
      throw new Error(`unknown ARIX7 directive: ${op}`);
    }
  }

  const out = outChunks.join('');
  const actual = zfbaSha256(out);
  if (!actual.startsWith(expectedHash)) {
    throw new Error('SHA-256 integrity mismatch');
  }
  return { text: out, expectedHash };
}

function zfbaTierName(t) {
  return ['tier0_full_zfba_lhc', 'tier1_local_only', 'tier2_schema_only', 'tier3_canonical_only', 'tier4_raw_passthrough'][t] || 'tier4_raw_passthrough';
}

function encodePhaseBLhc(canonical, opts = {}) {
  const t0 = Date.now();
  const limits = {
    maxInputBytes: opts.maxInputBytes ?? 2 * 1024 * 1024,
    batchArenaBytes: opts.batchArenaBytes ?? 64 * 1024 * 1024,
    maxSamStates: opts.maxSamStates ?? 262144,
    maxDictEntries: opts.maxDictEntries ?? 36,
    maxWorkingMemBytes: opts.maxWorkingMemBytes ?? 32 * 1024 * 1024,
    budgetMs: opts.budgetMs ?? 80,
    forceTier: opts.forceTier ?? null,
  };
  const cleanTokens = zfbaCountTokens(canonical);
  const rawHtmlTok = opts.rawHtmlTokens ?? cleanTokens;
  const extractedBeforeTok = opts.extractedBeforeTokens ?? cleanTokens;
  const phaseARemoved = Math.max(0, extractedBeforeTok - cleanTokens);
  const origHash = zfbaSha256(canonical);
  const origBuf = Buffer.from(canonical, 'utf8');
  const attemptedNum = limits.forceTier !== null ? limits.forceTier : (opts.sharedBatchCands ? 0 : 1);
  const attemptedTier = zfbaTierName(attemptedNum);

  const makeRaw = () => {
    const rawPayload = canonical.startsWith(ZFBA_MAGIC_PREFIX)
      ? `${ZFBA_MAGIC_PREFIX}v=1,raw=1,h=${origHash.slice(0, 16)}]\n${canonical}`
      : canonical;
    let rawVerified = true;
    try {
      const dec = decodeZfbaLhc(rawPayload).text;
      rawVerified = Buffer.compare(Buffer.from(dec, 'utf8'), origBuf) === 0;
    } catch { rawVerified = false; }
    return {
    payload: rawPayload,
    canonical_content: canonical,
    report: {
      tokenizer: 'o200k_base_heuristic_js',
      raw_html_tokens: rawHtmlTok,
      extracted_content_tokens_before_phase_a: extractedBeforeTok,
      phase_a_bloat_removed_tokens: phaseARemoved,
      phase_a_quarantined_blocks: opts.phaseAQuarantined || 0,
      phase_a_dropped_blocks: opts.phaseADropped || 0,
      clean_content_tokens: cleanTokens,
      phase_b_final_payload_tokens: cleanTokens,
      lossless_saved_tokens: 0,
      lossless_reduction_pct: 0,
      total_reduction_vs_raw_pct: rawHtmlTok > 0 ? Math.round(((rawHtmlTok - cleanTokens) / rawHtmlTok) * 1000) / 10 : 0,
      overhead_header_tokens: 0,
      byte_equal_verified: rawVerified,
      digest_alg: 'sha256',
      digest_hex: origHash,
      digest_verified: true,
      attempted_tier: attemptedTier,
      emitted_tier: zfbaTierName(4),
      max_alias_nesting_depth: 0,
      bypass_raw: true,
      elapsed_ms: Date.now() - t0,
    },
    recovery_sidecar: [],
  }; };

  if (!canonical || canonical.length < 48 || attemptedNum >= 4) return makeRaw();

  const { sigil } = zfbaSelectSigil(canonical);
  const escBody = canonical.includes(sigil) ? canonical.split(sigil).join(sigil + sigil) : canonical;
  const stage1Body = zfbaStage1(escBody, sigil);
  const stage3Body = zfbaStage3Hoist(stage1Body, sigil);
  const order = limits.forceTier !== null ? [limits.forceTier] : [0, 1, 2, 3].filter((t) => t >= attemptedNum);

  for (const t of order) {
    if (Date.now() - t0 >= limits.budgetMs && t < 3) continue;
    let body = null;
    let dict = [];
    let maxDepth = 0;
    try {
      const effectiveT = (t === 0 && !opts.sharedBatchCands) ? 1 : t;
      if (effectiveT === 0) {
        const r = zfbaStage2Repair(stage3Body, opts.sharedBatchCands || null, sigil, limits, t0);
        body = r.body; dict = r.dict; maxDepth = r.maxDepth;
      } else if (effectiveT === 1) {
        const r = zfbaStage2Repair(stage3Body, null, sigil, limits, t0);
        body = r.body; dict = r.dict; maxDepth = r.maxDepth;
      } else if (effectiveT === 2) {
        body = stage3Body;
      } else if (effectiveT === 3) {
        body = stage1Body;
      }
    } catch {
      continue;
    }
    if (body === null) continue;

    let header = `${ZFBA_MAGIC_PREFIX}v=1,sig=${sigil},h=${origHash.slice(0, 16)}]\n`;
    if (dict.length) {
      header += `@DICT{${dict.map(([k, v]) => `${k}:=${zfbaEscapeDictVal(v)}`).join(';')}}\n`;
    }
    const wire = header + body;
    let decoded;
    try {
      decoded = decodeZfbaLhc(wire).text;
    } catch {
      continue;
    }
    // Mandatory direct byte-for-byte equality + SHA-256 integrity proof (Critical Correction B)
    const decBuf = Buffer.from(decoded, 'utf8');
    const byteEq = decBuf.length === origBuf.length && Buffer.compare(decBuf, origBuf) === 0;
    const hashEq = zfbaSha256(decoded) === origHash;
    if (!byteEq || !hashEq) continue;

    // Authoritative full-payload token count & monotonicity gate (Critical Correction C)
    const finalTokens = zfbaCountTokens(wire);
    if (finalTokens < cleanTokens) {
      const saved = cleanTokens - finalTokens;
      return {
        payload: wire,
        canonical_content: canonical,
        report: {
          tokenizer: 'o200k_base_heuristic_js',
          raw_html_tokens: rawHtmlTok,
          extracted_content_tokens_before_phase_a: extractedBeforeTok,
          phase_a_bloat_removed_tokens: phaseARemoved,
          phase_a_quarantined_blocks: opts.phaseAQuarantined || 0,
          phase_a_dropped_blocks: opts.phaseADropped || 0,
          clean_content_tokens: cleanTokens,
          phase_b_final_payload_tokens: finalTokens,
          lossless_saved_tokens: saved,
          lossless_reduction_pct: Math.round((saved / Math.max(1, cleanTokens)) * 1000) / 10,
          total_reduction_vs_raw_pct: rawHtmlTok > 0 ? Math.round(((rawHtmlTok - finalTokens) / rawHtmlTok) * 1000) / 10 : 0,
          overhead_header_tokens: zfbaCountTokens(header),
          byte_equal_verified: true,
          digest_alg: 'sha256',
          digest_hex: origHash,
          digest_verified: true,
          attempted_tier: attemptedTier,
          emitted_tier: zfbaTierName((t === 0 && !opts.sharedBatchCands) ? 1 : t),
          max_alias_nesting_depth: maxDepth,
          bypass_raw: false,
          elapsed_ms: Date.now() - t0,
        },
        recovery_sidecar: [],
      };
    }
  }
  return makeRaw();
}

function runZfbaLhcOnHtml(html, queryAnchors = [], sameHostHashCounts = new Map(), opts = {}) {
  const rawHtmlTokens = zfbaCountTokens(html);
  const blocks = extractDomBlocks(html);
  const phaseA = phaseAFilterBlocks(blocks, queryAnchors, sameHostHashCounts);
  const extractedBeforeTokens = zfbaCountTokens(phaseA.extracted_before_phase_a);
  const enc = encodePhaseBLhc(phaseA.canonical_content, {
    ...opts,
    rawHtmlTokens,
    extractedBeforeTokens,
    phaseAQuarantined: phaseA.quarantined_blocks,
    phaseADropped: phaseA.dropped_blocks,
  });
  enc.recovery_sidecar = phaseA.recovery_sidecar;
  return enc;
}

function encodeBatchZfbaLhc(docs = [], opts = {}) {
  const limits = {
    maxInputBytes: opts.maxInputBytes ?? 2 * 1024 * 1024,
    batchArenaBytes: opts.batchArenaBytes ?? 64 * 1024 * 1024,
    maxSamStates: opts.maxSamStates ?? 262144,
    maxWorkingMemBytes: opts.maxWorkingMemBytes ?? 32 * 1024 * 1024,
  };
  const totalBytes = docs.reduce((a, d) => a + Buffer.byteLength(d || '', 'utf8'), 0);
  let sharedBatchCands = null;
  if (docs.length >= 2 && totalBytes <= limits.batchArenaBytes) {
    try {
      const joined = docs.join('\n\n');
      const { sigil } = zfbaSelectSigil(joined);
      sharedBatchCands = zfbaHarvestPhrases(joined, limits, sigil);
    } catch {
      sharedBatchCands = null;
    }
  }
  return docs.map((d) => encodePhaseBLhc(d, { ...opts, sharedBatchCands }));
}

// --- Lossless Reversible Compression (Honest SHA-256 Digest & Approx Tokenizer) ---
function approxTokens(s) {
  return Math.max(1, Math.ceil(String(s || '').length / 4));
}

function makeBypassCompression(raw, sha256Hex, rawTokens, t0) {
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
      digest_alg: 'sha256',
      sha256_hex: sha256Hex,
      tokenizer: 'approx_chars_div_4',
      round_trip_verified: true,
      bypassed_raw: true,
      rules_count: 0,
      tuples_count: 0,
      elapsed_ms: Date.now() - t0,
    },
  };
}

function compressLossless(raw) {
  const t0 = Date.now();
  const sha256Hex = crypto.createHash('sha256').update(raw, 'utf8').digest('hex');
  const rawTokens = approxTokens(raw);
  if (!raw || raw.length < 60) return makeBypassCompression(raw, sha256Hex, rawTokens, t0);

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

  if (!dict.length) return makeBypassCompression(raw, sha256Hex, rawTokens, t0);

  const dictStr = dict.map(([k, v]) => `${k}:=${v}`).join('|');
  const payload = `@ARIX4[${sigil}${escaped ? 'E' : ''}]\n@DICT{${dictStr}}\n${body}`;
  const verified = decompressLossless(payload) === raw;
  const compTokens = approxTokens(payload);
  if (!verified || compTokens >= rawTokens) return makeBypassCompression(raw, sha256Hex, rawTokens, t0);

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
      digest_alg: 'sha256',
      sha256_hex: sha256Hex,
      tokenizer: 'approx_chars_div_4',
      round_trip_verified: true,
      bypassed_raw: false,
      rules_count: dict.length,
      tuples_count: 0,
      elapsed_ms: Date.now() - t0,
    },
  };
}

function decompressLossless(payload, maxOutputBytes = MAX_FETCH_BYTES) {
  if (!payload || !payload.startsWith('@ARIX4[')) return payload || '';
  if (payload.startsWith('@ARIX4[R]\r\n')) return payload.slice('@ARIX4[R]\r\n'.length);
  if (payload.startsWith('@ARIX4[R]\n')) return payload.slice('@ARIX4[R]\n'.length);
  const nl = payload.indexOf('\n');
  if (nl === -1) return payload;
  const lineEnd = nl > 0 && payload[nl - 1] === '\r' ? nl - 1 : nl;
  const header = payload.slice('@ARIX4['.length, lineEnd - 1);
  const sigil = Array.from(header)[0];
  const escaped = header.includes('E');
  let rest = payload.slice(nl + 1);
  const rules = [];
  if (rest.startsWith('@DICT{')) {
    const mEnd = rest.match(/\}\r?\n/);
    if (mEnd && typeof mEnd.index === 'number') {
      const inner = rest.slice('@DICT{'.length, mEnd.index);
      for (const entry of inner.split('|')) {
        const sep = entry.indexOf(':=');
        if (sep !== -1) rules.push([entry.slice(0, sep), entry.slice(sep + 2)]);
      }
      rest = rest.slice(mEnd.index + mEnd[0].length);
    }
  }
  for (let i = rules.length - 1; i >= 0; i--) {
    const [key, val] = rules[i];
    if (!key) continue;
    const parts = rest.split(key);
    const expandedLen = rest.length + (parts.length - 1) * (val.length - key.length);
    if (expandedLen > maxOutputBytes) {
      throw new Error('DECOMPRESS_LIMIT_EXCEEDED');
    }
    rest = parts.join(val);
  }
  if (escaped && sigil) rest = rest.split(sigil + sigil).join(sigil);
  return rest;
}

// --- Operator-Aware & Language-Aware Keyless Search Surfaces (14+ Providers) ---
function parseRssItems(txt, provider) {
  const out = [];
  const itemRe = /<item\b[^>]*>([\s\S]*?)<\/item>/gi;
  let m;
  while ((m = itemRe.exec(txt)) !== null && out.length < 25) {
    const block = m[1];
    const title = decodeEntities((block.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1] || '').replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1').replace(/<[^>]+>/g, '')).trim();
    const link = decodeEntities((block.match(/<link[^>]*>([\s\S]*?)<\/link>/i)?.[1] || '').replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')).trim();
    const desc = decodeEntities((block.match(/<description[^>]*>([\s\S]*?)<\/description>/i)?.[1] || '').replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1').replace(/<[^>]+>/g, '')).trim();
    const pub = (block.match(/<pubDate[^>]*>([\s\S]*?)<\/pubDate>/i)?.[1] || '').trim() || null;
    if (link && title) out.push({ url: link, title, snippet: desc, providers: [provider], published_at: pub });
  }
  return out;
}

function parseDdgHtml(html) {
  const out = [];
  const re = /<a[^>]+class=["'][^"']*result__a[^"']*["'][^>]+href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let m;
  while ((m = re.exec(html)) !== null && out.length < 20) {
    const title = decodeEntities(m[2].replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();
    const href = decodeEntities(m[1]);
    if (href && title) out.push({ url: href, title, snippet: title, providers: ['ddg-html'], published_at: null });
  }
  return out;
}

function parseBingHtml(html) {
  const out = [];
  const blockRe = /<li[^>]+class=["'][^"']*b_algo[^"']*["'][^>]*>([\s\S]*?)<\/li>/gi;
  let m;
  while ((m = blockRe.exec(html)) !== null && out.length < 20) {
    const b = m[1];
    const aM = b.match(/<h2[^>]*>[\s\S]*?<a[^>]+href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/i);
    if (!aM) continue;
    const pM = b.match(/<p[^>]*>([\s\S]*?)<\/p>/i);
    const title = decodeEntities(aM[2].replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();
    const snippet = pM ? decodeEntities(pM[1].replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim() : '';
    if (aM[1] && title) out.push({ url: decodeEntities(aM[1]), title, snippet, providers: ['bing-html'], published_at: null });
  }
  return out;
}

function buildSearchSurfaces(ast, opts = {}) {
  const qRaw = encodeURIComponent(ast.rawQuery);
  const qClean = encodeURIComponent(ast.cleanedQuery || ast.rawQuery);
  const lang = ast.language || 'en';
  const regionSuffix = ast.regionCode ? `&cc=${ast.regionCode}` : '';
  const langSuffix = ast.language ? `&setlang=${ast.language}` : '';
  const hasFiletype = Boolean(ast.filetypeConstraint);
  const deep = String(opts.mode || '').toLowerCase() === 'deep';

  const surfaces = [
    {
      name: 'bing-rss',
      url: `https://www.bing.com/search?q=${qRaw}&format=rss${regionSuffix}${langSuffix}`,
      accept: 'application/rss+xml,application/xml,text/xml',
      parse: (txt) => parseRssItems(txt, 'bing-rss'),
    },
    {
      name: 'bing-html',
      url: `https://www.bing.com/search?q=${qRaw}&count=20${regionSuffix}${langSuffix}`,
      accept: 'text/html',
      parse: parseBingHtml,
    },
    {
      name: 'ddg-html',
      url: `https://html.duckduckgo.com/html/?q=${qRaw}`,
      accept: 'text/html',
      parse: parseDdgHtml,
    },
  ];

  // Google News RSS (language + region aware)
  if ((ast.intent.news >= 0.18 || ast.beforeDate || ast.afterDate) && !hasFiletype) {
    const geo = ast.regionCode
      ? `&hl=${lang}-${ast.regionCode.toUpperCase()}&gl=${ast.regionCode.toUpperCase()}&ceid=${ast.regionCode.toUpperCase()}:${lang}`
      : ast.language ? `&hl=${lang}` : '';
    const newsQ = ast.siteConstraints.length ? qRaw : qClean;
    surfaces.push({
      name: 'google-news',
      url: `https://news.google.com/rss/search?q=${newsQ}${geo}`,
      accept: 'application/rss+xml,application/xml,text/xml',
      parse: (txt) => parseRssItems(txt, 'google-news'),
    });
  }

  // Language-aware Wikipedia (capped at 5 unless site:wikipedia.org)
  const wikiLang = /^[a-z]{2,3}$/.test(lang) ? lang : 'en';
  if (!hasFiletype && siteAllows(ast, `${wikiLang}.wikipedia.org`)) {
    const srlimit = ast.siteConstraints.some((s) => s.includes('wikipedia.org')) ? 10 : 5;
    surfaces.push({
      name: 'wikipedia',
      url: `https://${wikiLang}.wikipedia.org/w/api.php?action=query&list=search&srsearch=${qClean}&srlimit=${srlimit}&format=json`,
      accept: 'application/json',
      parse: (txt) => {
        const d = JSON.parse(txt);
        return (d?.query?.search || []).map((i) => ({
          url: `https://${wikiLang}.wikipedia.org/wiki/${encodeURIComponent(i.title.replace(/ /g, '_'))}`,
          title: i.title,
          snippet: decodeEntities(String(i.snippet || '').replace(/<[^>]+>/g, '')),
          providers: ['wikipedia'],
          published_at: i.timestamp || null,
        }));
      },
    });
  }

  // HN Algolia (only when no site:/filetype: restriction)
  if (!hasFiletype && !ast.siteConstraints.length) {
    surfaces.push({
      name: 'hn-algolia',
      url: `https://hn.algolia.com/api/v1/search?query=${qClean}&hitsPerPage=10`,
      accept: 'application/json',
      parse: (txt) => {
        const d = JSON.parse(txt);
        return (d?.hits || [])
          .filter((h) => h.url && h.title)
          .map((h) => ({
            url: h.url,
            title: h.title,
            snippet: h.story_text ? decodeEntities(String(h.story_text).replace(/<[^>]+>/g, '')).slice(0, 220) : h.title,
            providers: ['hn-algolia'],
            published_at: h.created_at || null,
          }));
      },
    });
  }

  // Docs & Code surfaces (GitHub, MDN, StackExchange, Crates.io, npm)
  if ((ast.intent.docs_code >= 0.20 || deep || ast.siteConstraints.some((s) => /github\.com|mozilla\.org|stackoverflow\.com|crates\.io|npmjs\.com/.test(s))) && !hasFiletype) {
    if (siteAllows(ast, 'github.com')) {
      const ghQ = ast.codeLanguage ? encodeURIComponent(`${ast.cleanedQuery || ast.rawQuery} language:${ast.codeLanguage}`) : qClean;
      surfaces.push({
        name: 'github',
        url: `https://api.github.com/search/repositories?q=${ghQ}&per_page=10`,
        accept: 'application/json',
        parse: (txt) => (JSON.parse(txt)?.items || []).map((r) => ({
          url: r.html_url,
          title: r.full_name,
          snippet: r.description || r.full_name,
          providers: ['github'],
          published_at: r.updated_at || null,
        })),
      });
    }
    if (siteAllows(ast, 'developer.mozilla.org')) {
      surfaces.push({
        name: 'mdn',
        url: `https://developer.mozilla.org/api/v1/search?q=${qClean}&size=8`,
        accept: 'application/json',
        parse: (txt) => (JSON.parse(txt)?.documents || []).map((doc) => ({
          url: `https://developer.mozilla.org${doc.mdn_url}`,
          title: doc.title,
          snippet: doc.summary || '',
          providers: ['mdn'],
          published_at: null,
        })),
      });
    }
    if (siteAllows(ast, 'stackoverflow.com')) {
      surfaces.push({
        name: 'stackexchange',
        url: `https://api.stackexchange.com/2.3/search/advanced?order=desc&sort=relevance&q=${qClean}&site=stackoverflow&pagesize=8`,
        accept: 'application/json',
        parse: (txt) => (JSON.parse(txt)?.items || []).map((it) => ({
          url: it.link,
          title: decodeEntities(it.title || ''),
          snippet: `Stack Overflow Q&A (score ${it.score || 0}, ${it.answer_count || 0} answers)`,
          providers: ['stackexchange'],
          published_at: it.creation_date ? new Date(it.creation_date * 1000).toISOString().slice(0, 10) : null,
        })),
      });
    }
    if (siteAllows(ast, 'crates.io')) {
      surfaces.push({
        name: 'crates-io',
        url: `https://crates.io/api/v1/crates?q=${qClean}&per_page=6`,
        accept: 'application/json',
        parse: (txt) => (JSON.parse(txt)?.crates || []).map((c) => ({
          url: c.documentation || `https://crates.io/crates/${c.name}`,
          title: `Rust crate: ${c.name}`,
          snippet: c.description || '',
          providers: ['crates-io'],
          published_at: c.updated_at || null,
        })),
      });
    }
  }

  // Academic & PDF surfaces (arXiv, OpenAlex, Crossref)
  if (ast.intent.academic >= 0.20 || ast.intent.pdf >= 0.25 || deep) {
    if (siteAllows(ast, 'arxiv.org')) {
      surfaces.push({
        name: 'arxiv',
        url: `https://export.arxiv.org/api/query?search_query=all:${qClean}&start=0&max_results=12`,
        accept: 'application/atom+xml,application/xml',
        parse: (txt) => {
          const out = [];
          const re = /<entry>([\s\S]*?)<\/entry>/gi;
          let m;
          while ((m = re.exec(txt)) !== null && out.length < 12) {
            const e = m[1];
            const id = (e.match(/<id>([\s\S]*?)<\/id>/i)?.[1] || '').trim();
            const title = decodeEntities((e.match(/<title>([\s\S]*?)<\/title>/i)?.[1] || '').replace(/\s+/g, ' ').trim());
            const summary = decodeEntities((e.match(/<summary>([\s\S]*?)<\/summary>/i)?.[1] || '').replace(/\s+/g, ' ').trim());
            const pub = (e.match(/<published>([\s\S]*?)<\/published>/i)?.[1] || '').trim() || null;
            const url = ast.filetypeConstraint === 'pdf' ? id.replace('/abs/', '/pdf/') + '.pdf' : id;
            if (url && title) out.push({ url, title, snippet: summary.slice(0, 240), providers: ['arxiv'], published_at: pub });
          }
          return out;
        },
      });
    }
    if (!ast.siteConstraints.length) {
      surfaces.push({
        name: 'openalex',
        url: `https://api.openalex.org/works?search=${qClean}&per-page=10`,
        accept: 'application/json',
        parse: (txt) => (JSON.parse(txt)?.results || [])
          .filter((w) => w.open_access?.oa_url || w.primary_location?.landing_page_url || w.doi)
          .map((w) => ({
            url: (ast.filetypeConstraint === 'pdf' && w.open_access?.oa_url) || w.primary_location?.landing_page_url || w.doi,
            title: w.display_name || 'Research Work',
            snippet: w.display_name || '',
            providers: ['openalex'],
            published_at: w.publication_date || null,
          })),
      });
      surfaces.push({
        name: 'crossref',
        url: `https://api.crossref.org/works?query=${qClean}&rows=10`,
        accept: 'application/json',
        parse: (txt) => (JSON.parse(txt)?.message?.items || [])
          .filter((i) => i.URL && i.title?.[0])
          .map((i) => ({
            url: i.URL,
            title: i.title[0],
            snippet: i['container-title']?.[0] || i.title[0],
            providers: ['crossref'],
            published_at: i.published?.['date-parts']?.[0]?.join('-') || null,
          })),
      });
    }
  }

  return surfaces;
}

async function discoverKeyless(ast, opts = {}) {
  const surfaces = buildSearchSurfaces(ast, opts);
  const providerStats = {};
  const acceptLang = ast.language ? `${ast.language},en;q=0.5` : 'en-US,en;q=0.9';

  const settled = await Promise.allSettled(
    surfaces.map(async (s) => {
      const st0 = Date.now();
      try {
        const { res } = await safeFetch(s.url, { timeoutMs: 5000, accept: s.accept, acceptLanguage: acceptLang });
        if (!res.ok) {
          providerStats[s.name] = { ok: false, raw_count: 0, latency_ms: Date.now() - st0, status: res.status };
          return [];
        }
        const txt = await readTextCapped(res, 1024 * 1024);
        const items = s.parse(txt) || [];
        providerStats[s.name] = { ok: true, raw_count: items.length, latency_ms: Date.now() - st0 };
        return items;
      } catch (err) {
        providerStats[s.name] = { ok: false, raw_count: 0, latency_ms: Date.now() - st0, error: String(err.message || err).slice(0, 80) };
        return [];
      }
    })
  );

  const rawCandidates = [];
  for (const r of settled) {
    if (r.status === 'fulfilled' && Array.isArray(r.value)) {
      for (const c of r.value) rawCandidates.push(c);
    }
  }

  // Optional Common Crawl CDX when requested
  if (opts.includeCommonCrawl) {
    const cc0 = Date.now();
    try {
      const { res: collRes } = await safeFetch('https://index.commoncrawl.org/collinfo.json', { timeoutMs: 2500, accept: 'application/json' });
      if (collRes.ok) {
        const colls = JSON.parse(await readTextCapped(collRes, 256 * 1024));
        const cdxApi = colls?.[0]?.['cdx-api'];
        const pattern = ast.siteConstraints[0] ? `${ast.siteConstraints[0]}/*` : ast.coreTerms[0] ? `*.org/*${ast.coreTerms[0]}*` : null;
        if (cdxApi && pattern) {
          const { res: cdxRes } = await safeFetch(`${cdxApi}?url=${encodeURIComponent(pattern)}&output=json&filter=status:200&limit=10`, { timeoutMs: 2500 });
          if (cdxRes.ok) {
            const lines = (await readTextCapped(cdxRes, 256 * 1024)).split('\n').filter(Boolean);
            let added = 0;
            for (const line of lines.slice(0, 10)) {
              try {
                const row = JSON.parse(line);
                if (row.url) {
                  rawCandidates.push({
                    url: row.url,
                    title: new URL(row.url).pathname.replace(/[/_-]+/g, ' ').trim() || row.url,
                    snippet: `Common Crawl snapshot ${row.timestamp || ''}`,
                    providers: ['commoncrawl'],
                    published_at: row.timestamp ? `${row.timestamp.slice(0, 4)}-${row.timestamp.slice(4, 6)}-${row.timestamp.slice(6, 8)}` : null,
                  });
                  added++;
                }
              } catch {}
            }
            providerStats.commoncrawl = { ok: true, raw_count: added, latency_ms: Date.now() - cc0 };
          }
        }
      }
    } catch (err) {
      providerStats.commoncrawl = { ok: false, raw_count: 0, latency_ms: Date.now() - cc0, error: String(err.message || err).slice(0, 80) };
    }
  }

  return { rawCandidates, providerStats };
}

async function extractOne(rawUrl, compress = false, maxText = null, wantLinks = false) {
  const t0 = Date.now();
  try {
    const { res, finalUrl } = await safeFetch(rawUrl, { timeoutMs: 7500 });
    if (!res.ok) throw new Error(`HTTP_${res.status}`);
    const ct = (res.headers.get('content-type') || 'text/html').toLowerCase();
    let title = null;
    let description = null;
    let canonical_url = null;
    let published_at = null;
    let language = null;
    let headings = [];
    let text = '';
    let links = [];
    let method = 'serverless_text_extract';

    if (/^(image|audio|video|font)\/|application\/(octet-stream|zip|gzip|x-tar|x-rar|vnd\.ms-excel)/.test(ct)) {
      throw new Error(`UNSUPPORTED_BINARY_CONTENT_TYPE:${ct.split(';')[0]}`);
    }
    if (ct.includes('application/pdf')) {
      const buf = await readBufferCapped(res, MAX_FETCH_BYTES);
      const pdf = extractPdfPureNode(buf);
      title = pdf.title;
      published_at = pdf.published_at;
      text = pdf.text;
      language = text ? extractLanguageFromHtml('', text) : null;
      method = 'serverless_pdf_native_flate';
    } else {
      const raw = await readTextCapped(res, MAX_FETCH_BYTES);
      if (ct.includes('html') || ct.includes('xhtml')) {
        const ext = extractHtmlClean(raw);
        title = ext.title;
        description = ext.description;
        canonical_url = ext.canonical_url;
        published_at = ext.published_at;
        language = ext.language;
        headings = ext.headings;
        text = ext.text;
        method = 'serverless_html_extract';
        if (wantLinks) links = extractSameOriginLinks(raw, finalUrl);
      } else {
        text = raw;
        language = text ? detectQueryLanguage(text.slice(0, 1500)) : null;
      }
    }

    if (maxText && text.length > maxText) text = text.slice(0, maxText);
    const words = text ? text.split(/\s+/).filter(Boolean).length : 0;
    const comp = compress && text ? compressLossless(text) : null;

    return {
      page: {
        ok: words > 0,
        url: rawUrl,
        final_url: finalUrl,
        title,
        description,
        canonical_url,
        published_at,
        language,
        headings,
        content_type: ct,
        text,
        compressed_text: comp ? comp.compressed_payload : null,
        compression: comp ? comp.compression : null,
        word_count: words,
        character_count: text.length,
        source_bytes: Buffer.byteLength(text, 'utf8'),
        quality: words >= 60 ? 85 : words >= 15 ? 65 : words > 0 ? 40 : 0,
        method: words > 0 ? method : 'failed',
        latency_ms: Date.now() - t0,
        citation_spans: computeSpans(text),
        warnings: words === 0 ? ['empty_extracted_text'] : [],
        error: words === 0 ? { code: 'EMPTY_EXTRACTION', message: 'Page yielded 0 readable words', retryable: false } : null,
      },
      links,
    };
  } catch (err) {
    return {
      page: {
        ok: false,
        url: rawUrl,
        final_url: rawUrl,
        title: null,
        description: null,
        canonical_url: null,
        published_at: null,
        headings: [],
        content_type: null,
        text: null,
        word_count: 0,
        character_count: 0,
        source_bytes: 0,
        quality: 0,
        method: 'failed',
        latency_ms: Date.now() - t0,
        citation_spans: [],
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
    if (total > 1024 * 1024) {
      const err = new Error('PAYLOAD_TOO_LARGE');
      err.statusCode = 413;
      throw err;
    }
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
          { name: 'arix_search_and_extract', description: 'Search the web with full operator enforcement and BM25F+MMR ranking', inputSchema: { type: 'object', properties: { query: { type: 'string' }, count: { type: 'integer' } }, required: ['query'] } },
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
      const verbose = Boolean(args.verbose || args.debug || args.ai_minimal === false || args.format === 'full');
      const doCompress = verbose ? Boolean(args.compress) : true;
      const urls = Array.isArray(args.urls) ? args.urls.slice(0, 40) : [];
      const res = await runPool(urls, EXTRACT_CONCURRENCY, async (u) => (await extractOne(u, doCompress)).page);
      const payload = verbose
        ? { ok: true, results: res }
        : res.map((r) => ({ url: r.final_url || r.url, content: r.compressed_text || r.text || '' }));
      return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify(payload) }], isError: false } };
    }
    if (name === 'arix_search_and_extract') {
      const verbose = Boolean(args.verbose || args.debug || args.ai_minimal === false || args.format === 'full');
      const doCompress = verbose ? Boolean(args.compress) : true;
      const ast = parseQueryAst(String(args.query || ''));
      const { rawCandidates } = await discoverKeyless(ast);
      const lim = Math.min(Math.max(Number(args.count) || 5, 1), args.deep ? 180 : 40);
      const gate = applyPreCrawlGatekeeper(ast, rawCandidates, lim);
      const extracted = await runPool(gate.qualified.slice(0, lim), EXTRACT_CONCURRENCY, async (c) => {
        const { page } = await extractOne(c.url, doCompress, 8000, false);
        return { cand: c, page };
      });
      if (verbose) {
        return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify({ ok: true, results: extracted.map((x) => x.page) }) }], isError: false } };
      }
      const lean = extracted.map(({ cand, page }) => ({
        url: page.final_url || cand.url,
        content: (page.ok && (page.compressed_text || page.text)) ? (page.compressed_text || page.text) : (cand.snippet || cand.title || ''),
      }));
      return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify(lean) }], isError: false } };
    }
    if (name === 'arix_crawl') {
      const verbose = Boolean(args.verbose || args.debug || args.ai_minimal === false || args.format === 'full');
      const doCompress = verbose ? Boolean(args.compress) : true;
      const seed = String(args.url || '').trim();
      const rawD = Number(args.max_depth);
      const maxDepth = args.max_depth !== undefined && Number.isFinite(rawD) ? Math.min(Math.max(Math.trunc(rawD), 0), 3) : 1;
      const maxPages = Math.min(Math.max(Number(args.max_pages) || 10, 1), FREE_PLAN_LIMITS.crawlMaxPages);
      const queue = [{ url: seed, depth: 0 }];
      const visited = new Set([seed]);
      const pages = [];
      const deadline = Date.now() + 8000;
      while (queue.length && pages.length < maxPages && Date.now() < deadline) {
        const { url, depth } = queue.shift();
        const { page, links } = await extractOne(url, doCompress, null, depth < maxDepth);
        pages.push({ depth, page });
        if (page.ok && depth < maxDepth) {
          for (const l of links) {
            if (visited.size >= maxPages * 3) break;
            if (!visited.has(l)) { visited.add(l); queue.push({ url: l, depth: depth + 1 }); }
          }
        }
      }
      const payload = verbose
        ? { ok: pages.some((p) => p.page.ok), pages }
        : pages.map((p) => ({ url: p.page.final_url || p.page.url, content: p.page.compressed_text || p.page.text || '' }));
      return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify(payload) }], isError: false } };
    }
    return { jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown tool: ${name}` } };
  }
  return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } };
}


// ============================================================================
// ARIX FREE TIER: UPSTASH REDIS REST + IN-MEMORY FALLBACK, NO-OTP AUTH,
// INSTANT API KEYS, RATE LIMITING, ANALYTICS & AI-MINIMAL OUTPUT
// ============================================================================

const FREE_PLAN_LIMITS = {
  month: 5000,
  day: 250,
  minute: null, // Burst rate limit removed (unlimited req/min; daily & monthly quotas still apply)
  maxActiveKeys: 2,
  maxSignupsPerIpDay: 3,
  maxUrlsDefault: 40,
  maxUrlsDeep: 180,
  deepCost: 3,
  crawlMaxPages: 25,
  sessionTtlSecs: 7 * 24 * 3600,
};

const DISPOSABLE_EMAIL_DOMAINS = new Set([
  'mailinator.com', 'guerrillamail.com', 'guerrillamail.net', 'guerrillamail.org',
  'guerrillamail.biz', 'sharklasers.com', 'grr.la', 'guerrillamailblock.com',
  '10minutemail.com', '10minutemail.net', 'tempmail.com', 'temp-mail.org',
  'temp-mail.io', 'yopmail.com', 'yopmail.fr', 'yopmail.net', 'trashmail.com',
  'trashmail.net', 'trashmail.me', 'getnada.com', 'nada.email', 'dispostable.com',
  'throwawaymail.com', 'maildrop.cc', 'fakeinbox.com', 'mohmal.com', 'burnermail.io',
  'mailnesia.com', 'mintemail.com', 'mytemp.email', 'tempr.email', 'discard.email',
  'spambog.com', 'spamgourmet.com', 'mailcatch.com', 'getairmail.com', 'inboxbear.com',
  'mailinator2.com', 'mailtothis.com', 'meltmail.com', 'mt2015.com', 'nowmymail.com',
  'sharklasers.com', 'spam4.me', 'spambox.us', 'tempinbox.com', 'tempmailo.com',
  'tmpmail.org', 'tmpmail.net', 'wegwerfmail.de', 'emailondeck.com', 'moakt.com',
  'tmail.ws', 'harakirimail.com', 'mailtemp.info', 'crazymailing.com',
]);

// In-memory TTL store fallback (used automatically when UPSTASH_REDIS_REST_URL is unset)
const _memStore = new Map(); // key -> { type: 'str'|'list'|'hash', val, exp: ms|null }

function _memPurgeIfExpired(k) {
  const entry = _memStore.get(k);
  if (!entry) return null;
  if (entry.exp !== null && Date.now() >= entry.exp) {
    _memStore.delete(k);
    return null;
  }
  return entry;
}

function _memExec(cmd) {
  const op = String(cmd[0] || '').toUpperCase();
  const key = String(cmd[1] || '');
  if (op === 'GET') {
    const e = _memPurgeIfExpired(key);
    return e && e.type === 'str' ? e.val : null;
  }
  if (op === 'SET') {
    const val = String(cmd[2] ?? '');
    let exSecs = null;
    let nx = false;
    for (let i = 3; i < cmd.length; i++) {
      const f = String(cmd[i]).toUpperCase();
      if (f === 'EX' && cmd[i + 1] !== undefined) { exSecs = Number(cmd[++i]); }
      else if (f === 'NX') { nx = true; }
    }
    if (nx && _memPurgeIfExpired(key)) return null;
    _memStore.set(key, { type: 'str', val, exp: exSecs ? Date.now() + exSecs * 1000 : null });
    return 'OK';
  }
  if (op === 'DEL') {
    let deleted = 0;
    for (let i = 1; i < cmd.length; i++) {
      if (_memStore.delete(String(cmd[i]))) deleted++;
    }
    return deleted;
  }
  if (op === 'INCR' || op === 'INCRBY') {
    const delta = op === 'INCR' ? 1 : Number(cmd[2] || 0);
    const e = _memPurgeIfExpired(key);
    const cur = e && e.type === 'str' ? Number(e.val) || 0 : 0;
    const next = cur + delta;
    _memStore.set(key, { type: 'str', val: String(next), exp: e ? e.exp : null });
    return next;
  }
  if (op === 'EXPIRE') {
    const secs = Number(cmd[2] || 0);
    const e = _memPurgeIfExpired(key);
    if (!e) return 0;
    e.exp = Date.now() + secs * 1000;
    return 1;
  }
  if (op === 'LPUSH') {
    let e = _memPurgeIfExpired(key);
    if (!e || e.type !== 'list') { e = { type: 'list', val: [], exp: null }; _memStore.set(key, e); }
    for (let i = 2; i < cmd.length; i++) e.val.unshift(String(cmd[i]));
    return e.val.length;
  }
  if (op === 'LTRIM') {
    const e = _memPurgeIfExpired(key);
    if (!e || e.type !== 'list') return 'OK';
    const start = Number(cmd[2] || 0);
    const stop = Number(cmd[3] ?? -1);
    const end = stop < 0 ? e.val.length + stop + 1 : stop + 1;
    e.val = e.val.slice(Math.max(0, start), Math.max(0, end));
    return 'OK';
  }
  if (op === 'LRANGE') {
    const e = _memPurgeIfExpired(key);
    if (!e || e.type !== 'list') return [];
    const start = Number(cmd[2] || 0);
    const stop = Number(cmd[3] ?? -1);
    const end = stop < 0 ? e.val.length + stop + 1 : stop + 1;
    return e.val.slice(Math.max(0, start), Math.max(0, end));
  }
  if (op === 'HINCRBY') {
    const field = String(cmd[2] || '');
    const delta = Number(cmd[3] || 0);
    let e = _memPurgeIfExpired(key);
    if (!e || e.type !== 'hash') { e = { type: 'hash', val: {}, exp: null }; _memStore.set(key, e); }
    const next = (Number(e.val[field]) || 0) + delta;
    e.val[field] = String(next);
    return next;
  }
  if (op === 'HGETALL') {
    const e = _memPurgeIfExpired(key);
    if (!e || e.type !== 'hash') return [];
    const out = [];
    for (const [k, v] of Object.entries(e.val)) out.push(k, v);
    return out;
  }
  return null;
}

function isUpstashConfigured() {
  return Boolean((process.env.UPSTASH_REDIS_REST_URL || '').trim() && (process.env.UPSTASH_REDIS_REST_TOKEN || '').trim());
}

async function storePipeline(commands) {
  if (!commands.length) return [];
  if (!isUpstashConfigured()) {
    return commands.map((cmd) => _memExec(cmd));
  }
  const baseUrl = (process.env.UPSTASH_REDIS_REST_URL || '').trim().replace(/\/+$/, '');
  const token = (process.env.UPSTASH_REDIS_REST_TOKEN || '').trim();
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 5000);
  try {
    const resp = await fetch(`${baseUrl}/pipeline`, {
      method: 'POST',
      signal: ctrl.signal,
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(commands),
    });
    if (!resp.ok) throw new Error(`UPSTASH_HTTP_${resp.status}`);
    const data = await resp.json();
    if (!Array.isArray(data)) throw new Error('UPSTASH_BAD_RESPONSE');
    return data.map((item) => {
      if (item && typeof item === 'object' && item.error) {
        throw new Error(`UPSTASH_CMD_ERROR: ${item.error}`);
      }
      return item && typeof item === 'object' && 'result' in item ? item.result : null;
    });
  } finally {
    clearTimeout(timer);
  }
}

async function storeCmd(...cmd) {
  const [res] = await storePipeline([cmd]);
  return res;
}

function hashSha256(str) {
  return crypto.createHash('sha256').update(String(str), 'utf8').digest('hex');
}

function hashPasswordScrypt(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 32, { N: 16384, r: 8, p: 1 }).toString('hex');
  return `scrypt$16384$8$1$${salt}$${derived}`;
}

function verifyPasswordScrypt(password, stored) {
  try {
    const parts = String(stored || '').split('$');
    if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
    const N = Number(parts[1]), r = Number(parts[2]), p = Number(parts[3]);
    const salt = parts[4];
    const expected = Buffer.from(parts[5], 'hex');
    const actual = crypto.scryptSync(password, salt, expected.length, { N, r, p });
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

function generateApiKey() {
  const raw = `arix_live_${crypto.randomBytes(32).toString('base64url')}`;
  return { raw, hash: hashSha256(raw), prefix: raw.slice(0, 18) };
}

function generateSessionToken() {
  const raw = `arix_sess_${crypto.randomBytes(32).toString('base64url')}`;
  return { raw, hash: hashSha256(raw) };
}

function normalizeEmail(raw) {
  const email = String(raw || '').trim().toLowerCase();
  if (!email || email.length > 254) return null;
  if (!/^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(email)) return null;
  return email;
}

function isDisposableEmail(email) {
  const domain = String(email || '').split('@')[1] || '';
  if (!domain) return true;
  if (DISPOSABLE_EMAIL_DOMAINS.has(domain)) return true;
  const parts = domain.split('.');
  if (parts.length > 2 && DISPOSABLE_EMAIL_DOMAINS.has(parts.slice(-2).join('.'))) return true;
  return false;
}

function getClientIp(req) {
  const trustProxy = Boolean(process.env.VERCEL) || String(process.env.ARIX_TRUST_PROXY || '').toLowerCase() === 'true';
  if (trustProxy) {
    const vff = req.headers['x-vercel-forwarded-for'];
    const xff = req.headers['x-forwarded-for'];
    const realIp = req.headers['x-real-ip'];
    const raw = (Array.isArray(vff) ? vff[0] : vff)
      || (Array.isArray(xff) ? xff[0] : xff)
      || (Array.isArray(realIp) ? realIp[0] : realIp)
      || req.socket?.remoteAddress
      || '127.0.0.1';
    return String(raw).split(',')[0].trim().slice(0, 64) || '127.0.0.1';
  }
  const sock = req.socket?.remoteAddress || '127.0.0.1';
  return String(sock).trim().slice(0, 64) || '127.0.0.1';
}

function utcTimeKeys(now = new Date()) {
  const iso = now.toISOString(); // YYYY-MM-DDTHH:mm:ss.sssZ
  const month = iso.slice(0, 7); // YYYY-MM
  const day = iso.slice(0, 10); // YYYY-MM-DD
  const minute = `${iso.slice(0, 4)}${iso.slice(5, 7)}${iso.slice(8, 10)}${iso.slice(11, 13)}${iso.slice(14, 16)}`; // YYYYMMDDHHmm
  const secsToNextMin = Math.max(1, 60 - now.getUTCSeconds());
  const nextDay = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1);
  const secsToNextDay = Math.max(1, Math.ceil((nextDay - now.getTime()) / 1000));
  const nextMonth = Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1);
  const secsToNextMonth = Math.max(1, Math.ceil((nextMonth - now.getTime()) / 1000));
  return { month, day, minute, secsToNextMin, secsToNextDay, secsToNextMonth };
}

function parseCookies(req) {
  const raw = String(req.headers?.cookie || '');
  const out = {};
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) { try { out[k] = decodeURIComponent(v); } catch { out[k] = v; } }
  }
  return out;
}

function setSessionCookie(req, res, rawToken, clear = false) {
  const isHttps = String(req.headers['x-forwarded-proto'] || '').includes('https') || Boolean(process.env.VERCEL);
  const parts = [
    `arix_session=${clear ? '' : encodeURIComponent(rawToken)}`,
    'HttpOnly',
    'SameSite=Lax',
    'Path=/',
    `Max-Age=${clear ? 0 : FREE_PLAN_LIMITS.sessionTtlSecs}`,
  ];
  if (isHttps) parts.push('Secure');
  res.setHeader('Set-Cookie', parts.join('; '));
}

function extractRawCredentials(req) {
  const authHdr = String(req.headers['authorization'] || '').trim();
  const xApiKey = String(req.headers['x-api-key'] || '').trim();
  let apiKey = null;
  let sessionToken = null;
  if (xApiKey) apiKey = xApiKey;
  if (/^Bearer\s+/i.test(authHdr)) {
    const tok = authHdr.replace(/^Bearer\s+/i, '').trim();
    if (tok.startsWith('arix_sess_')) sessionToken = tok;
    else if (!apiKey && tok) apiKey = tok;
  }
  if (!sessionToken) {
    const cookies = parseCookies(req);
    if (cookies.arix_session) sessionToken = cookies.arix_session;
  }
  return { apiKey, sessionToken };
}

async function resolveAuthenticatedUser(req) {
  const { apiKey, sessionToken } = extractRawCredentials(req);
  if (sessionToken) {
    const sessRaw = await storeCmd('GET', `sess:${hashSha256(sessionToken)}`);
    if (sessRaw) {
      try {
        const sess = JSON.parse(sessRaw);
        const userRaw = await storeCmd('GET', `user:${sess.email}`);
        if (userRaw) return { user: JSON.parse(userRaw), authType: 'session', keyHash: null };
      } catch {}
    }
  }
  if (apiKey) {
    const kh = hashSha256(apiKey);
    const keyRaw = await storeCmd('GET', `key:${kh}`);
    if (keyRaw) {
      try {
        const kObj = JSON.parse(keyRaw);
        if (!kObj.revoked) {
          const userRaw = await storeCmd('GET', `user:${kObj.email}`);
          if (userRaw) return { user: JSON.parse(userRaw), authType: 'api_key', keyHash: kh, keyRecord: kObj };
        }
      } catch {}
    }
  }
  return null;
}

function parseRedisHash(raw) {
  if (!raw) return {};
  if (Array.isArray(raw)) {
    const obj = {};
    for (let i = 0; i < raw.length - 1; i += 2) obj[raw[i]] = raw[i + 1];
    return obj;
  }
  if (typeof raw === 'object') return raw;
  return {};
}

function setRateLimitHeaders(res, rl) {
  if (!rl) return;
  res.setHeader('X-RateLimit-Limit-Month', String(FREE_PLAN_LIMITS.month));
  res.setHeader('X-RateLimit-Remaining-Month', String(Math.max(0, FREE_PLAN_LIMITS.month - rl.usedMonth)));
  res.setHeader('X-RateLimit-Limit-Day', String(FREE_PLAN_LIMITS.day));
  res.setHeader('X-RateLimit-Remaining-Day', String(Math.max(0, FREE_PLAN_LIMITS.day - rl.usedDay)));
  if (FREE_PLAN_LIMITS.minute) {
    res.setHeader('X-RateLimit-Limit-Minute', String(FREE_PLAN_LIMITS.minute));
    res.setHeader('X-RateLimit-Remaining-Minute', String(Math.max(0, FREE_PLAN_LIMITS.minute - (rl.usedMin || 0))));
  }
}

async function authenticateAndRateLimitApiKey(req, res, cost = 1) {
  const { apiKey } = extractRawCredentials(req);
  if (!apiKey) {
    if (String(process.env.ARIX_REQUIRE_API_KEY || '').toLowerCase() === 'true') {
      res.status(401).json({
        ok: false,
        error: {
          code: 'API_KEY_REQUIRED',
          message: 'API key required. Sign up at /developers and send Authorization: Bearer arix_live_... or x-api-key.',
        },
      });
      return { blocked: true };
    }
    return { blocked: false, apiAuth: null };
  }

  const keyHash = hashSha256(apiKey);
  const keyRaw = await storeCmd('GET', `key:${keyHash}`);
  if (!keyRaw) {
    res.status(401).json({ ok: false, error: { code: 'INVALID_API_KEY', message: 'Invalid API key' } });
    return { blocked: true };
  }
  let keyRec;
  try { keyRec = JSON.parse(keyRaw); } catch {
    res.status(401).json({ ok: false, error: { code: 'INVALID_API_KEY', message: 'Corrupt API key record' } });
    return { blocked: true };
  }
  if (keyRec.revoked) {
    res.status(401).json({ ok: false, error: { code: 'API_KEY_REVOKED', message: 'This API key has been revoked' } });
    return { blocked: true };
  }

  const tk = utcTimeKeys();
  const dayKey = `rl:day:${keyRec.userId}:${tk.day}`;
  const monKey = `rl:mon:${keyRec.userId}:${tk.month}`;

  const [usedDayRaw, , usedMonRaw] = await storePipeline([
    ['INCRBY', dayKey, cost],
    ['EXPIRE', dayKey, 172800],
    ['INCRBY', monKey, cost],
    ['EXPIRE', monKey, 3456000],
  ]);

  const usedMin = 0;
  const usedDay = Number(usedDayRaw) || 0;
  const usedMonth = Number(usedMonRaw) || 0;

  let exceededScope = null;
  let retryAfter = 0;
  if (usedMonth > FREE_PLAN_LIMITS.month) { exceededScope = 'month'; retryAfter = tk.secsToNextMonth; }
  else if (usedDay > FREE_PLAN_LIMITS.day) { exceededScope = 'day'; retryAfter = tk.secsToNextDay; }

  if (exceededScope) {
    // Roll back counters so rejected 429 calls do not consume user quota
    await storePipeline([
      ['INCRBY', dayKey, -cost],
      ['INCRBY', monKey, -cost],
    ]).catch(() => {});
    setRateLimitHeaders(res, {
      usedMin: 0,
      usedDay: Math.max(0, usedDay - cost),
      usedMonth: Math.max(0, usedMonth - cost),
    });
    res.setHeader('Retry-After', String(retryAfter));
    res.status(429).json({
      ok: false,
      error: {
        code: 'RATE_LIMIT_EXCEEDED',
        scope: exceededScope,
        retry_after_secs: retryAfter,
      },
    });
    return { blocked: true };
  }

  const rl = { usedMin, usedDay, usedMonth };
  setRateLimitHeaders(res, rl);
  return { blocked: false, apiAuth: { keyHash, keyRec, cost, rl, rlKeys: { dayKey, monKey } } };
}

async function rollbackQuota(apiAuth) {
  if (!apiAuth || !apiAuth.rlKeys || !apiAuth.cost) return;
  const { dayKey, monKey } = apiAuth.rlKeys;
  const c = apiAuth.cost;
  await storePipeline([
    ['INCRBY', dayKey, -c],
    ['INCRBY', monKey, -c],
  ]).catch(() => {});
}

async function recordUsageAnalytics(apiAuth, meta) {
  if (!apiAuth || !apiAuth.keyRec) return;
  try {
    const tk = utcTimeKeys();
    const uid = apiAuth.keyRec.userId;
    const ep = String(meta.endpoint || '/v1/unknown');
    const cost = Number(apiAuth.cost || 1);
    const lat = Math.max(0, Math.round(Number(meta.latencyMs || 0)));
    const tokSaved = Math.max(0, Math.round(Number(meta.tokensSaved || 0)));
    const ok = Number(meta.status || 200) < 400;
    const logEntry = JSON.stringify({
      ts: new Date().toISOString(),
      endpoint: ep,
      status: Number(meta.status || 200),
      cost,
      latency_ms: lat,
      urls_count: meta.urlsCount ?? null,
      tokens_saved: tokSaved,
      ai_minimal: Boolean(meta.aiMinimal),
    });
    const dayStatsKey = `stats:day:${uid}:${tk.day}`;
    const epStatsKey = `stats:ep:${uid}`;
    const logsKey = `logs:${uid}`;
    const keyCountKey = `stats:key:${apiAuth.keyHash}`;
    await storePipeline([
      ['HINCRBY', dayStatsKey, 'requests', 1],
      ['HINCRBY', dayStatsKey, 'tokens_saved', tokSaved],
      ['EXPIRE', dayStatsKey, 3456000],
      ['HINCRBY', epStatsKey, `${ep}|req`, 1],
      ['HINCRBY', epStatsKey, `${ep}|credits`, cost],
      ['HINCRBY', epStatsKey, `${ep}|lat`, lat],
      ['HINCRBY', epStatsKey, `${ep}|tok`, tokSaved],
      ['HINCRBY', epStatsKey, ok ? `${ep}|ok` : `${ep}|err`, 1],
      ['EXPIRE', epStatsKey, 3456000],
      ['INCRBY', keyCountKey, 1],
      ['EXPIRE', keyCountKey, 3456000],
      ['LPUSH', logsKey, logEntry],
      ['LTRIM', logsKey, 0, 24],
      ['EXPIRE', logsKey, 3456000],
    ]);
  } catch {
    // Non-fatal analytics write
  }
}

function wantsAiMinimal(req, parsedUrl, body, hasApiKey) {
  if (body?.verbose === true || body?.debug === true) return false;
  if (parsedUrl.searchParams.get('verbose') === 'true' || parsedUrl.searchParams.get('debug') === 'true') return false;
  if (body?.ai_minimal === false || body?.format === 'full' || parsedUrl.searchParams.get('format') === 'full') return false;
  if (
    body?.ai_minimal === true
    || body?.format === 'ai'
    || parsedUrl.searchParams.get('format') === 'ai'
    || parsedUrl.searchParams.get('ai_minimal') === 'true'
    || String(req.headers['x-arix-mode'] || '').toLowerCase() === 'ai'
  ) {
    return true;
  }
  return Boolean(hasApiKey);
}

async function handleAuthOrUsageRoute(req, res, pathname) {
  // GET /v1/usage
  if (pathname === '/v1/usage') {
    if (req.method !== 'GET') {
      return res.status(405).json({ ok: false, error: { code: 'METHOD_NOT_ALLOWED', message: 'Use GET for /v1/usage' } });
    }
    const auth = await resolveAuthenticatedUser(req);
    if (!auth) {
      return res.status(401).json({ ok: false, error: { code: 'UNAUTHORIZED', message: 'Sign in or provide a valid API key' } });
    }
    const user = auth.user;
    const tk = utcTimeKeys();
    const keyHashes = Array.isArray(user.keyHashes) ? user.keyHashes : [];

    // Build 14-day UTC date list
    const days = [];
    for (let i = 13; i >= 0; i--) {
      const d = new Date(Date.now() - i * 86400000);
      days.push(d.toISOString().slice(0, 10));
    }

    const cmds = [
      ['GET', `rl:mon:${user.id}:${tk.month}`],
      ['GET', `rl:day:${user.id}:${tk.day}`],
      ['GET', `rl:min:${user.id}:${tk.minute}`],
      ['HGETALL', `stats:ep:${user.id}`],
      ['LRANGE', `logs:${user.id}`, 0, 24],
    ];
    for (const kh of keyHashes) {
      cmds.push(['GET', `key:${kh}`]);
      cmds.push(['GET', `stats:key:${kh}`]);
    }
    for (const d of days) {
      cmds.push(['HGETALL', `stats:day:${user.id}:${d}`]);
    }

    const results = await storePipeline(cmds);
    const usedMonth = Math.max(0, Number(results[0]) || 0);
    const usedDay = Math.max(0, Number(results[1]) || 0);
    const usedMin = Math.max(0, Number(results[2]) || 0);
    const epHash = parseRedisHash(results[3]);
    const rawLogs = Array.isArray(results[4]) ? results[4] : [];

    let idx = 5;
    const keys = [];
    for (const kh of keyHashes) {
      const kRaw = results[idx++];
      const kReqs = Number(results[idx++]) || 0;
      if (kRaw) {
        try {
          const ko = JSON.parse(kRaw);
          keys.push({
            prefix: ko.prefix,
            revoked: Boolean(ko.revoked),
            requests: kReqs,
            createdAt: ko.createdAt || null,
          });
        } catch {}
      }
    }

    const dailyHistory = [];
    for (const d of days) {
      const dh = parseRedisHash(results[idx++]);
      dailyHistory.push({
        date: d,
        requests: Number(dh.requests) || 0,
        tokens_saved: Number(dh.tokens_saved) || 0,
      });
    }

    const epMap = new Map();
    let totalLat = 0, totalReqs = 0, successCount = 0, errorCount = 0, tokensSavedTotal = 0;
    for (const [k, v] of Object.entries(epHash)) {
      const sep = k.lastIndexOf('|');
      if (sep <= 0) continue;
      const ep = k.slice(0, sep);
      const metric = k.slice(sep + 1);
      const num = Number(v) || 0;
      if (!epMap.has(ep)) epMap.set(ep, { endpoint: ep, requests: 0, credits: 0, lat: 0, tokens_saved: 0, ok: 0, err: 0 });
      const row = epMap.get(ep);
      if (metric === 'req') { row.requests = num; totalReqs += num; }
      else if (metric === 'credits') row.credits = num;
      else if (metric === 'lat') { row.lat = num; totalLat += num; }
      else if (metric === 'tok') { row.tokens_saved = num; tokensSavedTotal += num; }
      else if (metric === 'ok') { row.ok = num; successCount += num; }
      else if (metric === 'err') { row.err = num; errorCount += num; }
    }
    const endpointBreakdown = [...epMap.values()]
      .map((r) => ({
        endpoint: r.endpoint,
        requests: r.requests,
        credits: r.credits,
        avg_latency_ms: r.requests > 0 ? Math.round(r.lat / r.requests) : 0,
        tokens_saved: r.tokens_saved,
      }))
      .sort((a, b) => b.requests - a.requests);

    const recentLogs = rawLogs.map((s) => { try { return JSON.parse(s); } catch { return null; } }).filter(Boolean);

    return res.status(200).json({
      ok: true,
      email: user.email,
      plan: user.plan || 'free',
      storage_backend: isUpstashConfigured() ? 'upstash-redis' : 'memory-fallback',
      quota: {
        used_month: usedMonth,
        limit_month: FREE_PLAN_LIMITS.month,
        remaining_month: Math.max(0, FREE_PLAN_LIMITS.month - usedMonth),
        reset_month_utc: tk.month,
        used_today: usedDay,
        limit_today: FREE_PLAN_LIMITS.day,
        remaining_today: Math.max(0, FREE_PLAN_LIMITS.day - usedDay),
        used_minute: usedMin,
        limit_minute: FREE_PLAN_LIMITS.minute,
        remaining_minute: FREE_PLAN_LIMITS.minute ? Math.max(0, FREE_PLAN_LIMITS.minute - usedMin) : null,
      },
      analytics: {
        avg_latency_ms: totalReqs > 0 ? Math.round(totalLat / totalReqs) : 0,
        tokens_saved_total: tokensSavedTotal,
        success_count: successCount,
        error_count: errorCount,
        daily_history: dailyHistory,
        endpoint_breakdown: endpointBreakdown,
        recent_logs: recentLogs,
      },
      keys,
    });
  }

  if (req.method !== 'POST') {
    return res.status(405).json({ ok: false, error: { code: 'METHOD_NOT_ALLOWED', message: 'Use POST for this auth endpoint' } });
  }

  let body;
  try {
    body = await readJsonBody(req);
  } catch (err) {
    if (err && err.statusCode === 413) {
      return res.status(413).json({ ok: false, error: { code: 'PAYLOAD_TOO_LARGE', message: 'Request body exceeds 1 MB limit' } });
    }
    return res.status(400).json({ ok: false, error: { code: 'INVALID_BODY', message: 'Invalid JSON request body' } });
  }

  // POST /v1/auth/signup
  if (pathname === '/v1/auth/signup') {
    const email = normalizeEmail(body.email);
    const password = String(body.password || '');
    if (!email) {
      return res.status(400).json({ ok: false, error: { code: 'INVALID_EMAIL', message: 'Provide a valid email address' } });
    }
    if (isDisposableEmail(email)) {
      return res.status(400).json({ ok: false, error: { code: 'DISPOSABLE_EMAIL_BLOCKED', message: 'Disposable email domains are not allowed on the free tier' } });
    }
    if (password.length < 8 || password.length > 128) {
      return res.status(400).json({ ok: false, error: { code: 'WEAK_PASSWORD', message: 'Password must be between 8 and 128 characters' } });
    }

    const existing = await storeCmd('GET', `user:${email}`);
    if (existing) {
      return res.status(409).json({ ok: false, error: { code: 'EMAIL_EXISTS', message: 'An account with this email already exists. Please sign in.' } });
    }

    const ip = getClientIp(req);
    const tk = utcTimeKeys();
    const ipKey = `signup_ip:${ip}:${tk.day}`;
    const [ipCount] = await storePipeline([
      ['INCR', ipKey],
      ['EXPIRE', ipKey, 86400],
    ]);
    if (Number(ipCount) > FREE_PLAN_LIMITS.maxSignupsPerIpDay) {
      await storeCmd('INCRBY', ipKey, -1).catch(() => {});
      res.setHeader('Retry-After', String(tk.secsToNextDay));
      return res.status(429).json({
        ok: false,
        error: {
          code: 'SIGNUP_RATE_LIMIT',
          message: `Maximum ${FREE_PLAN_LIMITS.maxSignupsPerIpDay} sign-ups per IP per day exceeded`,
          retry_after_secs: tk.secsToNextDay,
        },
      });
    }

    const userId = `usr_${crypto.randomBytes(12).toString('hex')}`;
    const createdAt = new Date().toISOString();
    const apiKey = generateApiKey();
    const sess = generateSessionToken();
    const userObj = {
      id: userId,
      email,
      passHash: hashPasswordScrypt(password),
      plan: 'free',
      createdAt,
      keyHashes: [apiKey.hash],
    };
    const keyObj = {
      userId,
      email,
      plan: 'free',
      prefix: apiKey.prefix,
      revoked: false,
      createdAt,
    };
    const sessObj = { userId, email, createdAt };

    const setRes = await storeCmd('SET', `user:${email}`, JSON.stringify(userObj), 'NX');
    if (setRes !== 'OK') {
      await storeCmd('INCRBY', ipKey, -1).catch(() => {});
      return res.status(409).json({ ok: false, error: { code: 'EMAIL_EXISTS', message: 'An account with this email already exists. Please sign in.' } });
    }

    await storePipeline([
      ['SET', `key:${apiKey.hash}`, JSON.stringify(keyObj)],
      ['SET', `sess:${sess.hash}`, JSON.stringify(sessObj), 'EX', FREE_PLAN_LIMITS.sessionTtlSecs],
    ]);

    setSessionCookie(req, res, sess.raw, false);
    return res.status(201).json({
      ok: true,
      email,
      plan: 'free',
      api_key: apiKey.raw,
      key_prefix: apiKey.prefix,
      session_token: sess.raw,
      warning: 'Save this API key now — it will never be shown again.',
    });
  }

  // POST /v1/auth/signin
  if (pathname === '/v1/auth/signin') {
    const email = normalizeEmail(body.email);
    const password = String(body.password || '');
    if (!email || !password) {
      return res.status(400).json({ ok: false, error: { code: 'INVALID_CREDENTIALS', message: 'Email and password are required' } });
    }
    if (password.length > 128) {
      return res.status(401).json({ ok: false, error: { code: 'INVALID_CREDENTIALS', message: 'Invalid email or password' } });
    }
    const ip = getClientIp(req);
    const windowBucket = Math.floor(Date.now() / (15 * 60 * 1000));
    const signinKey = `signin_rl:${ip}:${windowBucket}`;
    const [attempts] = await storePipeline([
      ['INCR', signinKey],
      ['EXPIRE', signinKey, 900],
    ]);
    if (Number(attempts) > 15) {
      res.setHeader('Retry-After', '900');
      return res.status(429).json({ ok: false, error: { code: 'SIGNIN_RATE_LIMIT', message: 'Too many sign-in attempts. Try again in 15 minutes.', retry_after_secs: 900 } });
    }
    const userRaw = await storeCmd('GET', `user:${email}`);
    if (!userRaw) {
      // Constant-work dummy scrypt to reduce user-enumeration timing signal
      crypto.scryptSync(password, '00000000000000000000000000000000', 32, { N: 16384, r: 8, p: 1 });
      return res.status(401).json({ ok: false, error: { code: 'INVALID_CREDENTIALS', message: 'Invalid email or password' } });
    }
    let user;
    try { user = JSON.parse(userRaw); } catch {
      return res.status(500).json({ ok: false, error: { code: 'CORRUPT_ACCOUNT', message: 'Account record could not be read' } });
    }
    if (!verifyPasswordScrypt(password, user.passHash)) {
      return res.status(401).json({ ok: false, error: { code: 'INVALID_CREDENTIALS', message: 'Invalid email or password' } });
    }
    const sess = generateSessionToken();
    await storeCmd('SET', `sess:${sess.hash}`, JSON.stringify({ userId: user.id, email: user.email, createdAt: new Date().toISOString() }), 'EX', FREE_PLAN_LIMITS.sessionTtlSecs);
    setSessionCookie(req, res, sess.raw, false);
    return res.status(200).json({
      ok: true,
      email: user.email,
      plan: user.plan || 'free',
      session_token: sess.raw,
    });
  }

  // POST /v1/auth/signout
  if (pathname === '/v1/auth/signout') {
    const { sessionToken } = extractRawCredentials(req);
    if (sessionToken) {
      await storeCmd('DEL', `sess:${hashSha256(sessionToken)}`).catch(() => {});
    }
    setSessionCookie(req, res, '', true);
    return res.status(200).json({ ok: true });
  }

  // Authenticated key management routes (session-only — data-plane API keys cannot manage account keys)
  if (pathname === '/v1/auth/keys/create' || pathname === '/v1/auth/keys/rotate' || pathname === '/v1/auth/keys/revoke') {
    const auth = await resolveAuthenticatedUser(req);
    if (!auth || auth.authType !== 'session') {
      return res.status(401).json({ ok: false, error: { code: 'SESSION_REQUIRED', message: 'Sign in with your account session to manage API keys' } });
    }
    const lockKey = `lock:user:${auth.user.email}`;
    const lockOk = await storeCmd('SET', lockKey, '1', 'EX', 5, 'NX');
    if (lockOk !== 'OK') {
      return res.status(409).json({ ok: false, error: { code: 'CONCURRENT_MODIFICATION', message: 'Another key update is in progress. Retry in a moment.' } });
    }
    try {
    const freshUserRaw = await storeCmd('GET', `user:${auth.user.email}`);
    const user = freshUserRaw ? JSON.parse(freshUserRaw) : auth.user;
    const keyHashes = Array.isArray(user.keyHashes) ? user.keyHashes : [];
    const keyRecords = keyHashes.length
      ? await storePipeline(keyHashes.map((kh) => ['GET', `key:${kh}`]))
      : [];
    const parsedKeys = keyHashes.map((kh, i) => {
      try { return { hash: kh, rec: keyRecords[i] ? JSON.parse(keyRecords[i]) : null }; }
      catch { return { hash: kh, rec: null }; }
    }).filter((x) => x.rec);
    const activeKeys = parsedKeys.filter((x) => !x.rec.revoked);

    if (pathname === '/v1/auth/keys/create') {
      if (activeKeys.length >= FREE_PLAN_LIMITS.maxActiveKeys) {
        return res.status(400).json({
          ok: false,
          error: {
            code: 'MAX_ACTIVE_KEYS',
            message: `Free tier allows at most ${FREE_PLAN_LIMITS.maxActiveKeys} active API keys. Revoke or rotate an existing key first.`,
          },
        });
      }
      const nk = generateApiKey();
      const createdAt = new Date().toISOString();
      const kObj = { userId: user.id, email: user.email, plan: user.plan || 'free', prefix: nk.prefix, revoked: false, createdAt };
      user.keyHashes = [...keyHashes, nk.hash];
      await storePipeline([
        ['SET', `key:${nk.hash}`, JSON.stringify(kObj)],
        ['SET', `user:${user.email}`, JSON.stringify(user)],
      ]);
      return res.status(201).json({
        ok: true,
        api_key: nk.raw,
        key_prefix: nk.prefix,
        warning: 'Save this API key now — it will never be shown again.',
      });
    }

    if (pathname === '/v1/auth/keys/revoke') {
      const targetPrefix = String(body.key_prefix || body.prefix || '').trim();
      const targetHash = String(body.key_hash || '').trim();
      const target = activeKeys.find((k) => (targetHash && k.hash === targetHash) || (targetPrefix && k.rec.prefix === targetPrefix));
      if (!target) {
        return res.status(404).json({ ok: false, error: { code: 'KEY_NOT_FOUND', message: 'Active API key not found for this account' } });
      }
      target.rec.revoked = true;
      target.rec.revokedAt = new Date().toISOString();
      await storeCmd('SET', `key:${target.hash}`, JSON.stringify(target.rec));
      return res.status(200).json({ ok: true, revoked_prefix: target.rec.prefix });
    }

    if (pathname === '/v1/auth/keys/rotate') {
      const targetPrefix = String(body.key_prefix || body.prefix || '').trim();
      const toRevoke = targetPrefix
        ? activeKeys.find((k) => k.rec.prefix === targetPrefix)
        : activeKeys[0];
      if (targetPrefix && !toRevoke) {
        return res.status(404).json({ ok: false, error: { code: 'KEY_NOT_FOUND', message: 'Target key prefix not found' } });
      }
      if (!toRevoke && activeKeys.length >= FREE_PLAN_LIMITS.maxActiveKeys) {
        return res.status(404).json({ ok: false, error: { code: 'KEY_NOT_FOUND', message: 'No active key available to rotate' } });
      }
      const nk = generateApiKey();
      const createdAt = new Date().toISOString();
      const kObj = { userId: user.id, email: user.email, plan: user.plan || 'free', prefix: nk.prefix, revoked: false, createdAt };
      user.keyHashes = [...keyHashes, nk.hash];
      const cmds = [
        ['SET', `key:${nk.hash}`, JSON.stringify(kObj)],
        ['SET', `user:${user.email}`, JSON.stringify(user)],
      ];
      if (toRevoke) {
        toRevoke.rec.revoked = true;
        toRevoke.rec.revokedAt = createdAt;
        cmds.unshift(['SET', `key:${toRevoke.hash}`, JSON.stringify(toRevoke.rec)]);
      }
      await storePipeline(cmds);
      return res.status(200).json({
        ok: true,
        api_key: nk.raw,
        key_prefix: nk.prefix,
        revoked_prefix: toRevoke ? toRevoke.rec.prefix : null,
        warning: 'Save this new API key now — it will never be shown again.',
      });
    }
    } finally {
      await storeCmd('DEL', lockKey).catch(() => {});
    }
  }

  return res.status(404).json({ ok: false, error: { code: 'NOT_FOUND', message: `Unknown auth route: ${pathname}` } });
}

const handler = async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Accept, Authorization, x-api-key, X-Arix-Mode');
  res.setHeader('Access-Control-Expose-Headers', 'X-RateLimit-Limit-Month, X-RateLimit-Remaining-Month, X-RateLimit-Limit-Day, X-RateLimit-Remaining-Day, X-RateLimit-Limit-Minute, X-RateLimit-Remaining-Minute, Retry-After');

  if (req.method === 'OPTIONS') {
    res.status(204).end();
    return;
  }

  const parsedUrl = new URL(req.url || '/', 'https://arix.local');
  const pathname = parsedUrl.pathname.replace(/\/+$/, '') || '/';

  // Auth & Usage endpoints are always handled at the Vercel/Upstash edge layer
  if (pathname.startsWith('/v1/auth/') || pathname === '/v1/usage') {
    return handleAuthOrUsageRoute(req, res, pathname);
  }

  // Known metered POST routes (never charge quota for /mcp/sse, unknown 404s, or wrong-method 405s)
  const KNOWN_METERED_POST_ROUTES = new Set([
    '/v1/search-and-extract', '/api/search', '/v1/extract', '/v1/crawl',
    '/v1/compress', '/v1/decompress', '/v1/zfba-lhc/encode', '/v1/zfba-lhc/decode',
    '/mcp/messages',
  ]);
  const isMeteredPost = req.method === 'POST' && KNOWN_METERED_POST_ROUTES.has(pathname);

  // Pre-parse POST JSON body once (reused for deep-search cost, proxy, and local routes)
  let parsedBody = null;
  if (isMeteredPost) {
    try {
      parsedBody = await readJsonBody(req);
    } catch (err) {
      if (err && err.statusCode === 413) {
        return res.status(413).json({ ok: false, error: { code: 'PAYLOAD_TOO_LARGE', message: 'Request body exceeds 1 MB limit' } });
      }
      return res.status(400).json({ ok: false, error: { code: 'INVALID_BODY', message: 'Invalid JSON request body' } });
    }
  }

  const isMcpControlRpc = pathname === '/mcp/messages' && (parsedBody?.method === 'initialize' || parsedBody?.method === 'tools/list');
  const shouldChargeQuota = isMeteredPost && !isMcpControlRpc;

  const isDeepSearch = (
    (pathname === '/v1/search-and-extract' || pathname === '/api/search')
    && (parsedUrl.searchParams.get('deep') === 'true' || parsedBody?.deep === true)
  ) || (
    pathname === '/mcp/messages'
    && parsedBody?.method === 'tools/call'
    && parsedBody?.params?.name === 'arix_search_and_extract'
    && parsedBody?.params?.arguments?.deep === true
  );
  const requestCost = isDeepSearch ? FREE_PLAN_LIMITS.deepCost : 1;

  let apiAuth = null;
  if (shouldChargeQuota) {
    try {
      const gate = await authenticateAndRateLimitApiKey(req, res, requestCost);
      if (gate.blocked) return;
      apiAuth = gate.apiAuth;
    } catch (err) {
      return res.status(503).json({ ok: false, error: { code: 'RATE_LIMIT_STORE_UNAVAILABLE', message: 'Quota store temporarily unavailable' } });
    }
  }

  const aiMinimal = isMeteredPost ? wantsAiMinimal(req, parsedUrl, parsedBody, Boolean(apiAuth)) : false;
  const reqT0 = Date.now();

  // Optional resilient proxy to self-hosted Rust backend:
  // - Never fails with 502 on burst/5xx/timeout: falls back seamlessly to Vercel's built-in serverless engine.
  // - Normalizes older Rust full-envelope JSON to lean [{ url, content }] in AI-Minimal mode and logs real URL/token counts.
  // - If Rust returns 0 results on search/extract, automatically falls back to serverless discovery so callers get real sources.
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
    const isSearchOrExtract = (
      pathname === '/v1/search-and-extract'
      || pathname === '/api/search'
      || pathname === '/v1/extract'
      || pathname === '/v1/crawl'
    );
    const isStreamingReq = Boolean(parsedBody?.stream) || pathname === '/mcp/sse';
    const proxyTimeoutMs = isSearchOrExtract ? 9000 : 22000;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), proxyTimeoutMs);
    let shouldFallbackToLocal = false;
    try {
      const proxyHeaders = {
        'Content-Type': req.headers['content-type'] || 'application/json',
        Accept: req.headers['accept'] || '*/*',
      };
      const proxySecret = (process.env.ARIX_INTERNAL_PROXY_SECRET || '').trim();
      if (proxySecret) proxyHeaders['X-Arix-Internal-Secret'] = proxySecret;
      if (aiMinimal) proxyHeaders['X-Arix-Mode'] = 'ai';
      const bodyStr = req.method === 'POST'
        ? JSON.stringify(parsedBody !== null ? parsedBody : await readJsonBody(req))
        : undefined;
      const upstream = await fetch(targetUrl, {
        method: req.method,
        redirect: 'manual',
        signal: ctrl.signal,
        headers: proxyHeaders,
        body: bodyStr,
      });

      // On 5xx from Fly.io (e.g. burst overload / cold-start / 502), fall back to built-in serverless engine!
      if (upstream.status >= 500) {
        shouldFallbackToLocal = true;
      } else if (isSearchOrExtract && !isStreamingReq && upstream.ok) {
        const rawText = await upstream.text();
        let data = null;
        try { data = JSON.parse(rawText); } catch {}
        const rawItems = Array.isArray(data)
          ? data
          : (Array.isArray(data?.results)
            ? data.results
            : (Array.isArray(data?.pages) ? data.pages : null));

        // If backend returned 0 usable items (or invalid/non-ok payload), fall back to local serverless engine!
        const leanItems = Array.isArray(rawItems)
          ? rawItems
            .map((item) => {
              const p = item && typeof item === 'object' && item.page && typeof item.page === 'object' ? item.page : item;
              const u = String(p?.final_url || p?.url || p?.link || '').trim();
              const c = String(p?.content ?? p?.compressed_text ?? p?.text ?? p?.markdown ?? p?.snippet ?? '').trim();
              return u ? { url: u, content: c } : null;
            })
            .filter((x) => x && x.content.length > 0)
          : [];

        if (leanItems.length === 0) {
          shouldFallbackToLocal = true;
        } else {
          const zSum = data?.zfba_lhc_summary;
          const tokensSaved = zSum
            ? ((zSum.lossless_saved_tokens || 0) + (zSum.phase_a_bloat_removed_tokens || 0))
            : (data?.batch_compression?.tokens_saved || 0);
          await recordUsageAnalytics(apiAuth, {
            endpoint: pathname,
            status: 200,
            latencyMs: Date.now() - reqT0,
            urlsCount: leanItems.length,
            tokensSaved,
            aiMinimal,
          });
          res.setHeader('Content-Type', 'application/json; charset=utf-8');
          if (aiMinimal) {
            return res.status(200).send(JSON.stringify(leanItems));
          }
          return res.status(200).send(rawText);
        }
      } else {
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
          await recordUsageAnalytics(apiAuth, { endpoint: pathname, status: upstream.status, latencyMs: Date.now() - reqT0, aiMinimal });
          return res.end();
        }
        const buf = Buffer.from(await upstream.arrayBuffer());
        await recordUsageAnalytics(apiAuth, { endpoint: pathname, status: upstream.status, latencyMs: Date.now() - reqT0, aiMinimal });
        return res.send(buf);
      }
    } catch (err) {
      if (res.headersSent) return res.end();
      if (err && err.statusCode === 413) {
        return res.status(413).json({ ok: false, error: { code: 'PAYLOAD_TOO_LARGE', message: 'Request body exceeds 1 MB limit' } });
      }
      // Network error / Fly.io burst reset / timeout -> seamlessly fall back to built-in serverless engine!
      shouldFallbackToLocal = true;
    } finally {
      clearTimeout(timer);
    }
    if (!shouldFallbackToLocal) return;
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

  let body = parsedBody;
  if (body === null) {
    try {
      body = await readJsonBody(req);
    } catch (err) {
      if (err && err.statusCode === 413) {
        return res.status(413).json({ ok: false, error: { code: 'PAYLOAD_TOO_LARGE', message: 'Request body exceeds 1 MB limit' } });
      }
      return res.status(400).json({ ok: false, error: { code: 'INVALID_BODY', message: 'Invalid JSON request body' } });
    }
  }

  if (pathname === '/mcp/messages') {
    const rpcResp = await handleMcpRpc(body);
    await recordUsageAnalytics(apiAuth, { endpoint: '/mcp/messages', status: 200, latencyMs: Date.now() - reqT0, aiMinimal: true });
    return res.status(200).json(rpcResp);
  }

  if (pathname === '/v1/zfba-lhc/encode') {
    const opts = {
      budgetMs: typeof body.budget_ms === 'number' ? Math.max(5, Math.min(2000, body.budget_ms)) : 80,
      forceTier: typeof body.force_tier === 'number' ? body.force_tier : null,
    };
    const encoded = typeof body.html === 'string'
      ? runZfbaLhcOnHtml(body.html, Array.isArray(body.query_anchors) ? body.query_anchors : [], new Map(), opts)
      : encodePhaseBLhc(String(body.text || ''), opts);
    await recordUsageAnalytics(apiAuth, { endpoint: '/v1/zfba-lhc/encode', status: 200, latencyMs: Date.now() - reqT0, tokensSaved: (encoded.report?.lossless_saved_tokens || 0) + (encoded.report?.phase_a_bloat_removed_tokens || 0), aiMinimal: false });
    return res.status(200).json({
      ok: true,
      algorithm: 'ZFBA-LHC (Algorithm 7)',
      payload: encoded.payload,
      report: encoded.report,
      recovery_sidecar: encoded.recovery_sidecar,
    });
  }

  if (pathname === '/v1/zfba-lhc/decode') {
    try {
      const { text, expectedHash } = decodeZfbaLhc(String(body.payload || ''));
      const actualHash = zfbaSha256(text);
      const verified = Boolean(expectedHash && expectedHash.length >= 16 && actualHash.startsWith(expectedHash));
      await recordUsageAnalytics(apiAuth, { endpoint: '/v1/zfba-lhc/decode', status: 200, latencyMs: Date.now() - reqT0, aiMinimal: false });
      return res.status(200).json({
        ok: true,
        text,
        digest_alg: 'sha256',
        sha256_hex: actualHash,
        verified,
      });
    } catch (err) {
      return res.status(400).json({ ok: false, error: { code: 'ZFBA_DECODE_FAILED', message: err.message } });
    }
  }

  if (pathname === '/v1/compress') {
    const text = String(body.text || '');
    const out = compressLossless(text);
    await recordUsageAnalytics(apiAuth, { endpoint: '/v1/compress', status: 200, latencyMs: Date.now() - reqT0, tokensSaved: out.compression?.tokens_saved || 0, aiMinimal: false });
    return res.status(200).json({ ok: true, ...out });
  }

  if (pathname === '/v1/decompress') {
    const payload = String(body.payload || '');
    let text;
    try {
      text = decompressLossless(payload);
    } catch (err) {
      return res.status(422).json({ ok: false, verified: false, error: { code: 'DECOMPRESS_FAILED', message: String(err.message || err) } });
    }
    const digest = crypto.createHash('sha256').update(text, 'utf8').digest('hex');
    const expected = body.expected_sha256 || body.expected_blake3 || null;
    const verified = expected ? expected === digest : true;
    await recordUsageAnalytics(apiAuth, { endpoint: '/v1/decompress', status: verified ? 200 : 422, latencyMs: Date.now() - reqT0, aiMinimal: false });
    return res.status(verified ? 200 : 422).json({ ok: verified, verified, digest_alg: 'sha256', sha256_hex: digest, text });
  }

  if (pathname === '/v1/extract') {
    const urls = Array.isArray(body.urls) ? body.urls : body.url ? [body.url] : [];
    if (!urls.length) { await rollbackQuota(apiAuth); return res.status(400).json({ ok: false, error: { code: 'EMPTY_URLS', message: 'Provide at least 1 URL' } }); }
    if (urls.length > MAX_URLS) { await rollbackQuota(apiAuth); return res.status(413).json({ ok: false, error: { code: 'TOO_MANY_URLS', message: `Maximum ${MAX_URLS} URLs per request` } }); }
    const t0 = Date.now();
    const doCompress = aiMinimal ? true : Boolean(body.compress);
    const results = await runPool(urls, EXTRACT_CONCURRENCY, async (u) => (await extractOne(u, doCompress, body.max_text || null, false)).page);
    const succeeded = results.filter((r) => r.ok && r.word_count > 0 && r.method !== 'failed').length;
    const tokensSaved = results.reduce((acc, r) => acc + (r.compression?.tokens_saved || 0), 0);
    await recordUsageAnalytics(apiAuth, { endpoint: '/v1/extract', status: 200, latencyMs: Date.now() - t0, urlsCount: urls.length, tokensSaved, aiMinimal });
    if (aiMinimal) {
      const lean = results.map((r) => ({ url: r.final_url || r.url, content: r.compressed_text || r.text || '' }));
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      return res.status(200).send(JSON.stringify(lean));
    }
    return res.status(200).json({ ok: succeeded > 0, runtime: 'vercel-serverless', requested: urls.length, succeeded, failed: urls.length - succeeded, latency_ms: Date.now() - t0, results });
  }

  if (pathname === '/v1/crawl') {
    const seed = String(body.url || '').trim();
    if (!seed) { await rollbackQuota(apiAuth); return res.status(400).json({ ok: false, error: { code: 'EMPTY_URL', message: 'Provide a website URL to crawl' } }); }
    const rawDepth = Number(body.max_depth); const maxDepth = body.max_depth !== undefined && Number.isFinite(rawDepth) ? Math.min(Math.max(Math.trunc(rawDepth), 0), 3) : 1;
    const maxPages = Math.min(Math.max(Number(body.max_pages) || 10, 1), 25);
    const t0 = Date.now();
    const deadline = t0 + 8000;
    const queue = [{ url: seed, depth: 0 }];
    const visited = new Set([seed]);
    const pages = [];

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
      const { page, links } = await extractOne(url, aiMinimal ? true : Boolean(body.compress), body.max_text || null, depth < maxDepth);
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

    const succeeded = pages.filter((p) => p.page.ok && p.page.word_count > 0 && p.page.method !== 'failed').length;
    const out = {
      ok: succeeded > 0,
      runtime: 'vercel-serverless',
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
    const tokensSaved = pages.reduce((acc, p) => acc + (p.page?.compression?.tokens_saved || 0), 0);
    await recordUsageAnalytics(apiAuth, { endpoint: '/v1/crawl', status: 200, latencyMs: Date.now() - t0, urlsCount: pages.length, tokensSaved, aiMinimal });
    if (body.stream) {
      res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
      if (aiMinimal) {
        const leanLines = pages.map((p) => JSON.stringify({ url: p.page.final_url || p.page.url, content: p.page.compressed_text || p.page.text || '' }));
        return res.status(200).send(leanLines.join('\n') + (leanLines.length ? '\n' : ''));
      }
      const lines = [
        JSON.stringify({ event: 'start', seed_url: seed, max_depth: maxDepth, max_pages: maxPages }),
        ...pages.map((p) => JSON.stringify({ event: 'page', depth: p.depth, page: p.page })),
        JSON.stringify({ event: 'complete', ...out }),
      ];
      return res.status(200).send(lines.join('\n') + '\n');
    }
    if (aiMinimal) {
      const lean = pages.map((p) => ({ url: p.page.final_url || p.page.url, content: p.page.compressed_text || p.page.text || '' }));
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      return res.status(200).send(JSON.stringify(lean));
    }
    return res.status(200).json(out);
  }

  if (pathname === '/v1/search-and-extract' || pathname === '/api/search') {
    const query = String(body.query || '').trim();
    if (!query) { await rollbackQuota(apiAuth); return res.status(400).json({ ok: false, error: { code: 'EMPTY_QUERY', message: 'Enter a search query' } }); }
    const maxCount = isDeepSearch ? FREE_PLAN_LIMITS.maxUrlsDeep : FREE_PLAN_LIMITS.maxUrlsDefault;
    const count = Math.min(Math.max(Number(body.count) || 8, 1), maxCount);
    const mode = String(body.mode || 'auto');
    const contentType = String(body.content_type || 'mixed');
    const region = body.region || null;
    const compress = aiMinimal ? true : Boolean(body.compress);
    const debug = Boolean(body.debug);
    const includeCommonCrawl = Boolean(body.include_common_crawl);
    const shouldExtract = body.extract_pages !== false;

    const t0 = Date.now();
    const ast = parseQueryAst(query, mode, contentType, region);
    const { rawCandidates, providerStats } = await discoverKeyless(ast, { mode, includeCommonCrawl });
    const tSearch = Date.now() - t0;

    const tGate0 = Date.now();
    // Qualify slightly more candidates than count so extraction failures or post-extraction operator rejects still fill `count`
    const qualifyBudget = Math.min(Math.max(count, 12), isDeepSearch ? 80 : 28);
    const gate = applyPreCrawlGatekeeper(ast, rawCandidates, qualifyBudget);
    const tGate = Date.now() - tGate0;

    const tExt0 = Date.now();
    let extractedOk = 0;
    let extractedFailed = 0;
    let snippetFallbacks = 0;
    const forRanking = [];

    const makeSnippetFallbackPage = (c, reason) => {
      const text = `${c.title || ''}${c.title && c.snippet ? ' — ' : ''}${c.snippet || ''}`.trim();
      const wc = text ? text.split(/\s+/).filter(Boolean).length : 0;
      return {
        ok: wc > 0,
        url: c.url,
        final_url: c.url,
        title: c.title,
        description: c.snippet,
        canonical_url: null,
        published_at: c.published_at || null,
        headings: [],
        content_type: 'text/plain',
        text,
        compressed_text: compress && text ? compressLossless(text).compressed_payload : null,
        compression: compress && text ? compressLossless(text).compression : null,
        word_count: wc,
        character_count: text.length,
        source_bytes: Buffer.byteLength(text, 'utf8'),
        quality: 65,
        method: 'discovery_snippet_fallback',
        latency_ms: 0,
        citation_spans: [],
        warnings: [reason],
      };
    };

    if (shouldExtract && gate.qualified.length) {
      const extractDeadline = Date.now() + (isDeepSearch ? 14000 : 10000);
      const extracted = await runPool(gate.qualified, EXTRACT_CONCURRENCY, async (c) => {
        if (Date.now() > extractDeadline) {
          return { cand: c, page: makeSnippetFallbackPage(c, 'extract_budget_exceeded'), fromFallback: true };
        }
        const { page } = await extractOne(c.url, compress, body.max_text || 8000, false);
        return { cand: c, page, fromFallback: false };
      });
      for (const { cand, page, fromFallback } of extracted) {
        if (!fromFallback && page.ok && page.word_count > 0 && page.method !== 'failed') {
          extractedOk++;
          forRanking.push({ ...cand, page });
        } else if (fromFallback && page.ok && page.word_count > 0) {
          snippetFallbacks++;
          forRanking.push({ ...cand, page });
        } else {
          extractedFailed++;
          const fb = makeSnippetFallbackPage(cand, 'extract_failed_snippet_fallback');
          if (fb.ok && fb.word_count > 0) {
            snippetFallbacks++;
            forRanking.push({ ...cand, page: fb });
          }
        }
      }
    } else if (!shouldExtract) {
      for (const c of gate.qualified) {
        snippetFallbacks++;
        const text = `${c.title} — ${c.snippet}`.trim();
        const wc = text ? text.split(/\s+/).filter(Boolean).length : 0;
        forRanking.push({
          ...c,
          page: {
            ok: true,
            url: c.url,
            final_url: c.url,
            title: c.title,
            description: c.snippet,
            canonical_url: null,
            published_at: c.published_at || null,
            headings: [],
            content_type: 'text/plain',
            text,
            compressed_text: compress ? compressLossless(text).compressed_payload : null,
            compression: compress ? compressLossless(text).compression : null,
            word_count: wc,
            character_count: text.length,
            source_bytes: Buffer.byteLength(text, 'utf8'),
            quality: 70,
            method: 'discovery_metadata_only',
            latency_ms: 0,
            citation_spans: [],
            warnings: ['extract_pages_false'],
          },
        });
      }
    }
    const tExtract = Date.now() - tExt0;

    const tRank0 = Date.now();
    const rankedOut = rankAndFilterZfpRne(ast, forRanking, count, debug);
    const rm3Plan = computeRm3Expansion(ast, rankedOut.ranked);
    const cpescOut = runCpesc(ast, rankedOut.ranked, rm3Plan, false, debug);
    rankedOut.ranked = cpescOut.results;
    const cpescSummary = cpescOut.summary;
    const tRank = Date.now() - tRank0;

    const tComp0 = Date.now();
    let batchCompression = null;
    let batchCompressedPayload = null;
    let zfbaLhcSummary = null;
    if (compress && rankedOut.ranked.length) {
      const docTexts = rankedOut.ranked.map((r) => r.text || r.snippet || '').filter(Boolean);
      const joined = docTexts.join('\n\n');
      if (joined) {
        const packed = compressLossless(joined);
        batchCompression = packed.compression;
        batchCompressedPayload = packed.compressed_payload;
      }
      if (docTexts.length) {
        const zfbaDocs = encodeBatchZfbaLhc(docTexts);
        const zReports = [];
        let zi = 0;
        for (const r of rankedOut.ranked) {
          if (r.text || r.snippet) {
            const z = zfbaDocs[zi++];
            if (z) {
              r.zfba_lhc_report = z.report;
              zReports.push(z.report);
            }
          }
        }
        if (zReports.length) {
          const sum = (k) => zReports.reduce((a, x) => a + (x[k] || 0), 0);
          const rawTok = sum('raw_html_tokens');
          const cleanTok = sum('clean_content_tokens');
          const finalTok = sum('phase_b_final_payload_tokens');
          const savedTok = sum('lossless_saved_tokens');
          const allBypass = zReports.every((x) => x.bypass_raw);
          zfbaLhcSummary = {
            ...zReports[0],
            raw_html_tokens: rawTok,
            extracted_content_tokens_before_phase_a: sum('extracted_content_tokens_before_phase_a'),
            phase_a_bloat_removed_tokens: sum('phase_a_bloat_removed_tokens'),
            phase_a_quarantined_blocks: sum('phase_a_quarantined_blocks'),
            phase_a_dropped_blocks: sum('phase_a_dropped_blocks'),
            clean_content_tokens: cleanTok,
            phase_b_final_payload_tokens: finalTok,
            lossless_saved_tokens: savedTok,
            lossless_reduction_pct: cleanTok > 0 ? Math.round((savedTok / cleanTok) * 1000) / 10 : 0,
            total_reduction_vs_raw_pct: rawTok > 0 ? Math.round(((rawTok - finalTok) / rawTok) * 1000) / 10 : 0,
            overhead_header_tokens: sum('overhead_header_tokens'),
            byte_equal_verified: zReports.every((x) => x.byte_equal_verified),
            digest_verified: zReports.every((x) => x.digest_verified),
            emitted_tier: allBypass ? 'tier4_raw_passthrough' : zReports[0].emitted_tier,
            max_alias_nesting_depth: Math.max(...zReports.map((x) => x.max_alias_nesting_depth || 0)),
            bypass_raw: allBypass,
            elapsed_ms: sum('elapsed_ms'),
          };
        }
      }
    }
    if (compress) {
      for (const r of rankedOut.ranked) {
        if (r.compressed_text) r.text = null;
      }
    }
    const tComp = Date.now() - tComp0;

    const warnings = [];
    if (!rankedOut.ranked.length && !gate.qualified.length) {
      warnings.push('no_qualified_urls_discovered_from_search_surfaces');
    }

    const telemetry = {
      search_ms: tSearch,
      gatekeeper_ms: tGate,
      extract_ms: tExtract,
      rank_ms: tRank,
      compress_ms: tComp,
      total_ms: Date.now() - t0,
      raw_candidates: gate.raw_total,
      pre_crawl_dropped: gate.dropped,
      qualified_urls: gate.qualified.length,
      extracted_ok: extractedOk,
      extracted_failed: extractedFailed,
      snippet_fallbacks: snippetFallbacks,
      cache_hit: false,
      local_index_hits: 0,
      runtime: 'vercel-serverless',
      provider_stats: providerStats,
    };

    const ok = rankedOut.ranked.length > 0 || extractedFailed === 0;
    const tokensSaved = zfbaLhcSummary
      ? ((zfbaLhcSummary.lossless_saved_tokens || 0) + (zfbaLhcSummary.phase_a_bloat_removed_tokens || 0))
      : (batchCompression?.tokens_saved || 0);
    await recordUsageAnalytics(apiAuth, {
      endpoint: pathname,
      status: 200,
      latencyMs: Date.now() - t0,
      urlsCount: rankedOut.ranked.length,
      tokensSaved,
      aiMinimal,
    });

    if (aiMinimal) {
      const lean = rankedOut.ranked.map((r) => ({
        url: r.final_url || r.url,
        content: r.compressed_text || r.text || r.snippet || '',
      }));
      if (body.stream) {
        res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
        return res.status(200).send(lean.map((x) => JSON.stringify(x)).join('\n') + (lean.length ? '\n' : ''));
      }
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      return res.status(200).send(JSON.stringify(lean));
    }

    if (body.stream) {
      res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
      const lines = [
        JSON.stringify({ event: 'plan', query, intent: ast.intent, query_arms: [ast.rawQuery] }),
        JSON.stringify({ event: 'discovery', raw_candidates: gate.raw_total, pre_crawl_dropped: gate.dropped, qualified_urls: gate.qualified.length, search_ms: tSearch }),
        ...rankedOut.ranked.map((source) => JSON.stringify({ event: 'source', source })),
        JSON.stringify({
          event: 'complete',
          ok,
          telemetry,
          rejected_noise: rankedOut.rejected_noise,
          collapsed_duplicates: rankedOut.collapsed_duplicates,
          failed_extractions: extractedFailed,
          batch_compression: batchCompression,
          batch_compressed_payload: batchCompressedPayload,
          debug_trace: rankedOut.debug_trace,
          cpesc_summary: cpescSummary,
          zfba_lhc_summary: zfbaLhcSummary,
          warnings,
        }),
      ];
      return res.status(200).send(lines.join('\n') + '\n');
    }

    return res.status(200).json({
      ok,
      engine: 'Arix Engine v4.0.0 (Vercel Serverless)',
      query,
      intent: ast.intent,
      query_arms: [ast.rawQuery],
      telemetry,
      results: rankedOut.ranked,
      rejected_noise: rankedOut.rejected_noise,
      collapsed_duplicates: rankedOut.collapsed_duplicates,
      failed_extractions: extractedFailed,
      batch_compression: batchCompression,
      batch_compressed_payload: batchCompressedPayload,
      debug_trace: rankedOut.debug_trace,
      cpesc_summary: cpescSummary,
      zfba_lhc_summary: zfbaLhcSummary,
      warnings,
    });
  }

  return res.status(404).json({ ok: false, error: { code: 'NOT_FOUND', message: `Unknown route: ${pathname}` } });
};

handler._internals = {
  parseQueryAst,
  parseBooleanExpr,
  evalBooleanExpr,
  detectQueryLanguage,
  extractLanguageFromHtml,
  extractPdfPureNode,
  extractIsoDate,
  unwrapAndCanonicalizeUrl,
  siteAllows,
  applyPreCrawlGatekeeper,
  rankAndFilterZfpRne,
  extractHtmlClean,
  decodeEntities,
  buildSearchSurfaces,
  compressLossless,
  decompressLossless,
  providerFamily,
  resolveCanonicalId,
  computeRm3Expansion,
  runCpesc,
  extractDomBlocks,
  phaseAFilterBlocks,
  restoreBlocksFromSidecar,
  encodePhaseBLhc,
  decodeZfbaLhc,
  runZfbaLhcOnHtml,
  encodeBatchZfbaLhc,
  FREE_PLAN_LIMITS,
  isDisposableEmail,
  hashPasswordScrypt,
  verifyPasswordScrypt,
  resetMemoryStore: () => _memStore.clear(),
};

module.exports = handler;
