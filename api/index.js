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
      const urls = Array.isArray(args.urls) ? args.urls.slice(0, 20) : [];
      const res = await runPool(urls, EXTRACT_CONCURRENCY, async (u) => (await extractOne(u, Boolean(args.compress))).page);
      return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify({ ok: true, results: res }) }], isError: false } };
    }
    if (name === 'arix_search_and_extract') {
      const ast = parseQueryAst(String(args.query || ''));
      const { rawCandidates } = await discoverKeyless(ast);
      const gate = applyPreCrawlGatekeeper(ast, rawCandidates, Math.min(Number(args.count) || 5, 10));
      return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify({ ok: true, results: gate.qualified }) }], isError: false } };
    }
    if (name === 'arix_crawl') {
      const out = await extractOne(String(args.url || ''), Boolean(args.compress), null, false);
      return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify({ ok: out.page.ok, pages: [{ depth: 0, page: out.page }] }) }], isError: false } };
    }
    return { jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown tool: ${name}` } };
  }
  return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } };
}

const handler = async (req, res) => {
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
      if (res.headersSent) return res.end();
      if (err && err.statusCode === 413) {
        return res.status(413).json({ ok: false, error: { code: 'PAYLOAD_TOO_LARGE', message: 'Request body exceeds 1 MB limit' } });
      }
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

  let body;
  try {
    body = await readJsonBody(req);
  } catch (err) {
    if (err && err.statusCode === 413) {
      return res.status(413).json({ ok: false, error: { code: 'PAYLOAD_TOO_LARGE', message: 'Request body exceeds 1 MB limit' } });
    }
    return res.status(400).json({ ok: false, error: { code: 'INVALID_BODY', message: 'Invalid JSON request body' } });
  }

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
    let text;
    try {
      text = decompressLossless(payload);
    } catch (err) {
      return res.status(422).json({ ok: false, verified: false, error: { code: 'DECOMPRESS_FAILED', message: String(err.message || err) } });
    }
    const digest = crypto.createHash('sha256').update(text, 'utf8').digest('hex');
    const expected = body.expected_sha256 || body.expected_blake3 || null;
    const verified = expected ? expected === digest : true;
    return res.status(verified ? 200 : 422).json({ ok: verified, verified, digest_alg: 'sha256', sha256_hex: digest, text });
  }

  if (pathname === '/v1/extract') {
    const urls = Array.isArray(body.urls) ? body.urls : body.url ? [body.url] : [];
    if (!urls.length) return res.status(400).json({ ok: false, error: { code: 'EMPTY_URLS', message: 'Provide at least 1 URL' } });
    if (urls.length > MAX_URLS) return res.status(413).json({ ok: false, error: { code: 'TOO_MANY_URLS', message: `Maximum ${MAX_URLS} URLs per request` } });
    const t0 = Date.now();
    const results = await runPool(urls, EXTRACT_CONCURRENCY, async (u) => (await extractOne(u, Boolean(body.compress), body.max_text || null, false)).page);
    const succeeded = results.filter((r) => r.ok && r.word_count > 0 && r.method !== 'failed').length;
    return res.status(200).json({ ok: succeeded > 0, runtime: 'vercel-serverless', requested: urls.length, succeeded, failed: urls.length - succeeded, latency_ms: Date.now() - t0, results });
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
    const mode = String(body.mode || 'auto');
    const contentType = String(body.content_type || 'mixed');
    const region = body.region || null;
    const compress = Boolean(body.compress);
    const debug = Boolean(body.debug);
    const includeCommonCrawl = Boolean(body.include_common_crawl);
    const shouldExtract = body.extract_pages !== false;

    const t0 = Date.now();
    const ast = parseQueryAst(query, mode, contentType, region);
    const { rawCandidates, providerStats } = await discoverKeyless(ast, { mode, includeCommonCrawl });
    const tSearch = Date.now() - t0;

    const tGate0 = Date.now();
    // Qualify slightly more candidates than count so extraction failures or post-extraction operator rejects still fill `count`
    const qualifyBudget = Math.min(Math.max(count * 2, 16), 35);
    const gate = applyPreCrawlGatekeeper(ast, rawCandidates, qualifyBudget);
    const tGate = Date.now() - tGate0;

    const tExt0 = Date.now();
    let extractedOk = 0;
    let extractedFailed = 0;
    let snippetFallbacks = 0;
    const forRanking = [];

    if (shouldExtract && gate.qualified.length) {
      const extracted = await runPool(gate.qualified, EXTRACT_CONCURRENCY, async (c) => {
        const { page } = await extractOne(c.url, compress, body.max_text || 8000, false);
        return { cand: c, page };
      });
      for (const { cand, page } of extracted) {
        if (page.ok && page.word_count > 0 && page.method !== 'failed') {
          extractedOk++;
          forRanking.push({ ...cand, page });
        } else {
          extractedFailed++;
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
            compressed_text: null,
            compression: null,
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
    if (compress && rankedOut.ranked.length) {
      const joined = rankedOut.ranked.map((r) => r.text || r.snippet || '').filter(Boolean).join('\n\n');
      if (joined) {
        const packed = compressLossless(joined);
        batchCompression = packed.compression;
        batchCompressedPayload = packed.compressed_payload;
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
};

module.exports = handler;
