'use strict';

const assert = require('assert');
const handler = require('../api/index.js');
const {
  parseQueryAst,
  detectQueryLanguage,
  extractIsoDate,
  unwrapAndCanonicalizeUrl,
  applyPreCrawlGatekeeper,
  rankAndFilterZfpRne,
  extractHtmlClean,
  decodeEntities,
  buildSearchSurfaces,
  compressLossless,
  decompressLossless,
} = handler._internals;

let passed = 0;
function test(name, fn) {
  fn();
  passed++;
  console.log(`  [PASS] ${name}`);
}

function makePage(url, title, text, opts = {}) {
  const words = text ? text.split(/\s+/).filter(Boolean).length : 0;
  return {
    url,
    title,
    snippet: opts.snippet || text.slice(0, 140),
    providers: opts.providers || ['bing-rss'],
    published_at: opts.published_at || null,
    pre_crawl_score: opts.pre_crawl_score ?? 25,
    page: {
      ok: words > 0,
      url,
      final_url: opts.final_url || url,
      title,
      description: opts.snippet || '',
      canonical_url: opts.canonical_url || url,
      published_at: opts.published_at || null,
      headings: opts.headings || [title],
      content_type: opts.content_type || 'text/html; charset=utf-8',
      text,
      word_count: words,
      quality: words >= 60 ? 85 : 65,
      method: opts.method || 'serverless_html_extract',
      citation_spans: [],
      warnings: [],
    },
  };
}

console.log('Running Arix v4 Vercel Serverless T1-T18 & Parity Suite...');

// 1. Query AST Operator Parsing (T1-T18)
test('AST parses site:, filetype:, intitle:, before:, after:, quoted phrases, exclusions, Boolean CNF, and lang:', () => {
  const ast = parseQueryAst(
    'site:docs.rs filetype:pdf intitle:"async runtime" "zero copy" -deprecated -"legacy api" (tokio OR smol) AND rust after:2023-01-01 before:2026-06-01'
  );
  assert.deepStrictEqual(ast.siteConstraints, ['docs.rs']);
  assert.strictEqual(ast.filetypeConstraint, 'pdf');
  assert.deepStrictEqual(ast.intitleConstraints, ['async runtime']);
  assert.deepStrictEqual(ast.quotedPhrases, ['zero copy']);
  assert.ok(ast.exclusions.includes('deprecated'));
  assert.ok(ast.exclusions.includes('legacy api'));
  assert.strictEqual(ast.afterDate, '2023-01-01');
  assert.strictEqual(ast.beforeDate, '2026-06-01');
  assert.ok(ast.booleanExpr && ast.booleanExpr.type === 'AND');
  // Years inside before:/after: must NOT leak into mandatoryAnchors
  assert.ok(!ast.mandatoryAnchors.includes('2023'));
  assert.ok(!ast.mandatoryAnchors.includes('2026'));
});

// 2. Multilingual T18 Turkish Auto-Detection & Surface Routing
test('T18 Turkish query auto-detects lang=tr and routes Wikipedia to tr.wikipedia.org + Bing setlang=tr', () => {
  const ast = parseQueryAst('açık kaynak arama motoru nedir nasıl çalışır');
  assert.strictEqual(ast.language, 'tr');
  const surfaces = buildSearchSurfaces(ast);
  const wiki = surfaces.find((s) => s.name === 'wikipedia');
  const bing = surfaces.find((s) => s.name === 'bing-rss');
  assert.ok(wiki && wiki.url.startsWith('https://tr.wikipedia.org/'), `Expected tr.wikipedia.org, got ${wiki?.url}`);
  assert.ok(bing && bing.url.includes('setlang=tr'), `Expected setlang=tr in ${bing?.url}`);
});

// 3. Operator-aware Provider Skipping (Battery & Bandwidth Optimization)
test('Operator-aware routing skips Wikipedia/HN/GitHub when site:ietf.org or filetype:pdf is specified', () => {
  const astSite = parseQueryAst('site:ietf.org HTTP/3 QUIC');
  const surfSite = buildSearchSurfaces(astSite).map((s) => s.name);
  assert.ok(!surfSite.includes('wikipedia'), 'Should skip wikipedia on site:ietf.org');
  assert.ok(!surfSite.includes('hn-algolia'), 'Should skip hn-algolia on site:ietf.org');

  const astPdf = parseQueryAst('transformer architecture filetype:pdf');
  const surfPdf = buildSearchSurfaces(astPdf).map((s) => s.name);
  assert.ok(!surfPdf.includes('wikipedia'), 'Should skip wikipedia on filetype:pdf');
  assert.ok(surfPdf.includes('arxiv'), 'Should include arxiv on filetype:pdf');
});

// 4. URL Unwrapping & Canonicalization (Bing /ck/a, DDG /l/?uddg=, UTM stripping)
test('URL unwrapper decodes Bing /ck/a base64url, DDG uddg, and strips utm_* tracking params', () => {
  const target = 'https://docs.rs/tokio/latest/tokio/?utm_source=bing&foo=bar#sec';
  const b64 = Buffer.from(target, 'utf8').toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const bingWrap = `https://www.bing.com/ck/a?u=a1${b64}&ntb=1`;
  const unwrapped = unwrapAndCanonicalizeUrl(bingWrap);
  assert.strictEqual(unwrapped.href, 'https://docs.rs/tokio/latest/tokio/?foo=bar');

  const ddgWrap = 'https://duckduckgo.com/l/?uddg=' + encodeURIComponent('https://example.org/guide?utm_medium=cpc&id=42');
  const ddgClean = unwrapAndCanonicalizeUrl(ddgWrap);
  assert.strictEqual(ddgClean.href, 'https://example.org/guide?id=42');
});

// 5. Full HTML Entity Decoding & DOM-Aware Main-Content Extraction
test('HTML extractor decodes numeric/hex/named entities and strips nav/footer/Wikipedia chrome', () => {
  assert.strictEqual(decodeEntities('Rust &#8212; Fast &amp; Safe &#x27;26 &ldquo;Zero-AI&rdquo; &rsquo;s'), "Rust \u2014 Fast & Safe '26 \u201CZero-AI\u201D \u2019s");
  const html = `
    <html><head><title>Rust Async &#8212; Guide</title>
    <meta property="article:published_time" content="2025-04-12T10:00:00Z">
    <link rel="canonical" href="https://example.org/rust-async"></head>
    <body>
      <nav>Home Pricing Login Cookie Banner</nav>
      <main><h1>Rust Async Runtime</h1>
        <p>Tokio is an event-driven, non-blocking I/O platform for writing asynchronous applications with the Rust programming language. It provides reliable networking, timers, and task scheduling with minimal memory overhead.</p>
        <div class="mw-editsection">[edit]</div>
      </main>
      <footer>Copyright 2025 Privacy Policy</footer>
    </body></html>`;
  const ext = extractHtmlClean(html);
  assert.strictEqual(ext.title, 'Rust Async \u2014 Guide');
  assert.strictEqual(ext.published_at, '2025-04-12');
  assert.strictEqual(ext.canonical_url, 'https://example.org/rust-async');
  assert.ok(ext.text.includes('Tokio is an event-driven'));
  assert.ok(!ext.text.includes('Home Pricing Login'));
  assert.ok(!ext.text.includes('Copyright 2025'));
  assert.ok(!ext.text.includes('[edit]'));
});

// 6. Strict Post-Extraction Operator Enforcement (100% site:, filetype: MIME, intitle:, quotes, exclusions, Boolean, dates)
test('Post-extraction ranker enforces 100% of site:, filetype: MIME, intitle:, quotes, -term, Boolean, and before:/after:', () => {
  // 6a. site: post-redirect mismatch
  const astSite = parseQueryAst('site:rust-lang.org ownership');
  const rSite = rankAndFilterZfpRne(astSite, [
    makePage('https://doc.rust-lang.org/book/ch04.html', 'Rust Ownership', 'Rust ownership rules govern memory safety without garbage collection in Rust programs.'),
    makePage('https://doc.rust-lang.org/redirect', 'Redirected', 'Rust ownership rules govern memory safety.', { final_url: 'https://evil-mirror.example/ch04.html' }),
  ], 10, true);
  assert.strictEqual(rSite.ranked.length, 1);
  assert.strictEqual(rSite.ranked[0].domain, 'doc.rust-lang.org');
  assert.ok(rSite.debug_trace.traces.some((t) => t.reason === 'OPERATOR_SITE_MISMATCH'));

  // 6b. filetype:pdf MIME check rejects text/html pretending to be PDF
  const astPdf = parseQueryAst('attention mechanism filetype:pdf');
  const rPdf = rankAndFilterZfpRne(astPdf, [
    makePage('https://arxiv.org/pdf/1706.03762.pdf', 'Attention Is All You Need', 'The attention mechanism allows modeling of dependencies without regard to distance in sequences.', { content_type: 'application/pdf', method: 'serverless_pdf_extract' }),
    makePage('https://spam.example/attention.pdf', 'Fake PDF HTML Wrapper', 'The attention mechanism HTML landing page that is actually text/html not PDF.', { content_type: 'text/html; charset=utf-8', method: 'serverless_html_extract' }),
  ], 10, true);
  assert.strictEqual(rPdf.ranked.length, 1);
  assert.strictEqual(rPdf.ranked[0].url, 'https://arxiv.org/pdf/1706.03762.pdf');
  assert.ok(rPdf.debug_trace.traces.some((t) => t.reason === 'OPERATOR_FILETYPE_MIME_MISMATCH'));

  // 6c. intitle: enforcement
  const astTitle = parseQueryAst('intitle:benchmark rust crawler');
  const rTitle = rankAndFilterZfpRne(astTitle, [
    makePage('https://a.example/1', 'Rust Crawler Benchmark 2025', 'Detailed rust crawler benchmark measuring throughput and latency across 180 URLs.'),
    makePage('https://b.example/2', 'Rust Crawler Overview', 'This page mentions benchmark in the body only, not in the title.'),
  ], 10, true);
  assert.strictEqual(rTitle.ranked.length, 1);
  assert.strictEqual(rTitle.ranked[0].url, 'https://a.example/1');
  assert.ok(rTitle.debug_trace.traces.some((t) => t.reason === 'OPERATOR_INTITLE_MISMATCH'));

  // 6d. -term exclusion with word-boundary safety (-java must NOT drop javascript!)
  const astExcl = parseQueryAst('crawler -java');
  const rExcl = rankAndFilterZfpRne(astExcl, [
    makePage('https://a.example/js', 'JavaScript Web Crawler', 'Modern JavaScript web crawler architecture using Node streams and async workers.'),
    makePage('https://b.example/java', 'Java Web Crawler', 'Enterprise Java web crawler built with Spring Boot and Maven.'),
  ], 10, true);
  assert.strictEqual(rExcl.ranked.length, 1);
  assert.strictEqual(rExcl.ranked[0].url, 'https://a.example/js');
  assert.ok(rExcl.debug_trace.traces.some((t) => t.reason === 'OPERATOR_EXCLUSION_VIOLATION'));

  // 6e. before: / after: date bounds
  const astDate = parseQueryAst('rust release after:2024-01-01 before:2025-12-31');
  const rDate = rankAndFilterZfpRne(astDate, [
    makePage('https://a.example/2025', 'Rust 2025 Release', 'Rust release notes covering async closures and compiler speedups in 2025.', { published_at: '2025-02-20' }),
    makePage('https://b.example/2022', 'Rust 2022 Release', 'Rust release notes from 2022 before the requested window.', { published_at: '2022-05-10' }),
    makePage('https://c.example/2026', 'Rust 2026 Release', 'Rust release notes from 2026 after the requested window.', { published_at: '2026-03-01' }),
  ], 10, true);
  assert.strictEqual(rDate.ranked.length, 1);
  assert.strictEqual(rDate.ranked[0].url, 'https://a.example/2025');

  // 6f. Boolean CNF (tokio OR smol) AND rust
  const astBool = parseQueryAst('(tokio OR smol) AND rust');
  const rBool = rankAndFilterZfpRne(astBool, [
    makePage('https://a.example/smol', 'Smol Rust Async', 'Smol is a small and fast async runtime written in Rust for lightweight networking.'),
    makePage('https://b.example/only-rust', 'Rust Basics', 'Rust ownership and borrowing guide with no async runtime mentioned.'),
  ], 10, true);
  assert.strictEqual(rBool.ranked.length, 1);
  assert.strictEqual(rBool.ranked[0].url, 'https://a.example/smol');
});

// 7. Genuine BM25F Ranking + Wikipedia Diversity Cap (<= 2) + ZERO Fake Position Scores
test('BM25F ranks relevant non-Wikipedia pages above Wikipedia & caps Wikipedia at <= 2 (no 95/92/89 fake scores)', () => {
  const ast = parseQueryAst('rust web crawler architecture');
  const cands = [
    // 5 Wikipedia pages first in insertion order (previously caused 54% Wikipedia domination!)
    ...Array.from({ length: 5 }, (_, i) =>
      makePage(
        `https://en.wikipedia.org/wiki/Crawler_${i}`,
        `Web crawler topic ${i}`,
        `General encyclopedia entry ${i} mentioning web crawler history and indexing basics with unique text ${i * 137} alpha beta gamma delta.`,
        { providers: ['wikipedia'] }
      )
    ),
    makePage(
      'https://docs.rs/arix/latest/',
      'Rust Web Crawler Architecture Guide',
      'Rust web crawler architecture uses zero-copy HTTP/2 streaming, BM25F ranking, and SimHash deduplication for high-throughput crawling.',
      { providers: ['bing-rss', 'github'], published_at: '2025-11-01' }
    ),
    makePage(
      'https://github.com/rust-crawler/engine',
      'Rust Web Crawler Engine',
      'High-performance rust web crawler architecture with async tokio runtime, robots.txt compliance, and bounded memory pools.',
      { providers: ['github', 'hn-algolia'], published_at: '2025-10-15' }
    ),
  ];

  const out = rankAndFilterZfpRne(ast, cands, 10, true);
  assert.ok(out.ranked.length >= 3);
  // Top result must be a high-relevance non-Wikipedia doc, NOT insertion-order Wikipedia #0
  assert.ok(!out.ranked[0].domain.endsWith('wikipedia.org'), `Expected non-Wikipedia #1, got ${out.ranked[0].domain}`);
  // Wikipedia capped at <= 2
  const wikiCount = out.ranked.filter((r) => r.domain.endsWith('wikipedia.org')).length;
  assert.ok(wikiCount <= 2, `Wikipedia must be capped at <= 2, got ${wikiCount}`);
  // Scores must NOT be fake 95, 92, 89...
  const fakeScores = out.ranked.every((r, idx) => r.final_score === Math.max(10, 95 - idx * 3));
  assert.strictEqual(fakeScores, false, 'Scores must be real BM25F+MMR scores, not position-based 95-idx*3');
  assert.ok(out.ranked[0].bm25f_score > 0, 'bm25f_score must be computed');
});

// 8. Honest SHA-256 Digest Metadata (NO fake blake3_hex)
test('Lossless compression uses honest digest_alg=sha256 without fake blake3_hex alias and round-trips 100%', () => {
  const sample = 'Arix Engine Zero-AI Architecture Benchmark https://docs.rs/arix-v4/latest/engine '.repeat(12);
  const res = compressLossless(sample);
  assert.strictEqual(decompressLossless(res.compressed_payload), sample);
  assert.strictEqual(res.compression.digest_alg, 'sha256');
  assert.ok(res.compression.sha256_hex && res.compression.sha256_hex.length === 64);
  assert.strictEqual(res.compression.blake3_hex, undefined, 'Must NOT alias SHA-256 as blake3_hex');
  assert.strictEqual(res.compression.tokenizer, 'approx_chars_div_4');
});


// --- Red-Team Pass Regression Tests ---
test('Red-Team: after:2024 normalizes to 2024-12-31, missing dates rejected with OPERATOR_DATE_MISSING', () => {
  const ast = parseQueryAst('rust after:2024');
  assert.strictEqual(ast.afterDate, '2024-12-31');
  const out = rankAndFilterZfpRne(ast, [
    makePage('https://a.example/2025', 'Rust 2025', 'Rust 2025 release notes and compiler upgrades.', { published_at: '2025-03-01' }),
    makePage('https://b.example/2024', 'Rust 2024', 'Rust 2024 mid-year release notes.', { published_at: '2024-06-15' }),
    makePage('https://c.example/nodate', 'Rust Undated', 'Rust undated article with no publication date.', { published_at: null }),
  ], 10, true);
  assert.strictEqual(out.ranked.length, 1);
  assert.strictEqual(out.ranked[0].url, 'https://a.example/2025');
  assert.ok(out.debug_trace.traces.some((t) => t.reason === 'OPERATOR_DATE_MISSING'));
});

test('Red-Team: -site: is NOT inverted, intitle: is word-boundary safe, Turkish İ matches istanbul, and OR phrases are not AND-ed', () => {
  const astNeg = parseQueryAst('rust -site:reddit.com -arşiv');
  assert.deepStrictEqual(astNeg.siteConstraints, []);
  assert.ok(astNeg.exclusions.includes('arşiv'));

  const astTitle = parseQueryAst('intitle:rust systems');
  const outTitle = rankAndFilterZfpRne(astTitle, [
    makePage('https://a.example/trust', 'Trustworthy Systems', 'Trustworthy systems engineering overview.'),
    makePage('https://b.example/rust', 'Rust Systems Guide', 'Rust systems programming guide.'),
  ], 10, true);
  assert.strictEqual(outTitle.ranked.length, 1);
  assert.strictEqual(outTitle.ranked[0].url, 'https://b.example/rust');

  const astTr = parseQueryAst('İstanbul rehberi');
  assert.ok(astTr.coreTerms.includes('istanbul'), `Expected istanbul, got ${JSON.stringify(astTr.coreTerms)}`);

  const astOr = parseQueryAst('"rust crawler" OR "python scraper"');
  assert.strictEqual(astOr.quotedPhrases.length, 0);
  const outOr = rankAndFilterZfpRne(astOr, [
    makePage('https://a.example/rc', 'Rust Crawler', 'A fast rust crawler implementation in pure Rust.'),
  ], 10, true);
  assert.strictEqual(outOr.ranked.length, 1);
});

test('Red-Team: decompressLossless blocks exponential dictionary-expansion DoS and handles CRLF', () => {
  let dict = ['§00:=AAAAAAAAAAAAAAAA'];
  for (let i = 1; i <= 24; i++) {
    const prev = `§${(i - 1).toString(16).padStart(2, '0')}`;
    const cur = `§${i.toString(16).padStart(2, '0')}`;
    dict.push(`${cur}:=${prev}${prev}`);
  }
  const bomb = `@ARIX4[§]\n@DICT{${dict.join('|')}}\n§18`;
  assert.throws(() => decompressLossless(bomb), /DECOMPRESS_LIMIT_EXCEEDED/);

  const sample = 'Arix Engine Deterministic Compression CRLF Test Payload https://docs.rs/arix '.repeat(10);
  const packed = compressLossless(sample).compressed_payload.replace(/\n/g, '\r\n');
  assert.strictEqual(decompressLossless(packed).replace(/\r\n/g, '\n'), sample);
});



const _internals = handler._internals;

test('Problem 1: Recursive-descent Boolean precedence foo OR (bar AND baz) + T14 language:Rust', () => {
  const ast = _internals.parseQueryAst('foo OR (bar AND baz)');
  assert.ok(ast.booleanExpr);
  assert.strictEqual(ast.booleanExpr.type, 'OR');
  assert.strictEqual(_internals.evalBooleanExpr(ast.booleanExpr, 'only foo here', ['only', 'foo', 'here']), true);
  assert.strictEqual(_internals.evalBooleanExpr(ast.booleanExpr, 'has bar and baz', ['has', 'bar', 'and', 'baz']), true);
  assert.strictEqual(_internals.evalBooleanExpr(ast.booleanExpr, 'only bar here', ['only', 'bar', 'here']), false);

  const astT14 = _internals.parseQueryAst('site:github.com "robots.txt" crawler language:Rust');
  assert.strictEqual(astT14.codeLanguage, 'rust');
  assert.strictEqual(astT14.explicitLanguage, null);
});

test('Problem 2: Pre-crawl gatekeeper does NOT drop body-only quoted phrase ("token bucket" rate limiter)', () => {
  const ast = _internals.parseQueryAst('"token bucket" rate limiter');
  const gate = _internals.applyPreCrawlGatekeeper(ast, [
    {
      url: 'https://blog.example.org/rate-limiter',
      title: 'Building a Production Rate Limiter in Rust',
      snippet: 'A practical guide to API rate limiting and congestion control.',
      providers: ['bing-rss'],
    },
    {
      url: 'https://docs.example.org/token-bucket-rate-limiter',
      title: 'Token Bucket Rate Limiter Design',
      snippet: 'The token bucket rate limiter algorithm enforces smooth bursts.',
      providers: ['ddg-html'],
    },
  ], 10);
  assert.strictEqual(gate.qualified.length, 2, 'Truncated snippet omitting quoted phrase must survive to crawl');
  assert.strictEqual(gate.qualified[0].url, 'https://docs.example.org/token-bucket-rate-limiter');
});

test('Problem 3: HTML language extraction (<html lang> + content fallback) & strict lang: enforcement', () => {
  const htmlTr = '<html lang="tr-TR"><head><title>Arama Motoru</title></head><body><main><p>Açık kaynak web arama motoru mimarisi ve indeksleme.</p></main></body></html>';
  const extTr = _internals.extractHtmlClean(htmlTr);
  assert.strictEqual(extTr.language, 'tr');

  const htmlEn = '<html lang="en-US"><head><title>Arama Motoru</title></head><body><main><p>Open source web search engine architecture and indexing.</p></main></body></html>';
  const extEn = _internals.extractHtmlClean(htmlEn);
  assert.strictEqual(extEn.language, 'en');

  const ast = _internals.parseQueryAst('arama motoru lang:tr');
  assert.strictEqual(ast.explicitLanguage, 'tr');
  const ranked = _internals.rankAndFilterZfpRne(ast, [
    {
      url: 'https://tr.example.org/arama',
      title: extTr.title,
      snippet: extTr.text,
      providers: ['bing-rss'],
      pre_crawl_score: 20,
      page: { ok: true, url: 'https://tr.example.org/arama', final_url: 'https://tr.example.org/arama', title: extTr.title, text: extTr.text, language: extTr.language, word_count: 10, method: 'serverless_html_extract', quality: 85 },
    },
    {
      url: 'https://en.example.org/arama',
      title: extEn.title,
      snippet: extEn.text,
      providers: ['bing-rss'],
      pre_crawl_score: 20,
      page: { ok: true, url: 'https://en.example.org/arama', final_url: 'https://en.example.org/arama', title: extEn.title, text: extEn.text + ' arama motoru', language: extEn.language, word_count: 14, method: 'serverless_html_extract', quality: 85 },
    },
  ], 10, true);
  assert.strictEqual(ranked.ranked.length, 1);
  assert.strictEqual(ranked.ranked[0].url, 'https://tr.example.org/arama');
  assert.ok(ranked.debug_trace.traces.some((t) => t.reason === 'OPERATOR_LANGUAGE_MISMATCH'));
});

test('Problem 4: One-way siteAllows prevents site:docs.github.com from activating github.com API', () => {
  const astSub = _internals.parseQueryAst('site:docs.github.com actions');
  assert.strictEqual(_internals.siteAllows(astSub, 'github.com'), false);
  assert.strictEqual(_internals.siteAllows(astSub, 'docs.github.com'), true);
  const surfaces = _internals.buildSearchSurfaces(astSub);
  assert.strictEqual(surfaces.some((s) => s.name === 'github'), false, 'github repo API must not run for site:docs.github.com');

  const astRoot = _internals.parseQueryAst('site:github.com "robots.txt" crawler language:Rust');
  const rootSurfaces = _internals.buildSearchSurfaces(astRoot);
  const gh = rootSurfaces.find((s) => s.name === 'github');
  assert.ok(gh && gh.url.includes('language%3Arust'), 'T14 must pass language:rust to GitHub API');
});

test('Problem 5: Pure Node.js native /FlateDecode PDF decompression + BT/ET Tj/TJ + metadata', () => {
  const zlib = require('zlib');
  const pdfContent = 'BT /F1 12 Tf 72 720 Td (Web Search Engine Architecture) Tj 0 -18 Td [(Token ) -150 (Bucket ) -150 (Rate Limiter)] TJ ET';
  const compressed = zlib.deflateSync(Buffer.from(pdfContent, 'latin1'));
  const header = Buffer.from(
    '%PDF-1.4\n1 0 obj << /Title (Search Engine Architecture PDF) /CreationDate (D:20240512100000Z) >> endobj\n' +
    `2 0 obj << /Length ${compressed.length} /Filter /FlateDecode >>\nstream\n`,
    'latin1'
  );
  const trailer = Buffer.from('\nendstream\nendobj\n%%EOF', 'latin1');
  const pdfBuf = Buffer.concat([header, compressed, trailer]);

  const parsed = _internals.extractPdfPureNode(pdfBuf);
  assert.strictEqual(parsed.title, 'Search Engine Architecture PDF');
  assert.strictEqual(parsed.published_at, '2024-05-12');
  assert.ok(parsed.text.includes('Web Search Engine Architecture'), 'Must inflate FlateDecode Tj text');
  assert.ok(parsed.text.includes('Token Bucket Rate Limiter'), 'Must decode TJ array text');
});

test('Algorithm 6 (CP-ESC): Canonical ID, Provenance DAG, Correlated-Family Consensus, 10-field Certificate', () => {
  assert.strictEqual(_internals.providerFamily('bing-html'), 'bing_family');
  assert.strictEqual(_internals.providerFamily('bing-rss'), 'bing_family');
  assert.strictEqual(_internals.providerFamily('ddg-html'), 'ddg_family');

  const ast = _internals.parseQueryAst('RFC 9110 HTTP semantics caching');
  const mk = (url, domain, title, text, providers, pub) => ({
    url,
    title,
    snippet: text.slice(0, 100),
    providers,
    pre_crawl_score: 25,
    page: {
      ok: true, url, final_url: url, title, text, language: 'en',
      published_at: pub, content_type: 'text/html', method: 'serverless_html_extract',
      word_count: text.split(/\s+/).length, quality: 90,
    },
  });
  const zfp = _internals.rankAndFilterZfpRne(ast, [
    mk('https://www.rfc-editor.org/rfc/rfc9110.html', 'rfc-editor.org', 'RFC 9110: HTTP Semantics',
       'RFC 9110 defines HTTP semantics, caching directives, status codes, methods, and message framing for internet clients.',
       ['bing-html', 'ddg-html', 'arxiv'], '2022-06-01'),
    mk('https://datatracker.ietf.org/doc/html/rfc9110', 'datatracker.ietf.org', 'RFC 9110 - HTTP Semantics (IETF Datatracker)',
       'Official IETF Datatracker mirror of RFC 9110 HTTP semantics and caching directives published June 2022.',
       ['bing-html', 'bing-rss'], '2022-06-02'),
    mk('https://medium.com/@blog/rfc-9110-summary', 'medium.com', 'Summary of RFC 9110 HTTP Semantics and Caching',
       'This post summarizes https://www.rfc-editor.org/rfc/rfc9110.html and explains HTTP semantics and caching headers.',
       ['bing-html', 'bing-rss'], '2024-03-10'),
  ], 10, true);

  assert.strictEqual(zfp.ranked.length, 3);
  assert.strictEqual(_internals.resolveCanonicalId(zfp.ranked[0]), 'rfc:9110');

  const rm3 = _internals.computeRm3Expansion(ast, zfp.ranked);
  assert.ok(typeof rm3.drift_js === 'number');

  const out = _internals.runCpesc(ast, zfp.ranked, rm3, false, true);
  assert.strictEqual(out.results.length, 3);
  assert.strictEqual(out.summary.fallback_tier, 0);
  assert.strictEqual(out.summary.verification_status, 'verified');
  assert.strictEqual(out.summary.canonical_clusters, 1);
  assert.strictEqual(out.summary.audit_trace.length, 3);

  const primary = out.results.find((r) => r.domain.includes('rfc-editor.org'));
  assert.ok(primary.exactness_certificate);
  assert.strictEqual(Object.keys(primary.exactness_certificate).length, 10);
  assert.strictEqual(primary.exactness_certificate.predicate_pass, true);
  assert.strictEqual(primary.exactness_certificate.provenance_role, 'Primary');
  assert.strictEqual(primary.exactness_certificate.consensus_rank, 1);
  assert.strictEqual(primary.exactness_certificate.extraction_verified, true);
  assert.strictEqual(primary.exactness_certificate.date_confidence, 'Verified');

  const mirror = out.results.find((r) => r.domain.includes('datatracker.ietf.org'));
  assert.strictEqual(mirror.exactness_certificate.provenance_role, 'OfficialMirror');

  const agg = out.results.find((r) => r.domain.includes('medium.com'));
  assert.strictEqual(agg.exactness_certificate.provenance_role, 'Aggregator');

  const replay = _internals.runCpesc(ast, zfp.ranked, rm3, false, true);
  assert.strictEqual(out.summary.replay_hash, replay.summary.replay_hash);
});


test('Algorithm 7 (ZFBA-LHC): Phase A Evidence-Gated Filter, Sidecar Recovery, Phase B 5-Tier Bijection & Lexical JSON/MD', () => {
  const {
    extractDomBlocks,
    phaseAFilterBlocks,
    restoreBlocksFromSidecar,
    encodePhaseBLhc,
    decodeZfbaLhc,
    runZfbaLhcOnHtml,
    encodeBatchZfbaLhc,
  } = _internals;

  // 1. Official RFC/docs HTML: nav/cookie moved to recovery sidecar, code/table/RFC immune
  const rfcHtml = `<html><body>
    <nav class="navbar"><a href="/a">Home</a> | <a href="/b">Docs</a> | <a href="/c">Sign in</a> | <a href="/d">Subscribe</a></nav>
    <div class="cookie-banner" role="dialog"><a href="/c">Accept all cookies</a> | <a href="/p">Privacy preferences</a></div>
    <main>
      <h1>RFC 9110 HTTP Semantics Specification</h1>
      <p>This specification defines HTTP/1.1, HTTP/2, and HTTP/3 message framing and caching rules.</p>
      <pre><code>    const token = "keep exact indent";\n    console.log(token.length);</code></pre>
      <table><tr><th>Header</th><th>Requirement</th></tr><tr><td>Host</td><td>MUST be sent</td></tr></table>
    </main>
  </body></html>`;
  const r = runZfbaLhcOnHtml(rfcHtml, ['RFC 9110']);
  assert.ok(r.canonical_content.includes('RFC 9110'));
  assert.ok(r.canonical_content.includes('keep exact indent'));
  assert.ok(r.canonical_content.includes('MUST be sent'));
  assert.ok(!r.canonical_content.includes('Accept all cookies'));
  assert.ok(r.recovery_sidecar.length >= 1, 'All excluded blocks must be in auditable recovery sidecar');
  assert.strictEqual(r.report.byte_equal_verified, true);
  assert.strictEqual(r.report.digest_verified, true);
  assert.strictEqual(r.report.tokenizer, 'o200k_base_heuristic_js');

  // 2. Repeated same-host paragraph -> QUARANTINE (NEVER auto-DROP_BLOAT) + deterministic recovery
  const repHtml = `<html><body><article>
    <p>Standard legal compliance clause required on every technical manual page across this domain.</p>
    <p>Unique section body explaining distributed consensus algorithms and deterministic state machines.</p>
  </article></body></html>`;
  const blocks = extractDomBlocks(repHtml);
  const hostCounts = new Map([[blocks[0].hash_64, 5]]);
  const pa = phaseAFilterBlocks(blocks, [], hostCounts);
  assert.strictEqual(pa.quarantined_blocks, 1);
  assert.strictEqual(pa.dropped_blocks, 0);
  assert.strictEqual(pa.recovery_sidecar[0].classification, 'QUARANTINE');
  const restored = restoreBlocksFromSidecar(pa, [pa.recovery_sidecar[0].block_id]);
  assert.ok(restored.includes('Standard legal compliance clause'));
  assert.ok(restored.includes('Unique section body'));

  // 3. Unicode, Turkish, emoji, mixed CRLF/LF, and literal sigils across ALL 5 tiers
  const tricky = [
    'İstanbul açık kaynak arama motoru 🚀 § ¤ ¦ ¬ ¶\r\n',
    'Distributed systems architecture specification for distributed systems architecture.\n',
    'Distributed systems architecture specification for distributed systems architecture.\r\n',
    'Distributed systems architecture specification for distributed systems architecture.\n',
    'See [https://example.org/spec/rfc9110](https://example.org/spec/rfc9110) and [https://example.org/spec/rfc9110](https://example.org/spec/rfc9110).\r\n',
    '            indented_code_line_alpha = 1;\r\n',
    '            indented_code_line_beta  = 2;\n',
  ].join('');
  for (let tier = 0; tier <= 4; tier++) {
    const enc = encodePhaseBLhc(tricky, { forceTier: tier });
    assert.strictEqual(enc.report.byte_equal_verified, true);
    const dec = decodeZfbaLhc(enc.payload).text;
    assert.strictEqual(Buffer.compare(Buffer.from(dec, 'utf8'), Buffer.from(tricky, 'utf8')), 0, `Tier ${tier} mismatch`);
  }

  // 4. Lexical JSON preservation (duplicate keys, 1 vs 1.0 vs 1e0, Unicode escapes, CRLF)
  const lexJson = [
    '[\r\n',
    '  {"id": 1, "id": 1.0, "scale": 1e0, "label": "caf\\u00e9", "status": "active_node_alpha"},\r\n',
    '  {"id": 2, "id": 2.0, "scale": 2e0, "label": "na\\u00efve", "status": "active_node_alpha"},\r\n',
    '  {"id": 3, "id": 3.0, "scale": 3e0, "label": "r\\u00e9sum\\u00e9", "status": "active_node_alpha"},\r\n',
    '  {"id": 4, "id": 4.0, "scale": 4e0, "label": "pi\\u00f1ata", "status": "active_node_alpha"}\r\n',
    ']',
  ].join('');
  const encJson = encodePhaseBLhc(lexJson);
  assert.strictEqual(decodeZfbaLhc(encJson.payload).text, lexJson);

  // 5. Markdown table with escaped pipes \|, alignment markers, empty cells, irregular row, CRLF
  const mdTable = [
    '| ColumnAlpha          | ColumnBeta           | Notes                |\r\n',
    '| :------------------- | :------------------: | -------------------: |\r\n',
    '| a\\|b                 |                      | value one            |\r\n',
    '| c\\|d                 | center               | value two            |\r\n',
    '| irregular_row        | only_two_cols |\n',
  ].join('');
  const encMd = encodePhaseBLhc(mdTable);
  assert.strictEqual(decodeZfbaLhc(encMd.payload).text, mdTable);

  // 6. Short high-entropy -> monotonicity bypass_raw
  const hiEnt = 'CVE-2025-12345 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 v1.82.0';
  const encShort = encodePhaseBLhc(hiEnt);
  assert.strictEqual(encShort.report.bypass_raw, true);
  assert.strictEqual(encShort.report.emitted_tier, 'tier4_raw_passthrough');

  // 7. Working memory cap fallback reports attempted_tier != emitted_tier
  const repDoc = 'The canonical provenance consensus engine verifies exact predicate satisfaction across independent provider families.\n'.repeat(12);
  const encMem = encodePhaseBLhc(repDoc, { maxWorkingMemBytes: 64 });
  assert.strictEqual(encMem.report.attempted_tier, 'tier1_local_only');
  assert.notStrictEqual(encMem.report.emitted_tier, 'tier1_local_only');
  assert.strictEqual(decodeZfbaLhc(encMem.payload).text, repDoc);

  // 8. Batch Tier 0 cross-document encoding: each page independently decodable & saves tokens
  const batch = encodeBatchZfbaLhc([repDoc, repDoc]);
  assert.strictEqual(batch.length, 2);
  for (const b of batch) {
    assert.strictEqual(b.report.bypass_raw, false);
    assert.ok(b.report.lossless_saved_tokens > 0);
    assert.strictEqual(decodeZfbaLhc(b.payload).text, repDoc);
  }

  // 9. Malformed payloads rejected cleanly
  assert.throws(() => decodeZfbaLhc('@ARIX7[v=99,sig=§]\nbody'));
  assert.throws(() => decodeZfbaLhc('@ARIX7[v=1,sig=§]\n@DICT{0:=§1;1:=§0}\n§0'));
  assert.throws(() => decodeZfbaLhc('@ARIX7[v=1,sig=§,h=0000]\nhello'));
  assert.throws(() => decodeZfbaLhc('@ARIX7[v=1,sig=§]\n§I999999:boom'));
  assert.throws(() => decodeZfbaLhc('@ARIX7[v=1,sig=§]\ndangling§'));
});


test('Algorithm 7 Red-Team Regressions: @ARIX7[ framing, mandatory h=, 22-phrase keys, σJ fseps, BMP sigil, stack DOM', () => {
  const { extractDomBlocks, phaseAFilterBlocks, encodePhaseBLhc, decodeZfbaLhc } = _internals;

  // Fix 2: @ARIX7[-prefixed raw passthrough round-trips cleanly
  for (const raw of ['@ARIX7[short raw', '@ARIX7[v=1,sig=§]\nhello']) {
    const enc = encodePhaseBLhc(raw);
    assert.strictEqual(enc.report.byte_equal_verified, true);
    assert.strictEqual(decodeZfbaLhc(enc.payload).text, raw);
  }

  // Fix 2: Missing h= rejected
  assert.throws(() => decodeZfbaLhc('@ARIX7[v=1,sig=§]\nforged'));
  // Fix 4: Malformed σJ fseps underflow rejected
  assert.throws(() => decodeZfbaLhc('@ARIX7[v=1,sig=§,h=0123456789abcdef]\n§J[||||;k1\x1e|k2\x1e;v1|v2]'));
  // Fix 5: Non-BMP surrogate sigil/key rejected
  assert.throws(() => decodeZfbaLhc('@ARIX7[v=1,sig=🔥,h=0123456789abcdef]\n🔥0'));
  assert.throws(() => decodeZfbaLhc('@ARIX7[v=1,sig=§,h=0123456789abcdef]\n@DICT{🚀:=hi}\n§🚀'));

  // Fix 6 & 4: 22 distinct repeated phrases + self-link compress cleanly
  let many = 'Link [https://example.com/repeated/resource/path/v1](https://example.com/repeated/resource/path/v1)\n';
  for (let i = 0; i < 22; i++) {
    many += `Distinct phrase alpha${String(i).padStart(2, '0')} engineering architecture subsystem specification.\n`.repeat(4);
  }
  const encMany = encodePhaseBLhc(many);
  assert.strictEqual(encMany.report.bypass_raw, false);
  assert.ok(encMany.report.lossless_saved_tokens > 0);
  assert.strictEqual(decodeZfbaLhc(encMany.payload).text, many);

  // Fix 9: Nested same-tag HTML, hidden propagation, and inline <code> immunity
  const nestedHtml = '<div class="outer"><div class="inner">Inner A</div> Outer B</div><div hidden><div>HiddenInner</div><p>HiddenSecret</p></div><p class="cookie-banner"><a href="/a">Accept all cookies</a> via <code>initConsent()</code></p>';
  const blocks = extractDomBlocks(nestedHtml);
  const allText = blocks.map((b) => b.text).join(' ');
  assert.ok(allText.includes('Inner A') && allText.includes('Outer B'), 'Nested same-tag outer text must not be dropped');
  assert.ok(!allText.includes('HiddenSecret'), 'Outer hidden attribute must propagate to descendants');
  const pa = phaseAFilterBlocks(blocks);
  assert.ok(pa.canonical_content.includes('initConsent()'), 'Inline <code> must trigger immunity lock');
});

console.log(`\nAll ${passed}/${passed} Vercel Serverless T1-T18 & Parity tests PASSED!`);
