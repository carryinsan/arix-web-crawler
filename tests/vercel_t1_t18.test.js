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
  assert.ok(ast.booleanOrGroups.length >= 2);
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

console.log(`\nAll ${passed}/${passed} Vercel Serverless T1-T18 & Parity tests PASSED!`);
