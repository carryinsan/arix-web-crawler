import assert from "node:assert/strict";
import http from "node:http";
import { ArixClient, ArixError, createArixVercelTools } from "../src/index.mjs";

const state = {
  retry429Remaining: 0,
  retry503Remaining: 0,
  lastBody: null,
  lastAuth: null,
};

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      resolve(raw ? JSON.parse(raw) : {});
    });
  });
}

function sendJson(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

const server = http.createServer(async (req, res) => {
  state.lastAuth = req.headers.authorization || null;

  if (req.headers.authorization === "Bearer bad_key") {
    return sendJson(res, 401, {
      ok: false,
      error: { code: "INVALID_API_KEY", message: "API key invalid" },
    });
  }

  if (state.retry429Remaining > 0) {
    state.retry429Remaining--;
    return sendJson(
      res,
      429,
      { ok: false, error: { code: "RATE_LIMITED", message: "Too many requests", retryable: true } },
      { "Retry-After": "0.01" }
    );
  }

  if (state.retry503Remaining > 0) {
    state.retry503Remaining--;
    return sendJson(res, 503, {
      ok: false,
      error: { code: "TIMEOUT", message: "Service busy", retryable: true },
    });
  }

  if (req.method === "POST" && req.url === "/v1/search-and-extract") {
    const body = await readBody(req);
    state.lastBody = body;
    if (body.query === "ssrf-block") {
      return sendJson(res, 403, {
        ok: false,
        error: { code: "SSRF_BLOCKED", message: "Blocked internal address" },
      });
    }
    return sendJson(res, 200, [
      { url: "https://httpwg.org/specs/rfc9110.html", content: "RFC 9110 compressed content" },
    ]);
  }

  if (req.method === "POST" && req.url === "/v1/extract") {
    const body = await readBody(req);
    state.lastBody = body;
    return sendJson(
      res,
      200,
      (body.urls || []).map((u) => ({ url: u, content: `Content of ${u}` }))
    );
  }

  if (req.method === "POST" && req.url === "/v1/map") {
    const body = await readBody(req);
    state.lastBody = body;
    return sendJson(res, 200, {
      ok: true,
      root_url: body.url,
      count: 2,
      urls: [`${body.url}/docs`, `${body.url}/changelog`],
    });
  }

  if (req.method === "POST" && req.url === "/v1/crawl") {
    const body = await readBody(req);
    state.lastBody = body;
    if (body.async) {
      return sendJson(res, 202, {
        ok: true,
        job_id: "crawl_ts_99",
        status: "queued",
        status_url: "/v1/crawl/crawl_ts_99",
      });
    }
    if (body.stream) {
      res.writeHead(200, { "Content-Type": "application/x-ndjson" });
      res.write(JSON.stringify({ event: "start", url: body.url }) + "\n");
      res.write(
        JSON.stringify({
          event: "page",
          url: `${body.url}/intro`,
          depth: 0,
          page: { url: `${body.url}/intro`, content: "Intro page" },
        }) + "\n"
      );
      res.end(JSON.stringify({ event: "done", summary: { pages_crawled: 1 } }) + "\n");
      return;
    }
    return sendJson(res, 200, [{ url: body.url, content: "Sync crawl result" }]);
  }

  if (req.method === "GET" && req.url === "/v1/crawl/crawl_ts_99") {
    return sendJson(res, 200, {
      ok: true,
      job_id: "crawl_ts_99",
      status: "completed",
      pages_crawled: 1,
      pages: [{ url: "https://example.com/1", content: "Done page" }],
    });
  }

  if (req.method === "DELETE" && req.url === "/v1/crawl/crawl_ts_99") {
    return sendJson(res, 200, { ok: true, job_id: "crawl_ts_99", status: "cancelled" });
  }

  if (req.method === "POST" && req.url === "/v1/compress") {
    const body = await readBody(req);
    return sendJson(res, 200, {
      ok: true,
      compressed_text: `@ARIX4[§,0]\n${body.text}`,
      compression: { saved_tokens: 4, round_trip_verified: true },
    });
  }

  if (req.method === "POST" && req.url === "/v1/decompress") {
    const body = await readBody(req);
    return sendJson(res, 200, {
      ok: true,
      text: body.payload.replace(/^@ARIX4\[§,0\]\n/, ""),
      blake3_hex: "0".repeat(64),
      verified: true,
    });
  }

  if (req.method === "GET" && req.url === "/v1/usage") {
    return sendJson(res, 200, {
      ok: true,
      email: "ts@example.com",
      plan: "free",
      quota: { used_month: 7, limit_month: 5000 },
      analytics: { tokens_saved_total: 1200 },
      keys: [],
    });
  }

  return sendJson(res, 404, { ok: false, error: { code: "NOT_FOUND", message: "Not found" } });
});

async function runTests() {
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  const tests = [];
  const test = (name, fn) => tests.push({ name, fn });

  test("searchAndExtract AI-Minimal & options", async () => {
    const client = new ArixClient({ apiKey: "arix_live_ts", baseUrl, backoffBaseMs: 5 });
    const res = await client.searchAndExtract({
      query: "RFC 9110",
      count: 5,
      redact_pii: true,
      sanitize_prompt_injection: true,
    });
    assert.equal(Array.isArray(res), true);
    assert.equal(res[0].url, "https://httpwg.org/specs/rfc9110.html");
    assert.equal(state.lastAuth, "Bearer arix_live_ts");
    assert.equal(state.lastBody.redact_pii, true);
  });

  test("extract, map, compress, decompress, usage", async () => {
    const client = new ArixClient({ apiKey: "arix_live_ts", baseUrl });
    const ext = await client.extract({ urls: ["https://example.com/a"], extract_mode: "markdown" });
    assert.equal(ext[0].content, "Content of https://example.com/a");

    const mapped = await client.map({ url: "https://example.com", max_urls: 100 });
    assert.equal(mapped.count, 2);
    assert.equal(mapped.urls[0], "https://example.com/docs");

    const comp = await client.compress({ text: "repeat repeat" });
    assert.equal(comp.ok, true);
    const dec = await client.decompress({ payload: comp.compressed_text });
    assert.equal(dec.text, "repeat repeat");

    const usage = await client.usage();
    assert.equal(usage.email, "ts@example.com");
  });

  test("crawl async job lifecycle + crawlStream NDJSON", async () => {
    const client = new ArixClient({ apiKey: "arix_live_ts", baseUrl });
    const job = await client.crawl({ url: "https://example.com", async: true, delta_mode: true });
    assert.equal(job.job_id, "crawl_ts_99");
    assert.equal(job.status, "queued");

    const polled = await client.getCrawlJob(job.job_id);
    assert.equal(polled.status, "completed");

    const cancelled = await client.cancelCrawlJob(job.job_id);
    assert.equal(cancelled.status, "cancelled");

    const events = [];
    for await (const ev of client.crawlStream({ url: "https://example.com", max_pages: 5 })) {
      events.push(ev);
    }
    assert.deepEqual(
      events.map((e) => e.event),
      ["start", "page", "done"]
    );
    assert.equal(events[1].page.content, "Intro page");
  });

  test("auto-retry on 429 and 503", async () => {
    const client = new ArixClient({
      apiKey: "arix_live_ts",
      baseUrl,
      maxRetries: 3,
      backoffBaseMs: 5,
    });
    state.retry429Remaining = 2;
    const res1 = await client.searchAndExtract({ query: "retry 429" });
    assert.equal(res1.length, 1);

    state.retry503Remaining = 1;
    const res2 = await client.map({ url: "https://example.com" });
    assert.equal(res2.count, 2);
  });

  test("typed ArixError codes", async () => {
    const badClient = new ArixClient({ apiKey: "bad_key", baseUrl, maxRetries: 0 });
    await assert.rejects(
      () => badClient.searchAndExtract({ query: "hi" }),
      (err) => err instanceof ArixError && err.code === "INVALID_API_KEY" && err.statusCode === 401
    );

    const client = new ArixClient({ apiKey: "arix_live_ts", baseUrl, maxRetries: 0 });
    await assert.rejects(
      () => client.searchAndExtract({ query: "ssrf-block" }),
      (err) => err instanceof ArixError && err.code === "SSRF_BLOCKED" && err.statusCode === 403
    );
  });

  test("createArixVercelTools adapter", async () => {
    const client = new ArixClient({ apiKey: "arix_live_ts", baseUrl });
    const tools = createArixVercelTools(client);
    assert.equal(typeof tools.arixSearch.execute, "function");
    assert.equal(typeof tools.arixExtract.execute, "function");
    assert.equal(typeof tools.arixMap.execute, "function");
    assert.equal(typeof tools.arixCrawl.execute, "function");

    const searchOut = await tools.arixSearch.execute({ query: "RFC 9110" });
    assert.equal(searchOut[0].url, "https://httpwg.org/specs/rfc9110.html");

    const mapOut = await tools.arixMap.execute({ url: "https://example.com" });
    assert.equal(mapOut.count, 2);
  });

  let passed = 0;
  try {
    for (const t of tests) {
      await t.fn();
      passed++;
      console.log(`PASS: ${t.name}`);
    }
    console.log(`\n${passed}/${tests.length} TypeScript SDK tests passed.`);
  } finally {
    server.close();
  }
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
