"""Unit tests for the Arix Enterprise Python SDK."""

from __future__ import annotations

import asyncio
import json
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List

SDK_ROOT = Path(__file__).resolve().parents[1]
if str(SDK_ROOT) not in sys.path:
    sys.path.insert(0, str(SDK_ROOT))

from arix_client import (  # noqa: E402
    ArixClient,
    ArixCrewTool,
    ArixDecodeError,
    ArixError,
    ArixErrorCode,
    ArixReader,
    ArixSearchTool,
    AsyncArixClient,
    RenderOptions,
    decode,
)


class _MockState:
    def __init__(self) -> None:
        self.retry_429_remaining = 0
        self.retry_503_remaining = 0
        self.crawl_poll_count = 0
        self.last_headers: Dict[str, str] = {}
        self.last_body: Dict[str, Any] = {}


def _make_handler(state: _MockState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _read_json(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8") if length else ""
            data = json.loads(raw) if raw else {}
            state.last_body = data
            state.last_headers = {k.lower(): v for k, v in self.headers.items()}
            return data

        def _send_json(self, status: int, payload: Any, headers: Dict[str, str] | None = None) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:  # noqa: N802
            body = self._read_json()

            if self.headers.get("Authorization") == "Bearer bad_key":
                self._send_json(
                    401,
                    {"ok": False, "error": {"code": "INVALID_API_KEY", "message": "Invalid API key"}},
                )
                return

            if state.retry_429_remaining > 0:
                state.retry_429_remaining -= 1
                self._send_json(
                    429,
                    {"ok": False, "error": {"code": "RATE_LIMITED", "message": "Slow down", "retryable": True}},
                    headers={"Retry-After": "0.01"},
                )
                return

            if state.retry_503_remaining > 0:
                state.retry_503_remaining -= 1
                self._send_json(
                    503,
                    {"ok": False, "error": {"code": "TIMEOUT", "message": "Temporarily unavailable", "retryable": True}},
                )
                return

            if self.path == "/v1/search-and-extract":
                if body.get("query") == "ssrf-trigger":
                    self._send_json(
                        403,
                        {"ok": False, "error": {"code": "SSRF_BLOCKED", "message": "Private IP blocked"}},
                    )
                    return
                if body.get("verbose"):
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "query": body["query"],
                            "latency_ms": 42,
                            "results": [
                                {"url": "https://docs.rs/tokio", "text": "Tokio async runtime docs"}
                            ],
                        },
                    )
                else:
                    self._send_json(
                        200,
                        [
                            {
                                "url": "https://httpwg.org/specs/rfc9110.html",
                                "content": "@ARIX2[§,0]@DICT{§00:=HTTP Semantics}\nRFC 9110 §00 guide",
                            }
                        ],
                    )
                return

            if self.path == "/v1/extract":
                urls: List[str] = body.get("urls") or []
                if any("blocked.internal" in u for u in urls):
                    self._send_json(
                        403,
                        {"ok": False, "error": {"code": "ROBOTS_DISALLOWED", "message": "Blocked by robots.txt"}},
                    )
                    return
                self._send_json(
                    200,
                    [{"url": u, "content": f"Extracted content for {u}"} for u in urls],
                )
                return

            if self.path == "/v1/map":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "root_url": body["url"],
                        "count": 2,
                        "from_sitemaps": 1,
                        "from_bfs": 1,
                        "latency_ms": 18,
                        "urls": [f"{body['url']}/docs", f"{body['url']}/api"],
                    },
                )
                return

            if self.path == "/v1/crawl":
                if body.get("async"):
                    state.crawl_poll_count = 0
                    self._send_json(
                        202,
                        {
                            "ok": True,
                            "job_id": "crawl_test_123",
                            "status": "queued",
                            "status_url": "/v1/crawl/crawl_test_123",
                        },
                    )
                    return
                if body.get("stream"):
                    lines = [
                        json.dumps({"event": "start", "url": body["url"]}),
                        json.dumps({"event": "page", "url": f"{body['url']}/a", "depth": 0, "page": {"url": f"{body['url']}/a", "content": "Page A"}}),
                        json.dumps({"event": "done", "summary": {"pages_crawled": 1}}),
                    ]
                    payload = ("\n".join(lines) + "\n").encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/x-ndjson")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                self._send_json(200, [{"url": body["url"], "content": "Sync crawl page"}])
                return

            if self.path == "/v1/compress":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "compressed_text": "@ARIX4[§,0]@DICT{§00:=hello world}\n§00 §00",
                        "compression": {"saved_tokens": 3, "round_trip_verified": True},
                    },
                )
                return

            if self.path == "/v1/decompress":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "text": decode(body["payload"]),
                        "blake3_hex": "deadbeef" * 8,
                        "verified": True,
                    },
                )
                return

            self._send_json(404, {"ok": False, "error": {"code": "NOT_FOUND", "message": "Route not found"}})

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/v1/crawl/crawl_test_123":
                state.crawl_poll_count += 1
                if state.crawl_poll_count == 1:
                    self._send_json(
                        200,
                        {"ok": True, "job_id": "crawl_test_123", "status": "running", "pages_crawled": 1, "pages_queued": 2},
                    )
                else:
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "job_id": "crawl_test_123",
                            "status": "completed",
                            "pages_crawled": 2,
                            "pages_queued": 0,
                            "pages": [{"url": "https://example.com/1", "content": "One"}],
                        },
                    )
                return

            if self.path == "/v1/usage":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "email": "dev@example.com",
                        "plan": "free",
                        "quota": {"used_month": 12, "limit_month": 5000},
                        "analytics": {"tokens_saved_total": 4200},
                        "keys": [{"prefix": "arix_live_abc", "revoked": False}],
                    },
                )
                return

            self._send_json(404, {"ok": False, "error": {"code": "NOT_FOUND", "message": "Not found"}})

        def do_DELETE(self) -> None:  # noqa: N802
            if self.path == "/v1/crawl/crawl_test_123":
                self._send_json(200, {"ok": True, "job_id": "crawl_test_123", "status": "cancelled"})
                return
            self._send_json(404, {"ok": False, "error": {"code": "NOT_FOUND", "message": "Not found"}})

    return Handler


class TestArixDecoder(unittest.TestCase):
    def test_raw_passthrough(self) -> None:
        raw = "Plain UTF-8 text without Arix header."
        self.assertEqual(decode(raw), raw)

    def test_arix2_and_arix4_dict_and_escapes(self) -> None:
        payload_v2 = "@ARIX2[§,0]@DICT{§00:=Arix §p Engine|§01:=§00 v4}\nHello §01 and §00!"
        self.assertEqual(decode(payload_v2), "Hello Arix | Engine v4 and Arix | Engine!")

        payload_v4_raw = "@ARIX4[R]\n@ARIX4[§,0]\nliteral"
        self.assertEqual(decode(payload_v4_raw), "@ARIX4[§,0]\nliteral")

    def test_arix4_self_link_table_and_tuple(self) -> None:
        payload = (
            "@ARIX4[§,0]\n"
            "See §u(https://arix.dev)\n"
            "§W[1,1;2,2]|A|B|\n"
            '§TUPLE(id,name)[1|"a";2|"b"]'
        )
        expected = (
            "See [https://arix.dev](https://arix.dev)\n"
            "| A |  B  |\n"
            '[{"id":1,"name":"a"},{"id":2,"name":"b"}]'
        )
        self.assertEqual(decode(payload), expected)

    def test_arix4_batch_container(self) -> None:
        c1 = "@ARIX4[§,0]@DICT{§00:=Alpha}\n§00 1"
        c2 = "Plain 2"
        batch = f"@ARIX4[B]\n{len(c1.encode('utf-8'))}:{c1}\n{len(c2.encode('utf-8'))}:{c2}\n"
        self.assertEqual(decode(batch), "Alpha 1\n\n===ARIX_DOC_BOUNDARY===\n\nPlain 2")

    def test_arix7_dict_directives_and_raw_frame(self) -> None:
        payload = (
            "@ARIX7[v=1,sig=§,h=0123456789abcdef]\n"
            "@DICT{a:=Deterministic;b:=§a Web}\n"
            "§I2:§b §§ §u(https://example.com)"
        )
        self.assertEqual(decode(payload), "  Deterministic Web § [https://example.com](https://example.com)")

        raw_frame = "@ARIX7[v=1,raw=1,h=0123456789abcdef]\n@ARIX7[literal]"
        self.assertEqual(decode(raw_frame), "@ARIX7[literal]")

    def test_malformed_raises(self) -> None:
        with self.assertRaises(ArixDecodeError):
            decode("@ARIX7[v=99,sig=§,h=0123456789abcdef]\nbody")


class TestArixClientSyncAndAsync(unittest.TestCase):
    server: ThreadingHTTPServer
    thread: threading.Thread
    state: _MockState
    base_url: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.state = _MockState()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(cls.state))
        port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        self.state.retry_429_remaining = 0
        self.state.retry_503_remaining = 0

    def test_search_and_extract_ai_minimal_and_full(self) -> None:
        with ArixClient(api_key="arix_live_test", base_url=self.base_url, use_httpx=False) as client:
            res = client.search_and_extract(
                "RFC 9110",
                count=5,
                redact_pii=True,
                sanitize_prompt_injection=True,
                domain_allowlist=["httpwg.org"],
            )
            self.assertTrue(res.ai_minimal)
            self.assertEqual(len(res.items), 1)
            self.assertEqual(decode(res.items[0].content), "RFC 9110 HTTP Semantics guide")
            self.assertEqual(self.state.last_body["domain_allowlist"], ["httpwg.org"])

            full = client.search_and_extract("tokio", verbose=True)
            self.assertFalse(full.ai_minimal)
            self.assertEqual(full.latency_ms, 42)
            self.assertEqual(full.items[0].url, "https://docs.rs/tokio")

    def test_extract_map_compress_decompress_usage(self) -> None:
        with ArixClient(api_key="arix_live_test", base_url=self.base_url, use_httpx=False) as client:
            ext = client.extract(
                ["https://example.com/a"],
                extract_mode="markdown",
                render_options=RenderOptions(render_js=True, timeout_ms=5000),
            )
            self.assertEqual(len(ext.items), 1)
            self.assertTrue(self.state.last_body["render_options"]["render_js"])

            mapped = client.map("https://example.com", max_urls=50, include_patterns=["/docs.*"])
            self.assertEqual(mapped.count, 2)
            self.assertIn("https://example.com/docs", mapped.urls)

            comp = client.compress("hello world hello world")
            self.assertTrue(comp.ok)
            dec = client.decompress(comp.compressed_text)
            self.assertEqual(dec.text, "hello world hello world")

            usage = client.usage()
            self.assertEqual(usage.email, "dev@example.com")
            self.assertEqual(usage.quota["limit_month"], 5000)

    def test_crawl_stream_and_async_job_lifecycle(self) -> None:
        with ArixClient(api_key="arix_live_test", base_url=self.base_url, use_httpx=False) as client:
            events = list(client.crawl_stream("https://example.com", max_pages=5))
            self.assertEqual([e.event for e in events], ["start", "page", "done"])
            self.assertEqual(events[1].page["content"], "Page A")

            job = client.crawl("https://example.com", async_mode=True, max_pages=10, delta_mode=True)
            self.assertEqual(job.job_id, "crawl_test_123")
            self.assertEqual(job.status, "queued")

            done_job = client.poll_crawl_job(job.job_id, poll_interval=0.01, timeout=5.0)
            self.assertEqual(done_job.status, "completed")
            self.assertEqual(len(done_job.pages), 1)

            cancelled = client.cancel_crawl_job(job.job_id)
            self.assertEqual(cancelled.status, "cancelled")

    def test_retry_on_429_and_503(self) -> None:
        self.state.retry_429_remaining = 2
        with ArixClient(
            api_key="arix_live_test",
            base_url=self.base_url,
            max_retries=3,
            backoff_base=0.005,
            use_httpx=False,
        ) as client:
            res = client.search_and_extract("retry test")
            self.assertEqual(len(res.items), 1)

        self.state.retry_503_remaining = 1
        with ArixClient(
            api_key="arix_live_test",
            base_url=self.base_url,
            max_retries=2,
            backoff_base=0.005,
            use_httpx=False,
        ) as client:
            mapped = client.map("https://example.com")
            self.assertEqual(mapped.count, 2)

    def test_typed_errors(self) -> None:
        with ArixClient(api_key="bad_key", base_url=self.base_url, max_retries=0, use_httpx=False) as bad:
            with self.assertRaises(ArixError) as ctx:
                bad.search_and_extract("hello")
            self.assertEqual(ctx.exception.code, ArixErrorCode.INVALID_API_KEY.value)
            self.assertEqual(ctx.exception.status_code, 401)

        with ArixClient(api_key="arix_live_test", base_url=self.base_url, max_retries=0, use_httpx=False) as client:
            with self.assertRaises(ArixError) as ssrf_ctx:
                client.search_and_extract("ssrf-trigger")
            self.assertEqual(ssrf_ctx.exception.code, ArixErrorCode.SSRF_BLOCKED.value)

            with self.assertRaises(ArixError) as robots_ctx:
                client.extract(["https://blocked.internal/secret"])
            self.assertEqual(robots_ctx.exception.code, ArixErrorCode.ROBOTS_DISALLOWED.value)

    def test_async_client(self) -> None:
        async def run() -> None:
            async with AsyncArixClient(
                api_key="arix_live_test",
                base_url=self.base_url,
                backoff_base=0.005,
                use_httpx=False,
            ) as client:
                self.state.retry_429_remaining = 1
                res = await client.search_and_extract("async query")
                self.assertEqual(len(res.items), 1)

                streamed = [ev async for ev in client.crawl_stream("https://example.com")]
                self.assertEqual(len(streamed), 3)

                job = await client.crawl("https://example.com", async_mode=True)
                final = await client.poll_crawl_job(job.job_id, poll_interval=0.01)
                self.assertEqual(final.status, "completed")

        asyncio.run(run())

    def test_framework_adapters(self) -> None:
        client = ArixClient(api_key="arix_live_test", base_url=self.base_url, use_httpx=False)

        lc_tool = ArixSearchTool(client=client, decode_content=True)
        lc_out = json.loads(lc_tool.run("RFC 9110"))
        self.assertEqual(lc_out[0]["content"], "RFC 9110 HTTP Semantics guide")

        reader = ArixReader(client=client, decode_content=True)
        docs = reader.load_data(query="RFC 9110")
        self.assertEqual(len(docs), 1)
        self.assertEqual(docs[0].metadata["url"], "https://httpwg.org/specs/rfc9110.html")
        self.assertEqual(docs[0].text, "RFC 9110 HTTP Semantics guide")

        crew_tool = ArixCrewTool(client=client)
        crew_search = json.loads(crew_tool.run("RFC 9110"))
        self.assertEqual(len(crew_search), 1)
        crew_extract = json.loads(crew_tool.run("https://example.com/page"))
        self.assertEqual(crew_extract[0]["content"], "Extracted content for https://example.com/page")


if __name__ == "__main__":
    unittest.main()
