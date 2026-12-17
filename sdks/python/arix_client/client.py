"""Sync and Async HTTP clients for the Arix Enterprise API.

Uses `httpx` when available and falls back to Python stdlib `urllib` so the SDK
runs with zero heavy runtime dependencies in any Python 3.9+ environment.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
import urllib.error
import urllib.request
from typing import Any, AsyncIterator, Dict, Iterator, List, Optional, Sequence, Tuple, Union

from .models import (
    ArixError,
    ArixErrorCode,
    CompressResponse,
    CrawlEvent,
    CrawlJob,
    DecompressResponse,
    ExtractResponse,
    MapResponse,
    RenderOptions,
    SearchResponse,
    UsageResponse,
)

try:
    import httpx  # type: ignore

    _HAS_HTTPX = True
except ImportError:
    httpx = None  # type: ignore
    _HAS_HTTPX = False

DEFAULT_BASE_URL = "https://api.arix.dev"
_RETRYABLE_STATUSES = (429, 503)


def _status_to_default_code(status: int) -> str:
    if status == 429:
        return ArixErrorCode.RATE_LIMITED.value
    if status == 401:
        return ArixErrorCode.INVALID_API_KEY.value
    if status == 404:
        return ArixErrorCode.NOT_FOUND.value
    if status == 400:
        return ArixErrorCode.BAD_REQUEST.value
    if status in (408, 504):
        return ArixErrorCode.TIMEOUT.value
    return ArixErrorCode.INTERNAL_ERROR.value


def _parse_retry_after(headers: Dict[str, str]) -> Optional[float]:
    for k, v in headers.items():
        if k.lower() == "retry-after":
            try:
                return max(0.0, float(v.strip()))
            except ValueError:
                return None
    return None


def _build_error(status: int, body_text: str, headers: Dict[str, str]) -> ArixError:
    code = _status_to_default_code(status)
    message = f"HTTP {status}"
    retryable = status in _RETRYABLE_STATUSES or status >= 500
    details: Dict[str, Any] = {}
    retry_after = _parse_retry_after(headers)

    if body_text:
        try:
            parsed = json.loads(body_text)
            if isinstance(parsed, dict):
                err = parsed.get("error")
                if isinstance(err, dict):
                    code = str(err.get("code") or code)
                    message = str(err.get("message") or message)
                    if "retryable" in err:
                        retryable = bool(err["retryable"])
                    if isinstance(err.get("details"), dict):
                        details = err["details"]
                elif isinstance(err, str):
                    message = err
                elif "message" in parsed:
                    message = str(parsed["message"])
        except json.JSONDecodeError:
            message = body_text[:300]

    return ArixError(
        message,
        code=code,
        status_code=status,
        retryable=retryable,
        retry_after=retry_after,
        details=details,
    )


def _clean_payload(data: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in data.items() if v is not None}


class _BaseClientConfig:
    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        *,
        timeout: float = 30.0,
        max_retries: int = 3,
        backoff_base: float = 0.25,
        backoff_factor: float = 2.0,
        ai_minimal: Optional[bool] = None,
        use_httpx: Optional[bool] = None,
    ) -> None:
        self.api_key = api_key if api_key is not None else os.environ.get("ARIX_API_KEY", "")
        self.base_url = (base_url or os.environ.get("ARIX_BASE_URL") or DEFAULT_BASE_URL).rstrip("/")
        self.timeout = float(timeout)
        self.max_retries = max(0, int(max_retries))
        self.backoff_base = max(0.0, float(backoff_base))
        self.backoff_factor = max(1.0, float(backoff_factor))
        self.ai_minimal = ai_minimal
        self._use_httpx = _HAS_HTTPX if use_httpx is None else (bool(use_httpx) and _HAS_HTTPX)

    def _headers(self, *, accept: str = "application/json", extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        headers: Dict[str, str] = {
            "Accept": accept,
            "Content-Type": "application/json",
            "User-Agent": "arix-python-sdk/4.0.0",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        if self.ai_minimal is True:
            headers["x-arix-mode"] = "ai"
        elif self.ai_minimal is False:
            headers["x-arix-mode"] = "full"
        if extra:
            headers.update(extra)
        return headers

    def _compute_backoff(self, attempt: int, retry_after: Optional[float]) -> float:
        if retry_after is not None:
            return min(retry_after, 30.0)
        return min(self.backoff_base * (self.backoff_factor ** attempt), 30.0)


class ArixClient(_BaseClientConfig):
    """Synchronous client for Arix Enterprise API."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        *,
        timeout: float = 30.0,
        max_retries: int = 3,
        backoff_base: float = 0.25,
        backoff_factor: float = 2.0,
        ai_minimal: Optional[bool] = None,
        use_httpx: Optional[bool] = None,
    ) -> None:
        super().__init__(
            api_key=api_key,
            base_url=base_url,
            timeout=timeout,
            max_retries=max_retries,
            backoff_base=backoff_base,
            backoff_factor=backoff_factor,
            ai_minimal=ai_minimal,
            use_httpx=use_httpx,
        )
        self._httpx_client = httpx.Client(timeout=self.timeout) if self._use_httpx else None

    def close(self) -> None:
        if self._httpx_client is not None:
            self._httpx_client.close()
            self._httpx_client = None

    def __enter__(self) -> "ArixClient":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _request_once(
        self,
        method: str,
        path: str,
        *,
        payload: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[int, Dict[str, str], str]:
        url = f"{self.base_url}{path}"
        req_headers = self._headers(extra=headers)
        body_bytes = json.dumps(payload).encode("utf-8") if payload is not None else None

        if self._httpx_client is not None:
            try:
                resp = self._httpx_client.request(method, url, content=body_bytes, headers=req_headers)
                return resp.status_code, dict(resp.headers), resp.text
            except httpx.TimeoutException as exc:  # type: ignore[union-attr]
                raise ArixError(str(exc), code=ArixErrorCode.TIMEOUT.value, retryable=True) from exc
            except httpx.HTTPError as exc:  # type: ignore[union-attr]
                raise ArixError(str(exc), code=ArixErrorCode.NETWORK_ERROR.value, retryable=True) from exc

        req = urllib.request.Request(url, data=body_bytes, headers=req_headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                resp_headers = {k: v for k, v in resp.headers.items()}
                text = resp.read().decode("utf-8", errors="replace")
                return resp.status, resp_headers, text
        except urllib.error.HTTPError as exc:
            resp_headers = {k: v for k, v in exc.headers.items()} if exc.headers else {}
            err_body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
            return exc.code, resp_headers, err_body
        except TimeoutError as exc:
            raise ArixError(str(exc), code=ArixErrorCode.TIMEOUT.value, retryable=True) from exc
        except urllib.error.URLError as exc:
            raise ArixError(str(exc.reason), code=ArixErrorCode.NETWORK_ERROR.value, retryable=True) from exc

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        payload: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[int, Any]:
        last_error: Optional[ArixError] = None
        for attempt in range(self.max_retries + 1):
            try:
                status, resp_headers, body_text = self._request_once(
                    method, path, payload=payload, headers=headers
                )
            except ArixError as err:
                last_error = err
                if err.retryable and attempt < self.max_retries:
                    time.sleep(self._compute_backoff(attempt, err.retry_after))
                    continue
                raise

            if status in _RETRYABLE_STATUSES and attempt < self.max_retries:
                err = _build_error(status, body_text, resp_headers)
                time.sleep(self._compute_backoff(attempt, err.retry_after))
                continue

            if status >= 400:
                raise _build_error(status, body_text, resp_headers)

            if not body_text.strip():
                return status, {}
            return status, json.loads(body_text)

        assert last_error is not None
        raise last_error

    def _stream_ndjson(
        self,
        path: str,
        payload: Dict[str, Any],
    ) -> Iterator[Dict[str, Any]]:
        url = f"{self.base_url}{path}"
        req_headers = self._headers(accept="application/x-ndjson")
        body_bytes = json.dumps(payload).encode("utf-8")

        for attempt in range(self.max_retries + 1):
            if self._httpx_client is not None:
                with self._httpx_client.stream("POST", url, content=body_bytes, headers=req_headers) as resp:
                    if resp.status_code in _RETRYABLE_STATUSES and attempt < self.max_retries:
                        err = _build_error(resp.status_code, resp.read().decode("utf-8", errors="replace"), dict(resp.headers))
                        time.sleep(self._compute_backoff(attempt, err.retry_after))
                        continue
                    if resp.status_code >= 400:
                        raise _build_error(resp.status_code, resp.read().decode("utf-8", errors="replace"), dict(resp.headers))
                    for line in resp.iter_lines():
                        stripped = line.strip()
                        if stripped:
                            yield json.loads(stripped)
                    return
            else:
                req = urllib.request.Request(url, data=body_bytes, headers=req_headers, method="POST")
                try:
                    with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                        for raw_line in resp:
                            line = raw_line.decode("utf-8", errors="replace").strip()
                            if line:
                                yield json.loads(line)
                        return
                except urllib.error.HTTPError as exc:
                    resp_headers = {k: v for k, v in exc.headers.items()} if exc.headers else {}
                    err_body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
                    err = _build_error(exc.code, err_body, resp_headers)
                    if exc.code in _RETRYABLE_STATUSES and attempt < self.max_retries:
                        time.sleep(self._compute_backoff(attempt, err.retry_after))
                        continue
                    raise err from exc

    def search_and_extract(
        self,
        query: str,
        *,
        count: int = 20,
        deep: bool = False,
        mode: str = "auto",
        content_type: str = "mixed",
        extract_mode: Optional[str] = None,
        fields: Optional[Sequence[str]] = None,
        schema: Optional[Dict[str, Any]] = None,
        redact_pii: Optional[bool] = None,
        sanitize_prompt_injection: Optional[bool] = None,
        domain_allowlist: Optional[Sequence[str]] = None,
        domain_denylist: Optional[Sequence[str]] = None,
        ai_minimal: Optional[bool] = None,
        verbose: Optional[bool] = None,
    ) -> SearchResponse:
        payload = _clean_payload(
            {
                "query": query,
                "count": count,
                "deep": deep,
                "mode": mode,
                "content_type": content_type,
                "extract_mode": extract_mode,
                "fields": list(fields) if fields is not None else None,
                "schema": schema,
                "redact_pii": redact_pii,
                "sanitize_prompt_injection": sanitize_prompt_injection,
                "domain_allowlist": list(domain_allowlist) if domain_allowlist is not None else None,
                "domain_denylist": list(domain_denylist) if domain_denylist is not None else None,
                "ai_minimal": ai_minimal if ai_minimal is not None else self.ai_minimal,
                "verbose": verbose,
            }
        )
        _, data = self._request_json("POST", "/v1/search-and-extract", payload=payload)
        return SearchResponse.from_payload(data)

    def extract(
        self,
        urls: Union[str, Sequence[str]],
        *,
        extract_mode: Optional[str] = None,
        fields: Optional[Sequence[str]] = None,
        schema: Optional[Dict[str, Any]] = None,
        render_options: Optional[Union[RenderOptions, Dict[str, Any]]] = None,
        redact_pii: Optional[bool] = None,
        sanitize_prompt_injection: Optional[bool] = None,
        ai_minimal: Optional[bool] = None,
        verbose: Optional[bool] = None,
    ) -> ExtractResponse:
        url_list = [urls] if isinstance(urls, str) else list(urls)
        render_dict = render_options.to_dict() if isinstance(render_options, RenderOptions) else render_options
        payload = _clean_payload(
            {
                "urls": url_list,
                "extract_mode": extract_mode,
                "fields": list(fields) if fields is not None else None,
                "schema": schema,
                "render_options": render_dict,
                "redact_pii": redact_pii,
                "sanitize_prompt_injection": sanitize_prompt_injection,
                "ai_minimal": ai_minimal if ai_minimal is not None else self.ai_minimal,
                "verbose": verbose,
            }
        )
        _, data = self._request_json("POST", "/v1/extract", payload=payload)
        return ExtractResponse.from_payload(data)

    def map(
        self,
        url: str,
        *,
        max_urls: int = 200,
        max_depth: int = 2,
        include_patterns: Optional[Sequence[str]] = None,
        exclude_patterns: Optional[Sequence[str]] = None,
        use_sitemaps: bool = True,
        shallow_bfs: bool = True,
    ) -> MapResponse:
        payload = _clean_payload(
            {
                "url": url,
                "max_urls": max_urls,
                "max_depth": max_depth,
                "include_patterns": list(include_patterns) if include_patterns is not None else None,
                "exclude_patterns": list(exclude_patterns) if exclude_patterns is not None else None,
                "use_sitemaps": use_sitemaps,
                "shallow_bfs": shallow_bfs,
            }
        )
        _, data = self._request_json("POST", "/v1/map", payload=payload)
        return MapResponse.from_dict(data)

    def crawl(
        self,
        url: str,
        *,
        async_mode: bool = False,
        webhook_url: Optional[str] = None,
        webhook_secret: Optional[str] = None,
        max_pages: int = 50,
        max_depth: int = 2,
        max_bytes: Optional[int] = None,
        max_wall_time_secs: Optional[int] = None,
        delta_mode: Optional[bool] = None,
        ai_minimal: Optional[bool] = None,
    ) -> Union[CrawlJob, Any]:
        payload = _clean_payload(
            {
                "url": url,
                "async": async_mode,
                "webhook_url": webhook_url,
                "webhook_secret": webhook_secret,
                "max_pages": max_pages,
                "max_depth": max_depth,
                "max_bytes": max_bytes,
                "max_wall_time_secs": max_wall_time_secs,
                "delta_mode": delta_mode,
                "ai_minimal": ai_minimal if ai_minimal is not None else self.ai_minimal,
            }
        )
        status, data = self._request_json("POST", "/v1/crawl", payload=payload)
        if status == 202 or (isinstance(data, dict) and "job_id" in data):
            return CrawlJob.from_dict(data)
        return data

    def crawl_stream(
        self,
        url: str,
        *,
        max_pages: int = 50,
        max_depth: int = 2,
        max_bytes: Optional[int] = None,
        max_wall_time_secs: Optional[int] = None,
        delta_mode: Optional[bool] = None,
        ai_minimal: Optional[bool] = None,
    ) -> Iterator[CrawlEvent]:
        payload = _clean_payload(
            {
                "url": url,
                "stream": True,
                "async": False,
                "max_pages": max_pages,
                "max_depth": max_depth,
                "max_bytes": max_bytes,
                "max_wall_time_secs": max_wall_time_secs,
                "delta_mode": delta_mode,
                "ai_minimal": ai_minimal if ai_minimal is not None else self.ai_minimal,
            }
        )
        for obj in self._stream_ndjson("/v1/crawl", payload):
            yield CrawlEvent.from_dict(obj)

    def get_crawl_job(self, job_id: str) -> CrawlJob:
        _, data = self._request_json("GET", f"/v1/crawl/{job_id}")
        return CrawlJob.from_dict(data)

    def poll_crawl_job(
        self,
        job_id: str,
        *,
        poll_interval: float = 1.0,
        timeout: float = 300.0,
    ) -> CrawlJob:
        deadline = time.monotonic() + timeout
        while True:
            job = self.get_crawl_job(job_id)
            if job.is_terminal:
                return job
            if time.monotonic() >= deadline:
                raise ArixError(
                    f"Crawl job {job_id} did not complete within {timeout}s",
                    code=ArixErrorCode.TIMEOUT.value,
                    retryable=True,
                )
            time.sleep(poll_interval)

    def cancel_crawl_job(self, job_id: str) -> CrawlJob:
        _, data = self._request_json("DELETE", f"/v1/crawl/{job_id}")
        return CrawlJob.from_dict(data)

    def compress(
        self,
        text: str,
        *,
        budget_ms: Optional[int] = None,
        tokenizer: Optional[str] = None,
    ) -> CompressResponse:
        payload = _clean_payload({"text": text, "budget_ms": budget_ms, "tokenizer": tokenizer})
        _, data = self._request_json("POST", "/v1/compress", payload=payload)
        return CompressResponse.from_dict(data)

    def decompress(
        self,
        payload_text: str,
        *,
        expected_blake3: Optional[str] = None,
    ) -> DecompressResponse:
        payload = _clean_payload({"payload": payload_text, "expected_blake3": expected_blake3})
        _, data = self._request_json("POST", "/v1/decompress", payload=payload)
        return DecompressResponse.from_dict(data)

    def usage(self) -> UsageResponse:
        _, data = self._request_json("GET", "/v1/usage")
        return UsageResponse.from_dict(data)


class AsyncArixClient(_BaseClientConfig):
    """Asynchronous client for Arix Enterprise API."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        *,
        timeout: float = 30.0,
        max_retries: int = 3,
        backoff_base: float = 0.25,
        backoff_factor: float = 2.0,
        ai_minimal: Optional[bool] = None,
        use_httpx: Optional[bool] = None,
    ) -> None:
        super().__init__(
            api_key=api_key,
            base_url=base_url,
            timeout=timeout,
            max_retries=max_retries,
            backoff_base=backoff_base,
            backoff_factor=backoff_factor,
            ai_minimal=ai_minimal,
            use_httpx=use_httpx,
        )
        self._httpx_client = httpx.AsyncClient(timeout=self.timeout) if self._use_httpx else None
        self._sync_fallback = ArixClient(
            api_key=self.api_key,
            base_url=self.base_url,
            timeout=self.timeout,
            max_retries=0,
            backoff_base=self.backoff_base,
            backoff_factor=self.backoff_factor,
            ai_minimal=self.ai_minimal,
            use_httpx=False,
        )

    async def aclose(self) -> None:
        if self._httpx_client is not None:
            await self._httpx_client.aclose()
            self._httpx_client = None

    async def __aenter__(self) -> "AsyncArixClient":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.aclose()

    async def _request_once(
        self,
        method: str,
        path: str,
        *,
        payload: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[int, Dict[str, str], str]:
        if self._httpx_client is not None:
            url = f"{self.base_url}{path}"
            req_headers = self._headers(extra=headers)
            body_bytes = json.dumps(payload).encode("utf-8") if payload is not None else None
            try:
                resp = await self._httpx_client.request(method, url, content=body_bytes, headers=req_headers)
                return resp.status_code, dict(resp.headers), resp.text
            except httpx.TimeoutException as exc:  # type: ignore[union-attr]
                raise ArixError(str(exc), code=ArixErrorCode.TIMEOUT.value, retryable=True) from exc
            except httpx.HTTPError as exc:  # type: ignore[union-attr]
                raise ArixError(str(exc), code=ArixErrorCode.NETWORK_ERROR.value, retryable=True) from exc

        return await asyncio.to_thread(
            self._sync_fallback._request_once, method, path, payload=payload, headers=headers
        )

    async def _request_json(
        self,
        method: str,
        path: str,
        *,
        payload: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[int, Any]:
        last_error: Optional[ArixError] = None
        for attempt in range(self.max_retries + 1):
            try:
                status, resp_headers, body_text = await self._request_once(
                    method, path, payload=payload, headers=headers
                )
            except ArixError as err:
                last_error = err
                if err.retryable and attempt < self.max_retries:
                    await asyncio.sleep(self._compute_backoff(attempt, err.retry_after))
                    continue
                raise

            if status in _RETRYABLE_STATUSES and attempt < self.max_retries:
                err = _build_error(status, body_text, resp_headers)
                await asyncio.sleep(self._compute_backoff(attempt, err.retry_after))
                continue

            if status >= 400:
                raise _build_error(status, body_text, resp_headers)

            if not body_text.strip():
                return status, {}
            return status, json.loads(body_text)

        assert last_error is not None
        raise last_error

    async def search_and_extract(self, query: str, **kwargs: Any) -> SearchResponse:
        if "fields" in kwargs and kwargs["fields"] is not None:
            kwargs["fields"] = list(kwargs["fields"])
        if "domain_allowlist" in kwargs and kwargs["domain_allowlist"] is not None:
            kwargs["domain_allowlist"] = list(kwargs["domain_allowlist"])
        if "domain_denylist" in kwargs and kwargs["domain_denylist"] is not None:
            kwargs["domain_denylist"] = list(kwargs["domain_denylist"])
        if kwargs.get("ai_minimal") is None:
            kwargs["ai_minimal"] = self.ai_minimal
        payload = _clean_payload({"query": query, **kwargs})
        _, data = await self._request_json("POST", "/v1/search-and-extract", payload=payload)
        return SearchResponse.from_payload(data)

    async def extract(self, urls: Union[str, Sequence[str]], **kwargs: Any) -> ExtractResponse:
        url_list = [urls] if isinstance(urls, str) else list(urls)
        render_opts = kwargs.get("render_options")
        if isinstance(render_opts, RenderOptions):
            kwargs["render_options"] = render_opts.to_dict()
        if kwargs.get("ai_minimal") is None:
            kwargs["ai_minimal"] = self.ai_minimal
        payload = _clean_payload({"urls": url_list, **kwargs})
        _, data = await self._request_json("POST", "/v1/extract", payload=payload)
        return ExtractResponse.from_payload(data)

    async def map(self, url: str, **kwargs: Any) -> MapResponse:
        payload = _clean_payload({"url": url, **kwargs})
        _, data = await self._request_json("POST", "/v1/map", payload=payload)
        return MapResponse.from_dict(data)

    async def crawl(self, url: str, *, async_mode: bool = False, **kwargs: Any) -> Union[CrawlJob, Any]:
        if kwargs.get("ai_minimal") is None:
            kwargs["ai_minimal"] = self.ai_minimal
        payload = _clean_payload({"url": url, "async": async_mode, **kwargs})
        status, data = await self._request_json("POST", "/v1/crawl", payload=payload)
        if status == 202 or (isinstance(data, dict) and "job_id" in data):
            return CrawlJob.from_dict(data)
        return data

    async def crawl_stream(self, url: str, **kwargs: Any) -> AsyncIterator[CrawlEvent]:
        if kwargs.get("ai_minimal") is None:
            kwargs["ai_minimal"] = self.ai_minimal
        payload = _clean_payload({"url": url, "stream": True, "async": False, **kwargs})
        if self._httpx_client is not None:
            req_headers = self._headers(accept="application/x-ndjson")
            body_bytes = json.dumps(payload).encode("utf-8")
            async with self._httpx_client.stream(
                "POST", f"{self.base_url}/v1/crawl", content=body_bytes, headers=req_headers
            ) as resp:
                if resp.status_code >= 400:
                    raw = (await resp.aread()).decode("utf-8", errors="replace")
                    raise _build_error(resp.status_code, raw, dict(resp.headers))
                async for line in resp.aiter_lines():
                    stripped = line.strip()
                    if stripped:
                        yield CrawlEvent.from_dict(json.loads(stripped))
        else:
            events = await asyncio.to_thread(lambda: list(self._sync_fallback._stream_ndjson("/v1/crawl", payload)))
            for obj in events:
                yield CrawlEvent.from_dict(obj)

    async def get_crawl_job(self, job_id: str) -> CrawlJob:
        _, data = await self._request_json("GET", f"/v1/crawl/{job_id}")
        return CrawlJob.from_dict(data)

    async def poll_crawl_job(
        self,
        job_id: str,
        *,
        poll_interval: float = 1.0,
        timeout: float = 300.0,
    ) -> CrawlJob:
        deadline = time.monotonic() + timeout
        while True:
            job = await self.get_crawl_job(job_id)
            if job.is_terminal:
                return job
            if time.monotonic() >= deadline:
                raise ArixError(
                    f"Crawl job {job_id} did not complete within {timeout}s",
                    code=ArixErrorCode.TIMEOUT.value,
                    retryable=True,
                )
            await asyncio.sleep(poll_interval)

    async def cancel_crawl_job(self, job_id: str) -> CrawlJob:
        _, data = await self._request_json("DELETE", f"/v1/crawl/{job_id}")
        return CrawlJob.from_dict(data)

    async def compress(self, text: str, **kwargs: Any) -> CompressResponse:
        payload = _clean_payload({"text": text, **kwargs})
        _, data = await self._request_json("POST", "/v1/compress", payload=payload)
        return CompressResponse.from_dict(data)

    async def decompress(self, payload_text: str, *, expected_blake3: Optional[str] = None) -> DecompressResponse:
        payload = _clean_payload({"payload": payload_text, "expected_blake3": expected_blake3})
        _, data = await self._request_json("POST", "/v1/decompress", payload=payload)
        return DecompressResponse.from_dict(data)

    async def usage(self) -> UsageResponse:
        _, data = await self._request_json("GET", "/v1/usage")
        return UsageResponse.from_dict(data)
