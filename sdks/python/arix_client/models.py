"""Typed data models and exceptions for the Arix Enterprise Python SDK."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class ArixErrorCode(str, Enum):
    RATE_LIMITED = "RATE_LIMITED"
    SSRF_BLOCKED = "SSRF_BLOCKED"
    ROBOTS_DISALLOWED = "ROBOTS_DISALLOWED"
    CHALLENGE_FAILED = "CHALLENGE_FAILED"
    TIMEOUT = "TIMEOUT"
    INVALID_API_KEY = "INVALID_API_KEY"
    BAD_REQUEST = "BAD_REQUEST"
    NOT_FOUND = "NOT_FOUND"
    INTERNAL_ERROR = "INTERNAL_ERROR"
    NETWORK_ERROR = "NETWORK_ERROR"


class ArixError(Exception):
    """Typed exception raised when an Arix API request fails."""

    def __init__(
        self,
        message: str,
        *,
        code: str = ArixErrorCode.INTERNAL_ERROR.value,
        status_code: Optional[int] = None,
        retryable: bool = False,
        retry_after: Optional[float] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code
        self.retryable = retryable
        self.retry_after = retry_after
        self.details = details or {}

    def __repr__(self) -> str:
        return (
            f"ArixError(code={self.code!r}, status_code={self.status_code!r}, "
            f"retryable={self.retryable!r}, message={self.message!r})"
        )


@dataclass
class AiMinimalItem:
    """Lean AI-Minimal payload item (`[{ url, content }]`)."""

    url: str
    content: str

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AiMinimalItem":
        return cls(
            url=str(data.get("url", "")),
            content=str(data.get("content", "")),
        )


@dataclass
class RenderOptions:
    """Optional browser-sidecar rendering configuration."""

    render_js: bool = False
    wait_until: str = "networkidle"
    wait_for_selector: Optional[str] = None
    timeout_ms: int = 15000
    block_resources: Optional[List[str]] = None

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "render_js": self.render_js,
            "wait_until": self.wait_until,
            "timeout_ms": self.timeout_ms,
        }
        if self.wait_for_selector is not None:
            out["wait_for_selector"] = self.wait_for_selector
        if self.block_resources is not None:
            out["block_resources"] = list(self.block_resources)
        return out


@dataclass
class SearchResponse:
    """Normalized response for POST /v1/search-and-extract."""

    items: List[AiMinimalItem] = field(default_factory=list)
    raw: Any = None
    ai_minimal: bool = True
    latency_ms: Optional[int] = None
    query: Optional[str] = None

    @classmethod
    def from_payload(cls, payload: Any) -> "SearchResponse":
        if isinstance(payload, list):
            return cls(
                items=[AiMinimalItem.from_dict(x) for x in payload if isinstance(x, dict)],
                raw=payload,
                ai_minimal=True,
            )
        if isinstance(payload, dict):
            results = payload.get("results") or []
            items = [
                AiMinimalItem(
                    url=str(r.get("url", "")),
                    content=str(r.get("compressed_text") or r.get("text") or r.get("snippet") or ""),
                )
                for r in results
                if isinstance(r, dict)
            ]
            return cls(
                items=items,
                raw=payload,
                ai_minimal=False,
                latency_ms=(payload.get("telemetry") or {}).get("total_ms", payload.get("latency_ms")),
                query=payload.get("query"),
            )
        return cls(items=[], raw=payload, ai_minimal=False)


@dataclass
class ExtractResponse:
    """Normalized response for POST /v1/extract."""

    items: List[AiMinimalItem] = field(default_factory=list)
    raw: Any = None
    ai_minimal: bool = True
    succeeded: Optional[int] = None
    failed: Optional[int] = None
    latency_ms: Optional[int] = None

    @classmethod
    def from_payload(cls, payload: Any) -> "ExtractResponse":
        if isinstance(payload, list):
            return cls(
                items=[AiMinimalItem.from_dict(x) for x in payload if isinstance(x, dict)],
                raw=payload,
                ai_minimal=True,
                succeeded=len(payload),
                failed=0,
            )
        if isinstance(payload, dict):
            pages = payload.get("pages") or []
            items = [
                AiMinimalItem(
                    url=str(p.get("url", "")),
                    content=str(p.get("compressed_text") or p.get("text") or ""),
                )
                for p in pages
                if isinstance(p, dict)
            ]
            return cls(
                items=items,
                raw=payload,
                ai_minimal=False,
                succeeded=payload.get("succeeded"),
                failed=payload.get("failed"),
                latency_ms=(payload.get("telemetry") or {}).get("total_ms", payload.get("latency_ms")),
            )
        return cls(items=[], raw=payload, ai_minimal=False)


@dataclass
class MapResponse:
    """Response for POST /v1/map."""

    ok: bool
    root_url: str
    urls: List[str] = field(default_factory=list)
    count: int = 0
    from_sitemaps: int = 0
    from_bfs: int = 0
    latency_ms: int = 0
    raw: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "MapResponse":
        urls = [str(u) for u in (data.get("urls") or [])]
        return cls(
            ok=bool(data.get("ok", True)),
            root_url=str(data.get("seed_url") or data.get("root_url") or ""),
            urls=urls,
            count=int(data.get("total_discovered", data.get("count", len(urls)))),
            from_sitemaps=int(data.get("from_sitemaps", 0)),
            from_bfs=int(data.get("from_bfs", 0)),
            latency_ms=int(data.get("duration_ms", data.get("latency_ms", 0))),
            raw=data,
        )


@dataclass
class CrawlEvent:
    """Single NDJSON event emitted by POST /v1/crawl (stream=true)."""

    event: str
    url: Optional[str] = None
    depth: Optional[int] = None
    page: Optional[Dict[str, Any]] = None
    error: Optional[Dict[str, Any]] = None
    summary: Optional[Dict[str, Any]] = None
    raw: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CrawlEvent":
        return cls(
            event=str(data.get("event", "page")),
            url=data.get("seed_url") or data.get("url"),
            depth=data.get("depth"),
            page=data.get("page"),
            error=data.get("error"),
            summary=data.get("summary"),
            raw=data,
        )


@dataclass
class CrawlJob:
    """State of an asynchronous crawl job (`POST /v1/crawl` with `async=True` or `GET /v1/crawl/{job_id}`)."""

    job_id: str
    status: str
    ok: bool = True
    url: Optional[str] = None
    status_url: Optional[str] = None
    pages_crawled: int = 0
    pages_queued: int = 0
    bytes_downloaded: int = 0
    pages: List[Dict[str, Any]] = field(default_factory=list)
    error: Optional[Dict[str, Any]] = None
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_terminal(self) -> bool:
        return self.status in ("completed", "failed", "cancelled")

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CrawlJob":
        return cls(
            job_id=str(data.get("job_id", "")),
            status=str(data.get("status", "unknown")),
            ok=bool(data.get("ok", True)),
            url=data.get("seed_url") or data.get("url"),
            status_url=data.get("status_url"),
            pages_crawled=int(data.get("crawled", data.get("pages_crawled", 0))),
            pages_queued=int(data.get("discovered_urls", data.get("pages_queued", 0))),
            bytes_downloaded=int(data.get("bytes_downloaded", 0)),
            pages=list(data.get("pages") or []),
            error=data.get("error"),
            raw=data,
        )


@dataclass
class CompressResponse:
    """Response for POST /v1/compress."""

    ok: bool
    compressed_text: str
    compression: Dict[str, Any] = field(default_factory=dict)
    raw: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CompressResponse":
        return cls(
            ok=bool(data.get("ok", True)),
            compressed_text=str(data.get("compressed_payload") or data.get("compressed_text") or ""),
            compression=dict(data.get("compression") or {}),
            raw=data,
        )


@dataclass
class DecompressResponse:
    """Response for POST /v1/decompress."""

    ok: bool
    text: str
    blake3_hex: str = ""
    verified: bool = True
    raw: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DecompressResponse":
        return cls(
            ok=bool(data.get("ok", True)),
            text=str(data.get("text", "")),
            blake3_hex=str(data.get("blake3_hex", "")),
            verified=bool(data.get("verified", True)),
            raw=data,
        )


@dataclass
class UsageResponse:
    """Response for GET /v1/usage."""

    ok: bool
    email: str = ""
    plan: str = "free"
    quota: Dict[str, Any] = field(default_factory=dict)
    analytics: Dict[str, Any] = field(default_factory=dict)
    keys: List[Dict[str, Any]] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "UsageResponse":
        return cls(
            ok=bool(data.get("ok", True)),
            email=str(data.get("email", "")),
            plan=str(data.get("plan", "free")),
            quota=dict(data.get("quota") or {}),
            analytics=dict(data.get("analytics") or {}),
            keys=list(data.get("keys") or []),
            raw=data,
        )
