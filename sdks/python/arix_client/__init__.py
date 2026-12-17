"""Arix Enterprise Python SDK."""

from .adapters import ArixCrewTool, ArixReader, ArixSearchTool
from .client import AsyncArixClient, ArixClient
from .decode import ArixDecodeError, decode
from .models import (
    AiMinimalItem,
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

__all__ = [
    "ArixClient",
    "AsyncArixClient",
    "ArixError",
    "ArixErrorCode",
    "ArixDecodeError",
    "AiMinimalItem",
    "RenderOptions",
    "SearchResponse",
    "ExtractResponse",
    "MapResponse",
    "CrawlEvent",
    "CrawlJob",
    "CompressResponse",
    "DecompressResponse",
    "UsageResponse",
    "ArixSearchTool",
    "ArixReader",
    "ArixCrewTool",
    "decode",
]

__version__ = "4.0.0"
