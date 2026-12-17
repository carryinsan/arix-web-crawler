"""Thin framework adapters for LangChain, LlamaIndex, and CrewAI."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Union

from .client import ArixClient, AsyncArixClient
from .decode import decode

try:
    from langchain_core.tools import BaseTool as _LangChainBaseTool  # type: ignore
except ImportError:

    class _LangChainBaseTool:  # type: ignore[no-redef]
        name: str = "arix_search"
        description: str = ""

        def run(self, tool_input: Union[str, Dict[str, Any]], **kwargs: Any) -> str:
            if isinstance(tool_input, dict):
                return self._run(**tool_input, **kwargs)
            return self._run(tool_input, **kwargs)

        async def arun(self, tool_input: Union[str, Dict[str, Any]], **kwargs: Any) -> str:
            if isinstance(tool_input, dict):
                return await self._arun(**tool_input, **kwargs)
            return await self._arun(tool_input, **kwargs)

        def invoke(self, tool_input: Union[str, Dict[str, Any]], **kwargs: Any) -> str:
            return self.run(tool_input, **kwargs)

        async def ainvoke(self, tool_input: Union[str, Dict[str, Any]], **kwargs: Any) -> str:
            return await self.arun(tool_input, **kwargs)


try:
    from llama_index.core.readers.base import BaseReader as _LlamaBaseReader  # type: ignore
    from llama_index.core.schema import Document as _LlamaDocument  # type: ignore
except ImportError:

    class _LlamaBaseReader:  # type: ignore[no-redef]
        pass

    @dataclass
    class _LlamaDocument:  # type: ignore[no-redef]
        text: str
        metadata: Dict[str, Any] = field(default_factory=dict)
        doc_id: Optional[str] = None


try:
    from crewai.tools import BaseTool as _CrewAIBaseTool  # type: ignore
except ImportError:

    class _CrewAIBaseTool:  # type: ignore[no-redef]
        name: str = "arix_crew_search"
        description: str = ""

        def run(self, *args: Any, **kwargs: Any) -> str:
            return self._run(*args, **kwargs)


class ArixSearchTool(_LangChainBaseTool):
    """LangChain-compatible search-and-extract tool backed by ArixClient."""

    name: str = "arix_search"
    description: str = (
        "Search the live web and extract clean, token-compressed page content "
        "as JSON [{url, content}] using Arix Enterprise."
    )

    def __init__(
        self,
        client: Optional[ArixClient] = None,
        *,
        async_client: Optional[AsyncArixClient] = None,
        count: int = 10,
        deep: bool = False,
        decode_content: bool = False,
        **kwargs: Any,
    ) -> None:
        self.client = client or ArixClient()
        self.async_client = async_client
        self.count = count
        self.deep = deep
        self.decode_content = decode_content
        if hasattr(super(), "__init__"):
            try:
                super().__init__(**kwargs)
            except TypeError:
                pass

    def _format_items(self, items: Sequence[Any]) -> str:
        payload = [
            {
                "url": item.url,
                "content": decode(item.content) if self.decode_content else item.content,
            }
            for item in items
        ]
        return json.dumps(payload, ensure_ascii=False)

    def _run(self, query: str, count: Optional[int] = None, deep: Optional[bool] = None, **kwargs: Any) -> str:
        resp = self.client.search_and_extract(
            query,
            count=count if count is not None else self.count,
            deep=deep if deep is not None else self.deep,
            **kwargs,
        )
        return self._format_items(resp.items)

    async def _arun(
        self, query: str, count: Optional[int] = None, deep: Optional[bool] = None, **kwargs: Any
    ) -> str:
        aclient = self.async_client or AsyncArixClient(
            api_key=self.client.api_key,
            base_url=self.client.base_url,
            timeout=self.client.timeout,
        )
        resp = await aclient.search_and_extract(
            query,
            count=count if count is not None else self.count,
            deep=deep if deep is not None else self.deep,
            **kwargs,
        )
        return self._format_items(resp.items)


class ArixReader(_LlamaBaseReader):
    """LlamaIndex-compatible reader that loads web search results or URLs into Documents."""

    def __init__(
        self,
        client: Optional[ArixClient] = None,
        *,
        decode_content: bool = True,
    ) -> None:
        self.client = client or ArixClient()
        self.decode_content = decode_content

    def load_data(
        self,
        *,
        query: Optional[str] = None,
        urls: Optional[Sequence[str]] = None,
        count: int = 10,
        deep: bool = False,
        **kwargs: Any,
    ) -> List[Any]:
        if query:
            items = self.client.search_and_extract(query, count=count, deep=deep, **kwargs).items
        elif urls:
            items = self.client.extract(urls, **kwargs).items
        else:
            raise ValueError("ArixReader.load_data requires either `query` or `urls`.")

        docs: List[Any] = []
        for item in items:
            text = decode(item.content) if self.decode_content else item.content
            docs.append(
                _LlamaDocument(
                    text=text,
                    metadata={"source": item.url, "url": item.url, "provider": "arix"},
                    doc_id=item.url,
                )
            )
        return docs


class ArixCrewTool(_CrewAIBaseTool):
    """CrewAI-compatible tool for web search, extraction, or site mapping via Arix."""

    name: str = "arix_web_tool"
    description: str = (
        "Deterministic web search and page extraction tool for CrewAI agents. "
        "Pass a search query or URL to retrieve AI-minimal [{url, content}] data."
    )

    def __init__(
        self,
        client: Optional[ArixClient] = None,
        *,
        count: int = 8,
        decode_content: bool = False,
        **kwargs: Any,
    ) -> None:
        self.client = client or ArixClient()
        self.count = count
        self.decode_content = decode_content
        if hasattr(super(), "__init__"):
            try:
                super().__init__(**kwargs)
            except TypeError:
                pass

    def _run(self, query: str, *, mode: str = "search", count: Optional[int] = None) -> str:
        if mode == "extract" or query.startswith(("http://", "https://")):
            resp = self.client.extract([query])
            items = resp.items
        else:
            resp = self.client.search_and_extract(query, count=count or self.count)
            items = resp.items
        out = [
            {
                "url": item.url,
                "content": decode(item.content) if self.decode_content else item.content,
            }
            for item in items
        ]
        return json.dumps(out, ensure_ascii=False)
