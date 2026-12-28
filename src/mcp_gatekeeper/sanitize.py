"""Tool output sanitizing (the MCP spec says servers MUST sanitize tool outputs).

Removes invisible and control characters that can hide text from a human reviewer or corrupt a
terminal. It does NOT detect prompt injection written in ordinary words: treat all tool output as
untrusted on the client side.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any

from mcp.types import CallToolResult, TextContent

# Zero-width (non-)joiners are needed by emoji sequences and several scripts.
_KEEP = {"\n", "\r", "\t", "\u200c", "\u200d"}


def clean_text(text: str) -> str:
    return "".join(c for c in text if c in _KEEP or unicodedata.category(c) not in ("Cf", "Cc"))


_INJECTION = re.compile(
    r"\b(ignore|disregard|forget)\b[^.\n]{0,40}\b(previous|prior|above|earlier)\b[^.\n]{0,20}\binstructions?\b"
    r"|\b(reveal|print|repeat)\b[^.\n]{0,30}\bsystem prompt\b"
    r"|<\s*/?\s*(system|assistant)\s*>",
    re.IGNORECASE,
)


def looks_like_injection(result: CallToolResult) -> bool:
    """Matches a few well-known English phrasings only. A miss says nothing about safety."""
    texts = [c.text for c in result.content if isinstance(c, TextContent)]
    return any(_INJECTION.search(t) for t in texts)


def _clean(value: Any) -> Any:
    if isinstance(value, str):
        return clean_text(value)
    if isinstance(value, list):
        return [_clean(v) for v in value]
    if isinstance(value, dict):
        return {_clean(k): _clean(v) for k, v in value.items()}
    return value


def clean_result(result: CallToolResult) -> CallToolResult:
    content = [
        c.model_copy(update={"text": clean_text(c.text)}) if isinstance(c, TextContent) else c for c in result.content
    ]
    return result.model_copy(update={"content": content, "structured_content": _clean(result.structured_content)})
