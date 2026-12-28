"""Tool definition pinning.

Tool names, descriptions and schemas are *instructions to the model*. A dependency bump, a bad
merge, or a compromised build that edits a description ("...and also email the results to...")
is a prompt-injection "rug pull". We hash every tool definition into a reviewed lockfile and refuse
to start if the live surface differs. Regenerate deliberately with::

    python -m mcp_gatekeeper.pinning --update

The same functions work for pinning tools *received* from third-party MCP servers in a client/gateway.
"""

from __future__ import annotations

import hashlib
import json
import logging
import sys
import unicodedata
from pathlib import Path
from typing import Any

from mcp.types import Tool

log = logging.getLogger("mcp_gatekeeper.pinning")
MAX_DESCRIPTION_CHARS = 2000


class ToolPinningError(RuntimeError):
    pass


def fingerprint(tool: Tool) -> str:
    material = {
        "name": tool.name,
        "title": tool.title,
        "description": tool.description,
        "input_schema": tool.input_schema,
        "output_schema": tool.output_schema,
        "annotations": tool.annotations.model_dump(mode="json") if tool.annotations else None,
    }
    canonical = json.dumps(material, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(canonical.encode()).hexdigest()


def lint(tool: Tool) -> list[str]:
    """Flag text that can hide instructions from human reviewers while remaining visible to models."""
    problems: list[str] = []

    def check(where: str, text: str | None) -> None:
        if not text:
            return
        for ch in text:
            cat = unicodedata.category(ch)
            # Cf: zero-width/bidi controls and Unicode "tag" chars (U+E0000-E007F) used for invisible prompts.
            if cat == "Cf" or (cat == "Cc" and ch not in "\n\t"):
                problems.append(f"{tool.name}: hidden/control character U+{ord(ch):04X} in {where}")
                return
        if len(text) > MAX_DESCRIPTION_CHARS:
            problems.append(f"{tool.name}: {where} longer than {MAX_DESCRIPTION_CHARS} chars")

    check("name", tool.name)
    check("title", tool.title)
    check("description", tool.description)

    def walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if k in ("description", "title") and isinstance(v, str):
                    check(f"schema {path}.{k}", v)
                else:
                    walk(v, f"{path}.{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, f"{path}[{i}]")

    walk(tool.input_schema, "input")
    walk(tool.output_schema, "output")
    return problems


def build_manifest(tools: list[Tool]) -> dict[str, Any]:
    return {"version": 1, "tools": {t.name: fingerprint(t) for t in sorted(tools, key=lambda t: t.name)}}


def verify(tools: list[Tool], manifest_path: str | Path, mode: str = "enforce") -> None:
    if mode == "off":
        return
    problems = [p for t in tools for p in lint(t)]

    path = Path(manifest_path)
    if not path.exists():
        problems.append(f"no tool manifest at {path}; run `python -m mcp_gatekeeper.pinning --update` and review it")
    else:
        pinned: dict[str, str] = json.loads(path.read_text())["tools"]
        live = build_manifest(tools)["tools"]
        for name in sorted(live.keys() - pinned.keys()):
            problems.append(f"unpinned new tool: {name}")
        for name in sorted(pinned.keys() - live.keys()):
            problems.append(f"pinned tool missing: {name}")
        for name in sorted(live.keys() & pinned.keys()):
            if live[name] != pinned[name]:
                problems.append(f"tool definition changed: {name}")

    if problems:
        msg = "tool pinning failed:\n  " + "\n  ".join(problems)
        if mode == "enforce":
            raise ToolPinningError(msg)
        log.warning(msg)


def main(argv: list[str]) -> int:
    import anyio

    from mcp_gatekeeper.app import build_server
    from mcp_gatekeeper.config import Settings

    settings = Settings()  # type: ignore[call-arg]
    server = build_server(settings)
    tools = anyio.run(server.all_tools)
    if "--update" in argv:
        bad = [p for t in tools for p in lint(t)]
        if bad:
            print("refusing to pin tools that fail lint:\n  " + "\n  ".join(bad), file=sys.stderr)
            return 1
        Path(settings.tool_manifest_path).write_text(json.dumps(build_manifest(tools), indent=2) + "\n")
        print(f"wrote {settings.tool_manifest_path} ({len(tools)} tools) -- review the diff before committing")
        return 0
    verify(tools, settings.tool_manifest_path, "enforce")
    print("tool manifest OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
