"""Run with ``python -m mcp_gatekeeper``. Terminate TLS at your load balancer or pass --ssl-* to uvicorn."""

import logging
import os

import anyio
import uvicorn

from mcp_gatekeeper.app import build_app
from mcp_gatekeeper.config import Settings


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    settings = Settings()  # type: ignore[call-arg]
    app = anyio.run(build_app, settings)
    uvicorn.run(
        app,
        host=os.environ.get("HOST", "127.0.0.1"),
        port=int(os.environ.get("PORT", "8000")),
        proxy_headers=True,
        server_header=False,
    )


if __name__ == "__main__":
    main()
