"""AWS Lambda entry point (function URL, always-free tier). Checks run in the function; no model key is stored there."""

from __future__ import annotations

from typing import Any

_handler: Any = None


def handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    global _handler
    if _handler is None:
        from mangum import Mangum

        from secondlook.api import create_app

        _handler = Mangum(create_app(model=None), lifespan="off")
    result: dict[str, Any] = _handler(event, context)
    return result
