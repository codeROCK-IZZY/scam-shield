"""HTTP API and web app. Messages are checked in memory and never stored or logged. Links are never visited."""

from __future__ import annotations

import json
import os
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from secondlook.agent import Checker
from secondlook.llm import chat_model

HERE = Path(__file__).resolve().parent
EXAMPLES = json.loads((HERE / "data" / "examples.json").read_text(encoding="utf-8"))


class CheckReq(BaseModel):
    text: str = Field(min_length=2, max_length=2000)


class RateLimit:
    def __init__(self, per_minute: int) -> None:
        self.per_minute, self.hits = per_minute, defaultdict(deque)  # type: ignore[var-annotated]

    def check(self, key: str) -> None:
        q, t = self.hits[key], time.monotonic()
        while q and t - q[0] > 60:
            q.popleft()
        if len(q) >= self.per_minute:
            raise HTTPException(429, "Too many checks. Wait a minute and try again.")
        q.append(t)


def create_app(model: Any = "auto", static_dir: Path | None = None) -> FastAPI:
    app = FastAPI(title="Second Look", version="1.0", docs_url="/api/docs", openapi_url="/api/openapi.json", redoc_url=None)
    cm = chat_model() if model == "auto" else ((model, "test") if model is not None else None)
    checker = Checker(cm[0] if cm else None)
    limit = RateLimit(int(os.environ.get("SECONDLOOK_RATE", "30")))

    @app.middleware("http")
    async def headers(request: Request, call_next: Any) -> Response:
        if request.method == "POST" and request.headers.get("x-secondlook") != "1":
            return JSONResponse({"detail": "Missing X-SecondLook header."}, status_code=403)
        resp: Response = await call_next(request)
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; "
            "font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        )
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["X-Frame-Options"] = "DENY"
        if request.url.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    def client(request: Request) -> str:
        return request.headers.get("x-forwarded-for", "").split(",")[0].strip() or (request.client.host if request.client else "?")

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"ok": True, "second_opinion": cm[1] if cm else None}

    @app.get("/api/examples")
    def examples() -> list[dict[str, str]]:
        return EXAMPLES

    @app.post("/api/check")
    def check(body: CheckReq, request: Request) -> dict[str, Any]:
        """A message in; verdict, quoted red flags, link findings and next steps out."""
        limit.check(client(request))
        return checker.run(body.text)

    static = static_dir or HERE / "web"
    if static.exists():
        app.mount("/", StaticFiles(directory=static, html=True), name="web")
    return app
