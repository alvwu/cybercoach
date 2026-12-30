"""Only HTTP entry point for the private test image."""
import base64
import os
import secrets
from collections import deque
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import Response
from fastapi.staticfiles import StaticFiles

from .api import check, limit

failures = deque()
HEADERS = {
    "Cache-Control": "private, no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Robots-Tag": "noindex, nofollow",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": (
        "default-src 'self'; base-uri 'none'; object-src 'none'; form-action 'none'; "
        "frame-ancestors 'none'; connect-src 'self'; worker-src 'self' blob:; "
        "script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'"
    ),
}


def create_app(root: Path | None = None):
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    app.router.redirect_slashes = False

    @app.middleware("http")
    async def guard(request: Request, call_next):
        password = os.getenv("PREVIEW_PASSWORD", "")
        if not 32 <= len(password) <= 128 or not password.isascii() or not password.isalnum():
            return Response(status_code=503, headers=HEADERS)
        expected = b"Basic " + base64.b64encode(("tester:" + password).encode())
        supplied = [v for k, v in request.scope["headers"] if k == b"authorization"]
        if len(supplied) != 1 or not secrets.compare_digest(supplied[0], expected):
            try:
                limit(failures, 20, 60)
            except HTTPException:
                return Response(status_code=429, headers=HEADERS)
            return Response(status_code=401, headers={
                **HEADERS, "WWW-Authenticate": 'Basic realm="CyberCoach test"'})
        if request.headers.get("sec-fetch-site") == "cross-site" and request.method not in ("GET", "HEAD"):
            return Response(status_code=403, headers=HEADERS)
        # Downstream handlers do not need the shared credential.
        request.scope["headers"] = [(k, v) for k, v in request.scope["headers"]
                                    if k not in (b"authorization", b"cookie")]
        try:
            response = await call_next(request)
        except Exception:
            return Response(status_code=500, headers=HEADERS)
        response.headers.update(HEADERS)
        return response

    @app.post("/api/check")
    async def private_check(request: Request):
        return await check(request, allow_ai=False)

    if root is not None:
        app.mount("/", StaticFiles(directory=root, html=True))
    return app


app = create_app(Path("/app/site")) if Path("/app/site/index.html").is_file() else create_app()
