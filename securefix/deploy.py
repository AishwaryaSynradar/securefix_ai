"""Entry point for a hosted dashboard: `uvicorn --factory securefix.deploy:create`."""

from __future__ import annotations

import base64
import os
import secrets

from fastapi import FastAPI, Request
from fastapi.responses import Response

from securefix.api import create_app
from securefix.config import load_settings


# Build the dashboard with a password in front of every request.
def create() -> FastAPI:
    user = os.getenv("SECUREFIX_DASHBOARD_USER", "admin")
    password = os.getenv("SECUREFIX_DASHBOARD_PASSWORD", "")
    # Never start an unprotected public dashboard.
    if len(password) < 12:
        raise RuntimeError("Set SECUREFIX_DASHBOARD_PASSWORD (at least 12 characters).")
    expected = b"Basic " + base64.b64encode(f"{user}:{password}".encode())
    app = create_app(load_settings())

    # HTTP Basic authentication; the browser shows its own sign-in box.
    @app.middleware("http")
    async def sign_in(request: Request, call_next):
        given = request.headers.get("authorization", "").encode()
        if not secrets.compare_digest(given, expected):
            return Response("Sign in required.", 401, {"WWW-Authenticate": 'Basic realm="SecureFix"'})
        return await call_next(request)

    return app
