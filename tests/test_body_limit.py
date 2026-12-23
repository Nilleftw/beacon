"""Chunked upload limits cannot be bypassed by omitted Content-Length."""

from __future__ import annotations

import asyncio

from fortiwatch.body_limit import BodyLimitMiddleware


def test_chunked_json_is_rejected_before_app() -> None:
    called = False
    sent: list[dict[str, object]] = []
    chunks = iter([
        {"type": "http.request", "body": b"x" * 40000, "more_body": True},
        {"type": "http.request", "body": b"x" * 40000, "more_body": False},
    ])

    async def app(_scope, _receive, _send):
        nonlocal called
        called = True

    async def receive():
        return next(chunks)

    async def send(message):
        sent.append(message)

    asyncio.run(BodyLimitMiddleware(app)(
        {"type": "http", "method": "POST", "path": "/api/sites", "headers": []},
        receive, send,
    ))
    assert not called
    assert sent[0]["status"] == 413
