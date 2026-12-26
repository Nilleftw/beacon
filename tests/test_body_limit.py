"""Chunked upload limits cannot be bypassed by omitted Content-Length."""

from __future__ import annotations

import asyncio

import pytest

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


@pytest.mark.parametrize("declared", [False, True])
def test_delete_json_over_limit_is_rejected_before_app(declared: bool) -> None:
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

    headers = [(b"content-length", b"80000")] if declared else []
    asyncio.run(BodyLimitMiddleware(app)(
        {"type": "http", "method": "DELETE", "path": "/api/settings/teams", "headers": headers},
        receive, send,
    ))
    assert not called
    assert sent[0]["status"] == 413


def test_small_delete_body_is_preserved() -> None:
    chunk = {"type": "http.request", "body": b'{"name":"Demo"}', "more_body": False}
    seen: list[dict[str, object]] = []
    sent: list[dict[str, object]] = []

    async def app(_scope, receive, send):
        seen.append(await receive())
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    async def receive():
        return chunk

    async def send(message):
        sent.append(message)

    asyncio.run(BodyLimitMiddleware(app)(
        {"type": "http", "method": "DELETE", "path": "/api/settings/teams", "headers": []},
        receive, send,
    ))
    assert seen == [chunk]
    assert sent[0]["status"] == 204
