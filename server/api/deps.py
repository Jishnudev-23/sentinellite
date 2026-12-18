"""What the routes share: database session, request body and authentication."""

import hmac
import json
import time
from collections.abc import Iterator
from typing import Annotated

from fastapi import Cookie, Depends, Header, HTTPException, Request, Response
from sqlalchemy.orm import Session

from common.signing import (
    ADMIN_HEADER,
    ENROLL_HEADER,
    HOST_HEADER,
    MAX_CLOCK_SKEW_SECONDS,
    SIGNATURE_HEADER,
    TIME_HEADER,
    sign_reply,
    verify,
)
from server.models import Host
from server.sessions import COOKIE

MAX_BODY_BYTES = 4 * 1024 * 1024


def get_session(request: Request) -> Iterator[Session]:
    with Session(request.app.state.engine) as session:
        yield session


Database = Annotated[Session, Depends(get_session)]


async def read_body(request: Request) -> bytes:
    """Read the body, giving up as soon as it is too large."""
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY_BYTES:
            raise HTTPException(413, "payload too large")
    return bytes(body)


Body = Annotated[bytes, Depends(read_body)]


def _same(given: str, expected: str) -> bool:
    return hmac.compare_digest(given.encode("utf-8", "replace"), expected.encode())


def require_enroll_key(
    request: Request, key: Annotated[str, Header(alias=ENROLL_HEADER)] = ""
) -> None:
    if not _same(key, request.app.state.settings.enroll_key):
        raise HTTPException(401, "wrong enrollment key")


def is_admin_key(request: Request, key: str) -> bool:
    return _same(key, request.app.state.settings.admin_key)


DASHBOARD_HEADER = "X-Dashboard"


def require_admin(
    request: Request,
    key: Annotated[str, Header(alias=ADMIN_HEADER)] = "",
    session: Annotated[str | None, Cookie(alias=COOKIE)] = None,
) -> None:
    """Accept the admin key, or the cookie of somebody who logged in with it."""
    if is_admin_key(request, key):
        return
    if not request.app.state.sessions.is_valid(session):
        raise HTTPException(401, "log in or send the API key")
    # Another website can make the browser send the cookie, but not a header of its own.
    # The cookie is already SameSite=strict; this also covers sites on the same domain.
    if request.method not in ("GET", "HEAD") and request.headers.get(DASHBOARD_HEADER) != "1":
        raise HTTPException(403, f"changes from a browser need the {DASHBOARD_HEADER} header")


def signed_host(
    request: Request,
    body: Body,
    session: Database,
    host_id: Annotated[str, Header(alias=HOST_HEADER)] = "",
    timestamp: Annotated[str, Header(alias=TIME_HEADER)] = "",
    signature: Annotated[str, Header(alias=SIGNATURE_HEADER)] = "",
) -> Host:
    """Return the host that signed this request.

    During key rotation both the current and the next key are accepted. The first request
    signed with the next one shows that the agent has saved it, so it becomes the key.
    """
    host = session.get(Host, host_id)
    keys = [host.key, host.next_key] if host is not None and host.key is not None else []
    key = next((k for k in keys if k and verify(k, host_id, timestamp, body, signature)), None)
    if host is None or key is None:
        raise HTTPException(401, "unknown host or wrong signature")
    # The time is covered by the signature, so it is the sender's own by now.
    if not timestamp.isascii() or not timestamp.isdigit():
        raise HTTPException(401, "bad timestamp")
    if abs(time.time() - int(timestamp)) > MAX_CLOCK_SKEW_SECONDS:
        raise HTTPException(401, "signing time is too far from the server's clock")
    if key == host.next_key:
        host.key, host.next_key = key, None  # saved when the route commits
    request.state.signing = (key, signature)
    return host


SignedHost = Annotated[Host, Depends(signed_host)]


def signed_reply(request: Request, host: Host, payload: dict) -> Response:
    """An answer the agent can check came from this server, for this very request."""
    body = json.dumps(payload).encode()
    key, signature = request.state.signing
    headers = {SIGNATURE_HEADER: sign_reply(key, host.host_id, signature, body)}
    return Response(body, media_type="application/json", headers=headers)
