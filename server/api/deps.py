"""What the routes share: database session, request body and authentication."""

import hmac
import time
from collections.abc import Iterator
from typing import Annotated

from fastapi import Cookie, Depends, Header, HTTPException, Request
from sqlalchemy.orm import Session

from common.signing import (
    ADMIN_HEADER,
    ENROLL_HEADER,
    HOST_HEADER,
    MAX_CLOCK_SKEW_SECONDS,
    SIGNATURE_HEADER,
    TIME_HEADER,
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


def require_admin(
    request: Request,
    key: Annotated[str, Header(alias=ADMIN_HEADER)] = "",
    session: Annotated[str | None, Cookie(alias=COOKIE)] = None,
) -> None:
    """Accept the admin key, or the cookie of somebody who logged in with it."""
    if not is_admin_key(request, key) and not request.app.state.sessions.is_valid(session):
        raise HTTPException(401, "log in or send the API key")


def signed_host(
    body: Body,
    session: Database,
    host_id: Annotated[str, Header(alias=HOST_HEADER)] = "",
    timestamp: Annotated[str, Header(alias=TIME_HEADER)] = "",
    signature: Annotated[str, Header(alias=SIGNATURE_HEADER)] = "",
) -> Host:
    """Return the host that signed this request."""
    host = session.get(Host, host_id)
    if (
        host is None
        or host.key is None
        or not verify(host.key, host_id, timestamp, body, signature)
    ):
        raise HTTPException(401, "unknown host or wrong signature")
    # The time is covered by the signature, so it is the sender's own by now.
    if not timestamp.isascii() or not timestamp.isdigit():
        raise HTTPException(401, "bad timestamp")
    if abs(time.time() - int(timestamp)) > MAX_CLOCK_SKEW_SECONDS:
        raise HTTPException(401, "signing time is too far from the server's clock")
    return host


SignedHost = Annotated[Host, Depends(signed_host)]
