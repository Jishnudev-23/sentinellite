"""HMAC signatures that prove a payload came from an enrolled host, unchanged."""

import hashlib
import hmac

HOST_HEADER = "X-Host-Id"
TIME_HEADER = "X-Timestamp"
SIGNATURE_HEADER = "X-Signature"
ENROLL_HEADER = "X-Enroll-Key"
ADMIN_HEADER = "X-Api-Key"

# How far a payload's signing time may be from the server's clock.
MAX_CLOCK_SKEW_SECONDS = 300


def sign(key: str, host_id: str, timestamp: str, body: bytes) -> str:
    """Sign a payload together with who sent it and when."""
    message = f"{host_id}\n{timestamp}\n".encode() + body
    return hmac.new(key.encode(), message, hashlib.sha256).hexdigest()


def verify(key: str, host_id: str, timestamp: str, body: bytes, signature: str) -> bool:
    expected = sign(key, host_id, timestamp, body)
    # Compare in constant time. Bytes, because text must be ASCII and this is untrusted.
    return hmac.compare_digest(expected.encode(), signature.encode("utf-8", "replace"))


def sign_reply(key: str, host_id: str, request_signature: str, body: bytes) -> str:
    """Sign the server's answer to one signed request.

    Tying it to the request's own signature means an old answer cannot be replayed. The
    leading zero byte cannot start a host id, so no answer can pass for a request.
    """
    message = f"\0reply\n{host_id}\n{request_signature}\n".encode() + body
    return hmac.new(key.encode(), message, hashlib.sha256).hexdigest()


def verify_reply(
    key: str, host_id: str, request_signature: str, body: bytes, signature: str
) -> bool:
    expected = sign_reply(key, host_id, request_signature, body)
    return hmac.compare_digest(expected.encode(), signature.encode("utf-8", "replace"))
