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
