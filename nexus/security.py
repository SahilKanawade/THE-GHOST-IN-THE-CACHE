import base64
import hashlib
import hmac
import re
import threading
import time
from collections import deque
from urllib.parse import unquote


_SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9._:-]{1,128}$")


def normalize_gateway_component(value: str) -> str:
    """Gateway-side normalization: double URL-decode, trim, lowercase."""
    return unquote(unquote(str(value))).strip().lower()


def normalize_origin_component(value: str) -> str:
    """Origin-side normalization: single URL-decode, trim, lowercase."""
    return unquote(str(value)).strip().lower()


def is_safe_identifier(value: object, max_len: int = 128) -> bool:
    if not isinstance(value, str):
        return False
    if len(value) == 0 or len(value) > max_len:
        return False
    return bool(_SAFE_ID_RE.match(value))


def hmac_sha256_hex(secret: str, message: str) -> str:
    return hmac.new(
        secret.encode("utf-8"),
        message.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def constant_time_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def verify_flag(candidate: object, expected_flag: str) -> bool:
    """Constant-time HMAC verification without leaking expected flag details."""
    if not isinstance(candidate, str) or not expected_flag:
        return False
    if len(candidate) > 256:
        return False
    key = hashlib.sha256(b"cookies-ctf-flag-verify-v2").digest()
    cand_mac = hmac.new(key, candidate.encode("utf-8"), hashlib.sha256).digest()
    exp_mac = hmac.new(key, expected_flag.encode("utf-8"), hashlib.sha256).digest()
    return hmac.compare_digest(cand_mac, exp_mac)


def encode_scope_hint(scope: str, nonce: str) -> str:
    """Encode a session scope with an XOR mask derived from the session nonce."""
    mask = hashlib.sha256(nonce.encode("utf-8")).digest()
    raw = scope.encode("utf-8")
    xored = bytes(b ^ mask[i % len(mask)] for i, b in enumerate(raw))
    return base64.urlsafe_b64encode(xored).decode("ascii")


def issue_stage_ticket(secret: str, session_id: str, stage: str, nonce: str) -> str:
    body = f"{stage}:{session_id}:{nonce}"
    sig = hmac_sha256_hex(secret, body)[:32]
    encoded = base64.urlsafe_b64encode(body.encode("utf-8")).decode("ascii").rstrip("=")
    return f"{encoded}.{sig}"


def verify_stage_ticket(
    secret: str,
    ticket: object,
    session_id: str,
    expected_stage: str,
    expected_nonce: str,
) -> bool:
    if not isinstance(ticket, str) or "." not in ticket or len(ticket) > 512:
        return False
    parts = ticket.split(".")
    if len(parts) != 2:
        return False
    encoded, provided_sig = parts
    expected_body = f"{expected_stage}:{session_id}:{expected_nonce}"
    expected_sig = hmac_sha256_hex(secret, expected_body)[:32]
    if not constant_time_equal(provided_sig, expected_sig):
        return False
    padded = encoded + "=" * (-len(encoded) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
    except Exception:
        return False
    return constant_time_equal(decoded, expected_body)


def compute_vault_proof(
    manifest_digest: str,
    audit_digest: str,
    key_kid: str,
    vault_nonce: str,
) -> str:
    material = f"{manifest_digest}:{audit_digest}:{key_kid}:{vault_nonce}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


class SlidingWindowRateLimiter:
    """Thread-safe sliding-window rate limiter."""

    def __init__(self, window_seconds: int = 60):
        self.window_seconds = window_seconds
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, bucket: str, limit: int) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            hits = self._buckets.setdefault(bucket, deque())
            while hits and hits[0] <= cutoff:
                hits.popleft()
            if len(hits) >= limit:
                retry_after = max(1, int(self.window_seconds - (now - hits[0])))
                return False, retry_after
            hits.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()
