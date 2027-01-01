import base64
import hashlib
import hmac
import json
import time
from typing import Callable


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(segment: str) -> bytes:
    padded = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def encode_hs256(payload: dict, secret: str, kid: str) -> str:
    header = {"alg": "HS256", "typ": "JWT", "kid": kid}
    h_seg = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    p_seg = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{h_seg}.{p_seg}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{h_seg}.{p_seg}.{_b64url_encode(sig)}"


def decode_hs256(
    token: object,
    key_lookup: Callable[[str], str | None],
    expected_audience: str,
) -> tuple[dict | None, str | None]:
    """Validate an HS256 edge token using a cache-backed key lookup."""
    if not isinstance(token, str) or len(token) > 2048:
        return None, "malformed token"

    parts = token.split(".")
    if len(parts) != 3:
        return None, "malformed token"

    h_seg, p_seg, s_seg = parts
    try:
        header = json.loads(_b64url_decode(h_seg).decode("utf-8"))
        payload = json.loads(_b64url_decode(p_seg).decode("utf-8"))
        provided_sig = _b64url_decode(s_seg)
    except Exception:
        return None, "invalid token encoding"

    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None, "invalid token structure"

    if header.get("alg") != "HS256":
        return None, "unsupported algorithm"

    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        return None, "missing key id"

    secret = key_lookup(kid)
    if not secret:
        return None, "unknown signing key"

    signing_input = f"{h_seg}.{p_seg}".encode("ascii")
    expected_sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    if not hmac.compare_digest(provided_sig, expected_sig):
        return None, "invalid signature"

    now = int(time.time())
    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or exp <= now:
        return None, "token expired"

    if payload.get("aud") != expected_audience:
        return None, "invalid audience"

    if payload.get("role") != "vault_reader":
        return None, "insufficient role"

    return payload, None
