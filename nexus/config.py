import os
import secrets


def _as_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


class Config:
    """Environment-driven configuration for NEXUS CACHE."""

    SERVICE_NAME = "nexus-cache"
    NODE_ID = "NEXUS-GHOST-44"
    INCIDENT_REF = "NX-44"

    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    CTF_FLAG = os.environ.get("CTF_FLAG", "")
    DB_PATH = os.environ.get("DB_PATH", "data/ghost_cache.db")

    SESSION_COOKIE_NAME = "nexus_sid"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _as_bool(os.environ.get("COOKIE_SECURE"), False)
    SESSION_MAX_AGE = int(os.environ.get("SESSION_MAX_AGE", "3600"))

    MAX_CONTENT_LENGTH = 16 * 1024
    MAX_PARAM_LEN = 128
    MAX_HEADER_LEN = 512

    CACHE_TTL = int(os.environ.get("CACHE_TTL", "120"))
    CACHE_LIMIT = int(os.environ.get("CACHE_LIMIT", "1024"))

    RATE_LIMIT_ENABLED = _as_bool(os.environ.get("RATE_LIMIT_ENABLED"), True)
    RATE_LIMIT_WINDOW_SEC = int(os.environ.get("RATE_LIMIT_WINDOW_SEC", "60"))
    RATE_LIMIT_GENERAL = int(os.environ.get("RATE_LIMIT_GENERAL", "120"))
    RATE_LIMIT_GATEWAY = int(os.environ.get("RATE_LIMIT_GATEWAY", "60"))
    RATE_LIMIT_VERIFY = int(os.environ.get("RATE_LIMIT_VERIFY", "10"))
    RATE_LIMIT_VAULT = int(os.environ.get("RATE_LIMIT_VAULT", "15"))

    TOKEN_TTL_SEC = int(os.environ.get("TOKEN_TTL_SEC", "300"))
    TOKEN_AUDIENCE = "nexus-vault"
    TRUST_PROXY_HOPS = int(os.environ.get("TRUST_PROXY_HOPS", "1"))
