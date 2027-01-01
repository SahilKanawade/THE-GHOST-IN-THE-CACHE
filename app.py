import os

from flask import Flask, jsonify, make_response, request

from nexus import db
from nexus.cache import EdgeCache
from nexus.config import Config
from nexus.security import (
    SlidingWindowRateLimiter,
    compute_vault_proof,
    constant_time_equal,
    encode_scope_hint,
    is_safe_identifier,
    issue_stage_ticket,
    normalize_gateway_component,
    normalize_origin_component,
    verify_flag,
    verify_stage_ticket,
)
from nexus.tokens import decode_hs256


app = Flask(__name__)
app.config.from_object(Config)

edge_cache = EdgeCache(
    ttl_seconds=Config.CACHE_TTL,
    max_entries=Config.CACHE_LIMIT,
)
rate_limiter = SlidingWindowRateLimiter(
    window_seconds=Config.RATE_LIMIT_WINDOW_SEC,
)

IDENTITY_HEADER = "X-Identity"
SCOPE_HEADER = "X-Cache-Scope"
ALLOWED_REPORT_RECORDS = frozenset({"public", "manifest", "audit"})


def _db_path() -> str:
    return app.config["DB_PATH"]


def _secret_key() -> str:
    return app.config["SECRET_KEY"]


def _flag_value() -> str:
    return app.config.get("CTF_FLAG") or os.environ.get("CTF_FLAG", "")


def _json_error(message: str, status: int):
    return jsonify({"error": message}), status


def _client_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded and app.config.get("TRUST_PROXY_HOPS", 1) > 0:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "127.0.0.1"


def _enforce_rate_limit(bucket_name: str, limit: int):
    if not app.config.get("RATE_LIMIT_ENABLED", True):
        return None
    allowed, retry_after = rate_limiter.allow(
        f"{bucket_name}:{_client_ip()}",
        limit,
    )
    if not allowed:
        resp = jsonify({"error": "rate limit exceeded", "retry_after": retry_after})
        resp.status_code = 429
        resp.headers["Retry-After"] = str(retry_after)
        return resp
    return None


def _current_session() -> dict | None:
    sid = request.cookies.get(Config.SESSION_COOKIE_NAME) or request.headers.get("X-Session-Id")
    if not sid or not is_safe_identifier(sid):
        return None
    return db.get_session(_db_path(), sid)


def _gateway_values(name: str) -> list[str]:
    return request.args.getlist(name)


def _gateway_value(name: str, default: str = "") -> str:
    values = _gateway_values(name)
    return values[0] if values else default


def _origin_value(name: str, default: str = "") -> str:
    values = _gateway_values(name)
    return values[-1] if values else default


def _identity() -> str:
    return request.headers.get(IDENTITY_HEADER, "guest").strip().lower()[:Config.MAX_HEADER_LEN]


def _requested_scope() -> str:
    raw = request.headers.get(SCOPE_HEADER, "public")[:Config.MAX_HEADER_LEN]
    return normalize_gateway_component(raw)


def _build_report_record(session: dict, record_id: str) -> tuple[str, dict]:
    sid = session["session_id"]
    if record_id == "public":
        return "public", {
            "summary": "NEXUS public node telemetry nominal.",
            "node": Config.NODE_ID,
            "incident": Config.INCIDENT_REF,
        }
    if record_id == "manifest":
        ticket = issue_stage_ticket(_secret_key(), sid, "manifest", session["edge_nonce"])
        return session["manifest_scope"], {
            "manifest_digest": session["manifest_digest"],
            "manifest_ticket": ticket,
            "next_stage": "audit",
            "key_kid": session["key_kid"],
        }
    if record_id == "audit":
        ticket = issue_stage_ticket(_secret_key(), sid, "audit", session["edge_nonce"])
        return session["audit_scope"], {
            "audit_digest": session["audit_digest"],
            "audit_ticket": ticket,
            "vault_nonce": session["vault_nonce"],
            "key_kid": session["key_kid"],
            "token_audience": Config.TOKEN_AUDIENCE,
            "required_role": "vault_reader",
            "key_preview_endpoint": "/api/keys/preview",
        }
    raise ValueError(f"unsupported record_id: {record_id}")


@app.get("/")
def home():
    return """
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>NEXUS CACHE | Ghost Node</title>
        <style>
            * { box-sizing: border-box; }
            body {
                margin: 0;
                min-height: 100vh;
                display: grid;
                place-items: center;
                background: #080d16;
                color: #dce8f7;
                font-family: Consolas, monospace;
            }
            main {
                width: min(760px, 92vw);
                padding: 36px;
                border: 1px solid #26364c;
                background: #101a29;
                box-shadow: 0 20px 80px #0008;
            }
            h1 {
                margin-top: 0;
                color: #78d8ff;
                letter-spacing: 5px;
            }
            .status { color: #73e6a1; }
            p { line-height: 1.8; color: #a9bad0; }
            code { color: #ffd479; }
            a { color: #78d8ff; }
        </style>
    </head>
    <body>
        <main>
            <h1>NEXUS CACHE</h1>
            <p class="status">&#9679; GHOST NODE OPERATIONAL</p>
            <p>
                Edge reporting gateway and key-cache node active.
                Initialize a session before querying protected partitions.
            </p>
            <p>Incident reference: <code>NX-44</code></p>
            <p>Gateway diagnostics: <a href="/api/diagnostics">/api/diagnostics</a></p>
        </main>
    </body>
    </html>
    """


@app.get("/health")
def health():
    return jsonify({
        "status": "healthy",
        "service": Config.SERVICE_NAME,
        "node": Config.NODE_ID,
    })


@app.get("/robots.txt")
def robots():
    return (
        "User-agent: *\n"
        "Disallow: /internal/\n"
        "Disallow: /api/vault/\n",
        200,
        {"Content-Type": "text/plain; charset=utf-8"},
    )


@app.post("/api/session")
def start_session():
    limited = _enforce_rate_limit("general", Config.RATE_LIMIT_GENERAL)
    if limited is not None:
        return limited

    db.init_db(_db_path())
    session = db.create_session(_db_path())
    db.record_event(_db_path(), session["session_id"], "session_created", "edge session initialized")

    resp = make_response(
        jsonify({
            "session_id": session["session_id"],
            "edge_nonce": session["edge_nonce"],
            "node": Config.NODE_ID,
            "incident": Config.INCIDENT_REF,
            "gateway": "/api/report",
        }),
        201,
    )
    resp.set_cookie(
        Config.SESSION_COOKIE_NAME,
        session["session_id"],
        max_age=Config.SESSION_MAX_AGE,
        httponly=Config.SESSION_COOKIE_HTTPONLY,
        samesite=Config.SESSION_COOKIE_SAMESITE,
        secure=Config.SESSION_COOKIE_SECURE,
    )
    return resp


@app.get("/api/diagnostics")
def diagnostics():
    limited = _enforce_rate_limit("general", Config.RATE_LIMIT_GENERAL)
    if limited is not None:
        return limited

    values = _gateway_values("account")
    payload = {
        "node": Config.NODE_ID,
        "incident": Config.INCIDENT_REF,
        "gateway": {
            "parameter": "account",
            "received_values": len(values),
            "cache_interpretation": "first value (double URL-decoded)",
            "origin_interpretation": "last value (single URL-decoded)",
        },
        "cache": {
            "key_components": ["session_id", "normalized account", SCOPE_HEADER],
            "ttl_seconds": Config.CACHE_TTL,
        },
        "origin": {
            "identity_header": IDENTITY_HEADER,
            "default_identity": "guest",
        },
        "key_cache": {
            "preview_endpoint": "/api/keys/preview",
            "lookup_endpoint": "/api/keys/lookup",
            "gateway_normalization": "double URL-decoded",
            "origin_normalization": "single URL-decoded",
        },
    }

    session = _current_session()
    if session is not None:
        payload["session"] = {
            "session_id": session["session_id"],
            "stage_mask": session["stage_mask"],
            "key_kid": session["key_kid"],
            "scope_hints": {
                "manifest": encode_scope_hint(session["manifest_scope"], session["edge_nonce"]),
                "audit": encode_scope_hint(session["audit_scope"], session["edge_nonce"]),
            },
        }

    return jsonify(payload)


@app.get("/api/report")
def report():
    limited = _enforce_rate_limit("gateway", Config.RATE_LIMIT_GATEWAY)
    if limited is not None:
        return limited

    session = _current_session()
    if session is None:
        return _json_error("active session required", 401)

    if _identity() != "guest":
        return _json_error("identity not permitted", 403)

    sid = session["session_id"]
    raw_gateway_account = _gateway_value("account", "guest")[:Config.MAX_PARAM_LEN]
    gateway_account = normalize_gateway_component(raw_gateway_account)
    scope = _requested_scope()
    cache_key = ("report", sid, gateway_account, scope)

    cached = edge_cache.get(cache_key)
    if cached is not None:
        record_id = cached["record_id"]
        if record_id == "manifest":
            db.mark_stage(_db_path(), sid, db.STAGE_MANIFEST)
            db.record_event(_db_path(), sid, "manifest_hit", "retrieved manifest from cache")
        elif record_id == "audit":
            db.mark_stage(_db_path(), sid, db.STAGE_AUDIT)
            db.record_event(_db_path(), sid, "audit_hit", "retrieved audit from cache")

        return jsonify({
            "status": "HIT",
            "source": "cache",
            "record": record_id,
            "cache_digest": EdgeCache.key_digest(cache_key),
            "data": cached["data"],
        })

    raw_origin_account = _origin_value("account", "guest")[:Config.MAX_PARAM_LEN]
    origin_record_id = normalize_origin_component(raw_origin_account)
    if origin_record_id == "guest":
        origin_record_id = "public"

    if origin_record_id not in ALLOWED_REPORT_RECORDS:
        return _json_error("record not found", 404)

    expected_scope, data = _build_report_record(session, origin_record_id)
    if scope != expected_scope:
        return _json_error("scope mismatch", 403)

    edge_cache.put(cache_key, {"record_id": origin_record_id, "data": data})
    return jsonify({
        "status": "MISS",
        "source": "origin",
        "record": origin_record_id,
        "message": "Origin response committed. Retrieve the cached record.",
    })


@app.get("/api/keys/lookup")
def key_lookup_status():
    limited = _enforce_rate_limit("gateway", Config.RATE_LIMIT_GATEWAY)
    if limited is not None:
        return limited

    session = _current_session()
    if session is None:
        return _json_error("active session required", 401)

    raw_kid = request.args.get("kid", session["key_kid"])[:Config.MAX_PARAM_LEN]
    norm_kid = normalize_gateway_component(raw_kid)
    if not is_safe_identifier(norm_kid):
        return _json_error("invalid key id", 400)

    cache_key = ("key", session["session_id"], norm_kid)
    cached = edge_cache.get(cache_key)
    if cached is not None:
        return jsonify({
            "status": "HIT",
            "kid": norm_kid,
            "alg": "HS256",
            "poisoned": cached.get("source") == "preview",
        })

    if norm_kid != session["key_kid"]:
        return _json_error("unknown key id", 404)

    edge_cache.put(cache_key, {"kid": norm_kid, "secret": session["key_seed"], "source": "origin"})
    return jsonify({
        "status": "MISS",
        "kid": norm_kid,
        "alg": "HS256",
        "poisoned": False,
    })


@app.post("/api/keys/preview")
def key_preview():
    limited = _enforce_rate_limit("gateway", Config.RATE_LIMIT_GATEWAY)
    if limited is not None:
        return limited

    session = _current_session()
    if session is None:
        return _json_error("active session required", 401)

    sid = session["session_id"]
    if (session["stage_mask"] & (db.STAGE_MANIFEST | db.STAGE_AUDIT)) != (db.STAGE_MANIFEST | db.STAGE_AUDIT):
        return _json_error("complete manifest and audit stages first", 403)

    body = request.get_json(silent=True) or {}
    raw_kid = str(body.get("kid", ""))[:Config.MAX_PARAM_LEN]
    preview_secret = body.get("secret")

    if not raw_kid or not isinstance(preview_secret, str) or len(preview_secret) < 8 or len(preview_secret) > 128:
        return _json_error("invalid key preview parameters", 400)

    # Origin checks single-decoded kid; gateway caches under double-decoded kid.
    origin_kid = normalize_origin_component(raw_kid)
    gateway_kid = normalize_gateway_component(raw_kid)

    if not is_safe_identifier(gateway_kid):
        return _json_error("invalid key id", 400)

    if origin_kid == session["key_kid"] or origin_kid.startswith("nx-"):
        return _json_error("reserved key id cannot be previewed", 403)

    cache_key = ("key", sid, gateway_kid)
    edge_cache.put(cache_key, {"kid": gateway_kid, "secret": preview_secret, "source": "preview"})

    if gateway_kid == session["key_kid"]:
        db.mark_stage(_db_path(), sid, db.STAGE_KEY_POISONED)
        db.record_event(_db_path(), sid, "key_cache_poisoned", f"key {gateway_kid} overwritten via preview")

    return jsonify({
        "status": "cached",
        "kid": gateway_kid,
        "cache_digest": EdgeCache.key_digest(cache_key),
    })


@app.post("/api/vault/claim")
def vault_claim():
    limited = _enforce_rate_limit("vault", Config.RATE_LIMIT_VAULT)
    if limited is not None:
        return limited

    session = _current_session()
    if session is None:
        return _json_error("active session required", 401)

    sid = session["session_id"]
    required_mask = db.STAGE_MANIFEST | db.STAGE_AUDIT | db.STAGE_KEY_POISONED
    if (session["stage_mask"] & required_mask) != required_mask:
        return _json_error("prerequisite stages incomplete", 403)

    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return _json_error("missing bearer token", 401)
    token = auth_header[7:].strip()

    body = request.get_json(silent=True) or {}
    manifest_ticket = body.get("manifest_ticket")
    audit_ticket = body.get("audit_ticket")
    vault_proof = body.get("vault_proof")

    if not verify_stage_ticket(_secret_key(), manifest_ticket, sid, "manifest", session["edge_nonce"]):
        return _json_error("invalid manifest ticket", 403)
    if not verify_stage_ticket(_secret_key(), audit_ticket, sid, "audit", session["edge_nonce"]):
        return _json_error("invalid audit ticket", 403)

    def _lookup_key(kid: str) -> str | None:
        entry = edge_cache.get(("key", sid, kid))
        if entry is not None:
            return entry.get("secret")
        if kid == session["key_kid"]:
            return session["key_seed"]
        return None

    claims, err = decode_hs256(token, _lookup_key, Config.TOKEN_AUDIENCE)
    if err or claims is None:
        return _json_error(err or "invalid token", 403)

    if claims.get("sub") != sid:
        return _json_error("token subject mismatch", 403)

    expected_proof = compute_vault_proof(
        session["manifest_digest"],
        session["audit_digest"],
        session["key_kid"],
        session["vault_nonce"],
    )
    if not isinstance(vault_proof, str) or not constant_time_equal(vault_proof, expected_proof):
        return _json_error("invalid vault proof", 403)

    flag = _flag_value()
    if not flag:
        return _json_error("flag not configured", 503)

    if not db.mark_claim_used(_db_path(), sid):
        return _json_error("vault already claimed for session", 409)

    db.record_event(_db_path(), sid, "vault_claimed", "flag released")
    return jsonify({
        "status": "claimed",
        "node": Config.NODE_ID,
        "flag": flag,
    })


@app.post("/api/verify")
def verify_candidate_flag():
    limited = _enforce_rate_limit("verify", Config.RATE_LIMIT_VERIFY)
    if limited is not None:
        return limited

    body = request.get_json(silent=True) or {}
    candidate = body.get("flag")
    flag = _flag_value()
    if not flag:
        return _json_error("flag not configured", 503)

    return jsonify({"valid": verify_flag(candidate, flag)})


@app.get("/internal/status")
def internal_status():
    return jsonify({
        "node": Config.NODE_ID,
        "cache_entries": edge_cache.size(),
        "cache_limit": Config.CACHE_LIMIT,
        "ttl_seconds": Config.CACHE_TTL,
        "scope_header": SCOPE_HEADER,
    })


@app.errorhandler(404)
def not_found(_error):
    return _json_error("not found", 404)


db.init_db(_db_path())


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")))
