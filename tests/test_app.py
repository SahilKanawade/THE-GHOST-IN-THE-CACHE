import base64
import hashlib
import time

import pytest

import app as challenge
from nexus import db
from nexus.tokens import encode_hs256


TEST_FLAG = "COOKIES{test_ghost_cache_phase2_flag}"


def _decode_scope_hint(hint: str, edge_nonce: str) -> str:
    padded = hint + "=" * (-len(hint) % 4)
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    mask = hashlib.sha256(edge_nonce.encode("utf-8")).digest()
    return bytes(b ^ mask[i % len(mask)] for i, b in enumerate(raw)).decode("utf-8")


@pytest.fixture()
def client(tmp_path, monkeypatch):
    database = tmp_path / "ghost_test.db"

    monkeypatch.setitem(challenge.app.config, "DB_PATH", str(database))
    monkeypatch.setitem(challenge.app.config, "CTF_FLAG", TEST_FLAG)
    monkeypatch.setitem(challenge.app.config, "SECRET_KEY", "test-secret-key-0123456789abcdef")
    monkeypatch.setitem(challenge.app.config, "RATE_LIMIT_ENABLED", True)

    challenge.edge_cache.clear()
    challenge.rate_limiter.reset()
    db.init_db(str(database))

    with challenge.app.test_client() as test_client:
        yield test_client

    challenge.edge_cache.clear()
    challenge.rate_limiter.reset()


def _start_session(client) -> dict:
    resp = client.post("/api/session")
    assert resp.status_code == 201
    return resp.get_json()


def _poison_and_read_report(client, record_id: str, scope: str, guest_param: str = "guest") -> dict:
    warm = client.get(
        "/api/report",
        query_string=[("account", guest_param), ("account", record_id)],
        headers={"X-Identity": "guest", "X-Cache-Scope": scope},
    )
    assert warm.status_code == 200
    warm_data = warm.get_json()
    assert warm_data["status"] == "MISS"
    assert "data" not in warm_data

    hit = client.get(
        "/api/report",
        query_string={"account": "guest"},
        headers={"X-Identity": "guest", "X-Cache-Scope": scope},
    )
    assert hit.status_code == 200
    hit_data = hit.get_json()
    assert hit_data["status"] == "HIT"
    assert hit_data["record"] == record_id
    return hit_data


def test_health_homepage_and_robots(client):
    health = client.get("/health")
    assert health.status_code == 200
    assert health.get_json()["status"] == "healthy"

    home = client.get("/")
    assert home.status_code == 200
    assert b"NEXUS CACHE" in home.data
    assert b"NX-44" in home.data

    robots = client.get("/robots.txt")
    assert robots.status_code == 200
    assert "Disallow: /api/vault/" in robots.get_data(as_text=True)

    missing = client.get("/api/does-not-exist")
    assert missing.status_code == 404


def test_report_requires_active_session(client):
    resp = client.get("/api/report?account=guest")
    assert resp.status_code == 401
    assert resp.get_json()["error"] == "active session required"


def test_diagnostics_exposes_session_scope_hints(client):
    anon = client.get("/api/diagnostics?account=guest&account=manifest")
    assert anon.status_code == 200
    anon_data = anon.get_json()
    assert anon_data["gateway"]["received_values"] == 2
    assert "session" not in anon_data

    sess = _start_session(client)
    authed = client.get("/api/diagnostics")
    assert authed.status_code == 200
    authed_data = authed.get_json()
    assert authed_data["session"]["session_id"] == sess["session_id"]
    hints = authed_data["session"]["scope_hints"]
    assert _decode_scope_hint(hints["manifest"], sess["edge_nonce"]).startswith("edge-")
    assert _decode_scope_hint(hints["audit"], sess["edge_nonce"]).startswith("audit-")


def test_public_report_and_security_gates(client):
    _start_session(client)

    non_guest = client.get(
        "/api/report?account=guest",
        headers={"X-Identity": "admin", "X-Cache-Scope": "public"},
    )
    assert non_guest.status_code == 403

    miss = client.get(
        "/api/report?account=guest",
        headers={"X-Identity": "guest", "X-Cache-Scope": "public"},
    )
    assert miss.status_code == 200
    assert miss.get_json()["status"] == "MISS"

    hit = client.get(
        "/api/report?account=guest",
        headers={"X-Identity": "guest", "X-Cache-Scope": "public"},
    )
    assert hit.status_code == 200
    assert hit.get_json()["status"] == "HIT"
    assert hit.get_json()["record"] == "public"


def test_wrong_scope_is_rejected_and_does_not_poison(client):
    sess = _start_session(client)
    diag = client.get("/api/diagnostics").get_json()
    manifest_scope = _decode_scope_hint(diag["session"]["scope_hints"]["manifest"], sess["edge_nonce"])

    bad = client.get(
        "/api/report",
        query_string=[("account", "guest"), ("account", "manifest")],
        headers={"X-Identity": "guest", "X-Cache-Scope": "wrong-scope"},
    )
    assert bad.status_code == 403
    assert bad.get_json()["error"] == "scope mismatch"

    hit = _poison_and_read_report(client, "manifest", manifest_scope, guest_param="%2567uest")
    assert "manifest_digest" in hit["data"]
    assert "manifest_ticket" in hit["data"]


def test_sessions_are_cache_isolated(client):
    sess_a = _start_session(client)
    diag_a = client.get("/api/diagnostics").get_json()
    manifest_scope_a = _decode_scope_hint(diag_a["session"]["scope_hints"]["manifest"], sess_a["edge_nonce"])
    _poison_and_read_report(client, "manifest", manifest_scope_a)

    # Start a new session B (replaces cookie in test client)
    _start_session(client)
    resp_b = client.get(
        "/api/report?account=guest",
        headers={"X-Identity": "guest", "X-Cache-Scope": manifest_scope_a},
    )
    # Session B has no cached entry under its own sid, so it falls through to origin and gets 403 scope mismatch
    assert resp_b.status_code == 403
    assert resp_b.get_json()["error"] == "scope mismatch"


def test_full_exploit_chain_claims_flag_once(client):
    # 1. Start session
    sess = _start_session(client)
    sid = sess["session_id"]
    edge_nonce = sess["edge_nonce"]

    # 2. Decode scope hints from diagnostics
    diag = client.get("/api/diagnostics").get_json()
    hints = diag["session"]["scope_hints"]
    manifest_scope = _decode_scope_hint(hints["manifest"], edge_nonce)
    audit_scope = _decode_scope_hint(hints["audit"], edge_nonce)

    # 3. Poison & retrieve manifest + audit via HPP
    manifest_hit = _poison_and_read_report(client, "manifest", manifest_scope)
    audit_hit = _poison_and_read_report(client, "audit", audit_scope)

    manifest_digest = manifest_hit["data"]["manifest_digest"]
    manifest_ticket = manifest_hit["data"]["manifest_ticket"]
    audit_digest = audit_hit["data"]["audit_digest"]
    audit_ticket = audit_hit["data"]["audit_ticket"]
    vault_nonce = audit_hit["data"]["vault_nonce"]
    key_kid = audit_hit["data"]["key_kid"]

    # 4. Attempt direct preview of reserved nx- key -> 403
    direct_preview = client.post(
        "/api/keys/preview",
        json={"kid": key_kid, "secret": "attacker-controlled-secret"},
    )
    assert direct_preview.status_code == 403

    # 5. Bypass single-decode origin check using double-encoded hyphen (%252d)
    encoded_kid = key_kid.replace("-", "%252d")
    attacker_secret = "attacker-controlled-secret"
    poison_resp = client.post(
        "/api/keys/preview",
        json={"kid": encoded_kid, "secret": attacker_secret},
    )
    assert poison_resp.status_code == 200
    assert poison_resp.get_json()["kid"] == key_kid

    lookup = client.get(f"/api/keys/lookup?kid={key_kid}")
    assert lookup.status_code == 200
    assert lookup.get_json()["poisoned"] is True

    # 6. Forge HS256 JWT with poisoned secret
    forged_jwt = encode_hs256(
        {
            "sub": sid,
            "aud": "nexus-vault",
            "role": "vault_reader",
            "exp": int(time.time()) + 120,
        },
        attacker_secret,
        key_kid,
    )

    vault_proof = hashlib.sha256(
        f"{manifest_digest}:{audit_digest}:{key_kid}:{vault_nonce}".encode("utf-8")
    ).hexdigest()

    # 7. Claim flag
    claim = client.post(
        "/api/vault/claim",
        headers={"Authorization": f"Bearer {forged_jwt}"},
        json={
            "manifest_ticket": manifest_ticket,
            "audit_ticket": audit_ticket,
            "vault_proof": vault_proof,
        },
    )
    assert claim.status_code == 200
    assert claim.get_json()["flag"] == TEST_FLAG

    # 8. Single-use claim cannot be replayed
    replay = client.post(
        "/api/vault/claim",
        headers={"Authorization": f"Bearer {forged_jwt}"},
        json={
            "manifest_ticket": manifest_ticket,
            "audit_ticket": audit_ticket,
            "vault_proof": vault_proof,
        },
    )
    assert replay.status_code == 409


def test_verify_flag_endpoint(client):
    good = client.post("/api/verify", json={"flag": TEST_FLAG})
    assert good.status_code == 200
    assert good.get_json()["valid"] is True

    bad = client.post("/api/verify", json={"flag": "COOKIES{wrong}"})
    assert bad.status_code == 200
    assert bad.get_json()["valid"] is False


def test_rate_limiting_enforced(client, monkeypatch):
    monkeypatch.setattr(challenge.Config, "RATE_LIMIT_VERIFY", 2)
    assert client.post("/api/verify", json={"flag": "a"}).status_code == 200
    assert client.post("/api/verify", json={"flag": "b"}).status_code == 200
    limited = client.post("/api/verify", json={"flag": "c"})
    assert limited.status_code == 429
    assert "Retry-After" in limited.headers
