
import importlib
import hashlib


def load_app(monkeypatch, tmp_path):
    monkeypatch.setenv(
        "DB_PATH",
        str(tmp_path / "test.db"),
    )

    import app
    application = importlib.reload(app)

    with application.CACHE_LOCK:
        application.CACHE.clear()

    return application


def test_health(monkeypatch, tmp_path):
    application = load_app(monkeypatch, tmp_path)
    client = application.app.test_client()

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json["status"] == "ok"


def test_home_page(monkeypatch, tmp_path):
    application = load_app(monkeypatch, tmp_path)
    client = application.app.test_client()

    response = client.get("/")

    assert response.status_code == 200
    assert b"NEXUS CACHE" in response.data


def test_guest_report_returns_public_record(monkeypatch, tmp_path):
    application = load_app(monkeypatch, tmp_path)
    client = application.app.test_client()

    response = client.get("/api/report?account=guest")

    assert response.status_code == 200
    assert response.headers["X-Cache"] == "MISS"
    assert response.json["record"] == "public"
    assert response.json["revision"] == 1


def test_duplicate_parameter_cache_poisoning(monkeypatch, tmp_path):
    application = load_app(monkeypatch, tmp_path)
    client = application.app.test_client()

    poison = client.get(
        "/api/report?account=guest&account=fragment_a&mode=inspect"
    )

    assert poison.status_code == 200
    assert poison.headers["X-Cache"] == "BYPASS"
    assert poison.json["status"] == "origin refresh complete"

    retrieval = client.get("/api/report?account=guest")

    assert retrieval.status_code == 200
    assert retrieval.headers["X-Cache"] == "HIT"
    assert retrieval.json["record"] == "fragment_a"
    assert retrieval.json["value"] == "cache"


def test_poisoning_after_guest_cache_warmup(monkeypatch, tmp_path):
    application = load_app(monkeypatch, tmp_path)
    client = application.app.test_client()

    guest = client.get("/api/report?account=guest")

    assert guest.status_code == 200
    assert guest.json["record"] == "public"

    poison = client.get(
        "/api/report?account=guest&account=fragment_b&mode=inspect"
    )

    assert poison.status_code == 200

    retrieval = client.get("/api/report?account=guest")

    assert retrieval.status_code == 200
    assert retrieval.headers["X-Cache"] == "HIT"
    assert retrieval.json["record"] == "fragment_b"
    assert retrieval.json["value"] == "shadows"


def test_all_evidence_fragments_are_retrievable(monkeypatch, tmp_path):
    application = load_app(monkeypatch, tmp_path)
    client = application.app.test_client()

    expected = {
        "fragment_a": "cache",
        "fragment_b": "shadows",
        "fragment_c": "reveal",
        "fragment_d": "the_truth",
    }

    for record_id, fragment in expected.items():
        poison = client.get(
            "/api/report"
            f"?account=guest&account={record_id}&mode=inspect"
        )

        assert poison.status_code == 200

        retrieval = client.get("/api/report?account=guest")

        assert retrieval.status_code == 200
        assert retrieval.headers["X-Cache"] == "HIT"
        assert retrieval.json["record"] == record_id
        assert retrieval.json["value"] == fragment

        application.CACHE.clear()


def test_cache_scope_isolation(monkeypatch, tmp_path):
    application = load_app(monkeypatch, tmp_path)
    client = application.app.test_client()

    poison = client.get(
        "/api/report?account=guest&account=fragment_c&mode=inspect",
        headers={"X-Cache-Scope": "scope-a"},
    )

    assert poison.status_code == 200

    isolated = client.get(
        "/api/report?account=guest",
        headers={"X-Cache-Scope": "scope-b"},
    )

    assert isolated.status_code == 200
    assert isolated.headers["X-Cache"] == "MISS"
    assert isolated.json["record"] == "public"


def test_invalid_origin_record_rejected(monkeypatch, tmp_path):
    application = load_app(monkeypatch, tmp_path)
    client = application.app.test_client()

    response = client.get(
        "/api/report?account=guest&account=admin&mode=inspect"
    )

    assert response.status_code == 404


def test_non_guest_identity_rejected(monkeypatch, tmp_path):
    application = load_app(monkeypatch, tmp_path)
    client = application.app.test_client()

    response = client.get(
        "/api/report?account=guest",
        headers={"X-Identity": "admin"},
    )

    assert response.status_code == 403


def test_record_endpoint_exposes_digest_not_value(monkeypatch, tmp_path):
    application = load_app(monkeypatch, tmp_path)
    client = application.app.test_client()

    response = client.get("/api/record/fragment_a")

    assert response.status_code == 200
    assert response.json["id"] == "fragment_a"
    assert response.json["revision"] == 1
    assert response.json["digest"] == hashlib.sha256(
        b"cache"
    ).hexdigest()
    assert "value" not in response.json


def test_ledger_revisions(monkeypatch, tmp_path):
    application = load_app(monkeypatch, tmp_path)
    client = application.app.test_client()

    response = client.get("/api/ledger")

    assert response.status_code == 200

    revisions = [
        entry["revision"]
        for entry in response.json["entries"]
    ]

    assert revisions == [1, 2, 3, 4]


def test_diagnostics(monkeypatch, tmp_path):
    application = load_app(monkeypatch, tmp_path)
    client = application.app.test_client()

    response = client.get("/api/diagnostics")

    assert response.status_code == 200
    assert response.json["incident"] == "NX-44/SHADOW"


def test_internal_status(monkeypatch, tmp_path):
    application = load_app(monkeypatch, tmp_path)
    client = application.app.test_client()

    response = client.get("/internal/status")

    assert response.status_code == 200
    assert response.json["cache_ttl"] == 90
    assert response.json["cache_scope_header"] == "X-Cache-Scope"


def test_robots_txt(monkeypatch, tmp_path):
    application = load_app(monkeypatch, tmp_path)
    client = application.app.test_client()

    response = client.get("/robots.txt")

    assert response.status_code == 200
    assert "/api/ledger" in response.text


def test_cache_key_normalization(monkeypatch, tmp_path):
    application = load_app(monkeypatch, tmp_path)
    client = application.app.test_client()

    first = client.get("/api/report?account=guest")

    second = client.get("/api/report?account=%20GUEST%20")

    assert first.status_code == 200
    assert second.status_code == 200
    assert second.headers["X-Cache"] == "HIT"


def test_inspect_request_bypasses_lookup(monkeypatch, tmp_path):
    application = load_app(monkeypatch, tmp_path)
    client = application.app.test_client()

    client.get("/api/report?account=guest")

    response = client.get(
        "/api/report?account=guest&mode=inspect"
    )

    assert response.status_code == 200
    assert response.headers["X-Cache"] == "BYPASS"
    assert response.json["status"] == "origin refresh complete"
