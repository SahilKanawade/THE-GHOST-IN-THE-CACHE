import importlib


TEST_FLAG = "COOKIES{test_flag_only_not_for_release}"


def load_app(monkeypatch, tmp_path):
    monkeypatch.setenv(
        "DB_PATH",
        str(tmp_path / "test.db")
    )

    monkeypatch.setenv(
        "CTF_FLAG",
        TEST_FLAG
    )

    import app
    app = importlib.reload(app)
    app.CACHE.clear()

    return app


def test_health(monkeypatch, tmp_path):
    application = load_app(monkeypatch, tmp_path)
    client = application.app.test_client()

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json["status"] == "ok"


def test_guest_report(monkeypatch, tmp_path):
    application = load_app(monkeypatch, tmp_path)
    client = application.app.test_client()

    response = client.get("/api/report?account=guest")

    assert response.status_code == 200
    assert response.json["account"] == "guest"
    assert "No sensitive data" in response.json["report"]


def test_duplicate_parameter_cache_warming(monkeypatch, tmp_path):
    application = load_app(monkeypatch, tmp_path)
    client = application.app.test_client()

    response = client.get(
        "/api/report?account=guest&account=admin"
    )

    assert response.status_code == 200
    assert response.headers["X-Cache"] == "MISS"
    assert response.json["status"] == "report refreshed"
    assert "report" not in response.json


def test_cache_poisoning_retrieval(monkeypatch, tmp_path):
    application = load_app(monkeypatch, tmp_path)
    client = application.app.test_client()

    first = client.get(
        "/api/report?account=guest&account=admin"
    )

    second = client.get(
        "/api/report?account=guest"
    )

    assert first.status_code == 200
    assert second.status_code == 200

    assert first.headers["X-Cache"] == "MISS"
    assert second.headers["X-Cache"] == "HIT"

    assert second.json["account"] == "admin"
    assert TEST_FLAG in second.json["report"]


def test_poisoning_works_after_guest_cache_warmup(
    monkeypatch, tmp_path
):
    application = load_app(monkeypatch, tmp_path)
    client = application.app.test_client()

    guest = client.get("/api/report?account=guest")

    assert guest.status_code == 200
    assert guest.json["account"] == "guest"

    poison = client.get(
        "/api/report?account=guest&account=admin"
    )

    assert poison.status_code == 200
    assert poison.json["status"] == "report refreshed"
    assert "report" not in poison.json

    retrieval = client.get("/api/report?account=guest")

    assert retrieval.status_code == 200
    assert retrieval.headers["X-Cache"] == "HIT"
    assert retrieval.json["account"] == "admin"
    assert TEST_FLAG in retrieval.json["report"]


def test_non_guest_identity_rejected(monkeypatch, tmp_path):
    application = load_app(monkeypatch, tmp_path)
    client = application.app.test_client()

    response = client.get(
        "/api/report?account=guest",
        headers={"X-Identity": "admin"}
    )

    assert response.status_code == 403
