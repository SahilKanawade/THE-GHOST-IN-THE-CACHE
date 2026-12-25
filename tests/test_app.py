import hashlib

import pytest

import app as challenge


@pytest.fixture()
def client(tmp_path, monkeypatch):
    database = tmp_path / "ghost_test.db"

    monkeypatch.setattr(challenge, "DB_PATH", str(database))

    with challenge.CACHE_LOCK:
        challenge.CACHE.clear()

    challenge.init_db()

    with challenge.app.test_client() as test_client:
        yield test_client

    with challenge.CACHE_LOCK:
        challenge.CACHE.clear()


def warm_record(client, record_id, scope):
    return client.get(
        "/api/report",
        query_string=[
            ("account", "guest"),
            ("account", record_id),
        ],
        headers={
            "X-Identity": "guest",
            "X-Cache-Scope": scope,
        },
    )


def retrieve_record(client, scope):
    return client.get(
        "/api/report",
        query_string={"account": "guest"},
        headers={
            "X-Identity": "guest",
            "X-Cache-Scope": scope,
        },
    )


def test_health_endpoint(client):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.get_json()["status"] == "healthy"


def test_homepage_identifies_nexus_node(client):
    response = client.get("/")

    assert response.status_code == 200
    assert b"NEXUS CACHE" in response.data
    assert b"NX-44" in response.data


def test_diagnostics_describes_parser_disagreement(client):
    response = client.get(
        "/api/diagnostics?account=guest&account=archive"
    )

    assert response.status_code == 200

    data = response.get_json()

    assert data["gateway"]["received_values"] == 2
    assert data["gateway"]["cache_interpretation"] == "first value"
    assert data["gateway"]["origin_interpretation"] == "last value"


def test_single_guest_request_returns_public_record(client):
    response = retrieve_record(client, "public")

    assert response.status_code == 200

    data = response.get_json()

    assert data["status"] == "MISS"
    assert data["record"] == "public"
    assert "value" not in data


def test_cache_miss_does_not_disclose_record_value(client):
    response = warm_record(client, "fragment_a", "blue")

    assert response.status_code == 200

    data = response.get_json()

    assert data["status"] == "MISS"
    assert data["record"] == "fragment_a"
    assert "value" not in data
    assert "cache" not in data


def test_follow_up_guest_request_recovers_cached_fragment(client):
    warm_response = warm_record(client, "fragment_a", "blue")
    hit_response = retrieve_record(client, "blue")

    assert warm_response.status_code == 200
    assert hit_response.status_code == 200

    data = hit_response.get_json()

    assert data["status"] == "HIT"
    assert data["source"] == "cache"
    assert data["record"] == "fragment_a"
    assert data["value"] == "cache"
    assert data["revision"] == 1


def test_archive_contains_recovery_scope_map(client):
    warm_response = warm_record(client, "archive", "archive")
    hit_response = retrieve_record(client, "archive")

    assert warm_response.status_code == 200
    assert hit_response.status_code == 200

    value = hit_response.get_json()["value"]

    assert "fragment_a = blue" in value
    assert "fragment_b = amber" in value
    assert "fragment_c = green" in value
    assert "fragment_d = violet" in value


@pytest.mark.parametrize(
    ("record_id", "scope", "expected_value", "revision"),
    [
        ("fragment_a", "blue", "cache", 1),
        ("fragment_b", "amber", "shadows", 2),
        ("fragment_c", "green", "reveal", 3),
        ("fragment_d", "violet", "the_truth", 4),
    ],
)
def test_each_fragment_requires_its_assigned_scope(
    client,
    record_id,
    scope,
    expected_value,
    revision,
):
    warm_response = warm_record(client, record_id, scope)

    assert warm_response.status_code == 200
    assert warm_response.get_json()["status"] == "MISS"

    hit_response = retrieve_record(client, scope)

    assert hit_response.status_code == 200

    data = hit_response.get_json()

    assert data["status"] == "HIT"
    assert data["record"] == record_id
    assert data["value"] == expected_value
    assert data["revision"] == revision


def test_wrong_scope_is_rejected(client):
    response = warm_record(client, "fragment_a", "amber")

    assert response.status_code == 403
    assert response.get_json()["error"] == "scope mismatch"


def test_wrong_scope_does_not_poison_correct_partition(client):
    rejected = warm_record(client, "fragment_a", "amber")

    assert rejected.status_code == 403

    correct_warm = warm_record(client, "fragment_a", "blue")
    correct_hit = retrieve_record(client, "blue")

    assert correct_warm.status_code == 200
    assert correct_hit.status_code == 200
    assert correct_hit.get_json()["value"] == "cache"


def test_cache_partitions_are_independent(client):
    warm_record(client, "fragment_a", "blue")

    wrong_partition = retrieve_record(client, "violet")

    assert wrong_partition.status_code == 403
    assert wrong_partition.get_json()["error"] == "scope mismatch"

    correct_partition = retrieve_record(client, "blue")

    assert correct_partition.status_code == 200
    assert correct_partition.get_json()["value"] == "cache"


def test_cache_key_uses_first_duplicate_account_value(client):
    response = client.get(
        "/api/report",
        query_string=[
            ("account", "guest"),
            ("account", "fragment_b"),
        ],
        headers={
            "X-Identity": "guest",
            "X-Cache-Scope": "amber",
        },
    )

    assert response.status_code == 200
    assert response.get_json()["record"] == "fragment_b"

    hit = retrieve_record(client, "amber")

    assert hit.status_code == 200
    assert hit.get_json()["value"] == "shadows"


def test_origin_uses_last_duplicate_account_value(client):
    response = warm_record(client, "fragment_c", "green")

    assert response.status_code == 200
    assert response.get_json()["record"] == "fragment_c"

    hit = retrieve_record(client, "green")

    assert hit.status_code == 200
    assert hit.get_json()["value"] == "reveal"


def test_cache_account_normalization(client):
    response = client.get(
        "/api/report",
        query_string=[
            ("account", "%2567uest"),
            ("account", "fragment_a"),
        ],
        headers={
            "X-Identity": "guest",
            "X-Cache-Scope": "blue",
        },
    )

    assert response.status_code == 200

    hit = retrieve_record(client, "blue")

    assert hit.status_code == 200
    assert hit.get_json()["value"] == "cache"


def test_cache_scope_normalization(client):
    warm_record(client, "fragment_a", "blue")

    response = client.get(
        "/api/report",
        query_string={"account": "guest"},
        headers={
            "X-Identity": "guest",
            "X-Cache-Scope": " BLUE ",
        },
    )

    assert response.status_code == 200
    assert response.get_json()["status"] == "HIT"
    assert response.get_json()["value"] == "cache"


def test_non_guest_identity_is_rejected(client):
    response = client.get(
        "/api/report?account=guest&account=fragment_a",
        headers={
            "X-Identity": "admin",
            "X-Cache-Scope": "blue",
        },
    )

    assert response.status_code == 403
    assert response.get_json()["error"] == "identity not permitted"


def test_record_endpoint_returns_integrity_metadata_only(client):
    response = client.get("/api/record/fragment_a")

    assert response.status_code == 200

    data = response.get_json()

    expected_digest = hashlib.sha256(
        b"cache"
    ).hexdigest()

    assert data["id"] == "fragment_a"
    assert data["revision"] == 1
    assert data["digest"] == expected_digest
    assert "value" not in data


def test_record_endpoint_rejects_unknown_records(client):
    response = client.get("/api/record/unknown")

    assert response.status_code == 404


def test_ledger_contains_revision_order(client):
    response = client.get("/api/ledger")

    assert response.status_code == 200

    data = response.get_json()

    assert data["ordering"] == "ascending revision"

    records = data["records"]
    revisions = [entry["revision"] for entry in records]

    assert revisions == sorted(revisions)

    fragment_revisions = {
        entry["record_id"]: entry["revision"]
        for entry in records
        if entry["record_id"].startswith("fragment_")
    }

    assert fragment_revisions == {
        "fragment_a": 1,
        "fragment_b": 2,
        "fragment_c": 3,
        "fragment_d": 4,
    }


def test_ledger_does_not_disclose_record_values(client):
    response = client.get("/api/ledger")

    assert response.status_code == 200

    serialized = response.get_data(as_text=True)

    for secret in ("cache", "shadows", "reveal", "the_truth"):
        assert secret not in serialized


def test_internal_status_lists_known_scopes(client):
    response = client.get("/internal/status")

    assert response.status_code == 200

    data = response.get_json()

    assert data["scope_header"] == "X-Cache-Scope"
    assert set(data["known_scopes"]) == {
        "public",
        "archive",
        "blue",
        "amber",
        "green",
        "violet",
    }


def test_no_public_flag_endpoint_exists(client):
    response = client.get("/api/flag")

    assert response.status_code == 404


def test_robots_txt_is_available(client):
    response = client.get("/robots.txt")

    assert response.status_code == 200
    assert "Disallow: /internal/" in response.get_data(as_text=True)