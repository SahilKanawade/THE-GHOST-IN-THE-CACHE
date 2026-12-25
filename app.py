
import hashlib
import os
import sqlite3
import threading
import time
from collections import OrderedDict
from urllib.parse import unquote

from flask import (
    Flask,
    jsonify,
    make_response,
    render_template_string,
    request,
)

app = Flask(__name__)

DB_PATH = os.environ.get("DB_PATH", "data/ghost_cache.db")

CACHE = OrderedDict()
CACHE_LOCK = threading.RLock()
CACHE_TTL = 90
CACHE_LIMIT = 256

EVIDENCE = {
    "fragment_a": "cache",
    "fragment_b": "shadows",
    "fragment_c": "reveal",
    "fragment_d": "the_truth",
}

ALLOWED_RECORDS = (
    "public",
    "archive",
    "fragment_a",
    "fragment_b",
    "fragment_c",
    "fragment_d",
)

PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NEXUS CACHE | Ghost Node</title>
<style>
* { box-sizing: border-box; }
body {
    background: #0b111a;
    color: #dce6f2;
    font-family: Consolas, monospace;
    margin: 0;
    padding: 45px 20px;
}
main {
    max-width: 900px;
    margin: auto;
    border: 1px solid #344254;
    border-radius: 12px;
    padding: 35px;
    background: #141e2b;
}
h1 { color: #8ee6c4; letter-spacing: 4px; }
code {
    color: #a9e9d0;
    background: #080e15;
    padding: 5px;
}
.muted { color: #91a0b2; }
hr { border-color: #344254; margin: 25px 0; }
</style>
</head>
<body>
<main>
<p class="muted">NEXUS CACHE / INTERNAL SERVICE STATUS</p>
<h1>GHOST CACHE NODE</h1>
<p>Cache node operational.</p>
<p>Identity: <code>{{ identity }}</code></p>
<hr>
<p>Public reporting interface:</p>
<code>/api/report?account=guest</code>
<p class="muted">
Some records may not reflect the current origin state.
</p>
<p class="muted">Incident reference: NX-44/SHADOW</p>
</main>
</body>
</html>
"""


def db():
    directory = os.path.dirname(DB_PATH)

    if directory:
        os.makedirs(directory, exist_ok=True)

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS records (
            record_id TEXT PRIMARY KEY,
            record_value TEXT NOT NULL,
            version INTEGER NOT NULL
        )
    """)

    defaults = [
        ("public", "NEXUS public record. Node status normal.", 1),
        ("archive", "Archive record NX-44. Revision 3.", 3),
        ("fragment_a", EVIDENCE["fragment_a"], 1),
        ("fragment_b", EVIDENCE["fragment_b"], 2),
        ("fragment_c", EVIDENCE["fragment_c"], 3),
        ("fragment_d", EVIDENCE["fragment_d"], 4),
    ]

    for item in defaults:
        conn.execute(
            "INSERT OR REPLACE INTO records VALUES (?, ?, ?)",
            item,
        )

    conn.commit()
    conn.close()


def identity():
    return request.headers.get("X-Identity", "guest")


def raw_parameters():
    return request.query_string.decode("latin-1")


def gateway_values(name):
    return request.args.getlist(name)


def origin_value(name, default=""):
    values = gateway_values(name)
    return values[-1] if values else default


def normalize_cache_component(value):
    return unquote(unquote(value)).strip().lower()


def cache_key():
    values = gateway_values("account")
    account = values[0] if values else "guest"

    scope = request.headers.get("X-Cache-Scope", "public")

    return (
        "report:"
        + scope
        + ":"
        + normalize_cache_component(account)
    )


def cache_get(key):
    now = time.time()

    with CACHE_LOCK:
        item = CACHE.get(key)

        if item is None:
            return None

        if now >= item["expires"]:
            CACHE.pop(key, None)
            return None

        CACHE.move_to_end(key)
        return dict(item["payload"])


def cache_put(key, payload):
    with CACHE_LOCK:
        CACHE[key] = {
            "expires": time.time() + CACHE_TTL,
            "payload": dict(payload),
        }

        CACHE.move_to_end(key)

        while len(CACHE) > CACHE_LIMIT:
            CACHE.popitem(last=False)


def fetch_record(record_id):
    conn = db()

    row = conn.execute(
        """
        SELECT record_id, record_value, version
        FROM records
        WHERE record_id = ?
        """,
        (record_id,),
    ).fetchone()

    conn.close()

    if row is None:
        return None

    return {
        "id": row["record_id"],
        "value": row["record_value"],
        "version": row["version"],
    }


def json_response(payload, status=200, cache_status=None):
    response = make_response(jsonify(payload), status)

    if cache_status:
        response.headers["X-Cache"] = cache_status

    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Node"] = "nexus-edge-04"

    return response


@app.get("/")
def index():
    return render_template_string(PAGE, identity=identity())


@app.get("/health")
def health():
    return jsonify(
        status="ok",
        service="nexus-cache",
    )


@app.get("/robots.txt")
def robots():
    return (
        "User-agent: *\n"
        "Disallow: /internal/\n"
        "Disallow: /api/diagnostics\n"
        "Disallow: /api/ledger\n",
        200,
        {"Content-Type": "text/plain"},
    )


@app.get("/api/diagnostics")
def diagnostics():
    if identity() != "guest":
        return json_response({"error": "forbidden"}, 403)

    return json_response({
        "node": "nexus-edge-04",
        "cache": "regional",
        "normalizer": "legacy-v2",
        "origin": "records-primary",
        "incident": "NX-44/SHADOW",
        "note": "The edge and origin do not share a parser.",
    })


@app.get("/api/ledger")
def ledger():
    if identity() != "guest":
        return json_response({"error": "forbidden"}, 403)

    return json_response({
        "ledger": "NX-44",
        "entries": [
            {"revision": 1, "state": "published"},
            {"revision": 2, "state": "superseded"},
            {"revision": 3, "state": "recovered"},
            {"revision": 4, "state": "sealed"},
        ],
        "integrity": "partial",
        "note": "Revision numbers are not cache generations.",
    })


@app.get("/api/report")
def report():
    if identity() != "guest":
        return json_response({"error": "unknown identity"}, 403)

    key = cache_key()

    diagnostic = request.args.get("mode", "") == "inspect"

    if not diagnostic:
        cached = cache_get(key)

        if cached is not None:
            return json_response(cached, cache_status="HIT")

    selected = origin_value("account", "guest")
    selected = unquote(selected).strip().lower()

    if selected == "guest":
        selected = "public"

    if selected not in ALLOWED_RECORDS:
        return json_response(
            {"error": "record not found"},
            404,
        )

    record = fetch_record(selected)

    if record is None:
        return json_response(
            {"error": "record not found"},
            404,
        )

    payload = {
        "record": record["id"],
        "value": record["value"],
        "revision": record["version"],
        "node": "records-primary",
    }

    cache_put(key, payload)

    if diagnostic:
        request_id = hashlib.sha256(
            raw_parameters().encode()
        ).hexdigest()[:12]

        return json_response(
            {
                "status": "origin refresh complete",
                "request_id": request_id,
            },
            cache_status="BYPASS",
        )

    return json_response(payload, cache_status="MISS")


@app.get("/api/record/<record_id>")
def record(record_id):
    if identity() != "guest":
        return json_response({"error": "forbidden"}, 403)

    if record_id not in ALLOWED_RECORDS:
        return json_response({"error": "not found"}, 404)

    record_data = fetch_record(record_id)

    if record_data is None:
        return json_response({"error": "not found"}, 404)

    return json_response({
        "id": record_data["id"],
        "revision": record_data["version"],
        "digest": hashlib.sha256(
            record_data["value"].encode()
        ).hexdigest(),
        "status": "available",
    })


@app.get("/internal/status")
def internal_status():
    if identity() != "guest":
        return json_response({"error": "forbidden"}, 403)

    return json_response({
        "service": "records-primary",
        "cache_ttl": CACHE_TTL,
        "cache_limit": CACHE_LIMIT,
        "cache_scope_header": "X-Cache-Scope",
        "warning": "Do not assume cache identity equals origin identity.",
    })


@app.errorhandler(404)
def not_found(_error):
    return json_response({"error": "not found"}, 404)


init_db()


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=int(os.environ.get("PORT", "5000")),
        debug=False,
    )
