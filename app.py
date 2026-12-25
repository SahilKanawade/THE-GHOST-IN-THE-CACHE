import os
import sqlite3
import time
from collections import OrderedDict

from flask import Flask, jsonify, make_response, request, render_template_string

app = Flask(__name__)

DB_PATH = os.environ.get("DB_PATH", "data/ghost_cache.db")
FLAG = os.environ["CTF_FLAG"]

CACHE = OrderedDict()
CACHE_TTL = 45
CACHE_LIMIT = 128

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
            background: #10151d;
            color: #dce6f2;
            font-family: Consolas, monospace;
            margin: 0;
            padding: 50px 20px;
        }
        main {
            max-width: 850px;
            margin: auto;
            border: 1px solid #344254;
            border-radius: 12px;
            padding: 35px;
            background: #171f2b;
        }
        h1 { color: #8ee6c4; letter-spacing: 4px; }
        code {
            color: #a9e9d0;
            background: #0b1017;
            padding: 5px;
        }
        .muted { color: #91a0b2; }
    </style>
</head>
<body>
<main>
    <p class="muted">NEXUS CACHE / INTERNAL SERVICE STATUS</p>
    <h1>GHOST CACHE NODE</h1>
    <p>Cache node operational.</p>
    <p>Identity: <code>{{ identity }}</code></p>
    <p>Public endpoint:</p>
    <code>/api/report?account=guest</code>
    <p class="muted">
        Internal note: request normalization is handled
        by multiple middleware layers.
    </p>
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
        CREATE TABLE IF NOT EXISTS reports (
            account TEXT PRIMARY KEY,
            report TEXT NOT NULL
        )
    """)

    conn.execute(
        "INSERT OR REPLACE INTO reports VALUES (?, ?)",
        ("guest", "Guest report: cache node healthy. No sensitive data.")
    )

    conn.execute(
        "INSERT OR REPLACE INTO reports VALUES (?, ?)",
        ("admin", "Restricted administrator report: " + FLAG)
    )

    conn.commit()
    conn.close()


def identity():
    return request.headers.get("X-Identity", "guest")


def cache_key():
    accounts = request.args.getlist("account")
    selected = accounts[0] if accounts else "guest"

    # INTENTIONAL CTF VULNERABILITY:
    # Cache uses the first duplicate parameter.
    return f"report:{identity()}:{selected}"


def cache_get(key):
    item = CACHE.get(key)

    if item is None:
        return None

    expires, payload = item

    if time.time() >= expires:
        CACHE.pop(key, None)
        return None

    CACHE.move_to_end(key)
    return payload


def cache_put(key, payload):
    CACHE[key] = (time.time() + CACHE_TTL, payload)
    CACHE.move_to_end(key)

    while len(CACHE) > CACHE_LIMIT:
        CACHE.popitem(last=False)


@app.get("/")
def index():
    return render_template_string(PAGE, identity=identity())


@app.get("/health")
def health():
    return jsonify(
        status="ok",
        service="nexus-cache"
    )


@app.get("/api/report")
def report():

    if identity() != "guest":
        return jsonify(error="unknown identity"), 403

    accounts = request.args.getlist("account")
    duplicate_request = len(accounts) > 1

    key = cache_key()

    # Duplicate-parameter requests deliberately reach the origin.
    # This ensures the poisoning behavior is reproducible even
    # when a normal guest response was cached earlier.
    if not duplicate_request:
        cached = cache_get(key)

        if cached is not None:
            response = make_response(jsonify(cached))
            response.headers["X-Cache"] = "HIT"
            response.headers["Cache-Control"] = "public, max-age=30"
            return response

    # INTENTIONAL CTF VULNERABILITY:
    # Origin uses the last duplicate parameter.
    selected = accounts[-1] if accounts else "guest"

    # Authorization checks the first parameter.
    authorized_account = accounts[0] if accounts else "guest"

    if authorized_account != identity():
        return jsonify(error="forbidden"), 403

    conn = db()

    row = conn.execute(
        "SELECT report FROM reports WHERE account = ?",
        (selected,)
    ).fetchone()

    conn.close()

    if row is None:
        return jsonify(error="report not found"), 404

    payload = {
        "account": selected,
        "report": row["report"]
    }

    # The cache key uses the first parameter while the stored
    # payload comes from the last parameter.
    cache_put(key, payload)

    if duplicate_request:
        response = make_response(jsonify({
            "status": "report refreshed",
            "message": "The report has been added to the cache."
        }))
    else:
        response = make_response(jsonify(payload))

    response.headers["X-Cache"] = "MISS"
    response.headers["Cache-Control"] = "public, max-age=30"

    return response


@app.post("/api/cache/clear")
def clear_cache():

    if request.remote_addr not in ("127.0.0.1", "::1"):
        return jsonify(error="local only"), 403

    CACHE.clear()

    return jsonify(status="cleared")


init_db()


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=int(os.environ.get("PORT", "5000")),
        debug=False
    )
