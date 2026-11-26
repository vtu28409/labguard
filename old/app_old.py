from collections import defaultdict, deque
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
import math
import sqlite3
import time
import traceback

from flask import Flask, jsonify, render_template, request
from waitress import serve
from werkzeug.exceptions import HTTPException


BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = BASE_DIR / "labguard.db"

app = Flask(__name__)

MAX_REQUESTS = 2
WINDOW_SECONDS = 10
BLOCK_SECONDS = 30
PORT = 8001

attempts = defaultdict(deque)
state_lock = Lock()


def connect():
    return sqlite3.connect(DATABASE_PATH, timeout=10)


def initialize_database():
    with closing(connect()) as connection:
        with connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    time TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    client TEXT NOT NULL,
                    message TEXT NOT NULL
                )
            """)

            connection.execute("""
                CREATE TABLE IF NOT EXISTS restrictions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    client TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    expires_at_unix REAL NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1
                )
            """)


def add_event(kind, client, message):
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")

    with closing(connect()) as connection:
        with connection:
            connection.execute(
                """
                INSERT INTO events (time, kind, client, message)
                VALUES (?, ?, ?, ?)
                """,
                (timestamp, kind, client, message),
            )


def read_events(limit=100):
    with closing(connect()) as connection:
        connection.row_factory = sqlite3.Row

        rows = connection.execute(
            """
            SELECT id, time, kind, client, message
            FROM events
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

        return [dict(row) for row in rows]


def count_events():
    with closing(connect()) as connection:
        row = connection.execute("SELECT COUNT(*) FROM events").fetchone()
        return row[0]


def get_active_persistent_restriction(client):
    now_unix = time.time()

    with closing(connect()) as connection:
        connection.row_factory = sqlite3.Row

        row = connection.execute(
            """
            SELECT id, client, reason, started_at, expires_at_unix
            FROM restrictions
            WHERE client = ?
              AND active = 1
              AND expires_at_unix > ?
            ORDER BY id DESC
            LIMIT 1
            """,
            (client, now_unix),
        ).fetchone()

    if row is None:
        return None

    return {
        "id": row["id"],
        "client": row["client"],
        "reason": row["reason"],
        "started_at": row["started_at"],
        "expires_at_unix": row["expires_at_unix"],
        "remaining_seconds": max(
            1,
            math.ceil(row["expires_at_unix"] - now_unix),
        ),
    }


def apply_persistent_restriction(client, reason):
    now = datetime.now(timezone.utc)
    now_unix = time.time()
    expires_at_unix = now_unix + BLOCK_SECONDS
    started_at = now.isoformat(timespec="seconds")

    with closing(connect()) as connection:
        with connection:
            connection.execute(
                """
                INSERT INTO restrictions
                (client, reason, started_at, expires_at_unix, active)
                VALUES (?, ?, ?, ?, 1)
                """,
                (client, reason, started_at, expires_at_unix),
            )

    add_event(
        "containment",
        client,
        "Applying a persistent test-endpoint restriction for "
        + str(BLOCK_SECONDS)
        + " seconds. This restriction survives a server restart.",
    )


def expire_persistent_restrictions():
    now_unix = time.time()
    expired_clients = []

    with closing(connect()) as connection:
        connection.row_factory = sqlite3.Row

        expired_rows = connection.execute(
            """
            SELECT id, client
            FROM restrictions
            WHERE active = 1
              AND expires_at_unix <= ?
            """,
            (now_unix,),
        ).fetchall()

        with connection:
            for row in expired_rows:
                connection.execute(
                    """
                    UPDATE restrictions
                    SET active = 0
                    WHERE id = ?
                    """,
                    (row["id"],),
                )
                expired_clients.append(row["client"])

    # The connection is closed and the write lock released here,
    # so logging events on a new connection is safe now.
    for client in expired_clients:
        add_event(
            "recovery",
            client,
            "Persistent restriction expired. Requests are allowed again.",
        )


def read_active_restrictions():
    now_unix = time.time()

    with closing(connect()) as connection:
        connection.row_factory = sqlite3.Row

        rows = connection.execute(
            """
            SELECT id, client, reason, started_at, expires_at_unix
            FROM restrictions
            WHERE active = 1
              AND expires_at_unix > ?
            ORDER BY id DESC
            """,
            (now_unix,),
        ).fetchall()

    restrictions = []

    for row in rows:
        restrictions.append(
            {
                "id": row["id"],
                "client": row["client"],
                "reason": row["reason"],
                "started_at": row["started_at"],
                "remaining_seconds": max(
                    1,
                    math.ceil(row["expires_at_unix"] - now_unix),
                ),
            }
        )

    return restrictions


@app.after_request
def disable_caching(response):
    response.headers["Cache-Control"] = "no-store"
    return response


@app.errorhandler(Exception)
def handle_unexpected_error(error):
    if isinstance(error, HTTPException):
        return error

    traceback.print_exc()

    return jsonify(
        {
            "error": type(error).__name__,
            "detail": str(error),
        }
    ), 500


@app.get("/")
def dashboard():
    return render_template("index.html")


@app.get("/api/status")
def status():
    expire_persistent_restrictions()

    return jsonify(
        {
            "version": "LabGuard-SQLite-v3",
            "mode": "Local application-level test",
            "scope": "/demo-service only",
            "allowed_requests": MAX_REQUESTS,
            "trigger_request": MAX_REQUESTS + 1,
            "window_seconds": WINDOW_SECONDS,
            "block_seconds": BLOCK_SECONDS,
            "storage": "SQLite",
            "history_persistent": True,
            "restrictions_persistent": True,
            "total_saved_events": count_events(),
            "active_restrictions": read_active_restrictions(),
            "events": read_events(),
        }
    )


@app.get("/demo-service")
def demo_service():
    client = request.remote_addr or "unknown"

    expire_persistent_restrictions()

    active_restriction = get_active_persistent_restriction(client)

    if active_restriction:
        remaining = active_restriction["remaining_seconds"]

        response = jsonify(
            {
                "status": "restricted",
                "message": "Persistent restriction is still active.",
                "retry_after_seconds": remaining,
                "restriction_id": active_restriction["id"],
            }
        )

        response.status_code = 429
        response.headers["Retry-After"] = str(remaining)
        return response

    now = time.monotonic()

    with state_lock:
        history = attempts[client]

        while history and now - history[0] >= WINDOW_SECONDS:
            history.popleft()

        history.append(now)
        request_count = len(history)

        if request_count > MAX_REQUESTS:
            reason = (
                "Threshold exceeded: request "
                + str(request_count)
                + " within "
                + str(WINDOW_SECONDS)
                + " seconds."
            )

            add_event("alert", client, reason)
            apply_persistent_restriction(client, reason)

            response = jsonify(
                {
                    "status": "restricted",
                    "message": "Threshold exceeded; restriction applied.",
                    "requests_in_window": request_count,
                    "retry_after_seconds": BLOCK_SECONDS,
                }
            )

            response.status_code = 429
            response.headers["Retry-After"] = str(BLOCK_SECONDS)
            return response

        add_event(
            "request",
            client,
            "Request allowed: "
            + str(request_count)
            + " of "
            + str(MAX_REQUESTS)
            + " permitted in the current window.",
        )

        return jsonify(
            {
                "status": "allowed",
                "message": "Test service is responding.",
                "requests_in_window": request_count,
                "allowed_requests": MAX_REQUESTS,
                "window_seconds": WINDOW_SECONDS,
            }
        )


@app.get("/api/admin/restrictions")
def admin_restrictions():
    expire_persistent_restrictions()

    now_unix = time.time()

    with closing(connect()) as connection:
        connection.row_factory = sqlite3.Row

        rows = connection.execute(
            """
            SELECT id, client, reason, started_at, expires_at_unix, active
            FROM restrictions
            ORDER BY id DESC
            LIMIT 100
            """
        ).fetchall()

    restrictions = []

    for row in rows:
        restrictions.append(
            {
                "id": row["id"],
                "client": row["client"],
                "reason": row["reason"],
                "started_at": row["started_at"],
                "expires_at_unix": row["expires_at_unix"],
                "remaining_seconds": max(
                    0,
                    math.ceil(row["expires_at_unix"] - now_unix),
                ),
                "active": bool(row["active"]),
            }
        )

    return jsonify({"restrictions": restrictions})


@app.post("/api/admin/restrictions/<int:restriction_id>/release")
def release_restriction(restriction_id):
    with closing(connect()) as connection:
        connection.row_factory = sqlite3.Row

        row = connection.execute(
            """
            SELECT id, client
            FROM restrictions
            WHERE id = ?
              AND active = 1
            """,
            (restriction_id,),
        ).fetchone()

        if row is None:
            return jsonify(
                {
                    "status": "not_found",
                    "message": "Active restriction not found.",
                }
            ), 404

        with connection:
            connection.execute(
                """
                UPDATE restrictions
                SET active = 0
                WHERE id = ?
                """,
                (restriction_id,),
            )

    add_event(
        "recovery",
        row["client"],
        "Restriction #" + str(restriction_id) + " manually released.",
    )

    return jsonify(
        {
            "status": "released",
            "restriction_id": restriction_id,
        }
    )


initialize_database()

# Logged on every start, whether launched with `python app.py`
# or with `python -m waitress ... app:app`.
add_event(
    "system",
    "server",
    "Application starting. Saved history and active persistent restrictions retained.",
)


if __name__ == "__main__":
    print()
    print("LabGuard SQLite persistent-restriction version is starting.", flush=True)
    print("Open: http://127.0.0.1:" + str(PORT), flush=True)
    print("Database: " + str(DATABASE_PATH), flush=True)
    print("History and active restrictions survive restarts.", flush=True)
    print("Press Ctrl+C to stop.", flush=True)

    serve(app, host="127.0.0.1", port=PORT)