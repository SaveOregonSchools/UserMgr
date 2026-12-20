"""Server-to-server authorization checks. Never authenticate a browser here."""

import json
import re
import secrets

from flask import abort, current_app, g, request

from . import IDLE
from .store import Problem, digest, new_file, now


def valid_app_id(value):
    return bool(re.fullmatch("[a-z][a-z0-9-]{1,47}", value)) and value not in {
        "usermgr",
        "internal",
    }


def issue_key(app_id, path):
    """Keep the random service credential out of stdout and the manager config."""
    if not valid_app_id(app_id):
        raise Problem("Choose a valid application ID.")
    key = secrets.token_urlsafe(32)
    new_file(path, key.encode("ascii"))
    return json.dumps({app_id: digest(key)})


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate field.")
    return obj


def parse_hashes(raw):
    if raw is None:
        return {}
    try:
        hashes = json.loads(raw, object_pairs_hook=_unique)
        if (
            isinstance(hashes, dict)
            and all(
                valid_app_id(app_id)
                and isinstance(value, str)
                and re.fullmatch("[a-f0-9]{64}", value)
                for app_id, value in hashes.items()
            )
            and len(set(hashes.values())) == len(hashes)
        ):
            return hashes
    except ValueError, RecursionError:
        pass
    raise Problem("Set USERMGR_RECHECK_HASHES to app IDs with unique SHA-256 hex digests.")


def session_handle(app_id):
    """Called inside the proxy check's write transaction after verifying the grant."""
    binding = (g.session_id, app_id)
    row = g.db.execute(
        "SELECT handle FROM app_sessions WHERE session_digest=? AND app_id=?", binding
    ).fetchone()
    if row:
        return row["handle"]
    handle = secrets.token_urlsafe(32)
    g.db.execute(
        "INSERT INTO app_sessions(session_digest,app_id,user_id,handle) VALUES(?,?,?,?)",
        (*binding, g.user["id"], handle),
    )
    return handle


def authenticate_service():
    """Reject unauthenticated or ambiguous inputs before opening the account store."""
    if "Cookie" in request.headers or "Origin" in request.headers or request.query_string:
        abort(403)
    match = re.fullmatch(r"Bearer ([A-Za-z0-9_-]{43})", request.headers.get("Authorization", ""))
    if not match:
        abort(401)
    if request.mimetype != "application/json":
        abort(415)
    try:
        body = json.loads(request.get_data(), object_pairs_hook=_unique)
    except ValueError, RecursionError:
        abort(400)
    if (
        not isinstance(body, dict)
        or set(body) != {"user_id", "role", "app_id", "session_id"}
        or not all(isinstance(value, str) and value.isascii() for value in body.values())
        or not re.fullmatch(r"[A-Za-z0-9_-]{43}", body["session_id"])
        or body["role"] not in ("User", "Admin")
    ):
        abort(400)
    expected = current_app.config["RECHECK_HASHES"].get(body["app_id"])
    if not expected or not secrets.compare_digest(digest(match[1]), expected):
        abort(403)
    g.recheck = body


def active_path():
    """A single read snapshot. Background checks must never renew the idle timer."""
    at = now()
    row = g.db.execute(
        """
        SELECT a.path FROM app_sessions b
        JOIN sessions s ON s.digest=b.session_digest AND s.user_id=b.user_id
        JOIN account_policy u ON u.id=b.user_id
        JOIN apps a ON a.id=b.app_id
        JOIN grants r ON r.app_id=b.app_id AND r.user_id=b.user_id
        WHERE b.handle=:session_id AND b.app_id=:app_id AND b.user_id=:user_id
          AND r.role=:role AND u.enabled AND a.status='active'
          AND u.enrolled AND (u.has_otp OR NOT u.requires_otp)
          AND s.setup_secret IS NULL AND s.expires>:at AND s.seen>:idle
        """,
        {**g.recheck, "at": at, "idle": at - IDLE},
    ).fetchone()
    return row["path"] if row else None
