"""Exercise the proxy and the app-only recheck API against encrypted storage."""

import json
import re
import secrets
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from threading import Barrier
from types import SimpleNamespace

import pytest

from examples.flask_app import create_app as create_reports
from usermgr import COOKIE, IDLE, create_app
from usermgr.apps import reserve
from usermgr.store import Store, create_user, digest, keygen, now

ORIGIN = "https://manager.example.test"
API = "/usermgr/api/revalidate"


@pytest.fixture
def site(tmp_path, monkeypatch):
    key = tmp_path / "keys" / "master"
    keygen(key)
    store = Store(tmp_path / "data" / "test.db", key)
    operator, _ = store.initialize("operator")
    keys = {app: secrets.token_urlsafe(32) for app in ("reports", "documents")}
    manager, first, second = (secrets.token_urlsafe(32) for _ in range(3))
    at = now()
    with store.transaction() as db:
        uid, _ = create_user(db, "member")
        # Seed two concurrent logins and a separate operator session.
        db.execute("UPDATE users SET password='set',factor='set',invitation=NULL,expires=NULL")
        for cookie, user in ((manager, operator), (first, uid), (second, uid)):
            db.execute(
                "INSERT INTO sessions VALUES(?,?,?,?,?,NULL)",
                (digest(cookie), user, at, at, at + 3600),
            )
        for app in keys:
            reserve(db, app, f"/{app}/", app.title())
            for user in (operator, uid):
                db.execute("INSERT INTO grants VALUES(?,?,'User')", (user, app))
        db.execute("UPDATE apps SET status='active'")
    monkeypatch.delenv("USERMGR_APP_PORTS", raising=False)
    monkeypatch.setenv(
        "USERMGR_RECHECK_HASHES", json.dumps({app: digest(key) for app, key in keys.items()})
    )
    app = create_app(store, ORIGIN)
    app.config.update(
        TESTING=True, SERVER_NAME="manager.example.test", PREFERRED_URL_SCHEME="https"
    )
    return SimpleNamespace(
        app=app, store=store, uid=uid, keys=keys, first=first, second=second, manager=manager
    )


def check(site, app_id="reports", cookie=None, *, denied=False):
    raw = cookie or site.first
    response = site.app.test_client(use_cookies=False).get(
        "/internal/check/" + app_id,
        headers={"Cookie": f"{COOKIE}={raw}", "X-Original-URI": f"/{app_id}/items"},
    )
    headers = response.headers
    if denied:
        assert response.status_code in (401, 403)
        assert "X-UserMgr-Session" not in headers
        return
    assert response.status_code == 204
    sid = headers["X-UserMgr-Session"]
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", sid)
    assert sid not in (raw, digest(raw))
    assert headers["X-UserMgr-App"] == app_id
    return {
        "app_id": app_id,
        "user_id": headers["X-UserMgr-Id"],
        "role": headers["X-UserMgr-Role"],
        "session_id": sid,
    }


def recheck(site, identity, active, *, key=None, headers=None, **kwargs):
    auth = {"Authorization": "Bearer " + (key or site.keys["reports"])}
    response = site.app.test_client(use_cookies=False).post(
        API, json=identity, headers={**auth, **(headers or {})}, **kwargs
    )
    assert "Set-Cookie" not in response.headers
    assert "no-store" in response.headers["Cache-Control"]
    if active:
        assert response.status_code == 204 and not response.data
        assert response.headers["X-UserMgr-Result"] == "active"
    else:
        assert 400 <= response.status_code < 500
        assert "X-UserMgr-Result" not in response.headers


def submit(site, path, cookie=None, **data):
    raw = cookie or site.manager
    response = site.app.test_client(use_cookies=False).post(
        "/usermgr/" + path,
        headers={"Cookie": f"{COOKIE}={raw}", "Origin": ORIGIN},
        data={"csrf": digest("form/" + raw), **data},
    )
    assert response.status_code == 303


def test_concurrent_first_requests_get_one_identifier(site):
    ready = Barrier(3, timeout=10)

    def request():
        ready.wait()
        return check(site)

    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = [pool.submit(request) for _ in range(3)]
        identities = [future.result() for future in futures]
    assert identities == [check(site)] * 3
    recheck(site, identities[0], True)


def test_binding_is_specific_to_user_login_and_application(site):
    first = check(site)
    second = check(site, cookie=site.second)
    other = check(site, "documents")
    operator = check(site, cookie=site.manager)
    assert first["user_id"] == second["user_id"] == other["user_id"] == site.uid
    assert len({i["session_id"] for i in (first, second, other, operator)}) == 4
    assert first == check(site)
    recheck(site, first, True)
    recheck(site, other, True, key=site.keys["documents"])
    recheck(site, other, False)
    recheck(site, first, False, key=site.keys["documents"])
    for change in (
        {"user_id": operator["user_id"]},
        {"role": "Admin"},
        {"session_id": operator["session_id"]},
        {"session_id": other["session_id"]},
        {"session_id": site.first},
        {"session_id": digest(site.first)},
        {"session_id": secrets.token_urlsafe(32)},
        {"session_id": []},
        {"app_id": ["reports"]},
        {"extra": "unexpected"},
    ):
        recheck(site, {**first, **change}, False)
    for field in first:
        recheck(site, {k: v for k, v in first.items() if k != field}, False)
    submit(site, "logout", site.first)
    recheck(site, first, False)
    recheck(site, other, False, key=site.keys["documents"])
    recheck(site, second, True)
    recheck(site, operator, True)


def test_recheck_requires_its_own_key_and_never_authenticates_a_browser(site):
    identity = check(site)
    recheck(site, identity, False, base_url="http://manager.example.test")
    recheck(site, identity, False, base_url="https://different.example.test")
    for header in (
        {"Authorization": ""},
        {"Authorization": "Bearer bad"},
        {"Origin": ORIGIN},
        {"Origin": "null"},
        {"Cookie": f"{COOKIE}={site.first}"},
    ):
        recheck(site, identity, False, headers=header)
    for key in (site.first, identity["session_id"], secrets.token_urlsafe(32)):
        recheck(site, identity, False, key=key)
    for raw in (site.keys["reports"], identity["session_id"]):
        check(site, cookie=raw, denied=True)


def test_only_unambiguous_service_posts_are_accepted(site):
    identity = check(site)
    client = site.app.test_client(use_cookies=False)
    headers = {"Authorization": "Bearer " + site.keys["reports"]}
    assert client.get(API, headers=headers).status_code == 405
    assert client.post(API, headers=headers, data=identity).status_code == 415
    recheck(site, identity, False, query_string={"app_id": "reports"})
    duplicate = '{"role":"User",' + json.dumps(identity)[1:]
    for body in (duplicate, "[", "null"):
        response = client.post(API, headers=headers, data=body, content_type="application/json")
        assert response.status_code == 400
        assert "X-UserMgr-Result" not in response.headers


def test_recheck_key_rotation_is_independent_of_browser_login(site):
    identity = check(site)
    site.app.config["RECHECK_HASHES"] = {}
    recheck(site, identity, False)
    replacement = secrets.token_urlsafe(32)
    site.app.config["RECHECK_HASHES"] = {"reports": digest(replacement)}
    recheck(site, identity, False)
    recheck(site, identity, True, key=replacement)
    assert check(site) == identity


def test_missing_store_fails_closed_without_recreating_it(site):
    identity = check(site)
    site.store.path = site.store.path.with_name("unavailable.db")
    response = site.app.test_client(use_cookies=False).post(
        API, headers={"Authorization": "Bearer " + site.keys["reports"]}, json=identity
    )
    assert response.status_code == 503
    assert "X-UserMgr-Result" not in response.headers
    assert not site.store.path.exists()


def test_removed_app_listener_denies_an_existing_operation(site):
    identity = check(site)
    recheck(site, identity, True)
    site.app.config["APP_PORTS"] = {"/documents/": 9441}
    recheck(site, identity, False)
    check(site, denied=True)


@pytest.mark.parametrize("action", ["role", "grant", "app"])
def test_restoring_access_cannot_revive_a_previous_operation(site, action):
    original = check(site)
    other = check(site, "documents")
    edit = "users/" + site.uid
    both = list(site.keys)
    if action == "app":
        submit(site, "apps/reports", action="disable")
    else:
        grants = both if action == "role" else ["documents"]
        submit(site, edit, action="save", version=1, grant=grants, role_reports="Admin")
    recheck(site, original, False)
    if action == "role":
        promoted = check(site)
        assert promoted["role"] == "Admin"
        assert promoted["session_id"] != original["session_id"]
        recheck(site, promoted, True)
    else:
        check(site, denied=True)
    if action == "app":
        submit(site, "apps/reports", action="enable")
    else:
        submit(site, edit, action="save", version=2, grant=both)
    restored = check(site)
    assert restored["role"] == original["role"] == "User"
    assert restored["session_id"] != original["session_id"]
    recheck(site, original, False)
    if action == "role":
        recheck(site, promoted, False)
    recheck(site, restored, True)
    assert other == check(site, "documents")
    recheck(site, other, True, key=site.keys["documents"])


@pytest.mark.parametrize("action", ["revoke", "disable"])
def test_account_action_invalidates_all_logins(site, action):
    first = check(site)
    second = check(site, cookie=site.second)
    submit(site, "users/" + site.uid, action=action, version=1)
    recheck(site, first, False)
    recheck(site, second, False)
    check(site, denied=True)


def test_in_place_role_changes_invalidate_even_if_both_happen_between_checks(site):
    original = check(site)
    with site.store.transaction() as db:
        for role in ("Admin", "User"):
            db.execute(
                "UPDATE grants SET role=? WHERE app_id='reports' AND user_id=?", (role, site.uid)
            )
    recheck(site, original, False)
    assert check(site)["session_id"] != original["session_id"]


@pytest.mark.parametrize(
    "update",
    [
        "UPDATE sessions SET expires=0",
        "UPDATE sessions SET setup_secret='pending'",
        "UPDATE users SET enabled=0",
    ],
)
def test_rechecks_read_current_account_and_session_state(site, update):
    identity = check(site)
    with site.store.transaction() as db:
        db.execute(update)
    recheck(site, identity, False)
    check(site, denied=True)


def test_background_rechecks_do_not_refresh_idle_expiry(site):
    identity = check(site)
    seen = now() - 120
    with site.store.transaction() as db:
        db.execute("UPDATE sessions SET seen=?", (seen,))
    recheck(site, identity, True)
    with site.store.transaction() as db:
        assert db.execute("SELECT max(seen) FROM sessions").fetchone()[0] == seen
        db.execute("UPDATE sessions SET seen=?", (now() - IDLE,))
    recheck(site, identity, False)
    check(site, denied=True)


def test_revoking_a_grant_interrupts_an_open_report(site):
    # Exercise both real Flask applications with in-process HTTP dispatch
    # so the manager can change a grant between two specific batches.
    class LocalChecks:
        def is_active(self, identity):
            response = site.app.test_client(use_cookies=False).post(
                API,
                json=asdict(identity),
                headers={"Authorization": "Bearer " + site.keys["reports"]},
            )
            return response.status_code == 204 and response.headers["X-UserMgr-Result"] == "active"

    edit = "users/" + site.uid
    submit(site, edit, action="save", version=1, grant="reports", role_reports="Admin")
    actor = check(site)
    reports = create_reports(ORIGIN, LocalChecks(), secrets.token_bytes(32))
    headers = {
        "X-Forwarded-Prefix": "/reports",
        "X-Forwarded-Proto": "https",
        "X-UserMgr-Id": actor["user_id"],
        "X-UserMgr-Session": actor["session_id"],
        "X-UserMgr-App": actor["app_id"],
        "X-UserMgr-Role": actor["role"],
    }
    with reports.test_client().get(
        "/download", base_url=ORIGIN + "/reports/", headers=headers, buffered=False
    ) as download:
        stream = iter(download.response)
        assert next(stream).startswith(b"Month,")
        assert next(stream).startswith(b"January,")
        submit(site, edit, action="save", version=2)
        assert list(stream) == []
    check(site, denied=True)
