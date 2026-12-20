"""End-to-end registry and proxy checks with temporary SQLCipher state."""

import re
import secrets
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from usermgr import COOKIE, create_app
from usermgr.store import Store, digest, keygen, now
from usermgr_client import Identity, trusted_identity

HOST = "manager.example.test"
ORIGIN = "https://" + HOST
REGISTRY = "/usermgr/apps"
API = "/usermgr/api/register"
APP = {"app_id": "documents", "path": "/documents/", "name": "Documents"}
OTHER = {"app_id": "reports", "path": "/reports/", "name": "Reports"}
CHECK = "/internal/check/documents"
LAUNCH = "/usermgr/launch/documents"


@pytest.fixture
def registry(tmp_path):
    key = tmp_path / "keys" / "key"
    keygen(key)
    store = Store(tmp_path / "data" / "users.db", key)
    uid, _ = store.initialize("operator")
    # Seed only the operator session. Every app, grant and status transition
    # goes through the same request handlers as the management UI.
    cookie = secrets.token_urlsafe(32)
    at = now()
    with store.transaction() as db:
        db.execute("UPDATE users SET password='set',factor='set',invitation=NULL,expires=NULL")
        db.execute(
            "INSERT INTO sessions(digest,user_id,created,seen,expires) VALUES(?,?,?,?,?)",
            (digest(cookie), uid, at, at, at + 3600),
        )
    app = create_app(store, ORIGIN)
    app.config.update(TESTING=True, SERVER_NAME=HOST, PREFERRED_URL_SCHEME="https")
    operator = app.test_client()
    operator.set_cookie(COOKIE, cookie, domain=HOST, secure=True)
    return operator, store, uid


def submit(client, route=REGISTRY, **data):
    raw = client.get_cookie(COOKIE, domain=HOST).value
    return client.post(
        route, data={"csrf": digest("form/" + raw), **data}, headers={"Origin": ORIGIN}
    )


def change(client, action, app_id="documents"):
    return submit(client, f"{REGISTRY}/{app_id}", action=action)


def check(client, uri="/documents/items?view=grid"):
    return client.get(CHECK, headers={"X-Original-URI": uri})


def invite(client, store):
    result = submit(client, method="token", app_id=APP["app_id"], path=APP["path"])
    assert result.status_code == 200
    assert "no-store" in result.headers["Cache-Control"]
    tokens = set(
        re.findall(
            r"(?<![a-zA-Z0-9_-])[a-zA-Z0-9_-]{43}(?![a-zA-Z0-9_-])", result.get_data(as_text=True)
        )
    )
    (token,) = tokens
    with store.transaction() as db:
        row = db.execute("SELECT * FROM apps").fetchone()
        assert row["status"] == "invited" and row["token"] == digest(token)
        assert row["expires"] > now()
        for event in db.execute("SELECT actor,event,target FROM audit"):
            assert token not in " ".join(event)
    page = client.get(REGISTRY)
    assert page.status_code == 200 and token.encode() not in page.data
    return token


def test_registration_requires_bound_one_time_bearer_and_approval(registry):
    operator, store, _ = registry
    token = invite(operator, store)
    connector = operator.application.test_client()  # No interactive cookies.
    bearer = {"Authorization": f"Bearer {token}"}
    assert change(operator, "approve").status_code == 409
    for base in ("http://" + HOST, "https://other.example.test"):
        assert connector.post(API, base_url=base, headers=bearer, json=APP).status_code == 400
    assert connector.post(API, json=APP).status_code == 401
    assert connector.post(API, headers={"Authorization": "Bearer bad"}, json=APP).status_code == 401
    bad_token = {"Authorization": f"Bearer {secrets.token_urlsafe(32)}"}
    assert connector.post(API, headers=bad_token, json=APP).status_code == 403
    for origin in (ORIGIN, "https://other.example.test", "null"):
        assert (
            connector.post(API, headers={**bearer, "Origin": origin}, json=APP).status_code == 403
        )
    for field in ("app_id", "path"):
        payload = {**APP, field: OTHER[field]}
        assert connector.post(API, headers=bearer, json=payload).status_code == 403
    for payload in (
        [],
        {},
        {**APP, "role": "Admin"},
        {**APP, "name": 1},
        {**APP, "name": " "},
        {**APP, "name": "a\nb"},
        {**APP, "name": "a" * 81},
    ):
        assert connector.post(API, headers=bearer, json=payload).status_code == 400

    response = connector.post(API, headers=bearer, json=APP)
    assert response.status_code == 201 and response.json == {**APP, "status": "pending"}
    assert not response.headers.get("Set-Cookie")
    assert connector.post(API, headers=bearer, json=APP).status_code == 403
    with store.transaction() as db:
        row = db.execute("SELECT token,expires,status FROM apps").fetchone()
        assert tuple(row) == (None, None, "pending")
    assert check(operator).status_code == 403
    assert change(operator, "approve").status_code == 303
    assert check(connector).status_code == 401
    assert check(operator).status_code == 403  # Managers still need app grants.
    assert connector.post(API, headers=bearer, json=APP).status_code == 403


def test_simultaneous_token_redemption_is_atomic(registry):
    operator, store, _ = registry
    token = invite(operator, store)
    start = Barrier(2, timeout=10)

    def redeem():
        connector = operator.application.test_client()
        start.wait()
        return connector.post(
            API, json=APP, headers={"Authorization": f"Bearer {token}"}
        ).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        attempts = [pool.submit(redeem) for _ in range(2)]
        assert sorted(future.result() for future in attempts) == [201, 403]
    with store.transaction() as db:
        assert (
            db.execute(
                "SELECT count(*) FROM audit WHERE event='Submitted registration'"
            ).fetchone()[0]
            == 1
        )


def test_expired_canceled_and_reissued_tokens(registry):
    operator, store, _ = registry
    token = invite(operator, store)
    with store.transaction() as db:
        db.execute("UPDATE apps SET expires=?", (now() - 1,))
    bearer = {"Authorization": f"Bearer {token}"}
    assert operator.post(API, headers=bearer, json=APP).status_code == 403
    assert change(operator, "cancel").status_code == 303
    replacement = invite(operator, store)
    assert token != replacement
    assert operator.post(API, headers=bearer, json=APP).status_code == 403
    assert change(operator, "cancel").status_code == 303
    bearer = {"Authorization": f"Bearer {replacement}"}
    assert operator.post(API, headers=bearer, json=APP).status_code == 403
    assert submit(operator, method="manual", **APP).status_code == 303
    assert change(operator, "cancel").status_code == 303
    assert change(operator, "approve").status_code == 409
    assert check(operator).status_code == 403


def test_registry_requires_manager_and_valid_form(registry):
    operator, store, uid = registry
    assert operator.application.test_client().get(REGISTRY).status_code == 303
    assert operator.post(REGISTRY, data=APP).status_code == 403
    assert submit(operator, csrf="bad", method="manual", **APP).status_code == 403
    for bad in (
        {"app_id": "1bad"},
        {"app_id": "usermgr"},
        {"app_id": "internal"},
        {"app_id": "a" * 49},
        {"name": ""},
        {"name": "a" * 81},
        {"path": "/usermgr/"},
        {"path": "/internal/"},
        {"path": "/../"},
        {"path": "//elsewhere/"},
        {"path": "/a/b/"},
        {"path": "/a?b/"},
    ):
        assert submit(operator, method="manual", **{**APP, **bad}).status_code == 400
    assert submit(operator, method="manual", **APP).status_code == 303
    for field in ("app_id", "path"):
        assert submit(operator, method="manual", **{**APP, field: OTHER[field]}).status_code == 400
    with store.transaction() as db:
        assert db.execute("SELECT count(*) FROM apps").fetchone()[0] == 1
        db.execute("UPDATE users SET manager=0 WHERE id=?", (uid,))
    assert operator.get(REGISTRY).status_code == 403
    assert submit(operator, method="manual", **OTHER).status_code == 403
    assert change(operator, "approve").status_code == 403


def test_single_session_tracks_grants_roles_and_registry_state(registry):
    operator, store, uid = registry
    edit = f"/usermgr/users/{uid}"
    assert submit(operator, method="manual", **APP).status_code == 303
    assert submit(operator, edit, action="save", version=1, grant="documents").status_code == 400
    assert change(operator, "enable").status_code == 409
    assert change(operator, "approve").status_code == 303
    assert change(operator, "cancel").status_code == 409
    assert submit(operator, method="manual", **OTHER).status_code == 303
    assert change(operator, "approve", OTHER["app_id"]).status_code == 303
    assert operator.get(LAUNCH).status_code == 403
    assert submit(operator, edit, action="save", version=1, grant="documents").status_code == 303

    response = check(operator)
    assert response.status_code == 204
    assert trusted_identity(response.headers, "documents") == Identity(uid, "User", "documents")
    assert trusted_identity(response.headers, "reports") is None
    assert operator.get(LAUNCH).location == APP["path"]
    home = operator.get("/usermgr/")
    assert b"Documents" in home.data and b"Reports" not in home.data
    assert check(operator, OTHER["path"]).status_code == 403
    assert operator.get(CHECK).status_code == 403
    assert (
        operator.get(
            CHECK,
            headers={"X-Original-URI": APP["path"]},
            environ_overrides={"REMOTE_ADDR": "192.0.2.5"},
        ).status_code
        == 403
    )
    with store.transaction() as db:
        assert db.execute("SELECT last_check FROM apps WHERE id='documents'").fetchone()[0]

    both = [APP["app_id"], OTHER["app_id"]]
    assert (
        submit(
            operator, edit, action="save", version=2, grant=both, role_documents="Admin"
        ).status_code
        == 303
    )
    assert trusted_identity(check(operator).headers, "documents") == Identity(
        uid, "Admin", "documents"
    )
    other = operator.get("/internal/check/reports", headers={"X-Original-URI": OTHER["path"]})
    assert trusted_identity(other.headers, "reports") == Identity(uid, "User", "reports")
    assert change(operator, "disable").status_code == 303
    assert change(operator, "approve").status_code == 409
    assert check(operator).status_code == 403
    assert operator.get(LAUNCH).status_code == 403
    assert b"Documents" not in operator.get("/usermgr/").data
    assert change(operator, "enable").status_code == 303
    assert check(operator).status_code == 204
    assert (
        submit(operator, edit, action="save", version=3, grant=OTHER["app_id"]).status_code == 303
    )
    denied = check(operator)
    assert denied.status_code == 403 and trusted_identity(denied.headers, "documents") is None
    assert operator.get("/usermgr/launch/reports").location == OTHER["path"]
