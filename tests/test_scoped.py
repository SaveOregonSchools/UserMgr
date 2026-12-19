"""The manager and trusted apps can use separate HTTPS ports on a single host."""

import json
import re
import secrets
from http.cookies import SimpleCookie

import pyotp
import pytest

from usermgr import COOKIE, SCOPED_COOKIE, create_app
from usermgr.apps import reserve
from usermgr.auth import hasher
from usermgr.store import Problem, Store, digest, keygen

HOST = "manager.example.test"
ORIGIN = f"https://{HOST}:9440"
PORTS = {"/documents/": 9441, "/reports/": 9442}
UI = "/usermgr/"


@pytest.fixture
def store(tmp_path):
    key = tmp_path / "keys" / "master.key"
    keygen(key)
    return Store(tmp_path / "data" / "test.db", key)


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "null",
        "{}",
        "[]",
        "{bad",
        '{"/x/":9441, "/x/":9442}',
        '{"/x/":9441, "/y/":9441}',
        '{"/x/":9440}',
        '{"/x/":0}',
        '{"/x/":65536}',
        '{"/x/":"9441"}',
        '{"/x/":true}',
        '{"/x/":9441.0}',
        '{"/usermgr/":9441}',
        '{"/internal/":9441}',
        '{"/":9441}',
        '{"/Mixed/":9441}',
        '{"/nested/route/":9441}',
        '{"//external.example/":9441}',
        '{"/../":9441}',
        '{"/no-slash":9441}',
    ],
)
def test_invalid_port_map_refuses_startup(store, monkeypatch, raw):
    monkeypatch.setenv("USERMGR_APP_PORTS", raw)
    with pytest.raises(Problem, match="USERMGR_APP_PORTS"):
        create_app(store, ORIGIN)


def test_reserved_default_https_port(store, monkeypatch):
    monkeypatch.setenv("USERMGR_APP_PORTS", '{"/app/":443}')
    with pytest.raises(Problem, match="USERMGR_APP_PORTS"):
        create_app(store, f"https://{HOST}")


def scoped_client(store, monkeypatch):
    monkeypatch.setenv("USERMGR_APP_PORTS", json.dumps(PORTS))
    app = create_app(store, ORIGIN)
    app.config.update(TESTING=True, SERVER_NAME=f"{HOST}:9440", PREFERRED_URL_SCHEME="https")
    return app.test_client()


def cookie(client, path=UI):
    return client.get_cookie(SCOPED_COOKIE, domain=HOST, path=path)


def submit(client, route, **data):
    data["csrf"] = digest("form/" + cookie(client).value)
    return client.post(UI + route, headers={"Origin": ORIGIN}, data=data)


def paths(response):
    result = set()
    for header in response.headers.getlist("Set-Cookie"):
        parsed = SimpleCookie(header)
        assert set(parsed) == {SCOPED_COOKIE}
        entry = parsed[SCOPED_COOKIE]
        assert entry["secure"] and entry["httponly"] and not entry["domain"]
        assert entry["samesite"] == "Lax"
        result.add(entry["path"])
    return result


def check(client, app_id, path, raw, base=ORIGIN):
    # Browser sends only the matching path cookie. The reverse proxy passes
    # that value to an internal endpoint using the trusted manager Host.
    proxy = client.application.test_client(use_cookies=False)
    return proxy.get(
        "/internal/check/" + app_id,
        base_url=base,
        headers={"Cookie": f"{SCOPED_COOKIE}={raw}", "X-Original-URI": path + "items"},
    )


def test_enrollment_and_global_signout(store, monkeypatch):
    _, code = store.initialize("tester")
    client = scoped_client(store, monkeypatch)
    assert paths(client.get(UI + "activate")) == {UI}
    activation = submit(client, "activate", username="tester", code=code)
    assert paths(activation) == {UI}
    pending = cookie(client).value
    factor = re.search(r'id="factor">([^<]+)', client.get(UI + "setup").text)[1]
    password = secrets.token_urlsafe(24)
    response = submit(
        client, "setup", password=password, repeat=password, otp=pyotp.TOTP(factor).now()
    )
    assert paths(response) == {UI, *PORTS}
    session = cookie(client).value
    assert session != pending
    assert cookie(client, "/") is None
    assert client.get_cookie(COOKIE, domain=HOST) is None
    assert all(cookie(client, path).value == session for path in PORTS)
    assert paths(submit(client, "account", action="signout")) == {UI, *PORTS}
    assert all(cookie(client, path) is None for path in (UI, *PORTS))


@pytest.fixture
def signed_in(store, monkeypatch):
    uid, _ = store.initialize("tester")
    password, factor = secrets.token_urlsafe(24), pyotp.random_base32()
    with store.transaction() as db:
        db.execute(
            "UPDATE users SET password=?,factor=?,invitation=NULL,expires=NULL",
            (hasher.hash(password), factor),
        )
        for app_id, path in (
            ("documents", "/documents/"),
            ("reports", "/reports/"),
        ):
            reserve(db, app_id, path, app_id)
            db.execute("INSERT INTO grants VALUES(?,?,'User')", (uid, app_id))
        db.execute("UPDATE apps SET status='active'")
    client = scoped_client(store, monkeypatch)
    assert paths(client.get(UI + "login")) == {UI}
    response = submit(
        client,
        "login",
        username="tester",
        password=password,
        otp=pyotp.TOTP(factor).now(),
        app="documents",
    )
    assert paths(response) == {UI, *PORTS}
    return client, response


def test_scoped_sso_and_revocation(signed_in, store):
    client, response = signed_in
    session = cookie(client).value
    assert response.status_code == 303
    assert response.location == "/usermgr/launch/documents?handoff=1"
    handoff = client.get(response.location)
    assert (
        handoff.status_code == 200
        and "form-action 'self'" in handoff.headers["Content-Security-Policy"]
    )
    assert f'content="0;url=https://{HOST}:9441/documents/"' in handoff.text
    assert 'rel="icon" href="/usermgr/static/logo.svg"' in handoff.text
    assert client.get("/usermgr/static/logo.svg").mimetype == "image/svg+xml"
    assert f'href="https://{HOST}:9441/documents/"' in handoff.text
    for app_id, path in (("documents", "/documents/"), ("reports", "/reports/")):
        assert cookie(client, path).value == session
        launch = client.get(UI + "launch/" + app_id)
        assert launch.location == f"https://{HOST}:{PORTS[path]}{path}"
        assert check(client, app_id, path, session).status_code == 204
        assert (
            check(client, app_id, path, session, f"https://{HOST}:{PORTS[path]}").status_code == 400
        )
    assert check(client, "documents", "/reports/", session).status_code == 403
    with store.transaction() as db:
        db.execute("DELETE FROM grants WHERE app_id='documents'")
    assert check(client, "documents", "/documents/", session).status_code == 403
    assert check(client, "reports", "/reports/", session).status_code == 204
    assert paths(submit(client, "logout")) == {UI, *PORTS}
    assert all(cookie(client, path) is None for path in (UI, *PORTS))
    assert check(client, "reports", "/reports/", session).status_code == 401


def test_unconfigured_paths_deny_new_and_existing_apps(signed_in, store):
    client, _ = signed_in
    for method in ("manual", "token"):
        response = submit(client, "apps", method=method, path="/old/", app_id="old", name="Old")
        assert response.status_code == 400 and "USERMGR_APP_PORTS" in response.text
    with store.transaction() as db:
        token = reserve(db, "old", "/old/")
        reserve(db, "previous", "/previous/", "Previous site")
        db.execute("UPDATE apps SET status='active' WHERE id='previous'")
        db.execute("INSERT INTO grants SELECT id,'previous','User' FROM users")
    response = client.post(
        UI + "api/register",
        json={"app_id": "old", "name": "Old", "path": "/old/"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 400
    assert "Previous site" not in client.get(UI).text
    assert client.get(UI + "launch/previous").status_code == 403
    assert check(client, "previous", "/previous/", cookie(client).value).status_code == 403
    assert submit(client, "apps/previous", action="disable").status_code == 303
    assert submit(client, "apps/previous", action="enable").status_code == 400
