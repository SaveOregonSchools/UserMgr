import re
import sqlite3
from contextlib import closing
from types import SimpleNamespace

import pyotp
import pytest
import sqlcipher3

from usermgr import COOKIE, IDLE, auth, create_app
from usermgr.__main__ import change, check, invalidate
from usermgr.apps import reserve
from usermgr.store import Problem, Store, digest, keygen, now

HOST = "test.example"
ORIGIN = "https://" + HOST
PREFIX = "/usermgr"
PASSWORD = "Disposable test passphrase 78! Only"


def cookie(client):
    return client.get_cookie(COOKIE, domain=HOST).value


def post(client, path, **data):
    return client.post(
        PREFIX + path,
        headers={"Origin": ORIGIN},
        data={"csrf": digest("form/" + cookie(client)), **data},
    )


def secret(response):
    return re.search(r'<code class="secret">([^<]+)', response.text)[1]


def enroll(client, name, invitation):
    assert client.get(PREFIX + "/activate").status_code == 200
    before = cookie(client)
    assert post(client, "/activate", username=name, code=invitation).status_code == 303
    during = cookie(client)
    assert before != during
    assert client.get(PREFIX + "/users").status_code == 303
    setup = client.get(PREFIX + "/setup")
    assert setup.status_code == 200 and b"data:image/png;base64" in setup.data
    factor = re.search(r'id="factor">([^<]+)', setup.text)[1]
    assert (
        post(
            client, "/setup", password=PASSWORD, repeat=PASSWORD, otp=pyotp.TOTP(factor).now()
        ).status_code
        == 303
    )
    assert cookie(client) != during
    assert client.get(PREFIX + "/").status_code == 200
    return factor


@pytest.fixture
def site(tmp_path):
    key = tmp_path / "secrets" / "master.key"
    keygen(key)
    store = Store(tmp_path / "db" / "users.db", key)
    uid, invitation = store.initialize("operator")
    app = create_app(store, ORIGIN)
    app.config.update(TESTING=True, SERVER_NAME=HOST, PREFERRED_URL_SCHEME="https")
    return SimpleNamespace(
        store=store, uid=uid, app=app, invitation=invitation, key=key, client=app.test_client()
    )


def test_encryption_and_password_storage(site, tmp_path):
    factor = enroll(site.client, "operator", site.invitation)
    check(site.store)
    with site.store.transaction() as db:
        user = db.execute("SELECT * FROM users").fetchone()
        assert user["password"].startswith("$argon2id$") and user["invitation"] is None
        assert user["factor"] == factor
        assert db.execute("SELECT digest FROM sessions").fetchone()[0] == digest(
            cookie(site.client)
        )
    raw = site.store.path.read_bytes()
    for value in (
        "SQLite format 3",
        "operator",
        PASSWORD,
        factor,
        site.invitation,
        cookie(site.client),
        site.uid,
        "CREATE TABLE",
        "$argon2id$",
    ):
        assert value.encode() not in raw
    with closing(sqlite3.connect(site.store.path)) as plain, pytest.raises(sqlite3.DatabaseError):
        plain.execute("SELECT count(*) FROM users")
    other = tmp_path / "other" / "key"
    keygen(other)
    with pytest.raises(sqlcipher3.DatabaseError):
        Store(site.store.path, other).open()
    with pytest.raises(FileExistsError):
        keygen(site.key)
    with pytest.raises(FileExistsError):
        site.store.initialize("somebody")
    with pytest.raises(Problem):
        Store(site.key.parent / "same.db", site.key)
    with pytest.raises(Problem):
        Store(tmp_path / "db" / "absent.db", site.key).open()


def test_request_guards(site):
    client = site.client
    page = client.get(PREFIX + "/login")
    for flag in ("__Host-", "Secure", "HttpOnly", "Path=/", "SameSite=Lax"):
        assert flag in page.headers["Set-Cookie"]
    assert "Domain=" not in page.headers["Set-Cookie"]
    assert "no-store" in page.headers["Cache-Control"]
    assert "frame-ancestors 'none'" in page.headers["Content-Security-Policy"]
    assert client.get(PREFIX + "/login", base_url="http://" + HOST).status_code == 400
    assert client.get(PREFIX + "/login", base_url="https://other.test").status_code == 400
    assert (
        client.get(
            PREFIX + "/login",
            base_url="http://" + HOST,
            headers={"X-Forwarded-Proto": "https"},
            environ_overrides={"REMOTE_ADDR": "192.0.2.2"},
        ).status_code
        == 400
    )
    csrf = digest("form/" + cookie(client))
    for origin in ("null", "", "https://unrelated.example"):
        assert (
            client.post(
                PREFIX + "/login", data={"csrf": csrf}, headers={"Origin": origin}
            ).status_code
            == 403
        )
    assert post(client, "/activate", csrf="invalid").status_code == 403
    assert post(client, "/activate", code="x" * 20000).status_code == 413
    assert client.get(PREFIX + "/logout").status_code == 405


def test_enrollment_expires_and_cannot_be_replayed(site):
    client = site.client
    client.get(PREFIX + "/activate")
    with site.store.transaction() as db:
        db.execute("UPDATE users SET expires=?", (now() - 1,))
    assert post(client, "/activate", username="operator", code=site.invitation).status_code == 401
    code = change(site.store, "recover", "operator")
    assert post(client, "/activate", username="operator", code=code).status_code == 303
    other = site.app.test_client()
    other.get(PREFIX + "/activate")
    assert post(other, "/activate", username="operator", code=code).status_code == 401
    assert post(client, "/setup", otp="x", password=PASSWORD, repeat=PASSWORD).status_code == 401
    with site.store.transaction() as db:
        factor = db.execute("SELECT setup_secret FROM sessions").fetchone()[0]
    assert (
        post(
            client, "/setup", otp=pyotp.TOTP(factor).now(), password="short", repeat="short"
        ).status_code
        == 400
    )
    with site.store.transaction() as db:
        db.execute("UPDATE sessions SET expires=?", (now() - 1,))
    assert client.get(PREFIX + "/setup").location == PREFIX + "/activate"
    assert client.get(PREFIX + "/").location == PREFIX + "/login"


def test_mfa_replay_login_change_and_logout(site, monkeypatch):
    client = site.client
    totp = pyotp.TOTP(enroll(client, "Operator", site.invitation))
    with site.store.transaction() as db:
        step = db.execute("SELECT last_step FROM users").fetchone()[0]
    other = site.app.test_client()
    other.get(PREFIX + "/login")
    monkeypatch.setattr(auth, "now", lambda: step * 30)
    fields = {"username": "operator", "password": PASSWORD}
    assert post(other, "/login", **fields, otp=totp.at(step * 30)).status_code == 401
    assert post(other, "/login", **fields, otp="").status_code == 401
    step += 1
    code = totp.at(step * 30)
    assert (
        post(other, "/login", username="operator", password="incorrect", otp=code).status_code
        == 401
    )
    assert post(other, "/login", **fields, otp=code, app="//other.test").location == PREFIX + "/"
    assert other.get(PREFIX + "/users").status_code == 200
    step += 1
    fresh = PASSWORD + " updated"
    assert (
        post(
            client,
            "/account",
            action="password",
            current=PASSWORD,
            password=fresh,
            repeat=fresh,
            otp=totp.at(step * 30),
        ).status_code
        == 303
    )
    assert other.get(PREFIX + "/users").status_code == 303
    session = cookie(client)
    assert post(client, "/logout").status_code == 303
    client.set_cookie(COOKIE, session, domain=HOST)
    assert client.get(PREFIX + "/users").status_code == 303
    step += 1
    assert post(client, "/login", **fields, otp=totp.at(step * 30)).status_code == 401
    assert (
        post(
            client, "/login", username="operator", password=fresh, otp=totp.at(step * 30)
        ).status_code
        == 303
    )


def test_rate_limits_persist_across_sessions(site):
    for index in range(9):
        browser = site.app.test_client()
        browser.get(PREFIX + "/activate")
        result = post(browser, "/activate", username="Operator", code="incorrect")
        assert result.status_code == (401 if index < 8 else 429)
    with site.store.transaction() as db:
        db.execute("UPDATE attempts SET at=0")
    assert post(browser, "/activate", username="operator", code=site.invitation).status_code == 303


def test_grants_reset_and_disable(site):
    manager = site.client
    enroll(manager, "operator", site.invitation)
    with site.store.transaction() as db:
        reserve(db, "reports", "/reports/", "Reports")
        db.execute("UPDATE apps SET status='active'")
    assert post(manager, "/users/new", username="operator").status_code == 400
    assert (
        post(
            manager, "/users/new", username="someone", grant="reports", role_reports="Owner"
        ).status_code
        == 400
    )
    invitation = secret(
        post(manager, "/users/new", username="someone", grant="reports", role_reports="Admin")
    )
    member = site.app.test_client()
    factor = enroll(member, "someone", invitation)
    assert member.get(PREFIX + "/users").status_code == 403
    assert post(member, "/users/new", username="unauthorized").status_code == 403
    assert member.get(PREFIX + "/launch/reports").location == "/reports/"
    with site.store.transaction() as db:
        row = db.execute("SELECT id,version FROM users WHERE username='someone'").fetchone()
    target = "/users/" + row["id"]
    version = row["version"]
    assert post(manager, target, action="disable", version=version).status_code == 303
    assert member.get(PREFIX + "/launch/reports").location.startswith(PREFIX + "/login")
    assert post(manager, target, action="enable", version=version).status_code == 409
    assert post(manager, target, action="enable", version=version + 1).status_code == 303
    assert member.get(PREFIX + "/").status_code == 303
    code = secret(post(manager, target, action="reset", version=version + 2))
    assert enroll(member, "someone", code) != factor
    assert member.get(PREFIX + "/launch/reports").location == "/reports/"
    assert post(manager, target, action="revoke", version=version + 4).status_code == 303
    assert member.get(PREFIX + "/").status_code == 303
    assert post(manager, "/users/" + site.uid, action="reset", version=2).status_code == 403
    assert post(manager, "/users/" + site.uid, action="disable", version=2).status_code == 403
    audit = manager.get(PREFIX + "/audit")
    assert audit.status_code == 200 and b"Disabled user" in audit.data
    for value in (code, invitation, factor, PASSWORD, cookie(member), cookie(manager)):
        assert value not in audit.text


@pytest.mark.parametrize("column", ("seen", "expires"))
def test_idle_and_absolute_session_expiry(site, column):
    enroll(site.client, "operator", site.invitation)
    with site.store.transaction() as db:
        db.execute(f"UPDATE sessions SET {column}=?", (now() - IDLE - 1,))
    assert site.client.get(PREFIX + "/users").status_code == 303


def test_operator_recovery_and_restore(site):
    client = site.client
    enroll(client, "operator", site.invitation)
    with pytest.raises(Problem):
        change(site.store, "demote", "operator")
    invite = secret(post(client, "/users/new", username="another"))
    with pytest.raises(Problem):
        change(site.store, "promote", "another")
    other = site.app.test_client()
    enroll(other, "another", invite)
    change(site.store, "promote", "another")
    assert other.get(PREFIX + "/users").status_code == 303
    change(site.store, "demote", "operator")
    assert client.get(PREFIX + "/users").status_code == 303
    new = change(site.store, "recover", "another")
    enroll(other, "another", new)
    assert other.get(PREFIX + "/users").status_code == 200
    old = secret(post(other, "/users/new", username="expired"))
    invalidate(site.store)
    assert other.get(PREFIX + "/users").status_code == 303
    assert post(other, "/activate", username="expired", code=old).status_code == 401


def test_missing_store_denies_access_and_readiness(site):
    assert site.client.get(PREFIX + "/health").status_code == 200
    assert site.client.get_cookie(COOKIE, domain=HOST) is None
    site.store.path = site.store.path.with_name("missing.db")
    for route in (PREFIX + "/health", PREFIX + "/login", "/internal/check/reports"):
        assert site.client.get(route).status_code == 503
    assert not site.store.path.exists()


def test_auth_check_only_accepts_get(site):
    for method in ("OPTIONS", "HEAD", "POST"):
        assert site.client.open("/internal/check/reports", method=method).status_code == 403
