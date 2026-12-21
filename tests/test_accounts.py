import re
import secrets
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
LOGIN_CODE = "/login/code"
TWO_STEP = "/account/two-step"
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


def begin_setup(client, name, invitation):
    assert client.get(PREFIX + "/activate").status_code == 200
    before = cookie(client)
    assert post(client, "/activate", username=name, code=invitation).status_code == 303
    during = cookie(client)
    assert before != during
    assert client.get(PREFIX + "/users").status_code == 303
    setup = client.get(PREFIX + "/setup")
    assert setup.status_code == 200
    return setup


def enroll(client, name, invitation):
    setup = begin_setup(client, name, invitation)
    during = cookie(client)
    if b"data:image/png;base64" not in setup.data:
        assert "/usermgr/setup?two_step=1" in setup.text
        setup = client.get(PREFIX + "/setup?two_step=1")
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


def begin_login(client, name="operator", password=PASSWORD, **extra):
    page = client.get(PREFIX + "/login")
    assert 'name="password"' in page.text and 'name="otp"' not in page.text
    before = cookie(client)
    response = post(client, "/login", username=name, password=password, **extra)
    assert response.status_code == 303 and response.location == PREFIX + LOGIN_CODE
    assert cookie(client) != before
    prompt = client.get(response.location)
    assert prompt.status_code == 200 and 'name="otp"' in prompt.text
    assert 'name="password"' not in prompt.text and password not in prompt.text
    assert digest("form/" + cookie(client)) in prompt.text
    assert "no-store" in prompt.headers["Cache-Control"]
    return cookie(client)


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
    assert post(client, "/setup", password=PASSWORD, repeat=PASSWORD).status_code == 401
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
    for name in ("operator", "unknown"):
        denied = post(other, "/login", username=name, password="incorrect")
        assert denied.status_code == 401 and 'name="otp"' not in denied.text
    pending = begin_login(other, app="//other.test")
    for code in (totp.at(step * 30), ""):
        retry = post(other, LOGIN_CODE, otp=code)
        assert retry.status_code == 401 and 'name="otp"' in retry.text
        assert PASSWORD not in retry.text and 'name="password"' not in retry.text
    step += 1
    assert post(other, LOGIN_CODE, otp=totp.at(step * 30)).location == PREFIX + "/"
    assert cookie(other) != pending
    assert other.get(PREFIX + "/users").status_code == 200
    waiting = site.app.test_client()
    begin_login(waiting)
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
    assert waiting.get(PREFIX + LOGIN_CODE).location == PREFIX + "/login"
    session = cookie(client)
    assert post(client, "/logout").status_code == 303
    client.set_cookie(COOKIE, session, domain=HOST)
    assert client.get(PREFIX + "/users").status_code == 303
    step += 1
    assert post(client, "/login", **fields, otp=totp.at(step * 30)).status_code == 401
    begin_login(client, password=fresh)
    assert post(client, LOGIN_CODE, otp=totp.at(step * 30)).status_code == 303


def test_code_prompt_is_bound_to_browser_and_original_app(site):
    totp = pyotp.TOTP(enroll(site.client, "operator", site.invitation))
    with site.store.transaction() as db:
        reserve(db, "reports", "/reports/", "Reports")
        db.execute("UPDATE apps SET status='active'")
        db.execute("INSERT INTO grants VALUES(?,'reports','Admin')", (site.uid,))
    browser = site.app.test_client()
    assert browser.get(PREFIX + LOGIN_CODE).location == PREFIX + "/login"
    old_csrf = digest("form/" + cookie(browser))
    code = totp.at(now() + 30)
    pending = begin_login(browser, app="reports", otp=code)
    assert browser.head(PREFIX + LOGIN_CODE).status_code == 200
    assert browser.get(PREFIX + "/account").location == PREFIX + "/login"
    assert browser.get(PREFIX + "/users").location == PREFIX + "/login"
    route = "/internal/check/reports"
    headers = {"X-Original-URI": "/reports/"}
    assert browser.get(route, headers=headers).status_code == 401
    assert post(browser, LOGIN_CODE, csrf=old_csrf, otp=code).status_code == 403
    other = site.app.test_client()
    other.get(PREFIX + "/login")
    assert post(other, LOGIN_CODE, otp=code).location == PREFIX + "/login"
    with site.store.transaction() as db:
        assert db.execute("SELECT count(*) FROM sessions").fetchone()[0] == 1
        assert db.execute("SELECT count(*) FROM login_challenges").fetchone()[0] == 1

    # A fresh worker must use only the original identity and destination.
    restarted = create_app(site.store, ORIGIN)
    restarted.config.update(TESTING=True, SERVER_NAME=HOST, PREFERRED_URL_SCHEME="https")
    browser.application = restarted
    success = post(browser, LOGIN_CODE, otp=code, username="another", app="another")
    assert success.location == PREFIX + "/launch/reports"
    assert browser.get(route, headers=headers).headers["X-UserMgr-Id"] == site.uid
    other.set_cookie(COOKIE, pending, domain=HOST)
    assert other.get(PREFIX + LOGIN_CODE).location == PREFIX + "/login"
    assert other.get(route, headers=headers).status_code == 401


def test_challenge_expires_or_can_be_canceled(site, monkeypatch):
    totp = pyotp.TOTP(enroll(site.client, "operator", site.invitation))
    at = now()
    monkeypatch.setattr(auth, "now", lambda: at)
    browser = site.app.test_client()
    canceled = begin_login(browser, app="reports")
    assert post(browser, LOGIN_CODE, action="cancel").location == PREFIX + "/login?app=reports"
    browser.set_cookie(COOKIE, canceled, domain=HOST)
    code = totp.at(at + 30)
    assert post(browser, LOGIN_CODE, otp=code).location == PREFIX + "/login"
    begin_login(browser)
    with site.store.transaction() as db:
        assert db.execute("SELECT expires FROM login_challenges").fetchone()[0] == at + 300
    at += 300
    assert post(browser, LOGIN_CODE, otp=totp.at(at)).location == PREFIX + "/login"
    assert browser.get(PREFIX + "/users").location == PREFIX + "/login"


def test_restart_with_correct_password_does_not_clear_failed_code_attempts(site):
    enroll(site.client, "operator", site.invitation)
    for _ in range(2):
        browser = site.app.test_client()
        begin_login(browser)
        for _ in range(4):
            assert post(browser, LOGIN_CODE, otp="bad").status_code == 401
    assert post(browser, LOGIN_CODE, otp="bad").status_code == 429


def test_restarting_sign_in_supersedes_previous_challenge(site):
    enroll(site.client, "operator", site.invitation)
    browser = site.app.test_client()
    previous = begin_login(browser)
    current = begin_login(browser)
    assert current != previous
    with site.store.transaction() as db:
        rows = db.execute("SELECT digest FROM login_challenges").fetchall()
        assert [row[0] for row in rows] == [digest(current)]
    assert post(browser, "/logout").status_code == 303
    for stale in (previous, current):
        browser.set_cookie(COOKIE, stale, domain=HOST)
        assert browser.get(PREFIX + LOGIN_CODE).location == PREFIX + "/login"


def test_rate_limits_persist_across_sessions(site):
    for index in range(9):
        browser = site.app.test_client()
        browser.get(PREFIX + "/activate")
        result = post(browser, "/activate", username="Operator", code="incorrect")
        assert result.status_code == (401 if index < 8 else 429)
    with site.store.transaction() as db:
        db.execute("UPDATE attempts SET at=0")
    assert post(browser, "/activate", username="operator", code=site.invitation).status_code == 303


@pytest.fixture
def pending_member(site):
    enroll(site.client, "operator", site.invitation)
    with site.store.transaction() as db:
        reserve(db, "reports", "/reports/", "Reports")
        reserve(db, "documents", "/documents/", "Documents")
        db.execute("UPDATE apps SET status='active' WHERE id='reports'")
        db.execute("UPDATE apps SET status='disabled' WHERE id='documents'")
    invite = secret(post(site.client, "/users/new", username="member", grant="reports"))
    member = site.app.test_client()
    setup = begin_setup(member, "member", invite)
    assert b"data:image/png;base64" not in setup.data
    with site.store.transaction() as db:
        uid = db.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
    return member, uid


def test_app_tab_preference_follows_the_account(site, pending_member):
    member, _ = pending_member
    assert post(member, "/setup", password=PASSWORD, repeat=PASSWORD).status_code == 303
    account = PREFIX + "/account"
    checked = 'name="open_apps_in_new_tabs" checked'
    launch = 'href="/usermgr/launch/reports"'
    assert checked in member.get(account).text
    home = member.get(PREFIX + "/").text
    assert launch in home and home.count('target="_blank"') == 1
    assert 'rel="noopener"' in home
    assert 'target="_blank"' not in site.client.get(PREFIX + "/").text

    session = cookie(member)
    assert post(member, "/account", action="preferences", csrf="bad").status_code == 403
    assert checked in member.get(account).text
    # A submitted user ID cannot change another account's preference.
    saved = post(member, "/account", action="preferences", user_id=site.uid)
    assert saved.status_code == 303 and "Preferences saved" in member.get(saved.location).text
    assert cookie(member) == session and checked in site.client.get(account).text
    assert checked not in member.get(account).text
    home = member.get(PREFIX + "/").text
    assert launch in home and 'target="_blank"' not in home
    assert member.get(PREFIX + "/launch/reports").location == "/reports/"
    assert member.get(PREFIX + "/launch/documents").status_code == 403

    # Sign in on a second browser after a restart. Both sessions share the preference.
    restarted = create_app(site.store, ORIGIN)
    restarted.config.update(TESTING=True, SERVER_NAME=HOST, PREFERRED_URL_SCHEME="https")
    other = restarted.test_client()
    other.get(PREFIX + "/login")
    assert post(other, "/account", action="preferences").location == PREFIX + "/login"
    assert post(other, "/login", username="member", password=PASSWORD).status_code == 303
    assert checked not in other.get(account).text
    assert 'target="_blank"' not in other.get(PREFIX + "/").text
    result = post(other, "/account", action="preferences", open_apps_in_new_tabs="on")
    assert result.status_code == 303
    assert checked in member.get(account).text
    assert 'target="_blank"' in member.get(PREFIX + "/").text


def test_passphrase_only_login_and_change(site, pending_member):
    member, uid = pending_member
    fields = {"password": PASSWORD, "repeat": PASSWORD}
    assert post(member, "/setup", **fields, otp="invalid").status_code == 401
    assert post(member, "/setup?two_step=1", **fields, otp="").status_code == 401
    assert post(member, "/setup", **fields).status_code == 303
    with site.store.transaction() as db:
        user = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        assert not user["factor"] and user["last_step"] is None
    other = site.app.test_client()
    other.get(PREFIX + "/login")
    assert post(other, "/login", username="member", password="wrong").status_code == 401
    login = post(other, "/login", username="member", password=PASSWORD, app="reports")
    assert login.location == PREFIX + "/launch/reports"
    assert other.get(login.location).location == "/reports/"
    assert other.get(PREFIX + "/users").status_code == 403
    fresh = PASSWORD + " updated"
    update = {"action": "password", "password": fresh, "repeat": fresh}
    assert post(member, "/account", **update, current="wrong").status_code == 401
    assert post(member, "/account", **update, current=PASSWORD).status_code == 303
    assert other.get(PREFIX + "/").location == PREFIX + "/login"
    assert post(other, "/login", username="member", password=PASSWORD).status_code == 401
    assert post(other, "/login", username="member", password=fresh, otp="").status_code == 303


def test_passphrase_only_promotions_are_rejected_atomically(site, pending_member):
    member, uid = pending_member
    assert post(member, "/setup", password=PASSWORD, repeat=PASSWORD).status_code == 303
    with pytest.raises(Problem):
        change(site.store, "promote", "member")
    result = post(
        site.client,
        "/users/" + uid,
        action="save",
        version=2,
        grant=["documents", "reports"],
        role_reports="Admin",
    )
    assert result.status_code == 400
    with site.store.transaction() as db:
        row = db.execute("SELECT manager,version FROM users WHERE id=?", (uid,)).fetchone()
        assert tuple(row) == (0, 2)
        grants = db.execute("SELECT app_id,role FROM grants WHERE user_id=?", (uid,)).fetchall()
        assert dict(grants) == {"reports": "User"}
    assert member.get(PREFIX + "/launch/reports").location == "/reports/"


def test_new_admin_grant_during_setup_requires_codes_even_after_reset(site, pending_member):
    member, uid = pending_member
    edit = "/users/" + uid
    # The form was opened before Admin was granted on a different, disabled app.
    changed = post(
        site.client,
        edit,
        action="save",
        version=1,
        grant=["reports", "documents"],
        role_documents="Admin",
    )
    assert changed.status_code == 303
    fields = {"password": PASSWORD, "repeat": PASSWORD}
    assert post(member, "/setup", **fields).status_code == 401
    setup = member.get(PREFIX + "/setup")
    factor = re.search(r'id="factor">([^<]+)', setup.text)[1]
    assert post(member, "/setup", **fields, otp=pyotp.TOTP(factor).now()).status_code == 303
    assert (
        post(member, "/account", **fields, action="password", current=PASSWORD).status_code == 401
    )
    other = site.app.test_client()
    begin_login(other, "member", app="reports")
    assert other.get(PREFIX + "/launch/reports").location == PREFIX + "/login?app=reports"
    invite = secret(post(site.client, edit, action="reset", version=3))
    assert other.get(PREFIX + LOGIN_CODE).location == PREFIX + "/login"
    setup = begin_setup(member, "member", invite)
    assert b"data:image/png;base64" in setup.data
    assert post(member, "/setup", **fields, otp="").status_code == 401


@pytest.mark.parametrize("action", ["revoke", "disable", "save", "signout", "invalidate"])
def test_account_and_grant_changes_invalidate_pending_sign_in(site, pending_member, action):
    member, uid = pending_member
    page = member.get(PREFIX + "/setup?two_step=1")
    totp = pyotp.TOTP(re.search(r'id="factor">([^<]+)', page.text)[1])
    assert (
        post(member, "/setup", password=PASSWORD, repeat=PASSWORD, otp=totp.now()).status_code
        == 303
    )
    other = site.app.test_client()
    begin_login(other, "member")
    if action == "signout":
        assert post(member, "/account", action="signout").status_code == 303
    elif action == "invalidate":
        invalidate(site.store)
    else:
        # Saving here grants Admin to a user who began signing in as a regular user.
        changed = post(
            site.client,
            "/users/" + uid,
            action=action,
            version=2,
            grant="reports",
            role_reports="Admin",
        )
        assert changed.status_code == 303
    assert post(other, LOGIN_CODE, otp=totp.at(now() + 30)).location == PREFIX + "/login"
    assert other.get(PREFIX + "/account").location == PREFIX + "/login"


@pytest.mark.parametrize("promotion", ["manager", "app_admin"])
def test_passphrase_only_sessions_fail_closed_on_unexpected_promotion(
    site, pending_member, promotion
):
    member, uid = pending_member
    assert post(member, "/setup", password=PASSWORD, repeat=PASSWORD).status_code == 303
    route = "/internal/check/reports"
    headers = {"X-Original-URI": "/reports/"}
    allowed = member.get(route, headers=headers)
    assert allowed.status_code == 204
    identity = {
        "user_id": uid,
        "role": "User",
        "app_id": "reports",
        "session_id": allowed.headers["X-UserMgr-Session"],
    }
    key = secrets.token_urlsafe(32)
    site.app.config["RECHECK_HASHES"] = {"reports": digest(key)}
    service = site.app.test_client(use_cookies=False)

    def revalidate():
        return service.post(
            PREFIX + "/api/revalidate",
            json=identity,
            headers={"Authorization": "Bearer " + key},
        ).status_code

    assert revalidate() == 204
    # Simulate a grant made outside the UI. The Reports grant itself never changes.
    with site.store.transaction() as db:
        if promotion == "manager":
            db.execute("UPDATE users SET manager=1 WHERE id=?", (uid,))
        else:
            db.execute("INSERT INTO grants VALUES(?,'documents','Admin')", (uid,))
    assert revalidate() == 403
    assert member.get(route, headers=headers).status_code in (401, 403)
    assert member.get(PREFIX + "/").location == PREFIX + "/login"
    other = site.app.test_client()
    other.get(PREFIX + "/login")
    assert post(other, "/login", username="member", password=PASSWORD).status_code == 401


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


def start_two_step(client):
    assert post(client, "/account", action="start_2fa").location == PREFIX + TWO_STEP
    page = client.get(PREFIX + TWO_STEP)
    return pyotp.TOTP(re.search(r'id="factor">([^<]+)', page.text)[1])


def test_optional_two_step_changes_reauthenticate_and_rotate_sessions(
    site, pending_member, monkeypatch
):
    member, uid = pending_member
    assert post(member, "/setup", password=PASSWORD, repeat=PASSWORD).status_code == 303
    other = site.app.test_client()
    other.get(PREFIX + "/login")
    login = {"username": "member", "password": PASSWORD}
    assert post(other, "/login", **login).status_code == 303
    before = cookie(member)
    at = now()
    monkeypatch.setattr(auth, "now", lambda: at)
    totp = start_two_step(member)
    code = totp.at(at)
    # The QR secret never travels back in the submitted form or between sessions.
    assert other.get(PREFIX + TWO_STEP).status_code == 409
    assert post(other, TWO_STEP, action="enable", current=PASSWORD, otp=code).status_code == 409
    assert post(member, TWO_STEP, action="enable", current="wrong", otp=code).status_code == 401
    assert post(member, TWO_STEP, action="enable", current=PASSWORD).status_code == 401
    assert (
        post(member, TWO_STEP, action="enable", current=PASSWORD, otp=code).location
        == PREFIX + "/account"
    )
    enabled = cookie(member)
    assert enabled != before
    assert other.get(PREFIX + "/").location == PREFIX + "/login"
    begin_login(other, "member")
    assert post(other, LOGIN_CODE, otp=code).status_code == 401
    assert post(member, "/account", action="start_2fa").status_code == 403
    assert totp.secret not in member.get(PREFIX + TWO_STEP).text
    at += 30
    assert post(other, LOGIN_CODE, otp=totp.at(at)).status_code == 303
    assert (
        post(member, TWO_STEP, action="disable", current=PASSWORD, otp=totp.at(at)).status_code
        == 401
    )
    at += 30
    assert (
        post(member, TWO_STEP, action="disable", current="wrong", otp=totp.at(at)).status_code
        == 401
    )
    assert (
        post(member, TWO_STEP, action="disable", current=PASSWORD, otp=totp.at(at)).status_code
        == 303
    )
    assert cookie(member) != enabled
    assert other.get(PREFIX + "/").location == PREFIX + "/login"
    assert post(other, "/login", **login).status_code == 303
    with site.store.transaction() as db:
        row = db.execute("SELECT factor,last_step FROM users WHERE id=?", (uid,)).fetchone()
        assert tuple(row) == ("", None)
        assert not db.execute("SELECT 1 FROM pending_factors").fetchone()
    activity = site.client.get(PREFIX + "/audit").text
    assert (
        "Enabled two-step verification" in activity and "Disabled two-step verification" in activity
    )
    assert totp.secret not in activity and PASSWORD not in activity


def test_pending_authenticator_expires_and_can_be_canceled(site, pending_member):
    member, _ = pending_member
    assert post(member, "/setup", password=PASSWORD, repeat=PASSWORD).status_code == 303
    first = start_two_step(member)
    assert post(member, TWO_STEP, action="cancel").location == PREFIX + "/account"
    assert (
        post(member, TWO_STEP, action="enable", current=PASSWORD, otp=first.now()).status_code
        == 409
    )
    second = start_two_step(member)
    assert second.secret != first.secret
    with site.store.transaction() as db:
        db.execute("UPDATE pending_factors SET expires=?", (now(),))
    assert member.get(PREFIX + TWO_STEP).status_code == 409
    assert (
        post(member, TWO_STEP, action="enable", current=PASSWORD, otp=second.now()).status_code
        == 409
    )
    assert member.get(PREFIX + "/launch/reports").location == "/reports/"
    assert post(member, "/logout").status_code == 303
    with site.store.transaction() as db:
        assert not db.execute("SELECT 1 FROM pending_factors").fetchone()


def test_cannot_turn_off_until_last_admin_grant_removed(site, pending_member):
    member, uid = pending_member
    setup = "/setup?two_step=1"
    fields = {"password": PASSWORD, "repeat": PASSWORD}
    assert post(member, setup, **fields).status_code == 401
    page = member.get(PREFIX + setup)
    totp = pyotp.TOTP(re.search(r'id="factor">([^<]+)', page.text)[1])
    assert post(member, setup, **fields, otp=totp.now()).status_code == 303
    assert member.get(PREFIX + TWO_STEP).status_code == 200

    # Change roles after the user opened the confirmation page.
    def save(version, reports, documents):
        result = post(
            site.client,
            "/users/" + uid,
            action="save",
            version=version,
            grant=["reports", "documents"],
            role_reports=reports,
            role_documents=documents,
        )
        assert result.status_code == 303

    def disable():
        return post(member, TWO_STEP, action="disable", current=PASSWORD, otp=totp.at(now() + 30))

    save(2, "Admin", "Admin")
    assert member.get(PREFIX + TWO_STEP).status_code == 403
    assert disable().status_code == 403
    save(3, "User", "Admin")
    assert disable().status_code == 403
    save(4, "User", "User")
    assert "Turn off two-step verification" in member.get(PREFIX + "/account").text
    assert disable().status_code == 303


def test_manager_cannot_remove_authenticator_even_with_valid_credentials(site):
    manager = site.client
    totp = pyotp.TOTP(enroll(manager, "operator", site.invitation))
    assert manager.get(PREFIX + TWO_STEP).status_code == 403
    code = totp.at(now() + 30)
    assert post(manager, TWO_STEP, action="disable", current=PASSWORD, otp=code).status_code == 403
    assert post(manager, "/account", action="start_2fa").status_code == 403
    assert manager.get(PREFIX + "/users").status_code == 200


def test_head_only_displays_account_forms(site, pending_member):
    member, uid = pending_member
    for path in ("/login", "/activate"):
        assert site.app.test_client().head(PREFIX + path).status_code == 200
    for path in ("/users/new", "/users/" + uid):
        assert site.client.head(PREFIX + path).status_code == 200
    assert member.head(PREFIX + "/setup").status_code == 200
    assert post(member, "/setup", password=PASSWORD, repeat=PASSWORD).status_code == 303
    assert member.head(PREFIX + "/account").status_code == 200
    start_two_step(member)
    assert member.head(PREFIX + TWO_STEP).status_code == 200
    with site.store.transaction() as db:
        assert not db.execute("SELECT 1 FROM attempts").fetchone()
        assert db.execute("SELECT factor FROM users WHERE id=?", (uid,)).fetchone()[0] == ""
