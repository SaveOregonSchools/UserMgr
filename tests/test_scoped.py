"""The manager and trusted apps can use separate HTTPS ports on a single host."""

import json
import re
import secrets
from concurrent.futures import ThreadPoolExecutor
from http.cookies import SimpleCookie

import pyotp
import pytest

from usermgr import COOKIE, IDLE, SCOPED_COOKIE, create_app
from usermgr.apps import reserve
from usermgr.auth import hasher
from usermgr.store import Problem, Store, digest, keygen, now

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


def scoped_client(store, monkeypatch, ports=PORTS):
    monkeypatch.setenv("USERMGR_APP_PORTS", json.dumps(ports))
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


def check(client, app_id, path, raw, base=ORIGIN, *, suffix="items"):
    # Browser sends only the matching path cookie. The reverse proxy passes
    # that value to an internal endpoint using the trusted manager Host.
    proxy = client.application.test_client(use_cookies=False)
    return proxy.get(
        "/internal/check/" + app_id,
        base_url=base,
        headers={"Cookie": f"{SCOPED_COOKIE}={raw}", "X-Original-URI": path + suffix},
    )


def landing(client, app_id):
    path = f"/{app_id}/"
    scoped = cookie(client, path)
    return check(client, app_id, path, scoped.value if scoped else "", suffix="")


def sign_in(client, password, otp, **fields):
    first = client.get(UI + "login")
    assert paths(first) == {UI} and 'name="otp"' not in first.text
    initial = cookie(client).value
    challenge = submit(client, "login", username="tester", password=password, **fields)
    assert challenge.status_code == 303 and challenge.location == UI + "login/code"
    assert paths(challenge) == {UI}
    pending = cookie(client).value
    assert pending != initial
    # Even a manually forwarded manager cookie cannot authorize an app yet.
    assert check(client, "reports", "/reports/", pending).status_code == 401
    assert not paths(client.get(UI + "launch/reports"))
    page = client.get(challenge.location)
    assert page.status_code == 200 and 'name="otp"' in page.text
    assert 'name="password"' not in page.text and password not in page.text
    assert digest("form/" + pending) in page.text
    result = submit(client, "login/code", otp=otp)
    assert result.status_code == 303 and paths(result) == {UI, *PORTS}
    assert cookie(client).value not in (initial, pending)
    return result


def test_new_app_after_login_uses_the_same_session(signed_in, store, monkeypatch):
    client, _ = signed_in
    original = cookie(client).value
    existing = landing(client, "reports").headers["X-UserMgr-Session"]
    with store.transaction() as db:
        before = db.execute("SELECT digest,user_id,created,expires FROM sessions").fetchall()
        uid = before[0]["user_id"]

    # Restart only the server. The browser keeps its original cookie jar.
    ports = {**PORTS, "/calendar/": 9443}
    client.application = scoped_client(store, monkeypatch, ports).application
    assert landing(client, "calendar").status_code == 403
    registration = submit(
        client, "apps", method="manual", name="Calendar", path="/calendar/", app_id="calendar"
    )
    assert registration.status_code == 303
    launch = UI + "launch/calendar"
    assert client.get(launch).status_code == 403
    assert submit(client, "apps/calendar", action="approve").status_code == 303
    denied = client.get(launch)
    assert denied.status_code == 403 and not paths(denied)
    assert (
        submit(
            client,
            "users/" + uid,
            action="save",
            version=1,
            grant=["documents", "reports", "calendar"],
            role_calendar="Admin",
        ).status_code
        == 303
    )
    assert cookie(client, "/calendar/") is None
    assert landing(client, "calendar").status_code == 401
    response = client.get(launch)
    assert response.status_code == 303 and response.location == f"https://{HOST}:9443/calendar/"
    assert paths(response) == {"/calendar/"}
    assert cookie(client, "/calendar/").value == original == cookie(client).value
    assert original not in response.text and original not in response.location
    result = landing(client, "calendar")
    assert result.status_code == 204 and result.headers["X-UserMgr-Role"] == "Admin"
    assert result.headers["X-UserMgr-Session"] != existing
    assert landing(client, "reports").headers["X-UserMgr-Session"] == existing
    with store.transaction() as db:
        after = db.execute("SELECT digest,user_id,created,expires FROM sessions").fetchall()
        assert [tuple(r) for r in after] == [tuple(r) for r in before]


@pytest.mark.parametrize("handoff", [False, True])
def test_missing_cookie_repair_preserves_login_binding(signed_in, handoff):
    client, _ = signed_in
    headers = landing(client, "documents").headers
    identity = headers["X-UserMgr-Session"]
    key = secrets.token_urlsafe(32)
    client.application.config["RECHECK_HASHES"] = {"documents": digest(key)}
    client.delete_cookie(SCOPED_COOKIE, domain=HOST, path="/documents/")
    assert landing(client, "documents").status_code == 401
    result = client.get(UI + "launch/documents" + ("?handoff=1" if handoff else ""))
    assert result.status_code == (200 if handoff else 303)
    assert paths(result) == {"/documents/"}
    assert cookie(client, "/documents/").value == cookie(client).value
    recheck = client.application.test_client(use_cookies=False).post(
        UI + "api/revalidate",
        headers={"Authorization": "Bearer " + key},
        json={
            "user_id": headers["X-UserMgr-Id"],
            "app_id": "documents",
            "role": "User",
            "session_id": identity,
        },
    )
    assert recheck.status_code == 204
    assert landing(client, "documents").headers["X-UserMgr-Session"] == identity


def test_blocked_delivery_stops_automatic_redirects_even_across_restart(
    signed_in, store, monkeypatch
):
    client, _ = signed_in
    login = cookie(client).value
    launch = UI + "launch/reports"
    assert not paths(client.head(launch))
    assert client.get(launch).status_code == 303
    client.application = scoped_client(store, monkeypatch).application
    # Even a valid asset request is not proof that the landing page opened.
    assert check(client, "reports", "/reports/", login).status_code == 204
    for suffix in ("", "?handoff=1", "?next=https://other.example.test/"):
        client.delete_cookie(SCOPED_COOKIE, domain=HOST, path="/reports/")
        assert landing(client, "reports").status_code == 401
        assert landing(client, "documents").status_code == 204
        page = client.get(launch + suffix)
        assert page.status_code == 200 and not page.location and "Refresh" not in page.headers
        assert paths(page) == {"/reports/"} and "no-store" in page.headers["Cache-Control"]
        assert "refresh" not in page.text.lower() and "cookie" in page.text.lower()
        assert f'href="https://{HOST}:9442/reports/"' in page.text
        assert login not in page.text and "other.example.test" not in page.text
    assert landing(client, "reports").status_code == 204
    assert client.get(launch).status_code == 303


def test_concurrent_launches_are_bounded_per_login(signed_in, store, monkeypatch):
    client, _ = signed_in
    other_worker = scoped_client(store, monkeypatch)
    launch = UI + "launch/documents"
    other_worker.set_cookie(SCOPED_COOKIE, cookie(client).value, domain=HOST, path=UI, secure=True)
    with ThreadPoolExecutor(max_workers=2) as pool:
        requests = [pool.submit(c.get, launch) for c in (client, other_worker)]
        assert sorted(job.result().status_code for job in requests) == [200, 303]
    second = scoped_client(store, monkeypatch)
    raw = secrets.token_urlsafe(32)
    with store.transaction() as db:
        db.execute(
            "INSERT INTO sessions SELECT ?,user_id,created,seen,expires,NULL FROM sessions",
            (digest(raw),),
        )
    second.set_cookie(SCOPED_COOKIE, raw, domain=HOST, path=UI, secure=True)
    assert second.get(launch).status_code == 303
    assert landing(second, "documents").status_code == 204
    assert client.get(launch).status_code == 200
    assert landing(client, "documents").status_code == 204
    assert client.get(launch).status_code == 303


def test_no_manager_cookie_cannot_bootstrap_from_an_app(signed_in):
    client, _ = signed_in
    client.delete_cookie(SCOPED_COOKIE, domain=HOST, path=UI)
    result = client.get(UI + "launch/documents?handoff=1")
    assert result.location == UI + "login?app=documents"
    assert paths(result) == {UI}
    assert client.get(result.location).status_code == 200


@pytest.mark.parametrize(
    ("operation", "status"),
    [
        ("UPDATE users SET enabled=0", 303),
        ("DELETE FROM sessions", 303),
        ("UPDATE sessions SET expires=0", 303),
        ("UPDATE sessions SET seen=?", 303),
        ("UPDATE sessions SET setup_secret='pending'", 303),
        ("UPDATE apps SET status='disabled' WHERE id='reports'", 403),
        ("DELETE FROM grants WHERE app_id='reports'", 403),
    ],
)
def test_recovery_rechecks_authorization_each_time(signed_in, store, operation, status):
    client, _ = signed_in
    launch = UI + "launch/reports"
    assert client.get(launch).status_code == 303
    with store.transaction() as db:
        db.execute(operation, (now() - IDLE,) if "?" in operation else ())
    assert landing(client, "reports").status_code in (401, 403)
    client.delete_cookie(SCOPED_COOKIE, domain=HOST, path="/reports/")
    for url in (launch, launch + "?handoff=1"):
        response = client.get(url)
        assert response.status_code == status
        assert not paths(response)
        if status == 303:
            assert response.location == UI + "login?app=reports"
        assert cookie(client, "/reports/") is None


def test_scoped_login_only_distributes_to_grants_and_logout_resets_recovery(store, monkeypatch):
    uid, _ = store.initialize("tester")
    password, factor = secrets.token_urlsafe(24), pyotp.random_base32()
    with store.transaction() as db:
        db.execute(
            "UPDATE users SET password=?,factor=?,invitation=NULL,expires=NULL",
            (hasher.hash(password), factor),
        )
        for app_id in ("reports", "documents"):
            reserve(db, app_id, "/" + app_id + "/", app_id)
        db.execute("UPDATE apps SET status='active'")
        db.execute("INSERT INTO grants VALUES(?,'reports','User')", (uid,))
    client = scoped_client(store, monkeypatch)
    client.set_cookie(SCOPED_COOKIE, "stale", domain=HOST, path="/documents/", secure=True)

    def login(step):
        sign_in(client, password, pyotp.TOTP(factor).at(step))
        return cookie(client).value

    at = now()
    first = login(at)
    assert cookie(client, "/reports/").value == first
    assert cookie(client, "/documents/") is None
    assert client.get(UI + "launch/documents").status_code == 403
    assert (
        submit(
            client, "users/" + uid, action="save", version=1, grant=["reports", "documents"]
        ).status_code
        == 303
    )
    assert paths(client.get(UI + "launch/documents")) == {"/documents/"}
    bound = landing(client, "documents").headers["X-UserMgr-Session"]
    assert client.get(UI + "launch/documents").status_code == 303
    assert paths(submit(client, "logout")) == {UI, *PORTS}
    assert all(cookie(client, path) is None for path in (UI, *PORTS))
    with store.transaction() as db:
        assert db.execute("SELECT count(*) FROM pending_launches").fetchone()[0] == 0
    second = login(at + 30)
    assert second != first
    assert check(client, "documents", "/documents/", first).status_code == 401
    assert client.get(UI + "launch/documents").status_code == 303
    assert landing(client, "documents").headers["X-UserMgr-Session"] != bound


def test_single_origin_does_not_issue_path_cookies_or_wait_for_delivery(
    signed_in, store, monkeypatch
):
    original, _ = signed_in
    monkeypatch.delenv("USERMGR_APP_PORTS", raising=False)
    client = create_app(store, ORIGIN).test_client()
    client.set_cookie(COOKIE, cookie(original).value, domain=HOST, secure=True)
    for _ in range(3):
        response = client.get(UI + "launch/reports", base_url=ORIGIN)
        assert response.status_code == 303 and response.location == "/reports/"
        assert "Set-Cookie" not in response.headers


def test_enrollment_and_global_signout(store, monkeypatch):
    _, code = store.initialize("tester")
    client = scoped_client(store, monkeypatch)
    assert paths(client.get(UI + "activate")) == {UI}
    activation = submit(client, "activate", username="tester", code=code)
    assert paths(activation) == {UI}
    pending = cookie(client).value
    assert not paths(client.get(UI + "launch/reports"))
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
    # No apps are registered or granted yet. Only deletion headers may go to their paths.
    assert all(cookie(client, path) is None for path in PORTS)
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
    response = sign_in(client, password, pyotp.TOTP(factor).now(), app="documents")
    return client, response


def test_tab_setting_only_changes_app_links(signed_in):
    client, _ = signed_in
    session = cookie(client).value
    home = client.get(UI).text
    assert home.count('target="_blank"') == home.count('rel="noopener"') == 2
    for app_id in ("documents", "reports"):
        assert f'href="{UI}launch/{app_id}"' in home
    saved = submit(client, "account", action="preferences")
    assert saved.status_code == 303 and not paths(saved)
    assert 'target="_blank"' not in client.get(UI).text
    assert all(cookie(client, path).value == session for path in (UI, *PORTS))
    assert client.get(UI + "launch/reports").location == f"https://{HOST}:9442/reports/"
    assert landing(client, "reports").status_code == 204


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
    assert landing(client, "documents").status_code == 204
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
    launch = client.get(UI + "launch/previous")
    assert launch.status_code == 403 and not paths(launch)
    assert check(client, "previous", "/previous/", cookie(client).value).status_code == 403
    assert submit(client, "apps/previous", action="disable").status_code == 303
    assert submit(client, "apps/previous", action="enable").status_code == 400
