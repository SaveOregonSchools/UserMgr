"""Check the original schema, private key setup and account handoff."""

import json
import os
import re
import secrets
import sys
from contextlib import closing

import pyotp
import pytest

from usermgr import COOKIE, create_app
from usermgr.__main__ import check, main
from usermgr.apps import reserve
from usermgr.auth import hasher
from usermgr.recheck import parse_hashes
from usermgr.store import SCHEMA, Problem, Store, create_user, digest, keygen, new_file, now
from usermgr_client import Identity, trusted_identity, trusted_session

ORIGIN = "https://example.test"


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "[]",
        "null",
        "{",
        '{"reports":"wrong"}',
        '{"reports":false}',
        json.dumps({"internal": digest("a")}),
        json.dumps({"Reports": digest("a")}),
        json.dumps({"reports": digest("a"), "documents": digest("a")}),
        f'{{"reports":"{digest("a")}","reports":"{digest("b")}"}}',
    ],
)
def test_invalid_recheck_configuration(raw):
    with pytest.raises(Problem, match="USERMGR_RECHECK_HASHES"):
        parse_hashes(raw)


def test_private_key_command(monkeypatch, tmp_path, capsys):
    path = tmp_path / "private" / "reports.key"
    monkeypatch.setattr(sys, "argv", ["usermgr", "recheck-key", "reports", str(path)])
    monkeypatch.delenv("USERMGR_KEY_FILE", raising=False)
    if os.name == "posix":
        # The CLI sets a restrictive process umask. Leave the test runner unchanged.
        monkeypatch.setattr(os, "umask", lambda _mask: None)
    main()
    key = path.read_text("ascii")
    assert re.fullmatch("[A-Za-z0-9_-]{43}", key)
    if os.name == "posix":
        assert path.stat().st_mode & 0o077 == 0
    out, err = capsys.readouterr()
    assert key not in out + err
    assert parse_hashes(out) == {"reports": digest(key)}
    with pytest.raises(SystemExit):
        main()
    assert path.read_text("ascii") == key
    assert key not in "".join(capsys.readouterr())


def test_upgrade_preserves_existing_sessions_and_legacy_clients(tmp_path, monkeypatch):
    monkeypatch.delenv("USERMGR_RECHECK_HASHES", raising=False)
    monkeypatch.delenv("USERMGR_APP_PORTS", raising=False)
    key = tmp_path / "keys" / "master.key"
    keygen(key)
    store = Store(tmp_path / "data" / "users.db", key)
    new_file(store.path)
    raw = secrets.token_urlsafe(32)
    password, factor = secrets.token_urlsafe(24), pyotp.random_base32()
    with closing(store.open(init=True)) as db, db:
        db.executescript("BEGIN IMMEDIATE;\n" + SCHEMA)
        assert not db.execute("SELECT 1 FROM sqlite_master WHERE name='app_sessions'").fetchone()
        uid, _ = create_user(db, "example")
        db.execute(
            "UPDATE users SET password=?,factor=?,invitation=NULL,expires=NULL",
            (hasher.hash(password), factor),
        )
        reserve(db, "reports", "/reports/", "Reports")
        db.execute("UPDATE apps SET status='active'")
        db.execute("INSERT INTO grants VALUES(?,'reports','User')", (uid,))
        at = now()
        db.execute(
            "INSERT INTO sessions VALUES(?,?,?,?,?,NULL)", (digest(raw), uid, at, at, at + 3600)
        )

    handles = set()
    for _ in range(2):
        app = create_app(store, ORIGIN)
        client = app.test_client()
        client.set_cookie(COOKIE, raw, domain="example.test", secure=True)
        home = client.get("/usermgr/", base_url=ORIGIN)
        assert 'href="/usermgr/launch/reports"' in home.text and 'target="_blank"' in home.text
        result = client.get(
            "/internal/check/reports", base_url=ORIGIN, headers={"X-Original-URI": "/reports/"}
        )
        assert result.status_code == 204
        assert trusted_identity(result.headers, "reports") == Identity(uid, "User", "reports")
        handles.add(trusted_session(result.headers, "reports").session_id)
    assert len(handles) == 1
    check(store)
    # A link in a connected app may request confirmation, never perform a GET logout.
    assert client.get("/usermgr/logout", base_url=ORIGIN).status_code == 405
    page = client.get("/usermgr/signout", base_url=ORIGIN)
    assert page.status_code == 200 and b'action="/usermgr/logout"' in page.data
    assert client.post("/usermgr/logout", base_url=ORIGIN).status_code == 403
    assert client.get("/usermgr/account", base_url=ORIGIN).status_code == 200
    token = re.search(r'name="csrf" value="([^"]+)"', page.text)[1]
    done = client.post(
        "/usermgr/logout", base_url=ORIGIN, data={"csrf": token}, headers={"Origin": ORIGIN}
    )
    assert done.status_code == 303
    assert client.get("/usermgr/account", base_url=ORIGIN).status_code == 303
    with store.transaction() as db:
        assert db.execute("SELECT count(*) FROM app_sessions").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM grants").fetchone()[0] == 1
        assert db.execute("PRAGMA user_version").fetchone()[0] == 1

    # Even a regular user's original authenticator remains mandatory until they opt out.
    login = "/usermgr/login"
    page = client.get(login, base_url=ORIGIN)
    token = re.search(r'name="csrf" value="([^"]+)"', page.text)[1]
    form = {"csrf": token, "username": "example", "password": password}
    options = {"base_url": ORIGIN, "headers": {"Origin": ORIGIN}}
    challenge = client.post(login, data=form, **options)
    assert challenge.status_code == 303 and challenge.location == "/usermgr/login/code"
    assert client.get("/usermgr/account", base_url=ORIGIN).status_code == 303
    page = client.get(challenge.location, base_url=ORIGIN)
    new_token = re.search(r'name="csrf" value="([^"]+)"', page.text)[1]
    assert new_token != token and password not in page.text
    form = {"csrf": new_token, "otp": pyotp.TOTP(factor).now()}
    assert client.post(challenge.location, data=form, **options).status_code == 303
    assert client.get("/usermgr/account", base_url=ORIGIN).status_code == 200
