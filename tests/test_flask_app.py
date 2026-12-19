"""Exercise the reference app at its private, post-proxy WSGI boundary."""

import re
import secrets
from unittest.mock import Mock
from uuid import uuid4

import pytest

from examples.flask_app import configured_app, create_app
from usermgr_client import trusted_session

MANAGER = "https://example.test:9440"
ORIGIN = "https://example.test:9441"
BASE = ORIGIN + "/reports/"


@pytest.fixture
def reports():
    checker = Mock()
    checker.is_active.return_value = True
    app = create_app(MANAGER, checker, secrets.token_bytes(32))
    app.testing = True
    headers = {
        "X-Forwarded-Proto": "https",
        "X-Forwarded-Prefix": "/reports",
        "X-UserMgr-App": "reports",
        "X-UserMgr-Id": str(uuid4()),
        "X-UserMgr-Session": secrets.token_urlsafe(32),
        "X-UserMgr-Role": "User",
    }
    return app.test_client(), headers, checker


def csrf(page):
    return re.search(r'name="csrf" value="([^"]+)"', page.text)[1]


def choose(client, headers, token):
    return client.post(
        "/preference",
        base_url=BASE,
        headers={"Origin": ORIGIN, **headers},
        data={"csrf": token, "layout": "compact"},
    )


def test_reports_user_and_csrf(reports):
    client, headers, checker = reports
    page = client.get("/", headers=headers, base_url=BASE)
    assert page.status_code == 200
    assert 'action="/reports/preference"' in page.text
    assert MANAGER + "/usermgr/account" in page.text and MANAGER + "/usermgr/signout" in page.text
    assert "Download CSV" not in page.text
    cookie = client.get_cookie("reports_session", domain="example.test", path="/reports/")
    assert cookie.secure and cookie.http_only and cookie.same_site == "Lax" and cookie.origin_only
    assert client.get("/download", headers=headers, base_url=BASE).status_code == 403
    checker.is_active.assert_not_called()
    token = csrf(page)
    for bad in ("", "invalid", [token, token]):
        assert choose(client, headers, bad).status_code == 403
    assert choose(client, {**headers, "Origin": MANAGER}, token).status_code == 403
    result = choose(client, headers, token)
    assert result.status_code == 303 and result.location == "/reports/"
    assert 'class="compact"' in client.get("/", headers=headers, base_url=BASE).text


@pytest.mark.parametrize("field", ["X-UserMgr-Session", "X-UserMgr-Id", "X-UserMgr-Role"])
def test_stale_preferences_and_posts(reports, field):
    client, headers, _ = reports
    token = csrf(client.get("/", headers=headers, base_url=BASE))
    changed = {
        "X-UserMgr-Session": secrets.token_urlsafe(32),
        "X-UserMgr-Id": str(uuid4()),
        "X-UserMgr-Role": "Admin",
    }
    new = {**headers, field: changed[field]}
    assert choose(client, new, token).status_code == 403
    token = csrf(client.get("/", headers=headers, base_url=BASE))
    assert choose(client, headers, token).status_code == 303
    page = client.get("/", headers=new, base_url=BASE)
    assert 'class="roomy"' in page.text and csrf(page) != token
    assert choose(client, new, token).status_code == 403


def test_identity_only_from_authorizing_proxy(reports):
    client, headers, _ = reports
    private = client.application.test_client(use_cookies=False)
    for bad in (
        {"X-UserMgr-App": "documents"},
        {"X-UserMgr-Session": ""},
        {"X-Forwarded-Proto": "http"},
        {"X-Forwarded-Prefix": "/documents"},
        {"Cookie": "__Host-usermgr=unexpected"},
        {"Cookie": "__Secure-usermgr=unexpected"},
        {"Authorization": "Bearer unexpected"},
    ):
        assert private.get("/", headers={**headers, **bad}, base_url=BASE).status_code == 403
    assert client.get("/", headers=headers, base_url=BASE).status_code == 200
    assert client.get("/", base_url=BASE).status_code == 403


def test_admin_stream_and_midstream_revocation(reports):
    client, headers, checker = reports
    headers["X-UserMgr-Role"] = "Admin"
    assert 'href="/reports/download"' in client.get("/", headers=headers, base_url=BASE).text
    full = client.get("/download", headers=headers, base_url=BASE)
    assert full.status_code == 200 and full.mimetype == "text/csv"
    assert b"March" in full.data and len(full.data) == full.content_length
    checker.is_active.assert_called_with(trusted_session(headers, "reports"))
    pending = client.get("/download", headers=headers, base_url=BASE, buffered=False)
    iterator = iter(pending.response)
    assert next(iterator).startswith(b"Month,")
    checker.is_active.return_value = False
    assert list(iterator) == []
    pending.close()
    assert client.get("/download", headers=headers, base_url=BASE).status_code == 403


def test_operator_key_files(tmp_path, monkeypatch):
    monkeypatch.delenv("SSLKEYLOGFILE", raising=False)
    checker, signing = tmp_path / "recheck", tmp_path / "signing"
    checker.write_text(secrets.token_urlsafe(32) + "\n", encoding="ascii")
    signing.write_bytes(secrets.token_bytes(32))
    monkeypatch.setenv("USERMGR_ORIGIN", MANAGER)
    monkeypatch.setenv("REPORTS_RECHECK_KEY_FILE", str(checker))
    monkeypatch.setenv("REPORTS_SECRET_FILE", str(signing))
    assert configured_app().secret_key == signing.read_bytes()
    signing.write_bytes(b"")
    with pytest.raises(ValueError):
        configured_app()
