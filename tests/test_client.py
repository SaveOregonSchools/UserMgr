import ast
import io
import json
import secrets
import ssl
import sys
from dataclasses import replace
from http.client import BadStatusLine
from pathlib import Path
from unittest.mock import Mock
from uuid import uuid4

import pytest

import usermgr_client as client

ORIGIN = "https://example.test:9440"
APP = {"app_id": "reports", "name": "Reports", "path": "/reports/"}
REPLY = {**APP, "status": "pending"}
TOKEN = secrets.token_urlsafe(32)


@pytest.fixture
def connection(monkeypatch):
    # Keep these offline tests independent of host TLS debug log permissions.
    monkeypatch.delenv("SSLKEYLOGFILE", raising=False)
    factory = Mock()
    response = factory.return_value.getresponse.return_value
    response.status = 201
    response.read.return_value = json.dumps(REPLY).encode()
    monkeypatch.setattr(client, "HTTPSConnection", factory)
    return factory


def test_registration_contract(connection):
    assert client.register_app(ORIGIN, **APP, token=TOKEN) == REPLY
    args, kwargs = connection.call_args
    assert args == ("example.test", 9440)
    assert 0 < kwargs["timeout"] <= 10
    assert kwargs["context"].verify_mode == ssl.CERT_REQUIRED
    assert kwargs["context"].check_hostname
    request = connection.return_value.request
    request.assert_called_once()
    method, endpoint, payload, headers = request.call_args.args
    assert (method, endpoint) == ("POST", "/usermgr/api/register")
    assert json.loads(payload) == APP
    assert headers == {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"}
    connection.return_value.close.assert_called_once()


@pytest.mark.parametrize(
    "origin",
    [
        "http://example.test",
        "https://example.test/path",
        "https://user@example.test",
        "https://example.test?query",
        "https://example.test#fragment",
        "https://example.test:65536",
        "https://example.\ntest",
        "https://example.test\\x",
        "https://[bad]",
    ],
)
def test_invalid_origin_never_contacts_server(connection, origin):
    with pytest.raises(client.RegistrationError):
        client.register_app(origin, **APP, token=TOKEN)
    connection.assert_not_called()


@pytest.mark.parametrize(
    "change",
    [
        {"app_id": "Reports"},
        {"name": "  "},
        {"path": "/../reports/"},
        {"path": "//other/"},
        {"token": TOKEN + "\r\nInjected: header"},
    ],
)
def test_invalid_request_rejected_locally(connection, change):
    with pytest.raises(client.RegistrationError) as exc:
        client.register_app(ORIGIN, **{**APP, "token": TOKEN, **change})
    assert TOKEN not in str(exc.value)
    connection.assert_not_called()


@pytest.mark.parametrize("status", [200, 302, 307, 308, 401, 409, 500])
def test_no_redirects_or_automatic_retries(connection, status):
    conn = connection.return_value
    response = conn.getresponse.return_value
    response.status = status
    response.headers = {"Location": "https://elsewhere.test/"}
    with pytest.raises(client.RegistrationError, match=str(status)):
        client.register_app(ORIGIN, **APP, token=TOKEN)
    connection.assert_called_once()
    conn.request.assert_called_once()
    conn.close.assert_called_once()
    response.read.assert_not_called()


@pytest.mark.parametrize(
    "body",
    [
        TOKEN.encode(),
        b"{}",
        json.dumps({**REPLY, "app_id": "other"}).encode(),
        json.dumps({**REPLY, "status": "active"}).encode(),
        json.dumps(REPLY).encode() + b" " * 16384,
    ],
)
def test_unexpected_replies(connection, body):
    connection.return_value.getresponse.return_value.read.return_value = body
    with pytest.raises(client.RegistrationError) as exc:
        client.register_app(ORIGIN, **APP, token=TOKEN)
    assert TOKEN not in str(exc.value)


def test_cli_uses_stdin_and_does_not_print_secrets(connection, monkeypatch, capsys):
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "usermgr_client",
            "--origin",
            ORIGIN,
            "--app-id",
            APP["app_id"],
            "--name",
            APP["name"],
            "--path",
            APP["path"],
        ],
    )
    monkeypatch.setattr(sys, "stdin", io.StringIO(TOKEN + "\n" + TOKEN + "\n"))
    client.main()
    connection.return_value.request.side_effect = ssl.SSLCertVerificationError(TOKEN)
    with pytest.raises(SystemExit) as exc:
        client.main()
    assert exc.value.code != 0
    out, err = capsys.readouterr()
    assert "approve" in out and "TLS" in err
    assert TOKEN not in out + err


@pytest.mark.parametrize("role", ["User", "Admin"])
def test_identity_requires_all_trusted_fields_and_exact_app(role):
    user_id = str(uuid4())
    headers = {"X-UserMgr-Id": user_id, "x-usermgr-role": role, "X-UserMgr-App": "reports"}
    assert client.trusted_identity(headers, "reports") == client.Identity(user_id, role, "reports")
    assert client.trusted_identity(headers, "other") is None
    for missing in headers:
        incomplete = headers.copy()
        del incomplete[missing]
        assert client.trusted_identity(incomplete, "reports") is None
    for update in [
        {"X-UserMgr-Id": "invalid"},
        {"X-UserMgr-Id": "00000000-0000-0000-0000-000000000000"},
        {"X-UserMgr-Role": "Admin"},
        {"x-usermgr-role": "User, Admin"},
        {"x-usermgr-role": "Owner"},
        {"X-UserMgr-App": "reports, other"},
    ]:
        assert client.trusted_identity({**headers, **update}, "reports") is None


def test_single_file_client_parses_on_python_310():
    source = Path(client.__file__).read_text(encoding="utf-8")
    ast.parse(source, feature_version=(3, 10))


@pytest.fixture
def identity():
    return client.SessionIdentity(str(uuid4()), "Admin", "reports", secrets.token_urlsafe(32))


def test_session_checks_all_fields_and_preserves_stateless_clients(identity):
    headers = {
        "X-UserMgr-Id": identity.user_id,
        "X-UserMgr-App": identity.app_id,
        "X-UserMgr-Role": identity.role,
        "x-usermgr-session": identity.session_id,
    }
    assert client.trusted_session(headers, "reports") == identity
    assert client.trusted_session(headers, "other") is None
    assert client.trusted_identity(headers, "reports") == client.Identity(
        identity.user_id, "Admin", "reports"
    )
    for key in headers:
        incomplete = headers.copy()
        del incomplete[key]
        assert client.trusted_session(incomplete, "reports") is None
        duplicate = {**headers, key.upper(): headers[key]}
        assert client.trusted_session(duplicate, "reports") is None
    for bad in [
        "",
        None,
        identity.session_id.encode(),
        identity.session_id[:-1],
        identity.session_id + "\n",
        identity.session_id + ", fake",
        "!" * 43,
    ]:
        assert client.trusted_session({**headers, "x-usermgr-session": bad}, "reports") is None


def test_revalidation_contract_and_no_cached_success(connection, identity):
    key = secrets.token_urlsafe(32)
    checker = client.Revalidator(ORIGIN, "reports", key)
    assert key not in repr(checker)
    conn = connection.return_value
    response = conn.getresponse.return_value
    response.status = 204
    response.getheader.return_value = "active"
    assert checker.is_active(identity)
    args, kwargs = connection.call_args
    assert args == ("example.test", 9440)
    assert 0 < kwargs["timeout"] <= 3
    assert kwargs["context"].check_hostname
    assert kwargs["context"].verify_mode == ssl.CERT_REQUIRED
    method, path, body, headers = conn.request.call_args.args
    assert (method, path) == ("POST", "/usermgr/api/revalidate")
    assert headers == {"Content-Type": "application/json", "Authorization": f"Bearer {key}"}
    assert json.loads(body) == {
        "user_id": identity.user_id,
        "app_id": "reports",
        "role": "Admin",
        "session_id": identity.session_id,
    }
    response.getheader.assert_called_once_with("X-UserMgr-Result")
    response.status = 403
    assert not checker.is_active(identity)
    assert conn.request.call_count == conn.close.call_count == 2


@pytest.mark.parametrize(
    "status,result",
    [
        (200, "active"),
        (204, None),
        (204, "Active"),
        (204, "active, active"),
        (204, "inactive"),
        (307, "active"),
        (401, "active"),
        (403, "active"),
        (503, "active"),
    ],
)
def test_revalidation_denies_redirects_and_unexpected_responses(
    connection, identity, status, result
):
    conn = connection.return_value
    response = conn.getresponse.return_value
    response.status = status
    response.getheader.return_value = result
    assert not client.Revalidator(ORIGIN, "reports", TOKEN).is_active(identity)
    connection.assert_called_once()
    conn.request.assert_called_once()
    conn.close.assert_called_once()


@pytest.mark.parametrize("failure", [ssl.SSLCertVerificationError, TimeoutError, BadStatusLine])
def test_revalidation_denies_on_transport_failure(connection, identity, failure, capsys):
    conn = connection.return_value
    conn.getresponse.side_effect = failure(TOKEN)
    assert not client.Revalidator(ORIGIN, "reports", TOKEN).is_active(identity)
    conn.request.assert_called_once()
    conn.close.assert_called_once()
    assert capsys.readouterr() == ("", "")


def test_revalidation_rejects_untrusted_configuration_or_identity_locally(connection, identity):
    for origin, app_id, key in [
        ("http://example.test", "reports", TOKEN),
        (ORIGIN + "/path", "reports", TOKEN),
        (ORIGIN, "Reports", TOKEN),
        (ORIGIN, "reports", TOKEN + "\r\n"),
        (ORIGIN, "reports", ""),
    ]:
        with pytest.raises(ValueError) as exc:
            client.Revalidator(origin, app_id, key)
        assert TOKEN not in str(exc.value)
    checker = client.Revalidator(ORIGIN, "reports", TOKEN)
    for invalid in [
        None,
        client.Identity(identity.user_id, "Admin", "reports"),
        replace(identity, user_id="fake"),
        replace(identity, role="Manager"),
        replace(identity, app_id="documents"),
        replace(identity, session_id="fake"),
    ]:
        assert not checker.is_active(invalid)
    connection.assert_not_called()
