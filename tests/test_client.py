import io
import json
import secrets
import ssl
import sys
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
