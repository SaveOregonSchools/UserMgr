"""UserMgr app integration. Requires only Python's standard library.

Run registration from a trusted setup process. The one-time token is never
needed by the running app. See trusted_identity() for proxy requirements.
"""

import argparse
import getpass
import json
import re
import ssl
import sys
import warnings
from collections.abc import Mapping
from dataclasses import dataclass
from http.client import HTTPException, HTTPSConnection
from urllib.parse import urlsplit
from uuid import UUID

_APP_ID = re.compile(r"[a-z][a-z0-9-]{1,47}")


class RegistrationError(Exception):
    """Registration failed or could not be confirmed. Safe to show operators."""


def _destination(origin: str) -> tuple[str, int]:
    if re.fullmatch(r"https://(?:[a-zA-Z0-9.-]+|\[[0-9a-fA-F:.]+\])(?::[0-9]{1,5})?/?", origin):
        try:
            url = urlsplit(origin)
            if url.hostname and url.port != 0:
                return url.hostname, url.port or 443
        except ValueError:
            pass
    raise RegistrationError("Supply a trusted HTTPS origin such as https://host.example.")


def register_app(origin: str, app_id: str, name: str, path: str, token: str) -> dict:
    """Submit one registration for approval at a preconfigured UserMgr origin.

    Keep the origin under operator control. Never accept it from a browser.
    If the response is lost, check the registry before issuing another token.
    """
    host, port = _destination(origin)
    if not _APP_ID.fullmatch(app_id) or not re.fullmatch(r"/[a-z0-9][a-z0-9_-]{0,63}/", path):
        raise RegistrationError("Check the app ID and top-level path against the invitation.")
    name = name.strip()
    if not 1 <= len(name) <= 80 or not name.isprintable():
        raise RegistrationError("The name must contain 1 to 80 printable characters.")
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        raise RegistrationError("Check the one-time registration token.")

    payload = {"app_id": app_id, "name": name, "path": path}
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {token}"}
    try:
        # A single direct request. Never forward the token on a redirect.
        conn = HTTPSConnection(host, port, timeout=10, context=ssl.create_default_context())
        try:
            conn.request("POST", "/usermgr/api/register", json.dumps(payload).encode(), headers)
            response = conn.getresponse()
            if response.status != 201:
                raise RegistrationError(f"UserMgr rejected registration (HTTP {response.status}).")
            data = response.read(16385)
        finally:
            conn.close()
    except ssl.SSLError:
        raise RegistrationError("TLS failed. Check the UserMgr hostname and certificate.") from None
    except OSError, HTTPException, ValueError:
        raise RegistrationError(
            "Connection failed. Check the UserMgr registry before retrying."
        ) from None

    try:
        if len(data) <= 16384:
            result = json.loads(data)
            if result == {**payload, "status": "pending"}:
                return result
    except ValueError, RecursionError:
        pass
    raise RegistrationError("Unexpected response. Check the UserMgr registry before retrying.")


@dataclass(frozen=True)
class Identity:
    user_id: str
    role: str
    app_id: str


def trusted_identity(headers: Mapping[str, str], app_id: str) -> Identity | None:
    """Read a request authenticated by the trusted UserMgr reverse proxy.

    Header values alone cannot establish authenticity. The backend must only
    accept connections from the proxy, which must overwrite all three headers
    after successful authorization. Pass a fixed expected app ID from config.
    Deny the request if this returns None. Check each request independently.
    """
    fields = {}
    for key, value in headers.items():
        key = key.lower()
        if key in ("x-usermgr-id", "x-usermgr-app", "x-usermgr-role"):
            if key in fields or not isinstance(value, str):
                return None
            fields[key] = value
    if not _APP_ID.fullmatch(app_id) or fields.get("x-usermgr-app") != app_id:
        return None
    role = fields.get("x-usermgr-role")
    if role not in ("User", "Admin"):
        return None
    user_id = fields.get("x-usermgr-id", "")
    try:
        uid = UUID(user_id)
    except ValueError:
        return None
    if not uid.int or str(uid) != user_id:
        return None
    return Identity(user_id, role, app_id)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Register an application with UserMgr for approval."
    )
    parser.add_argument("--origin", required=True, help="UserMgr HTTPS origin, without a path")
    parser.add_argument("--app-id", required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--path", required=True, help="Top-level application path, e.g. /reports/")
    args = parser.parse_args()
    try:
        if sys.stdin.isatty():
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                token = getpass.getpass("One-time UserMgr registration token: ")
        else:
            token = sys.stdin.readline(256).rstrip("\r\n")
        register_app(args.origin, args.app_id, args.name, args.path, token)
    except RegistrationError as exc:
        parser.error(str(exc))
    except getpass.GetPassWarning, EOFError, OSError:
        parser.error("Cannot read the token privately. Use a terminal or pipe it through stdin.")
    print("Registration submitted. A UserMgr administrator must approve the application.")


if __name__ == "__main__":
    main()
