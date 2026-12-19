"""Test the example Nginx configuration against a temporary UserMgr instance."""

import json
import os
import re
import secrets
from http.cookies import SimpleCookie
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import urlencode

import pyotp
from werkzeug.serving import make_server

from usermgr import COOKIE, create_app
from usermgr.apps import reserve
from usermgr.auth import hasher
from usermgr.store import Store, keygen
from usermgr_client import register_app, trusted_identity

from .check import EXAMPLES, LOCAL, gateway


def exercise(store):
    uid, _ = store.initialize("operator")
    password, secret = secrets.token_urlsafe(32), pyotp.random_base32()
    with store.transaction() as db:
        db.execute(
            "UPDATE users SET password=?,factor=?,invitation=NULL,expires=NULL WHERE id=?",
            (hasher.hash(password), secret, uid),
        )
        tokens = {app: reserve(db, app, f"/{app}/") for app in EXAMPLES}

    def manager(origin):
        with patch.dict(os.environ):
            os.environ.pop("USERMGR_APP_PORTS", None)
            return make_server(LOCAL, 0, create_app(store, origin))

    with gateway(manager) as (origin, request):
        for app, token in tokens.items():
            result = register_app(origin, app, app.title(), f"/{app}/", token)
            assert result["status"] == "pending"
            request(f"/{app}/", 403)

        headers, page = request("/usermgr/login", 200)
        initial = SimpleCookie(headers["Set-Cookie"])[COOKIE].value
        csrf = re.search(r'name="csrf" value="([^"]+)"', page.decode())[1]
        browser = {"Cookie": f"{COOKIE}={initial}"}

        def submit(path, **data):
            headers = {
                **browser,
                "Content-Type": "application/x-www-form-urlencoded",
                "Origin": origin,
            }
            return request(path, 303, headers, urlencode({"csrf": csrf, **data}, doseq=True))[0]

        headers = submit(
            "/usermgr/login", username="operator", password=password, otp=pyotp.TOTP(secret).now()
        )
        session = SimpleCookie(headers["Set-Cookie"])[COOKIE]
        assert session["secure"] and session["httponly"] and session.value != initial
        browser["Cookie"] = f"{COOKIE}={session.value}"
        _, page = request("/usermgr/", 200, browser)
        csrf = re.search(r'name="csrf" value="([^"]+)"', page.decode())[1]
        for app in EXAMPLES:
            submit("/usermgr/apps/" + app, action="approve")
            request(f"/{app}/", 401)
            request(f"/{app}/", 403, browser)
        edit = "/usermgr/users/" + uid
        submit(edit, action="save", version=1, grant=list(EXAMPLES), role_reports="Admin")
        for app in EXAMPLES:
            spoofed = {**browser, "X-UserMgr-Id": "invalid", "X-UserMgr-Role": "Admin"}
            headers, data = request(f"/{app}/items", 200, spoofed)
            target, uri, forwarded, _ = json.loads(data)
            identity = trusted_identity(forwarded, app)
            assert identity and identity.user_id == uid
            assert identity.role == ("Admin" if app == "reports" else "User")
            assert (target, uri) == (app, "/items")
            assert "cookie" not in forwarded and "Set-Cookie" not in headers
        submit(edit, action="save", version=2, grant="reports")
        request("/documents/items", 403, browser)
        request("/reports/items", 200, browser)
        submit("/usermgr/logout")
        request("/reports/items", 401, browser)
        print("Registration, MFA sign-in, SSO, per-app roles, revocation and logout passed.")


def main():
    with TemporaryDirectory() as directory:
        root = Path(directory)
        key = root / "private" / "key"
        keygen(key)
        exercise(Store(root / "data" / "test.db", key))


if __name__ == "__main__":
    main()
