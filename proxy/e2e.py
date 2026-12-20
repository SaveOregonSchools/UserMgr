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

from examples.flask_app import create_app as create_reports
from usermgr import COOKIE, create_app
from usermgr.apps import reserve
from usermgr.auth import hasher
from usermgr.store import Store, digest, keygen
from usermgr_client import Revalidator, register_app, trusted_session

from .check import EXAMPLES, LOCAL, gateway


def exercise(store):
    uid, _ = store.initialize("operator")
    check_key = secrets.token_urlsafe(32)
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
            os.environ["USERMGR_RECHECK_HASHES"] = json.dumps({"reports": digest(check_key)})
            return make_server(LOCAL, 0, create_app(store, origin))

    def reports(origin):
        check = Revalidator(origin, "reports", check_key)
        app = create_reports(origin, check, secrets.token_bytes(32))
        return make_server(LOCAL, 0, app)

    with gateway(manager, reports_factory=reports) as (origin, request):
        for app, token in tokens.items():
            result = register_app(origin, app, app.title(), f"/{app}/", token)
            assert result["status"] == "pending"
            request(f"/{app}/", 403)

        headers, page = request("/usermgr/login", 200)
        assert b'name="otp"' not in page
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

        headers = submit("/usermgr/login", username="operator", password=password)
        assert headers["Location"] == "/usermgr/login/code"
        pending = SimpleCookie(headers["Set-Cookie"])[COOKIE].value
        assert pending != initial
        browser["Cookie"] = f"{COOKIE}={pending}"
        request("/usermgr/apps", 303, browser)
        _, page = request("/usermgr/login/code", 200, browser)
        assert b'name="otp"' in page and b'name="password"' not in page
        csrf = re.search(r'name="csrf" value="([^"]+)"', page.decode())[1]
        headers = submit("/usermgr/login/code", otp=pyotp.TOTP(secret).now())
        session = SimpleCookie(headers["Set-Cookie"])[COOKIE]
        assert session["secure"] and session["httponly"] and session.value not in (initial, pending)
        browser["Cookie"] = f"{COOKIE}={session.value}"
        _, page = request("/usermgr/", 200, browser)
        csrf = re.search(r'name="csrf" value="([^"]+)"', page.decode())[1]
        for app in EXAMPLES:
            submit("/usermgr/apps/" + app, action="approve")
            request(f"/{app}/", 401)
            request(f"/{app}/", 403, browser)
        edit = "/usermgr/users/" + uid
        submit(edit, action="save", version=1, grant=list(EXAMPLES), role_reports="Admin")
        spoofed = {
            **browser,
            "X-UserMgr-Id": "invalid",
            "X-UserMgr-Role": "Admin",
            "X-UserMgr-Session": "spoofed",
            "Authorization": "Bearer untrusted",
        }
        headers, data = request("/documents/items", 200, spoofed)
        target, uri, forwarded, _ = json.loads(data)
        identity = trusted_session(forwarded, "documents")
        assert identity and identity.user_id == uid and identity.role == "User"
        assert (target, uri) == ("documents", "/items")
        assert "cookie" not in forwarded and "Set-Cookie" not in headers

        headers, page = request("/reports/", 200, spoofed)
        assert b"Download CSV" in page and session.value.encode() not in page
        ui = SimpleCookie(headers["Set-Cookie"])["reports_session"]
        assert ui["path"] == "/reports/" and ui["secure"] and ui["httponly"]
        assert ui["samesite"] == "Lax" and len(headers.get_all("Set-Cookie")) == 1
        token = re.search(r'name="csrf" value="([^"]+)"', page.decode())[1]
        form = {
            **spoofed,
            "Cookie": browser["Cookie"] + "; unrelated=private; reports_session=" + ui.value,
            "Content-Type": "application/x-www-form-urlencoded",
            "Origin": origin,
        }
        preference = urlencode({"csrf": token, "layout": "compact"})
        request("/reports/preference", 403, form, "layout=compact")
        headers, _ = request("/reports/preference", 303, form, preference)
        assert headers["Location"] == "/reports/"
        updated = SimpleCookie(headers["Set-Cookie"])["reports_session"]
        form["Cookie"] = browser["Cookie"] + "; reports_session=" + updated.value
        assert b'class="compact"' in request("/reports/", 200, form)[1]
        assert request("/reports/download", 200, form)[1].endswith(b"March,41\r\n")

        # Remove the Documents grant and demote Reports while the old tab is open.
        submit(edit, action="save", version=2, grant="reports")
        request("/documents/items", 403, browser)
        request("/reports/download", 403, spoofed)
        request("/reports/preference", 403, form, preference)
        page = request("/reports/", 200, form)[1]
        assert b"Download CSV" not in page and b'class="roomy"' in page
        request("/usermgr/signout", 200, browser)
        submit("/usermgr/logout")
        request("/reports/", 401, form)
        print("Registration, MFA, SSO, app cookies, CSRF, downloads, revocation and logout passed.")


def main():
    with TemporaryDirectory() as directory:
        root = Path(directory)
        key = root / "private" / "key"
        keygen(key)
        exercise(Store(root / "data" / "test.db", key))


if __name__ == "__main__":
    main()
