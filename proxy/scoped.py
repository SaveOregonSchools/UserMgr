"""Exercise scoped-cookie recovery through two temporary HTTPS listeners."""

import json
import os
import re
import secrets
import socket
from contextlib import ExitStack, closing
from http.client import HTTPSConnection
from http.cookiejar import CookieJar
from http.server import HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import urlencode
from urllib.request import Request

import pyotp
from werkzeug.serving import make_server

from usermgr import SCOPED_COOKIE, create_app
from usermgr.apps import reserve
from usermgr.auth import hasher
from usermgr.store import Store, keygen
from usermgr_client import register_app, trusted_session

from .check import HERE, LOCAL, Example, certificate, run_nginx, serve


def gateway(stack, root, manager, edge, reports):
    backend = HTTPServer((LOCAL, 0), Example)
    backend.target = "reports"
    port = serve(stack, backend)
    authority = f"{LOCAL}:{edge}"
    (root / "app.conf").write_bytes((HERE / "app.conf").read_bytes())
    (root / "site.conf").write_text(f"""
        ssl_certificate fullchain.pem;
        ssl_certificate_key privkey.pem;
        map $request_method $usermgr_allowed_method {{ default 0; GET 1; }}
        server {{
            listen {authority} ssl;
            location /usermgr/ {{
                proxy_pass http://{LOCAL}:{manager.server_port};
                proxy_set_header Host $http_host;
                proxy_set_header X-Forwarded-Proto https;
            }}
            location / {{ return 404; }}
        }}
        server {{
            listen {LOCAL}:{reports} ssl;
            location /reports/ {{
                include app.conf;
                proxy_pass http://{LOCAL}:{port}/;
            }}
            location = /_usermgr_check {{
                internal;
                proxy_pass http://{LOCAL}:{manager.server_port}/internal/check/reports;
                proxy_pass_request_headers off;
                proxy_pass_request_body off;
                proxy_set_header Content-Length "";
                proxy_set_header Host {authority};
                proxy_set_header X-Forwarded-Proto https;
                proxy_set_header X-Original-URI $request_uri;
                proxy_set_header Cookie $http_cookie;
            }}
            location @usermgr_sign_in {{
                return 302 https://{authority}/usermgr/launch/reports;
            }}
            location / {{ return 404; }}
        }}
    """)
    run_nginx(stack, root, edge)


def exercise(store, uid, manager, origin, ports):
    password, secret = secrets.token_urlsafe(32), pyotp.random_base32()
    with store.transaction() as db:
        db.execute(
            "UPDATE users SET password=?,factor=?,invitation=NULL,expires=NULL WHERE id=?",
            (hasher.hash(password), secret, uid),
        )
    jar = CookieJar()
    target = f"https://{LOCAL}:{ports['/reports/']}/reports/"
    launch = origin + "/usermgr/launch/reports"

    def request(url, status, *, reject=False, **form):
        # Follow redirects explicitly so each request and its cookie path are checked.
        req = Request(url, headers={"Accept": "text/html"})
        if form:
            req.data = urlencode(form).encode()
            req.add_header("Content-Type", "application/x-www-form-urlencoded")
            req.add_header("Origin", origin)
        jar.add_cookie_header(req)
        with closing(HTTPSConnection(req.host, timeout=5)) as conn:
            conn.request(req.get_method(), req.selector, req.data, dict(req.header_items()))
            response = conn.getresponse()
            assert response.status == status, (url, status, response.status)
            if not reject:
                jar.extract_cookies(response, req)
            return response.headers, response.read()

    def token(path):
        _, page = request(origin + path, 200)
        return re.search(rb'name="csrf" value="([^"]+)"', page)[1].decode()

    initial = token("/usermgr/login")
    headers, _ = request(
        origin + "/usermgr/login",
        303,
        username="operator",
        password=password,
        csrf=initial,
    )
    assert headers["Location"] == "/usermgr/login/code"
    assert [cookie.path for cookie in jar] == ["/usermgr/"]
    request(origin + "/usermgr/users", 303)
    pending = token("/usermgr/login/code")
    assert pending != initial
    request(origin + "/usermgr/login/code", 303, otp=pyotp.TOTP(secret).now(), csrf=pending)
    csrf = token("/usermgr/")
    assert csrf != pending
    # Replace the WSGI app as a restart would, retaining the database and browser.
    os.environ["USERMGR_APP_PORTS"] = json.dumps(ports)
    manager.app = create_app(store, origin)
    with store.transaction() as db:
        invitation = reserve(db, "reports", "/reports/")
    register_app(origin, "reports", "Reports", "/reports/", invitation)
    request(origin + "/usermgr/apps/reports", 303, csrf=csrf, action="approve")
    request(launch, 403)
    edit = origin + "/usermgr/users/" + uid
    request(edit, 303, csrf=csrf, action="save", version=1, grant="reports")

    def open_report():
        assert request(target, 302)[0]["Location"] == launch
        assert request(launch, 303)[0]["Location"] == target
        _, _, headers, _ = json.loads(request(target, 200)[1])
        actor = trusted_session(headers, "reports")
        assert actor and actor.user_id == uid and "cookie" not in headers
        return actor

    original = open_report()
    jar.clear(LOCAL, "/reports/", SCOPED_COOKIE)
    assert open_report() == original
    request(edit, 303, csrf=csrf, action="save", version=2)
    request(target, 403)
    request(edit, 303, csrf=csrf, action="save", version=3, grant="reports")
    jar.clear(LOCAL, "/reports/", SCOPED_COOKIE)
    assert request(target, 302)[0]["Location"] == launch
    assert request(launch, 303, reject=True)[0]["Location"] == target
    for reject in (True, False):
        assert request(target, 302)[0]["Location"] == launch
        headers, page = request(launch, 200, reject=reject)
        assert "Location" not in headers and "Refresh" not in headers
        assert b'http-equiv="refresh"' not in page.lower()
        assert f'href="{target}"'.encode() in page
    request(target, 200)  # Manual retry once cookies are accepted.
    print("Scoped SSO, late registration, deleted cookies, revocation and loop recovery passed.")


def main():
    if not __debug__:
        raise SystemExit("Run this test without Python optimization.")
    with ExitStack() as stack:
        root = Path(stack.enter_context(TemporaryDirectory())).resolve()
        certificate(stack, root)
        key = root / "private" / "key"
        keygen(key)
        store = Store(root / "data" / "test.db", key)
        uid, _ = store.initialize("operator")
        with ExitStack() as listeners:

            def port():
                sock = listeners.enter_context(socket.socket())
                sock.bind((LOCAL, 0))
                return sock.getsockname()[1]

            edge, documents, reports = port(), port(), port()
            origin = f"https://{LOCAL}:{edge}"
            ports = {"/documents/": documents}
            stack.enter_context(patch.dict(os.environ, USERMGR_APP_PORTS=json.dumps(ports)))
            manager = make_server(LOCAL, 0, create_app(store, origin))
            serve(stack, manager)
        gateway(stack, root, manager, edge, reports)
        exercise(store, uid, manager, origin, {**ports, "/reports/": reports})


if __name__ == "__main__":
    main()
