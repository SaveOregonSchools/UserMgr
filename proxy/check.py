"""Exercise the example TLS routes on isolated loopback ports, without root."""

import json
import os
import socket
import ssl
import subprocess
import time
from contextlib import ExitStack, closing, contextmanager
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
HOST = "manager.example.invalid"
LOCAL = "127.0.0.1"
EXAMPLES = {"documents": 7001, "reports": 7002}


class Example(BaseHTTPRequestHandler):
    """Return a summary so the test can check which headers the app received."""

    def do_GET(self):
        headers = {k.lower(): v for k, v in self.headers.items()}
        body = self.rfile.read(int(headers.get("content-length", "0")))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Set-Cookie", "example=1")
        self.end_headers()
        self.wfile.write(
            json.dumps([self.server.target, self.path, headers, body.decode()]).encode()
        )

    do_POST = do_GET

    def log_message(self, *args):
        pass


class MockManager(Example):
    def do_GET(self):
        if not self.path.startswith("/internal/check/"):
            return super().do_GET()
        app = self.path.split("/")[-1]
        headers = self.headers
        cookie = headers.get("Cookie")
        if (
            app not in EXAMPLES
            or headers.get("X-Forwarded-Proto") != "https"
            or headers.get("Host") != self.server.authority
            or not headers.get("X-Original-URI", "").startswith(f"/{app}/")
            or "Authorization" in headers
            or "Content-Length" in headers
        ):
            self.send_error(500)
        elif not cookie:
            self.send_error(401)
        elif cookie == "session=unavailable":
            self.send_error(503)
        elif cookie != f"session={app}":
            self.send_error(403)
        else:
            self.send_response(204)
            self.send_header("X-UserMgr-Id", "verified")
            self.send_header("X-UserMgr-App", app)
            self.send_header("X-UserMgr-Role", "User")
            self.send_header("X-UserMgr-Session", "verified-session")
            self.end_headers()


def mock_manager(origin):
    server = HTTPServer((LOCAL, 0), MockManager)
    server.target = "manager"
    server.authority = origin.removeprefix("https://")
    return server


def serve(stack, server):
    stack.enter_context(server)
    Thread(target=server.serve_forever, daemon=True).start()
    stack.callback(server.shutdown)
    return server.server_port


def certificate(stack, root):
    cert = root / "fullchain.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            f"/CN={LOCAL}",
            "-addext",
            f"subjectAltName=IP:{LOCAL}",
            "-out",
            str(cert),
            "-keyout",
            str(root / "privkey.pem"),
        ],
        check=True,
        stderr=subprocess.PIPE,
    )
    stack.enter_context(patch.dict(os.environ, SSL_CERT_FILE=str(cert)))


def start_nginx(stack, root, edge, ports, *, stateful=False):
    text = (HERE / "site.conf").read_text()
    if stateful:
        text = text.replace("# proxy_set_header Cookie", "proxy_set_header Cookie")
        text = text.replace("# add_header Set-Cookie", "add_header Set-Cookie")
    text = text.replace("listen 443 ssl;", f"listen {LOCAL}:{edge} ssl;")
    text = text.replace(f"server_name {HOST};", f"server_name {LOCAL};")
    text = text.replace(HOST, f"{LOCAL}:{edge}").replace("/etc/nginx/usermgr/", "")
    for port, temporary in ports.items():
        text = text.replace(f"{LOCAL}:{port}", f"{LOCAL}:{temporary}")
    (root / "site.conf").write_text(text)
    (root / "app.conf").write_bytes((HERE / "app.conf").read_bytes())
    run_nginx(stack, root, edge)


def run_nginx(stack, root, edge):
    """Start a disposable gateway with the site's listeners and routes."""
    (root / "test.conf").write_text("""
        daemon off;
        master_process off;
        pid test.pid;
        error_log test.log crit;
        events {}
        http {
            access_log off;
            client_body_temp_path body;
            proxy_temp_path proxy;
            fastcgi_temp_path fastcgi;
            uwsgi_temp_path uwsgi;
            scgi_temp_path scgi;
            include site.conf;
        }
    """)
    nginx = os.environ.get("USERMGR_NGINX_BIN", "nginx")
    cmd = [nginx, "-p", str(root), "-c", "test.conf", "-e", "stderr"]
    subprocess.run(cmd + ["-t"], check=True)
    process = stack.enter_context(subprocess.Popen(cmd))
    stack.callback(process.terminate)
    for _ in range(100):
        if process.poll() is not None:
            raise RuntimeError((root / "test.log").read_text())
        try:
            with socket.create_connection((LOCAL, edge), timeout=1):
                return
        except ConnectionRefusedError:
            time.sleep(0.03)
    raise TimeoutError("The example TLS gateway did not start.")


@contextmanager
def gateway(manager_factory, *, reports_factory=None):
    if not __debug__:
        raise SystemExit("Run this test without Python optimization.")
    with ExitStack() as stack:
        root = Path(stack.enter_context(TemporaryDirectory())).resolve()
        certificate(stack, root)
        with socket.socket() as sock:
            sock.bind((LOCAL, 0))
            edge = sock.getsockname()[1]
            origin = f"https://{LOCAL}:{edge}"
            ports = {5190: serve(stack, manager_factory(origin))}
            for app, port in EXAMPLES.items():
                if app == "reports" and reports_factory:
                    ports[port] = serve(stack, reports_factory(origin))
                    continue
                upstream = HTTPServer((LOCAL, 0), Example)
                upstream.target = app
                ports[port] = serve(stack, upstream)
        start_nginx(stack, root, edge, ports, stateful=bool(reports_factory))
        context = ssl.create_default_context()

        def request(path, status, headers=None, body=None):
            with closing(HTTPSConnection(LOCAL, edge, timeout=5, context=context)) as conn:
                conn.request("POST" if body is not None else "GET", path, body, headers or {})
                resp = conn.getresponse()
                data = resp.read()
                assert resp.status == status, (path, status, resp.status)
                return resp.headers, data

        yield origin, request


def main():
    with gateway(mock_manager) as (origin, request):
        for path in (
            "/_usermgr_check",
            "/internal/check/documents",
            "/usermgr/../internal/check/reports",
        ):
            request(path, 404)
        request("/usermgr/", 403, {"Host": "untrusted.example.invalid"})
        spoof = {
            "Authorization": "Bearer mock",
            "X-UserMgr-Id": "invalid",
            "X-UserMgr-App": "invalid",
            "X-UserMgr-Role": "Admin",
            "X-UserMgr-Session": "invalid",
            "X-Forwarded-Proto": "http",
            "X-Original-URI": "/invalid/",
        }
        headers, data = request("/usermgr/api/register", 200, spoof, "{}")
        target, uri, upstream, _ = json.loads(data)
        assert target == "manager" and uri == "/usermgr/api/register"
        assert upstream["authorization"] == "Bearer mock" and "Set-Cookie" in headers
        assert upstream["x-forwarded-proto"] == "https" and "x-usermgr-id" not in upstream
        nav = {"Accept": "text/html", "Sec-Fetch-Mode": "navigate"}
        for app in EXAMPLES:
            mount = f"/{app}/"
            assert request(mount[:-1], 308)[0]["Location"] == mount
            assert request(mount, 302, nav)[0]["Location"] == "/usermgr/launch/" + app
            request(mount, 401, {**nav, "Sec-Fetch-Mode": "cors"})
            request(mount, 401, spoof)
            request(mount, 403, {"Cookie": "session=wrong"})
            request(mount, 500, {"Cookie": "session=unavailable"})
            auth = {**spoof, "Cookie": "session=" + app}
            request(mount, 403, auth, "{}")
            request(mount, 403, {**auth, "Origin": "https://untrusted.example.invalid"}, "{}")
            headers, data = request(mount + "items", 200, {**auth, "Origin": origin}, "{}")
            target, uri, forwarded, body = json.loads(data)
            assert (target, uri, body) == (app, "/items", "{}")
            assert forwarded["x-usermgr-id"] == "verified"
            assert forwarded["x-usermgr-app"] == app and forwarded["x-usermgr-role"] == "User"
            assert forwarded["x-usermgr-session"] == "verified-session"
            assert "cookie" not in forwarded and "authorization" not in forwarded
            assert "Set-Cookie" not in headers and "no-store" in headers["Cache-Control"]
        print("TLS routing, access checks and header filtering passed.")


if __name__ == "__main__":
    main()
