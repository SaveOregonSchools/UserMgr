"""Stateful Reports example. Only the trusted authorizing proxy may reach this app.

Register separately with python -m usermgr_client. The proxy strips /reports
and supplies the verified prefix, scheme, host and four identity headers.
"""

import hashlib
import os
import secrets
from pathlib import Path

from flask import (
    Flask,
    Response,
    abort,
    g,
    redirect,
    render_template_string,
    request,
    session,
    url_for,
)
from werkzeug.middleware.proxy_fix import ProxyFix

from usermgr_client import Revalidator, trusted_session

APP_ID = "reports"
MOUNT = "/reports"
COOKIE = "reports_session"
ROWS = (("January", 24), ("February", 32), ("March", 41))

PAGE = """<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Monthly reports</title>
<style nonce="{{ g.nonce }}">
  body { max-width: 40rem; margin: 8vh auto; padding: 0 1rem;
         font: 1rem/1.5 system-ui, sans-serif; color: #143c39; background: #f5f9f8 }
  nav, footer { display: flex; align-items: center; flex-wrap: wrap; gap: 1rem }
  strong { margin-right: auto }
  h1 { margin-top: 2rem; letter-spacing: -.04em }
  a, button { color: #09685b; font: inherit; font-weight: 600 }
  button { cursor: pointer; border: 1px solid; border-radius: .5rem; background: white;
           padding: .4rem .8rem }
  table { width: 100%; background: white; margin-bottom: 1.5rem; border-collapse: collapse }
  th, td { text-align: left; padding: 1rem; border-bottom: 1px solid #d5e1df }
  .compact :is(th, td) { padding: .35rem 1rem }
  tr > :last-child { text-align: right; font-variant-numeric: tabular-nums }
</style>
<nav>
  <strong>Reports · {{ g.identity.role }}</strong>
  <a href="{{ manager }}/usermgr/account">My account</a>
  <a href="{{ manager }}/usermgr/signout">Sign out</a>
</nav>
<main>
  <h1>Monthly reports</h1>
  <table class="{{ layout }}">
    <thead><tr><th>Month</th><th>Reports completed</th></tr></thead>
    <tbody>{% for month, count in rows %}
      <tr><td>{{ month }}</td><td>{{ count }}</td></tr>
    {% endfor %}</tbody>
  </table>
  <footer>
    <form method="post" action="{{ url_for('preference') }}">
      <input type="hidden" name="csrf" value="{{ session.csrf }}">
      <button name="layout" value="{{ alternative }}">Use {{ alternative }} rows</button>
    </form>
    {% if g.identity.role == 'Admin' %}
      <a href="{{ url_for('download') }}">Download CSV</a>
    {% endif %}
  </footer>
</main>
</html>"""


def create_app(origin, revalidator, secret_key):
    """Use a dedicated signing key and an operator-configured UserMgr origin."""
    if not secret_key or len(secret_key) < 32:
        raise ValueError("Use a separate random signing key of at least 32 bytes.")
    app = Flask(__name__, static_folder=None)
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=0, x_proto=1, x_prefix=1)
    app.config.update(
        SECRET_KEY=secret_key,
        SESSION_COOKIE_NAME=COOKIE,
        SESSION_COOKIE_PATH=MOUNT + "/",
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        MAX_CONTENT_LENGTH=4096,
    )

    @app.before_request
    def authorize():
        # Treat any additional cookie or credential as a proxy configuration error.
        if (
            not request.is_secure
            or request.script_root != MOUNT
            or set(request.cookies) - {COOKIE}
            or len(request.cookies.getlist(COOKIE)) > 1
            or "Authorization" in request.headers
            or request.method not in {"GET", "HEAD", "POST"}
        ):
            abort(403)
        actor = trusted_session(request.headers, APP_ID)
        if actor is None:
            abort(403)
        g.identity = actor
        # Only the proxy supplies identity. Bind the signed UI cookie to that login
        # without exposing raw user or session identifiers in browser storage.
        binding = "|".join((actor.app_id, actor.user_id, actor.session_id, actor.role))
        owner = hashlib.sha256(binding.encode()).hexdigest()
        if session.get("owner") != owner:
            session.clear()
            if request.method == "POST":
                abort(403)
            session.update(owner=owner, csrf=secrets.token_urlsafe(32))
        if request.method == "POST" and (
            request.headers.get("Origin") != request.host_url.rstrip("/")
            or request.mimetype != "application/x-www-form-urlencoded"
            or len(request.form.getlist("csrf")) != 1
            or not session.get("csrf")
            or not secrets.compare_digest(request.form["csrf"].encode(), session["csrf"].encode())
        ):
            abort(403)

    @app.after_request
    def protect(response):
        style = f" 'nonce-{g.nonce}'" if "nonce" in g else " 'none'"
        response.headers.update(
            {
                "Cache-Control": "private, no-store",
                "Content-Security-Policy": (
                    f"default-src 'none'; style-src{style}; base-uri 'none'; "
                    "frame-ancestors 'none'; form-action 'self'"
                ),
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "same-origin",
            }
        )
        return response

    @app.get("/")
    def home():
        g.nonce = secrets.token_urlsafe(18)
        layout = session.get("layout", "roomy")
        return render_template_string(
            PAGE,
            manager=origin.rstrip("/"),
            rows=ROWS,
            layout=layout,
            alternative="compact" if layout == "roomy" else "roomy",
        )

    @app.post("/preference")
    def preference():
        layouts = request.form.getlist("layout")
        if len(layouts) != 1 or layouts[0] not in {"compact", "roomy"}:
            abort(400)
        session["layout"] = layouts[0]
        return redirect(url_for("home"), 303)

    @app.get("/download")
    def download():
        actor = g.identity
        if actor.role != "Admin" or not revalidator.is_active(actor):
            abort(403)
        # In a larger report each chunk would be one batch of rows.
        chunks = [b"Month,Reports completed\r\n"]
        chunks.extend(f"{month},{count}\r\n".encode() for month, count in ROWS)

        def stream():
            for chunk in chunks:
                if not revalidator.is_active(actor):
                    return  # Headers may have been sent. Never resume a denied stream.
                yield chunk

        response = Response(stream(), mimetype="text/csv")
        response.headers["Content-Disposition"] = 'attachment; filename="reports.csv"'
        response.content_length = sum(map(len, chunks))  # Let clients detect truncation.
        return response

    return app


def configured_app():
    """Gunicorn factory. Provide private key files outside the source tree."""
    origin = os.environ["USERMGR_ORIGIN"]
    key = Path(os.environ["REPORTS_RECHECK_KEY_FILE"]).read_text(encoding="ascii").strip()
    signing_key = Path(os.environ["REPORTS_SECRET_FILE"]).read_bytes()
    return create_app(origin, Revalidator(origin, APP_ID, key), signing_key)
