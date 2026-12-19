"""Isolated loopback preview, never imported by the production application."""

from pathlib import Path
from tempfile import TemporaryDirectory

from flask import abort, render_template
from werkzeug.serving import run_simple

from . import create_app
from .apps import grant, reserve
from .store import Store, keygen

PORT = 5191
ORIGIN = f"https://127.0.0.1:{PORT}"
SAMPLES = (
    ("documents", "Documents", "/documents/"),
    ("reports", "Reports", "/reports/"),
)


def make_demo(root):
    key = root / "secrets" / "demo.key"
    keygen(key)
    store = Store(root / "data" / "demo.db", key)
    uid, code = store.initialize("demo")
    app = create_app(store, ORIGIN)
    app.config["DEMO"] = True
    with store.transaction() as db:
        for app_id, name, path in SAMPLES:
            reserve(db, app_id, path, name)
            db.execute("UPDATE apps SET status='active' WHERE id=?", (app_id,))
            db.execute("INSERT INTO grants VALUES(?,?,?)", (uid, app_id, "User"))

    def sample(app_id):
        access = grant(app_id)
        if not access:
            abort(403)
        return render_template("sample.html", app_id=app_id, role=access["role"])

    for app_id, _, path in SAMPLES:
        app.add_url_rule(path, app_id, sample, defaults={"app_id": app_id})

    return app, code


def run():
    with TemporaryDirectory(prefix="usermgr-demo-") as directory:
        app, code = make_demo(Path(directory))
        print(
            f"Disposable local demo only. Use test credentials. Stop with Ctrl+C.\n"
            f"Open {ORIGIN}/usermgr/activate (temporary self-signed certificate)\n"
            f"Username    demo\nSetup code  {code}",
            flush=True,
        )
        run_simple(
            "127.0.0.1", PORT, app, ssl_context="adhoc", use_reloader=False, use_debugger=False
        )
