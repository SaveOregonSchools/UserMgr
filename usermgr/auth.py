import base64
import io
import re
import secrets
import unicodedata
from functools import wraps

import pyotp
import qrcode
from argon2 import PasswordHasher, exceptions
from flask import Blueprint, abort, current_app, g, redirect, render_template, request, url_for

from . import LIFETIME, SETUP
from .recheck import valid_app_id
from .store import Problem, apps_in_new_tabs, audit, digest, now

bp = Blueprint("auth", __name__, url_prefix="/usermgr")
hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
DUMMY = hasher.hash(secrets.token_urlsafe(32))
CODE_TIMEOUT = 5 * 60


def manager_required(view):
    @wraps(view)
    def guard(*args, **kwargs):
        if not g.user:
            return redirect(url_for("auth.login"), 303)
        if not g.user["manager"]:
            abort(403)
        return view(*args, **kwargs)

    return guard


def verify_password(encoded, password):
    try:
        return hasher.verify(encoded or DUMMY, unicodedata.normalize("NFC", password))
    except exceptions.VerificationError, exceptions.InvalidHashError:
        return False


def new_password(name):
    password = unicodedata.normalize("NFC", request.form.get("password", ""))
    if password != unicodedata.normalize("NFC", request.form.get("repeat", "")):
        raise Problem("The passphrases did not match.")
    if not 15 <= len(password) <= 256 or not password.strip():
        raise Problem("Use a passphrase between 15 and 256 characters.")
    if (
        password.casefold() in {name, "password123456789", "123456789012345", "qwertyuiopasdfghjkl"}
        or len(set(password)) < 5
    ):
        raise Problem("Choose a less predictable passphrase.")
    return hasher.hash(password)


def otp_step(secret, last):
    value = request.form.get("otp", "").strip()
    if not re.fullmatch("[0-9]{6}", value):
        return None
    totp = pyotp.TOTP(secret)
    current = now() // 30
    for step in (current, current - 1, current + 1):
        if step > (last or 0) and secrets.compare_digest(totp.at(step * 30), value):
            return step
    return None


def enrollment_qr(name, secret):
    uri = pyotp.TOTP(secret).provisioning_uri(name, issuer_name="UserMgr")
    buf = io.BytesIO()
    qrcode.make(uri, box_size=5).save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode()


def throttle(subject):
    # The request's write transaction serializes the check with failed().
    # A correct password awaiting a code neither counts nor clears failures.
    at = now()
    subject = digest(subject)
    source = digest(request.remote_addr or "unknown")
    if request.remote_addr in ("127.0.0.1", "::1"):
        source = digest(request.headers.get("X-Real-IP") or request.remote_addr)
    g.db.execute("DELETE FROM attempts WHERE at<=?", (at - 900,))
    counts = g.db.execute(
        "SELECT sum(subject=?),sum(source=?) FROM attempts", (subject, source)
    ).fetchone()
    if (counts[0] or 0) >= 8 or (counts[1] or 0) >= 80:
        abort(429, "Too many attempts. Wait 15 minutes before trying again.")
    g.attempt_source = source
    return subject


def failed(subject):
    g.record_failure = True
    g.db.execute("INSERT INTO attempts VALUES(?,?,?)", (now(), subject, g.attempt_source))
    audit(g.db, "anonymous", "Authentication failed", subject[:12])
    if request.endpoint == "auth.login":
        return render_template("login.html", app_id=login_target(), invalid=True), 401
    if request.endpoint == "auth.login_code":
        return render_template("login_code.html", invalid=True), 401
    return render_template(
        "error.html",
        code=401,
        message="Check your details and try again.",
    ), 401


def start_session(uid, *, factor=None):
    at = now()
    g.db.execute("DELETE FROM login_challenges WHERE digest=?", (g.session_id,))
    g.db.execute("DELETE FROM sessions WHERE digest=? OR expires<=?", (g.session_id, at))
    g.new_cookie = secrets.token_urlsafe(32)
    g.db.execute(
        "INSERT INTO sessions VALUES(?,?,?,?,?,?)",
        (digest(g.new_cookie), uid, at, at, at + (SETUP if factor else LIFETIME), factor),
    )


def complete(uid, name, subject, *, app="", return_to_account=False):
    g.db.execute("DELETE FROM attempts WHERE subject=?", (subject,))
    g.db.execute("UPDATE users SET last_login=? WHERE id=?", (now(), uid))
    start_session(uid)
    # Only a completed sign-in can distribute a new session to granted apps.
    g.signed_in_uid = uid
    audit(g.db, name, "Signed in")
    if return_to_account:
        return redirect(url_for("auth.account"), 303)
    if app:
        if current_app.config["APP_PORTS"]:
            # End the form submission on the manager origin before navigating
            # to another port. Keep form-action 'self' for all credentials.
            return redirect(url_for("apps.launch", app_id=app, handoff=1), 303)
        return redirect(url_for("apps.launch", app_id=app), 303)
    return redirect(url_for("apps.home"), 303)


def login_target():
    app = request.form.get("app", "") if request.method == "POST" else request.args.get("app", "")
    return app if valid_app_id(app) else ""


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user or g.setup:
        return redirect(url_for("apps.home"), 303)
    if request.method != "POST":
        return render_template("login.html", app_id=login_target())
    name = request.form.get("username", "").strip().lower()
    subject = throttle("login/" + name)
    g.db.execute("DELETE FROM login_challenges WHERE digest=? OR expires<=?", (g.session_id, now()))
    row = g.db.execute(
        """SELECT u.*,p.requires_otp FROM users u JOIN account_policy p USING(id)
           WHERE u.username=? AND u.enabled""",
        (name,),
    ).fetchone()
    valid = verify_password(row and row["password"], request.form.get("password", ""))
    if not (valid and row and row["password"]):
        return failed(subject)
    if row["factor"]:
        g.new_cookie = secrets.token_urlsafe(32)
        g.db.execute(
            "INSERT INTO login_challenges(digest,user_id,app_id,expires) VALUES(?,?,?,?)",
            (digest(g.new_cookie), row["id"], login_target(), now() + CODE_TIMEOUT),
        )
        return redirect(url_for("auth.login_code"), 303)
    if row["requires_otp"]:
        return failed(subject)
    return complete(row["id"], name, subject, app=login_target())


@bp.route("/login/code", methods=["GET", "POST"])
def login_code():
    if g.user or g.setup:
        return redirect(url_for("apps.home"), 303)
    row = g.db.execute(
        """SELECT u.id,u.username,u.factor,u.last_step,c.app_id
           FROM login_challenges c JOIN users u ON u.id=c.user_id
           WHERE c.digest=? AND c.expires>? AND u.enabled AND u.factor!=''""",
        (g.session_id, now()),
    ).fetchone()
    if not row:
        return redirect(url_for("auth.login"), 303)
    if request.method != "POST":
        return render_template("login_code.html")
    if request.form.get("action") == "cancel":
        g.db.execute("DELETE FROM login_challenges WHERE digest=?", (g.session_id,))
        g.new_cookie = secrets.token_urlsafe(32)
        return redirect(url_for("auth.login", app=row["app_id"] or None), 303)

    subject = throttle("login/" + row["username"])
    step = otp_step(row["factor"], row["last_step"])
    if step is None:
        return failed(subject)
    g.db.execute("UPDATE users SET last_step=? WHERE id=?", (step, row["id"]))
    return complete(row["id"], row["username"], subject, app=row["app_id"])


@bp.route("/activate", methods=["GET", "POST"])
def activate():
    if g.user or g.setup:
        return redirect(url_for("apps.home"), 303)
    if request.method != "POST":
        return render_template("login.html", activate=True)
    name = request.form.get("username", "").strip().lower()
    subject = throttle("activate/" + name)
    token = digest(request.form.get("code", "").strip())
    row = g.db.execute(
        """SELECT id FROM users WHERE username=? AND enabled AND invitation=?
                         AND expires>? AND password IS NULL""",
        (name, token, now()),
    ).fetchone()
    if not row:
        return failed(subject)
    g.db.execute("UPDATE users SET invitation=NULL,expires=NULL WHERE id=?", (row["id"],))
    g.db.execute("DELETE FROM attempts WHERE subject=?", (subject,))
    start_session(row["id"], factor=pyotp.random_base32())
    audit(g.db, name, "Started enrollment")
    return redirect(url_for("auth.setup"), 303)


@bp.route("/setup", methods=["GET", "POST"])
def setup():
    if not g.setup:
        return redirect(url_for("auth.activate"), 303)
    name, secret = g.setup["username"], g.setup["setup_secret"]
    two_step = g.setup["requires_otp"] or request.args.get("two_step") == "1"
    if request.method != "POST":
        if two_step:
            return render_template("setup.html", secret=secret, qr=enrollment_qr(name, secret))
        return render_template("setup.html")
    subject = throttle("setup/" + g.setup["id"])
    step = None
    if two_step or request.form.get("otp", "").strip():
        step = otp_step(secret, None)
        if step is None:
            return failed(subject)
    else:
        secret = ""
    password = new_password(name)
    g.db.execute(
        """UPDATE users SET password=?,factor=?,last_step=?,version=version+1
                  WHERE id=?""",
        (password, secret, step, g.setup["id"]),
    )
    audit(g.db, name, "Completed enrollment", "Two-step on" if secret else "Two-step off")
    return complete(g.setup["id"], name, subject)


@bp.get("/signout")
def confirm_signout():
    if not g.user:
        return redirect(url_for("auth.login"), 303)
    return render_template("signout.html")


@bp.post("/logout")
def logout():
    if g.user:
        audit(g.db, g.user["username"], "Signed out")
    g.db.execute("DELETE FROM login_challenges WHERE digest=?", (g.session_id,))
    g.db.execute("DELETE FROM sessions WHERE digest=?", (g.session_id,))
    g.new_cookie = ""
    return redirect(url_for("auth.login"), 303)


@bp.route("/account", methods=["GET", "POST"])
def account():
    if not g.user:
        return redirect(url_for("auth.login"), 303)
    uid, name = g.user["id"], g.user["username"]
    if request.method != "POST":
        return render_template("account.html", new_tabs=apps_in_new_tabs(g.db, uid))
    action = request.form.get("action")
    if action == "preferences":
        g.db.execute(
            """INSERT INTO user_preferences(user_id,open_apps_in_new_tabs) VALUES(?,?)
               ON CONFLICT(user_id) DO UPDATE SET open_apps_in_new_tabs=excluded.open_apps_in_new_tabs""",
            (uid, "open_apps_in_new_tabs" in request.form),
        )
        return redirect(url_for("auth.account", saved="preferences"), 303)
    if action == "signout":
        g.db.execute("DELETE FROM login_challenges WHERE user_id=?", (uid,))
        g.db.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
        audit(g.db, name, "Signed out everywhere")
        g.new_cookie = ""
        return redirect(url_for("auth.login"), 303)
    if action == "start_2fa":
        if g.user["has_otp"] or g.user["requires_otp"]:
            abort(403)
        g.db.execute(
            "INSERT OR REPLACE INTO pending_factors VALUES(?,?,?)",
            (g.session_id, pyotp.random_base32(), now() + SETUP),
        )
        return redirect(url_for("auth.two_step"), 303)
    if action != "password":
        abort(400)
    subject = throttle("login/" + name)
    row = g.db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not verify_password(row["password"], request.form.get("current", "")):
        return failed(subject)
    step = None
    if row["factor"]:
        step = otp_step(row["factor"], row["last_step"])
        if step is None:
            return failed(subject)
    g.db.execute(
        "UPDATE users SET password=?,last_step=? WHERE id=?", (new_password(name), step, uid)
    )
    g.db.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
    audit(g.db, name, "Changed passphrase")
    return complete(uid, name, subject)


@bp.route("/account/two-step", methods=["GET", "POST"])
def two_step():
    if not g.user:
        return redirect(url_for("auth.login"), 303)
    if g.user["requires_otp"]:
        abort(403, "Your role requires two-step verification.")
    uid, name = g.user["id"], g.user["username"]
    enabling = not g.user["has_otp"]
    action = request.form.get("action") if request.method == "POST" else None
    if action == "cancel":
        g.db.execute("DELETE FROM pending_factors WHERE session_digest=?", (g.session_id,))
        return redirect(url_for("auth.account"), 303)
    if enabling:
        pending = g.db.execute(
            "SELECT secret FROM pending_factors WHERE session_digest=? AND expires>?",
            (g.session_id, now()),
        ).fetchone()
        if not pending:
            abort(409, "Setup expired. Start again from My account.")
    if request.method != "POST":
        if enabling:
            secret = pending["secret"]
            return render_template("two_step.html", secret=secret, qr=enrollment_qr(name, secret))
        return render_template("two_step.html")

    if action != ("enable" if enabling else "disable"):
        abort(409, "Your sign-in settings changed. Return to My account.")
    subject = throttle("login/" + name)
    row = g.db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not verify_password(row["password"], request.form.get("current", "")):
        return failed(subject)
    secret = pending["secret"] if enabling else row["factor"]
    step = otp_step(secret, None if enabling else row["last_step"])
    if step is None:
        return failed(subject)
    g.db.execute(
        "UPDATE users SET factor=?,last_step=?,version=version+1 WHERE id=?",
        (secret if enabling else "", step if enabling else None, uid),
    )
    # Rotate even this browser's session and revoke all pending setups and app handles.
    g.db.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
    audit(
        g.db,
        name,
        "Enabled two-step verification" if enabling else "Disabled two-step verification",
    )
    return complete(uid, name, subject, return_to_account=True)
