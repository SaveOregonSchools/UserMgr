"""Manager UI. UserMgr privileges can only be granted from the server console."""

from flask import Blueprint, abort, g, redirect, render_template, request, url_for

from .auth import manager_required
from .store import Problem, audit, create_user, now, reset_user, username

bp = Blueprint("manage", __name__, url_prefix="/usermgr")


@bp.get("/users")
@manager_required
def users():
    query = request.args.get("q", "").strip().lower()[:80]
    rows = g.db.execute(
        """
        SELECT u.id,u.enabled,u.manager,u.username,u.password IS NOT NULL AS enrolled,u.last_login,
               u.expires, count(r.app_id) AS assigned
        FROM users u LEFT JOIN grants r ON r.user_id=u.id
        WHERE instr(u.username,?)>0 GROUP BY u.id ORDER BY u.username
    """,
        (query,),
    ).fetchall()
    return render_template("users.html", users=rows, q=query, now=now())


def save_grants(uid, name):
    selected = request.form.getlist("grant")
    previous = dict(
        g.db.execute("SELECT app_id,role FROM grants WHERE user_id=?", (uid,)).fetchall()
    )
    available = {
        r[0] for r in g.db.execute("SELECT id FROM apps WHERE status IN ('active','disabled')")
    }
    if not set(selected) <= available:
        raise Problem("Check the list of registered apps and try again.")
    desired = {key: request.form.get("role_" + key, "User") for key in selected}
    if (
        "Admin" in desired.values()
        and g.db.execute(
            "SELECT 1 FROM account_policy WHERE id=? AND enrolled AND NOT has_otp", (uid,)
        ).fetchone()
    ):
        raise Problem(
            "Ask this user to turn on two-step verification in My account before granting Admin."
        )
    for key, role in desired.items():
        if role not in ("User", "Admin"):
            abort(400)
        if previous.get(key) != role:
            g.db.execute("INSERT OR REPLACE INTO grants VALUES(?,?,?)", (uid, key, role))
            audit(g.db, g.user["username"], "Granted " + role, f"{name} / {key}")
    for key in previous.keys() - desired.keys():
        g.db.execute("DELETE FROM grants WHERE user_id=? AND app_id=?", (uid, key))
        audit(g.db, g.user["username"], "Revoked access", f"{name} / {key}")


def setup_code(uid, name, code):
    policy = g.db.execute("SELECT requires_otp FROM account_policy WHERE id=?", (uid,)).fetchone()
    return render_template(
        "secret.html", token=code, username=name, requires_otp=policy["requires_otp"]
    )


@bp.route("/users/new", methods=["GET", "POST"])
@bp.route("/users/<uid>", methods=["GET", "POST"])
@manager_required
def edit(uid=None):
    row = None
    if uid:
        row = g.db.execute("SELECT * FROM account_policy WHERE id=?", (uid,)).fetchone()
        if not row:
            abort(404)
    if request.method != "POST":
        apps = g.db.execute(
            """
            SELECT a.*,r.role FROM apps a LEFT JOIN grants r ON r.app_id=a.id AND r.user_id=?
            WHERE a.status IN ('active','disabled') ORDER BY a.name COLLATE NOCASE
        """,
            (uid,),
        ).fetchall()
        return render_template("edit.html", person=row, apps=apps)
    actor = g.user["username"]
    if not uid:
        name = username(request.form["username"])
        uid, code = create_user(g.db, name)
        audit(g.db, actor, "Created user", name)
        save_grants(uid, name)
        return setup_code(uid, name, code)
    if request.form.get("version") != str(row["version"]):
        abort(409, "This user changed in another window. Reload before saving.")
    name = row["username"]
    action = request.form["action"]
    if action == "save":
        save_grants(uid, name)
    elif action == "revoke":
        g.db.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
        audit(g.db, actor, "Revoked sessions", name)
    elif row["manager"]:
        abort(403, "Manage privileged credentials and status at the server console.")
    elif action == "reset" and row["enabled"]:
        code = reset_user(g.db, uid)
        audit(g.db, actor, "Reset credentials", name)
        return setup_code(uid, name, code)
    elif action in ("enable", "disable"):
        enabled = int(action == "enable")
        g.db.execute(
            "UPDATE users SET enabled=?,invitation=NULL,expires=NULL WHERE id=?", (enabled, uid)
        )
        g.db.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
        audit(g.db, actor, "Enabled user" if enabled else "Disabled user", name)
    else:
        abort(400)
    g.db.execute("UPDATE users SET version=version+1 WHERE id=?", (uid,))
    return redirect(url_for("manage.users"), 303)


@bp.get("/audit")
@manager_required
def activity():
    before = request.args.get("before", 2**63 - 1, type=int)
    if not 0 < before < 2**63:
        abort(400)
    rows = g.db.execute(
        "SELECT * FROM audit WHERE event_id<? ORDER BY event_id DESC LIMIT 51", (before,)
    ).fetchall()
    return render_template("audit.html", events=rows[:50], more=len(rows) > 50)
