"""Private operator commands. No secrets on the command line."""

import argparse
import os
import sys
from contextlib import closing
from pathlib import Path

import sqlcipher3 as sql

from .store import Problem, Store, audit, keygen, reset_user, username


def change(store, command, name):
    name = username(name)
    with store.transaction() as db:
        row = db.execute("SELECT * FROM users WHERE username=?", (name,)).fetchone()
        if not row or not row["enabled"]:
            raise Problem("Choose an existing, enabled user.")
        if command == "recover":
            code = reset_user(db, row["id"])
            audit(db, "console", "Reset credentials", name)
            return code
        if command == "promote" and not row["password"]:
            raise Problem("Complete enrollment before granting manager rights.")
        if command == "promote" and not row["factor"]:
            raise Problem("Ask this user to turn on two-step verification in My account first.")
        if command == "demote" and row["manager"]:
            other = db.execute(
                """SELECT 1 FROM users WHERE manager AND enabled
                                AND factor!='' AND id!=?""",
                (row["id"],),
            ).fetchone()
            if not other:
                raise Problem("Keep at least one enrolled manager.")
        db.execute(
            "UPDATE users SET manager=?,version=version+1 WHERE id=?",
            (int(command == "promote"), row["id"]),
        )
        db.execute("DELETE FROM sessions WHERE user_id=?", (row["id"],))
        audit(db, "console", "Granted manager" if command == "promote" else "Removed manager", name)


def check(store):
    with closing(store.open()) as db:
        if (
            db.execute("PRAGMA cipher_integrity_check").fetchall()
            or db.execute("PRAGMA integrity_check").fetchone()[0] != "ok"
            or db.execute("PRAGMA foreign_key_check").fetchall()
        ):
            raise Problem("Database integrity check failed.")
        print(
            "SQLCipher",
            db.execute("PRAGMA cipher_version").fetchone()[0],
            "· storage checks passed",
        )


def invalidate(store):
    # The operator may be recovering a database from before the first server startup.
    store.prepare_extensions()
    with store.transaction() as db:
        db.execute("DELETE FROM login_challenges")
        db.execute("DELETE FROM sessions")
        db.execute("UPDATE users SET invitation=NULL,expires=NULL WHERE invitation IS NOT NULL")
        db.execute("DELETE FROM apps WHERE status='invited'")
        audit(db, "console", "Revoked all sessions and outstanding codes")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("keygen").add_argument("path", type=Path)
    recheck = commands.add_parser("recheck-key", help="Create an app's revalidation key")
    recheck.add_argument("app_id")
    recheck.add_argument("path", type=Path)
    for command in ("init", "recover", "promote", "demote"):
        commands.add_parser(command).add_argument("username")
    commands.add_parser("check")
    commands.add_parser("invalidate-all")
    commands.add_parser("demo")
    args = parser.parse_args()
    if os.name == "posix":
        os.umask(0o077)
    try:
        if args.command == "demo":
            from .demo import run

            return run()
        if args.command == "keygen":
            keygen(args.path)
            print("Created a new database key. Store a separate protected recovery copy.")
            return
        if args.command == "recheck-key":
            from .recheck import issue_key

            print(issue_key(args.app_id, args.path))
            return
        store = Store.configured()
        if args.command == "check":
            return check(store)
        if args.command == "invalidate-all":
            invalidate(store)
            print("Revoked sessions, account setup codes and unused registration tokens.")
            return
        if args.command in {"init", "recover"} and not sys.stdout.isatty():
            parser.error("Use a private interactive terminal to receive the setup code.")
        if args.command == "init":
            _, code = store.initialize(args.username)
        else:
            code = change(store, args.command, args.username)
        if code:
            print(
                f"Open /usermgr/activate as {args.username}. Setup code valid for 24 hours\n{code}"
            )
        else:
            print("Manager privileges updated. The user must sign in again.")
    except Problem as exc:
        parser.error(str(exc))
    except FileExistsError:
        parser.error("Destination exists. Refusing to overwrite a key or database.")
    except OSError, sql.Error:
        parser.error(
            "Operation failed. Check private file permissions, key and database integrity."
        )


if __name__ == "__main__":
    main()
