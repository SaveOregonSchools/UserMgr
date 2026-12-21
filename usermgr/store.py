"""Encrypted storage. A missing database or key must never imply a fresh install."""

import hashlib
import os
import re
import secrets
import stat
import time
from contextlib import closing, contextmanager
from pathlib import Path
from uuid import uuid4

import sqlcipher3 as sql

SCHEMA = """
CREATE TABLE users (
    id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, manager INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1, password TEXT, factor TEXT, last_step INTEGER,
    invitation TEXT UNIQUE, expires INTEGER, last_login INTEGER, version INTEGER NOT NULL DEFAULT 1,
    -- Version 1 reserves NULL for pending setup. An empty factor means
    -- the user finished setup with just a passphrase.
    CHECK ((password IS NULL) = (factor IS NULL))
);
CREATE TABLE sessions (
    digest TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id),
    created INTEGER NOT NULL, seen INTEGER NOT NULL, expires INTEGER NOT NULL, setup_secret TEXT
);
CREATE INDEX user_sessions ON sessions(user_id);
CREATE TABLE apps (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, path TEXT UNIQUE NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('invited','pending','active','disabled')),
    token TEXT UNIQUE, expires INTEGER, last_check INTEGER
);
CREATE TABLE grants (
    user_id TEXT NOT NULL REFERENCES users(id), app_id TEXT NOT NULL REFERENCES apps(id),
    role TEXT NOT NULL CHECK (role IN ('User','Admin')), PRIMARY KEY(user_id,app_id)
);
CREATE TABLE audit (
    event_id INTEGER PRIMARY KEY, at INTEGER NOT NULL, actor TEXT NOT NULL,
    event TEXT NOT NULL, target TEXT NOT NULL
);
CREATE TABLE attempts (at INTEGER NOT NULL, subject TEXT NOT NULL, source TEXT NOT NULL);
CREATE INDEX attempts_at ON attempts(at);
PRAGMA user_version=1;
"""

# Additive extension to version 1. Both old and new servers enforce foreign
# keys, including when replacing a grant. Deletion must be irreversible even
# if exactly the same membership is restored before the next check.
EXTENSIONS = """
-- Evaluate all assignments, even if the app is temporarily disabled.
CREATE VIEW IF NOT EXISTS account_policy AS
SELECT id, username, manager, enabled, version, password IS NOT NULL AS enrolled,
       coalesce(factor, '') != '' AS has_otp,
       manager OR EXISTS (
           SELECT 1 FROM grants WHERE user_id=u.id AND role='Admin'
       ) AS requires_otp
FROM users u;
CREATE TABLE IF NOT EXISTS user_preferences (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    open_apps_in_new_tabs INTEGER NOT NULL CHECK (open_apps_in_new_tabs IN (0, 1))
);
-- A verified password alone cannot authorize a request. Keep outstanding
-- code checks separate from both signed-in and account-setup sessions.
CREATE TABLE IF NOT EXISTS login_challenges (
    digest TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    app_id TEXT NOT NULL, expires INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS challenges_by_user ON login_challenges(user_id);
CREATE INDEX IF NOT EXISTS challenges_by_expiry ON login_challenges(expires);
CREATE TRIGGER IF NOT EXISTS cancel_login_challenges
AFTER UPDATE OF password, factor, enabled, manager, version ON users BEGIN
    DELETE FROM login_challenges WHERE user_id=OLD.id;
END;
CREATE TABLE IF NOT EXISTS pending_factors (
    session_digest TEXT PRIMARY KEY REFERENCES sessions(digest) ON DELETE CASCADE,
    secret TEXT NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS app_sessions (
    session_digest TEXT NOT NULL REFERENCES sessions(digest) ON DELETE CASCADE,
    user_id TEXT NOT NULL,
    app_id TEXT NOT NULL,
    handle TEXT UNIQUE NOT NULL,
    PRIMARY KEY(session_digest, app_id),
    FOREIGN KEY(user_id, app_id) REFERENCES grants(user_id, app_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS grant_sessions ON app_sessions(app_id, user_id);
-- One outstanding automatic launch per login and app, even across workers.
-- A rejected cookie must not also erase the evidence of a previous attempt.
CREATE TABLE IF NOT EXISTS pending_launches (
    session_digest TEXT NOT NULL REFERENCES sessions(digest) ON DELETE CASCADE,
    user_id TEXT NOT NULL,
    app_id TEXT NOT NULL,
    PRIMARY KEY(session_digest, app_id),
    FOREIGN KEY(user_id, app_id) REFERENCES grants(user_id, app_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS grant_launches ON pending_launches(app_id, user_id);
CREATE TRIGGER IF NOT EXISTS reset_pending_launches AFTER UPDATE OF status ON apps
WHEN NEW.status != 'active' BEGIN
    DELETE FROM pending_launches WHERE app_id=OLD.id;
END;
CREATE TRIGGER IF NOT EXISTS reset_role_sessions AFTER UPDATE OF role ON grants
WHEN OLD.role != NEW.role BEGIN
    DELETE FROM app_sessions WHERE app_id=OLD.app_id AND user_id=OLD.user_id;
END;
CREATE TRIGGER IF NOT EXISTS reset_app_sessions AFTER UPDATE OF status ON apps
WHEN NEW.status != 'active' BEGIN
    DELETE FROM app_sessions WHERE app_id=OLD.id;
END;
"""
ENROLL_TTL = 24 * 3600


class Problem(ValueError):
    """Safe input validation message for the operator or browser."""


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def now():
    return int(time.time())


def apps_in_new_tabs(db, uid):
    # Both existing and new accounts use the default until they save a preference.
    row = db.execute(
        "SELECT open_apps_in_new_tabs FROM user_preferences WHERE user_id=?", (uid,)
    ).fetchone()
    return row is None or bool(row[0])


def audit(db, actor, event, target=""):
    db.execute(
        "INSERT INTO audit(at,actor,event,target) VALUES(?,?,?,?)", (now(), actor, event, target)
    )


def private(path, *, creating=False, credential=False):
    """Require protected file locations on Linux. Windows uses inherited ACLs."""
    if creating:
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    if path.is_symlink() or (not creating and not path.is_file()):
        raise Problem("Missing or unsafe file. Check the key and database paths.")
    if os.name == "posix":
        parent = path.parent.stat()
        # systemd may give just the service UID a read ACL. Its mask appears
        # in the group bits of the root-owned, read-only credential mount.
        managed = credential and path.resolve().is_relative_to("/run/credentials")
        acl_dir = managed and parent.st_uid == 0 and not (parent.st_mode & 0o227)
        if parent.st_mode & 0o077 and not acl_dir:
            raise Problem(f"Use a private directory (0700) for {path.name}.")
        if not creating:
            info = path.stat()
            acl_file = managed and info.st_uid == 0 and not (info.st_mode & 0o237)
            if (info.st_mode & 0o077 and not acl_file) or not stat.S_ISREG(info.st_mode):
                raise Problem(f"Restrict {path.name} to its owner (0600).")


def new_file(path, content=b""):
    private(path, creating=True)
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())


def keygen(path):
    new_file(path, secrets.token_bytes(32))


class Store:
    def __init__(self, database, key_file, *, credential=False):
        self.path = Path(database).absolute()
        key_file = Path(key_file).absolute()
        if key_file.parent.resolve() == self.path.parent.resolve():
            raise Problem("Store the key separately from the database.")
        private(key_file, credential=credential)
        self.key = key_file.read_bytes()
        if len(self.key) != 32:
            raise Problem("Expected a 32-byte UserMgr database key.")

    @classmethod
    def configured(cls):
        key = os.getenv("USERMGR_KEY_FILE")
        systemd = not key and bool(os.getenv("CREDENTIALS_DIRECTORY"))
        if systemd:
            key = Path(os.environ["CREDENTIALS_DIRECTORY"]) / "usermgr.key"
        if not key:
            raise Problem("Configure USERMGR_KEY_FILE or the systemd credential.")
        return cls(
            os.getenv("USERMGR_DATABASE", "/var/lib/usermgr/users.db"), key, credential=systemd
        )

    def open(self, *, init=False):
        private(self.path)
        db = sql.connect(self.path.as_uri() + "?mode=rw", uri=True, isolation_level=None, timeout=5)
        try:
            db.row_factory = sql.Row
            # SQLCipher's raw 256-bit key syntax. No key material in SQL or argv.
            db.set_key(("x'" + self.key.hex() + "'").encode("ascii"))
            if not db.execute("PRAGMA cipher_version").fetchone():
                raise Problem("SQLCipher is required.")
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA temp_store=MEMORY")
            db.execute("PRAGMA secure_delete=ON")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version != (0 if init else 1):
                raise Problem("Unsupported or uninitialized account database.")
            return db
        except BaseException:
            db.close()
            raise

    def initialize(self, name):
        name = username(name)
        new_file(self.path)
        with closing(self.open(init=True)) as db, db:
            db.executescript("BEGIN IMMEDIATE;\n" + SCHEMA + EXTENSIONS)
            user_id, code = create_user(db, name, manager=True)
            audit(db, "console", "Initialized manager", name)
            return user_id, code

    def prepare_extensions(self):
        """Install additive schema changes on existing databases at startup."""
        with closing(self.open()) as db, db:
            db.executescript("BEGIN IMMEDIATE;\n" + EXTENSIONS)

    @contextmanager
    def transaction(self):
        with closing(self.open()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            yield db


def username(value):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.@+-]{1,79}", value.strip()):
        raise Problem("Use 2–80 letters or digits, with . _ @ + or - after the first character.")
    return value.strip().lower()


def create_user(db, name, *, manager=False):
    name = username(name)
    if db.execute("SELECT 1 FROM users WHERE username=?", (name,)).fetchone():
        raise Problem("This username already exists.")
    uid, code = str(uuid4()), secrets.token_urlsafe(32)
    db.execute(
        "INSERT INTO users(id,username,manager,invitation,expires) VALUES(?,?,?,?,?)",
        (uid, name, int(manager), digest(code), now() + ENROLL_TTL),
    )
    return uid, code


def reset_user(db, uid):
    code = secrets.token_urlsafe(32)
    db.execute(
        """UPDATE users SET password=NULL,factor=NULL,last_step=NULL,
                  invitation=?,expires=?,version=version+1 WHERE id=?""",
        (digest(code), now() + ENROLL_TTL, uid),
    )
    db.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
    return code
