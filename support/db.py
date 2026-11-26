"""Database access (SQLite).

Security notes
- Every query in this project uses ? placeholders (parameterised queries), so
  user input is never glued into SQL text. This is what stops SQL injection.
- CHECK constraints repeat the business rules inside the database itself
  (defence in depth): even a coding mistake cannot store an invalid status.
- Two separate database files:
    support.db  case data (users, cases, messages, notes, evidence details)
    audit.db    the audit trail only
  The audit file holds no case content, so it can be backed up, kept for
  longer and copied to a log server without exposing student data, and a
  copy of the case database alone does not reveal who did what. Each
  connection ATTACHes audit.db, so a business change and its audit entry are
  still saved together in one atomic transaction across both files.
"""
import sqlite3
from datetime import datetime, timezone

from flask import current_app, g

from .constants import CATEGORIES, ROLES, STATUSES


def _sql_list(values):
    """Turn ("a", "b") into "'a', 'b'" for the CHECK constraints below.

    This is the only place SQL text is built from values, and it is safe
    because the values are fixed constants from constants.py, never user input.
    """
    return ", ".join("'" + v + "'" for v in values)


# The whole schema. The allowed roles, categories and statuses come from
# constants.py, so the database rules and the Python rules can never drift apart.
SCHEMA = f"""
-- One row per person who can sign in. Passwords are stored only as hashes.
CREATE TABLE IF NOT EXISTS users (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    username             TEXT NOT NULL UNIQUE COLLATE NOCASE,   -- "Sara" and "sara" count as the same
    full_name            TEXT NOT NULL,
    email                TEXT NOT NULL,
    password_hash        TEXT NOT NULL,                         -- salted scrypt, never the password
    role                 TEXT NOT NULL CHECK (role IN ({_sql_list(ROLES)})),
    student_id           TEXT UNIQUE,                           -- students only
    course               TEXT,                                  -- students only
    is_active            INTEGER NOT NULL DEFAULT 1,            -- 0 = disabled by an admin, cannot sign in
    must_change_password INTEGER NOT NULL DEFAULT 1,            -- 1 = still using an admin-issued password
    session_version      INTEGER NOT NULL DEFAULT 1,            -- raised to sign out all sessions (password change)
    failed_attempts      INTEGER NOT NULL DEFAULT 0,            -- wrong passwords in a row, for lock-out
    locked_until         TEXT,                                  -- UTC time the lock-out ends, or NULL
    created_at           TEXT NOT NULL,
    last_login_at        TEXT
);

-- One row per support request. The student owns it; one officer handles it.
CREATE TABLE IF NOT EXISTS cases (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    student_user_id     INTEGER NOT NULL REFERENCES users(id),
    category            TEXT NOT NULL CHECK (category IN ({_sql_list(CATEGORIES)})),
    subject             TEXT NOT NULL,
    description         TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'New' CHECK (status IN ({_sql_list(STATUSES)})),
    assigned_officer_id INTEGER REFERENCES users(id),             -- NULL until an admin assigns it
    is_archived         INTEGER NOT NULL DEFAULT 0,                 -- archived cases are read-only, never deleted
    submitted_at        TEXT NOT NULL,
    updated_at          TEXT NOT NULL
);

-- Staff-only notes. Never shown to students. Never edited or deleted.
CREATE TABLE IF NOT EXISTS staff_notes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id    INTEGER NOT NULL REFERENCES cases(id),
    officer_id INTEGER NOT NULL REFERENCES users(id),
    note       TEXT NOT NULL,
    created_at TEXT NOT NULL
);

-- Messages between the student and the assigned officer ("contact students").
CREATE TABLE IF NOT EXISTS messages (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id    INTEGER NOT NULL REFERENCES cases(id),
    sender_id  INTEGER NOT NULL REFERENCES users(id),
    body       TEXT NOT NULL,
    created_at TEXT NOT NULL
);

-- Uploaded files. Only the details live here; the file itself is saved on disk
-- outside the web folder under a random name. This keeps the database small
-- and stops anyone guessing a file's address.
CREATE TABLE IF NOT EXISTS evidence (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id       INTEGER NOT NULL REFERENCES cases(id),
    uploader_id   INTEGER NOT NULL REFERENCES users(id),
    original_name TEXT NOT NULL,             -- shown to users, never used as a path
    stored_name   TEXT NOT NULL UNIQUE,      -- random name on disk
    mime_type     TEXT NOT NULL,
    size_bytes    INTEGER NOT NULL,
    sha256        TEXT NOT NULL,             -- fingerprint: shows the file was not changed later
    uploaded_at   TEXT NOT NULL
);

-- Indexes on the columns used to find rows ("my cases", "cases assigned to me",
-- "messages for this case"). Without them every page would read the whole
-- table, which gets slower as the service grows.
CREATE INDEX IF NOT EXISTS idx_cases_student  ON cases(student_user_id);
CREATE INDEX IF NOT EXISTS idx_cases_officer  ON cases(assigned_officer_id);
CREATE INDEX IF NOT EXISTS idx_messages_case  ON messages(case_id);
CREATE INDEX IF NOT EXISTS idx_notes_case     ON staff_notes(case_id);
CREATE INDEX IF NOT EXISTS idx_evidence_case  ON evidence(case_id);
-- Admin "All cases" list is sorted by last update.
CREATE INDEX IF NOT EXISTS idx_cases_updated  ON cases(updated_at);
"""

# The audit trail lives in its own database file, attached as "audit".
# Queries can still say just "audit_log": SQLite finds it in the attached file
# because the main database has no table of that name.
AUDIT_SCHEMA = """
-- Append-only audit trail. Each row stores a hash of the previous row, so
-- editing or deleting an old row breaks the chain and is detectable.
CREATE TABLE IF NOT EXISTS audit.audit_log (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    ts             TEXT NOT NULL,
    actor_id       INTEGER,
    actor_username TEXT,
    action         TEXT NOT NULL,
    target_type    TEXT,
    target_id      INTEGER,
    details        TEXT,
    ip_address     TEXT,
    prev_hash      TEXT NOT NULL,
    entry_hash     TEXT NOT NULL
);

-- Security panel counts (failed sign-ins in 24 h, denials in 7 days) and the
-- "last verification" lookup filter the audit log by action and time.
CREATE INDEX IF NOT EXISTS audit.idx_audit_action ON audit_log(action, ts);
"""


def utcnow():
    """Current time in UTC as 'YYYY-MM-DD HH:MM:SS' (sorts correctly as text)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def get_db():
    """Return this request's database connection, opening it on first use.

    Flask's g object lives for one request only, so each request gets its own
    connection and requests never share one between threads.
    """
    if "db" not in g:
        conn = sqlite3.connect(current_app.config["DATABASE"])
        conn.row_factory = sqlite3.Row  # rows can be read by name: row["status"]
        # SQLite ignores REFERENCES unless this is switched on for every
        # connection. With it on, a case cannot point to a user who does not exist.
        conn.execute("PRAGMA foreign_keys = ON")
        # Overwrite deleted data with zeros instead of leaving it in free space.
        conn.execute("PRAGMA secure_delete = ON")
        # The audit trail is a separate file, joined to this connection.
        conn.execute("ATTACH DATABASE ? AS audit", (current_app.config["AUDIT_DATABASE"],))
        g.db = conn
    return g.db


def close_db(exc=None):
    """Close the connection at the end of the request, even after an error.
    Anything not committed is rolled back, so a failed request leaves no half-saved data."""
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    """Create any missing tables and indexes. Safe to run on every start,
    because every statement uses IF NOT EXISTS and never touches existing data."""
    conn = get_db()
    conn.executescript(SCHEMA)
    conn.executescript(AUDIT_SCHEMA)
    _move_old_audit_log(conn)
    conn.commit()


def _move_old_audit_log(conn):
    """Older versions kept audit_log inside support.db. Copy those rows into
    audit.db (only if it is still empty, so nothing is ever duplicated), then
    remove the old table. Copy and removal happen in one transaction."""
    old = conn.execute("SELECT 1 FROM main.sqlite_master WHERE type = 'table' "
                       "AND name = 'audit_log'").fetchone()
    if old is None:
        return
    old_rows = conn.execute("SELECT COUNT(*) FROM main.audit_log").fetchone()[0]
    new_rows = conn.execute("SELECT COUNT(*) FROM audit.audit_log").fetchone()[0]
    if old_rows and new_rows:
        # Never guess with audit evidence: stop and let a person decide.
        raise RuntimeError("Both support.db and audit.db contain audit entries. "
                           "Move them by hand before starting the app.")
    if old_rows:
        conn.execute("INSERT INTO audit.audit_log SELECT * FROM main.audit_log")
    conn.execute("DROP TABLE main.audit_log")


def init_app(app):
    """Register close_db so Flask calls it after every request."""
    app.teardown_appcontext(close_db)
