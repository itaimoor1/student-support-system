"""Tamper-evident audit logging.

Every important action writes one row. Each row contains a SHA-256 hash that
covers its own content PLUS the hash of the previous row (a "hash chain", the
same idea as a blockchain). If somebody edits or deletes an old row, every
hash after it stops matching and verify_chain() reports exactly where.

What is NOT logged on purpose: passwords, case descriptions, message text,
note text (we log IDs only). The log must not become a second copy of
sensitive data.
"""
import hashlib

from flask import g, has_request_context, request

from .db import get_db, utcnow

# The very first row has no previous row, so it chains to this fixed value
# (64 zeros, the same length as a SHA-256 hash written in hex).
GENESIS = "0" * 64


def _hash(prev_hash, ts, actor_id, actor_username, action, target_type, target_id, details, ip):
    """SHA-256 of one audit row, including the previous row's hash.

    The fields are joined with "|" in a fixed order and None becomes "", so
    log() and verify_chain() always build exactly the same text for the same
    row. Changing any field, even by one character, gives a different hash.
    """
    parts = [prev_hash, ts, actor_id, actor_username, action, target_type, target_id, details, ip]
    text = "|".join("" if p is None else str(p) for p in parts)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def log(action, target_type=None, target_id=None, details="", actor=None):
    """Append one row to the audit log and commit.

    action      short code such as "CASE_VIEWED" or "LOGIN_FAILED"
    target_*    what the action was done to, e.g. ("case", 12)
    details     short extra facts (IDs, old -> new status), never personal content
    actor       the user who acted; defaults to the signed-in user (g.user).
                Login passes it explicitly because g.user is not set yet.
    """
    db = get_db()
    user = actor if actor is not None else getattr(g, "user", None)
    actor_id = user["id"] if user is not None else None
    actor_username = user["username"] if user is not None else None
    # The IP address helps investigate misuse; there is none outside a request
    # (for example when seed.py runs).
    ip = request.remote_addr if has_request_context() else None
    ts = utcnow()
    details = (details or "")[:500]  # cap the length so the log cannot be flooded

    # Take the database write lock BEFORE reading the last hash. Without it, two
    # requests running at the same moment could both read the same "last" row
    # and both chain to it, which would make verify_chain() report tampering
    # that never happened. If this request already changed data, its
    # transaction holds the write lock and nothing extra is needed.
    if not db.in_transaction:
        db.execute("BEGIN IMMEDIATE")
    last = db.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = last["entry_hash"] if last else GENESIS
    entry_hash = _hash(prev_hash, ts, actor_id, actor_username, action,
                       target_type, target_id, details, ip)
    db.execute(
        "INSERT INTO audit_log (ts, actor_id, actor_username, action, target_type, "
        "target_id, details, ip_address, prev_hash, entry_hash) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (ts, actor_id, actor_username, action, target_type, target_id, details, ip,
         prev_hash, entry_hash),
    )
    db.commit()  # also commits the business change that was just made


def verify_chain():
    """Re-calculate every hash from the first row to the last.

    Returns (is_ok, number_of_rows_checked, first_bad_row_id_or_None).
    - An EDITED row no longer matches its own stored entry_hash.
    - A DELETED row leaves a gap: the next row's prev_hash points at a hash
      that is no longer the one just before it.
    Either way the check stops at the first row that does not fit.
    """
    db = get_db()
    prev = GENESIS
    count = 0
    # Rows are read one at a time (not all into memory), oldest first.
    for row in db.execute("SELECT * FROM audit_log ORDER BY id ASC"):
        count += 1
        expected = _hash(row["prev_hash"], row["ts"], row["actor_id"], row["actor_username"],
                         row["action"], row["target_type"], row["target_id"],
                         row["details"], row["ip_address"])
        if row["prev_hash"] != prev or row["entry_hash"] != expected:
            return False, count, row["id"]
        prev = row["entry_hash"]
    return True, count, None


# ------------------------------------------------- on-demand verification ---
# Checking the whole chain reads every row, so it gets slower as the log grows
# (about 1.8 seconds for 300,000 rows on the developer laptop). It therefore
# runs when an administrator presses "Verify now", not on every page load.
# Each check is itself written to the log, so it is on record who checked,
# when, and what they found.

def record_verification():
    """Run verify_chain(), log the result as an AUDIT_VERIFIED row, return it."""
    ok, count, bad = verify_chain()
    if ok:
        details = f"result=ok entries={count}"
    else:
        details = f"result=failed first_bad={bad} entries={count}"
    log("AUDIT_VERIFIED", details=details)
    return ok, count, bad


def last_verification():
    """The most recent check as a dict, or None if nobody has checked yet."""
    row = get_db().execute(
        "SELECT ts, actor_username, details FROM audit_log "
        "WHERE action = 'AUDIT_VERIFIED' ORDER BY id DESC LIMIT 1").fetchone()
    if row is None:
        return None
    # details looks like "result=ok entries=120": split it into a dict.
    facts = dict(part.split("=", 1) for part in (row["details"] or "").split() if "=" in part)
    return {
        "ts": row["ts"],
        "by": row["actor_username"],
        "ok": facts.get("result") == "ok",
        "entries": int(facts.get("entries", 0)),
        "bad_id": facts.get("first_bad"),
    }
