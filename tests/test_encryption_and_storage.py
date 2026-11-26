"""Encryption at rest and the separate audit database
(STRIDE: Information disclosure, Tampering)."""
import io
import os
import sqlite3

import pytest
from cryptography.fernet import Fernet, InvalidToken

from support import audit, create_app, crypto, db as dbmod
from support.db import get_db

PDF = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF"


def _raw(path):
    """The bytes of a file exactly as they sit on disk."""
    with open(path, "rb") as fh:
        return fh.read()


# ------------------------------------------------------------ unit tests ---
@pytest.mark.unit
def test_text_round_trip_and_fresh_iv_each_time(app):
    with app.app_context():
        a = crypto.encrypt_text("I am struggling with rent")
        b = crypto.encrypt_text("I am struggling with rent")
        assert a.startswith("enc1:") and "rent" not in a
        assert a != b                      # random IV: same text, different ciphertext
        assert crypto.decrypt_text(a) == crypto.decrypt_text(b) == "I am struggling with rent"


@pytest.mark.unit
def test_changed_or_unencrypted_values_are_refused(app):
    with app.app_context():
        token = crypto.encrypt_text("secret")
        flipped = token[:-6] + ("A" if token[-6] != "A" else "B") + token[-5:]
        with pytest.raises(InvalidToken):
            crypto.decrypt_text(flipped)   # HMAC signature no longer matches
        with pytest.raises(ValueError):
            crypto.decrypt_text("plain text")
        with pytest.raises(ValueError):
            crypto.decrypt_bytes(PDF)


@pytest.mark.unit
def test_wrong_key_cannot_read_and_key_rotation_can(app, tmp_path):
    with app.app_context():
        old_token = crypto.encrypt_text("written with the old key")
    new_key = Fernet.generate_key().decode()
    base = {"TESTING": True, "SECRET_KEY": "k", "UPLOAD_FOLDER": str(tmp_path / "u2"),
            "DATABASE": str(tmp_path / "other.db"), "AUDIT_DATABASE": str(tmp_path / "other_audit.db")}
    stranger = create_app({**base, "DATA_ENCRYPTION_KEYS": [new_key]})
    with stranger.app_context(), pytest.raises(InvalidToken):
        crypto.decrypt_text(old_token)
    old_key = app.config["DATA_ENCRYPTION_KEYS"][0]
    rotated = create_app({**base, "DATA_ENCRYPTION_KEYS": [new_key, old_key]})
    with rotated.app_context():
        assert crypto.decrypt_text(old_token) == "written with the old key"
        assert crypto.decrypt_text(crypto.encrypt_text("new")) == "new"


# ----------------------------------------------------- integration tests ---
def test_description_messages_and_notes_are_encrypted_in_the_database(app, make_client, helpers):
    stu = make_client()
    helpers.login(stu, "student1")
    r = helpers.post(stu, "/student/new", {"category": "Wellbeing", "subject": "Need help",
                                            "description": "DESC-SECRET my family situation"})
    case_id = int(r.headers["Location"].rsplit("/", 1)[1])
    admin = make_client()
    helpers.login(admin, "admin1")
    helpers.post(admin, f"/case/{case_id}/assign", {"officer_id": helpers.uid(app, "officer1")})
    off = make_client()
    helpers.login(off, "officer1")
    helpers.post(off, f"/case/{case_id}/message", {"body": "MSG-SECRET please call me"})
    helpers.post(off, f"/case/{case_id}/note", {"note": "NOTE-SECRET referred to GP"})

    # The people allowed to read them still see plain text...
    assert b"DESC-SECRET" in stu.get(f"/case/{case_id}").data
    page = off.get(f"/case/{case_id}").data
    assert b"MSG-SECRET" in page and b"NOTE-SECRET" in page
    # ...but neither database file contains them anywhere, not even in free pages.
    with app.app_context():
        get_db().commit()
    for path in (app.config["DATABASE"], app.config["AUDIT_DATABASE"]):
        raw = _raw(path)
        for secret in (b"DESC-SECRET", b"MSG-SECRET", b"NOTE-SECRET"):
            assert secret not in raw, (path, secret)
    with app.app_context():
        row = get_db().execute("SELECT description FROM cases WHERE id = ?", (case_id,)).fetchone()
        assert row["description"].startswith("enc1:")


def test_evidence_files_are_encrypted_on_disk(app, make_client, helpers):
    case_id = helpers.make_case(app, student="student1", officer="officer1")
    stu = make_client()
    helpers.login(stu, "student1")
    helpers.post(stu, f"/case/{case_id}/upload",
                 {"evidence": (io.BytesIO(PDF), "letter.pdf")}, content_type="multipart/form-data")
    with app.app_context():
        item = get_db().execute("SELECT id, stored_name FROM evidence").fetchone()
    raw = _raw(os.path.join(app.config["UPLOAD_FOLDER"], item["stored_name"]))
    assert raw.startswith(b"enc1:") and b"%PDF" not in raw
    # Downloading gives back the exact original file.
    assert stu.get(f"/evidence/{item['id']}").data == PDF


def test_changed_evidence_file_is_refused_and_logged(app, make_client, helpers):
    case_id = helpers.make_case(app, student="student1", officer="officer1")
    stu = make_client()
    helpers.login(stu, "student1")
    helpers.post(stu, f"/case/{case_id}/upload",
                 {"evidence": (io.BytesIO(PDF), "letter.pdf")}, content_type="multipart/form-data")
    with app.app_context():
        item = get_db().execute("SELECT id, stored_name FROM evidence").fetchone()
    path = os.path.join(app.config["UPLOAD_FOLDER"], item["stored_name"])
    with open(path, "wb") as fh:          # someone with disk access swaps the file
        fh.write(b"%PDF-1.4 a different, malicious file")
    assert stu.get(f"/evidence/{item['id']}").status_code == 404
    with app.app_context():
        assert get_db().execute("SELECT COUNT(*) FROM audit_log WHERE action = 'DECRYPT_FAILED'").fetchone()[0] == 1


def test_changed_description_shows_notice_and_is_logged(app, make_client, helpers):
    case_id = helpers.make_case(app, student="student1", description="ORIGINAL-TEXT is here")
    with app.app_context():
        db = get_db()
        db.execute("UPDATE cases SET description = 'enc1:not-a-real-token' WHERE id = ?", (case_id,))
        db.commit()
    stu = make_client()
    helpers.login(stu, "student1")
    r = stu.get(f"/case/{case_id}")
    assert r.status_code == 200 and b"could not be decrypted" in r.data
    with app.app_context():
        assert get_db().execute("SELECT COUNT(*) FROM audit_log WHERE action = 'DECRYPT_FAILED'").fetchone()[0] == 1


def test_audit_log_lives_in_its_own_database_file(app, make_client, helpers):
    helpers.make_case(app, student="student1", description="CASE-TEXT-ONLY-IN-MAIN")
    helpers.login(make_client(), "student1")
    main = sqlite3.connect(app.config["DATABASE"])
    assert main.execute("SELECT COUNT(*) FROM sqlite_master WHERE name = 'audit_log'").fetchone()[0] == 0
    main.close()
    separate = sqlite3.connect(app.config["AUDIT_DATABASE"])
    tables = {r[0] for r in separate.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert "audit_log" in tables and "cases" not in tables and "users" not in tables
    assert separate.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'LOGIN_SUCCESS'").fetchone()[0] == 1
    separate.close()


def test_old_single_database_is_migrated_safely(tmp_path):
    """A database from the previous version: one file, plain text, audit_log inside."""
    main_path, uploads = tmp_path / "old.db", tmp_path / "uploads"
    uploads.mkdir()
    conn = sqlite3.connect(main_path)
    conn.executescript(dbmod.SCHEMA)
    conn.executescript(dbmod.AUDIT_SCHEMA.replace("audit.audit_log", "audit_log")
                       .replace("audit.idx_audit_action", "idx_audit_action"))
    conn.execute("INSERT INTO users (username, full_name, email, password_hash, role, student_id, course, "
                 "created_at) VALUES ('s1', 'Sam', 's@x', 'h', 'student', 'S1', 'BSc', '2026-11-01 10:00:00')")
    conn.execute("INSERT INTO cases (student_user_id, category, subject, description, submitted_at, updated_at) "
                 "VALUES (1, 'Academic', 'Old case', 'OLD-PLAIN-DESCRIPTION', '2026-11-01', '2026-11-01')")
    conn.execute("INSERT INTO messages (case_id, sender_id, body, created_at) VALUES (1, 1, 'OLD-PLAIN-MESSAGE', '2026-11-01')")
    conn.execute("INSERT INTO evidence (case_id, uploader_id, original_name, stored_name, mime_type, size_bytes, "
                 "sha256, uploaded_at) VALUES (1, 1, 'a.pdf', 'abc123', 'application/pdf', 1, 'x', '2026-11-01')")
    prev = audit.GENESIS
    for i in range(3):
        h = audit._hash(prev, "2026-11-01 10:00:00", 1, "s1", "LOGIN_SUCCESS", "user", 1, "", "127.0.0.1")
        conn.execute("INSERT INTO audit_log (ts, actor_id, actor_username, action, target_type, target_id, "
                     "details, ip_address, prev_hash, entry_hash) VALUES (?,?,?,?,?,?,?,?,?,?)",
                     ("2026-11-01 10:00:00", 1, "s1", "LOGIN_SUCCESS", "user", 1, "", "127.0.0.1", prev, h))
        prev = h
    conn.commit()
    conn.close()
    (uploads / "abc123").write_bytes(PDF)

    app = create_app({"TESTING": True, "SECRET_KEY": "k", "DATABASE": str(main_path),
                      "AUDIT_DATABASE": str(tmp_path / "audit.db"), "UPLOAD_FOLDER": str(uploads),
                      "DATA_ENCRYPTION_KEYS": [Fernet.generate_key().decode()]})
    with app.app_context():
        db = get_db()
        assert db.execute("SELECT COUNT(*) FROM main.sqlite_master WHERE name = 'audit_log'").fetchone()[0] == 0
        assert audit.verify_chain() == (True, 3, None)          # all 3 entries moved, chain intact
        desc = db.execute("SELECT description FROM cases").fetchone()[0]
        assert desc.startswith("enc1:") and crypto.decrypt_text(desc) == "OLD-PLAIN-DESCRIPTION"
        assert crypto.decrypt_bytes((uploads / "abc123").read_bytes()) == PDF
    # No readable copy of the old text is left anywhere in the file.
    raw = _raw(main_path)
    assert b"OLD-PLAIN-MESSAGE" not in raw and b"OLD-PLAIN-DESCRIPTION" not in raw


def test_app_refuses_to_start_if_both_databases_hold_audit_entries(tmp_path):
    cfg = {"TESTING": True, "SECRET_KEY": "k", "DATABASE": str(tmp_path / "m.db"),
           "AUDIT_DATABASE": str(tmp_path / "a.db"), "UPLOAD_FOLDER": str(tmp_path / "u"),
           "DATA_ENCRYPTION_KEYS": [Fernet.generate_key().decode()]}
    app = create_app(cfg)
    with app.test_request_context():
        audit.log("TEST_EVENT")                     # one entry in the new audit.db
    conn = sqlite3.connect(cfg["DATABASE"])         # and an old-style table in support.db
    conn.executescript(dbmod.AUDIT_SCHEMA.replace("audit.audit_log", "audit_log")
                       .replace("audit.idx_audit_action", "idx_audit_action"))
    conn.execute("INSERT INTO audit_log (ts, action, prev_hash, entry_hash) VALUES ('t', 'OLD', 'p', 'h')")
    conn.commit()
    conn.close()
    with pytest.raises(RuntimeError, match="Both support.db and audit.db"):
        create_app(cfg)
