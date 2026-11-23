"""Audit trail tests (STRIDE: Repudiation, Tampering)."""
import pytest

from support import audit
from support.db import get_db


def _actions(app):
    with app.app_context():
        return [r["action"] for r in get_db().execute("SELECT action FROM audit_log ORDER BY id")]


def test_key_actions_are_logged(app, make_client, helpers):
    case_id = helpers.make_case(app, student="student1", officer="officer1")
    stu, off = make_client(), make_client()
    helpers.login(stu, "student1")
    helpers.login(off, "officer1")
    helpers.post(off, f"/case/{case_id}/status", {"status": "In Progress"})
    helpers.post(off, f"/case/{case_id}/note", {"note": "Called the student."})
    helpers.post(stu, f"/case/{case_id}/message", {"body": "Thank you."})
    seen = _actions(app)
    for expected in ["LOGIN_SUCCESS", "STATUS_CHANGED", "NOTE_ADDED", "MESSAGE_SENT", "CASE_VIEWED"]:
        if expected == "CASE_VIEWED":
            off.get(f"/case/{case_id}")
            seen = _actions(app)
        assert expected in seen, expected


def test_failed_login_is_logged_without_the_typed_username(app, make_client, helpers):
    c = make_client()
    helpers.login(c, "my-secret-typed-text", "whatever")
    with app.app_context():
        rows = get_db().execute("SELECT * FROM audit_log WHERE action='LOGIN_FAILED'").fetchall()
        assert len(rows) == 1
        assert "my-secret-typed-text" not in str(dict(rows[0]))


def test_audit_never_contains_sensitive_content(app, make_client, helpers):
    case_id = helpers.make_case(app, student="student1", officer="officer1")
    off = make_client()
    helpers.login(off, "officer1")
    helpers.post(off, f"/case/{case_id}/note", {"note": "HIGHLY-SENSITIVE-NOTE-TEXT"})
    with app.app_context():
        dump = " ".join(str(dict(r)) for r in get_db().execute("SELECT * FROM audit_log"))
    assert "HIGHLY-SENSITIVE-NOTE-TEXT" not in dump


def test_chain_verifies_when_untouched(app, make_client, helpers):
    c = make_client()
    helpers.login(c, "student1")
    helpers.login(make_client(), "officer1")
    with app.app_context():
        ok, count, bad = audit.verify_chain()
    assert ok and count >= 2 and bad is None


def test_tampering_with_a_row_is_detected(app, make_client, helpers):
    c = make_client()
    helpers.login(c, "student1")
    helpers.login(make_client(), "officer1")
    helpers.login(make_client(), "admin1")
    with app.app_context():
        db = get_db()
        db.execute("UPDATE audit_log SET actor_username = 'someone-else' WHERE id = 2")
        db.commit()
        ok, _count, bad = audit.verify_chain()
    assert not ok and bad == 2


def test_deleting_a_row_is_detected(app, make_client, helpers):
    helpers.login(make_client(), "student1")
    helpers.login(make_client(), "officer1")
    helpers.login(make_client(), "admin1")
    with app.app_context():
        db = get_db()
        db.execute("DELETE FROM audit_log WHERE id = 2")
        db.commit()
        ok, _count, bad = audit.verify_chain()
    assert not ok and bad == 3


def test_admin_audit_page_shows_tamper_warning(app, make_client, helpers):
    admin = make_client()
    helpers.login(admin, "admin1")
    assert b"Integrity verified" in admin.get("/admin/audit").data
    with app.app_context():
        db = get_db()
        db.execute("UPDATE audit_log SET action = 'NOTHING_TO_SEE' WHERE id = 1")
        db.commit()
    assert b"Tampering detected" in admin.get("/admin/audit").data


@pytest.mark.unit
def test_no_route_exists_to_edit_or_delete_audit_rows(app):
    rules = [r.rule for r in app.url_map.iter_rules() if "audit" in r.rule]
    assert rules == ["/admin/audit"]
    methods = [r.methods for r in app.url_map.iter_rules() if r.rule == "/admin/audit"][0]
    assert "POST" not in methods and "DELETE" not in methods


# ------------------------------------------------------- audit pagination ---
def _fill_log(app, n):
    from support import audit
    with app.test_request_context():
        for i in range(n):
            audit.log("TEST_EVENT", "case", i + 1, f"filler {i + 1}")


def test_audit_log_is_paginated_newest_first(app, make_client, helpers):
    _fill_log(app, 45)
    c = make_client()
    helpers.login(c, "admin1")  # adds a LOGIN_SUCCESS entry, so 46 in total
    page1 = c.get("/admin/audit").get_data(as_text=True)
    assert "Showing 1 to 20 of 46" in page1
    assert "LOGIN_SUCCESS" in page1          # newest entry is on page 1
    assert "filler 1<" not in page1          # oldest entry is not
    page3 = c.get("/admin/audit?page=3").get_data(as_text=True)
    assert "Showing 41 to 46 of 46" in page3
    assert "filler 1<" in page3


def test_audit_page_size_is_whitelisted(app, make_client, helpers):
    _fill_log(app, 60)
    c = make_client()
    helpers.login(c, "admin1")
    assert "Showing 1 to 50 of 61" in c.get("/admin/audit?per_page=50").get_data(as_text=True)
    # Anything not in the list (huge, negative, text) falls back to 20 rows.
    for bad in ("100000", "-5", "abc"):
        assert "Showing 1 to 20 of 61" in c.get(f"/admin/audit?per_page={bad}").get_data(as_text=True)


def test_audit_page_number_out_of_range_is_clamped(app, make_client, helpers):
    _fill_log(app, 25)
    c = make_client()
    helpers.login(c, "admin1")
    r = c.get("/admin/audit?page=999")
    assert r.status_code == 200
    assert "Showing 21 to 26 of 26" in r.get_data(as_text=True)
    for bad in ("0", "-3", "abc"):
        assert "Showing 1 to 20 of 26" in c.get(f"/admin/audit?page={bad}").get_data(as_text=True)


@pytest.mark.unit
def test_page_window_shows_gaps():
    from support.views import _page_window
    assert _page_window(1, 1) == [1]
    assert _page_window(1, 4) == [1, 2, 3, 4]
    assert _page_window(10, 20) == [1, None, 8, 9, 10, 11, 12, None, 20]
