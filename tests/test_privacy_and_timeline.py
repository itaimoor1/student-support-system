"""Admin privacy (subject hidden) and the case activity timeline.

STRIDE: Information disclosure. Administrators must not see what a student
wrote, and the timeline must never leak internal notes to students.
"""
from support.db import get_db

SECRET_SUBJECT = "SECRET-SUBJECT-Bereavement"
SECRET_NOTE = "SECRET-NOTE-TEXT-for-staff"


def _busy_case(app, helpers, make_client):
    """A case that has been assigned, updated, messaged and noted, using the real routes."""
    case_id = helpers.make_case(app, subject=SECRET_SUBJECT)
    admin = make_client()
    helpers.login(admin, "admin1")
    helpers.post(admin, f"/case/{case_id}/assign", {"officer_id": helpers.uid(app, "officer1")})
    officer = make_client()
    helpers.login(officer, "officer1")
    helpers.post(officer, f"/case/{case_id}/status", {"status": "In Progress"})
    helpers.post(officer, f"/case/{case_id}/note", {"note": SECRET_NOTE})
    helpers.post(officer, f"/case/{case_id}/message", {"body": "Hello, how can I help?"})
    return case_id, admin, officer


# ------------------------------------------------------------ admin privacy ---
def test_admin_all_cases_hides_subject(app, make_client, helpers):
    helpers.make_case(app, subject=SECRET_SUBJECT, category="Wellbeing")
    c = make_client()
    helpers.login(c, "admin1")
    r = c.get("/admin/cases")
    assert r.status_code == 200
    assert SECRET_SUBJECT.encode() not in r.data
    assert b"Wellbeing" in r.data  # operational metadata is still shown


def test_admin_dashboard_hides_subject(app, make_client, helpers):
    helpers.make_case(app, subject=SECRET_SUBJECT)  # unassigned, so it is listed
    c = make_client()
    helpers.login(c, "admin1")
    r = c.get("/admin/")
    assert r.status_code == 200
    assert SECRET_SUBJECT.encode() not in r.data


def test_admin_case_details_hide_subject(app, make_client, helpers):
    case_id = helpers.make_case(app, subject=SECRET_SUBJECT, officer="officer1")
    c = make_client()
    helpers.login(c, "admin1")
    r = c.get(f"/case/{case_id}")
    assert r.status_code == 200
    assert SECRET_SUBJECT.encode() not in r.data
    assert b"SC-%05d" % case_id in r.data


def test_student_sees_subject_of_own_case(app, make_client, helpers):
    case_id = helpers.make_case(app, subject=SECRET_SUBJECT)
    c = make_client()
    helpers.login(c, "student1")
    assert SECRET_SUBJECT.encode() in c.get(f"/case/{case_id}").data
    assert SECRET_SUBJECT.encode() in c.get("/student/").data


def test_officer_sees_subject_of_assigned_case(app, make_client, helpers):
    case_id = helpers.make_case(app, subject=SECRET_SUBJECT, officer="officer1")
    c = make_client()
    helpers.login(c, "officer1")
    assert SECRET_SUBJECT.encode() in c.get(f"/case/{case_id}").data
    assert SECRET_SUBJECT.encode() in c.get("/officer/").data


# ----------------------------------------------------------------- timeline ---
def test_student_timeline_shows_only_permitted_events(app, make_client, helpers):
    case_id, _admin, _officer = _busy_case(app, helpers, make_client)
    student = make_client()
    helpers.login(student, "student1")
    page = student.get(f"/case/{case_id}").data
    for text in (b"Case activity", b"Case submitted", b"Support officer assigned",
                 b"Status changed to In Progress", b"Message sent"):
        assert text in page
    assert b"Internal note added" not in page
    assert SECRET_NOTE.encode() not in page
    # Admins appear as a role, not by name.
    assert b"Administrator" in page
    assert b"Ada Admin" not in page


def test_officer_timeline_shows_case_events_in_order(app, make_client, helpers):
    case_id, _admin, officer = _busy_case(app, helpers, make_client)
    page = officer.get(f"/case/{case_id}").get_data(as_text=True)
    # Look only inside the timeline card (the flash message also says "Message sent").
    timeline = page[page.index("Case activity"):]
    timeline = timeline[:timeline.index("</ol>")]
    order = ["Case submitted", "Support officer assigned", "Status changed to In Progress",
             "Internal note added", "Message sent"]
    positions = [timeline.index(label) for label in order]
    assert positions == sorted(positions)  # chronological
    assert SECRET_NOTE not in timeline  # note text is shown in the notes card only


def test_timeline_hides_views_and_access_denials(app, make_client, helpers):
    case_id, _admin, officer = _busy_case(app, helpers, make_client)
    officer.get(f"/case/{case_id}")  # staff view is audited
    intruder = make_client()
    helpers.login(intruder, "student2")
    intruder.get(f"/case/{case_id}")  # denied and audited
    student = make_client()
    helpers.login(student, "student1")
    page = student.get(f"/case/{case_id}").data
    with app.app_context():
        actions = {r[0] for r in get_db().execute(
            "SELECT action FROM audit_log WHERE target_id = ?", (case_id,))}
    assert {"CASE_VIEWED", "ACCESS_DENIED"} <= actions  # they exist in the audit log...
    assert b"VIEWED" not in page and b"ACCESS_DENIED" not in page  # ...but not in the timeline


def test_unauthorised_user_cannot_see_timeline(app, make_client, helpers):
    case_id, _admin, _officer = _busy_case(app, helpers, make_client)
    other_student = make_client()
    helpers.login(other_student, "student2")
    r = other_student.get(f"/case/{case_id}")
    assert r.status_code == 404
    assert b"Case activity" not in r.data
    other_officer = make_client()
    helpers.login(other_officer, "officer2")
    assert other_officer.get(f"/case/{case_id}").status_code == 404


def test_admin_case_page_has_no_timeline(app, make_client, helpers):
    case_id, admin, _officer = _busy_case(app, helpers, make_client)
    page = admin.get(f"/case/{case_id}").data
    assert b"Case activity" not in page
    assert b"Internal note added" not in page
