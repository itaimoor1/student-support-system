"""End-to-end tests: whole user journeys through the running application.

Unlike the other tests, these use no shortcuts. Each user signs in through the
real login form, every form is submitted with the CSRF token read from the HTML
page (exactly as a browser does), and the result is checked on the pages each
role would see next. The only thing missing compared with a real browser is
JavaScript, which the app does not need (it is progressive enhancement only).
"""
import io
import re

import pytest

from support import audit

pytestmark = pytest.mark.e2e

PDF = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF"


def form_token(html):
    """Read the CSRF token from a page's hidden form field, like a browser would."""
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def page(client, url):
    r = client.get(url, follow_redirects=True)
    assert r.status_code == 200, url
    return r.get_data(as_text=True)


def submit(client, page_url, action, data=None, **kwargs):
    """Open page_url, take the token from it, then submit a form to action."""
    payload = dict(data or {})
    payload["csrf_token"] = form_token(page(client, page_url))
    return client.post(action, data=payload, **kwargs)


def sign_in(client, username, password):
    return submit(client, "/login", "/login", {"username": username, "password": password},
                  follow_redirects=True)


def test_support_case_full_lifecycle(app, make_client, helpers):
    pw = helpers.PASSWORD
    student, admin, officer = make_client(), make_client(), make_client()

    # 1. Student signs in, submits a request and attaches evidence.
    assert "Sara" in sign_in(student, "student1", pw).get_data(as_text=True)
    r = submit(student, "/student/new", "/student/new", {
        "category": "Financial", "subject": "Hardship fund question",
        "description": "My loan payment is late and I cannot pay rent this month."})
    case_url = r.headers["Location"]
    case_id = int(re.search(r"/case/(\d+)", case_url).group(1))
    r = submit(student, case_url, f"/case/{case_id}/upload",
               {"evidence": (io.BytesIO(PDF), "bank-letter.pdf")}, content_type="multipart/form-data")
    assert r.status_code == 302
    assert "bank-letter.pdf" in page(student, case_url)

    # 2. Admin sees the new case (without its subject) and assigns an officer.
    sign_in(admin, "admin1", pw)
    assert "Hardship fund question" not in page(admin, "/admin/cases")
    submit(admin, case_url, f"/case/{case_id}/assign", {"officer_id": helpers.uid(app, "officer1")})

    # 3. Officer finds it on their dashboard, writes to the student, keeps a
    #    private note and moves the case on.
    sign_in(officer, "officer1", pw)
    assert "Hardship fund question" in page(officer, "/officer/")
    assert "bank-letter.pdf" in page(officer, case_url)
    submit(officer, case_url, f"/case/{case_id}/message",
           {"body": "Thanks Sara, please book a call with the money advice team."})
    submit(officer, case_url, f"/case/{case_id}/note", {"note": "PRIVATE-referred to hardship panel"})
    submit(officer, case_url, f"/case/{case_id}/status", {"status": "Awaiting Student"})

    # 4. Student sees the reply and the new status, but never the private note.
    html = page(student, case_url)
    assert "money advice team" in html and "Awaiting Student" in html
    assert "PRIVATE-referred" not in html
    submit(student, case_url, f"/case/{case_id}/message", {"body": "Booked for Tuesday, thank you."})
    assert "Booked for Tuesday" in page(officer, case_url)

    # 5. Officer closes the case; admin archives it; it is now read-only.
    submit(officer, case_url, f"/case/{case_id}/status", {"status": "Closed"})
    submit(admin, case_url, f"/case/{case_id}/archive")
    submit(student, case_url, f"/case/{case_id}/message", {"body": "One more thing"})
    assert "One more thing" not in page(officer, case_url)

    # 6. Every step was recorded and the audit chain is still intact.
    r = submit(admin, "/admin/audit", "/admin/audit/verify", follow_redirects=True)
    assert "Integrity verified" in r.get_data(as_text=True)
    audit_html = page(admin, "/admin/audit?per_page=100")
    with app.app_context():
        ok, _count, _bad = audit.verify_chain()
    assert ok
    for action in ("CASE_CREATED", "CASE_ASSIGNED", "STATUS_CHANGED", "NOTE_ADDED", "CASE_ARCHIVED"):
        assert action in audit_html, action


def test_new_staff_account_onboarding_and_removal(app, make_client, helpers):
    admin, newbie = make_client(), make_client()

    # 1. Admin creates an officer account; a temporary password is shown once.
    sign_in(admin, "admin1", helpers.PASSWORD)
    r = submit(admin, "/admin/users/new", "/admin/users/new", {
        "username": "nina.officer", "full_name": "Nina Officer", "email": "nina@uni.example",
        "role": "officer"})
    temp = re.search(r'<div class="pwbox">([^<]+)</div>', r.get_data(as_text=True)).group(1).strip()

    # 2. The new officer signs in and is forced to choose their own password
    #    before any other page opens.
    r = sign_in(newbie, "nina.officer", temp)
    assert r.request.path == "/change-password"
    assert newbie.get("/officer/").status_code == 302
    new_pw = "Nina-Chooses-Her-Own-77"
    submit(newbie, "/change-password", "/change-password", {
        "current_password": temp, "new_password": new_pw, "confirm_password": new_pw})
    assert newbie.get("/officer/").status_code == 200

    # 3. The temporary password no longer works.
    other = make_client()
    assert sign_in(other, "nina.officer", temp).request.path == "/login"

    # 4. Admin disables the account; the officer is signed out at once.
    nina_id = helpers.uid(app, "nina.officer")
    submit(admin, "/admin/users", f"/admin/users/{nina_id}/toggle")
    r = newbie.get("/officer/")
    assert r.status_code == 302 and "/login" in r.headers["Location"]
