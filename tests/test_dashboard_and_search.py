"""Admin statistics dashboard and the case search box.

STRIDE: Information disclosure (admin must not learn subjects, even through
search) and Tampering (search text must never change the SQL).
"""

SECRET = "SECRET-SUBJECT-Rent-arrears"


def test_admin_dashboard_shows_stats_without_case_content(app, make_client, helpers):
    helpers.make_case(app, subject=SECRET, description="PRIVATE-DESCRIPTION", category="Financial")
    helpers.make_case(app, officer="officer1", status="Closed", category="Academic")
    c = make_client()
    helpers.login(c, "admin1")
    r = c.get("/admin/")
    assert r.status_code == 200
    page = r.get_data(as_text=True)
    for text in ("Total cases", "Open cases", "Unassigned", "Resolved",
                 "New requests, last 14 days", "Cases by status", "Cases by category",
                 "Officer workload", "Integrity not checked yet"):
        assert text in page
    assert SECRET not in page and "PRIVATE-DESCRIPTION" not in page


def test_admin_dashboard_counts_failed_logins(app, make_client, helpers):
    bad = make_client()
    helpers.login(bad, "student1", "wrong-password-xyz")
    c = make_client()
    helpers.login(c, "admin1")
    page = c.get("/admin/").get_data(as_text=True)
    assert "Failed sign-ins (24 h)" in page


def test_dashboard_pages_are_admin_only(app, make_client, helpers):
    for user in ("student1", "officer1"):
        c = make_client()
        helpers.login(c, user)
        assert c.get("/admin/").status_code == 403


def test_student_search_finds_own_cases_only(app, make_client, helpers):
    helpers.make_case(app, student="student1", subject="Laptop broken")
    helpers.make_case(app, student="student2", subject="Laptop stolen")
    c = make_client()
    helpers.login(c, "student1")
    page = c.get("/student/?q=Laptop").data
    assert b"Laptop broken" in page
    assert b"Laptop stolen" not in page


def test_officer_search_by_subject_and_reference(app, make_client, helpers):
    case_id = helpers.make_case(app, officer="officer1", subject="Visa letter needed")
    helpers.make_case(app, officer="officer1", subject="Library fine")
    c = make_client()
    helpers.login(c, "officer1")
    page = c.get("/officer/?q=visa").data
    assert b"Visa letter needed" in page and b"Library fine" not in page
    page = c.get(f"/officer/?q=SC-{case_id:05d}").data
    assert b"Visa letter needed" in page and b"Library fine" not in page


def test_admin_search_never_matches_on_subject(app, make_client, helpers):
    """If admin search looked at subjects, the result count would leak them."""
    helpers.make_case(app, subject=SECRET)
    c = make_client()
    helpers.login(c, "admin1")
    page = c.get("/admin/cases?q=Rent-arrears").get_data(as_text=True)
    assert "0 cases" in page
    page = c.get("/admin/cases?q=Sara").get_data(as_text=True)  # student name is allowed
    assert "1 case" in page and SECRET not in page


def test_search_wildcards_and_sql_are_treated_as_text(app, make_client, helpers):
    helpers.make_case(app, subject="Normal request")
    c = make_client()
    helpers.login(c, "student1")
    # A bare % would match everything if it were not escaped.
    assert b"Normal request" not in c.get("/student/?q=%25").data
    r = c.get("/student/?q=' OR 1=1 --")
    assert r.status_code == 200
    assert b"Normal request" not in r.data


def test_admin_status_filter(app, make_client, helpers):
    helpers.make_case(app, officer="officer1", status="Closed")
    helpers.make_case(app)  # New and unassigned
    c = make_client()
    helpers.login(c, "admin1")
    assert "1 case" in c.get("/admin/cases?status=Closed").get_data(as_text=True)
    assert "1 case" in c.get("/admin/cases?status=unassigned").get_data(as_text=True)
    # Unknown values are ignored (whitelist), not passed to SQL.
    assert "2 cases" in c.get("/admin/cases?status=DROP TABLE").get_data(as_text=True)


def test_admin_case_list_is_paginated(app, make_client, helpers):
    from support.views import CASES_PER_PAGE
    for i in range(CASES_PER_PAGE + 5):
        helpers.make_case(app, status="Closed" if i % 2 else "New")
    c = make_client()
    helpers.login(c, "admin1")
    page1 = c.get("/admin/cases").get_data(as_text=True)
    assert f"{CASES_PER_PAGE + 5} cases" in page1
    assert f"Showing 1 to {CASES_PER_PAGE} of {CASES_PER_PAGE + 5}" in page1
    assert page1.count('<tr') - 1 == CASES_PER_PAGE        # header row + one page of cases
    page2 = c.get("/admin/cases?page=2").get_data(as_text=True)
    assert f"Showing {CASES_PER_PAGE + 1} to {CASES_PER_PAGE + 5}" in page2
    # Junk or out-of-range page numbers land on a real page.
    assert "Showing 1 to" in c.get("/admin/cases?page=abc").get_data(as_text=True)
    assert f"Showing {CASES_PER_PAGE + 1} to" in c.get("/admin/cases?page=999").get_data(as_text=True)
    # Page links keep the status filter.
    closed = c.get("/admin/cases?status=Closed").get_data(as_text=True)
    assert "15 cases" in closed and "Showing" not in closed   # one page only: no page links
