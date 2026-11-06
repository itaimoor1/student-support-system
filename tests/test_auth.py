"""Authentication, session and password tests (STRIDE: Spoofing, Elevation)."""
from support.db import get_db


def test_login_redirects_each_role(app, make_client, helpers):
    for username, expected in [("student1", "/student/"), ("officer1", "/officer/"), ("admin1", "/admin/")]:
        c = make_client()
        r = helpers.login(c, username)
        assert r.status_code == 302
        assert c.get("/", follow_redirects=False).headers["Location"].endswith(expected)


def test_wrong_password_and_unknown_user_give_same_message(app, make_client, helpers):
    c1, c2 = make_client(), make_client()
    r1 = helpers.login(c1, "student1", "totally-wrong-password")
    r2 = helpers.login(c2, "no-such-user", "totally-wrong-password")
    assert r1.status_code == r2.status_code == 401
    assert b"Invalid username or password" in r1.data
    assert b"Invalid username or password" in r2.data  # no username enumeration


def test_account_locks_after_five_failures(app, make_client, helpers):
    c = make_client()
    for _ in range(5):
        helpers.login(c, "student1", "wrong-wrong-wrong")
    # Even the CORRECT password is refused while the account is locked.
    r = helpers.login(c, "student1")
    assert r.status_code == 401
    with app.app_context():
        row = get_db().execute("SELECT locked_until FROM users WHERE username='student1'").fetchone()
        assert row["locked_until"] is not None


def test_sql_injection_in_login_does_not_bypass(app, make_client, helpers):
    c = make_client()
    r = helpers.login(c, "admin1' OR '1'='1' --", "x")
    assert r.status_code == 401
    r = helpers.login(c, "student1", "' OR '1'='1")
    assert r.status_code == 401


def test_password_is_hashed_in_database(app):
    with app.app_context():
        h = get_db().execute("SELECT password_hash FROM users WHERE username='student1'").fetchone()[0]
    assert "Correct-Horse" not in h
    assert h.startswith(("scrypt:", "pbkdf2:"))


def test_pages_require_login(app, make_client):
    c = make_client()
    for url in ["/student/", "/officer/", "/admin/", "/admin/users", "/admin/audit", "/case/1"]:
        r = c.get(url)
        assert r.status_code == 302 and "/login" in r.headers["Location"], url


def test_csrf_blocks_post_without_token(app, make_client):
    c = make_client()
    c.get("/login")
    r = c.post("/login", data={"username": "student1", "password": "x"})
    assert r.status_code == 400


def test_csrf_blocks_post_with_wrong_token(app, make_client, helpers):
    c = make_client()
    helpers.login(c, "student1")
    r = c.post("/student/new", data={"csrf_token": "forged", "category": "Academic",
                                      "subject": "Hello", "description": "x" * 20})
    assert r.status_code == 400


def test_csrf_blocks_when_session_has_no_token(app, make_client):
    c = make_client()  # never loaded any page -> no token on the server side
    r = c.post("/login", data={"username": "a", "password": "b", "csrf_token": ""})
    assert r.status_code == 400


def test_csrf_token_rotates_after_login(app, make_client, helpers):
    c = make_client()
    before = helpers.token(c)
    helpers.login(c, "student1")
    c.get("/student/")
    with c.session_transaction() as s:
        assert s["_csrf"] != before  # session fixation defence


def test_session_cookie_flags(app, make_client):
    c = make_client()
    r = c.get("/login")
    cookie = r.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie


def test_security_headers_present(app, make_client):
    r = make_client().get("/login")
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]
    csp = r.headers["Content-Security-Policy"]
    assert "script-src 'self'" in csp
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp  # inline scripts stay blocked
    assert "object-src 'none'" in csp
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["Cache-Control"] == "no-store"


def test_pages_use_only_our_own_script_file(app, make_client, helpers):
    """Every <script> must be an external file from /static/. No inline code, no handlers."""
    import re
    helpers.make_case(app, officer="officer1")
    pages = [(None, "/login")]
    pages += [("student1", u) for u in ("/student/", "/student/new", "/case/1", "/profile", "/change-password")]
    pages += [("officer1", u) for u in ("/officer/", "/case/1")]
    pages += [("admin1", u) for u in ("/admin/", "/admin/cases", "/admin/users", "/admin/audit")]
    for user, url in pages:
        c = make_client()
        if user:
            helpers.login(c, user)
        html = c.get(url).get_data(as_text=True)
        tags = re.findall(r"<script\b[^>]*>", html, re.IGNORECASE)
        assert tags, url
        for tag in tags:
            assert re.search(r'src="/static/app\.js"', tag), (url, tag)
        assert not re.search(r"<script\b[^>]*>\s*[^<\s]", html), url     # no inline script body
        assert not re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE), url  # no onclick= etc.
    r = make_client().get("/static/app.js")
    assert r.status_code == 200 and "javascript" in r.headers["Content-Type"]


def test_disabled_account_is_logged_out_immediately(app, make_client, helpers):
    c = make_client()
    helpers.login(c, "student1")
    assert c.get("/student/").status_code == 200
    with app.app_context():
        db = get_db()
        db.execute("UPDATE users SET is_active = 0 WHERE username = 'student1'")
        db.commit()
    r = c.get("/student/")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_password_policy(app, make_client, helpers):
    c = make_client()
    helpers.login(c, "student1")
    for bad in ["short1", "password123", "student1student1"]:
        r = helpers.post(c, "/change-password", {
            "current_password": helpers.PASSWORD, "new_password": bad, "confirm_password": bad})
        assert r.status_code == 400, bad


def test_password_change_logs_out_other_sessions(app, make_client, helpers):
    laptop, phone = make_client(), make_client()
    helpers.login(laptop, "student1")
    helpers.login(phone, "student1")
    new = "A-brand-new-passphrase-42"
    r = helpers.post(laptop, "/change-password", {
        "current_password": helpers.PASSWORD, "new_password": new, "confirm_password": new})
    assert r.status_code == 302
    assert laptop.get("/student/").status_code == 200           # this device stays in
    assert phone.get("/student/").status_code == 302            # the other device is out


def test_forced_password_change_blocks_other_pages(app, make_client, helpers):
    with app.app_context():
        db = get_db()
        db.execute("UPDATE users SET must_change_password = 1 WHERE username = 'student1'")
        db.commit()
    c = make_client()
    helpers.login(c, "student1")
    r = c.get("/student/")
    assert r.status_code == 302 and "change-password" in r.headers["Location"]


def test_forced_password_change_page_hides_navigation_until_done(app, make_client, helpers):
    """Links that would only bounce back are hidden, and the reason is explained."""
    with app.app_context():
        db = get_db()
        db.execute("UPDATE users SET must_change_password = 1 WHERE username = 'officer1'")
        db.commit()
    c = make_client()
    helpers.login(c, "officer1")
    page = c.get("/change-password").get_data(as_text=True)
    assert "temporary password" in page
    assert "All my cases" not in page and 'role="search"' not in page
    new = "A-brand-new-passphrase-42"
    r = helpers.post(c, "/change-password", {"current_password": helpers.PASSWORD,
                                             "new_password": new, "confirm_password": new},
                     follow_redirects=True)
    page = r.get_data(as_text=True)
    assert "All my cases" in page and 'role="search"' in page


def test_logout_requires_post_and_clears_session(app, make_client, helpers):
    c = make_client()
    helpers.login(c, "student1")
    assert c.get("/logout").status_code == 405
    helpers.post(c, "/logout")
    assert c.get("/student/").status_code == 302


def test_error_pages_do_not_leak_details(app, make_client, helpers):
    c = make_client()
    helpers.login(c, "student1")
    r = c.get("/no/such/page")
    assert r.status_code == 404
    assert b"Traceback" not in r.data and b"/home/" not in r.data
