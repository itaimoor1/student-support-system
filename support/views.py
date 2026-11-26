"""Dashboards for each role, new-case form, and admin pages (users, cases, audit)."""
import re

from flask import (
    Blueprint, abort, flash, g, redirect, render_template, request, url_for,
)
from werkzeug.security import generate_password_hash

from . import audit, crypto, security, stats
from .auth import login_required, role_required
from .constants import CATEGORIES, STATUSES
from .db import get_db, utcnow

bp = Blueprint("views", __name__)

LIST_SQL = """
    SELECT c.id, c.category, c.subject, c.status, c.is_archived, c.submitted_at, c.updated_at,
           c.assigned_officer_id, s.full_name AS student_name, s.student_id AS student_number,
           o.full_name AS officer_name
    FROM cases c
    JOIN users s ON s.id = c.student_user_id
    LEFT JOIN users o ON o.id = c.assigned_officer_id
"""

# Administrators get the same list WITHOUT the subject column. The subject is
# written by the student and can be sensitive ("Struggling after bereavement"),
# so it is never even selected from the database for admin pages (least privilege).
ADMIN_LIST_SQL = LIST_SQL.replace("c.subject, ", "")


def _search(raw, admin=False):
    """Build a safe search filter from the ?q= box.

    Returns (sql_fragment, params, cleaned_query). The text is only ever passed
    as a ? parameter, never pasted into SQL. LIKE wildcards typed by the user
    (% and _) are escaped so they match literally. Admin searches never look at
    the subject, because admins are not allowed to know it.
    """
    q = security.clean_text(raw, 60)
    if not q:
        return "", [], ""
    like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    fields = ["s.full_name", "s.student_id", "c.category"]
    if not admin:
        fields.append("c.subject")
    parts = [f"{f} LIKE ? ESCAPE '\\'" for f in fields]
    params = [like] * len(fields)
    ref = re.fullmatch(r"(?:SC-?)?0*(\d{1,9})", q, re.IGNORECASE)
    if ref:
        parts.append("c.id = ?")
        params.append(int(ref.group(1)))
    return " AND (" + " OR ".join(parts) + ")", params, q


@bp.app_context_processor
def nav_counts():
    """Small numbers shown next to sidebar links (counts only, no case content)."""
    user = g.get("user")
    if user is None:
        return {"nav": {}}
    db = get_db()
    if user["role"] == "student":
        n = db.execute("SELECT COUNT(*) FROM cases WHERE student_user_id = ? AND status != 'Closed'",
                       (user["id"],)).fetchone()[0]
        return {"nav": {"mine": n}}
    if user["role"] == "officer":
        rows = db.execute("SELECT status, COUNT(*) FROM cases WHERE assigned_officer_id = ? "
                          "AND is_archived = 0 GROUP BY status", (user["id"],)).fetchall()
        return {"nav": {"by_status": dict(rows)}}
    n = db.execute("SELECT COUNT(*) FROM cases WHERE assigned_officer_id IS NULL "
                   "AND status != 'Closed'").fetchone()[0]
    return {"nav": {"unassigned": n}}


AUDIT_PAGE_SIZES = (20, 50, 100)
CASES_PER_PAGE = 25


def _page_window(page, pages, around=2):
    """Page numbers to show, e.g. [1, None, 4, 5, 6, 7, 8, None, 20]. None means a gap."""
    wanted = {1, pages} | set(range(page - around, page + around + 1))
    shown, last = [], 0
    for n in sorted(x for x in wanted if 1 <= x <= pages):
        if n - last > 1:
            shown.append(None)
        shown.append(n)
        last = n
    return shown


def _status_counts(rows):
    counts = {s: 0 for s in STATUSES}
    for r in rows:
        counts[r["status"]] += 1
    return counts


# ---------------------------------------------------------------- profile ---
ROLE_ABILITIES = {
    "student": ["Submit and track your own support requests",
                "Upload supporting evidence (checked and stored securely)",
                "Message your assigned support officer",
                "See only your own cases, never anyone else's"],
    "officer": ["View the cases assigned to you",
                "Update case status and add private staff notes",
                "Message the student on a case",
                "See only assigned cases"],
    "admin": ["Create, disable and reset user accounts",
              "Assign cases to officers and archive them",
              "Read the tamper-evident audit log",
              "Case subjects and content stay hidden from administrators (least privilege)"],
}


@bp.route("/profile")
@login_required
def profile():
    return render_template("profile.html", abilities=ROLE_ABILITIES[g.user["role"]])


# ---------------------------------------------------------------- student ---
@bp.route("/student/")
@login_required
@role_required("student")
def student_dashboard():
    db = get_db()
    all_rows = db.execute(LIST_SQL + " WHERE c.student_user_id = ?", (g.user["id"],)).fetchall()
    where, params, q = _search(request.args.get("q"))
    rows = db.execute(LIST_SQL + " WHERE c.student_user_id = ?" + where + " ORDER BY c.updated_at DESC",
                      [g.user["id"], *params]).fetchall()
    return render_template("student_dashboard.html", cases=rows, counts=_status_counts(all_rows), q=q)


@bp.route("/student/new", methods=["GET", "POST"])
@login_required
@role_required("student")
def new_case():
    form = {}
    if request.method == "POST":
        errors, form = security.validate_case_form(request.form)
        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("new_case.html", categories=CATEGORIES, form=form), 400
        now = utcnow()
        db = get_db()
        cur = db.execute(
            "INSERT INTO cases (student_user_id, category, subject, description, status, "
            "submitted_at, updated_at) VALUES (?,?,?,?, 'New', ?, ?)",
            (g.user["id"], form["category"], form["subject"],
             crypto.encrypt_text(form["description"]), now, now))
        audit.log("CASE_CREATED", "case", cur.lastrowid, f"category={form['category']}")
        flash("Your request has been submitted. You can add evidence below.", "ok")
        return redirect(url_for("cases.detail", case_id=cur.lastrowid))
    return render_template("new_case.html", categories=CATEGORIES, form=form)


# ---------------------------------------------------------------- officer ---
@bp.route("/officer/")
@login_required
@role_required("officer")
def officer_dashboard():
    status = request.args.get("status", "")
    sql = LIST_SQL + " WHERE c.assigned_officer_id = ?"
    params = [g.user["id"]]
    all_rows = get_db().execute(sql, params).fetchall()
    if status in STATUSES:  # whitelist: user input is never put into the SQL text
        sql += " AND c.status = ?"
        params.append(status)
    where, extra, q = _search(request.args.get("q"))
    rows = get_db().execute(sql + where + " ORDER BY c.updated_at DESC", params + extra).fetchall()
    return render_template("officer_dashboard.html", cases=rows, counts=_status_counts(all_rows),
                           statuses=STATUSES, active_status=status if status in STATUSES else "", q=q)


# ------------------------------------------------------------------ admin ---
@bp.route("/admin/")
@login_required
@role_required("admin")
def admin_dashboard():
    recent = get_db().execute(ADMIN_LIST_SQL + " WHERE c.assigned_officer_id IS NULL AND c.status != 'Closed' "
                              "ORDER BY c.submitted_at ASC LIMIT 10").fetchall()
    return render_template("admin_dashboard.html", unassigned=recent, **stats.admin_overview())


@bp.route("/admin/cases")
@login_required
@role_required("admin")
def admin_cases():
    status = request.args.get("status", "")
    sql, params = ADMIN_LIST_SQL + " WHERE 1 = 1", []
    if status in STATUSES:  # whitelist
        sql += " AND c.status = ?"
        params.append(status)
    elif status == "unassigned":
        sql += " AND c.assigned_officer_id IS NULL AND c.status != 'Closed'"
    where, extra, q = _search(request.args.get("q"), admin=True)
    db = get_db()
    base, args = sql + where, params + extra
    # Count first, then fetch one page only. Without paging, a large service
    # would send every case to the browser at once (2.5 s for 50,000 cases).
    total = db.execute(f"SELECT COUNT(*) FROM ({base})", args).fetchone()[0]
    pages = max(1, -(-total // CASES_PER_PAGE))  # ceiling division
    page = min(max(1, request.args.get("page", 1, type=int) or 1), pages)
    rows = db.execute(base + " ORDER BY c.updated_at DESC, c.id DESC LIMIT ? OFFSET ?",
                      args + [CASES_PER_PAGE, (page - 1) * CASES_PER_PAGE]).fetchall()
    active = status if (status in STATUSES or status == "unassigned") else ""
    return render_template(
        "admin_cases.html", cases=rows, q=q, statuses=STATUSES, active_status=active,
        total=total, page=page, pages=pages, page_links=_page_window(page, pages),
        first_row=(page - 1) * CASES_PER_PAGE + 1 if total else 0,
        last_row=min(page * CASES_PER_PAGE, total))


@bp.route("/admin/users")
@login_required
@role_required("admin")
def admin_users():
    rows = get_db().execute(
        "SELECT id, username, full_name, email, role, student_id, is_active, last_login_at "
        "FROM users ORDER BY role, full_name").fetchall()
    return render_template("admin_users.html", users=rows)


@bp.route("/admin/users/new", methods=["GET", "POST"])
@login_required
@role_required("admin")
def admin_user_new():
    form = {}
    if request.method == "POST":
        errors, form = security.validate_new_user(request.form)
        db = get_db()
        if not errors:
            if db.execute("SELECT 1 FROM users WHERE username = ?", (form["username"],)).fetchone():
                errors.append("That username is already taken.")
            if form["student_id"] and db.execute(
                    "SELECT 1 FROM users WHERE student_id = ?", (form["student_id"],)).fetchone():
                errors.append("That Student ID already exists.")
        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("admin_user_new.html", form=form), 400
        temp = security.generate_password()
        cur = db.execute(
            "INSERT INTO users (username, full_name, email, password_hash, role, student_id, course, "
            "must_change_password, created_at) VALUES (?,?,?,?,?,?,?,1,?)",
            (form["username"], form["full_name"], form["email"], generate_password_hash(temp),
             form["role"], form["student_id"], form["course"], utcnow()))
        audit.log("USER_CREATED", "user", cur.lastrowid, f"role={form['role']}")
        # Shown once, directly in this response (not stored in the cookie session).
        return render_template("temp_password.html", username=form["username"], password=temp)
    return render_template("admin_user_new.html", form=form)


def _target_user(user_id):
    user = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        abort(404)
    return user


@bp.route("/admin/users/<int:user_id>/toggle", methods=["POST"])
@login_required
@role_required("admin")
def admin_user_toggle(user_id):
    user = _target_user(user_id)
    if user["id"] == g.user["id"]:
        flash("You cannot disable your own account.", "error")
        return redirect(url_for("views.admin_users"))
    new_state = 0 if user["is_active"] else 1
    # Bumping session_version logs the user out of every device immediately.
    get_db().execute("UPDATE users SET is_active = ?, session_version = session_version + 1 WHERE id = ?",
                     (new_state, user_id))
    audit.log("USER_ENABLED" if new_state else "USER_DISABLED", "user", user_id)
    flash("Account enabled." if new_state else "Account disabled and signed out.", "ok")
    return redirect(url_for("views.admin_users"))


@bp.route("/admin/users/<int:user_id>/reset", methods=["POST"])
@login_required
@role_required("admin")
def admin_user_reset(user_id):
    user = _target_user(user_id)
    temp = security.generate_password()
    get_db().execute(
        "UPDATE users SET password_hash = ?, must_change_password = 1, failed_attempts = 0, "
        "locked_until = NULL, session_version = session_version + 1 WHERE id = ?",
        (generate_password_hash(temp), user_id))
    audit.log("PASSWORD_RESET", "user", user_id)
    return render_template("temp_password.html", username=user["username"], password=temp)


@bp.route("/admin/audit")
@login_required
@role_required("admin")
def admin_audit():
    # Page size comes from a fixed list (whitelist), so a visitor cannot ask
    # for a huge page and slow the server down.
    per_page = request.args.get("per_page", type=int)
    if per_page not in AUDIT_PAGE_SIZES:
        per_page = AUDIT_PAGE_SIZES[0]
    db = get_db()
    total = db.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
    pages = max(1, -(-total // per_page))
    page = request.args.get("page", 1, type=int) or 1
    page = min(max(1, page), pages)  # out-of-range or junk values land on a real page
    rows = db.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ? OFFSET ?",
                      (per_page, (page - 1) * per_page)).fetchall()
    return render_template(
        "admin_audit.html", rows=rows, page=page, pages=pages, total=total, per_page=per_page,
        page_sizes=AUDIT_PAGE_SIZES, page_links=_page_window(page, pages),
        first_row=(page - 1) * per_page + 1 if total else 0,
        last_row=min(page * per_page, total),
        last_check=audit.last_verification())


@bp.route("/admin/audit/verify", methods=["POST"])
@login_required
@role_required("admin")
def admin_audit_verify():
    """Check the whole hash chain now ("Verify now" button).

    POST only, so it needs a CSRF token like every other action. It never
    changes existing rows: it only reads them and then appends one
    AUDIT_VERIFIED row with the result.
    """
    ok, count, bad_id = audit.record_verification()
    if ok:
        flash(f"Integrity verified: all {count} entries link correctly.", "ok")
    else:
        flash(f"Tampering detected at entry #{bad_id}. Investigate immediately.", "error")
    return redirect(url_for("views.admin_audit"))
