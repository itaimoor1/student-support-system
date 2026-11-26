"""Numbers and chart shapes for the administrator dashboard.

Privacy: everything here is a COUNT. No subject, description, message or
note text is read, so the dashboard respects the admin least-privilege rule.

Charts are plain SVG drawn on the server. There is no JavaScript (the
Content-Security-Policy forbids it) and no style="" attributes: sizes are SVG
geometry attributes, and hover text uses the built-in SVG <title> tooltip.
"""
from datetime import datetime, timedelta, timezone

from .audit import last_verification
from .constants import CATEGORIES, STATUSES
from .db import get_db

TRAIL_DAYS = 14  # length of the "requests per day" chart


def _since(days=0, hours=0):
    """UTC time `days`/`hours` ago, in the same text format as the database,
    so it can be compared directly in SQL (ts >= ?)."""
    t = datetime.now(timezone.utc) - timedelta(days=days, hours=hours)
    return t.strftime("%Y-%m-%d %H:%M:%S")


def _count(sql, params=()):
    """Run a COUNT(*) query and return the number. Values are always passed as
    ? parameters; the SQL text itself is fixed in this file."""
    return get_db().execute(sql, params).fetchone()[0]


# ------------------------------------------------------------------ shapes ---
def _column_path(x, y, w, h, r=4):
    """A column with a rounded top (data end) and a square base."""
    r = min(r, w / 2, h)
    base = y + h
    return (f"M{x:.1f},{base:.1f} V{y + r:.1f} Q{x:.1f},{y:.1f} {x + r:.1f},{y:.1f} "
            f"H{x + w - r:.1f} Q{x + w:.1f},{y:.1f} {x + w:.1f},{y + r:.1f} V{base:.1f} Z")


def _bar_path(x, y, w, h, r=4):
    """A horizontal bar with a rounded right end (data end) and a square start."""
    r = min(r, h / 2, w)
    end = x + w
    return (f"M{x:.1f},{y:.1f} H{end - r:.1f} Q{end:.1f},{y:.1f} {end:.1f},{y + r:.1f} "
            f"V{y + h - r:.1f} Q{end:.1f},{y + h:.1f} {end - r:.1f},{y + h:.1f} H{x:.1f} Z")


def _nice_max(value):
    """Round the axis top up to 4, 8, 12... so gridlines land on whole numbers."""
    step = max(1, -(-value // 4))
    return step * 4


def column_chart(days):
    """days: list of (label, count) oldest first. Returns geometry for the template.

    All sizes are worked out here in Python, so the template only places
    ready-made numbers into SVG attributes (no inline styles, no scripts).
    """
    # Canvas size and margins in SVG units; the plot area is what is left.
    width, height, left, top, bottom = 560, 190, 30, 16, 26
    plot_w, plot_h = width - left - 8, height - top - bottom
    top_value = _nice_max(max((c for _, c in days), default=0))
    slot = plot_w / len(days)
    bar_w = min(24, slot * 0.62)
    peak = max((c for _, c in days), default=0)
    bars = []
    for i, (label, count) in enumerate(days):
        # Centre the column in its slot; its height is proportional to the count.
        x = left + i * slot + (slot - bar_w) / 2
        h = plot_h * count / top_value
        y = top + plot_h - h
        bars.append({
            "path": _column_path(x, y, bar_w, h) if count else "",
            "hit_x": f"{left + i * slot:.1f}", "hit_w": f"{slot:.1f}",
            "cx": f"{x + bar_w / 2:.1f}", "label_y": f"{y - 6:.1f}",
            "label": label, "count": count,
            # Selective direct labels: only the peak day and today get a number.
            "show_value": count > 0 and (count == peak or i == len(days) - 1),
            "show_tick": i % 2 == (len(days) - 1) % 2,  # every other day, ending on today
        })
    # Five horizontal gridlines: 0, 1/4, 1/2, 3/4 and the top of the axis.
    grid = []
    for k in range(5):
        value = top_value * k // 4
        gy = top + plot_h - plot_h * k / 4
        grid.append({"y": f"{gy:.1f}", "value": value})
    return {"width": width, "height": height, "left": left, "right": width - 8,
            "top": top, "base": f"{top + plot_h:.1f}", "tick_y": height - 8,
            "plot_h": plot_h, "bars": bars, "grid": grid,
            "total": sum(c for _, c in days)}


def bar_chart(rows):
    """rows: list of (label, count). Horizontal bars, one hue, value at the tip."""
    label_w, row_h, bar_h, width = 118, 34, 14, 320
    track = width - label_w - 30  # room for the bar after the label column
    top_value = max((c for _, c in rows), default=0) or 1
    items = []
    for i, (label, count) in enumerate(rows):
        y = i * row_h + (row_h - bar_h) / 2
        w = track * count / top_value
        items.append({
            "label": label, "count": count,
            "text_y": f"{i * row_h + row_h / 2 + 4:.1f}",
            "path": _bar_path(label_w, y, w, bar_h) if count else "",
            "value_x": f"{label_w + w + 6:.1f}",
            "hit_y": f"{i * row_h:.1f}",
        })
    return {"width": width, "height": len(rows) * row_h, "label_w": label_w,
            "row_h": row_h, "items": items, "total": sum(c for _, c in rows)}


# ------------------------------------------------------------------ numbers ---
def admin_overview():
    """Everything the admin dashboard shows, as plain numbers and chart shapes.

    Every query here counts rows or groups by status, category, date or
    officer. None of them selects a subject, description, message or note.
    """
    db = get_db()
    by_status = dict(db.execute("SELECT status, COUNT(*) FROM cases GROUP BY status").fetchall())
    by_category = dict(db.execute("SELECT category, COUNT(*) FROM cases GROUP BY category").fetchall())

    today = datetime.now(timezone.utc).date()
    first = today - timedelta(days=TRAIL_DAYS - 1)
    # Requests per day for the last TRAIL_DAYS days. Days with no requests
    # are filled in with 0 below, so the chart always has 14 columns.
    per_day = dict(db.execute(
        "SELECT substr(submitted_at, 1, 10), COUNT(*) FROM cases "
        "WHERE submitted_at >= ? GROUP BY 1", (first.isoformat(),)).fetchall())
    days = []
    for n in range(TRAIL_DAYS):
        d = first + timedelta(days=n)
        days.append((f"{d.day} {d.strftime('%b')}", per_day.get(d.isoformat(), 0)))

    total = sum(by_status.values())
    closed = by_status.get("Closed", 0)
    kpis = {
        "total": total,
        "open": total - closed,
        "unassigned": _count("SELECT COUNT(*) FROM cases WHERE assigned_officer_id IS NULL "
                             "AND status != 'Closed'"),
        "closed": closed,
        "new_7d": _count("SELECT COUNT(*) FROM cases WHERE submitted_at >= ?", (_since(days=7),)),
        "students": _count("SELECT COUNT(*) FROM users WHERE role='student' AND is_active=1"),
        "officers": _count("SELECT COUNT(*) FROM users WHERE role='officer' AND is_active=1"),
    }

    # Cases per active officer, split by stage, busiest officer first.
    workload = db.execute(
        "SELECT u.full_name, "
        "  SUM(CASE WHEN c.status IN ('New','In Progress') THEN 1 ELSE 0 END) AS active, "
        "  SUM(CASE WHEN c.status = 'Awaiting Student' THEN 1 ELSE 0 END) AS waiting, "
        "  SUM(CASE WHEN c.status = 'Closed' THEN 1 ELSE 0 END) AS closed "
        "FROM users u LEFT JOIN cases c ON c.assigned_officer_id = u.id AND c.is_archived = 0 "
        "WHERE u.role = 'officer' AND u.is_active = 1 "
        "GROUP BY u.id ORDER BY active DESC, u.full_name").fetchall()

    # Security indicators for the dashboard panel, all taken from counts.
    security = {
        "failed_24h": _count("SELECT COUNT(*) FROM audit_log WHERE action IN "
                             "('LOGIN_FAILED','LOGIN_BLOCKED','ACCOUNT_LOCKED') AND ts >= ?",
                             (_since(hours=24),)),
        "locked_now": _count("SELECT COUNT(*) FROM users WHERE locked_until IS NOT NULL "
                             "AND locked_until > ?", (_since(),)),
        "denied_7d": _count("SELECT COUNT(*) FROM audit_log WHERE action = 'ACCESS_DENIED' "
                            "AND ts >= ?", (_since(days=7),)),
        "uploads_rejected_7d": _count("SELECT COUNT(*) FROM audit_log WHERE action = "
                                      "'UPLOAD_REJECTED' AND ts >= ?", (_since(days=7),)),
        # Result of the last "Verify now" check; the full check is not run here
        # because it reads the whole log and would slow down every visit.
        "last_check": last_verification(),
    }

    return {
        "kpis": kpis,
        "trend": column_chart(days),
        "status_chart": bar_chart([(s, by_status.get(s, 0)) for s in STATUSES]),
        "category_chart": bar_chart([(c, by_category.get(c, 0)) for c in CATEGORIES]),
        "workload": workload,
        "security": security,
    }
