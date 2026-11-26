"""Create demo accounts and a few sample cases.

    python seed.py            (first time)
    python seed.py --reset    (wipe the database and start again)

Passwords are RANDOM and printed ONCE here. There are no default passwords in
the code, so there is nothing for an attacker to guess from GitHub.
"""
import os
import sys
from datetime import datetime, timedelta, timezone

from werkzeug.security import generate_password_hash

from support import create_app, crypto, security
from support.db import get_db, utcnow

USERS = [
    # username, full name, email, role, student id, course
    ("admin1", "Amina Admin", "admin1@uni.example", "admin", None, None),
    ("officer1", "Omar Officer", "officer1@uni.example", "officer", None, None),
    ("officer2", "Olivia Officer", "officer2@uni.example", "officer", None, None),
    ("student1", "Sara Student", "student1@uni.example", "student", "S1000001", "BSc Computer Science"),
    ("student2", "Sam Student", "student2@uni.example", "student", "S1000002", "BA Business"),
]

CASES = [
    ("student1", "Wellbeing", "Feeling overwhelmed before exams",
     "I have been struggling to sleep and keep up with revision. I would like to talk to someone.", "officer1", "In Progress"),
    ("student1", "Financial", "Late tuition fee instalment",
     "My sponsor payment is delayed by three weeks. Can the deadline be extended?", None, "New"),
    ("student2", "Accommodation", "Heating broken in my room",
     "The heating has not worked for a week and the temperature is very low at night.", "officer2", "Awaiting Student"),
    ("student2", "Academic", "Extension request for coursework",
     "I was ill for ten days and could not finish my coursework on time.", "officer1", "Closed"),
    ("student1", "Disability", "Exam adjustments for dyslexia",
     "I would like extra time in exams. I have a diagnostic report I can upload.", "officer2", "In Progress"),
    ("student2", "Financial", "Hardship fund application",
     "My part-time job ended and I am struggling to pay rent this month.", None, "New"),
    ("student1", "Academic", "Module change before deadline",
     "I would like to swap an optional module and need advice on the deadline.", "officer1", "Closed"),
    ("student2", "Wellbeing", "Homesick and finding it hard to settle",
     "This is my first year away from home and I feel very isolated.", "officer1", "Awaiting Student"),
    ("student1", "Other", "Lost student ID card",
     "I lost my ID card and cannot get into the library.", "officer2", "Closed"),
    ("student2", "Accommodation", "Noise complaint in halls",
     "There is loud music every night after midnight in my flat.", None, "New"),
]

# Spread the demo cases over the last two weeks so the admin charts have shape.
DAYS_AGO = [12, 10, 9, 7, 6, 5, 4, 2, 1, 0]


def main():
    reset = "--reset" in sys.argv
    app = create_app()
    with app.app_context():
        db = get_db()
        if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] and not reset:
            print("Database already has users. Use  python seed.py --reset  to start again.")
            return
        if reset:
            for table in ("audit_log", "evidence", "messages", "staff_notes", "cases", "users"):
                db.execute(f"DELETE FROM {table}")
            db.commit()
            folder = app.config["UPLOAD_FOLDER"]
            if os.path.isdir(folder):
                for name in os.listdir(folder):
                    os.remove(os.path.join(folder, name))

        print("\nDemo accounts (passwords are shown ONCE - copy them now):\n")
        ids = {}
        for username, full_name, email, role, sid, course in USERS:
            password = security.generate_password()
            cur = db.execute(
                "INSERT INTO users (username, full_name, email, password_hash, role, student_id, course, "
                "must_change_password, created_at) VALUES (?,?,?,?,?,?,?,0,?)",
                (username, full_name, email, generate_password_hash(password), role, sid, course, utcnow()))
            ids[username] = cur.lastrowid
            print(f"  {role:8} {username:10} {password}")
        now = datetime.now(timezone.utc)
        for (student, category, subject, description, officer, status), ago in zip(CASES, DAYS_AGO):
            when = (now - timedelta(days=ago, hours=ago % 5)).strftime("%Y-%m-%d %H:%M:%S")
            db.execute(
                "INSERT INTO cases (student_user_id, category, subject, description, status, "
                "assigned_officer_id, submitted_at, updated_at) VALUES (?,?,?,?,?,?,?,?)",
                (ids[student], category, subject, crypto.encrypt_text(description), status,
                 ids[officer] if officer else None, when, when))
        db.commit()
        print("\nDone. Start the app with:  python app.py\n")


if __name__ == "__main__":
    main()
