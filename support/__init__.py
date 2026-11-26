"""Application factory: builds and configures the Flask app."""
import os
import secrets
from datetime import datetime, timedelta, timezone

from flask import Flask, g, redirect, render_template, url_for

from . import audit, auth, cases, crypto, db, security, views
from .constants import CATEGORIES, STATUSES


def _load_secret_key(instance_path):
    """Use SECRET_KEY from the environment, else create one once and keep it
    in instance/secret_key (never committed to GitHub; see .gitignore)."""
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    path = os.path.join(instance_path, "secret_key")
    if not os.path.exists(path):
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(secrets.token_hex(32))
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    with open(path, encoding="utf-8") as fh:
        return fh.read().strip()


def create_app(test_config=None):
    """Build a new, fully configured app (the "application factory" pattern).

    Because the app is built by a function instead of at import time, every
    test can create its own app with a private temporary database, and
    settings can be swapped without editing code.
    """
    # instance/ holds private files (database, uploads, secret key). It sits
    # outside the static web folder and is excluded from Git.
    app = Flask(__name__, instance_relative_config=True)
    os.makedirs(app.instance_path, exist_ok=True)

    # Secure cookies only work over HTTPS, so they are switched on by an
    # environment variable on the real server rather than always.
    secure_cookie = os.environ.get("COOKIE_SECURE", "0") == "1"
    app.config.update(
        DATABASE=os.path.join(app.instance_path, "support.db"),
        AUDIT_DATABASE=os.path.join(app.instance_path, "audit.db"),  # separate file, see db.py
        UPLOAD_FOLDER=os.path.join(app.instance_path, "uploads"),
        MAX_CONTENT_LENGTH=6 * 1024 * 1024,           # hard cap on any request body
        SESSION_COOKIE_HTTPONLY=True,                 # JavaScript cannot read the cookie
        SESSION_COOKIE_SAMESITE="Lax",                # extra CSRF protection
        SESSION_COOKIE_SECURE=secure_cookie,          # set COOKIE_SECURE=1 when using HTTPS
        COOKIE_SECURE_ENABLED=secure_cookie,
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),   # idle timeout
        ABSOLUTE_SESSION_SECONDS=8 * 60 * 60,         # maximum session age
        MAX_LOGIN_ATTEMPTS=5,                         # wrong passwords before lock-out
        LOCKOUT_MINUTES=15,                           # how long the lock-out lasts
    )
    if test_config:
        app.config.update(test_config)  # tests override the paths and the key
    # The secret key signs the session cookie. Anyone who has it could forge a
    # login, so it is never written in the code.
    app.config["SECRET_KEY"] = app.config.get("SECRET_KEY") or _load_secret_key(app.instance_path)

    crypto.init_app(app)  # loads the data encryption key (separate from SECRET_KEY)
    db.init_app(app)
    with app.app_context():
        db.init_db()  # creates tables if they do not exist yet
        # Encrypts anything saved before encryption existed; no-op afterwards.
        crypto.encrypt_existing_data(db.get_db(), app.config["UPLOAD_FOLDER"])

    # These two hooks run around EVERY request, so no page can skip them:
    # the CSRF check before the page code runs, the security headers after.
    app.before_request(security.csrf_protect)
    app.after_request(security.add_security_headers)
    # Blueprints group the routes by area: sign-in, dashboards, cases.
    app.register_blueprint(auth.bp)
    app.register_blueprint(views.bp)
    app.register_blueprint(cases.bp)

    # Values every template can use without each view passing them in.
    @app.context_processor
    def inject_helpers():
        hour = datetime.now(timezone.utc).hour  # UK time is UTC or UTC+1; close enough for a greeting
        greeting = "Good morning" if hour < 12 else ("Good afternoon" if hour < 18 else "Good evening")
        return {"csrf_token": security.csrf_token, "CATEGORIES": CATEGORIES, "STATUSES": STATUSES,
                "greeting": greeting}

    # Small display helpers used in templates as {{ name|initials }} and so on.
    # Their output is still auto-escaped by Jinja2 like any other value.
    @app.template_filter("initials")
    def initials(name):
        """"Sara Student" -> "SS" for the round avatar; "?" if there is no name."""
        parts = [w for w in str(name).replace("-", " ").split() if w]
        return ("".join(w[0] for w in (parts[:2] if len(parts) > 1 else parts[:1]))).upper() or "?"

    @app.template_filter("avatar_class")
    def avatar_class(name):
        """Pick one of 8 avatar colours. The same name always gets the same colour.
        A CSS class is used because the CSP forbids inline style attributes."""
        return "av-%d" % (sum(ord(c) for c in str(name)) % 8)

    @app.template_filter("greeting_name")
    def greeting_name(name):
        """First name only, for "Good morning, Sara"."""
        return str(name).split()[0] if str(name).split() else str(name)

    @app.template_filter("slug")
    def slug(value):
        """"In Progress" -> "in-progress", used to build CSS class names for status badges."""
        return str(value).lower().replace(" ", "-")

    @app.route("/")
    def index():
        """Send each user to their own dashboard, or to sign-in if not signed in."""
        if g.user is None:
            return redirect(url_for("auth.login"))
        role = g.user["role"]
        return redirect(url_for({"student": "views.student_dashboard",
                                 "officer": "views.officer_dashboard",
                                 "admin": "views.admin_dashboard"}[role]))

    # Friendly error pages. They never show stack traces or file paths.
    messages = {
        400: ("Request could not be verified", "Your form expired or was invalid. Go back, refresh the page and try again."),
        403: ("Access denied", "You do not have permission to open this page."),
        404: ("Page not found", "That page does not exist, or you do not have access to it."),
        413: ("File too large", "The upload was larger than the 5 MB limit."),
        500: ("Something went wrong", "An unexpected error occurred. It has not exposed any of your data."),
    }

    def make_handler(code):
        # A function that builds one handler per error code. Each handler
        # "remembers" its own code, so one template serves all the errors.
        def handler(_err):
            title, text = messages[code]
            return render_template("error.html", code=code, title=title, text=text), code
        return handler

    for code in messages:
        app.register_error_handler(code, make_handler(code))

    return app
