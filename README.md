# Secure Student Support Case Management System

A secure web application for a university Student Support Service (module COM7033).

**Author:** Taimoor Imran, Student ID 2603441

Built with **Python 3, Flask and SQLite**. One small JavaScript file (`support/static/app.js`) adds live search and a show-password button; everything works without it. No external services.

## Business goal and how the system supports it

The Student Support Service currently handles sensitive requests (wellbeing, finance, disability, academic issues) by email and spreadsheets, which are hard to control and audit. This system gives the service one place to receive requests, assign them to the right officer, track progress and keep an accountable record. It supports the business goals of faster, more consistent support, protection of special-category student data (UK GDPR), and clear evidence of who accessed what. Full analysis is in `docs/Security_Report.docx`.

| Role | What they can do |
|------|------------------|
| **Student** | Submit support requests, view own cases and status, upload evidence (and remove a file uploaded by mistake while the case is open), message the assigned officer |
| **Support Officer** | View assigned cases, update status, add private notes, message the student |
| **Administrator** | Create/disable users, reset passwords, assign and archive cases, read the audit log (case *content* is hidden from admins) |

## Quick start

### Step 1: Install Python (skip if you already have it)

You need **Python 3.12 or newer**. To check, open a terminal (Command Prompt or PowerShell on Windows) and run `python --version` on Windows or `python3 --version` on Linux.

- **Windows:** download the installer from [python.org/downloads](https://www.python.org/downloads/). On the first screen of the installer, tick **"Add python.exe to PATH"**, then click **Install Now**. Close and reopen your terminal afterwards.
- **Ubuntu / Linux:** Python 3 is usually already installed. Install the extra packages for virtual environments and pip with:

  ```bash
  sudo apt update
  sudo apt install python3 python3-venv python3-pip
  ```

### Step 2: Set up and run the app

Use a virtual environment so project packages stay separate from the rest of your system. Run these commands from inside the project folder.

**Windows (Command Prompt or PowerShell):**

```bat
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python seed.py
python app.py
```

**Ubuntu / Linux:**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python seed.py
python app.py
```

What each step does:

1. Creates a virtual environment in a folder called `.venv`.
2. Activates it. You will see `(.venv)` at the start of your terminal line. Once it is active, `python` works on both Windows and Linux.
3. Installs Flask and cryptography (plus pytest for the tests).
4. Creates the demo users. **The passwords are printed only once, so copy them.**
5. Starts the server. Open http://127.0.0.1:5000 in your browser.

On Windows, if `python` is not recognised, try `py` instead (for example `py -m venv .venv`). If PowerShell blocks the activate step, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once, or use Command Prompt.

Run the tests (with the venv still activated):

```bash
python -m pytest -v                # 124 tests, all should pass
python -m pytest -m unit           # run one level only: unit, integration or e2e
```

Start again from scratch: `python seed.py --reset`

If something goes wrong:

| Problem | Fix |
|---------|-----|
| `pip: command not found` | Use `python3 -m pip install -r requirements.txt` (with the venv activated) |
| `python: command not found` | On Linux use `python3`; on Windows try `py`, or reinstall Python with "Add python.exe to PATH" ticked |
| Port 5000 busy | Change `port=5000` to `5001` in `app.py` |
| Cannot log in | Run `python seed.py --reset` and copy the new passwords |
| Account locked after 5 wrong passwords | Wait 15 minutes or run `python seed.py --reset` |

## Security features (and where to find them)

| Control | File |
|---------|------|
| Password hashing (scrypt), lock-out, session handling, role decorators | `support/auth.py` |
| CSRF protection, security headers, input validation, password policy, upload content checks | `support/security.py` |
| Object-level access control (own case / assigned case / admin metadata only, subject hidden from admins), uploads, notes | `support/cases.py` |
| Encryption at rest (descriptions, notes, messages, evidence files) with the `cryptography` library | `support/crypto.py` |
| Hash-chained, tamper-evident audit log | `support/audit.py` |
| Parameterised SQL + CHECK constraints; audit log in a separate database file | `support/db.py` |
| Dashboards, user management, audit page | `support/views.py` |
| Admin overview charts | `support/stats.py` |
| 124 automated tests (25 unit, 97 integration, 2 end-to-end) | `tests/` |
| Full report (requirements, STRIDE, ethics, risk) | `docs/Security_Report.docx` |

## Project layout

```
app.py                  start the server
seed.py                 demo users and sample cases (random passwords)
requirements.txt
Dockerfile              optional container image (see docs/DEPLOYMENT.md)
support/                the application package
  __init__.py           app factory + configuration
  auth.py  cases.py  views.py  audit.py  security.py  crypto.py  db.py  constants.py  stats.py
  templates/            HTML pages (Jinja2, auto-escaped)
  static/               style.css, app.js, logo.svg, favicon.svg
tests/                  pytest security + functional tests
docs/                   report, screenshots, guides
  diagrams/             architecture and data model diagrams (SVG source + PNG)
  trust_boundaries.png  data-flow diagram with trust boundaries (source in diagrams/)
```

## Deployment notes (important for real use)

The full step-by-step guide (Linux server with waitress and Nginx, or the optional Docker image) is in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md). The short version:

1. Serve **only over HTTPS** (reverse proxy such as Nginx/Caddy) and set the environment variable `COOKIE_SECURE=1`.
2. Run with a production server (for example `waitress-serve --listen=127.0.0.1:8000 app:app`), not the built-in development server.
3. Set `SECRET_KEY` as an environment variable, or let the app create `instance/secret_key` (never commit it).
4. Set `DATA_ENCRYPTION_KEY` as an environment variable (ideally from a secrets manager) so the encryption key is **not** stored on the same disk as the data. Without it, the app creates `instance/data_key` for local use. **Back up the key separately: if it is lost, encrypted case text and evidence cannot be recovered.** To rotate, put the new key first: `DATA_ENCRYPTION_KEY=new,old` (new data uses the new key, old data stays readable; re-encrypting old rows is not automated yet).
5. The case data (`instance/support.db`) and the audit trail (`instance/audit.db`) are separate files: back up both, and keep the audit file for its own retention period.
6. Use full-disk encryption and encrypted backups for the `instance/` folder as an extra layer.
7. Periodically copy the newest audit-log hash to another system.

## Further reading

- Security report: `docs/Security_Report.docx`
- Deployment guide: `docs/DEPLOYMENT.md`
- AI use statement: [AI_USE_STATEMENT.md](AI_USE_STATEMENT.md) (evidence in [docs/AI_EVIDENCE.md](docs/AI_EVIDENCE.md))
