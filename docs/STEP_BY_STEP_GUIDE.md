# Step-by-step guide

This project includes a **Flask + SQLite** app, **84 automated tests**, and `docs/Security_Report.docx`.

Use **Path A** (GitHub Codespaces) if you want to run everything in the browser, or **Path B** on your own laptop.

---

## Path A: GitHub Codespaces (browser, little to install)

### A1. Open the repository
1. Sign in at github.com.
2. Open your repository (for example `student-support-system`).
3. Click the green **Code** button → **Codespaces** → **Create codespace on main**.
4. Wait until the VS Code-in-browser workspace is ready.

### A2. Install, test and run
In the Codespaces terminal:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m pytest -v
python seed.py
python app.py
```

- Pytest should end with **84 passed**. Keep a screenshot for your report evidence.
- `seed.py` prints random passwords for the demo accounts **once**. Copy them somewhere safe.
- After `python app.py`, use **Open in Browser** (or open the forwarded port) to reach the login page.

### A3. Try each role before the viva

| Role | Username | What to check |
|------|----------|---------------|
| Student | `student1` | New request, file upload, message, status |
| Officer | `officer1` | Assigned case, change status, private note, message |
| Admin | `admin1` | Users, assign a case, audit log, "integrity verified" |

---

## Path B: On your laptop

### Linux / macOS

```bash
cd /path/to/student-support-system
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m pytest -v
python seed.py
python app.py
```

Open http://127.0.0.1:5000

### Windows

1. Install Python from python.org (tick **Add python.exe to PATH**).
2. Open the project folder in VS Code or Terminal.
3. Run:

```bash
py -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -v
python seed.py
python app.py
```

Open http://127.0.0.1:5000

If `python` is not found, use `py` instead (for example `py app.py`).

---

## GitHub commits (version-control evidence)

The assignment expects a clear commit history that shows real development steps, not one giant upload.

This repository already has a staged history on `main` (setup, auth/security, cases, UI, seed, tests, docs, then later UI/theme and report screenshot updates). For any further changes:

1. Change only related files.
2. Commit with a short message that explains **why**.
3. Push: `git push`

Do **not** rewrite or fake old commit dates or authors.

**Important:** the `instance/` folder (database, secret key, uploads) is listed in `.gitignore` and must not be pushed. That is intentional for security.

---

## What to do in the report (`docs/Security_Report.docx`)

1. Fill the title page with **your name, student ID and GitHub link**.
2. Read the whole report and be ready to explain it in the viva.
3. Appendix C (Figures 3 to 12) holds interface screenshots. Retake them if the UI changes again.
4. Section 6 / Figure 2 shows the pytest run (**84 passed**). Re-run tests and replace the figure if the test suite changes.

See `docs/VIVA_NOTES.md` for likely viva questions and short answers.

---

## If something goes wrong

| Problem | Fix |
|---------|-----|
| `pip: command not found` | Use `python3 -m pip install -r requirements.txt` (with the venv activated) |
| `python: command not found` | Use `python3` instead, or activate `.venv` first |
| Port 5000 busy | Change `port=5000` to `5001` in `app.py` |
| Cannot log in | Run `python seed.py --reset` and copy the new passwords |
| Account locked after 5 wrong passwords | Wait 15 minutes or run `python seed.py --reset` |
