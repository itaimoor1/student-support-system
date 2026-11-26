# Deployment guide

This guide explains how to run the Student Support Case Management System on a server in a secure way. For running it on your own laptop, the Quick start in the README is enough.

Two options are described:

- **Option A:** a Linux server with Python, the waitress server and an Nginx reverse proxy.
- **Option B (optional):** a Docker container behind the same kind of reverse proxy.

Both options need the same security steps: HTTPS, secret keys kept outside the code, backups and updates.

## 1. What you need

- A Linux server (for example Ubuntu 24.04) that you control, with a domain name pointing to it.
- Python 3.12 or newer (Option A) or Docker (Option B).
- A TLS certificate for the domain, for example from Let's Encrypt (certbot).
- A safe place for secrets: a secrets manager, or a root-owned file readable only by the service.

## 2. Security checklist (do all of these)

| Item | Why | How |
|---|---|---|
| Serve only over HTTPS | Passwords and case text must never travel in clear text (SR21). | Reverse proxy with TLS; redirect HTTP to HTTPS. |
| `COOKIE_SECURE=1` | Session cookie sent only over HTTPS; the app also sends HSTS. | Environment variable. Set it only when HTTPS works, or sign-in will fail. |
| `SECRET_KEY` | Signs the session cookie. Anyone holding it could forge a sign-in (SR20). | Long random value in the environment, never in Git. |
| `DATA_ENCRYPTION_KEY` | Decrypts case text and evidence (SR23). Keeping it outside the data folder means a copied disk or backup stays unreadable. | Environment variable from a secrets manager. Back it up separately. |
| Production WSGI server | The Flask development server is not built for real traffic. | waitress, bound to 127.0.0.1 behind the proxy. |
| Unprivileged user | Limits the damage if the app is ever compromised. | A dedicated service user that owns only the `instance/` folder. |
| Disk encryption and encrypted backups | An extra layer for the databases, uploads and logs. | Full-disk encryption on the server; encrypted backup storage. |
| Updates | Fixes for Python, Flask and cryptography. | Monthly `pip install -U -r requirements.txt` (or rebuild the image), then run the tests. |

Generate the two keys once, on a trusted machine:

```bash
python -c "import secrets; print(secrets.token_hex(32))"                                # SECRET_KEY
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"  # DATA_ENCRYPTION_KEY
```

Store them in your secrets manager. **If the data key is lost, encrypted case text and evidence cannot be recovered.**

## 3. Option A: Linux server with waitress and Nginx

**1. Create a service user and install the app**

```bash
sudo useradd --system --create-home --home-dir /opt/student-support supportapp
sudo -u supportapp git clone https://github.com/itaimoor1/student-support-system.git /opt/student-support/app
cd /opt/student-support/app
sudo -u supportapp python3 -m venv .venv
sudo -u supportapp .venv/bin/pip install -r requirements.txt waitress
sudo -u supportapp .venv/bin/python -m pytest -q        # every test should pass
```

**2. Put the secrets in an environment file only root and the service can read**

```bash
sudo install -m 600 -o root -g root /dev/null /etc/student-support.env
sudo nano /etc/student-support.env
```

```
SECRET_KEY=<value from step 2>
DATA_ENCRYPTION_KEY=<value from step 2>
COOKIE_SECURE=1
```

**3. Run waitress as a systemd service** (`/etc/systemd/system/student-support.service`)

```ini
[Unit]
Description=Student Support Case Management System
After=network.target

[Service]
User=supportapp
WorkingDirectory=/opt/student-support/app
EnvironmentFile=/etc/student-support.env
ExecStart=/opt/student-support/app/.venv/bin/waitress-serve --listen=127.0.0.1:8000 app:app
Restart=on-failure
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/opt/student-support/app/instance

[Install]
WantedBy=multi-user.target
```

```bash
sudo -u supportapp mkdir -p /opt/student-support/app/instance
sudo systemctl daemon-reload
sudo systemctl enable --now student-support
```

**4. Nginx reverse proxy with HTTPS** (`/etc/nginx/sites-available/student-support`)

```nginx
server {
    listen 80;
    server_name support.example.ac.uk;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    server_name support.example.ac.uk;
    ssl_certificate     /etc/letsencrypt/live/support.example.ac.uk/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/support.example.ac.uk/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;

    client_max_body_size 6m;          # same limit as the app (one 5 MB file plus the form)

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
    }
}
```

```bash
sudo ln -s /etc/nginx/sites-available/student-support /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
```

## 4. Option B (optional): Docker

The `Dockerfile` in the project root builds a small image that:

- installs only the run-time libraries (Flask, cryptography) plus waitress, and leaves pytest out;
- runs as an unprivileged user (uid 10001), not as root;
- keeps all data in `/app/instance`, which you mount as a volume;
- leaves the tests, documents, databases and keys out of the image (`.dockerignore`).

```bash
docker build -t student-support .
docker volume create support-data

# /etc/student-support.env holds SECRET_KEY, DATA_ENCRYPTION_KEY and COOKIE_SECURE=1 (see step 2)
docker run -d --name student-support --restart unless-stopped \
  --env-file /etc/student-support.env \
  -v support-data:/app/instance \
  -p 127.0.0.1:8000:8000 \
  student-support
```

The container listens only on 127.0.0.1, so it is reachable through the Nginx proxy from Option A, step 4, and not directly from the internet.

To create the demo accounts inside the volume (for a demonstration only, see section 5):

```bash
docker run --rm -it --env-file /etc/student-support.env -v support-data:/app/instance student-support python seed.py
```

This was tested: the image builds, `seed.py` runs, sign-in works through the container, the security headers are present, the process runs as `appuser`, and no readable case text appears in the database file.

## 5. First accounts

- **Demonstration:** `python seed.py` creates demo users with random passwords, printed once, and sample cases.
- **Real use:** the demo accounts and cases must not be used. The project has no separate command yet for creating only the first administrator. Before real use, add one (it would create one admin account with a one-time password and `must_change_password = 1`). This is listed under known limitations below.

Accounts created by an administrator must change their password at first sign-in.

## 6. Backups and keys

Back up all three of these, encrypted, and test a restore at least once:

1. `instance/support.db`: the case data.
2. `instance/audit.db`: the audit trail. Keep it for its own retention period, which can be longer than the case data.
3. `instance/uploads/`: the encrypted evidence files.

For a consistent copy of a running database, use SQLite's backup command:

```bash
sqlite3 instance/support.db ".backup '/backup/support-$(date +%F).db'"
sqlite3 instance/audit.db   ".backup '/backup/audit-$(date +%F).db'"
```

Keep the **data key in a different place** from these backups. A backup without the key is unreadable, which is the point, so losing the key means losing the data.

**Key rotation:** put the new key first and keep the old one after it: `DATA_ENCRYPTION_KEY=new,old`. New data uses the new key and old data stays readable. Re-encrypting old rows with the new key is not automated yet.

**Audit evidence:** after each backup, copy the newest audit entry hash to another system (or press **Verify now** on the audit page and note the result). If someone later rebuilds the whole chain, the copied hash shows it.

## 7. Updating

```bash
cd /opt/student-support/app
sudo -u supportapp git pull
sudo -u supportapp .venv/bin/pip install -r requirements.txt
sudo -u supportapp .venv/bin/python -m pytest -q
sudo systemctl restart student-support
```

With Docker, rebuild the image and start a new container with the same volume. The database schema is updated automatically at start-up, and older plain data is encrypted automatically on the first start of a version that has encryption.

## 8. Checks after deployment

- `curl -I https://support.example.ac.uk/login` shows `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options: DENY` and a session cookie with `Secure; HttpOnly; SameSite=Lax`.
- `http://` redirects to `https://`.
- Port 8000 is not reachable from outside the server.
- Sign in as the administrator and press **Verify now** on the audit page: it should report that all entries link correctly.
- An error page shows a friendly message and no stack trace.

## 9. Known limitations

- **Client IP addresses behind a proxy.** The audit log records the address that connects to the app. Behind Nginx or Docker this is the proxy's address, not the user's. Fix before real use: add Werkzeug's `ProxyFix` middleware, trusting exactly one proxy.
- **One server only.** SQLite suits a single server (see the data storage and scalability section of the report). Several servers would need a database server such as PostgreSQL.
- **No separate rate limiting.** The account lock-out stops password guessing per account. Per-IP limits (in Nginx or with Flask-Limiter) would also slow attacks spread across many accounts.
- **No first-administrator command** (see section 5).
- **No malware scanning** of uploads; files are type-checked and never run, but a scanner such as ClamAV is recommended.
