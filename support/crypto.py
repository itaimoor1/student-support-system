"""Encryption of sensitive data at rest.

What is encrypted
- cases.description, staff_notes.note and messages.body (the people's own words)
- every uploaded evidence file on disk

How
- The cryptography library's Fernet recipe: AES-128 in CBC mode plus an
  HMAC-SHA256 signature over the whole message, with a fresh random IV each
  time. Because of the signature, a changed value is detected and refused
  instead of being shown as garbage. (A value is not tied to its row, so
  moving one between rows is not detected; files are also checked against
  their SHA-256 fingerprint, which does catch a swapped file.) We never
  write our own crypto.
- MultiFernet allows key rotation: new data uses the first key, older data
  can still be read with the next keys.
- Stored values start with "enc1:" so code can tell encrypted data apart and
  a future format can use "enc2:".

Where the key comes from (first match wins)
1. app.config["DATA_ENCRYPTION_KEYS"]  (tests use this)
2. the DATA_ENCRYPTION_KEY environment variable, comma-separated for rotation
   (recommended on a real server, e.g. from a secrets manager)
3. instance/data_key, created once with permissions 600 (local development)
The key is deliberately separate from SECRET_KEY: one key signs cookies, the
other protects data, so a leak of one does not expose the other.
"""
import os

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from flask import current_app

PREFIX = "enc1:"
PREFIX_BYTES = PREFIX.encode()

# (table, column) pairs that hold encrypted text.
ENCRYPTED_COLUMNS = (("cases", "description"), ("staff_notes", "note"), ("messages", "body"))


def _load_keys(app):
    keys = app.config.get("DATA_ENCRYPTION_KEYS")
    if keys:
        return list(keys)
    env = os.environ.get("DATA_ENCRYPTION_KEY")
    if env:
        return [k.strip() for k in env.split(",") if k.strip()]
    path = os.path.join(app.instance_path, "data_key")
    if not os.path.exists(path):
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(Fernet.generate_key().decode())
        try:
            os.chmod(path, 0o600)  # only the app's own user may read it
        except OSError:
            pass
    with open(path, encoding="utf-8") as fh:
        return [fh.read().strip()]


def init_app(app):
    """Build the cipher once at start-up. A bad key stops the app here, early."""
    app.extensions["data_cipher"] = MultiFernet([Fernet(k) for k in _load_keys(app)])


def _cipher():
    return current_app.extensions["data_cipher"]


# ------------------------------------------------------------------- text ---
def encrypt_text(plain):
    return PREFIX + _cipher().encrypt(plain.encode("utf-8")).decode("ascii")


def decrypt_text(stored):
    """Return the original text. Raises ValueError for unencrypted values and
    InvalidToken for values that were changed or encrypted with another key."""
    if not stored.startswith(PREFIX):
        raise ValueError("value is not encrypted")
    return _cipher().decrypt(stored[len(PREFIX):].encode("ascii")).decode("utf-8")


def reveal(stored, on_error):
    """decrypt_text() for pages: if decryption fails, call on_error() (which
    logs it) and show a notice instead of crashing or showing the raw value."""
    try:
        return decrypt_text(stored)
    except (InvalidToken, ValueError):
        on_error()
        return "[This text could not be decrypted. The problem has been logged.]"


# ------------------------------------------------------------------ files ---
def encrypt_bytes(data):
    return PREFIX_BYTES + _cipher().encrypt(data)


def decrypt_bytes(stored):
    if not stored.startswith(PREFIX_BYTES):
        raise ValueError("file is not encrypted")
    return _cipher().decrypt(stored[len(PREFIX_BYTES):])


# --------------------------------------------------------------- migration ---
def encrypt_existing_data(db, upload_folder):
    """Encrypt anything stored before encryption was added. Runs at start-up
    and does nothing once everything is encrypted, so it is safe to repeat."""
    changed = 0
    for table, column in ENCRYPTED_COLUMNS:
        # Table and column names come from the fixed list above, never from input.
        rows = db.execute(
            f"SELECT id, {column} AS value FROM {table} WHERE {column} NOT LIKE ?",
            (PREFIX + "%",)).fetchall()
        for row in rows:
            db.execute(f"UPDATE {table} SET {column} = ? WHERE id = ?",
                       (encrypt_text(row["value"]), row["id"]))
            changed += 1
    db.commit()
    if changed:
        # SQLite can leave the old plain text in free space inside the file.
        # VACUUM rebuilds the file so no readable copy is left behind.
        db.execute("VACUUM main")
    if not os.path.isdir(upload_folder):
        return
    for row in db.execute("SELECT stored_name FROM evidence"):
        path = os.path.join(upload_folder, row["stored_name"])
        if not os.path.isfile(path):
            continue
        with open(path, "rb") as fh:
            data = fh.read()
        if data.startswith(PREFIX_BYTES):
            continue
        # Write to a temporary file first, then swap it in, so a crash can
        # never leave a half-written evidence file.
        tmp = path + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(encrypt_bytes(data))
        os.replace(tmp, path)
