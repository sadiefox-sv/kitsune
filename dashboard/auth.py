"""
Dashboard login: PBKDF2 password hashing, loading/creating
auth.json on first run, and checking HTTP Basic Auth credentials
against it.
"""
import hashlib
import hmac
import json
import os
import secrets
import threading
from config import AUTH_FILE

def _hash_password(password, salt):
    """
    PBKDF2-HMAC-SHA256 with 100,000 iterations -- deliberately slow,
    so that if AUTH_FILE's hash ever leaked, brute-forcing it costs far
    more than one guess per microsecond. All stdlib (hashlib) -- no
    extra packages needed.
    """
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000).hex()

def _load_or_create_auth():
    """
    Returns {"user": str, "salt": bytes, "hash": hex str}. Creates
    AUTH_FILE with a freshly generated random password the first time
    this ever runs -- that's the ONLY time the password is visible in
    plaintext anywhere, printed once to the console so you can write it
    down.
    """
    if os.path.exists(AUTH_FILE):
        with open(AUTH_FILE, "r") as f:
            data = json.load(f)
        data["salt"] = bytes.fromhex(data["salt"])
        return data

    user = "admin"
    password = secrets.token_urlsafe(9)  # ~12 random URL-safe characters
    salt = secrets.token_bytes(16)
    data = {"user": user, "salt": salt.hex(), "hash": _hash_password(password, salt)}

    with open(AUTH_FILE, "w") as f:
        json.dump(data, f)
    os.chmod(AUTH_FILE, 0o600)  # root-only -- this file IS credential material

    print("=" * 70)
    print(" FIRST RUN: generated a dashboard login.")
    print(f"   user:     {user}")
    print(f"   password: {password}")
    print(" This password is shown ONLY this once -- it is never saved")
    print(" anywhere itself, only its hash. Write it down now.")
    print(f" To reset it, delete {AUTH_FILE} and restart -- a new")
    print(" random password will be generated the same way.")
    print("=" * 70)

    data["salt"] = salt
    return data

_AUTH = _load_or_create_auth()

_auth_lock = threading.Lock()

def _check_credentials(user, password):
    """
    True only if BOTH the username and password match. Checks the
    username with the same constant-time comparison as the password
    (hmac.compare_digest) rather than a plain ==, so a wrong username
    can't return faster than a wrong password and leak, via timing,
    which of the two was wrong.
    """
    with _auth_lock:
        expected_user = _AUTH["user"]
        salt = _AUTH["salt"]
        expected_hash = _AUTH["hash"]
    user_ok = hmac.compare_digest(user.encode(), expected_user.encode())
    hash_ok = hmac.compare_digest(_hash_password(password, salt), expected_hash)
    return user_ok and hash_ok

def _set_password(new_password):
    """Rotates to a brand new random salt + hash and persists it --
    used by /api/auth/change_password."""
    with _auth_lock:
        salt = secrets.token_bytes(16)
        _AUTH["salt"] = salt
        _AUTH["hash"] = _hash_password(new_password, salt)
        with open(AUTH_FILE, "w") as f:
            json.dump({"user": _AUTH["user"], "salt": salt.hex(), "hash": _AUTH["hash"]}, f)
        os.chmod(AUTH_FILE, 0o600)
