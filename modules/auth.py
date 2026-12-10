"""Login: password disimpan sebagai hash scrypt (salt acak per user)."""
import base64
import hashlib
import hmac
import os
import re

from modules.db import connect

_N, _R, _P = 2**14, 8, 1
_DUMMY_SALT = os.urandom(16)


def _scrypt(password, salt):
    return hashlib.scrypt(password.encode("utf-8"), salt=salt,
                          n=_N, r=_R, p=_P, dklen=32)


def hash_password(password):
    salt = os.urandom(16)
    dk = _scrypt(password, salt)
    return "scrypt$%d$%s$%s" % (
        _N, base64.b64encode(salt).decode(), base64.b64encode(dk).decode())


def check_hash(stored, password):
    try:
        _, _, salt_b64, dk_b64 = stored.split("$")
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
    except Exception:
        return False
    return hmac.compare_digest(_scrypt(password, salt), expected)


def register_user(username, password):
    username = username.strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
        return False, "Username 3-32 karakter (huruf, angka, _ . -)."
    if len(password) < 10:
        return False, "Password minimal 10 karakter."
    try:
        with connect() as c:
            c.execute("INSERT INTO users(username, password_hash) VALUES (?, ?)",
                      (username, hash_password(password)))
            c.commit()
    except Exception as e:
        if "UNIQUE" in str(e).upper() or "constraint" in str(e).lower():
            return False, "Username sudah dipakai."
        raise
    return True, "Registrasi berhasil."


def delete_user(username):
    with connect() as c:
        c.execute("DELETE FROM users WHERE username = ?", (username,))
        c.execute("DELETE FROM dongles WHERE username = ?", (username,))
        c.commit()


def verify_user(username, password):
    with connect() as c:
        row = c.execute("SELECT password_hash FROM users WHERE username = ?",
                        (username.strip(),)).fetchone()
    if not row:
        _scrypt(password, _DUMMY_SALT)   # samakan waktu respons
        return False
    return check_hash(row[0], password)
