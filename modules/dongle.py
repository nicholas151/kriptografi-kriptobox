"""Dongle = flashdisk USB berisi berkas kunci acak. Server hanya menyimpan SHA-256 token."""
import hashlib
import hmac
import json
import os
import string
from pathlib import Path

import config
from modules.db import connect

# Daftar volume sistem bawaan macOS yang bukan flashdisk eksternal
_MACOS_SYSTEM_VOLUMES = {
    "Macintosh HD",
    "Macintosh HD - Data",
    "Recovery",
    "Preboot",
    "VM",
    "Update",
    "com.apple.TimeMachine.localsnapshots",
}


def removable_drives():
    drives = []
    if os.name == "nt":
        import ctypes
        mask = ctypes.windll.kernel32.GetLogicalDrives()
        for i, letter in enumerate(string.ascii_uppercase):
            if mask >> i & 1:
                root = f"{letter}:\\"
                if ctypes.windll.kernel32.GetDriveTypeW(root) == 2:  # DRIVE_REMOVABLE
                    drives.append(Path(root))
    else:
        for base in ("/media", "/run/media", "/Volumes", "/mnt"):
            b = Path(base)
            if not b.is_dir():
                continue
            for p in b.iterdir():
                if not p.is_dir():
                    continue
                if base in ("/media", "/run/media"):
                    drives.extend(c for c in p.iterdir() if c.is_dir())
                else:
                    if base == "/Volumes" and p.name in _MACOS_SYSTEM_VOLUMES:
                        continue
                    drives.append(p)
    return drives


def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def register_dongle(username, drive):
    token = os.urandom(32).hex()
    key_path = Path(drive) / config.DONGLE_FILE
    key_path.write_text(
        json.dumps({"app": config.APP_NAME, "user": username, "token": token}),
        encoding="utf-8")
    with connect() as c:
        c.execute("INSERT OR REPLACE INTO dongles(username, token_hash) VALUES (?, ?)",
                  (username, _hash(token)))
        c.commit()
    return key_path


def find_dongle():
    """Return (username, drive) untuk dongle valid pertama yang tertancap, atau None."""
    for drive in removable_drives():
        kp = Path(drive) / config.DONGLE_FILE
        try:
            info = json.loads(kp.read_text(encoding="utf-8"))
            user, token = info["user"], info["token"]
        except Exception:
            continue
        with connect() as c:
            row = c.execute("SELECT token_hash FROM dongles WHERE username = ?",
                            (user,)).fetchone()
        if row and hmac.compare_digest(row[0], _hash(token)):
            return user, Path(drive)
    return None