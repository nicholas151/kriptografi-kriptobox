"""Pesan penting disimpan terenkripsi (AES-256-GCM) di SQLite."""
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from modules.db import connect
from modules.kdf import derive_key


def _aad(owner, title):
    return f"KriptoBox-DB|{owner}|{title}".encode("utf-8")


def save_message(owner, title, message, password):
    title = title.strip()
    if not title or not message:
        raise ValueError("Judul dan isi pesan wajib diisi.")
    salt, nonce = os.urandom(16), os.urandom(12)
    ct = AESGCM(derive_key(password, salt)).encrypt(
        nonce, message.encode("utf-8"), _aad(owner, title))
    with connect() as c:
        c.execute("INSERT INTO vault_messages(owner,title,salt,nonce,ciphertext) "
                  "VALUES (?,?,?,?,?)", (owner, title, salt, nonce, ct))
        c.commit()


def list_messages(owner):
    with connect() as c:
        return c.execute("SELECT id,title,created_at FROM vault_messages "
                         "WHERE owner=? ORDER BY id DESC", (owner,)).fetchall()


def read_message(owner, msg_id, password):
    with connect() as c:
        row = c.execute("SELECT title,salt,nonce,ciphertext FROM vault_messages "
                        "WHERE id=? AND owner=?", (int(msg_id), owner)).fetchone()
    if not row:
        raise ValueError("Pesan tidak ditemukan.")
    title, salt, nonce, ct = row
    return AESGCM(derive_key(password, salt)).decrypt(
        nonce, ct, _aad(owner, title)).decode("utf-8")


def delete_message(owner, msg_id):
    with connect() as c:
        c.execute("DELETE FROM vault_messages WHERE id=? AND owner=?",
                  (int(msg_id), owner))
        c.commit()
