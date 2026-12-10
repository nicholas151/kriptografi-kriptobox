"""Enkripsi file: ChaCha20-Poly1305 (beda dari AES yang dipakai untuk teks)."""
import os
import struct

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from modules.kdf import derive_key

MAGIC = b"KBF1"


def encrypt_file_bytes(data, filename, password):
    name = filename.encode("utf-8")[:1000]
    plain = struct.pack(">H", len(name)) + name + data   # nama asli ikut terenkripsi
    salt, nonce = os.urandom(16), os.urandom(12)
    ct = ChaCha20Poly1305(derive_key(password, salt)).encrypt(nonce, plain, MAGIC)
    return MAGIC + salt + nonce + ct


def decrypt_file_bytes(blob, password):
    if not blob.startswith(MAGIC) or len(blob) < 4 + 28 + 16:
        raise ValueError("Bukan file KriptoBox atau file rusak.")
    salt, nonce, ct = blob[4:20], blob[20:32], blob[32:]
    plain = ChaCha20Poly1305(derive_key(password, salt)).decrypt(nonce, ct, MAGIC)
    n = struct.unpack(">H", plain[:2])[0]
    return plain[2:2 + n].decode("utf-8", "replace"), plain[2 + n:]
