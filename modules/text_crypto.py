"""Super enkripsi teks: Vigenere (klasik, ASCII 32-126) -> AES-256-GCM (modern)."""
import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from modules.kdf import derive_key

PREFIX = "KB1."
AAD = b"KriptoBox-TEXT-v1"


def _clean_key(key):
    k = "".join(ch for ch in key if 32 <= ord(ch) <= 126)
    if not k:
        raise ValueError("Kunci Vigenere tidak boleh kosong (karakter ASCII).")
    return k


def _vigenere(text, key, sign):
    key = _clean_key(key)
    out, j = [], 0
    for ch in text:
        o = ord(ch)
        if 32 <= o <= 126:
            shift = ord(key[j % len(key)]) - 32
            out.append(chr((o - 32 + sign * shift) % 95 + 32))
            j += 1
        else:
            out.append(ch)
    return "".join(out)


def encrypt_text(plaintext, aes_password, vigenere_key):
    layer1 = _vigenere(plaintext, vigenere_key, +1)
    salt, nonce = os.urandom(16), os.urandom(12)
    ct = AESGCM(derive_key(aes_password, salt)).encrypt(
        nonce, layer1.encode("utf-8"), AAD)
    return PREFIX + base64.urlsafe_b64encode(salt + nonce + ct).decode()


def decrypt_text(token, aes_password, vigenere_key):
    token = token.strip()
    if not token.startswith(PREFIX):
        raise ValueError("Format ciphertext tidak dikenali.")
    raw = base64.urlsafe_b64decode(token[len(PREFIX):].encode())
    if len(raw) < 16 + 12 + 16:
        raise ValueError("Ciphertext terlalu pendek / rusak.")
    salt, nonce, ct = raw[:16], raw[16:28], raw[28:]
    layer1 = AESGCM(derive_key(aes_password, salt)).decrypt(nonce, ct, AAD).decode("utf-8")
    return _vigenere(layer1, vigenere_key, -1)
