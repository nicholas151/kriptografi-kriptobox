"""Steganografi LSB pada PNG. Pesan dienkripsi AES-GCM dulu, baru disisipkan."""
import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from PIL import Image
from modules.kdf import derive_key

MAGIC = b"KBST"
HEADER = 8  # MAGIC(4) + panjang(4)


def capacity(path):
    w, h = Image.open(path).size
    return max(w * h * 3 // 8 - HEADER - 16 - 12 - 16, 0)   # sisa untuk teks


def embed(src, message, password, dst):
    if not message:
        raise ValueError("Pesan tidak boleh kosong.")
    salt, nonce = os.urandom(16), os.urandom(12)
    sealed = salt + nonce + AESGCM(derive_key(password, salt)).encrypt(
        nonce, message.encode("utf-8"), MAGIC)
    raw = MAGIC + struct.pack(">I", len(sealed)) + sealed

    img = Image.open(src).convert("RGB")
    data = bytearray(img.tobytes())
    if len(raw) * 8 > len(data):
        raise ValueError(f"Pesan terlalu besar. Kapasitas gambar sekitar {capacity(src)} byte.")

    i = 0
    for byte in raw:
        for s in range(7, -1, -1):
            data[i] = (data[i] & 0xFE) | ((byte >> s) & 1)
            i += 1
    Image.frombytes("RGB", img.size, bytes(data)).save(dst, format="PNG")


def _read(data, start, n):
    out = bytearray()
    for k in range(start * 8, (start + n) * 8, 8):
        v = 0
        for j in range(8):
            v = (v << 1) | (data[k + j] & 1)
        out.append(v)
    return bytes(out)


def extract(src, password):
    data = Image.open(src).convert("RGB").tobytes()
    if len(data) < HEADER * 8:
        raise ValueError("Gambar terlalu kecil.")
    head = _read(data, 0, HEADER)
    if head[:4] != MAGIC:
        raise ValueError("Tidak ada pesan KriptoBox pada gambar ini.")
    length = struct.unpack(">I", head[4:])[0]
    if length < 44 or (HEADER + length) * 8 > len(data):
        raise ValueError("Data tersembunyi rusak atau tidak lengkap.")
    sealed = _read(data, HEADER, length)
    salt, nonce, ct = sealed[:16], sealed[16:28], sealed[28:]
    try:
        return AESGCM(derive_key(password, salt)).decrypt(nonce, ct, MAGIC).decode("utf-8")
    except InvalidTag:
        raise ValueError("Password salah atau gambar sudah diubah.")
