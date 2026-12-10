import hashlib


def derive_key(password, salt):
    """Turunkan kunci 256-bit dari password memakai scrypt."""
    if not password:
        raise ValueError("Password tidak boleh kosong.")
    return hashlib.scrypt(
        password.encode("utf-8"), salt=salt,
        n=2**15, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=32,
    )
