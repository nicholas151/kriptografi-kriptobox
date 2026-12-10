"""Blockchain sederhana untuk aset penting: SHA-256 + proof-of-work, disimpan di SQLite."""
import hashlib
import json
import time

import config
from modules.db import connect


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def block_hash(idx, ts, data_json, prev, nonce):
    return hashlib.sha256(f"{idx}|{ts}|{data_json}|{prev}|{nonce}".encode("utf-8")).hexdigest()


class Blockchain:
    def __init__(self, difficulty=None):
        self.difficulty = config.POW_DIFFICULTY if difficulty is None else difficulty
        with connect() as c:
            c.execute("""CREATE TABLE IF NOT EXISTS chain_blocks (
                idx INTEGER PRIMARY KEY, ts INTEGER NOT NULL, data TEXT NOT NULL,
                prev_hash TEXT NOT NULL, nonce INTEGER NOT NULL, hash TEXT NOT NULL)""")
            c.commit()
        if not self._rows():
            self._append({"type": "genesis", "info": "KriptoBox genesis"})

    def _rows(self):
        with connect() as c:
            return c.execute("SELECT idx,ts,data,prev_hash,nonce,hash "
                             "FROM chain_blocks ORDER BY idx").fetchall()

    def _append(self, data):
        rows = self._rows()
        idx = len(rows)
        prev = rows[-1][5] if rows else "0"
        ts = int(time.time() * 1000)
        data_json = json.dumps(data, sort_keys=True, ensure_ascii=False)
        prefix, nonce = "0" * self.difficulty, 0
        while True:
            h = block_hash(idx, ts, data_json, prev, nonce)
            if h.startswith(prefix):
                break
            nonce += 1
        with connect() as c:
            c.execute("INSERT INTO chain_blocks VALUES (?,?,?,?,?,?)",
                      (idx, ts, data_json, prev, nonce, h))
            c.commit()
        return idx, h

    def add_asset(self, owner, name, description, file_sha256=""):
        if not name.strip():
            raise ValueError("Nama aset wajib diisi.")
        return self._append({"type": "asset", "owner": owner, "name": name.strip(),
                             "description": description, "file_sha256": file_sha256})

    def assets(self):
        out = []
        for idx, ts, data, prev, nonce, h in self._rows():
            d = json.loads(data)
            if d.get("type") == "asset":
                out.append({"idx": idx, "ts": ts, **d, "hash": h})
        return out

    def verify(self):
        """Baca ulang dari database, hitung ulang semua hash dan tautan antarblok."""
        rows = self._rows()
        prefix = "0" * self.difficulty
        for i, (idx, ts, data, prev, nonce, h) in enumerate(rows):
            if idx != i:
                return False, f"Urutan blok {i} tidak valid."
            if block_hash(idx, ts, data, prev, nonce) != h:
                return False, f"Isi blok {i} telah diubah."
            if not h.startswith(prefix):
                return False, f"Proof-of-work blok {i} tidak valid."
            if i > 0 and prev != rows[i - 1][5]:
                return False, f"Tautan blok {i} ke blok sebelumnya putus."
        return True, f"Blockchain valid ({len(rows)} blok)."
