"""KriptoBox Web UI - Flask Server yang terhubung langsung ke modules/ kriptografi."""
import io
import os
import tempfile
from datetime import datetime
from pathlib import Path

from flask import Flask, jsonify, render_template, request, send_file, session

import config
from modules import auth, biometric, db, db_vault, dongle, file_crypto, stego, text_crypto
from modules.blockchain import Blockchain, sha256_file

app = Flask(__name__)
app.secret_key = os.urandom(32)
db.init_db()


def _require_auth():
    user = session.get("user")
    if not user:
        return None, (jsonify({"ok": False, "error": "Sesi berakhir, silakan login ulang."}), 401)
    found = dongle.find_dongle()
    if not found or found[0] != user:
        session.clear()
        return None, (jsonify({"ok": False, "error": "Dongle dicabut! Brankas otomatis dikunci."}), 401)
    return user, None


@app.route("/")
def index():
    return render_template("index.html", app_name=config.APP_NAME)


# ================= STATUS DONGLE & SESSION =================
@app.route("/api/status")
def api_status():
    found = dongle.find_dongle()
    user = session.get("user")
    dongle_valid_for_user = bool(found and user and found[0] == user)
    if user and not dongle_valid_for_user:
        session.clear()
        user = None
    return jsonify({
        "logged_in": bool(user),
        "user": user,
        "dongle_detected": bool(found),
        "dongle_path": str(found[1]) if found else None,
        "dongle_user": found[0] if found else None,
    })


@app.route("/api/drives")
def api_drives():
    return jsonify({"drives": [str(d) for d in dongle.removable_drives()]})


# ================= AUTH & DONGLE =================
@app.route("/api/register", methods=["POST"])
def api_register():
    data = request.json or {}
    user = data.get("username", "").strip()
    pw = data.get("password", "")
    drive = data.get("drive", "")
    if not drive:
        return jsonify({"ok": False, "error": "Pilih flashdisk / virtual dongle terlebih dahulu."})
    ok, msg = auth.register_user(user, pw)
    if not ok:
        return jsonify({"ok": False, "error": msg})
    try:
        dongle.register_dongle(user, drive)
    except Exception as e:
        auth.delete_user(user)
        return jsonify({"ok": False, "error": f"Gagal menulis ke dongle: {e}"})
    return jsonify({"ok": True, "message": f"Akun '{user}' & dongle berhasil dibuat!"})


@app.route("/api/login", methods=["POST"])
def api_login():
    data = request.json or {}
    user = data.get("username", "").strip()
    pw = data.get("password", "")
    if not auth.verify_user(user, pw):
        return jsonify({"ok": False, "error": "Username atau password salah."})
    found = dongle.find_dongle()
    if not found or found[0] != user:
        return jsonify({"ok": False, "error": "Dongle tidak terpasang atau tidak cocok dengan akun ini."})
    if config.REQUIRE_BIOMETRIC:
        ok, bio_msg = biometric.verify_biometric()
        if not ok:
            return jsonify({"ok": False, "error": f"Verifikasi biometrik gagal: {bio_msg}"})
    session["user"] = user
    return jsonify({"ok": True, "user": user})


@app.route("/api/logout", methods=["POST"])
def api_logout():
    session.clear()
    return jsonify({"ok": True})


# ================= 1. SUPER ENKRIPSI TEKS =================
@app.route("/api/text", methods=["POST"])
def api_text():
    _, err_resp = _require_auth()
    if err_resp:
        return err_resp
    data = request.json or {}
    mode = data.get("mode", "encrypt")
    text = data.get("text", "")
    pw = data.get("password", "")
    vk = data.get("vigenere_key", "")
    try:
        res = (
            text_crypto.encrypt_text(text, pw, vk)
            if mode == "encrypt"
            else text_crypto.decrypt_text(text, pw, vk)
        )
        return jsonify({"ok": True, "result": res})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e) or "Password/kunci salah atau ciphertext rusak."})


# ================= 2. ENKRIPSI FILE =================
@app.route("/api/file", methods=["POST"])
def api_file():
    _, err_resp = _require_auth()
    if err_resp:
        return err_resp
    mode = request.form.get("mode", "encrypt")
    pw = request.form.get("password", "")
    f = request.files.get("file")
    if not f or not f.filename:
        return jsonify({"ok": False, "error": "Pilih file terlebih dahulu."}), 400
    raw = f.read()
    try:
        if mode == "encrypt":
            out_name = f.filename + ".kbx"
            out_bytes = file_crypto.encrypt_file_bytes(raw, f.filename, pw)
        else:
            out_name, out_bytes = file_crypto.decrypt_file_bytes(raw, pw)
        return send_file(
            io.BytesIO(out_bytes),
            as_attachment=True,
            download_name=out_name,
            mimetype="application/octet-stream",
        )
    except Exception as e:
        return jsonify({"ok": False, "error": str(e) or "Password salah atau file rusak."}), 400


# ================= 3. DATABASE AMAN =================
@app.route("/api/vault", methods=["GET", "POST"])
def api_vault():
    user, err_resp = _require_auth()
    if err_resp:
        return err_resp
    if request.method == "GET":
        rows = [
            {"id": r[0], "title": r[1], "created_at": r[2]}
            for r in db_vault.list_messages(user)
        ]
        return jsonify({"ok": True, "items": rows})
    data = request.json or {}
    try:
        db_vault.save_message(
            user,
            data.get("title", ""),
            data.get("message", ""),
            data.get("password", ""),
        )
        return jsonify({"ok": True})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)})


@app.route("/api/vault/<int:msg_id>/read", methods=["POST"])
def api_vault_read(msg_id):
    user, err_resp = _require_auth()
    if err_resp:
        return err_resp
    pw = (request.json or {}).get("password", "")
    try:
        plain = db_vault.read_message(user, msg_id, pw)
        return jsonify({"ok": True, "message": plain})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e) or "Password dekripsi salah."})


@app.route("/api/vault/<int:msg_id>", methods=["DELETE"])
def api_vault_delete(msg_id):
    user, err_resp = _require_auth()
    if err_resp:
        return err_resp
    db_vault.delete_message(user, msg_id)
    return jsonify({"ok": True})


# ================= 4. STEGANOGRAFI GAMBAR =================
@app.route("/api/stego/embed", methods=["POST"])
def api_stego_embed():
    _, err_resp = _require_auth()
    if err_resp:
        return err_resp
    f = request.files.get("image")
    msg = request.form.get("message", "")
    pw = request.form.get("password", "")
    if not f or not f.filename:
        return jsonify({"ok": False, "error": "Pilih gambar terlebih dahulu."}), 400
    suffix = Path(f.filename).suffix or ".png"
    with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as tmp_in, \
         tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tmp_out:
        in_path, out_path = tmp_in.name, tmp_out.name
    try:
        f.save(in_path)
        stego.embed(in_path, msg, pw, out_path)
        data = Path(out_path).read_bytes()
        return send_file(
            io.BytesIO(data),
            as_attachment=True,
            download_name="stego_" + Path(f.filename).stem + ".png",
            mimetype="image/png",
        )
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    finally:
        for p in (in_path, out_path):
            if os.path.exists(p):
                os.remove(p)


@app.route("/api/stego/extract", methods=["POST"])
def api_stego_extract():
    _, err_resp = _require_auth()
    if err_resp:
        return err_resp
    f = request.files.get("image")
    pw = request.form.get("password", "")
    if not f or not f.filename:
        return jsonify({"ok": False, "error": "Pilih gambar stego terlebih dahulu."}), 400
    with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tmp_in:
        in_path = tmp_in.name
    try:
        f.save(in_path)
        secret = stego.extract(in_path, pw)
        return jsonify({"ok": True, "message": secret})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e) or "Gagal mengekstrak (password salah / bukan gambar stego)."}), 400
    finally:
        if os.path.exists(in_path):
            os.remove(in_path)


# ================= 5. BLOCKCHAIN ASET =================
@app.route("/api/chain", methods=["GET", "POST"])
def api_chain():
    user, err_resp = _require_auth()
    if err_resp:
        return err_resp
    bc = Blockchain()
    if request.method == "GET":
        ok, status_msg = bc.verify()
        assets = []
        for a in reversed(bc.assets()):
            a_copy = dict(a)
            a_copy["time_fmt"] = datetime.fromtimestamp(a["ts"] / 1000).strftime("%d-%m-%Y %H:%M")
            assets.append(a_copy)
        return jsonify({"ok": True, "valid": ok, "status_msg": status_msg, "assets": assets})

    name = request.form.get("name", "")
    desc = request.form.get("desc", "")
    f = request.files.get("file")
    fh = ""
    if f and f.filename:
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp_path = tmp.name
        try:
            f.save(tmp_path)
            fh = sha256_file(tmp_path)
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
    try:
        bc.add_asset(user, name, desc, fh)
        return jsonify({"ok": True})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)})


@app.route("/api/chain/<int:idx>/check", methods=["POST"])
def api_chain_check(idx):
    _, err_resp = _require_auth()
    if err_resp:
        return err_resp
    bc = Blockchain()
    asset = next((a for a in bc.assets() if a["idx"] == idx), None)
    if not asset or not asset["file_sha256"]:
        return jsonify({"ok": False, "error": "Aset ini dicatat tanpa lampiran file."})
    f = request.files.get("file")
    if not f or not f.filename:
        return jsonify({"ok": False, "error": "Pilih file yang ingin dicek."})
    with tempfile.NamedTemporaryFile(delete=False) as tmp:
        tmp_path = tmp.name
    try:
        f.save(tmp_path)
        match = sha256_file(tmp_path) == asset["file_sha256"]
        return jsonify({"ok": True, "match": match})
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)