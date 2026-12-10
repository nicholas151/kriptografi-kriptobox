# KriptoBox - Tugas Akhir Kriptografi

Aplikasi desktop (Python + Tkinter). Jalankan di Windows:

    pip install -r requirements.txt
    python main.py

Uji di non-Windows (tanpa Windows Hello): `KRIPTOBOX_SKIP_BIOMETRIC=1 python main.py`

## Pemetaan syarat tugas
| Syarat | Implementasi | File |
|---|---|---|
| Login biometrik + hanya hidup dengan dongle | Windows Hello + flashdisk USB berisi kunci acak; brankas terkunci otomatis jika dongle dicabut | modules/biometric.py, modules/dongle.py |
| Login pakai algoritma kripto | Hash scrypt + salt acak per user | modules/auth.py |
| Pesan teks: super enkripsi | Vigenere (klasik) -> AES-256-GCM (modern) | modules/text_crypto.py |
| Pesan file: kripto beda dari teks | ChaCha20-Poly1305 | modules/file_crypto.py |
| Pesan penting di database | AES-256-GCM di SQLite | modules/db_vault.py |
| Pesan gambar: steganografi | LSB PNG, pesan dienkripsi dulu | modules/stego.py |
| Aset penting: blockchain | SHA-256 + proof-of-work, sidik jari file | modules/blockchain.py |

Pertama kali: tab Registrasi -> tancapkan flashdisk -> Daftar + Jadikan Dongle.
