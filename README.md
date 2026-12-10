cat << 'EOF' > README.md

# KriptoBox — Secure Cryptographic Vault

Aplikasi brankas keamanan informasi multi-lapis berbasis Python (**Kelompok 5 — Kriptografi IF-C**). Mendukung antarmuka **Web Lokal (Flask + Tailwind CSS)** maupun **Desktop GUI (Tkinter / ttkbootstrap)**.

---

## Fitur & Algoritma Kriptografi

| No  | Fitur                          | Algoritma & Implementasi                                                                                                                                                                                               |
| :-- | :----------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | **Autentikasi 3-Faktor (3FA)** | Password (`scrypt` KDF + _salt_ acak 16-byte) + USB/Virtual Dongle (token acak 32-byte + hash `SHA-256`) + Biometrik (**Touch ID** macOS / **Windows Hello** Windows) dengan _auto-lock_ otomatis saat dongle dicabut. |
| 2   | **Super Enkripsi Teks**        | **Vigenère Cipher** (printable ASCII 32–126) $\rightarrow$ **AES-256-GCM** (format output `KB1.<Base64>`).                                                                                                             |
| 3   | **Enkripsi File**              | **ChaCha20-Poly1305** dengan derivasi kunci `scrypt` (output `.kbx` beserta proteksi metadata nama & ekstensi file asli).                                                                                              |
| 4   | **Database Aman**              | **SQLite** dengan enkripsi **AES-256-GCM** tingkat aplikasi + _Additional Authenticated Data_ (AAD) pengikat akun & judul.                                                                                             |
| 5   | **Steganografi Gambar**        | Enkripsi **AES-256-GCM** + penyisipan bit ke **LSB (_Least Significant Bit_)** kanal RGB (output _lossless_ `.png`).                                                                                                   |
| 6   | **Blockchain Aset**            | Struktur _ledger_ berantai dengan hash **SHA-256** & **Proof-of-Work** (kesulitan 4 digit nol `0000...`) untuk verifikasi keaslian file.                                                                               |

---

## Persiapan Lingkungan & Pustaka (_Dependencies_)

### Prasyarat Umum

- **Python 3.10 atau lebih baru**
- **Pustaka Python (`requirements.txt`):**
  - `cryptography` (implementasi `scrypt`, `AESGCM`, `ChaCha20Poly1305`, dan `SHA-256`)
  - `Pillow` (pemrosesan citra RGB untuk steganografi LSB)
  - `flask` (server web lokal untuk antarmuka `app.py`)
  - `ttkbootstrap` (antarmuka desktop modern untuk `main.py`)
  - `winrt-*` (khusus Windows, otomatis terinstal lewat `requirements.txt` untuk mengakses Windows Hello)

### Persiapan Khusus Sistem Operasi

1. **Pengguna macOS:**
   - Pastikan perangkat memiliki **Touch ID** aktif (atau password macOS terdaftar pada _LocalAuthentication_).
   - Jika menjalankan versi desktop (`main.py`), pastikan Python terpasang dengan dukungan `python-tk` (misalnya melalui installer resmi `python.org` atau `brew install python-tk`).
   - Siapkan flashdisk USB eksternal **atau** buat **Virtual Dongle (`.dmg`)** jika tidak memakai flashdisk fisik.
2. **Pengguna Windows:**
   - Pastikan **Windows Hello** (PIN, Sidik Jari, atau Pengenalan Wajah) sudah diaktifkan di _Settings > Accounts > Sign-in options_.
   - Siapkan flashdisk USB eksternal **atau** buat **Virtual Dongle (`.vhd` / `.vhdx`)** melalui _Disk Management_.

---

## Cara Membuat Virtual Dongle (Jika Tidak Menggunakan Flashdisk Fisik)

### Di macOS (Terminal)
Jalankan perintah berikut untuk membuat dan memasang (*mount*) virtual flashdisk berukuran 20 MB bernama `VirtualDongle`:
```bash
hdiutil create -size 20m -fs MS-DOS -volname VirtualDongle VirtualDongle.dmg
hdiutil attach VirtualDongle.dmg

### Di Windows (Disk Management)
1. Tekan `Win + R`, ketik `diskmgmt.msc`, lalu tekan **Enter** untuk membuka **Disk Management**.
2. Klik menu **Action > Create VHD**.
3. Klik **Browse** untuk menentukan lokasi penyimpanan (misal `C:\VirtualDongle.vhd`), isi ukuran **`20 MB`**, pilih format **VHD** dan **Fixed size**, lalu klik **OK**.
4. Di panel bawah, klik kanan pada kotak disk baru (`Disk 1` / `Disk 2` yang bertuliskan *Not Initialized*) $\rightarrow$ pilih **Initialize Disk** $\rightarrow$ pilih **MBR** $\rightarrow$ **OK**.
5. Klik kanan area hitam **Unallocated** $\rightarrow$ **New Simple Volume...** $\rightarrow$ **Next** $\rightarrow$ pilih huruf drive (misal `E:`) $\rightarrow$ pilih File System **`FAT32`** atau **`exFAT`**, beri nama label **`VirtualDongle`**, lalu klik **Next > Finish**.
6. Drive `VirtualDongle (E:)` akan muncul di File Explorer dan langsung terbaca oleh KriptoBox. *(Untuk menguji auto-lock, klik kanan drive tersebut di File Explorer lalu pilih **Eject**; untuk memasangnya kembali cukup klik dua kali file `VirtualDongle.vhd`)*.

```bash
hdiutil create -size 20m -fs MS-DOS -volname VirtualDongle VirtualDongle.dmg
hdiutil attach VirtualDongle.dmg
```
