# Apotek Mahkota Bunder

Aplikasi web sederhana untuk pemesanan obat ke supplier (Flask + SQLite), dikemas dengan Docker.
Dibuat untuk tugas UAS Cloud Computing: *Secure Containerized Application*.
Semua data obat di dalamnya adalah data contoh (dummy).

## Fitur
- Login dengan 2 role: `admin` (penanggung jawab) dan `staff` (pegawai)
- Stok obat: semua user melihat, admin menambah/mengubah/menghapus
- Pesanan ke supplier: staff membuat pesanan, admin menyetujui/menolak/menandai diterima (stok bertambah)
- Halaman `/admin` (hanya admin): daftar akun dan log aktivitas

## Cara menjalankan dengan Docker
```bash
cp .env.example .env        # lalu isi SECRET_KEY, ADMIN_PASSWORD, STAFF_PASSWORD
docker build -t apotek-order .
docker run -d --name apotek -p 5000:5000 --env-file .env -v apotek-data:/data apotek-order
```
Buka http://localhost:5000. Username default: `penanggungjawab` (admin) dan `pegawai` (staff),
password sesuai isi `.env`. Akun dibuat sekali saat database pertama kali dibuat.
Jika password di `.env` diubah kemudian, hapus volume dengan `docker volume rm apotek-data`.

## Cara menjalankan tanpa Docker
```bash
pip install -r requirements.txt
# set variabel environment (PowerShell: $env:SECRET_KEY="...")
export SECRET_KEY=... ADMIN_PASSWORD=... STAFF_PASSWORD=...
python app.py
```

## Perintah untuk bukti pengujian
```bash
docker images                         # image
docker ps                             # container berjalan
docker exec apotek whoami             # harus "app", bukan root
docker exec apotek id
docker exec apotek env | findstr PASSWORD   # (Linux/Mac: grep PASSWORD)
grep -rn "password" app.py            # tidak ada password hard-code
docker logs apotek                    # log AUDIT login/akses ditolak
```

## Kontrol keamanan yang diterapkan
- Authentication (hash password), RBAC admin/staff, verifikasi role ke database tiap request
- Least privilege: staff hanya melihat pesanannya sendiri dan tidak bisa mengelola data
- Secret dari environment variable, `.env` tidak masuk image maupun git
- Container: image `python:3.12-slim`, non-root user, `.dockerignore`
- Proteksi tambahan: CSRF token, query ter-parameter, pembatasan percobaan login,
  cookie HttpOnly + SameSite, security header (CSP), audit log
