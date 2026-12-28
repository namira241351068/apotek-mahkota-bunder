import logging
import os
import secrets
import sqlite3
import time
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("apotek")


def require_env(name):
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Environment variable {name} belum diset. Lihat .env.example")
    return value


app = Flask(__name__)
app.config.update(
    SECRET_KEY=require_env("SECRET_KEY"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    MAX_CONTENT_LENGTH=64 * 1024,
)
DB_PATH = os.environ.get("DB_PATH", "apotek.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'staff'))
);
CREATE TABLE IF NOT EXISTS obat (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nama TEXT NOT NULL,
    satuan TEXT NOT NULL,
    stok INTEGER NOT NULL DEFAULT 0 CHECK (stok >= 0),
    stok_min INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS pesanan (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    obat_id INTEGER NOT NULL REFERENCES obat(id) ON DELETE CASCADE,
    jumlah INTEGER NOT NULL CHECK (jumlah > 0),
    supplier TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'menunggu',
    dibuat_oleh TEXT NOT NULL,
    dibuat_pada TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    waktu TEXT NOT NULL DEFAULT (datetime('now')),
    username TEXT,
    aksi TEXT NOT NULL,
    ip TEXT
);
"""

# Data contoh (dummy), bukan data apotek sebenarnya.
OBAT_AWAL = [
    ("Paracetamol 500 mg", "strip", 120, 50),
    ("Amoxicillin 500 mg", "kapsul", 30, 40),
    ("Cetirizine 10 mg", "strip", 80, 30),
    ("Antasida Doen", "strip", 15, 40),
    ("Vitamin C 500 mg", "tablet", 200, 60),
    ("Oralit", "sachet", 25, 20),
    ("Ibuprofen", "strip", 10, 30),
    ("Piroxicam 20 mg", "strip", 40, 20),
    ("Piroxicam 10 mg", "strip", 30, 10),
    ("Allopurinol 100 mg", "strip", 40, 20),
    ("Allopurinol 300 mg", "strip", 40, 20),
    ("Meloxicam 7.5 mg", "strip", 40, 20),
    ("Meloxicam 15 mg", "strip", 30, 10),
    ("Cataflam 50 mg", "tablet", 50, 30),
    ("Ranirtidine", "strip", 25, 50),
    ("Metformin 500 mg", "strip", 25, 50),
    ("Mefenamic Acid 500 mg", "strip", 20, 10),
    ("Lansoprazole", "strip", 20, 10),
    ("Simvastatin 10 mg", "strip", 20, 10),
    ("Simvastatin 20 mg", "strip", 20, 10),
    ("Mecobalamin", "strip", 20, 10),
    ("Ketoconazol", "strip", 20, 10),
    ("Gabapentin", "strip", 5, 10),
    ("Candesartan 8 mg", "strip", 5, 10),
    ("Candesartan 16 mg", "strip", 5, 10),
    ("Bisoprolol", "strip", 5, 10),
    ("Captopril 12,5 mg", "strip", 10, 10),
    ("Captopril 25 mg", "strip", 10, 10),
    ("Captopril 50 mg", "strip", 10, 10),
    ("Diclofenac sodium", "strip", 2, 10),
    ("Diclofenac pottasium", "strip", 10, 20),

]


def init_db():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    db = sqlite3.connect(DB_PATH)
    db.executescript(SCHEMA)
    if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        db.executemany(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            [
                (os.environ.get("ADMIN_USER", "penanggungjawab"),
                 generate_password_hash(require_env("ADMIN_PASSWORD")), "admin"),
                (os.environ.get("STAFF_USER", "pegawai"),
                 generate_password_hash(require_env("STAFF_PASSWORD")), "staff"),
            ],
        )
    if db.execute("SELECT COUNT(*) FROM obat").fetchone()[0] == 0:
        db.executemany(
            "INSERT INTO obat (nama, satuan, stok, stok_min) VALUES (?, ?, ?, ?)",
            OBAT_AWAL,
        )
    db.commit()
    db.close()


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def audit(aksi, username=None):
    """Catat aktivitas ke tabel audit_log dan ke log container (monitoring)."""
    if username is None:
        username = g.user["username"] if g.get("user") else "-"
    aksi = " ".join(str(aksi).split())[:200]  # cegah log injection (newline)
    username = " ".join(str(username).split())[:50]
    db = get_db()
    db.execute("INSERT INTO audit_log (username, aksi, ip) VALUES (?, ?, ?)",
               (username, aksi, request.remote_addr))
    db.commit()
    log.info("AUDIT user=%s ip=%s aksi=%s", username, request.remote_addr, aksi)


# ---------- Keamanan: sesi, CSRF, header ----------

@app.before_request
def load_user_and_check_csrf():
    g.user = None
    uid = session.get("user_id")
    if uid is not None:
        # Verifikasi ulang ke database di setiap request (prinsip Zero Trust).
        g.user = get_db().execute(
            "SELECT id, username, role FROM users WHERE id = ?", (uid,)).fetchone()
        if g.user is None:
            session.clear()
    if request.method == "POST":
        sent = request.form.get("csrf_token", "").encode()
        expected = session.get("csrf_token", "").encode()
        if not expected or not secrets.compare_digest(sent, expected):
            abort(400)


@app.context_processor
def inject_globals():
    def csrf_token():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_hex(16)
        return session["csrf_token"]
    return {"csrf_token": csrf_token, "current_user": g.get("user")}


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = "default-src 'self'"
    return resp


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    """RBAC: hanya role admin yang boleh lewat."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("login"))
        if g.user["role"] != "admin":
            audit(f"AKSES DITOLAK {request.method} {request.path}")
            abort(403)
        return view(*args, **kwargs)
    return wrapped


MESSAGES = {
    400: "Permintaan tidak valid atau sesi form sudah kedaluwarsa. Muat ulang halaman lalu coba lagi.",
    403: "Akses ditolak (ACCESS DENIED). Akun Anda tidak punya hak untuk membuka halaman ini.",
    404: "Halaman tidak ditemukan.",
    413: "Data yang dikirim terlalu besar.",
}


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(413)
def show_error(err):
    return render_template("error.html", code=err.code, message=MESSAGES[err.code]), err.code


# ---------- Login ----------

FAILED = {}          # {(ip, username): [timestamp, ...]}
MAX_FAIL, WINDOW = 5, 300


def is_locked(key):
    now = time.time()
    FAILED[key] = [t for t in FAILED.get(key, []) if now - t < WINDOW]
    return len(FAILED[key]) >= MAX_FAIL


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()[:50]
        password = request.form.get("password", "")
        key = (request.remote_addr, username.lower())
        if is_locked(key):
            audit(f"LOGIN DIBLOKIR sementara username={username}", username)
            flash("Terlalu banyak percobaan gagal. Coba lagi dalam beberapa menit.", "error")
            return render_template("login.html"), 429
        row = get_db().execute(
            "SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if row and check_password_hash(row["password_hash"], password):
            FAILED.pop(key, None)
            session.clear()                      # sesi baru setelah login
            session["user_id"] = row["id"]
            audit("LOGIN BERHASIL", username)
            return redirect(url_for("dashboard"))
        FAILED.setdefault(key, []).append(time.time())
        audit(f"LOGIN GAGAL username={username}", username)
        flash("Username atau password salah.", "error")
        return render_template("login.html"), 401
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    audit("LOGOUT")
    session.clear()
    return redirect(url_for("login"))


# ---------- Dashboard ----------

@app.route("/")
@login_required
def dashboard():
    db = get_db()
    stats = {
        "jenis": db.execute("SELECT COUNT(*) FROM obat").fetchone()[0],
        "menipis": db.execute("SELECT COUNT(*) FROM obat WHERE stok <= stok_min").fetchone()[0],
        "menunggu": db.execute("SELECT COUNT(*) FROM pesanan WHERE status = 'menunggu'").fetchone()[0],
    }
    menipis = db.execute(
        "SELECT * FROM obat WHERE stok <= stok_min ORDER BY stok - stok_min").fetchall()
    sql = ("SELECT p.*, o.nama, o.satuan FROM pesanan p "
           "JOIN obat o ON o.id = p.obat_id ")
    if g.user["role"] == "admin":
        terbaru = db.execute(sql + "ORDER BY p.id DESC LIMIT 5").fetchall()
    else:  # staf hanya melihat pesanannya sendiri
        terbaru = db.execute(
            sql + "WHERE p.dibuat_oleh = ? ORDER BY p.id DESC LIMIT 5",
            (g.user["username"],)).fetchall()
    return render_template("dashboard.html", stats=stats, menipis=menipis, terbaru=terbaru)


# ---------- Stok obat ----------

def to_int(value, low, high):
    try:
        n = int(value)
    except (TypeError, ValueError):
        return None
    return n if low <= n <= high else None


def read_obat_form():
    nama = request.form.get("nama", "").strip()
    satuan = request.form.get("satuan", "").strip()
    stok = to_int(request.form.get("stok"), 0, 1_000_000)
    stok_min = to_int(request.form.get("stok_min"), 0, 1_000_000)
    if not nama or len(nama) > 100 or not satuan or len(satuan) > 20 \
            or stok is None or stok_min is None:
        return None
    return nama, satuan, stok, stok_min


@app.route("/obat")
@login_required
def obat_list():
    rows = get_db().execute("SELECT * FROM obat ORDER BY nama").fetchall()
    return render_template("obat_list.html", rows=rows)


@app.route("/obat/tambah", methods=["GET", "POST"])
@admin_required
def obat_tambah():
    if request.method == "POST":
        data = read_obat_form()
        if data is None:
            flash("Data obat tidak valid. Periksa nama, satuan, dan angka stok.", "error")
        else:
            db = get_db()
            db.execute("INSERT INTO obat (nama, satuan, stok, stok_min) VALUES (?, ?, ?, ?)", data)
            db.commit()
            audit(f"TAMBAH OBAT {data[0]}")
            flash("Obat ditambahkan.", "ok")
            return redirect(url_for("obat_list"))
    return render_template("obat_form.html", o=request.form if request.method == "POST" else None)


@app.route("/obat/<int:obat_id>/ubah", methods=["GET", "POST"])
@admin_required
def obat_ubah(obat_id):
    db = get_db()
    obat = db.execute("SELECT * FROM obat WHERE id = ?", (obat_id,)).fetchone()
    if obat is None:
        abort(404)
    if request.method == "POST":
        data = read_obat_form()
        if data is None:
            flash("Data obat tidak valid. Periksa nama, satuan, dan angka stok.", "error")
        else:
            db.execute("UPDATE obat SET nama=?, satuan=?, stok=?, stok_min=? WHERE id=?",
                       data + (obat_id,))
            db.commit()
            audit(f"UBAH OBAT id={obat_id}")
            flash("Perubahan disimpan.", "ok")
            return redirect(url_for("obat_list"))
    return render_template("obat_form.html", o=obat, obat_id=obat_id)


@app.route("/obat/<int:obat_id>/hapus", methods=["POST"])
@admin_required
def obat_hapus(obat_id):
    db = get_db()
    db.execute("DELETE FROM obat WHERE id = ?", (obat_id,))
    db.commit()
    audit(f"HAPUS OBAT id={obat_id}")
    flash("Obat dihapus beserta pesanannya.", "ok")
    return redirect(url_for("obat_list"))


# ---------- Pesanan ----------

TRANSISI = {   # aksi: (status_awal, status_baru)
    "setuju": ("menunggu", "disetujui"),
    "tolak": ("menunggu", "ditolak"),
    "terima": ("disetujui", "diterima"),
}


@app.route("/pesanan")
@login_required
def pesanan_list():
    sql = ("SELECT p.*, o.nama, o.satuan FROM pesanan p "
           "JOIN obat o ON o.id = p.obat_id ")
    if g.user["role"] == "admin":
        rows = get_db().execute(sql + "ORDER BY p.id DESC").fetchall()
    else:  # least privilege: staf hanya melihat pesanannya sendiri
        rows = get_db().execute(
            sql + "WHERE p.dibuat_oleh = ? ORDER BY p.id DESC",
            (g.user["username"],)).fetchall()
    return render_template("pesanan_list.html", rows=rows)


@app.route("/pesanan/baru", methods=["GET", "POST"])
@login_required
def pesanan_baru():
    db = get_db()
    obat = db.execute("SELECT id, nama, satuan FROM obat ORDER BY nama").fetchall()
    if request.method == "POST":
        obat_id = to_int(request.form.get("obat_id"), 1, 10**9)
        jumlah = to_int(request.form.get("jumlah"), 1, 100_000)
        supplier = request.form.get("supplier", "").strip()
        ada = obat_id is not None and db.execute(
            "SELECT 1 FROM obat WHERE id = ?", (obat_id,)).fetchone()
        if not ada or jumlah is None or not supplier or len(supplier) > 100:
            flash("Data pesanan tidak valid. Pilih obat, isi jumlah 1-100000 dan nama supplier.", "error")
        else:
            db.execute(
                "INSERT INTO pesanan (obat_id, jumlah, supplier, dibuat_oleh) VALUES (?, ?, ?, ?)",
                (obat_id, jumlah, supplier, g.user["username"]))
            db.commit()
            audit(f"BUAT PESANAN obat_id={obat_id} jumlah={jumlah}")
            flash("Pesanan dikirim dan menunggu persetujuan penanggung jawab.", "ok")
            return redirect(url_for("pesanan_list"))
    return render_template("pesanan_form.html", obat=obat)


@app.route("/pesanan/<int:pesanan_id>/status", methods=["POST"])
@admin_required
def pesanan_status(pesanan_id):
    aksi = request.form.get("aksi", "")
    if aksi not in TRANSISI:
        abort(400)
    awal, baru = TRANSISI[aksi]
    db = get_db()
    p = db.execute("SELECT * FROM pesanan WHERE id = ?", (pesanan_id,)).fetchone()
    if p is None:
        abort(404)
    if p["status"] != awal:
        flash(f"Pesanan berstatus {p['status']}, tidak bisa diproses dengan aksi ini.", "error")
        return redirect(url_for("pesanan_list"))
    db.execute("UPDATE pesanan SET status = ? WHERE id = ?", (baru, pesanan_id))
    if baru == "diterima":
        db.execute("UPDATE obat SET stok = stok + ? WHERE id = ?", (p["jumlah"], p["obat_id"]))
    db.commit()
    audit(f"PESANAN #{pesanan_id} -> {baru}")
    flash(f"Pesanan #{pesanan_id} sekarang {baru}.", "ok")
    return redirect(url_for("pesanan_list"))


@app.route("/pesanan/<int:pesanan_id>/hapus", methods=["POST"])
@admin_required
def pesanan_hapus(pesanan_id):
    db = get_db()
    db.execute("DELETE FROM pesanan WHERE id = ?", (pesanan_id,))
    db.commit()
    audit(f"HAPUS PESANAN #{pesanan_id}")
    flash("Pesanan dihapus.", "ok")
    return redirect(url_for("pesanan_list"))


# ---------- Halaman admin ----------

@app.route("/admin")
@admin_required
def admin_page():
    db = get_db()
    users = db.execute("SELECT id, username, role FROM users ORDER BY id").fetchall()
    logs = db.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 50").fetchall()
    return render_template("admin.html", users=users, logs=logs)


init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
