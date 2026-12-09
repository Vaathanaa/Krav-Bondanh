"""Krav-Bondanh - a small Google Drive-style file server.

Run:
    pip install -r requirements.txt
    python app.py adduser alice          # create a user (asks for password)
    python app.py addadmin admin         # promote/create the admin account
    python app.py                        # start the server on port 8000

Remote access uses the Tailscale address of the Linux host. Restrict the port
with a firewall (see README) so the web app is not reachable from the internet.

Project layout:
    app.py              server logic (this file)
    templates/          HTML pages (Jinja2)
    static/css/         stylesheet
    static/js/          browser behaviour (upload, drag-and-drop, search)
"""
import getpass
import hashlib
import os
import re
import secrets
import sqlite3
import sys
import tempfile
import time
from threading import BoundedSemaphore
from contextlib import closing
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path
from typing import Dict, List, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from flask import (Flask, abort, flash, g, jsonify, redirect,
                   render_template, request, send_file, session,
                   url_for)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.wsgi import ClosingIterator
from werkzeug.utils import secure_filename

BASE = Path(__file__).resolve().parent
STORAGE = Path(os.environ.get("STORAGE_DIR", BASE / "storage"))
SHARED_STORAGE = STORAGE / "shared"
TRASH_STORAGE = STORAGE / ".trash"
DB_PATH = Path(os.environ.get("DB_PATH", BASE / "users.db"))
FILE_KEY_PATH = Path(os.environ.get("FILE_KEY_PATH", BASE / "file-encryption.key"))
KEY_PATH = BASE / "secret.key"
_initialized_db_path = None

DRIVE_QUOTA = int(os.environ.get("DRIVE_QUOTA_BYTES", 10 * 1024 ** 3))
download_slots = BoundedSemaphore(2)
os.umask(0o077)
STORAGE.mkdir(parents=True, exist_ok=True)
SHARED_STORAGE.mkdir(parents=True, exist_ok=True)
if not KEY_PATH.exists():
    KEY_PATH.write_text(secrets.token_hex(32))
    os.chmod(KEY_PATH, 0o600)

app = Flask(__name__)
app.secret_key = KEY_PATH.read_text().strip()
app.config.update(
    MAX_CONTENT_LENGTH=2 * 1024 ** 3,          # 2 GB per upload request
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    TEMPLATES_AUTO_RELOAD=True,
)


# ---------- database ----------
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    conn = g.pop("db", None)
    if conn:
        conn.close()


def init_db():
    global _initialized_db_path
    with closing(sqlite3.connect(DB_PATH)) as conn:
        with conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS users ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT,"
                "username TEXT UNIQUE NOT NULL,"
                "password_hash TEXT NOT NULL,"
                "role TEXT NOT NULL DEFAULT 'user',"
                "workspace_folder TEXT)"
            )
            columns = {row[1] for row in conn.execute("PRAGMA table_info(users)")}
            if "role" not in columns:
                conn.execute(
                    "ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'"
                )
            if "workspace_folder" not in columns:
                conn.execute("ALTER TABLE users ADD COLUMN workspace_folder TEXT")
            conn.execute("CREATE TABLE IF NOT EXISTS login_attempts ("
                         "bucket TEXT PRIMARY KEY, expires INTEGER NOT NULL, attempts INTEGER NOT NULL)")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS upload_log ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT,"
                "user_id INTEGER NOT NULL,"
                "username TEXT NOT NULL,"
                "storage_scope TEXT NOT NULL,"
                "folder_name TEXT,"
                "filename TEXT NOT NULL,"
                "uploaded_at TEXT NOT NULL)"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS file_integrity ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "path TEXT NOT NULL UNIQUE, sha256 TEXT NOT NULL)"
            )
            integrity_columns = {row[1] for row in conn.execute("PRAGMA table_info(file_integrity)")}
            if "gcm_params" not in integrity_columns:
                conn.execute("ALTER TABLE file_integrity ADD COLUMN gcm_params BLOB")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS storage_key_identity ("
                "id INTEGER PRIMARY KEY CHECK(id = 1), fingerprint TEXT NOT NULL)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS upload_log_file "
                "ON upload_log (storage_scope, folder_name, filename, id)"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS recycle_bin ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT,"
                "user_id INTEGER NOT NULL,"
                "username TEXT NOT NULL,"
                "storage_scope TEXT NOT NULL,"
                "folder_name TEXT,"
                "filename TEXT NOT NULL,"
                "deleted_at TEXT NOT NULL)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS recycle_bin_owner "
                "ON recycle_bin (storage_scope, user_id, id)"
            )
    _initialized_db_path = DB_PATH.resolve()


@app.before_request
def ensure_database():
    if _initialized_db_path != DB_PATH.resolve():
        init_db()


# ---------- helpers ----------
def user_dir() -> Path:
    d = STORAGE / str(session["uid"])
    d.mkdir(parents=True, exist_ok=True)
    return d


def shared_folder(folder_path: str) -> Path:
    parts = folder_path.split("/")
    if not folder_path or any(
        not part or part in {".", ".."} or secure_filename(part) != part
        for part in parts
    ):
        abort(404)
    folder = SHARED_STORAGE
    for part in parts:
        folder = folder / part
        if folder.is_symlink():
            abort(404)
    if not folder.is_dir():
        abort(404)
    return folder


def shared_folder_names() -> list[str]:
    return sorted(
        p.name for p in SHARED_STORAGE.iterdir()
        if p.is_dir() and not p.is_symlink()
    )


def subfolder_names(folder_path: str) -> list[str]:
    folder = shared_folder(folder_path)
    return sorted(
        p.name for p in folder.iterdir()
        if p.is_dir() and not p.is_symlink()
    )


def workspace_can_access(folder_path: str) -> bool:
    root = assigned_workspace_folder()
    return folder_path == root or folder_path.startswith(root + "/")


def folder_breadcrumbs(folder_path: str, workspace_root: Optional[str] = None):
    parts = folder_path.split("/")
    if workspace_root:
        root_parts = workspace_root.split("/")
        current = workspace_root
        breadcrumbs = [{"label": root_parts[-1], "folder_path": current}]
        for part in parts[len(root_parts):]:
            current = f"{current}/{part}"
            breadcrumbs.append({"label": part, "folder_path": current})
        return breadcrumbs

    breadcrumbs = [{"label": "Shared folders", "folder_path": None}]
    current = ""
    for part in parts:
        current = f"{current}/{part}".strip("/")
        breadcrumbs.append({"label": part, "folder_path": current})
    return breadcrumbs


def assigned_workspace_folder() -> str:
    row = db().execute(
        "SELECT role, workspace_folder FROM users WHERE id = ?",
        (session["uid"],),
    ).fetchone()
    if not row or row["role"] != "workspace" or not row["workspace_folder"]:
        abort(403)
    shared_folder(row["workspace_folder"])
    return row["workspace_folder"]


def storage_key(path: Path) -> str:
    return path.relative_to(STORAGE).as_posix()


def hash_stream(source, destination=None):
    digest = hashlib.sha256()
    while chunk := source.read(1024 * 1024):
        digest.update(chunk)
        if destination is not None:
            destination.write(chunk)
    return digest.hexdigest()


def validate_key_location():
    path = FILE_KEY_PATH.resolve()
    if path.is_relative_to(STORAGE.resolve()) or path in (KEY_PATH.resolve(), DB_PATH.resolve()):
        raise ValueError("Choose a separate encryption key file outside storage.")


def create_file_key():
    validate_key_location()
    fd = os.open(FILE_KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as output:
        output.write(secrets.token_bytes(32))
        output.flush()
        os.fsync(output.fileno())


def file_key(*, register=False):
    try:
        validate_key_location()
        key = FILE_KEY_PATH.read_bytes()
    except (OSError, ValueError):
        abort(503, "File encryption key unavailable.")
    if len(key) != 32:
        abort(503, "Invalid file encryption key.")
    fingerprint = hashlib.sha256(key).hexdigest()
    conn = db()
    row = conn.execute("SELECT fingerprint FROM storage_key_identity WHERE id=1").fetchone()
    if row is None and register:
        with conn:
            conn.execute("INSERT OR IGNORE INTO storage_key_identity VALUES (1, ?)", (fingerprint,))
        row = conn.execute("SELECT fingerprint FROM storage_key_identity WHERE id=1").fetchone()
    if row is None or not secrets.compare_digest(row["fingerprint"], fingerprint):
        abort(503, "Restore the original file encryption key.")
    return key


def encrypt_upload(source, destination, key):
    nonce = secrets.token_bytes(12)
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    digest = hashlib.sha256()
    while chunk := source.read(1024 * 1024):
        digest.update(chunk)
        destination.write(encryptor.update(chunk))
    destination.write(encryptor.finalize())
    return digest.hexdigest(), nonce + encryptor.tag


def decrypt_snapshot(source, destination, params, key):
    if len(params) != 28:
        abort(409, "Invalid file encryption metadata.")
    decryptor = Cipher(algorithms.AES(key), modes.GCM(params[:12], params[12:])).decryptor()
    digest = hashlib.sha256()
    while chunk := source.read(1024 * 1024):
        plaintext = decryptor.update(chunk)
        digest.update(plaintext)
        destination.write(plaintext)
    try:
        decryptor.finalize()
    except InvalidTag:
        abort(409, "File authentication failed. Download blocked.")
    return digest.hexdigest()


def baseline_existing_files():
    """Record only missing checksums, using the administrator's trusted copy."""
    count = 0
    with closing(sqlite3.connect(DB_PATH)) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        roots = [STORAGE / str(uid) for uid, in conn.execute("SELECT id FROM users")]
        for root in [*roots, SHARED_STORAGE, TRASH_STORAGE]:
            if root.is_symlink() or not root.is_dir():
                continue
            for folder, dirs, names in os.walk(root):
                for name in names:
                    path = Path(folder) / name
                    key = storage_key(path)
                    if path.is_symlink() or not path.is_file():
                        continue
                    if conn.execute("SELECT 1 FROM file_integrity WHERE path=?", (key,)).fetchone():
                        continue
                    with path.open("rb") as source:
                        digest = hash_stream(source)
                    conn.execute("INSERT INTO file_integrity(path, sha256) VALUES (?, ?)", (key, digest))
                    count += 1
    return count


def drive_usage(scope, folder_name):
    if scope == "personal":
        root = user_dir()
        rows = db().execute("SELECT id FROM recycle_bin WHERE storage_scope=? AND user_id=?",
                            (scope, session["uid"]))
    else:
        workspace = folder_name.split("/")[0]
        root = shared_folder(workspace)
        rows = db().execute("SELECT id FROM recycle_bin WHERE storage_scope=? AND "
                            "(folder_name=? OR instr(folder_name, ?) = 1)",
                            (scope, workspace, workspace + "/"))
    paths = (Path(folder) / name for folder, _, names in os.walk(root) for name in names)
    used = sum(p.stat().st_size for p in paths if not p.is_symlink() and p.is_file())
    for row in rows:
        trashed = TRASH_STORAGE / str(row["id"])
        if trashed.is_file() and not trashed.is_symlink():
            used += trashed.stat().st_size
    return used


def save_uploads(folder, scope, folder_name=None):
    uploads = request.files.getlist("files")
    checksums = request.form.getlist("sha256")
    if (not uploads or len(uploads) != len(checksums)
            or any(not re.fullmatch(r"[a-fA-F0-9]{64}", value) for value in checksums)):
        return jsonify(error="Each file requires a SHA-256 checksum."), 422

    key = file_key(register=True)
    saved = []
    staging = STORAGE / ".incoming"
    staging.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=staging) as batch:
        verified = []
        for index, (upload, expected) in enumerate(zip(uploads, checksums)):
            name = secure_filename(upload.filename or "")
            if not name:
                return jsonify(error="Invalid filename."), 422
            staged = Path(batch) / str(index)
            with staged.open("wb") as output:
                digest, params = encrypt_upload(upload.stream, output, key)
            if not secrets.compare_digest(digest, expected.lower()):
                return jsonify(error="Upload checksum mismatch.", filename=name), 422
            verified.append((name, staged, digest, params))

        conn = db()
        published = []
        try:
            conn.execute("BEGIN IMMEDIATE")
            if drive_usage(scope, folder_name) + sum(item[1].stat().st_size for item in verified) > DRIVE_QUOTA:
                abort(413, "Drive storage quota exceeded.")
            for name, staged, digest, params in verified:
                name = unique_name(folder, name)
                target = folder / name
                conn.execute("INSERT INTO file_integrity(path, sha256, gcm_params) VALUES (?, ?, ?)",
                             (storage_key(target), digest, params))
                conn.execute(
                    "INSERT INTO upload_log "
                    "(user_id, username, storage_scope, folder_name, filename, uploaded_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (session["uid"], session["username"], scope, folder_name, name,
                     datetime.now(timezone.utc).isoformat(timespec="seconds")),
                )
                os.link(staged, target)
                published.append(target)
                saved.append(name)
            conn.commit()
        except BaseException:
            try:
                for target in published:
                    target.unlink(missing_ok=True)
            finally:
                conn.rollback()
            raise
    return jsonify(saved=saved)


def valid_stored_name(name):
    # unique_name adds a numeric suffix when uploading or restoring a duplicate.
    base = re.sub(r"(?: \(\d+\))+(?=\.[^.]+$|$)", "", name)
    return bool(base) and secure_filename(base) == base


def verified_download(folder, name):
    if not valid_stored_name(name):
        abort(404)
    path = folder / name
    if path.is_symlink() or not path.is_file():
        abort(404)
    row = db().execute("SELECT sha256, gcm_params FROM file_integrity WHERE path=?",
                       (storage_key(path),)).fetchone()
    if row is None:
        abort(409, "This file has no recorded integrity checksum.")
    # Serve the exact bytes checked, even if the stored file changes during transfer.
    if not download_slots.acquire(blocking=False):
        abort(503, "Downloads busy. Please retry.")
    snapshot = None
    try:
        snapshot = tempfile.TemporaryFile()
        with path.open("rb") as source:
            if row["gcm_params"] is None:
                digest = hash_stream(source, snapshot)
            else:
                digest = decrypt_snapshot(source, snapshot, row["gcm_params"], file_key())
        if not secrets.compare_digest(row["sha256"], digest):
            abort(409, "File integrity check failed. Download blocked.")
        size = snapshot.tell()
        snapshot.seek(0)
        response = send_file(snapshot, download_name=name, as_attachment=True,
                             conditional=False, etag=digest)
        response.content_length = size
        response.make_conditional(request, accept_ranges=True, complete_length=size)
        response.response = ClosingIterator(response.response, download_slots.release)
        return response
    except BaseException:
        if snapshot is not None:
            snapshot.close()
        download_slots.release()
        raise


def upload_details(scope: str, folder_name: Optional[str] = None,
                   user_id: Optional[int] = None) -> Dict[str, sqlite3.Row]:
    query = (
        "SELECT filename, username, uploaded_at FROM upload_log "
        "WHERE storage_scope = ? AND folder_name IS ?"
    )
    params: List[object] = [scope, folder_name]
    if user_id is not None:
        query += " AND user_id = ?"
        params.append(user_id)
    query += " ORDER BY id DESC"
    details = {}
    for row in db().execute(query, params):
        details.setdefault(row["filename"], row)
    return details


def display_upload_time(uploaded_at: str | None) -> str:
    if not uploaded_at:
        return "-"
    return datetime.fromisoformat(uploaded_at).astimezone().strftime(
        "%d %b %Y, %H:%M"
    )


def human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def unique_name(folder: Path, name: str) -> str:
    stem, dot, ext = name.rpartition(".")
    if not dot:
        stem, ext = name, ""
    candidate, i = name, 1
    while (folder / candidate).exists():
        candidate = f"{stem} ({i}){'.' + ext if ext else ''}"
        i += 1
    return candidate


def move_to_trash(scope: str, folder_name: Optional[str], filename: str,
                  target: Path) -> bool:
    if not target.is_file() or target.is_symlink():
        return False
    TRASH_STORAGE.mkdir(parents=True, exist_ok=True)
    conn = db()
    cursor = conn.execute(
        "INSERT INTO recycle_bin "
        "(user_id, username, storage_scope, folder_name, filename, deleted_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (
            session["uid"], session["username"], scope, folder_name, filename,
            datetime.now(timezone.utc).isoformat(timespec="seconds"),
        ),
    )
    trash_path = TRASH_STORAGE / str(cursor.lastrowid)
    try:
        conn.execute("UPDATE file_integrity SET path=? WHERE path=?",
                     (storage_key(trash_path), storage_key(target)))
        target.replace(trash_path)
        conn.commit()
    except (OSError, sqlite3.Error):
        conn.rollback()
        if trash_path.exists() and not target.exists():
            trash_path.replace(target)
        raise
    return True


def accessible_trash_entry(trash_id: int) -> sqlite3.Row:
    if session.get("role") == "admin":
        entry = db().execute(
            "SELECT * FROM recycle_bin WHERE id = ? "
            "AND (storage_scope = 'shared' OR "
            "(storage_scope = 'personal' AND user_id = ?))",
            (trash_id, session["uid"]),
        ).fetchone()
    else:
        entry = db().execute(
            "SELECT * FROM recycle_bin WHERE id = ? "
            "AND storage_scope = 'personal' AND user_id = ?",
            (trash_id, session["uid"]),
        ).fetchone()
    if not entry:
        abort(404)
    return entry


KIND_LABELS = {
    "image": "IMG", "pdf": "PDF", "doc": "DOC", "sheet": "XLS",
    "slide": "PPT", "archive": "ZIP", "video": "VID", "audio": "AUD",
    "file": "FILE",
}


def kind_of(name: str) -> str:
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    groups = {
        "image": {"png", "jpg", "jpeg", "gif", "webp", "svg"},
        "pdf": {"pdf"},
        "doc": {"doc", "docx", "txt", "md", "odt", "rtf"},
        "sheet": {"xls", "xlsx", "csv", "ods"},
        "slide": {"ppt", "pptx", "odp"},
        "archive": {"zip", "rar", "7z", "tar", "gz"},
        "video": {"mp4", "mov", "mkv", "avi", "webm"},
        "audio": {"mp3", "wav", "flac", "m4a"},
    }
    for kind, exts in groups.items():
        if ext in exts:
            return kind
    return "file"


def login_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        if "uid" not in session:
            return redirect(url_for("login"))
        row = db().execute(
            "SELECT role, workspace_folder FROM users WHERE id = ?",
            (session["uid"],),
        ).fetchone()
        if not row:
            session.clear()
            return redirect(url_for("login"))
        session["role"] = row["role"]
        session["workspace_folder"] = row["workspace_folder"]
        return view(*a, **kw)

    return wrapper


def personal_drive_required(view):
    @wraps(view)
    @login_required
    def wrapper(*a, **kw):
        if session.get("role") == "workspace":
            abort(403)
        return view(*a, **kw)

    return wrapper


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapper(*a, **kw):
        if session.get("role") != "admin":
            abort(403)
        return view(*a, **kw)

    return wrapper


def csrf_token() -> str:
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


def check_csrf():
    sent = request.headers.get("X-CSRF") or request.form.get("csrf", "")
    if not sent or not secrets.compare_digest(sent, session.get("csrf", "")):
        abort(400, "Bad CSRF token")


app.jinja_env.globals["csrf_token"] = csrf_token


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    return resp


# ---------- routes ----------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        check_csrf()
        username = request.form.get("username", "").strip()
        now = int(time.time())
        conn = db()
        with conn:
            conn.execute("DELETE FROM login_attempts WHERE expires <= ?", (now,))
            for bucket, limit in [("ip:" + (request.remote_addr or ""), 30),
                                  ("account:" + hashlib.sha256(username.encode()).hexdigest(), 10)]:
                count = conn.execute("SELECT attempts FROM login_attempts WHERE bucket=?", (bucket,)).fetchone()
                if count and count[0] >= limit:
                    abort(429, "Too many sign-in attempts. Try again later.")
                conn.execute("INSERT INTO login_attempts VALUES (?, ?, 1) ON CONFLICT(bucket) "
                             "DO UPDATE SET attempts=attempts+1", (bucket, now + 300))
        row = db().execute(
            "SELECT * FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        if row and check_password_hash(row["password_hash"], request.form.get("password", "")):
            session.clear()
            session["uid"] = row["id"]
            session["username"] = row["username"]
            session["role"] = row["role"]
            session["workspace_folder"] = row["workspace_folder"]
            return redirect(url_for("index"))
        flash("Wrong username or password.")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    check_csrf()
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def index():
    if session.get("role") == "workspace":
        return redirect(
            url_for("shared_drive", folder_path=assigned_workspace_folder())
        )
    files = []
    details = upload_details("personal", user_id=session["uid"])
    for p in sorted(user_dir().iterdir(), key=lambda x: x.stat().st_mtime, reverse=True):
        if p.is_file():
            st = p.stat()
            upload = details.get(p.name)
            files.append({
                "name": p.name,
                "size": human_size(st.st_size),
                "modified": datetime.fromtimestamp(st.st_mtime).strftime("%d %b %Y, %H:%M"),
                "uploaded_by": upload["username"] if upload else "-",
                "kind": kind_of(p.name),
                "label": KIND_LABELS[kind_of(p.name)],
            })
    used = sum(f.stat().st_size for f in user_dir().iterdir() if f.is_file())
    return render_template(
        "index.html", files=files, used=human_size(used), username=session["username"],
        is_admin=session.get("role") == "admin",
        shared_folders=shared_folder_names() if session.get("role") == "admin" else [],
    )


@app.route("/admin", methods=["GET"])
@admin_required
def admin():
    users = db().execute(
        "SELECT id, username, role, workspace_folder FROM users ORDER BY username"
    ).fetchall()
    folders = shared_folder_names()
    activity_rows = db().execute(
        "SELECT username, storage_scope, folder_name, filename, uploaded_at "
        "FROM upload_log ORDER BY id DESC LIMIT 100"
    ).fetchall()
    activity = [
        {
            "username": row["username"],
            "location": (
                row["folder_name"]
                if row["storage_scope"] == "shared"
                else "My Drive"
            ),
            "filename": row["filename"],
            "uploaded_at": display_upload_time(row["uploaded_at"]),
        }
        for row in activity_rows
    ]
    return render_template(
        "admin.html", users=users, folders=folders, activity=activity
    )


@app.route("/admin/users", methods=["POST"])
@admin_required
def create_user():
    check_csrf()
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    workspace_folder = request.form.get("workspace_folder", "")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", username):
        flash("Username must be 1–32 letters, numbers, dots, underscores or hyphens.")
        return redirect(url_for("admin"))
    if len(password) < 10:
        flash("Use a password with at least 10 characters.")
        return redirect(url_for("admin"))
    if workspace_folder not in shared_folder_names():
        flash("Choose an existing shared workspace folder.")
        return redirect(url_for("admin"))
    try:
        db().execute(
            "INSERT INTO users (username, password_hash, role, workspace_folder) "
            "VALUES (?, ?, 'workspace', ?)",
            (username, generate_password_hash(password), workspace_folder),
        )
        db().commit()
    except sqlite3.IntegrityError:
        flash("That username already exists.")
        return redirect(url_for("admin"))
    flash(f"User {username} created.")
    return redirect(url_for("admin"))


@app.route("/admin/users/<int:user_id>/workspace", methods=["POST"])
@admin_required
def assign_workspace(user_id):
    check_csrf()
    folder_name = request.form.get("workspace_folder", "")
    if folder_name not in shared_folder_names():
        flash("Choose an existing shared workspace folder.")
        return redirect(url_for("admin"))
    user = db().execute(
        "SELECT role FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    if not user:
        abort(404)
    if user["role"] == "admin":
        flash("Admin accounts cannot be restricted to a workspace folder.")
        return redirect(url_for("admin"))
    db().execute(
        "UPDATE users SET role = 'workspace', workspace_folder = ? WHERE id = ?",
        (folder_name, user_id),
    )
    db().commit()
    flash(f"Workspace access updated to {folder_name}.")
    return redirect(url_for("admin"))


@app.route("/admin/folders", methods=["POST"])
@admin_required
def create_shared_folder():
    check_csrf()
    name = request.form.get("name", "").strip()
    parent_folder = request.form.get("parent_folder", "").strip()
    if not name or len(name) > 50 or secure_filename(name) != name:
        flash("Folder names must be 1–50 characters and use letters, numbers, dots, underscores or hyphens.")
        return redirect(url_for("admin"))
    parent = shared_folder(parent_folder) if parent_folder else SHARED_STORAGE
    target = parent / name
    try:
        target.mkdir()
    except FileExistsError:
        flash("That shared folder already exists.")
        return redirect(url_for("admin"))
    flash(f"Shared folder {name} created.")
    folder_path = f"{parent_folder}/{name}" if parent_folder else name
    return redirect(url_for("shared_drive", folder_path=folder_path))


@app.route("/shared/<path:folder_path>")
@login_required
def shared_drive(folder_path):
    if session.get("role") not in {"admin", "workspace"}:
        abort(403)
    workspace_root = None
    if session.get("role") == "workspace":
        workspace_root = assigned_workspace_folder()
        if not workspace_can_access(folder_path):
            abort(403)
    folder = shared_folder(folder_path)
    subfolders = subfolder_names(folder_path)
    details = upload_details("shared", folder_name=folder_path)
    files = []
    paths = (p for p in folder.iterdir() if not p.is_symlink() and p.is_file())
    for p in sorted(paths, key=lambda x: x.stat().st_mtime, reverse=True):
        st = p.stat()
        kind = kind_of(p.name)
        upload = details.get(p.name)
        files.append({
            "name": p.name,
            "size": human_size(st.st_size),
            "modified": datetime.fromtimestamp(st.st_mtime).strftime("%d %b %Y, %H:%M"),
            "uploaded_by": upload["username"] if upload else "-",
            "kind": kind,
            "label": KIND_LABELS[kind],
        })
    return render_template(
        "shared.html", files=files, folder_path=folder_path,
        subfolders=subfolders,
        breadcrumbs=folder_breadcrumbs(folder_path, workspace_root),
        username=session["username"], is_admin=session.get("role") == "admin",
        can_upload=session.get("role") in {"admin", "workspace"},
    )


@app.route("/trash")
@login_required
def recycle_bin():
    if session.get("role") == "admin":
        entries = db().execute(
            "SELECT * FROM recycle_bin WHERE storage_scope = 'shared' "
            "OR (storage_scope = 'personal' AND user_id = ?) "
            "ORDER BY id DESC",
            (session["uid"],),
        ).fetchall()
    else:
        entries = db().execute(
            "SELECT * FROM recycle_bin "
            "WHERE storage_scope = 'personal' AND user_id = ? ORDER BY id DESC",
            (session["uid"],),
        ).fetchall()
    files = []
    for entry in entries:
        trashed_file = TRASH_STORAGE / str(entry["id"])
        if entry["storage_scope"] == "shared":
            location = entry["folder_name"] or "Shared folders"
        else:
            location = "My Drive"
        files.append({
            "id": entry["id"],
            "name": entry["filename"],
            "kind": kind_of(entry["filename"]),
            "label": KIND_LABELS[kind_of(entry["filename"])],
            "location": location,
            "deleted_by": entry["username"],
            "deleted_at": display_upload_time(entry["deleted_at"]),
            "size": human_size(trashed_file.stat().st_size)
            if trashed_file.is_file() and not trashed_file.is_symlink()
            else "-",
        })
    return render_template(
        "trash.html", files=files, username=session["username"],
        is_admin=session.get("role") == "admin",
    )


@app.route("/trash/<int:trash_id>/restore", methods=["POST"])
@login_required
def restore_from_trash(trash_id):
    check_csrf()
    db().execute("BEGIN IMMEDIATE")
    entry = accessible_trash_entry(trash_id)
    trashed_file = TRASH_STORAGE / str(entry["id"])
    if not trashed_file.is_file() or trashed_file.is_symlink():
        abort(410, "The trashed file is no longer available.")
    if entry["storage_scope"] == "personal":
        destination_folder = user_dir()
    else:
        destination_folder = shared_folder(entry["folder_name"])
    filename = unique_name(destination_folder, entry["filename"])
    destination = destination_folder / filename
    trashed_file.replace(destination)
    try:
        db().execute("UPDATE file_integrity SET path=? WHERE path=?",
                     (storage_key(destination), storage_key(trashed_file)))
        db().execute("DELETE FROM recycle_bin WHERE id = ?", (entry["id"],))
        db().commit()
    except sqlite3.Error:
        db().rollback()
        destination.replace(trashed_file)
        raise
    flash(f"{filename} restored.")
    return redirect(url_for("recycle_bin"))


@app.route("/trash/<int:trash_id>/delete", methods=["POST"])
@login_required
def permanently_delete_from_trash(trash_id):
    check_csrf()
    db().execute("BEGIN IMMEDIATE")
    entry = accessible_trash_entry(trash_id)
    trashed_file = TRASH_STORAGE / str(entry["id"])
    if trashed_file.is_symlink():
        abort(404)
    db().execute("DELETE FROM file_integrity WHERE path=?", (storage_key(trashed_file),))
    if trashed_file.exists():
        trashed_file.unlink()
    db().execute("DELETE FROM recycle_bin WHERE id = ?", (entry["id"],))
    db().commit()
    flash(f"{entry['filename']} permanently deleted.")
    return redirect(url_for("recycle_bin"))


@app.route("/shared/<path:folder_path>/upload", methods=["POST"])
@login_required
def upload_shared(folder_path):
    if session.get("role") == "workspace":
        if not workspace_can_access(folder_path):
            abort(403)
    elif session.get("role") != "admin":
        abort(403)
    check_csrf()
    return save_uploads(shared_folder(folder_path), "shared", folder_path)


@app.route("/shared/<path:folder_path>/download/<path:name>")
@login_required
def download_shared(folder_path, name):
    if session.get("role") not in {"admin", "workspace"}:
        abort(403)
    if session.get("role") == "workspace" and not workspace_can_access(folder_path):
        abort(403)
    return verified_download(shared_folder(folder_path), name)


@app.route("/shared/<path:folder_path>/delete/<path:name>", methods=["POST"])
@admin_required
def delete_shared(folder_path, name):
    check_csrf()
    if not valid_stored_name(name):
        abort(404)
    target = shared_folder(folder_path) / name
    move_to_trash("shared", folder_path, name, target)
    return redirect(url_for("shared_drive", folder_path=folder_path))


@app.route("/upload", methods=["POST"])
@personal_drive_required
def upload():
    check_csrf()
    return save_uploads(user_dir(), "personal")


@app.route("/download/<path:name>")
@personal_drive_required
def download(name):
    return verified_download(user_dir(), name)


@app.route("/delete/<path:name>", methods=["POST"])
@personal_drive_required
def delete(name):
    check_csrf()
    if not valid_stored_name(name):
        abort(404)
    target = user_dir() / name
    move_to_trash("personal", None, name, target)
    return redirect(url_for("index"))


# ---------- entry point ----------
if __name__ == "__main__":
    if sys.argv[1:] == ["init-file-key"]:
        try:
            create_file_key()
        except FileExistsError:
            sys.exit("A file already exists at the configured key path.")
        print(f"Created storage encryption key at {FILE_KEY_PATH}. Back it up securely.")
        sys.exit(0)
    init_db()
    if sys.argv[1:] == ["baseline-integrity"]:
        print(f"Recorded initial checksums for {baseline_existing_files()} files.")
        sys.exit(0)
    if len(sys.argv) >= 2 and sys.argv[1] == "where":
        print(f"app:     {BASE}")
        print(f"storage: {STORAGE}")
        print(f"db:      {DB_PATH}")
        with sqlite3.connect(DB_PATH) as conn:
            for uid, username in conn.execute("SELECT id, username FROM users ORDER BY id"):
                d = STORAGE / str(uid)
                count = len([p for p in d.iterdir() if p.is_file()]) if d.is_dir() else 0
                print(f"  user {uid:<3} {username:<20} {count} file(s) in {d}")
        sys.exit(0)

    if len(sys.argv) >= 3 and sys.argv[1] == "adduser":
        pw = getpass.getpass("Password: ")
        if len(pw) < 10:
            sys.exit("Use at least 10 characters.")
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (sys.argv[2], generate_password_hash(pw)),
            )
        print("User created.")
    elif len(sys.argv) >= 3 and sys.argv[1] == "addadmin":
        username = sys.argv[2]
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", username):
            sys.exit("Username must be 1–32 letters, numbers, dots, underscores or hyphens.")
        with sqlite3.connect(DB_PATH) as conn:
            existing = conn.execute(
                "SELECT id FROM users WHERE username = ?", (username,)
            ).fetchone()
            if existing:
                conn.execute("UPDATE users SET role = 'admin' WHERE username = ?", (username,))
                print(f"{username} is now an admin.")
            else:
                pw = getpass.getpass("Password: ")
                if len(pw) < 10:
                    sys.exit("Use at least 10 characters.")
                conn.execute(
                    "INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'admin')",
                    (username, generate_password_hash(pw)),
                )
                print("Admin user created.")
    else:
        from waitress import serve
        host = os.environ.get("HOST", "127.0.0.1")
        port = int(os.environ.get("PORT", "8000"))
        print(f"Krav-Bondanh -> storage: {STORAGE}")
        print(f"                 database: {DB_PATH}")
        print(f"                 listening on http://{host}:{port}")
        serve(app, host=host, port=port, max_request_body_size=2 * 1024 ** 3)
