"""Krav-Bondanh - a small Google Drive-style file server.

Run:
    pip install -r requirements.txt
    npm ci                              # install the browser encryption library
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
import errno
import getpass
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import stat
import sys
import tempfile
import time
from threading import BoundedSemaphore
from contextlib import closing
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path
from typing import Dict, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from nacl.exceptions import CryptoError
from nacl.public import Box, PrivateKey, PublicKey
from flask import (Flask, abort, flash, g, jsonify, redirect,
                   render_template, request, send_file, send_from_directory,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.wsgi import ClosingIterator
from werkzeug.utils import secure_filename

BASE = Path(__file__).resolve().parent
STORAGE = Path(os.environ.get("STORAGE_DIR", BASE / "storage"))
SHARED_STORAGE = STORAGE / "shared"
TRASH_STORAGE = STORAGE / ".trash"
DB_PATH = Path(os.environ.get("DB_PATH", BASE / "users.db"))
FILE_KEY_PATH = Path(os.environ.get("FILE_KEY_PATH", BASE / "file-encryption.key"))
KEY_PATH = Path(os.environ.get("SESSION_KEY_PATH", BASE / "secret.key"))
_initialized_db_path = None

DRIVE_QUOTA = int(os.environ.get("DRIVE_QUOTA_BYTES", 10 * 1024 ** 3))
MAX_UPLOAD_BYTES = int(os.environ.get("MAX_UPLOAD_BYTES", 2 * 1024 ** 3))
if DRIVE_QUOTA <= 0 or MAX_UPLOAD_BYTES <= 0:
    raise ValueError("Upload and storage limits must be positive.")
download_slots = BoundedSemaphore(2)
UPLOAD_CHUNK_SIZE = 1024 * 1024
UPLOAD_SECRET = secrets.token_bytes(32)
os.umask(0o077)


def validate_private_paths():
    """Keep all private data out of Flask's public static tree and user uploads."""
    public = (BASE / "static").resolve()
    storage = STORAGE.resolve()
    private_files = [path.resolve() for path in (KEY_PATH, FILE_KEY_PATH, DB_PATH)]
    if any(path.is_relative_to(public) for path in [storage, *private_files]):
        raise ValueError("Keep storage, keys and the database outside the public static directory.")
    if any(path.is_relative_to(storage) for path in private_files):
        raise ValueError("Keep keys and the database outside upload storage.")
    if len(set(private_files)) != len(private_files):
        raise ValueError("Use separate paths for the session key, file key and database.")


validate_private_paths()
STORAGE.mkdir(parents=True, exist_ok=True)
if any(directory.is_symlink() for directory in (STORAGE, SHARED_STORAGE)):
    raise RuntimeError("Configure a real directory for application storage.")
SHARED_STORAGE.mkdir(exist_ok=True)


def session_key():
    configured = os.environ.get("SESSION_SECRET_KEY")
    if configured is not None:
        if len(configured) < 32:
            raise ValueError("SESSION_SECRET_KEY must contain at least 32 characters.")
        return configured
    if not KEY_PATH.exists():
        # Publish only after all bytes are written, so concurrent starts read a complete key.
        with tempfile.NamedTemporaryFile(dir=KEY_PATH.parent) as staged:
            staged.write(secrets.token_hex(32).encode())
            staged.flush()
            try:
                os.link(staged.name, KEY_PATH)
            except FileExistsError:
                pass
    fd = os.open(KEY_PATH, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        metadata = os.fstat(source.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077:
            raise RuntimeError("The session key must be a private regular file (mode 0600).")
        key = source.read(1025).strip()
    if not 32 <= len(key) <= 1024:
        raise RuntimeError("The session key has an invalid length.")
    return key


app = Flask(__name__)
app.secret_key = session_key()
app.config.update(
    MAX_CONTENT_LENGTH=MAX_UPLOAD_BYTES,
    MAX_FORM_PARTS=200,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE") == "1",
    SESSION_COOKIE_SAMESITE="Lax",
)
DUMMY_PASSWORD_HASH = generate_password_hash(secrets.token_urlsafe(32))


# ---------- database ----------
def db():
    """Open one SQLite connection per Flask application context and reuse it for the
    request.
    """
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    """Close the context's SQLite connection when Flask finishes handling the request."""
    conn = g.pop("db", None)
    if conn:
        conn.close()


def init_db():
    """Create the account, upload, integrity, login-limit and recycle-bin tables. Upgrade
    older schemas while preserving existing records and account roles.
    """
    global _initialized_db_path
    with closing(sqlite3.connect(DB_PATH)) as conn:
        with conn:
            conn.execute("BEGIN IMMEDIATE")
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
                "CREATE INDEX IF NOT EXISTS upload_log_personal "
                "ON upload_log (storage_scope, user_id, folder_name, filename, id)"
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


@app.get("/static/js/vendor/nacl-fast.js")
def tweetnacl_script():
    """Serve only the browser library used by the upload worker."""
    return send_from_directory(BASE / "node_modules" / "tweetnacl", "nacl-fast.js")


@app.before_request
def ensure_database():
    """Before a request, initialize the database if this process has not prepared the
    configured database path.
    """
    if request.method == "POST" and request.endpoint not in {"upload", "upload_shared"}:
        request.max_content_length = min(app.config["MAX_CONTENT_LENGTH"], 32 * 1024)
    if _initialized_db_path != DB_PATH.resolve():
        init_db()


# ---------- helpers ----------
def user_dir() -> Path:
    """Return the signed-in user's private storage directory, creating it under their
    numeric user ID when needed.
    """
    d = STORAGE / str(session["uid"])
    d.mkdir(exist_ok=True)
    if d.is_symlink():
        abort(404)
    return d


def shared_folder(folder_path: str) -> Path:
    """Resolve a shared-folder path one component at a time. Reject unsafe names, symbolic
    links and missing directories with HTTP 404.
    """
    parts = folder_path.split("/")
    if not folder_path or any(
        not part or part in {".", ".."} or secure_filename(part) != part
        for part in parts
    ):
        abort(404)
    folder = SHARED_STORAGE
    if folder.is_symlink():
        abort(404)
    for part in parts:
        folder = folder / part
        if folder.is_symlink():
            abort(404)
    if not folder.is_dir():
        abort(404)
    return folder


def shared_folder_names() -> list[str]:
    """List the names of top-level workspaces for the admin dashboard and folder picker."""
    return sorted(
        p.name for p in SHARED_STORAGE.iterdir()
        if p.is_dir() and not p.is_symlink()
    )


def subfolder_names(folder_path: str) -> list[str]:
    """Return the immediate child directories of a validated workspace folder for display
    in the browser.
    """
    folder = shared_folder(folder_path)
    return sorted(
        p.name for p in folder.iterdir()
        if p.is_dir() and not p.is_symlink()
    )


def workspace_can_access(folder_path: str) -> bool:
    """Check whether the requested path is the assigned workspace or one of its
    descendants.
    """
    root = assigned_workspace_folder()
    return folder_path == root or folder_path.startswith(root + "/")


def folder_breadcrumbs(folder_path: str, workspace_root: Optional[str] = None):
    """Build the clickable folder trail. For workspace accounts, start the trail at their
    assigned root.
    """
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
    """Read the current user's workspace assignment from SQLite and verify the directory
    exists before returning its name.
    """
    row = db().execute(
        "SELECT role, workspace_folder FROM users WHERE id = ?",
        (session["uid"],),
    ).fetchone()
    if not row or row["role"] != "workspace" or not row["workspace_folder"]:
        abort(403)
    shared_folder(row["workspace_folder"])
    return row["workspace_folder"]


def storage_key(path: Path) -> str:
    """Convert a filesystem path into the relative path used to identify a file in SQLite."""
    return path.relative_to(STORAGE).as_posix()


def hash_stream(source, destination=None):
    """Compute SHA-256 over a stream in 1 MiB chunks. If a destination is supplied, also
    copy the bytes into it.
    """
    digest = hashlib.sha256()
    while chunk := source.read(1024 * 1024):
        digest.update(chunk)
        if destination is not None:
            destination.write(chunk)
    return digest.hexdigest()


def create_file_key():
    """Generate a 32-byte AES key in a new owner-only file. Exclusive creation prevents
    replacing a key needed by existing uploads.
    """
    validate_private_paths()
    fd = os.open(FILE_KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as output:
        output.write(secrets.token_bytes(32))
        output.flush()
        os.fsync(output.fileno())


def file_key(*, register=False):
    """Load the AES key and compare its fingerprint with SQLite. The first upload may
    register the fingerprint; missing or mismatched keys block access.
    """
    try:
        validate_private_paths()
        fd = os.open(FILE_KEY_PATH, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            metadata = os.fstat(source.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077:
                abort(503, "File encryption key must be a private regular file.")
            key = source.read(33)
    except (OSError, ValueError):
        abort(503, "File encryption key unavailable.")
    if len(key) != 32:
        abort(503, "Invalid file encryption key.")
    # SQLite stores this fingerprint so the app can recognize the original key after a restart.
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


def upload_private_key(folder_name=None):
    """Scope the transfer key to this server run, signed-in session and destination."""
    context = f"{session['uid']}\0{csrf_token()}\0{folder_name or ''}".encode()
    return PrivateKey(hmac.digest(UPLOAD_SECRET, context, "sha256"))


def decrypt_upload(upload, private_key):
    """Authenticate each NaCl box before passing plaintext to the storage encryptor."""
    source = upload.stream
    sender = source.read(PublicKey.SIZE)
    if len(sender) != PublicKey.SIZE:
        raise CryptoError("Missing upload key")
    box = Box(private_key, PublicKey(sender))
    prefix = hashlib.sha256(upload.filename.encode()).digest()[:16]
    index = 0
    # A short final record is required even for empty files and exact multiples.
    # Dropping a whole record or reordering records must fail authentication.
    while True:
        record = source.read(UPLOAD_CHUNK_SIZE + 16)
        if len(record) < 16:
            raise CryptoError("Incomplete upload")
        chunk = box.decrypt(record, prefix + index.to_bytes(8, "big"))
        yield chunk
        if len(chunk) < UPLOAD_CHUNK_SIZE:
            return
        index += 1


def encrypt_upload(chunks, destination, key, max_bytes):
    """Hash the incoming plaintext and write AES-256-GCM ciphertext to staging. Return the
    plaintext SHA-256 and the fresh nonce plus authentication tag.
    """
    # Give each upload a fresh nonce, even when two files contain identical bytes.
    nonce = secrets.token_bytes(12)
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    digest = hashlib.sha256()
    for chunk in chunks:
        max_bytes -= len(chunk)
        if max_bytes < 0:
            abort(413, "Drive storage quota exceeded.")
        digest.update(chunk)
        # The digest above uses the original bytes; only encrypted bytes go into staging.
        destination.write(encryptor.update(chunk))
    destination.write(encryptor.finalize())
    return digest.hexdigest(), nonce + encryptor.tag


def decrypt_snapshot(source, destination, params, key):
    """Decrypt stored bytes into a private temporary snapshot and hash the plaintext.
    Finalizing GCM verifies the tag; a mismatch aborts before any snapshot bytes reach
    the browser.
    """
    if not isinstance(params, bytes) or len(params) != 28:
        abort(409, "Invalid file encryption metadata.")
    decryptor = Cipher(algorithms.AES(key), modes.GCM(params[:12], params[12:])).decryptor()
    digest = hashlib.sha256()
    while chunk := source.read(1024 * 1024):
        plaintext = decryptor.update(chunk)
        digest.update(plaintext)
        destination.write(plaintext)
    try:
        # This checks the stored tag. An older encrypted backup can fail here even if its filename matches.
        decryptor.finalize()
    except InvalidTag:
        abort(409, "File authentication failed. Download blocked.")
    return digest.hexdigest()


def baseline_existing_files():
    """Record missing checksums for trusted legacy files, including recycled files. The
    initial digest describes the bytes present when the administrator runs this
    command.
    """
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
    """Count live and recycled bytes for a personal drive or a whole shared workspace.
    Moving a file to the recycle bin therefore keeps it in the quota.
    """
    if TRASH_STORAGE.is_symlink():
        abort(503, "Recycle bin storage is unavailable.")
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
    used = 0
    for path in paths:
        try:
            metadata = path.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISREG(metadata.st_mode):
            used += metadata.st_size
    for row in rows:
        trashed = TRASH_STORAGE / str(row["id"])
        if trashed.is_file() and not trashed.is_symlink():
            used += trashed.stat().st_size
    return used


def save_uploads(folder, scope, folder_name=None):
    """Compare each browser checksum with the server's hash while staging encrypted files.
    After the entire batch passes verification, check the quota and publish the files
    and database records together.
    """
    uploads = request.files.getlist("files")
    checksums = request.form.getlist("sha256")
    if (not uploads or len(uploads) != len(checksums)
            or any(not re.fullmatch(r"[a-fA-F0-9]{64}", value) for value in checksums)):
        return jsonify(error="Each file requires a SHA-256 checksum."), 422

    key = file_key(register=True)
    transfer_key = upload_private_key(folder_name)
    saved = []
    staging = STORAGE / ".incoming"
    staging.mkdir(mode=0o700, exist_ok=True)
    if staging.is_symlink():
        abort(503, "Upload storage is unavailable.")
    remaining = DRIVE_QUOTA - drive_usage(scope, folder_name)
    if remaining < 0:
        abort(413, "Drive storage quota exceeded.")
    with tempfile.TemporaryDirectory(dir=staging) as batch:
        verified = []
        for index, (upload, expected) in enumerate(zip(uploads, checksums)):
            name = secure_filename(upload.filename or "")
            if not name or len(name) > 200:
                return jsonify(error="Invalid filename."), 422
            # Use the batch index so files with identical names get separate temporary copies.
            staged = Path(batch) / str(index)
            try:
                with staged.open("wb") as output:
                    chunks = decrypt_upload(upload, transfer_key)
                    digest, params = encrypt_upload(chunks, output, key, remaining)
                    remaining -= output.tell()
            except CryptoError:
                return jsonify(error="Encrypted upload failed verification. Reload and retry."), 422
            # Compare against the digest Chrome sent. Reject the entire selection before publishing any file.
            if not secrets.compare_digest(digest, expected.lower()):
                return jsonify(error="Upload checksum mismatch.", filename=name), 422
            verified.append((name, staged, digest, params))

        conn = db()
        published = []
        try:
            # Reserve the database write lock before counting usage so concurrent uploads cannot claim the same free quota.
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
                # Publish the staged ciphertext without copying it again. A hard link cannot overwrite an existing file.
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
    """Validate a filename while allowing the numbered suffixes generated for duplicate
    uploads and restores.
    """
    base = re.sub(r"(?: \(\d+\))+(?=\.[^.]+$|$)", "", name)
    return bool(base) and secure_filename(base) == base


def open_stored_file(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        if error.errno in {errno.ENOENT, errno.ENOTDIR, errno.ELOOP}:
            abort(404)
        raise
    source = os.fdopen(fd, "rb")
    if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
        source.close()
        abort(404)
    return source


def verified_download(folder, name):
    """Prepare a verified snapshot for an authorized download. Authenticate encrypted
    files and check the plaintext digest before sending bytes. A mismatch returns HTTP
    409.
    """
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
    # Each active download needs a full temporary snapshot, so limit how many run at once.
    if not download_slots.acquire(blocking=False):
        abort(503, "Downloads busy. Please retry.")
    snapshot = None
    released = False

    def release_slot():
        nonlocal released
        if not released:
            released = True
            if snapshot is not None:
                snapshot.close()
            download_slots.release()

    try:
        snapshot = tempfile.TemporaryFile()
        with open_stored_file(path) as source:
            # Older files have a checksum but no GCM metadata; verify their plaintext directly.
            if row["gcm_params"] is None:
                digest = hash_stream(source, snapshot)
            else:
                digest = decrypt_snapshot(source, snapshot, row["gcm_params"], file_key())
        # Check the recovered bytes against the upload record before creating the HTTP response.
        recorded = row["sha256"]
        if not isinstance(recorded, str) or not recorded.isascii() or not secrets.compare_digest(recorded, digest):
            abort(409, "File integrity check failed. Download blocked.")
        size = snapshot.tell()
        snapshot.seek(0)
        response = send_file(snapshot, download_name=name, as_attachment=True,
                             conditional=False, etag=digest)
        response.content_length = size
        # Apply the requested byte range only after the whole file has passed verification.
        response.make_conditional(request, accept_ranges=True, complete_length=size)
        response.response = ClosingIterator(response.response, release_slot)
        return response
    except BaseException:
        release_slot()
        raise


def upload_details(scope: str, folder_name: Optional[str] = None,
                   user_id: Optional[int] = None) -> Dict[str, sqlite3.Row]:
    """Look up the latest uploader and timestamp for each filename in the requested
    location.
    """
    if user_id is None:
        rows = db().execute(
            "SELECT filename, username, uploaded_at FROM upload_log WHERE id IN ("
            "SELECT MAX(id) FROM upload_log WHERE storage_scope=? AND folder_name IS ? "
            "GROUP BY filename)", (scope, folder_name),
        )
    else:
        rows = db().execute(
            "SELECT filename, username, uploaded_at FROM upload_log WHERE id IN ("
            "SELECT MAX(id) FROM upload_log WHERE storage_scope=? AND user_id=? AND folder_name IS ? "
            "GROUP BY filename)", (scope, user_id, folder_name),
        )
    return {row["filename"]: row for row in rows}


def listed_files(folder, details):
    """Build file rows from one stat per entry and skip files removed during listing."""
    entries = []
    for path in folder.iterdir():
        try:
            metadata = path.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISREG(metadata.st_mode):
            entries.append((path.name, metadata))
    entries.sort(key=lambda entry: entry[1].st_mtime, reverse=True)
    rows = []
    for name, metadata in entries:
        upload = details.get(name)
        kind = kind_of(name)
        rows.append({
            "name": name,
            "size": human_size(metadata.st_size),
            "modified": datetime.fromtimestamp(metadata.st_mtime).strftime("%d %b %Y, %H:%M"),
            "uploaded_by": upload["username"] if upload else "-",
            "kind": kind,
            "label": KIND_LABELS[kind],
        })
    return rows, sum(metadata.st_size for _, metadata in entries)


def display_upload_time(uploaded_at: str | None) -> str:
    """Format a stored timestamp for display using the server's local timezone."""
    if not uploaded_at:
        return "-"
    return datetime.fromisoformat(uploaded_at).astimezone().strftime(
        "%d %b %Y, %H:%M"
    )


def human_size(n: int) -> str:
    """Convert a byte count into a readable size for the drive interface."""
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def unique_name(folder: Path, name: str) -> str:
    """Choose an unused filename by adding a numbered suffix before the extension when
    needed.
    """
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
    """Move the stored bytes into the recycle bin and move the integrity record to the new
    path. Record the original location for restoration.
    """
    TRASH_STORAGE.mkdir(exist_ok=True)
    if TRASH_STORAGE.is_symlink():
        abort(503, "Recycle bin storage is unavailable.")
    conn = db()
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        if target.is_symlink() or not target.is_file():
            return False
        cursor = conn.execute(
            "INSERT INTO recycle_bin "
            "(user_id, username, storage_scope, folder_name, filename, deleted_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (session["uid"], session["username"], scope, folder_name, filename,
             datetime.now(timezone.utc).isoformat(timespec="seconds")),
        )
        trash_path = TRASH_STORAGE / str(cursor.lastrowid)
        conn.execute("UPDATE file_integrity SET path=? WHERE path=?",
                     (storage_key(trash_path), storage_key(target)))
        target.replace(trash_path)
        try:
            conn.commit()
        except sqlite3.Error:
            trash_path.replace(target)
            raise
    return True


def accessible_trash_entry(trash_id: int) -> sqlite3.Row:
    """Find a recycle-bin item the current user may manage. Admins can also manage items
    removed from shared folders.
    """
    if TRASH_STORAGE.is_symlink():
        abort(503, "Recycle bin storage is unavailable.")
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
    """Choose a display category from the filename extension for the file list."""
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
    """Wrap a route so it requires a signed-in account. Refresh its role and workspace
    from SQLite on each request.
    """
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
    """Wrap a personal-drive route so signed-in workspace-only users receive HTTP 403."""
    @wraps(view)
    @login_required
    def wrapper(*a, **kw):
        if session.get("role") == "workspace":
            abort(403)
        return view(*a, **kw)

    return wrapper


def admin_required(view):
    """Wrap an administrative route so only accounts with the current admin role can
    enter.
    """
    @wraps(view)
    @login_required
    def wrapper(*a, **kw):
        if session.get("role") != "admin":
            abort(403)
        return view(*a, **kw)

    return wrapper


def csrf_token() -> str:
    """Create or reuse the session token that forms and upload requests send back to
    Flask.
    """
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


def check_csrf():
    """Compare the token in the form or X-CSRF header with the signed session. Reject a
    missing or incorrect token with HTTP 400.
    """
    sent = request.headers.get("X-CSRF") or request.form.get("csrf", "")
    if not sent or not sent.isascii() or not secrets.compare_digest(sent, session.get("csrf", "")):
        abort(400, "Bad CSRF token")


app.jinja_env.globals["csrf_token"] = csrf_token


@app.after_request
def security_headers(resp):
    """Add browser instructions to prevent framing and MIME sniffing, suppress referrers
    and disable caching.
    """
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; object-src 'none'; base-uri 'none'; "
        "frame-ancestors 'none'; form-action 'self'"
    )
    if request.endpoint != "static":
        resp.headers["Cache-Control"] = "no-store"
    return resp


@app.errorhandler(413)
def request_too_large(error):
    if request.endpoint in {"upload", "upload_shared"}:
        return jsonify(error=error.description), 413
    return error


# ---------- routes ----------
@app.route("/login", methods=["GET", "POST"])
def login():
    """Show the login page on GET. On POST, check CSRF and submission limits, verify the
    password hash and start a fresh session on success.
    """
    if request.method == "POST":
        check_csrf()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        now = int(time.time())
        conn = db()
        retry_after = 0
        with conn:
            conn.execute("DELETE FROM login_attempts WHERE expires <= ?", (now,))
            for bucket, limit in [("ip:" + (request.remote_addr or ""), 30),
                                  ("account:" + hashlib.sha256(username.encode()).hexdigest(), 10)]:
                row = conn.execute("SELECT attempts, expires FROM login_attempts WHERE bucket=?",
                                   (bucket,)).fetchone()
                if row and row["attempts"] >= limit:
                    retry_after = row["expires"] - now
                    break
                conn.execute("INSERT INTO login_attempts VALUES (?, ?, 1) ON CONFLICT(bucket) "
                             "DO UPDATE SET attempts=attempts+1", (bucket, now + 300))
        if retry_after:
            return render_template("login.html", login_error="Too many attempts. Please try again later."), 429, {
                "Retry-After": str(retry_after)
            }
        row = conn.execute(
            "SELECT id, username, role, workspace_folder, password_hash FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        password_ok = check_password_hash(row["password_hash"] if row else DUMMY_PASSWORD_HASH, password)
        if row and password_ok:
            # Discard the pre-login session before recording the authenticated user.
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
    """Validate the sign-out request, clear the session and redirect to the login page."""
    check_csrf()
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def index():
    """Render My Drive with personal files and usage, or redirect a workspace user to
    their assigned shared folder.
    """
    if session.get("role") == "workspace":
        return redirect(
            url_for("shared_drive", folder_path=assigned_workspace_folder())
        )
    details = upload_details("personal", user_id=session["uid"])
    files, used = listed_files(user_dir(), details)
    return render_template(
        "index.html", files=files, used=human_size(used), username=session["username"],
        is_admin=session.get("role") == "admin",
        shared_folders=shared_folder_names() if session.get("role") == "admin" else [],
        upload_key=bytes(upload_private_key().public_key).hex(),
        upload_limit=app.config["MAX_CONTENT_LENGTH"],
    )


@app.route("/admin", methods=["GET"])
@admin_required
def admin():
    """Render the admin dashboard with account assignments, shared folders and the latest
    100 upload records.
    """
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
    """Create a workspace account from the admin form after validating its name, password
    and assigned folder. Store a password hash.
    """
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
    """Assign an existing non-admin account to a shared workspace. The new assignment
    takes effect on subsequent requests.
    """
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
    """Create a validated top-level workspace or a subfolder of an existing shared folder."""
    check_csrf()
    name = request.form.get("name", "").strip()
    parent_folder = request.form.get("parent_folder", "").strip()
    if not name or len(name) > 50 or secure_filename(name) != name:
        flash("Folder names must be 1–50 characters and use letters, numbers, dots, underscores or hyphens.")
        return redirect(url_for("admin"))
    if SHARED_STORAGE.is_symlink():
        abort(404)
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
    """Authorize access to a shared path and render its files, subfolders, uploader
    details and navigation trail.
    """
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
    files, _ = listed_files(folder, details)
    return render_template(
        "shared.html", files=files, folder_path=folder_path,
        subfolders=subfolders,
        breadcrumbs=folder_breadcrumbs(folder_path, workspace_root),
        username=session["username"], is_admin=session.get("role") == "admin",
        can_upload=session.get("role") in {"admin", "workspace"},
        upload_key=bytes(upload_private_key(folder_path).public_key).hex(),
        upload_limit=app.config["MAX_CONTENT_LENGTH"],
    )


@app.route("/trash")
@login_required
def recycle_bin():
    """Render deleted items visible to this account, including their original location,
    deletion time and stored size.
    """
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
    """Return an authorized recycled file to its original folder and update its integrity
    record. Use a numbered name if the original is taken.
    """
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
    if not valid_stored_name(entry["filename"]):
        abort(409, "The recycled file has an invalid name.")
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
        # If saving the restored location fails, put the file back where its database record points.
        destination.replace(trashed_file)
        raise
    flash(f"{filename} restored.")
    return redirect(url_for("recycle_bin"))


@app.route("/trash/<int:trash_id>/delete", methods=["POST"])
@login_required
def permanently_delete_from_trash(trash_id):
    """Remove an authorized recycled file and its associated integrity and recycle-bin
    records.
    """
    check_csrf()
    db().execute("BEGIN IMMEDIATE")
    entry = accessible_trash_entry(trash_id)
    trashed_file = TRASH_STORAGE / str(entry["id"])
    if trashed_file.is_symlink():
        abort(404)
    conn = db()
    conn.execute("DELETE FROM file_integrity WHERE path=?", (storage_key(trashed_file),))
    conn.execute("DELETE FROM recycle_bin WHERE id = ?", (entry["id"],))
    if trashed_file.is_file():
        pending = Path(tempfile.mkdtemp(prefix=".purge-", dir=TRASH_STORAGE))
        backup = pending / "file"
        try:
            trashed_file.replace(backup)
        except OSError:
            pending.rmdir()
            raise
        try:
            conn.commit()
        except sqlite3.Error:
            backup.replace(trashed_file)
            pending.rmdir()
            raise
        backup.unlink()
        pending.rmdir()
    else:
        conn.commit()
    flash(f"{entry['filename']} permanently deleted.")
    return redirect(url_for("recycle_bin"))


@app.route("/shared/<path:folder_path>/upload", methods=["POST"])
@login_required
def upload_shared(folder_path):
    """Authorize the shared destination and check CSRF before passing the files to the
    common upload handler.
    """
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
    """Check the caller's role and workspace before requesting a verified file download."""
    if session.get("role") not in {"admin", "workspace"}:
        abort(403)
    if session.get("role") == "workspace" and not workspace_can_access(folder_path):
        abort(403)
    return verified_download(shared_folder(folder_path), name)


@app.route("/shared/<path:folder_path>/delete/<path:name>", methods=["POST"])
@admin_required
def delete_shared(folder_path, name):
    """Handle an admin's request to move a shared file to the recycle bin after validating
    CSRF and the filename.
    """
    check_csrf()
    if not valid_stored_name(name):
        abort(404)
    target = shared_folder(folder_path) / name
    move_to_trash("shared", folder_path, name, target)
    return redirect(url_for("shared_drive", folder_path=folder_path))


@app.route("/upload", methods=["POST"])
@personal_drive_required
def upload():
    """Check CSRF and submit the files to the common upload handler for this user's
    personal drive.
    """
    check_csrf()
    return save_uploads(user_dir(), "personal")


@app.route("/download/<path:name>")
@personal_drive_required
def download(name):
    """Serve a verified file from the signed-in user's personal storage directory."""
    return verified_download(user_dir(), name)


@app.route("/delete/<path:name>", methods=["POST"])
@personal_drive_required
def delete(name):
    """Validate a personal-drive deletion request and move the selected file to the
    recycle bin.
    """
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
        serve(app, host=host, port=port, max_request_body_size=MAX_UPLOAD_BYTES)
