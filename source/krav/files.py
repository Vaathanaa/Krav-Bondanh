"""Drive paths, safe filenames, disk usage, file listings and deletion."""

import errno
import os
import re
import sqlite3
import stat
import tempfile
from datetime import datetime
from pathlib import Path

from flask import abort, current_app, session
from werkzeug.utils import secure_filename

from .database import db


def user_dir() -> Path:
    """Return the signed-in user's private storage directory, creating it under their
    numeric user ID when needed.
    """
    d = current_app.config["STORAGE"] / str(session["uid"])
    d.mkdir(exist_ok=True)
    if d.is_symlink():
        abort(404)
    return d


def shared_folder(folder_path: str) -> Path:
    """Resolve a single top-level workspace."""
    if not folder_path or secure_filename(folder_path) != folder_path:
        abort(404)
    folder = current_app.config["SHARED_STORAGE"] / folder_path
    if current_app.config["SHARED_STORAGE"].is_symlink() or folder.is_symlink() or not folder.is_dir():
        abort(404)
    return folder


def shared_folder_names() -> list[str]:
    """List the names of top-level workspaces for the admin dashboard and folder picker."""
    return sorted(
        p.name for p in current_app.config["SHARED_STORAGE"].iterdir()
        if p.is_dir() and not p.is_symlink()
    )


def assigned_workspace_folder() -> str:
    """login_required refreshes the assignment from SQLite on every request."""
    name = session.get("workspace_folder")
    if not name:
        abort(403)
    shared_folder(name)
    return name


def authorized_workspace(name: str) -> Path:
    if session["role"] == "workspace":
        if session["workspace_folder"] != name:
            abort(403)
    elif session["role"] != "admin":
        abort(403)
    return shared_folder(name)


def storage_key(path: Path) -> str:
    """Convert a filesystem path into the relative path used to identify a file in SQLite."""
    return path.relative_to(current_app.config["STORAGE"]).as_posix()


def drive_usage(folder):
    """Count regular files directly in this drive."""
    used = 0
    for path in folder.iterdir():
        try:
            metadata = path.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISREG(metadata.st_mode):
            used += metadata.st_size
    return used


def valid_stored_name(name):
    """Allow the numeric suffix that unique_name adds to duplicate uploads."""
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


def unique_name(folder: Path, name: str, conn: sqlite3.Connection) -> str:
    """Choose a filename unused on disk and in the integrity records."""
    stem, dot, ext = name.rpartition(".")
    if not dot:
        stem, ext = name, ""
    candidate, i = name, 1
    while True:
        target = folder / candidate
        if not os.path.lexists(target) and conn.execute(
            "SELECT 1 FROM file_integrity WHERE path = ?", (storage_key(target),)
        ).fetchone() is None:
            return candidate
        candidate = f"{stem} ({i}){'.' + ext if ext else ''}"
        i += 1


def delete_file(folder, name):
    """Hold the file outside the drive until its integrity record is committed."""
    if not valid_stored_name(name):
        abort(404)
    target = folder / name
    conn = db()
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        if target.is_symlink() or not target.is_file():
            abort(404)
        conn.execute("DELETE FROM file_integrity WHERE path=?", (storage_key(target),))
        pending = Path(tempfile.mkdtemp(dir=current_app.config["STORAGE"], prefix=".delete-"))
        backup = pending / "file"
        try:
            target.replace(backup)
            try:
                conn.commit()
            except sqlite3.Error:
                backup.replace(target)
                raise
            backup.unlink()
        finally:
            pending.rmdir()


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
    if n < 1024:
        return f"{n} B"
    size = n / 1024
    for unit in ("KB", "MB"):
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"
