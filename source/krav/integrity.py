"""File digests, upload checks and checksums for pre-encryption files."""

import hashlib
import re
import secrets
import sqlite3
from contextlib import closing

from flask import abort, current_app

from .files import shared_folder_names, storage_key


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


def valid_checksums(uploads, checksums):
    """Require exactly one SHA-256 hex string per uploaded file."""
    return bool(uploads) and len(uploads) == len(checksums) and all(
        re.fullmatch(r"[a-fA-F0-9]{64}", value) for value in checksums
    )


def upload_matches(digest, expected):
    """Compare the server's digest of the plaintext with the browser's hash."""
    return secrets.compare_digest(digest, expected.lower())


def verify_download_digest(recorded, digest):
    """Only release bytes that match the original upload record."""
    if not isinstance(recorded, str) or not recorded.isascii() or not secrets.compare_digest(recorded, digest):
        abort(409, "File integrity check failed. Download blocked.")


def baseline_existing_files():
    """Record missing checksums for trusted files in active drives."""
    count = 0
    with closing(sqlite3.connect(current_app.config["DB_PATH"])) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        roots = [current_app.config["STORAGE"] / str(uid) for uid, in conn.execute("SELECT id FROM users")]
        roots.extend(current_app.config["SHARED_STORAGE"] / name for name in shared_folder_names())
        for root in roots:
            if root.is_symlink() or not root.is_dir():
                continue
            for path in root.iterdir():
                if path.is_symlink() or not path.is_file():
                    continue
                key = storage_key(path)
                if conn.execute("SELECT 1 FROM file_integrity WHERE path=?", (key,)).fetchone():
                    continue
                with path.open("rb") as source:
                    digest = hash_stream(source)
                conn.execute("INSERT INTO file_integrity(path, sha256) VALUES (?, ?)", (key, digest))
                count += 1
    return count
