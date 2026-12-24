"""Stage and publish uploads, then verify files before serving downloads."""

import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from flask import abort, current_app, jsonify, request, send_file, session
from werkzeug.utils import secure_filename

from .crypto import decrypt_snapshot, encrypt_upload, file_key
from .database import db
from .files import drive_usage, open_stored_file, storage_key, unique_name, valid_stored_name
from .integrity import hash_stream, upload_matches, valid_checksums, verify_download_digest


def save_uploads(folder, scope, folder_name=None):
    """Compare each browser checksum with the server's hash while staging encrypted files.
    After the entire batch passes verification, check the quota and publish the files
    and database records together.
    """
    uploads = request.files.getlist("files")
    checksums = request.form.getlist("sha256")
    if not valid_checksums(uploads, checksums):
        return jsonify(error="Each file requires a SHA-256 checksum."), 422

    key = file_key(register=True)
    saved = []
    staging = current_app.config["STORAGE"] / ".incoming"
    staging.mkdir(mode=0o700, exist_ok=True)
    if staging.is_symlink():
        abort(503, "Upload storage is unavailable.")
    quota = current_app.config["DRIVE_QUOTA"]
    remaining = quota - drive_usage(folder)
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
            with staged.open("wb") as output:
                digest, params = encrypt_upload(upload.stream, output, key, remaining)
                remaining -= output.tell()
            # Publish only after all the original file hashes match.
            if not upload_matches(digest, expected):
                return jsonify(error="Upload checksum mismatch.", filename=name), 422
            verified.append((name, staged, digest, params))

        conn = db()
        published = []
        try:
            # Reserve the database write lock before counting usage so concurrent uploads cannot claim the same free quota.
            conn.execute("BEGIN IMMEDIATE")
            if drive_usage(folder) + sum(item[1].stat().st_size for item in verified) > quota:
                abort(413, "Drive storage quota exceeded.")
            for name, staged, digest, params in verified:
                name = unique_name(folder, name, conn)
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
    download_slots = current_app.extensions["download_slots"]
    if not download_slots.acquire(blocking=False):
        abort(503, "Downloads busy. Please retry.")
    snapshot = None
    released = False

    def release_slot():
        nonlocal released
        if released:
            return
        released = True
        try:
            if snapshot is not None:
                snapshot.close()
        finally:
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
        verify_download_digest(row["sha256"], digest)
        size = snapshot.tell()
        snapshot.seek(0)
        response = send_file(snapshot, download_name=name, as_attachment=True,
                             conditional=False, etag=digest)
        response.content_length = size
        # Apply the requested byte range only after the whole file has passed verification.
        response.make_conditional(request, accept_ranges=True, complete_length=size)
        response.direct_passthrough = False
        response.call_on_close(release_slot)
        return response
    except BaseException:
        release_slot()
        raise


def request_too_large(error):
    if request.endpoint in {"upload", "upload_shared"}:
        return jsonify(error=error.description), 413
    return error
