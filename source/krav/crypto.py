"""Manage file keys and stream AES-256-GCM encryption and decryption."""

import hashlib
import os
import secrets
import stat

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from flask import abort, current_app

from .config import validate_private_paths
from .database import db


def create_file_key():
    """Generate a 32-byte AES key in a new owner-only file. Exclusive creation prevents
    replacing a key needed by existing uploads.
    """
    validate_private_paths(current_app.config)
    fd = os.open(current_app.config["FILE_KEY_PATH"], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as output:
        output.write(secrets.token_bytes(32))
        output.flush()
        os.fsync(output.fileno())


def file_key(*, register=False):
    """Load the AES key and compare its fingerprint with SQLite. The first upload may
    register the fingerprint; missing or mismatched keys block access.
    """
    try:
        validate_private_paths(current_app.config)
        fd = os.open(current_app.config["FILE_KEY_PATH"], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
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


def encrypt_upload(source, destination, key, max_bytes):
    """Hash the incoming plaintext and write AES-256-GCM ciphertext to staging. Return the
    plaintext SHA-256 and the fresh nonce plus authentication tag.
    """
    # Give each upload a fresh nonce, even when two files contain identical bytes.
    nonce = secrets.token_bytes(12)
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    digest = hashlib.sha256()
    while chunk := source.read(1024 * 1024):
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
