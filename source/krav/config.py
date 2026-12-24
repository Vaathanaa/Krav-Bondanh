"""Environment settings, private paths and the Flask session signing key."""

import os
import secrets
import stat
import tempfile
from pathlib import Path

from werkzeug.security import generate_password_hash

BASE = Path(__file__).resolve().parents[1]


def configure_app(app):
    """Read environment overrides once for each application instance."""
    os.umask(0o077)
    storage = Path(os.environ.get("STORAGE_DIR", BASE / "storage"))
    shared = storage / "shared"
    app.config.update(
        STORAGE=storage,
        SHARED_STORAGE=shared,
        DB_PATH=Path(os.environ.get("DB_PATH", BASE / "users.db")),
        FILE_KEY_PATH=Path(os.environ.get("FILE_KEY_PATH", BASE / "file-encryption.key")),
        SESSION_KEY_PATH=Path(os.environ.get("SESSION_KEY_PATH", BASE / "secret.key")),
        DRIVE_QUOTA=int(os.environ.get("DRIVE_QUOTA_BYTES", 10 * 1024 ** 3)),
        MAX_CONTENT_LENGTH=int(os.environ.get("MAX_UPLOAD_BYTES", 2 * 1024 ** 3)),
        MAX_FORM_PARTS=200,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=True,
        PREFERRED_URL_SCHEME="https",
        SESSION_COOKIE_SAMESITE="Lax",
    )
    if app.config["DRIVE_QUOTA"] <= 0 or app.config["MAX_CONTENT_LENGTH"] <= 0:
        raise ValueError("Upload and storage limits must be positive.")
    validate_private_paths(app.config)
    storage.mkdir(parents=True, exist_ok=True)
    if storage.is_symlink() or shared.is_symlink():
        raise RuntimeError("Configure a real directory for application storage.")
    shared.mkdir(exist_ok=True)
    app.secret_key = session_key(app.config["SESSION_KEY_PATH"])
    app.config["DUMMY_PASSWORD_HASH"] = generate_password_hash(secrets.token_urlsafe(32))


def validate_private_paths(config):
    """Keep all private data out of Flask's public static tree and user uploads."""
    public = (BASE / "static").resolve()
    storage = config["STORAGE"].resolve()
    private_files = [config[key].resolve() for key in ("SESSION_KEY_PATH", "FILE_KEY_PATH", "DB_PATH")]
    if any(path.is_relative_to(public) for path in [storage, *private_files]):
        raise ValueError("Keep storage, keys and the database outside the public static directory.")
    if any(path.is_relative_to(storage) for path in private_files):
        raise ValueError("Keep keys and the database outside upload storage.")
    if len(set(private_files)) != len(private_files):
        raise ValueError("Use separate paths for the session key, file key and database.")


def session_key(path):
    configured = os.environ.get("SESSION_SECRET_KEY")
    if configured is not None:
        if len(configured) < 32:
            raise ValueError("SESSION_SECRET_KEY must contain at least 32 characters.")
        return configured
    if not path.exists():
        # Publish only after all bytes are written, so concurrent starts read a complete key.
        with tempfile.NamedTemporaryFile(dir=path.parent) as staged:
            staged.write(secrets.token_hex(32).encode())
            staged.flush()
            try:
                os.link(staged.name, path)
            except FileExistsError:
                pass
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        metadata = os.fstat(source.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077:
            raise RuntimeError("The session key must be a private regular file (mode 0600).")
        key = source.read(1025).strip()
    if not 32 <= len(key) <= 1024:
        raise RuntimeError("The session key has an invalid length.")
    return key
