"""Request-scoped SQLite connections, schema setup and upload history."""

import sqlite3
from contextlib import closing
from typing import Dict, Optional

from flask import current_app, g


def db():
    """Open one SQLite connection per Flask application context and reuse it for the
    request.
    """
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DB_PATH"])
        g.db.row_factory = sqlite3.Row
    return g.db


def close_db(_):
    """Close the context's SQLite connection when Flask finishes handling the request."""
    conn = g.pop("db", None)
    if conn:
        conn.close()


def init_db():
    """Create the account, upload, integrity and login-limit tables. Upgrade
    older schemas while preserving existing records and account roles.
    """
    with closing(sqlite3.connect(current_app.config["DB_PATH"])) as conn:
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
    current_app.extensions["initialised_db_path"] = current_app.config["DB_PATH"].resolve()


def ensure_database():
    """Before a request, initialize the database if this process has not prepared the
    configured database path.
    """
    if current_app.extensions.get("initialised_db_path") != current_app.config["DB_PATH"].resolve():
        init_db()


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
