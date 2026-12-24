"""Account maintenance, integrity commands and Waitress startup."""

import getpass
import os
import re
import sqlite3
import sys
from contextlib import closing

from werkzeug.security import generate_password_hash

from .config import BASE
from .crypto import create_file_key
from .database import init_db
from .integrity import baseline_existing_files


def main(app):
    """Run maintenance inside an app context and start Waitress outside it."""
    with app.app_context():
        if sys.argv[1:] == ["init-file-key"]:
            try:
                create_file_key()
            except FileExistsError:
                sys.exit("A file already exists at the configured key path.")
            print(f"Created storage encryption key at {app.config['FILE_KEY_PATH']}. Back it up securely.")
            return
        init_db()
        if sys.argv[1:] == ["baseline-integrity"]:
            print(f"Recorded initial checksums for {baseline_existing_files()} files.")
            return
        if sys.argv[1:2] == ["where"]:
            show_paths(app)
            return
        if len(sys.argv) >= 3 and sys.argv[1] in {"adduser", "addadmin"}:
            manage_account(app.config["DB_PATH"], sys.argv[1], sys.argv[2])
            return
    run_server(app)


def show_paths(app):
    storage = app.config["STORAGE"]
    db_path = app.config["DB_PATH"]
    print(f"app:     {BASE}")
    print(f"storage: {storage}")
    print(f"db:      {db_path}")
    with closing(sqlite3.connect(db_path)) as conn:
        for uid, username in conn.execute("SELECT id, username FROM users ORDER BY id"):
            directory = storage / str(uid)
            count = sum(p.is_file() for p in directory.iterdir()) if directory.is_dir() else 0
            print(f"  user {uid:<3} {username:<20} {count} file(s) in {directory}")


def manage_account(db_path, command, username):
    if command == "adduser":
        pw = getpass.getpass("Password: ")
        if len(pw) < 10:
            sys.exit("Use at least 10 characters.")
        with closing(sqlite3.connect(db_path)) as conn, conn:
            result = conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?) "
                "ON CONFLICT(username) DO NOTHING",
                (username, generate_password_hash(pw)),
            )
        if result.rowcount == 0:
            sys.exit("That username already exists.")
        print("User created.")
    else:
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", username):
            sys.exit("Username must be 1–32 letters, numbers, dots, underscores or hyphens.")
        with closing(sqlite3.connect(db_path)) as conn, conn:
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


def run_server(app):
    from waitress import serve

    port = int(os.environ.get("PORT", "8000"))
    proxy_options = {}
    if sys.argv[1:] == ["--local"]:
        app.config.update(
            LOCAL_HTTP=True, SESSION_COOKIE_SECURE=False,
            PREFERRED_URL_SCHEME="http", TRUSTED_HOSTS=["localhost", "127.0.0.1"],
        )
        print(f"Local development: http://127.0.0.1:{port}")
    else:
        # Trust exactly one proxy hop for TLS detection and per-client login limits.
        proxy_options = {
            "trusted_proxy": "127.0.0.1",
            "trusted_proxy_headers": {"x-forwarded-proto", "x-forwarded-for"},
        }
        print(f"Tailscale Serve target: http://127.0.0.1:{port}")
        print("Open the HTTPS URL from tailscale serve status.")
    print(f"Krav-Bondanh -> storage: {app.config['STORAGE']}")
    print(f"                 database: {app.config['DB_PATH']}")
    serve(app, host="127.0.0.1", port=port, max_request_body_size=app.config["MAX_CONTENT_LENGTH"],
          **proxy_options)
