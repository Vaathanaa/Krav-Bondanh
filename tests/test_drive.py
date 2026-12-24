"""Exercise the drive using only a temporary database, keys and uploads."""

import hashlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from werkzeug.security import generate_password_hash

from source.krav import create_app
from source.krav.crypto import create_file_key
from source.krav.database import db, init_db
from source.krav.integrity import baseline_existing_files


class DriveTests(unittest.TestCase):
    password = "test account only"
    content = b"A small test upload.\n"

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.storage = root / "storage"
        with patch.dict(os.environ, {
            "STORAGE_DIR": str(self.storage),
            "DB_PATH": str(root / "users.db"),
            "FILE_KEY_PATH": str(root / "file-encryption.key"),
            "SESSION_KEY_PATH": str(root / "secret.key"),
        }, clear=True):
            self.app = create_app()
        self.app.testing = True
        self.client = self.app.test_client()
        self.personal = self.storage / "1"
        for name in ("HR", "Finance"):
            (self.storage / "shared" / name).mkdir()
        with self.app.app_context():
            init_db()
            create_file_key()
            hashed = generate_password_hash(self.password)
            with db() as conn:
                conn.executemany(
                    "INSERT INTO users(username, password_hash, role, workspace_folder) "
                    "VALUES (?, ?, ?, ?)",
                    [("alice", hashed, "user", None), ("staff", hashed, "workspace", "HR"),
                     ("manager", hashed, "admin", None)],
                )

    def token(self):
        with self.client.session_transaction() as session:
            return session["csrf"]

    def login(self, username="alice"):
        self.assertEqual(self.client.get("/login").status_code, 200)
        response = self.client.post("/login", data={
            "username": username, "password": self.password, "csrf": self.token(),
        }, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        with self.client.session_transaction() as session:
            self.assertEqual(session.get("username"), username)

    def upload(self, path="/upload"):
        return self.client.post(path, headers={"X-CSRF": self.token()}, data={
            "files": (io.BytesIO(self.content), "demo.txt"),
            "sha256": hashlib.sha256(self.content).hexdigest(),
        })

    def test_login_and_request_checks(self):
        self.assertEqual(self.client.get("/login", base_url="http://localhost").status_code, 403)
        self.assertEqual(self.client.get("/").location, "/login")
        self.assertEqual(self.client.post("/login").status_code, 400)
        self.login()
        self.assertEqual(self.client.post("/upload").status_code, 400)
        self.assertEqual(self.client.get("/shared/HR").status_code, 403)
        self.client.post("/logout", data={"csrf": self.token()})
        self.assertEqual(self.client.get("/").location, "/login")

    def test_encrypted_upload_and_verified_download(self):
        self.login()
        self.assertEqual(self.upload().get_json(), {"saved": ["demo.txt"]})
        self.assertNotEqual((self.personal / "demo.txt").read_bytes(), self.content)
        digest = hashlib.sha256(self.content).hexdigest()
        with self.app.app_context():
            row = db().execute("SELECT sha256, length(gcm_params) FROM file_integrity").fetchone()
            self.assertEqual(tuple(row), (digest, 28))
        with self.client.get("/download/demo.txt") as response:
            self.assertEqual(response.data, self.content)
            self.assertEqual(response.get_etag()[0], digest)
        # Each completed request should free its download slot.
        for _ in range(3):
            with self.client.get("/download/demo.txt", headers={"Range": "bytes=0-2"}) as response:
                self.assertEqual(response.status_code, 206)
                self.assertEqual(response.data, self.content[:3])

    def test_bad_checksum_discards_entire_batch(self):
        self.login()
        response = self.client.post("/upload", headers={"X-CSRF": self.token()}, data={
            "files": [(io.BytesIO(self.content), name) for name in ("one.txt", "two.txt")],
            "sha256": [hashlib.sha256(self.content).hexdigest(), "0" * 64],
        })
        self.assertEqual(response.status_code, 422)
        self.assertEqual(list(self.personal.iterdir()), [])
        with self.app.app_context():
            self.assertEqual(db().execute("SELECT count(*) FROM file_integrity").fetchone()[0], 0)

    def test_quota(self):
        self.login()
        self.app.config["DRIVE_QUOTA"] = len(self.content) - 1
        self.assertEqual(self.upload().status_code, 413)
        self.assertEqual(list(self.personal.iterdir()), [])

    def test_changed_ciphertext_blocks_download(self):
        self.login()
        self.assertEqual(self.upload().status_code, 200)
        path = self.personal / "demo.txt"
        data = bytearray(path.read_bytes())
        data[0] ^= 1
        path.write_bytes(data)
        self.assertEqual(self.client.get("/download/demo.txt").status_code, 409)

    def test_legacy_file_requires_matching_digest(self):
        self.login()
        path = self.personal / "older.txt"
        path.write_bytes(self.content)
        with self.app.app_context():
            self.assertEqual(baseline_existing_files(), 1)
        with self.client.get("/download/older.txt") as response:
            self.assertEqual(response.data, self.content)
        path.write_bytes(b"changed")
        self.assertEqual(self.client.get("/download/older.txt").status_code, 409)

    def test_duplicate_names_respect_existing_records(self):
        self.login()
        self.assertEqual(self.upload().status_code, 200)
        (self.personal / "demo.txt").unlink()
        self.assertEqual(self.upload().get_json()["saved"], ["demo (1).txt"])
        self.assertEqual(self.upload().get_json()["saved"], ["demo (2).txt"])
        response = self.client.post("/delete/demo (1).txt", data={"csrf": self.token()})
        self.assertEqual(response.status_code, 302)
        self.assertFalse((self.personal / "demo (1).txt").exists())

    def test_workspace_restrictions(self):
        self.login("staff")
        self.assertEqual(self.client.get("/").location, "/shared/HR")
        self.assertEqual(self.upload("/shared/HR/upload").status_code, 200)
        with self.client.get("/shared/HR/download/demo.txt") as response:
            self.assertEqual(response.data, self.content)
        self.assertEqual(self.client.get("/shared/Finance").status_code, 403)
        self.assertEqual(self.upload("/shared/Finance/upload").status_code, 403)
        self.assertEqual(self.upload().status_code, 403)
        self.assertEqual(self.client.get("/admin").status_code, 403)

    def test_admin_manages_workspaces(self):
        self.login("manager")
        self.assertEqual(self.client.get("/admin").status_code, 200)
        response = self.client.post("/admin/folders", data={
            "csrf": self.token(), "name": "Administration",
        })
        self.assertEqual(response.location, "/shared/Administration")
        self.assertTrue((self.storage / "shared" / "Administration").is_dir())
        self.client.post("/admin/users/2/workspace", data={
            "csrf": self.token(), "workspace_folder": "Finance",
        })
        self.client.post("/logout", data={"csrf": self.token()})
        self.login("staff")
        self.assertEqual(self.client.get("/").location, "/shared/Finance")
