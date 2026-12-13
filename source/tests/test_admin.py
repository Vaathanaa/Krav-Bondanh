import hashlib
import io
import re
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import app as drive
from nacl.public import Box, PrivateKey, PublicKey
from werkzeug.security import generate_password_hash
from werkzeug.test import EnvironBuilder


class AdminFeaturesTest(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        root = Path(self.temp_dir.name)
        drive.FILE_KEY_PATH = root / "file-encryption.key"
        drive.create_file_key()
        drive.DB_PATH = root / "users.db"
        drive.STORAGE = root / "storage"
        drive.SHARED_STORAGE = drive.STORAGE / "shared"
        drive.TRASH_STORAGE = drive.STORAGE / ".trash"
        drive.SHARED_STORAGE.mkdir(parents=True)

        with closing(sqlite3.connect(drive.DB_PATH)) as conn:
            with conn:
                conn.execute(
                    "CREATE TABLE users ("
                    "id INTEGER PRIMARY KEY AUTOINCREMENT,"
                    "username TEXT UNIQUE NOT NULL,"
                    "password_hash TEXT NOT NULL)"
                )
                conn.executemany(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    [
                        ("admin", generate_password_hash("admin-password")),
                        ("reader", generate_password_hash("reader-password")),
                    ],
                )
        drive.init_db()
        with closing(sqlite3.connect(drive.DB_PATH)) as conn, conn:
            self.assertEqual(conn.execute("SELECT role FROM users WHERE username='admin'").fetchone()[0], "user")
            conn.execute("UPDATE users SET role='admin' WHERE id=1")
        drive.app.config.update(TESTING=True, SECRET_KEY="test-secret")
        self.client = drive.app.test_client()

    def encrypted_file(self, data, name, page="/"):
        html = self.client.get(page).data
        public_hex = re.search(rb'data-upload-key="([a-f0-9]{64})"', html)[1]
        sender = PrivateKey.generate()
        box = Box(sender, PublicKey(bytes.fromhex(public_hex.decode())))
        prefix = hashlib.sha256(name.encode()).digest()[:16]
        payload = bytearray(bytes(sender.public_key))
        size = drive.UPLOAD_CHUNK_SIZE
        for index, offset in enumerate(range(0, len(data) + 1, size)):
            nonce = prefix + index.to_bytes(8, "big")
            payload.extend(box.encrypt(data[offset:offset + size], nonce).ciphertext)
        return io.BytesIO(payload), name

    @patch.object(drive, "UPLOAD_CHUNK_SIZE", 64)
    def test_encrypted_upload_rejects_plaintext_corruption_and_truncation(self):
        self.sign_in_session(username="reader", uid=2, role="user")
        data = b"x" * drive.UPLOAD_CHUNK_SIZE
        payload = self.encrypted_file(data, "test.bin")[0].getvalue()
        damaged = payload[:-1] + bytes([payload[-1] ^ 1])
        for body in (data, damaged, payload[:-16], bytes(48)):
            response = self.client.post("/upload", headers={"X-CSRF": "test-csrf"}, data={
                "files": [self.encrypted_file(b"", "empty"), (io.BytesIO(body), "test.bin")],
                "sha256": [hashlib.sha256(value).hexdigest() for value in (b"", data)],
            })
            self.assertEqual(response.status_code, 422)
            self.assertIn("Encrypted upload", response.json["error"])
        self.assertFalse(any(p.is_file() for p in drive.STORAGE.rglob("*")))

    def login_form(self, client, username, password):
        client.get("/login")
        with client.session_transaction() as session:
            return {"username": username, "password": password, "csrf": session["csrf"]}

    def test_quota_counts_recycled_files(self):
        self.sign_in_session(username="reader", uid=2, role="user")
        def upload():
            return self.client.post("/upload", headers={"X-CSRF": "test-csrf"}, data={
                "files": self.encrypted_file(b"abc", "sample.txt"),
                "sha256": hashlib.sha256(b"abc").hexdigest(),
            })
        with patch.object(drive, "DRIVE_QUOTA", 3):
            self.assertEqual(upload().status_code, 200)
            self.client.post("/delete/sample.txt", data={"csrf": "test-csrf"})
            self.assertEqual(upload().status_code, 413)
            self.client.post("/trash/1/delete", data={"csrf": "test-csrf"})
            self.assertEqual(upload().status_code, 200)

    def test_malformed_csrf_returns_bad_request(self):
        self.sign_in_session(username="reader", uid=2, role="user")
        response = self.client.post("/logout", data={"csrf": "☃"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.client.get("/").status_code, 200)

    def test_non_upload_forms_have_a_small_body_limit(self):
        response = self.client.post("/login", data={"password": "x" * (33 * 1024)})
        self.assertEqual(response.status_code, 413)

    def test_login_rejections_still_count_against_client(self):
        form = self.login_form(self.client, "missing", "incorrect")
        for _ in range(10):
            self.assertEqual(self.client.post("/login", data=form).status_code, 200)
        for _ in range(20):
            response = self.client.post("/login", data=form)
            self.assertEqual(response.status_code, 429)
            self.assertGreater(int(response.headers["Retry-After"]), 0)
        form["username"] = "different"
        self.assertEqual(self.client.post("/login", data=form).status_code, 429)

    def test_quota_rejection_returns_useful_json(self):
        self.sign_in_session(username="reader", uid=2, role="user")
        with patch.object(drive, "DRIVE_QUOTA", 2):
            response = self.client.post("/upload", headers={"X-CSRF": "test-csrf"}, data={
                "files": self.encrypted_file(b"abc", "three.txt"),
                "sha256": hashlib.sha256(b"abc").hexdigest(),
            })
        self.assertEqual(response.status_code, 413)
        self.assertIn("quota", response.json["error"])
        self.assertFalse((drive.STORAGE / "2" / "three.txt").exists())

    def test_download_slots_release_after_close_and_head(self):
        self.sign_in_session(username="reader", uid=2, role="user")
        self.client.post("/upload", headers={"X-CSRF": "test-csrf"}, data={
            "files": self.encrypted_file(b"abc", "sample.txt"),
            "sha256": hashlib.sha256(b"abc").hexdigest(),
        })
        url = "/download/sample.txt"
        with self.client.get(url, buffered=False) as first, self.client.get(url, buffered=False) as second:
            self.assertEqual((first.status_code, second.status_code), (200, 200))
            self.assertEqual(self.client.get(url).status_code, 503)
        with self.client.head(url) as head:
            self.assertEqual(head.status_code, 200)
        with self.client.get(url, headers={"Range": "bytes=1-2"}, buffered=True) as response:
            self.assertEqual(response.status_code, 206)
            self.assertEqual(response.data, b"bc")

    def test_personal_storage_cannot_be_a_symlink(self):
        self.sign_in_session(username="reader", uid=2, role="user")
        (drive.STORAGE / "2").symlink_to(drive.SHARED_STORAGE, target_is_directory=True)
        self.assertEqual(self.client.get("/").status_code, 404)

    def test_private_paths_cannot_overlap_public_files_or_uploads(self):
        public = drive.BASE / "static"
        for setting in ("STORAGE", "KEY_PATH", "FILE_KEY_PATH", "DB_PATH"):
            with self.subTest(setting=setting), patch.object(drive, setting, public / "private"):
                with self.assertRaises(ValueError):
                    drive.validate_private_paths()
        for setting in ("KEY_PATH", "FILE_KEY_PATH", "DB_PATH"):
            with self.subTest(setting=setting), patch.object(drive, setting, drive.STORAGE / "private"):
                with self.assertRaises(ValueError):
                    drive.validate_private_paths()
        with patch.object(drive, "DB_PATH", drive.KEY_PATH):
            with self.assertRaises(ValueError):
                drive.validate_private_paths()

    def test_security_headers_and_cookie_options(self):
        with patch.dict(drive.app.config, {"SESSION_COOKIE_SECURE": True}):
            response = self.client.get("/login", base_url="https://drive.test")
        self.assertIn("Secure", response.headers["Set-Cookie"])
        self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])

    def test_login_protection(self):
        self.assertEqual(self.client.post("/login").status_code, 400)
        self.assertEqual(self.client.post("/logout").status_code, 400)
        form = self.login_form(self.client, "missing", "incorrect")
        for _ in range(10):
            self.assertEqual(self.client.post("/login", data=form).status_code, 200)
        self.assertEqual(self.client.post("/login", data=form).status_code, 429)

    def tearDown(self):
        self.temp_dir.cleanup()

    def sign_in_session(self, *, username, uid, role):
        with self.client.session_transaction() as session:
            session.update(
                uid=uid, username=username, role=role, csrf="test-csrf"
            )

    def test_explicit_admin_role_and_schema_migration(self):
        with closing(sqlite3.connect(drive.DB_PATH)) as conn:
            columns = {row[1] for row in conn.execute("PRAGMA table_info(users)")}
            roles = dict(conn.execute("SELECT username, role FROM users"))
            tables = {
                row[0] for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }
        self.assertIn("role", columns)
        self.assertIn("workspace_folder", columns)
        self.assertIn("upload_log", tables)
        self.assertIn("recycle_bin", tables)
        self.assertEqual(roles, {"admin": "admin", "reader": "user"})

    def test_admin_can_create_users_and_shared_folders(self):
        response = self.client.post(
            "/login", data=self.login_form(self.client, "admin", "admin-password")
        )
        self.assertEqual(response.status_code, 302)
        with self.client.session_transaction() as session:
            self.assertEqual(session["role"], "admin")
            session["csrf"] = "test-csrf"
        self.assertEqual(self.client.get("/admin").status_code, 200)
        (drive.SHARED_STORAGE / "Finance").mkdir()
        home = self.client.get("/")
        self.assertIn(b"New folder", home.data)
        self.assertIn(b"folder-table", home.data)
        self.assertIn(b"Finance", home.data)

        response = self.client.post(
            "/admin/users",
            data={
                "csrf": "test-csrf",
                "username": "new.user",
                "password": "long-password",
                "workspace_folder": "Finance",
            },
        )
        self.assertEqual(response.status_code, 302)
        with closing(sqlite3.connect(drive.DB_PATH)) as conn:
            user = conn.execute(
                "SELECT role, workspace_folder FROM users WHERE username = 'new.user'"
            ).fetchone()
        self.assertEqual(user, ("workspace", "Finance"))

        response = self.client.post(
            "/admin/folders", data={"csrf": "test-csrf", "name": "team"}
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith("/shared/team"))
        self.assertTrue((drive.SHARED_STORAGE / "team").is_dir())

    def test_workspace_user_is_limited_to_assigned_folder(self):
        (drive.SHARED_STORAGE / "Finance").mkdir()
        (drive.SHARED_STORAGE / "HR").mkdir()
        (drive.SHARED_STORAGE / "Finance" / "Quarter1").mkdir()
        self.sign_in_session(username="admin", uid=1, role="admin")
        response = self.client.post(
            "/admin/users",
            data={
                "csrf": "test-csrf",
                "username": "workspace.user",
                "password": "long-password",
                "workspace_folder": "Finance",
            },
        )
        self.assertEqual(response.status_code, 302)

        self.client.post("/logout", data={"csrf": "test-csrf"})
        self.client.post(
            "/login",
            data=self.login_form(self.client, "workspace.user", "long-password"),
        )
        with self.client.session_transaction() as session:
            session["csrf"] = "test-csrf"
        response = self.client.get("/")
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith("/shared/Finance"))
        self.assertEqual(self.client.get("/shared/Finance").status_code, 200)
        self.assertEqual(self.client.get("/shared/Finance/Quarter1").status_code, 200)
        self.assertEqual(self.client.get("/shared/HR").status_code, 403)
        self.assertEqual(self.client.get("/shared/HR/Quarter1").status_code, 403)
        self.assertEqual(self.client.get(f"/shared/HR/download/file.txt").status_code, 403)
        self.assertEqual(self.client.post("/upload").status_code, 403)
        self.assertEqual(
            self.client.post(
                "/shared/HR/upload",
                headers={"X-CSRF": "test-csrf"},
                data={"sha256": hashlib.sha256(b"blocked").hexdigest(), "files": (io.BytesIO(b"blocked"), "blocked.txt")},
                content_type="multipart/form-data",
            ).status_code,
            403,
        )

        response = self.client.post(
            "/shared/Finance/Quarter1/upload",
            headers={"X-CSRF": "test-csrf"},
            data={"sha256": hashlib.sha256(b"workspace data").hexdigest(), "files": self.encrypted_file(b"workspace data", "report.txt", "/shared/Finance/Quarter1")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        response = self.client.get("/shared/Finance/Quarter1/download/report.txt")
        self.assertEqual(response.data, b"workspace data")
        response.close()
        folder_page = self.client.get("/shared/Finance/Quarter1")
        self.assertIn(b"Uploaded by", folder_page.data)
        self.assertIn(b"workspace.user", folder_page.data)
        with closing(sqlite3.connect(drive.DB_PATH)) as conn:
            log = conn.execute(
                "SELECT username, storage_scope, folder_name, filename "
                "FROM upload_log WHERE filename = 'report.txt'"
            ).fetchone()
        self.assertEqual(
            log, ("workspace.user", "shared", "Finance/Quarter1", "report.txt")
        )
        self.assertEqual(
            self.client.post(
                "/shared/Finance/Quarter1/delete/report.txt",
                data={"csrf": "test-csrf"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.get("/download/private.txt").status_code, 403
        )
        admin_client = drive.app.test_client()
        admin_client.post(
            "/login", data=self.login_form(admin_client, "admin", "admin-password")
        )
        activity_page = admin_client.get("/admin")
        self.assertIn(b"Recent uploads", activity_page.data)
        self.assertIn(b"report.txt", activity_page.data)
        self.assertIn(b"workspace.user", activity_page.data)

    def test_admin_can_create_and_browse_nested_folders(self):
        (drive.SHARED_STORAGE / "Finance").mkdir()
        self.sign_in_session(username="admin", uid=1, role="admin")
        response = self.client.post(
            "/admin/folders",
            data={
                "csrf": "test-csrf",
                "parent_folder": "Finance",
                "name": "Reports",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith("/shared/Finance/Reports"))
        self.assertTrue((drive.SHARED_STORAGE / "Finance" / "Reports").is_dir())
        parent_page = self.client.get("/shared/Finance")
        self.assertIn(b"Reports", parent_page.data)
        child_page = self.client.get("/shared/Finance/Reports")
        self.assertEqual(child_page.status_code, 200)
        self.assertIn(b"Finance", child_page.data)

    def test_personal_upload_is_recorded(self):
        self.sign_in_session(username="reader", uid=2, role="user")
        response = self.client.post(
            "/upload",
            headers={"X-CSRF": "test-csrf"},
            data={"sha256": hashlib.sha256(b"private data").hexdigest(), "files": self.encrypted_file(b"private data", "private.txt")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        with closing(sqlite3.connect(drive.DB_PATH)) as conn:
            log = conn.execute(
                "SELECT username, storage_scope, folder_name, filename "
                "FROM upload_log WHERE filename = 'private.txt'"
            ).fetchone()
        self.assertEqual(log, ("reader", "personal", None, "private.txt"))

    def test_upload_requires_matching_checksum_for_every_file(self):
        self.sign_in_session(username="admin", uid=1, role="admin")
        (drive.SHARED_STORAGE / "team").mkdir()
        digest = hashlib.sha256(b"good").hexdigest()
        for url in ["/upload", "/shared/team/upload"]:
            page = url.removesuffix("upload").rstrip("/") or "/"
            for checksums in [[], [digest], [digest, "invalid"], [digest, digest]]:
                response = self.client.post(url, headers={"X-CSRF": "test-csrf"}, data={
                    "files": [self.encrypted_file(data, "a.txt", page) for data in (b"good", b"other")],
                    "sha256": checksums,
                })
                self.assertEqual(response.status_code, 422)
        self.assertFalse(any(p.is_file() for p in drive.STORAGE.rglob("*")))
        with closing(sqlite3.connect(drive.DB_PATH)) as conn:
            for table in ["upload_log", "file_integrity"]:
                self.assertEqual(conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0], 0)

    def test_integrity_survives_restore_with_duplicate_name(self):
        self.sign_in_session(username="reader", uid=2, role="user")
        def upload(data):
            result = self.client.post("/upload", headers={"X-CSRF": "test-csrf"},
                                      data={"sha256": hashlib.sha256(data).hexdigest(), "files": self.encrypted_file(data, "report.txt")})
            self.assertEqual(result.status_code, 200)
        upload(b"original")
        self.client.post("/delete/report.txt", data={"csrf": "test-csrf"})
        upload(b"replacement")
        self.client.post("/trash/1/restore", data={"csrf": "test-csrf"})
        with self.client.get("/download/report (1).txt") as response:
            self.assertEqual(response.data, b"original")
        (drive.STORAGE / "2" / "report (1).txt").write_bytes(b"modified")
        self.assertEqual(drive.baseline_existing_files(), 0)
        with self.client.get("/download/report (1).txt") as response:
            self.assertEqual(response.status_code, 409)
            self.assertNotIn(b"modified", response.data)
        with self.client.get("/download/report.txt", headers={"Range": "bytes=0-2"}) as response:
            self.assertEqual(response.status_code, 206)
            self.assertEqual(response.data, b"rep")

    def test_encrypted_upload_key_recovery_and_tampering(self):
        self.sign_in_session(username="reader", uid=2, role="user")
        original = b"private data" * 100000
        def upload():
            with closing(EnvironBuilder(path="/upload", method="POST", headers={"X-CSRF": "test-csrf"}, data={
                "sha256": hashlib.sha256(original).hexdigest(),
                "files": self.encrypted_file(original, "sample.bin"),
            })) as builder:
                environ = builder.get_environ()
                with environ["wsgi.input"]:
                    return self.client.open(environ)
        self.assertEqual(upload().status_code, 200)
        stored = drive.STORAGE / "2" / "sample.bin"
        ciphertext = stored.read_bytes()
        self.assertNotIn(b"private data", ciphertext)
        backup = drive.FILE_KEY_PATH.read_bytes()
        drive.FILE_KEY_PATH.unlink()
        with self.client.get("/download/sample.bin") as response:
            self.assertEqual(response.status_code, 503)
        drive.create_file_key()
        self.assertEqual(upload().status_code, 503)
        with self.client.get("/download/sample.bin") as response:
            self.assertEqual(response.status_code, 503)
        drive.FILE_KEY_PATH.write_bytes(backup)
        with self.client.get("/download/sample.bin") as response:
            self.assertEqual(response.data, original)
        self.client.post("/delete/sample.bin", data={"csrf": "test-csrf"})
        self.assertEqual((drive.TRASH_STORAGE / "1").read_bytes(), ciphertext)
        self.client.post("/trash/1/restore", data={"csrf": "test-csrf"})
        stored.write_bytes(ciphertext[:-1] + bytes([ciphertext[-1] ^ 1]))
        with self.client.get("/download/sample.bin") as response:
            self.assertEqual(response.status_code, 409)
            self.assertNotIn(b"private data", response.data)

    def test_shared_legacy_file_needs_baseline_and_rejects_changes(self):
        self.sign_in_session(username="admin", uid=1, role="admin")
        folder = drive.SHARED_STORAGE / "team"
        folder.mkdir()
        path = folder / "empty.txt"
        path.write_bytes(b"")
        url = "/shared/team/download/empty.txt"
        self.assertEqual(self.client.get(url).status_code, 409)
        self.assertEqual(drive.baseline_existing_files(), 1)
        with self.client.get(url) as response:
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.data, b"")
        path.write_bytes(b"changed")
        self.assertEqual(self.client.get(url).status_code, 409)

    def test_personal_files_can_be_restored_or_permanently_deleted(self):
        personal_folder = drive.STORAGE / "2"
        personal_folder.mkdir(parents=True)
        original = personal_folder / "notes.txt"
        original.write_text("private data")
        self.sign_in_session(username="reader", uid=2, role="user")

        response = self.client.post(
            "/delete/notes.txt", data={"csrf": "test-csrf"}
        )
        self.assertEqual(response.status_code, 302)
        self.assertFalse(original.exists())
        trash_page = self.client.get("/trash")
        self.assertIn(b"notes.txt", trash_page.data)
        with closing(sqlite3.connect(drive.DB_PATH)) as conn:
            trash_id = conn.execute(
                "SELECT id FROM recycle_bin WHERE filename = 'notes.txt'"
            ).fetchone()[0]

        response = self.client.post(
            f"/trash/{trash_id}/restore", data={"csrf": "test-csrf"}
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(original.read_text(), "private data")

        self.client.post("/delete/notes.txt", data={"csrf": "test-csrf"})
        with closing(sqlite3.connect(drive.DB_PATH)) as conn:
            trash_id = conn.execute(
                "SELECT id FROM recycle_bin WHERE filename = 'notes.txt'"
            ).fetchone()[0]
        response = self.client.post(
            f"/trash/{trash_id}/delete", data={"csrf": "test-csrf"}
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.client.get("/trash").status_code, 200)
        self.assertNotIn(b"notes.txt", self.client.get("/trash").data)

    def test_shared_recycle_bin_is_admin_only_and_restorable(self):
        folder = drive.SHARED_STORAGE / "Finance"
        folder.mkdir()
        original = folder / "report.txt"
        original.write_text("shared data")
        self.sign_in_session(username="admin", uid=1, role="admin")
        response = self.client.post(
            "/shared/Finance/delete/report.txt",
            data={"csrf": "test-csrf"},
        )
        self.assertEqual(response.status_code, 302)
        self.assertFalse(original.exists())
        with closing(sqlite3.connect(drive.DB_PATH)) as conn:
            trash_id = conn.execute(
                "SELECT id FROM recycle_bin WHERE filename = 'report.txt'"
            ).fetchone()[0]

        self.sign_in_session(username="reader", uid=2, role="user")
        self.assertNotIn(b"report.txt", self.client.get("/trash").data)
        self.assertEqual(
            self.client.post(
                f"/trash/{trash_id}/restore", data={"csrf": "test-csrf"}
            ).status_code,
            404,
        )
        self.assertTrue((drive.TRASH_STORAGE / str(trash_id)).is_file())

        self.sign_in_session(username="admin", uid=1, role="admin")
        response = self.client.post(
            f"/trash/{trash_id}/restore", data={"csrf": "test-csrf"}
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(original.read_text(), "shared data")

    def test_shared_files_are_private_to_workspaces(self):
        folder = drive.SHARED_STORAGE / "team"
        folder.mkdir()
        self.sign_in_session(username="admin", uid=1, role="admin")
        response = self.client.post(
            "/shared/team/upload",
            headers={"X-CSRF": "test-csrf"},
            data={"sha256": hashlib.sha256(b"shared data").hexdigest(), "files": self.encrypted_file(b"shared data", "notes.txt", "/shared/team")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)

        self.sign_in_session(username="reader", uid=2, role="user")
        self.assertEqual(self.client.get("/admin").status_code, 403)
        self.assertEqual(self.client.get("/shared/team").status_code, 403)
        response = self.client.get("/shared/team/download/notes.txt")
        self.assertEqual(response.status_code, 403)
        response.close()
        self.assertEqual(
            self.client.post(
                "/shared/team/delete/notes.txt", data={"csrf": "test-csrf"}
            ).status_code,
            403,
        )
        self.assertNotEqual((folder / "notes.txt").read_bytes(), b"shared data")

    def test_admin_mutations_require_csrf(self):
        self.sign_in_session(username="admin", uid=1, role="admin")
        self.assertEqual(
            self.client.post(
                "/admin/users",
                data={"username": "someone", "password": "long-password"},
            ).status_code,
            400,
        )

    def test_admin_can_assign_existing_user_to_a_workspace(self):
        (drive.SHARED_STORAGE / "Finance").mkdir()
        self.sign_in_session(username="admin", uid=1, role="admin")
        response = self.client.post(
            "/admin/users/2/workspace",
            data={"csrf": "test-csrf", "workspace_folder": "Finance"},
        )
        self.assertEqual(response.status_code, 302)
        with closing(sqlite3.connect(drive.DB_PATH)) as conn:
            row = conn.execute(
                "SELECT role, workspace_folder FROM users WHERE username = 'reader'"
            ).fetchone()
        self.assertEqual(row, ("workspace", "Finance"))


if __name__ == "__main__":
    unittest.main()
