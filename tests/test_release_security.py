"""Account provisioning, release boundary and HTTP hardening regressions."""

import io
import os
import runpy
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing, contextmanager, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from werkzeug.security import check_password_hash

import prepare_student_build as packaging
import provision_instructor
from app import create_app
from audit_release_security import scan_release
from database import USERS_TABLE_SQL, get_db


ROOT = Path(__file__).resolve().parents[1]


class InstructorProvisioningTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="instructor-provisioning-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.database = self.root / "accounts.db"
        with self.connection() as db:
            db.execute(USERS_TABLE_SQL)
            db.execute("INSERT INTO users(username,password,role) VALUES ('existing.student','unchanged','student')")
            db.execute("CREATE TABLE progress (username TEXT, completed INTEGER)")
            db.execute("INSERT INTO progress VALUES ('existing.student', 1)")

    @contextmanager
    def connection(self):
        with closing(sqlite3.connect(self.database)) as db:
            with db:
                yield db

    def provision(self, *options, passwords=None):
        with patch.object(sys, "argv", ["provision_instructor.py", "--database", str(self.database), *options]), \
                patch("provision_instructor.getpass.getpass", side_effect=passwords or []) as prompt, \
                redirect_stdout(io.StringIO()) as output:
            provision_instructor.main()
            return output.getvalue(), prompt.call_count

    def users(self):
        with self.connection() as db:
            return db.execute("SELECT username,password,role FROM users ORDER BY username").fetchall()

    def test_creates_hashed_normalized_instructor_and_preserves_existing_data(self):
        password = "Chosen instructor passphrase with spaces "
        output, prompts = self.provision("--username", " Teacher.One ", passwords=[password, password])
        self.assertEqual(prompts, 2)
        student, instructor = self.users()
        self.assertEqual(student, ("existing.student", "unchanged", "student"))
        self.assertEqual((instructor[0], instructor[2]), ("teacher.one", "instructor"))
        self.assertNotEqual(instructor[1], password)
        self.assertTrue(check_password_hash(instructor[1], password))
        self.assertFalse(check_password_hash(instructor[1], password.strip()))
        self.assertNotIn(password, output)
        with self.connection() as db:
            self.assertEqual(db.execute("SELECT * FROM progress").fetchall(), [("existing.student", 1)])

    def test_rejects_duplicate_including_legacy_case_variant_without_prompting(self):
        with self.connection() as db:
            db.execute("INSERT INTO users(username,password,role) VALUES ('Instructor','preserve','student')")
        before = self.users()
        with patch("provision_instructor.getpass.getpass") as prompt:
            with self.assertRaisesRegex(SystemExit, "already exists"):
                self.provision()
            prompt.assert_not_called()
        self.assertEqual(self.users(), before)

    def test_rejects_invalid_username_password_or_confirmation_without_changes(self):
        before = self.users()
        for username in ("abc", "1teacher", "teacher;drop table users", "x" * 33):
            with self.subTest(username=username), self.assertRaisesRegex(SystemExit, "username"):
                self.provision("--username", username)
        for passwords in (["short", "short"], [" " * 20, " " * 20],
                          ["passwordpassword", "passwordpassword"], ["x" * 129, "x" * 129],
                          ["Valid long passphrase", "Different passphrase"]):
            with self.subTest(passwords=passwords), self.assertRaises(SystemExit):
                self.provision(passwords=passwords)
        self.assertEqual(self.users(), before)

    def test_missing_database_is_not_created(self):
        self.database = self.root / "missing.db"
        with self.assertRaisesRegex(SystemExit, "Database not found"):
            self.provision()
        self.assertFalse(self.database.exists())

    def test_account_created_during_prompt_is_not_overwritten(self):
        def prompt(_message):
            with self.connection() as db:
                db.execute("INSERT OR IGNORE INTO users(username,password,role) VALUES ('INSTRUCTOR','race-winner','student')")
            return "Chosen instructor passphrase"
        with patch.object(sys, "argv", ["provision_instructor.py", "--database", str(self.database)]), \
                patch("provision_instructor.getpass.getpass", side_effect=prompt):
            with self.assertRaisesRegex(SystemExit, "already exists"):
                provision_instructor.main()
        self.assertIn(("INSTRUCTOR", "race-winner", "student"), self.users())


class ReleaseArtifactTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="release-security-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_packaging_excludes_sensitive_paths_but_keeps_evidence_and_template(self):
        prohibited = (
            "private/solutions.json", "instructor_private/rubric.py", "instructor_build/source.py",
            "reports/result.pdf", "student_exports/students.csv", "certificate_exports/student.pdf",
            "nested/backup.ZIP", "backup.7z", "backup.rar", "nested/main.DB", "main.sqlite",
            "main.sqlite3", "main.db-wal", "main.db-shm", "nested/.env", ".env.production",
            ".env.example", "deploy/black-falcon.env", "tls.pem", "tls.key", "tls.p12", "tls.pfx",
            "nested/solutions.json", "certificate_preview.pdf", "student_build/app.py",
        )
        allowed = ("app.py", "evidence/case/events.log", "investigations/case.json",
                   "certificate_templates/certificate_of_completion.docx", "deploy/black-falcon.env.example")
        for relative in (*prohibited, *allowed):
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"fixture")
        output = self.root / "black_falcon_student_build"
        with patch.object(packaging, "PROJECT_ROOT", self.root), patch.object(packaging, "OUTPUT_DIR", output):
            packaging.copy_project()
            packaging.ensure_runtime_directories()
        for relative in prohibited:
            self.assertFalse((output / relative).exists(), relative)
        for relative in allowed:
            self.assertEqual((output / relative).read_bytes(), b"fixture", relative)
        self.assertEqual(scan_release(output), [])

    def test_scanner_detects_nested_artifacts_and_secrets_across_chunk_boundary(self):
        for relative in ("nested/private/rubric.txt", "reports/report.txt", "nested/.env.local",
                         "nested/archive.ZIP", "nested/state.db-wal", "student_exports/export.csv"):
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"fixture")
        secret = b"Analyst@" + b"123"
        (self.root / "source.txt").write_bytes(b"a" * (64 * 1024 - 4) + secret)
        (self.root / "key.txt").write_bytes(b"-----BEGIN " + b"OPENSSH PRIVATE KEY-----")
        (self.root / "renamed-data.bin").write_bytes(b"SQLite format 3\x00")
        findings = scan_release(self.root)
        labels = {label for _, label in findings}
        self.assertTrue({"Prohibited directory", "Prohibited file", "Known default credential",
                         "Private key", "SQLite database content"} <= labels)
        self.assertNotIn(secret.decode(), repr(findings))

    def test_missing_build_fails_cli_instead_of_passing_empty_scan(self):
        result = subprocess.run([sys.executable, "-B", str(ROOT / "audit_release_security.py"),
                                 str(self.root / "missing")], capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 1)
        self.assertIn("Build directory not found", result.stdout)

    def test_links_are_rejected_before_copying_or_reading_targets(self):
        linked = self.root / "linked.txt"
        linked.write_text("fixture", encoding="utf-8")
        output = self.root / "student_build"
        with patch.object(packaging, "PROJECT_ROOT", self.root), patch.object(packaging, "OUTPUT_DIR", output), \
                patch.object(packaging, "is_link", side_effect=lambda path: path == linked):
            with self.assertRaisesRegex(RuntimeError, "Symbolic link"):
                packaging.copy_project()
        with patch("audit_release_security.is_link", side_effect=lambda path: path == linked):
            self.assertIn(("linked.txt", "Symbolic link or junction"), scan_release(self.root))
        self.assertFalse((output / "linked.txt").exists())

    def test_unsafe_output_cannot_remove_project_or_ancestor(self):
        for output in (self.root, self.root.parent, self.root / "important-data"):
            with self.subTest(output=output), patch.object(packaging, "PROJECT_ROOT", self.root), \
                    patch.object(packaging, "OUTPUT_DIR", output), patch.object(packaging.shutil, "rmtree") as remove:
                with self.assertRaisesRegex(RuntimeError, "Unsafe release output"):
                    packaging.copy_project()
                remove.assert_not_called()


class WebSecurityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="web-security-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.config = {"TESTING": True, "SECRET_KEY": "security-test-secret",
                       "SESSION_COOKIE_SECURE": False, "TRUSTED_HOSTS": ["localhost", "127.0.0.1"],
                       "DATABASE_DIR": str(self.root), "DATABASE_PATH": str(self.root / "main.db"),
                       "SOC_FEATURE_DATABASE_PATH": str(self.root / "features.db"),
                       "LOG_DIR": str(self.root), "LOG_FILE": str(self.root / "test.log")}
        self.app = create_app(self.config)
        self.addCleanup(self.close_logging)
        self.client = self.app.test_client()

    def close_logging(self):
        for handler in list(self.app.logger.handlers):
            if getattr(handler, "baseFilename", "").startswith(str(self.root)):
                self.app.logger.removeHandler(handler)
                handler.close()

    def test_fresh_and_repeated_startup_leave_users_empty(self):
        for app in (self.app, create_app(self.config)):
            with app.app_context():
                self.assertEqual(get_db().execute("SELECT COUNT(*) FROM users").fetchone()[0], 0)

    def test_headers_apply_to_public_authenticated_and_error_responses(self):
        for path in ("/login", "/no-such-page", "/static/css/style.css"):
            response = self.client.get(path)
            self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
            self.assertEqual(response.headers["Referrer-Policy"], "strict-origin-when-cross-origin")
            self.assertEqual(response.headers["X-Frame-Options"], "SAMEORIGIN")
            response.close()
        with self.client.session_transaction() as state:
            state.update(logged_in=True, username="test.student", role="student")
        for path in ("/levels", "/no-such-page", "/static/css/style.css"):
            with self.client.get(path) as response:
                self.assertEqual(response.headers["Cache-Control"], "private, no-store")

    def test_untrusted_hosts_rejected_and_configured_hosts_accepted(self):
        self.assertEqual(self.client.get("/login", base_url="http://attacker.example").status_code, 400)
        self.app.config["TRUSTED_HOSTS"] = ["training.example"]
        self.assertEqual(self.client.get("/login", base_url="http://training.example").status_code, 200)

    def test_cookie_flags_and_environment_configuration(self):
        self.app.config["SESSION_COOKIE_SECURE"] = True
        cookie = self.client.get("/register", base_url="https://localhost").headers["Set-Cookie"]
        for flag in ("Secure", "HttpOnly", "SameSite=Lax"):
            self.assertIn(flag, cookie)
        with patch.dict(os.environ, {}, clear=True):
            config = runpy.run_path(str(ROOT / "config.py"))["Config"]
            self.assertFalse(config.SESSION_COOKIE_SECURE)
            self.assertEqual(config.TRUSTED_HOSTS, ["localhost", "127.0.0.1"])
        with patch.dict(os.environ, {"BLACK_FALCON_HTTPS": "1",
                                     "BLACK_FALCON_TRUSTED_HOSTS": " training.example, 127.0.0.1, ,"}):
            config = runpy.run_path(str(ROOT / "config.py"))["Config"]
            self.assertTrue(config.SESSION_COOKIE_SECURE)
            self.assertEqual(config.TRUSTED_HOSTS, ["training.example", "127.0.0.1"])


if __name__ == "__main__":
    unittest.main()
