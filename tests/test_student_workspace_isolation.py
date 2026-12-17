"""Independent student workspaces, activity, report status and legacy preservation."""

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from flask import session

from app import create_app
from database import get_db
from level_config import get_all_cases
from models import mark_completed
from soc_features import (
    get_feature_db, get_report_status, record_incorrect_attempt,
    student_feature_database_path,
)


CASE = "BF-2026-001"


class StudentWorkspaceIsolationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="student-workspaces-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        evidence = self.root / "evidence"
        evidence.mkdir()
        (evidence / "events.log").write_text("Workspace test evidence", encoding="utf-8")
        self.config = {
            "TESTING": True, "SECRET_KEY": "workspace-test-secret",
            "DATABASE_DIR": str(self.root), "DATABASE_PATH": str(self.root / "main.db"),
            "SOC_FEATURE_DATABASE_PATH": str(self.root / "features.db"),
            "LOG_DIR": str(self.root), "LOG_FILE": str(self.root / "app.log"),
            "EVIDENCE_DIR": str(evidence), "EVIDENCE_FOLDER": str(evidence),
        }
        self.app = create_app(self.config)
        self.addCleanup(self.close_logging)
        self.alice = self.make_client("alice")
        self.bob = self.make_client("bob")

    def close_logging(self):
        for handler in list(self.app.logger.handlers):
            if getattr(handler, "baseFilename", "").startswith(str(self.root)):
                self.app.logger.removeHandler(handler)
                handler.close()

    def make_client(self, username):
        client = self.app.test_client()
        with client.session_transaction() as state:
            state.update(logged_in=True, username=username, role="student")
        return client

    def workspace_rows(self, username, table):
        with self.app.test_request_context():
            session.update(logged_in=True, username=username)
            get_report_status()  # Initialize this workspace before inspecting it.
            with get_feature_db() as db:
                return [dict(row) for row in db.execute("SELECT * FROM " + table + " ORDER BY id")]

    def complete_cases(self, username):
        with self.app.app_context():
            for case_id in get_all_cases():
                mark_completed(username, case_id)

    def add_ioc(self, client, value):
        response = client.post("/soc/iocs", data={
            "ioc_type": "IPv4", "ioc_value": value, "case_id": CASE,
            "description": "Private investigation indicator",
        })
        self.assertEqual(response.status_code, 302)

    def test_notes_are_private_and_persist_after_application_restart(self):
        self.assertEqual(self.alice.post("/soc/notes/" + CASE, data={"note_text": "Alice-only investigation"}).status_code, 302)
        self.assertNotIn(b"Alice-only investigation", self.bob.get("/soc/notes/" + CASE).data)
        self.bob.post("/soc/notes/" + CASE, data={"note_text": "Bob-only investigation"})
        self.assertNotIn(b"Bob-only investigation", self.alice.get("/soc/notes/" + CASE).data)
        self.app = create_app(self.config)
        for username, own, other in (("alice", b"Alice-only investigation", b"Bob-only investigation"),
                                     ("bob", b"Bob-only investigation", b"Alice-only investigation")):
            page = self.make_client(username).get("/soc/notes/" + CASE + "?username=" + ("bob" if username == "alice" else "alice"))
            self.assertIn(own, page.data)
            self.assertNotIn(other, page.data)

    def test_ioc_notebooks_duplicates_and_deletion_are_independent(self):
        self.add_ioc(self.alice, "198.51.100.1")
        self.add_ioc(self.alice, "198.51.100.2")
        self.assertNotIn(b"198.51.100.1", self.bob.get("/soc/iocs").data)
        self.add_ioc(self.bob, "198.51.100.1")
        alice_rows = self.workspace_rows("alice", "analyst_iocs")
        alice_second_id = alice_rows[1]["id"]
        self.assertEqual(self.bob.post(f"/soc/iocs/delete/{alice_second_id}").status_code, 302)
        self.assertEqual(self.workspace_rows("alice", "analyst_iocs"), alice_rows)
        self.assertEqual(len(self.workspace_rows("bob", "analyst_iocs")), 1)
        self.alice.post(f"/soc/iocs/delete/{alice_rows[0]['id']}")
        self.assertEqual(len(self.workspace_rows("bob", "analyst_iocs")), 1)

    def test_report_submission_and_certificate_initialization_are_personal(self):
        self.complete_cases("alice")
        self.assertEqual(self.alice.post("/soc/report").status_code, 302)
        self.complete_cases("bob")
        # The certificate route is outside the workspace blueprint and must
        # initialize Bob's database without inheriting Alice's submitted report.
        page = self.bob.get("/soc/final/certificate")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Certificate Locked", page.data)
        self.assertEqual(self.workspace_rows("alice", "report_submissions")[0]["submitted"], 1)
        self.assertEqual(self.workspace_rows("bob", "report_submissions")[0]["submitted"], 0)
        self.bob.post("/soc/report")
        self.assertEqual(self.workspace_rows("bob", "report_submissions")[0]["submitted"], 1)

    def test_reset_removes_only_current_students_workspace_and_case_progress(self):
        for username, client in (("alice", self.alice), ("bob", self.bob)):
            client.post("/soc/notes/" + CASE, data={"note_text": username + " private note"})
            self.add_ioc(client, "198.51.100.1")
            client.get("/soc/evidence", query_string={"path": "events.log", "case_id": CASE})
            self.complete_cases(username)
            client.post("/soc/report")
            with self.app.test_request_context():
                session.update(logged_in=True, username=username)
                record_incorrect_attempt(CASE)
        tables = ("investigation_notes", "analyst_iocs", "evidence_views", "incorrect_attempts", "report_submissions")
        before = {table: self.workspace_rows("bob", table) for table in tables}
        self.assertEqual(self.alice.post("/soc/reset-features").status_code, 302)
        for table in tables:
            self.assertEqual(self.workspace_rows("bob", table), before[table], table)
            if table != "report_submissions":
                self.assertEqual(self.workspace_rows("alice", table), [], table)
        self.assertEqual(self.workspace_rows("alice", "report_submissions")[0]["submitted"], 0)
        with self.app.app_context():
            rows = get_db().execute("SELECT username, COUNT(*) FROM progress GROUP BY username").fetchall()
            self.assertEqual([tuple(row) for row in rows], [("bob", 15)])

    def test_evidence_activity_attempts_and_analyst_profiles_are_private(self):
        # Incorrect flags can be the first request to create a workspace.
        with self.app.test_request_context():
            session.update(logged_in=True, username="alice")
            record_incorrect_attempt(CASE)
        response = self.alice.get("/soc/evidence", query_string={"path": "events.log", "case_id": CASE})
        self.assertEqual(response.status_code, 200)
        self.alice.post("/soc/profile", data={"analyst_name": "Private Alice Identity"})
        for table in ("evidence_views", "incorrect_attempts"):
            self.assertEqual(len(self.workspace_rows("alice", table)), 1)
            self.assertEqual(self.workspace_rows("bob", table), [])
        self.assertEqual(self.workspace_rows("alice", "analyst_profile")[0]["analyst_name"], "Private Alice Identity")
        self.assertEqual(self.workspace_rows("bob", "analyst_profile")[0]["analyst_name"], "SOC Analyst")
        self.assertNotIn(b"Private Alice Identity", self.bob.get("/soc/dashboard").data)

    def test_shared_legacy_database_is_preserved_and_never_copied_to_students(self):
        with self.app.app_context(), get_feature_db() as db:
            db.execute("INSERT INTO investigation_notes(case_id,note_text,updated_at) VALUES (?, 'Legacy private note', 'original')", (CASE,))
            db.execute("UPDATE report_submissions SET submitted=1 WHERE id=1")
        base = self.root / "features.db"
        original = base.read_bytes()
        for username, client in (("alice", self.alice), ("bob", self.bob)):
            self.assertNotIn(b"Legacy private note", client.get("/soc/notes/" + CASE).data)
            self.assertEqual(self.workspace_rows(username, "report_submissions")[0]["submitted"], 0)
            client.post("/soc/reset-features")
        self.assertEqual(base.read_bytes(), original)
        with closing(sqlite3.connect(base)) as db:
            self.assertEqual(db.execute("SELECT note_text FROM investigation_notes").fetchone()[0], "Legacy private note")

    def test_legacy_or_malformed_sessions_cannot_access_workspace(self):
        invalid = ({}, {"username": "alice"}, {"analyst_logged_in": True}, {"user_id": 1},
                   {"analyst": "alice"}, {"logged_in": "true", "username": "alice"},
                   {"logged_in": 1, "username": "alice"}, {"logged_in": False, "username": "alice"},
                   {"logged_in": True}, {"logged_in": True, "username": " "},
                   {"logged_in": True, "username": ["alice"]})
        for state in invalid:
            with self.subTest(state=state):
                client = self.app.test_client()
                with client.session_transaction() as current:
                    current.update(state)
                for path in ("/soc/dashboard", "/soc/notes/" + CASE, "/soc/iocs", "/level-completed/beginner"):
                    response = client.get(path)
                    self.assertEqual(response.status_code, 302, path)
                    self.assertTrue(response.location.endswith("/login"))
                for path in ("/soc/notes/" + CASE, "/soc/profile", "/soc/reset-features", "/soc/report", "/soc/iocs/delete/1"):
                    self.assertEqual(client.post(path).status_code, 302, path)
        self.assertFalse((self.root / "features_students").exists())

    def test_workspace_paths_are_stable_safe_and_use_base_only_without_valid_student(self):
        base = str(self.root / "features.db")
        with self.app.app_context():
            self.assertEqual(student_feature_database_path(), base)
        with self.app.test_request_context():
            session.update(logged_in=True, username=" ../Alice ")
            first = Path(student_feature_database_path())
            self.assertEqual(first.parent, self.root / "features_students")
            self.assertRegex(first.name, r"^[0-9a-f]{64}\.sqlite3$")
            session["username"] = "../alice"
            self.assertEqual(student_feature_database_path(), str(first))
            session["username"] = "bob"
            self.assertNotEqual(student_feature_database_path(), str(first))
            session["logged_in"] = False
            self.assertEqual(student_feature_database_path(), base)


if __name__ == "__main__":
    unittest.main()
