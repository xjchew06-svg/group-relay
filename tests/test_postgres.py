import importlib
import importlib.util
import os
import re
import sys
import unittest
from contextlib import closing
from pathlib import Path

from database import connect_database, initialize_postgres


@unittest.skipUnless(
    os.environ.get("TEST_DATABASE_URL"),
    "需要設定 TEST_DATABASE_URL 才會執行 PostgreSQL 整合測試。",
)
class PostgresIntegrationTests(unittest.TestCase):
    @classmethod
    def restore_environment(cls):
        if cls.previous_database_url is None:
            os.environ.pop("DATABASE_URL", None)
        else:
            os.environ["DATABASE_URL"] = cls.previous_database_url
        if cls.previous_secret_key is None:
            os.environ.pop("SECRET_KEY", None)
        else:
            os.environ["SECRET_KEY"] = cls.previous_secret_key

    @classmethod
    def setUpClass(cls):
        cls.database_url = os.environ["TEST_DATABASE_URL"]
        cls.previous_database_url = os.environ.get("DATABASE_URL")
        cls.previous_secret_key = os.environ.get("SECRET_KEY")
        os.environ["DATABASE_URL"] = cls.database_url
        os.environ["SECRET_KEY"] = "postgres-integration-test-secret"

        app_path = Path(__file__).resolve().parents[1] / "app.py"
        schema_path = app_path.with_name("schema_postgres.sql")
        try:
            initialize_postgres(cls.database_url, schema_path)

            table_names = (
                "calendar_events",
                "project_invitations",
                "project_memberships",
                "meeting_responses",
                "meeting_participants",
                "meeting_slots",
                "meetings",
                "tasks",
                "members",
                "projects",
                "users",
            )
            with closing(
                connect_database(cls.database_url, app_path.with_name("unused.db"))
            ) as db:
                for table_name in table_names:
                    count = db.execute(
                        f"SELECT COUNT(*) FROM {table_name}"
                    ).fetchone()[0]
                    if count:
                        raise AssertionError(
                            f"PostgreSQL 測試資料庫不是空的："
                            f"{table_name} 有 {count} 筆資料。"
                        )

            spec = importlib.util.spec_from_file_location(
                "group_relay_postgres_test_app", app_path
            )
            cls.module = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = cls.module
            spec.loader.exec_module(cls.module)
            cls.module.app.config.update(TESTING=True, WTF_CSRF_ENABLED=True)
        except Exception:
            cls.restore_environment()
            raise

    @classmethod
    def tearDownClass(cls):
        sys.modules.pop("group_relay_postgres_test_app", None)
        try:
            with closing(
                connect_database(cls.database_url, Path("unused.db"))
            ) as db, db:
                db.execute(
                    """
                    TRUNCATE TABLE
                        calendar_events,
                        project_invitations,
                        project_memberships,
                        meeting_responses,
                        meeting_participants,
                        meeting_slots,
                        meetings,
                        tasks,
                        members,
                        projects,
                        users
                    RESTART IDENTITY CASCADE
                    """
                )
        finally:
            cls.restore_environment()

    def csrf_token(self, client, path):
        response = client.get(path, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        match = re.search(
            r'name="csrf_token" value="([^"]+)"',
            response.get_data(as_text=True),
        )
        self.assertIsNotNone(match, f"CSRF token missing from {path}")
        return match.group(1)

    def register(self, client, username):
        return client.post(
            "/register",
            data={
                "csrf_token": self.csrf_token(client, "/register"),
                "username": username,
                "password": f"correct-horse-battery-{username}",
            },
            follow_redirects=True,
        )

    def test_project_invitation_claim_and_restart_persistence(self):
        app = self.module.app
        alice = app.test_client()
        self.assertEqual(self.register(alice, "postgres-alice").status_code, 200)

        create_response = alice.post(
            "/projects/new",
            data={
                "csrf_token": self.csrf_token(alice, "/projects/new"),
                "project_name": "PostgreSQL Shared Project",
                "count": "2",
                "owner_member_index": "0",
                "member_name": ["Alice", "Bob"],
                "group": ["", ""],
                "skills": ["", ""],
            },
        )
        self.assertEqual(create_response.status_code, 302)
        project_path = create_response.headers["Location"]
        project_id = int(project_path.rsplit("/", 1)[1])

        with closing(self.module.connect_db()) as db:
            bob_member_id = db.execute(
                "SELECT id FROM members WHERE project_id = ? AND name = 'Bob'",
                (project_id,),
            ).fetchone()[0]

        invitation_response = alice.post(
            f"/projects/{project_id}/invitations",
            data={
                "csrf_token": self.csrf_token(alice, project_path),
                "member_id": str(bob_member_id),
            },
            follow_redirects=True,
        )
        invitation_match = re.search(
            r"/invites/([A-Za-z0-9_-]+)",
            invitation_response.get_data(as_text=True),
        )
        self.assertIsNotNone(invitation_match)
        invitation_path = f"/invites/{invitation_match.group(1)}"

        bob = app.test_client()
        self.assertEqual(bob.get(invitation_path).status_code, 302)
        self.assertEqual(
            self.register(bob, "postgres-bob").status_code,
            200,
        )
        accept_response = bob.post(
            invitation_path,
            data={
                "csrf_token": re.search(
                    r'name="csrf_token" value="([^"]+)"',
                    bob.get(invitation_path).get_data(as_text=True),
                ).group(1)
            },
            follow_redirects=True,
        )
        self.assertEqual(accept_response.status_code, 200)

        task_page_path = f"{project_path}/tasks"
        task_response = bob.post(
            task_page_path,
            data={
                "csrf_token": self.csrf_token(bob, task_page_path),
                "task_title": "PostgreSQL persistence task",
                "due_date": "2026-12-20",
            },
        )
        self.assertEqual(task_response.status_code, 302)
        with closing(self.module.connect_db()) as db:
            task_id = db.execute(
                """
                SELECT id FROM tasks
                WHERE project_id = ? AND title = 'PostgreSQL persistence task'
                """,
                (project_id,),
            ).fetchone()[0]

        claim_response = bob.post(
            f"/tasks/{task_id}/claim",
            data={"csrf_token": self.csrf_token(bob, project_path)},
        )
        self.assertEqual(claim_response.status_code, 302)

        charlie = app.test_client()
        self.assertEqual(
            self.register(charlie, "postgres-charlie").status_code,
            200,
        )
        self.assertEqual(charlie.get(project_path).status_code, 404)
        self.assertEqual(
            charlie.post(
                f"/tasks/{task_id}/claim",
                data={"csrf_token": self.csrf_token(charlie, "/projects")},
            ).status_code,
            404,
        )

        self.module = importlib.reload(self.module)
        restarted_app = self.module.app
        restarted_app.config.update(TESTING=True, WTF_CSRF_ENABLED=True)
        restarted_bob = restarted_app.test_client()
        login_response = restarted_bob.post(
            "/login",
            data={
                "csrf_token": self.csrf_token(restarted_bob, "/login"),
                "username": "postgres-bob",
                "password": "correct-horse-battery-postgres-bob",
            },
            follow_redirects=True,
        )
        self.assertEqual(login_response.status_code, 200)
        restarted_project = restarted_bob.get(project_path)
        self.assertEqual(restarted_project.status_code, 200)
        project_html = restarted_project.get_data(as_text=True)
        self.assertIn("PostgreSQL Shared Project", project_html)
        self.assertIn("PostgreSQL persistence task", project_html)
        self.assertIn("Bob", project_html)


if __name__ == "__main__":
    unittest.main()
