import importlib
import importlib.util
import os
import re
import sys
import unittest
from uuid import uuid4
from contextlib import closing
from pathlib import Path

from werkzeug.security import generate_password_hash

from database import connect_database, initialize_postgres


@unittest.skipUnless(
    os.environ.get("TEST_DATABASE_URL"),
    "需要設定 TEST_DATABASE_URL 才會執行 PostgreSQL 整合測試。",
)
class PostgresIntegrationTests(unittest.TestCase):
    @classmethod
    def unique_username(cls, prefix):
        suffix_length = 32 - len(prefix) - 1
        username = f"{prefix}-{uuid4().hex[:suffix_length]}"
        if not re.fullmatch(r"[a-z0-9_.-]{3,32}", username):
            raise AssertionError(f"Invalid test username: {username}")
        return username

    @classmethod
    def cleanup_test_resources(cls):
        if not hasattr(cls, "database_url"):
            return
        project_ids = list(cls.created_project_ids)
        usernames = list(cls.created_usernames)
        if not project_ids and not usernames:
            return

        with closing(
            connect_database(cls.database_url, Path("unused.db"))
        ) as db, db:
            def table_exists(table_name):
                return db.execute(
                    """
                    SELECT EXISTS (
                        SELECT 1
                        FROM information_schema.tables
                        WHERE table_schema = current_schema()
                            AND table_name = ?
                    )
                    """,
                    (table_name,),
                ).fetchone()[0]

            for project_id in project_ids:
                if (
                    table_exists("meeting_responses")
                    and table_exists("meeting_slots")
                    and table_exists("meetings")
                ):
                    db.execute(
                        """
                        DELETE FROM meeting_responses
                        WHERE slot_id IN (
                            SELECT meeting_slots.id
                            FROM meeting_slots
                            JOIN meetings ON meetings.id = meeting_slots.meeting_id
                            WHERE meetings.project_id = ?
                        )
                        """,
                        (project_id,),
                    )
                if table_exists("meeting_participants") and table_exists("meetings"):
                    db.execute(
                        """
                        DELETE FROM meeting_participants
                        WHERE meeting_id IN (
                            SELECT id FROM meetings WHERE project_id = ?
                        )
                        """,
                        (project_id,),
                    )
                if table_exists("meeting_slots") and table_exists("meetings"):
                    db.execute(
                        """
                        DELETE FROM meeting_slots
                        WHERE meeting_id IN (
                            SELECT id FROM meetings WHERE project_id = ?
                        )
                        """,
                        (project_id,),
                    )
                if table_exists("meetings"):
                    db.execute(
                        "DELETE FROM meetings WHERE project_id = ?",
                        (project_id,),
                    )
                if table_exists("project_invitations"):
                    db.execute(
                        "DELETE FROM project_invitations WHERE project_id = ?",
                        (project_id,),
                    )
                if table_exists("project_memberships"):
                    db.execute(
                        "DELETE FROM project_memberships WHERE project_id = ?",
                        (project_id,),
                    )
                if table_exists("calendar_events"):
                    db.execute(
                        "DELETE FROM calendar_events WHERE project_id = ?",
                        (project_id,),
                    )
                if table_exists("tasks"):
                    db.execute(
                        "DELETE FROM tasks WHERE project_id = ?",
                        (project_id,),
                    )
                if table_exists("members"):
                    db.execute(
                        "DELETE FROM members WHERE project_id = ?",
                        (project_id,),
                    )
                if table_exists("projects"):
                    db.execute(
                        "DELETE FROM projects WHERE id = ?",
                        (project_id,),
                    )
            if usernames and table_exists("users"):
                placeholders = ", ".join(["?"] * len(usernames))
                db.execute(
                    f"DELETE FROM users WHERE username IN ({placeholders})",
                    usernames,
                )

        cls.created_project_ids.clear()
        cls.created_usernames.clear()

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
    def load_app_module(cls, app_path):
        spec = importlib.util.spec_from_file_location(
            "group_relay_postgres_test_app",
            app_path,
        )
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        return module

    @classmethod
    def setUpClass(cls):
        cls.created_project_ids = []
        cls.created_usernames = []
        cls.database_url = os.environ["TEST_DATABASE_URL"]
        cls.previous_database_url = os.environ.get("DATABASE_URL")
        cls.previous_secret_key = os.environ.get("SECRET_KEY")
        os.environ["DATABASE_URL"] = cls.database_url
        os.environ["SECRET_KEY"] = "postgres-integration-test-secret"

        app_path = Path(__file__).resolve().parents[1] / "app.py"
        schema_path = app_path.with_name("schema_postgres.sql")
        try:
            cls.migration_username = cls.unique_username(
                "postgres-migration-owner"
            )
            cls.migration_password = (
                f"correct-horse-battery-{cls.migration_username}"
            )
            with closing(
                connect_database(cls.database_url, app_path.with_name("unused.db"))
            ) as db, db:
                db.execute(
                    """
                    CREATE TABLE IF NOT EXISTS users (
                        id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                        username TEXT NOT NULL UNIQUE,
                        password_hash TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    )
                    """
                )
                db.execute(
                    """
                    CREATE TABLE IF NOT EXISTS projects (
                        id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                        name TEXT NOT NULL
                    )
                    """
                )
                db.execute(
                    """
                    CREATE TABLE IF NOT EXISTS members (
                        id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                        project_id BIGINT NOT NULL REFERENCES projects(id),
                        name TEXT NOT NULL,
                        group_name TEXT NOT NULL,
                        skills TEXT NOT NULL
                    )
                    """
                )
                db.execute(
                    """
                    CREATE TABLE IF NOT EXISTS tasks (
                        id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                        project_id BIGINT NOT NULL REFERENCES projects(id),
                        title TEXT NOT NULL,
                        due_date TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT '待認領',
                        owner_id BIGINT REFERENCES members(id),
                        submission_url TEXT,
                        reviewer_id BIGINT REFERENCES members(id),
                        return_reason TEXT
                    )
                    """
                )
                db.execute(
                    """
                    CREATE TABLE IF NOT EXISTS project_memberships (
                        project_id BIGINT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                        user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        member_id BIGINT NOT NULL REFERENCES members(id) ON DELETE CASCADE,
                        role TEXT NOT NULL CHECK (role IN ('owner', 'member')),
                        PRIMARY KEY (project_id, user_id),
                        UNIQUE (project_id, member_id)
                    )
                    """
                )
                user_result = db.execute(
                    """
                    INSERT INTO users (username, password_hash, created_at)
                    VALUES (?, ?, ?)
                    RETURNING id
                    """,
                    (
                        cls.migration_username,
                        generate_password_hash(cls.migration_password),
                        "2026-12-01T00:00:00+00:00",
                    ),
                )
                cls.legacy_user_id = user_result.fetchone()[0]
                user_result.close()
                cls.created_usernames.append(cls.migration_username)
                project_result = db.execute(
                    "INSERT INTO projects (name) VALUES (?) RETURNING id",
                    ("Legacy PostgreSQL Project",),
                )
                cls.legacy_project_id = project_result.fetchone()[0]
                project_result.close()
                cls.created_project_ids.append(cls.legacy_project_id)
                member_result = db.execute(
                    """
                    INSERT INTO members (project_id, name, group_name, skills)
                    VALUES (?, ?, ?, ?) RETURNING id
                    """,
                    (cls.legacy_project_id, "Legacy Owner", "", ""),
                )
                cls.legacy_member_id = member_result.fetchone()[0]
                member_result.close()
                db.execute(
                    """
                    INSERT INTO project_memberships
                        (project_id, user_id, member_id, role)
                    VALUES (?, ?, ?, 'owner')
                    """,
                    (
                        cls.legacy_project_id,
                        cls.legacy_user_id,
                        cls.legacy_member_id,
                    ),
                )
                legacy_task_result = db.execute(
                    """
                    INSERT INTO tasks (project_id, title, due_date)
                    VALUES (?, ?, ?) RETURNING id
                    """,
                    (
                        cls.legacy_project_id,
                        "Legacy date-only task",
                        "2026-12-20",
                    ),
                )
                cls.legacy_task_id = legacy_task_result.fetchone()[0]
                legacy_task_result.close()

            initialize_postgres(cls.database_url, schema_path)
            initialize_postgres(cls.database_url, schema_path)

            cls.module = cls.load_app_module(app_path)
            cls.module.app.config.update(TESTING=True, WTF_CSRF_ENABLED=True)
        except Exception:
            cls.cleanup_test_resources()
            cls.restore_environment()
            raise

    @classmethod
    def tearDownClass(cls):
        sys.modules.pop("group_relay_postgres_test_app", None)
        cls.restore_environment()

    def tearDown(self):
        self.cleanup_test_resources()

    def csrf_token(self, client, path):
        response = client.get(path, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        match = re.search(
            r'name="csrf_token" value="([^"]+)"',
            response.get_data(as_text=True),
        )
        self.assertIsNotNone(match, f"CSRF token missing from {path}")
        return match.group(1)

    def register(
        self,
        client,
        username,
        expected_path="/dashboard",
        theme="blue",
    ):
        self.created_usernames.append(username)
        response = client.post(
            "/register",
            data={
                "csrf_token": self.csrf_token(client, "/register"),
                "username": username,
                "password": f"correct-horse-battery-{username}",
                "theme": theme,
            },
            follow_redirects=True,
        )
        response_html = response.get_data(as_text=True)
        validation_match = re.search(
            r'<p role="alert">([^<]+)</p>',
            response_html,
        )
        validation_reason = (
            validation_match.group(1) if validation_match else response_html
        )
        self.assertEqual(
            response.request.path,
            expected_path,
            f"Registration failed: {validation_reason}",
        )
        return response

    def test_legacy_schema_migration_and_calendar_items(self):
        app = self.module.app
        legacy_owner = app.test_client()
        login_response = legacy_owner.post(
            "/login",
            data={
                "csrf_token": self.csrf_token(legacy_owner, "/login"),
                "username": self.migration_username,
                "password": self.migration_password,
            },
            follow_redirects=True,
        )
        self.assertEqual(login_response.status_code, 200)
        self.assertIn(
            "--color-primary: #2563EB",
            login_response.get_data(as_text=True),
        )

        project_path = f"/projects/{self.legacy_project_id}"
        calendar_path = f"{project_path}/calendar"
        calendar_html = legacy_owner.get(
            f"{calendar_path}?month=2026-12"
        ).get_data(as_text=True)
        self.assertIn("Legacy date-only task", calendar_html)
        self.assertIn("日期", calendar_html)

        csrf_token = self.csrf_token(legacy_owner, calendar_path)
        schedule_response = legacy_owner.post(
            f"{project_path}/calendar/items",
            data={
                "csrf_token": csrf_token,
                "kind": "schedule",
                "title": "PostgreSQL migration schedule",
                "event_date": "2026-12-21",
                "is_all_day": "1",
                "month": "2026-12",
                "member_id": "",
            },
        )
        self.assertEqual(schedule_response.status_code, 302)

        todo_response = legacy_owner.post(
            f"{project_path}/calendar/items",
            data={
                "csrf_token": csrf_token,
                "kind": "task",
                "title": "PostgreSQL timed todo",
                "event_date": "2026-12-22",
                "due_time": "14:30",
                "owner_id": str(self.legacy_member_id),
                "month": "2026-12",
                "member_id": "",
            },
        )
        self.assertEqual(todo_response.status_code, 302)

        with closing(self.module.connect_db()) as db:
            legacy_task = db.execute(
                """
                SELECT title, due_date, due_time
                FROM tasks WHERE id = ?
                """,
                (self.legacy_task_id,),
            ).fetchone()
            schedule = db.execute(
                """
                SELECT title, event_date, is_all_day
                FROM calendar_events
                WHERE project_id = ? AND title = ?
                """,
                (
                    self.legacy_project_id,
                    "PostgreSQL migration schedule",
                ),
            ).fetchone()
            todo = db.execute(
                """
                SELECT title, due_date, due_time, owner_id
                FROM tasks
                WHERE project_id = ? AND title = ?
                """,
                (self.legacy_project_id, "PostgreSQL timed todo"),
            ).fetchone()

        self.assertEqual(
            dict(legacy_task),
            {
                "title": "Legacy date-only task",
                "due_date": "2026-12-20",
                "due_time": None,
            },
        )
        self.assertEqual(
            dict(schedule),
            {
                "title": "PostgreSQL migration schedule",
                "event_date": "2026-12-21",
                "is_all_day": 1,
            },
        )
        self.assertEqual(
            dict(todo),
            {
                "title": "PostgreSQL timed todo",
                "due_date": "2026-12-22",
                "due_time": "14:30",
                "owner_id": self.legacy_member_id,
            },
        )

        initialize_postgres(self.database_url, Path(__file__).resolve().parents[1] / "schema_postgres.sql")
        with closing(self.module.connect_db()) as db:
            self.assertEqual(
                db.execute(
                    "SELECT title FROM tasks WHERE id = ?",
                    (self.legacy_task_id,),
                ).fetchone()[0],
                "Legacy date-only task",
            )
            self.assertEqual(
                db.execute(
                    "SELECT theme FROM users WHERE id = ?",
                    (self.legacy_user_id,),
                ).fetchone()[0],
                "blue",
            )
            self.assertEqual(
                db.execute(
                    "SELECT theme FROM users WHERE id = ?",
                    (self.legacy_user_id,),
                ).fetchone()[0],
                "blue",
            )

    def test_project_invitation_claim_and_restart_persistence(self):
        app = self.module.app
        alice_username = self.unique_username("postgres-alice")
        bob_username = self.unique_username("postgres-bob")
        charlie_username = self.unique_username("postgres-charlie")
        alice = app.test_client()
        self.assertEqual(
            self.register(alice, alice_username, theme="purple").status_code,
            200,
        )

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
        self.created_project_ids.append(project_id)

        with closing(self.module.connect_db()) as db:
            bob_member_id = db.execute(
                "SELECT id FROM members WHERE project_id = ? AND name = 'Bob'",
                (project_id,),
            ).fetchone()[0]
            alice_theme = db.execute(
                "SELECT theme FROM users WHERE username = ?",
                (alice_username,),
            ).fetchone()[0]
        self.assertEqual(alice_theme, "purple")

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
        bob_registration = self.register(
            bob,
            bob_username,
            expected_path=invitation_path,
        )
        self.assertEqual(bob_registration.status_code, 200)
        self.assertIn(
            "接受專案邀請",
            bob_registration.get_data(as_text=True),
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

        alice_relogin = app.test_client()
        alice_login_response = alice_relogin.post(
            "/login",
            data={
                "csrf_token": self.csrf_token(alice_relogin, "/login"),
                "username": alice_username,
                "password": f"correct-horse-battery-{alice_username}",
            },
            follow_redirects=True,
        )
        self.assertEqual(alice_login_response.request.path, "/dashboard")
        self.assertIn(
            "--color-primary: #6a3a7a",
            alice_login_response.get_data(as_text=True),
        )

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
            self.register(charlie, charlie_username).status_code,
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

        app_path = Path(__file__).resolve().parents[1] / "app.py"
        restarted_module = self.load_app_module(app_path)
        restarted_app = restarted_module.app
        restarted_app.config.update(TESTING=True, WTF_CSRF_ENABLED=True)
        restarted_bob = restarted_app.test_client()
        login_response = restarted_bob.post(
            "/login",
            data={
                "csrf_token": self.csrf_token(restarted_bob, "/login"),
                "username": bob_username,
                "password": f"correct-horse-battery-{bob_username}",
            },
            follow_redirects=True,
        )
        self.assertEqual(login_response.status_code, 200)
        restarted_project = restarted_bob.get(project_path)
        self.assertEqual(restarted_project.status_code, 200)
        project_html = restarted_project.get_data(as_text=True)
        self.assertIn("PostgreSQL Shared Project", project_html)
        restarted_tasks = restarted_bob.get(task_page_path)
        self.assertEqual(restarted_tasks.status_code, 200)
        task_html = restarted_tasks.get_data(as_text=True)
        task_card_match = re.search(
            rf'<article class="task-card" id="task-{task_id}"[^>]*>\s*'
            r'<h3>PostgreSQL persistence task</h3>(.*?)</article>',
            task_html,
            re.DOTALL,
        )
        self.assertIsNotNone(task_card_match)
        task_card = task_card_match.group(1)
        self.assertRegex(
            task_card,
            r"<dt>負責人</dt>\s*<dd>Bob</dd>",
        )


if __name__ == "__main__":
    unittest.main()
