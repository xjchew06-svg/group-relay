import importlib.util
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path


class AuthAccessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory(prefix="group-relay-auth-")
        temp_path = Path(cls.temp_dir.name)
        app_path = temp_path / "app.py"
        shutil.copy2(Path(__file__).resolve().parents[1] / "app.py", app_path)
        database_path = temp_path / "group_relay.db"
        with closing(sqlite3.connect(database_path)) as db, db:
            db.execute(
                "CREATE TABLE projects (id INTEGER PRIMARY KEY, name TEXT NOT NULL)"
            )
            db.execute(
                """
                CREATE TABLE members (
                    id INTEGER PRIMARY KEY,
                    project_id INTEGER NOT NULL,
                    name TEXT NOT NULL,
                    group_name TEXT NOT NULL,
                    skills TEXT NOT NULL
                )
                """
            )
            db.execute(
                """
                CREATE TABLE tasks (
                    id INTEGER PRIMARY KEY,
                    project_id INTEGER NOT NULL,
                    title TEXT NOT NULL,
                    due_date TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT '待認領'
                )
                """
            )
            cls.legacy_project_id = db.execute(
                "INSERT INTO projects (name) VALUES ('Legacy Unassigned')"
            ).lastrowid
            db.execute(
                """
                INSERT INTO members (project_id, name, group_name, skills)
                VALUES (?, 'Old member', '', '')
                """,
                (cls.legacy_project_id,),
            )
            db.execute(
                """
                INSERT INTO tasks (project_id, title, due_date)
                VALUES (?, 'Old task', '2026-12-20')
                """,
                (cls.legacy_project_id,),
            )

        cls.previous_secret_key = os.environ.get("SECRET_KEY")
        os.environ["SECRET_KEY"] = "isolated-test-secret"
        spec = importlib.util.spec_from_file_location(
            "group_relay_auth_test_app", app_path
        )
        cls.module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = cls.module
        spec.loader.exec_module(cls.module)
        cls.module.app.config.update(TESTING=True, WTF_CSRF_ENABLED=True)

    @classmethod
    def tearDownClass(cls):
        sys.modules.pop("group_relay_auth_test_app", None)
        if cls.previous_secret_key is None:
            os.environ.pop("SECRET_KEY", None)
        else:
            os.environ["SECRET_KEY"] = cls.previous_secret_key
        cls.temp_dir.cleanup()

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

    def create_project(self, client, project_name, members):
        response = client.post(
            "/projects/new",
            data={
                "csrf_token": self.csrf_token(client, "/projects/new"),
                "project_name": project_name,
                "count": str(len(members)),
                "owner_member_index": "0",
                "member_name": members,
                "group": [""] * len(members),
                "skills": [""] * len(members),
            },
        )
        self.assertEqual(response.status_code, 302)
        project_path = response.headers["Location"]
        return project_path, int(project_path.rsplit("/", 1)[1])

    def test_calendar_item_crud_and_task_sharing(self):
        app = self.module.app
        alice = app.test_client()
        self.assertEqual(self.register(alice, "calendar-alice").status_code, 200)
        project_path, project_id = self.create_project(
            alice,
            "Calendar Items",
            ["Alice", "Bob"],
        )
        calendar_path = f"{project_path}/calendar"

        with closing(sqlite3.connect(self.module.DB_PATH)) as db:
            bob_member_id = db.execute(
                "SELECT id FROM members WHERE project_id = ? AND name = 'Bob'",
                (project_id,),
            ).fetchone()[0]
            alice_member_id = db.execute(
                "SELECT id FROM members WHERE project_id = ? AND name = 'Alice'",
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
        self.assertEqual(self.register(bob, "calendar-bob").status_code, 200)
        bob.get(invitation_path)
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

        alice_csrf = self.csrf_token(alice, calendar_path)
        create_schedule = alice.post(
            f"{project_path}/calendar/items",
            data={
                "csrf_token": alice_csrf,
                "kind": "schedule",
                "title": "Calendar schedule",
                "event_date": "2027-02-10",
                "is_all_day": "1",
                "month": "2027-02",
                "member_id": "",
            },
        )
        self.assertEqual(create_schedule.status_code, 302)
        with closing(sqlite3.connect(self.module.DB_PATH)) as db:
            schedule_id = db.execute(
                """
                SELECT id FROM calendar_events
                WHERE project_id = ? AND title = 'Calendar schedule'
                """,
                (project_id,),
            ).fetchone()[0]

        bob_csrf = self.csrf_token(bob, calendar_path)
        self.assertEqual(
            bob.post(
                f"{project_path}/calendar/items/schedule/{schedule_id}",
                data={
                    "csrf_token": bob_csrf,
                    "month": "2027-02",
                    "member_id": "",
                },
            ).status_code,
            403,
        )

        edit_schedule = alice.post(
            f"{project_path}/calendar/items",
            data={
                "csrf_token": alice_csrf,
                "kind": "schedule",
                "edit_kind": "schedule",
                "edit_id": str(schedule_id),
                "title": "Edited schedule",
                "event_date": "2027-02-11",
                "starts_at": "09:00",
                "ends_at": "10:30",
                "month": "2027-02",
                "member_id": "",
            },
        )
        self.assertEqual(edit_schedule.status_code, 302)
        calendar_html = alice.get(
            f"{calendar_path}?month=2027-02&member_id="
        ).get_data(as_text=True)
        self.assertIn("Edited schedule", calendar_html)
        self.assertIn("09:00–10:30", calendar_html)

        create_task = alice.post(
            f"{project_path}/calendar/items",
            data={
                "csrf_token": alice_csrf,
                "kind": "task",
                "title": "Shared calendar todo",
                "event_date": "2027-02-12",
                "due_time": "14:30",
                "owner_id": "",
                "month": "2027-02",
                "member_id": "",
            },
        )
        self.assertEqual(create_task.status_code, 302)
        with closing(sqlite3.connect(self.module.DB_PATH)) as db:
            task_id = db.execute(
                """
                SELECT id FROM tasks
                WHERE project_id = ? AND title = 'Shared calendar todo'
                """,
                (project_id,),
            ).fetchone()[0]

        task_page_html = alice.get(f"{project_path}/tasks").get_data(
            as_text=True
        )
        self.assertIn("Shared calendar todo", task_page_html)
        self.assertIn("14:30", task_page_html)

        with closing(sqlite3.connect(self.module.DB_PATH)) as db, db:
            db.execute(
                """
                INSERT INTO tasks (project_id, title, due_date)
                VALUES (?, 'Legacy date-only todo', '2027-02-14')
                """,
                (project_id,),
            )
        legacy_calendar_html = alice.get(
            f"{calendar_path}?month=2027-02"
        ).get_data(as_text=True)
        self.assertIn("Legacy date-only todo", legacy_calendar_html)
        self.assertIn("日期", legacy_calendar_html)

        edit_task = alice.post(
            f"{project_path}/calendar/items",
            data={
                "csrf_token": alice_csrf,
                "kind": "task",
                "edit_kind": "task",
                "edit_id": str(task_id),
                "title": "Edited shared todo",
                "event_date": "2027-02-13",
                "due_time": "15:45",
                "owner_id": str(bob_member_id),
                "month": "2027-02",
                "member_id": "",
            },
        )
        self.assertEqual(edit_task.status_code, 302)
        with closing(sqlite3.connect(self.module.DB_PATH)) as db:
            task = db.execute(
                "SELECT title, due_date, due_time, owner_id, status FROM tasks WHERE id = ?",
                (task_id,),
            ).fetchone()
        self.assertEqual(task, ("Edited shared todo", "2027-02-13", "15:45", bob_member_id, "進行中"))

        cancel_task = bob.post(
            f"{project_path}/calendar/tasks/{task_id}/cancel",
            data={
                "csrf_token": bob_csrf,
                "month": "2027-02",
                "member_id": "",
            },
        )
        self.assertEqual(cancel_task.status_code, 302)
        with closing(sqlite3.connect(self.module.DB_PATH)) as db:
            cancelled = db.execute(
                "SELECT status, previous_status FROM tasks WHERE id = ?",
                (task_id,),
            ).fetchone()
        self.assertEqual(cancelled, ("已取消", "進行中"))

        restore_task = bob.post(
            f"{project_path}/calendar/tasks/{task_id}/restore",
            data={
                "csrf_token": bob_csrf,
                "month": "2027-02",
                "member_id": "",
            },
        )
        self.assertEqual(restore_task.status_code, 302)

        submit_task = bob.post(
            f"/tasks/{task_id}/submit",
            data={
                "csrf_token": bob_csrf,
                "reviewer_id": str(alice_member_id),
                "submission_url": "https://example.test/calendar-todo",
            },
        )
        self.assertEqual(submit_task.status_code, 302)
        cancel_with_history = bob.post(
            f"{project_path}/calendar/tasks/{task_id}/cancel",
            data={
                "csrf_token": bob_csrf,
                "month": "2027-02",
                "member_id": "",
            },
        )
        self.assertEqual(cancel_with_history.status_code, 302)
        with closing(sqlite3.connect(self.module.DB_PATH)) as db:
            preserved = db.execute(
                """
                SELECT status, previous_status, submission_url
                FROM tasks WHERE id = ?
                """,
                (task_id,),
            ).fetchone()
        self.assertEqual(
            preserved,
            ("已取消", "待確認", "https://example.test/calendar-todo"),
        )

        delete_schedule = alice.post(
            f"{project_path}/calendar/items/schedule/{schedule_id}",
            data={
                "csrf_token": alice_csrf,
                "month": "2027-02",
                "member_id": "",
            },
        )
        self.assertEqual(delete_schedule.status_code, 302)
        with closing(sqlite3.connect(self.module.DB_PATH)) as db:
            self.assertIsNone(
                db.execute(
                    "SELECT id FROM calendar_events WHERE id = ?",
                    (schedule_id,),
                ).fetchone()
            )

    def test_invitation_and_project_access_boundaries(self):
        app = self.module.app
        anonymous = app.test_client()
        login_redirect = anonymous.get("/")
        self.assertEqual(login_redirect.status_code, 302)
        self.assertTrue(login_redirect.headers["Location"].endswith("/login"))

        alice = app.test_client()
        self.assertEqual(self.register(alice, "alice").status_code, 200)

        create_response = alice.post(
            "/projects/new",
            data={
                "csrf_token": self.csrf_token(alice, "/projects/new"),
                "project_name": "Shared Project",
                "count": "3",
                "owner_member_index": "0",
                "member_name": ["Alice", "Bob", "Carol"],
                "group": ["", "", ""],
                "skills": ["", "", ""],
            },
        )
        self.assertEqual(create_response.status_code, 302)
        project_path = create_response.headers["Location"]
        project_id = int(project_path.rsplit("/", 1)[1])
        project_html = alice.get(project_path).get_data(as_text=True)
        self.assertNotIn("operator_id", project_html)
        self.assertNotIn("測試操作人", project_html)
        self.assertIn("這是我的資料", alice.get("/projects/new").get_data(as_text=True))
        self.assertIn("專案概覽", project_html)
        self.assertIn('role="progressbar"', project_html)
        self.assertIn("grid-template-columns: minmax(0, 1fr)", project_html)
        self.assertIn("--color-primary", project_html)
        self.assertIn(":focus-visible", project_html)
        self.assertIn("min-height: 44px", project_html)
        task_page_path = f"{project_path}/tasks"
        task_page_html = alice.get(task_page_path).get_data(as_text=True)
        self.assertIn('id="task-list"', task_page_html)
        self.assertIn("window.setInterval(pollTasks, 5000)", task_page_html)
        self.assertIn("aria-current=\"page\"", task_page_html)
        self.assertIn("task-status--pending", task_page_html)
        self.assertEqual(
            alice.get(f"{project_path}/meetings").status_code,
            200,
        )
        self.assertEqual(
            alice.get(f"{project_path}/calendar").status_code,
            200,
        )

        publish_response = alice.post(
            task_page_path,
            data={
                "csrf_token": self.csrf_token(alice, task_page_path),
                "task_title": "Published from task page",
                "due_date": "2026-12-24",
            },
        )
        self.assertEqual(publish_response.status_code, 302)
        self.assertTrue(
            publish_response.headers["Location"].endswith(task_page_path)
        )

        with closing(sqlite3.connect(self.module.DB_PATH)) as db, db:
            bob_member_id = db.execute(
                "SELECT id FROM members WHERE project_id = ? AND name = 'Bob'",
                (project_id,),
            ).fetchone()[0]
            alice_member_id = db.execute(
                "SELECT id FROM members WHERE project_id = ? AND name = 'Alice'",
                (project_id,),
            ).fetchone()[0]
            carol_member_id = db.execute(
                "SELECT id FROM members WHERE project_id = ? AND name = 'Carol'",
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

        expired_invitation_response = alice.post(
            f"/projects/{project_id}/invitations",
            data={
                "csrf_token": self.csrf_token(alice, project_path),
                "member_id": str(carol_member_id),
            },
            follow_redirects=True,
        )
        expired_match = re.search(
            r"/invites/([A-Za-z0-9_-]+)",
            expired_invitation_response.get_data(as_text=True),
        )
        self.assertIsNotNone(expired_match)
        expired_path = f"/invites/{expired_match.group(1)}"
        with closing(sqlite3.connect(self.module.DB_PATH)) as db, db:
            db.execute(
                """
                UPDATE project_invitations
                SET expires_at = '2000-01-01T00:00:00+00:00'
                WHERE token_hash = ?
                """,
                (self.module.hash_invitation_token(expired_match.group(1)),),
            )
        self.assertEqual(alice.get(expired_path).status_code, 404)

        bob = app.test_client()
        self.assertEqual(bob.get(invitation_path).status_code, 302)
        invitation_page = self.register(bob, "bob")
        self.assertIn("接受專案邀請", invitation_page.get_data(as_text=True))
        accept_response = bob.post(
            invitation_path,
            data={
                "csrf_token": re.search(
                    r'name="csrf_token" value="([^"]+)"',
                    invitation_page.get_data(as_text=True),
                ).group(1)
            },
            follow_redirects=True,
        )
        self.assertEqual(accept_response.status_code, 200)
        self.assertIn("Shared Project", accept_response.get_data(as_text=True))
        self.assertEqual(bob.get(invitation_path).status_code, 404)
        self.assertIn(
            "Shared Project", alice.get("/projects").get_data(as_text=True)
        )
        self.assertIn(
            "Shared Project", bob.get("/projects").get_data(as_text=True)
        )
        self.assertEqual(
            bob.post(
                f"/projects/{project_id}/invitations",
                data={
                    "csrf_token": self.csrf_token(bob, project_path),
                    "member_id": str(alice_member_id),
                },
            ).status_code,
            403,
        )

        with closing(sqlite3.connect(self.module.DB_PATH)) as db, db:
            task_id = db.execute(
                """
                INSERT INTO tasks (project_id, title, due_date)
                VALUES (?, 'Claim and submit', '2026-12-20')
                """,
                (project_id,),
            ).lastrowid
            review_task_id = db.execute(
                """
                INSERT INTO tasks
                    (project_id, title, due_date, status, owner_id, reviewer_id)
                VALUES (?, 'Review task', '2026-12-20', '待確認', ?, ?)
                """,
                (project_id, bob_member_id, alice_member_id),
            ).lastrowid

        meeting_response = alice.post(
            f"/projects/{project_id}/meetings",
            data={
                "csrf_token": self.csrf_token(alice, project_path),
                "meeting_title": "Team meeting",
                "participant_ids": [str(bob_member_id)],
                "slot_start": [
                    "2026-12-21T09:00",
                    "2026-12-22T09:00",
                    "2026-12-23T09:00",
                ],
                "slot_end": [
                    "2026-12-21T10:00",
                    "2026-12-22T10:00",
                    "2026-12-23T10:00",
                ],
            },
        )
        self.assertEqual(meeting_response.status_code, 302)
        with closing(sqlite3.connect(self.module.DB_PATH)) as db, db:
            meeting_id, organizer_id = db.execute(
                "SELECT id, organizer_id FROM meetings WHERE project_id = ?",
                (project_id,),
            ).fetchone()
            slot_id = db.execute(
                "SELECT id FROM meeting_slots WHERE meeting_id = ? ORDER BY id LIMIT 1",
                (meeting_id,),
            ).fetchone()[0]
        self.assertEqual(organizer_id, alice_member_id)

        task_page_path = f"{project_path}/tasks"
        bob_csrf = self.csrf_token(bob, task_page_path)
        claim_url = f"/tasks/{task_id}/claim"
        self.assertEqual(bob.post(claim_url).status_code, 400)
        self.assertEqual(
            bob.post(
                claim_url,
                data={
                    "csrf_token": bob_csrf,
                    "member_id": str(alice_member_id),
                    "operator_id": str(alice_member_id),
                },
            ).status_code,
            302,
        )
        with closing(sqlite3.connect(self.module.DB_PATH)) as db, db:
            owner_id, status = db.execute(
                "SELECT owner_id, status FROM tasks WHERE id = ?", (task_id,)
            ).fetchone()
        self.assertEqual(owner_id, bob_member_id)
        self.assertEqual(status, "進行中")

        task_refresh = alice.get(
            f"/projects/{project_id}/tasks/updates",
            headers={"Accept": "application/json"},
        )
        self.assertEqual(task_refresh.status_code, 200)
        refresh_data = task_refresh.get_json()
        self.assertEqual(refresh_data["completed_count"], 0)
        self.assertEqual(refresh_data["total_count"], 3)
        self.assertIn("Claim and submit", refresh_data["task_list_html"])
        self.assertIn("Bob", refresh_data["task_list_html"])
        self.assertIn("Published from task page", refresh_data["task_list_html"])

        filtered_refresh = alice.get(
            f"/projects/{project_id}/tasks/updates?member_id={bob_member_id}",
            headers={"Accept": "application/json"},
        )
        self.assertEqual(filtered_refresh.status_code, 200)
        self.assertIn(
            "Claim and submit",
            filtered_refresh.get_json()["task_list_html"],
        )

        self.assertEqual(
            bob.post(
                f"/tasks/{task_id}/submit",
                data={
                    "csrf_token": bob_csrf,
                    "reviewer_id": str(alice_member_id),
                    "submission_url": "https://example.test/work",
                    "operator_id": str(alice_member_id),
                },
            ).status_code,
            302,
        )
        self.assertEqual(
            bob.post(
                f"/meetings/{meeting_id}/slots/{slot_id}/responses",
                data={
                    "csrf_token": bob_csrf,
                    "answer": "可以",
                    "operator_id": str(alice_member_id),
                },
            ).status_code,
            302,
        )
        meetings_page_path = f"{project_path}/meetings"
        alice_csrf = self.csrf_token(alice, meetings_page_path)
        self.assertEqual(
            alice.post(
                f"/tasks/{task_id}/review",
                data={
                    "csrf_token": alice_csrf,
                    "decision": "confirm",
                    "operator_id": str(bob_member_id),
                },
            ).status_code,
            302,
        )
        self.assertEqual(
            alice.post(
                f"/meetings/{meeting_id}/finalize",
                data={
                    "csrf_token": alice_csrf,
                    "slot_id": str(slot_id),
                    "operator_id": str(bob_member_id),
                },
            ).status_code,
            302,
        )

        charlie = app.test_client()
        self.assertEqual(self.register(charlie, "charlie").status_code, 200)
        charlie_csrf = self.csrf_token(charlie, "/projects")
        self.assertNotIn(
            "Shared Project", charlie.get("/projects").get_data(as_text=True)
        )
        for path in (
            project_path,
            f"{project_path}/tasks",
            f"{project_path}/meetings",
            f"{project_path}/calendar",
            f"{project_path}/calendar.ics",
        ):
            self.assertEqual(charlie.get(path).status_code, 404, path)
        self.assertEqual(
            charlie.post(
                claim_url, data={"csrf_token": charlie_csrf}
            ).status_code,
            404,
        )
        self.assertEqual(
            charlie.post(
                f"/tasks/{task_id}/submit",
                data={
                    "csrf_token": charlie_csrf,
                    "reviewer_id": str(alice_member_id),
                    "submission_url": "https://example.test/work",
                },
            ).status_code,
            404,
        )
        self.assertEqual(
            charlie.post(
                f"/tasks/{review_task_id}/review",
                data={"csrf_token": charlie_csrf, "decision": "confirm"},
            ).status_code,
            404,
        )
        self.assertEqual(
            charlie.post(
                f"/meetings/{meeting_id}/slots/{slot_id}/responses",
                data={"csrf_token": charlie_csrf, "answer": "可以"},
            ).status_code,
            404,
        )
        self.assertEqual(
            charlie.post(
                f"/meetings/{meeting_id}/finalize",
                data={"csrf_token": charlie_csrf, "slot_id": str(slot_id)},
            ).status_code,
            404,
        )
        self.assertEqual(
            charlie.post(
                f"/projects/{project_id}/meetings",
                data={
                    "csrf_token": charlie_csrf,
                    "meeting_title": "Unauthorized meeting",
                    "participant_ids": [str(bob_member_id)],
                    "slot_start": [
                        "2026-12-21T09:00",
                        "2026-12-22T09:00",
                        "2026-12-23T09:00",
                    ],
                    "slot_end": [
                        "2026-12-21T10:00",
                        "2026-12-22T10:00",
                        "2026-12-23T10:00",
                    ],
                },
            ).status_code,
            404,
        )

        self.assertEqual(
            charlie.get(f"/projects/{self.legacy_project_id}").status_code, 404
        )
        self.assertEqual(
            charlie.get(
                f"/projects/{project_id}/tasks/updates",
                headers={"Accept": "application/json"},
            ).status_code,
            404,
        )
        with closing(sqlite3.connect(self.module.DB_PATH)) as db:
            self.assertEqual(
                db.execute(
                    "SELECT name FROM projects WHERE id = ?",
                    (self.legacy_project_id,),
                ).fetchone()[0],
                "Legacy Unassigned",
            )
            self.assertEqual(
                db.execute(
                    "SELECT title FROM tasks WHERE project_id = ?",
                    (self.legacy_project_id,),
                ).fetchone()[0],
                "Old task",
            )
        self.assertEqual(
            alice.get(f"{project_path}/calendar").status_code, 200
        )
        calendar_html = alice.get(f"{project_path}/calendar").get_data(
            as_text=True
        )
        self.assertIn("aria-current=\"page\"", calendar_html)
        self.assertIn("Team meeting", calendar_html)
        self.assertIn("calendar-day-link", calendar_html)
        self.assertIn("calendar-mobile-count", calendar_html)
        self.assertIn("＋1 項", calendar_html)
        self.assertIn("member_id=", calendar_html)
        self.assertEqual(
            alice.get(f"{project_path}/calendar.ics").status_code, 200
        )
        self.assertEqual(bob.get(project_path).status_code, 200)

        logout_response = bob.post(
            "/logout",
            data={"csrf_token": self.csrf_token(bob, "/projects")},
        )
        self.assertEqual(logout_response.status_code, 302)
        self.assertEqual(bob.get("/projects").status_code, 302)
        self.assertEqual(
            bob.post(
                "/login",
                data={
                    "csrf_token": self.csrf_token(bob, "/login"),
                    "username": "bob",
                    "password": "correct-horse-battery-bob",
                },
                follow_redirects=True,
            ).status_code,
            200,
        )


if __name__ == "__main__":
    unittest.main()
