import importlib.util
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from datetime import date, datetime, timedelta
from pathlib import Path
from werkzeug.security import generate_password_hash


class AuthAccessTests(unittest.TestCase):

    def test_phase82_verification_flow(self):
        from unittest.mock import patch
        from urllib.parse import urlsplit
        owner = self.module.app.test_client()
        browser = self.module.app.test_client()
        username = 'phase82-owner'
        password = 'correct-horse-battery-' + username
        self.register(owner, username)
        with patch.dict(os.environ, {'PUBLIC_BASE_URL':'https://example.test'}), patch.object(self.module, 'send_recovery_mail') as mail:
            data = {'csrf_token':self.csrf_token(owner,'/account/email'), 'email':'phase82@example.test', 'current_password':password}
            owner.post('/account/email', data=data)
            path = urlsplit(mail.call_args.args[2]).path
            self.assertIn('兩分鐘', owner.post('/account/email',data=data).get_data(as_text=True))
            self.assertEqual(mail.call_count, 1)
        self.assertEqual(browser.get(path).headers['Location'], '/login')
        self.register(browser, 'phase82-wrong')
        wrong = browser.get(path)
        self.assertIn('帳號不符', wrong.get_data(as_text=True))
        csrf = self.csrf_token(browser,path)
        self.assertIn('操作未完成',browser.post(path,data={'csrf_token':csrf}).get_data(as_text=True))
        self.assertEqual(browser.post(path+'/switch').status_code,400)
        self.assertEqual(browser.post(path+'/switch',data={'csrf_token':csrf}).headers['Location'],'/login')
        login = browser.post('/login',data={'csrf_token':self.csrf_token(browser,'/login'),'username':username,'password':password})
        self.assertEqual(login.headers['Location'],path)
        csrf = self.csrf_token(browser,path)
        with closing(sqlite3.connect(self.module.DB_PATH)) as db:
            self.assertIsNone(db.execute('SELECT verified_email FROM users WHERE username=?',(username,)).fetchone()[0])
        self.assertIn('電子郵件已驗證',browser.post(path,data={'csrf_token':csrf}).get_data(as_text=True))
        self.assertIn('連結失效',browser.get(path).get_data(as_text=True))
        self.assertIn('連結失效',browser.post(path,data={'csrf_token':csrf}).get_data(as_text=True))
        self.assertIn('重新申請',browser.get(path).get_data(as_text=True))

    def test_phase9_task_actions(self):
        owner = self.module.app.test_client()
        self.register(owner, "phase9-owner")
        path, pid = self.create_project(owner, "Phase9 actions", ["Owner"])
        with closing(sqlite3.connect(self.module.DB_PATH)) as db, db:
            tid = db.execute("INSERT INTO tasks(project_id,title,due_date) VALUES (?, 'Phase9 task', '2027-01-01')", (pid,)).lastrowid
        page = path + "/tasks"
        html = owner.get(page).get_data(as_text=True)
        self.assertIn("編輯任務", html)
        self.assertIn("取消任務", html)
        self.assertIn("edit_id=" + str(tid), html)
        cancel = path + f"/calendar/tasks/{tid}/cancel"
        response = owner.post(cancel, data={"csrf_token": self.csrf_token(owner, page), "return_to": "tasks"})
        self.assertEqual(response.headers["Location"], page)
        self.assertNotIn("Phase9 task", owner.get(page).get_data(as_text=True))
        restore = path + f"/calendar/tasks/{tid}/restore"
        self.assertEqual(owner.post(restore, data={"csrf_token": self.csrf_token(owner, page)}).status_code, 302)
        self.assertIn("Phase9 task", owner.get(page).get_data(as_text=True))

    def test_phase8_https_recovery_csrf(self):
        import re
        from unittest.mock import patch

        client = self.module.app.test_client()
        origin = 'https://example.test'
        path = '/recover/password'

        page = client.get(path, base_url=origin)

        self.assertEqual(page.status_code, 200)
        self.assertEqual(
            page.headers['Referrer-Policy'],
            'strict-origin'
        )
        self.assertIn(
            'no-store',
            page.headers['Cache-Control']
        )

        html = page.get_data(as_text=True)

        self.assertIn(
            'content="strict-origin"',
            html
        )

        token = re.search(
            r'name="csrf_token" value="([^"]+)"',
            html
        ).group(1)

        data = {
            'csrf_token': token,
            'email': 'https-csrf@example.test'
        }

        with patch.object(
            self.module, 'send_recovery_mail'
        ) as mail:

            # 缺少 Referer：應拒絕
            response = client.post(
                path,
                base_url=origin,
                data=data
            )
            self.assertEqual(response.status_code, 400)

            # 跨網站 Referer：應拒絕
            response = client.post(
                path,
                base_url=origin,
                data=data,
                headers={
                    'Referer': 'https://other.example/'
                }
            )
            self.assertEqual(response.status_code, 400)

            # 缺少 CSRF Token：應拒絕
            response = client.post(
                path,
                base_url=origin,
                data={'email': 'https-csrf@example.test'},
                headers={'Referer': origin + '/'}
            )
            self.assertEqual(response.status_code, 400)

            # 正確來源及 CSRF Token：應通過
            response = client.post(
                path,
                base_url=origin,
                data=data,
                headers={'Referer': origin + '/'}
            )
            self.assertEqual(response.status_code, 200)

            mail.assert_not_called()

    def test_phase8_password_reset_revokes_sessions(self):
        from unittest.mock import patch
        from urllib.parse import urlsplit
        owner = self.module.app.test_client()
        other = self.module.app.test_client()
        recovery = self.module.app.test_client()
        username = 'phase8-recovery'
        old = 'correct-horse-battery-' + username
        new = 'new-password-phase8-test'
        email = 'phase8@example.test'
        self.assertEqual(self.register(owner, username).status_code, 200)
        def login(client, password):
            return client.post('/login', data={'csrf_token': self.csrf_token(client, '/login'), 'username': username, 'password': password})
        self.assertEqual(login(other, old).status_code, 302)
        with patch.dict(os.environ, {'PUBLIC_BASE_URL':'https://example.test'}), patch.object(self.module, 'send_recovery_mail') as mail:
            owner.post('/account/email', data={'csrf_token': self.csrf_token(owner, '/account/email'), 'email':email, 'current_password':old})
            verify = urlsplit(mail.call_args.args[2]).path
            owner.post(verify, data={'csrf_token':self.csrf_token(owner, verify)})
            with closing(sqlite3.connect(self.module.DB_PATH)) as db, db:
                self.assertEqual(db.execute('SELECT verified_email FROM users WHERE username=?',(username,)).fetchone()[0],email)
                db.execute('DELETE FROM recovery_limits')
            recovery.post('/recover/password',data={'csrf_token':self.csrf_token(recovery,'/recover/password'),'email':email})
            reset = urlsplit(mail.call_args.args[2]).path
            recovery.post(reset,data={'csrf_token':self.csrf_token(recovery,reset),'password':new})
            self.assertEqual(owner.get('/dashboard').status_code,302)
            self.assertEqual(other.get('/dashboard').status_code,302)
            recovery.post(reset,data={'csrf_token':self.csrf_token(recovery,'/recover/password'),'password':'another-password-phase8'})
            self.assertEqual(login(other,old).status_code,400)
            self.assertEqual(login(other,new).status_code,302)

    def test_phase7_pwa_routes(self):
        with self.module.app.test_client() as client:
            manifest = client.get('/manifest.webmanifest')
            self.assertEqual(manifest.status_code, 200)
            import json
            data = json.loads(manifest.get_data(as_text=True))
            self.assertEqual(data['display'], 'standalone')
            self.assertEqual(data['scope'], '/')
            worker = client.get('/service-worker.js')
            self.assertEqual(worker.status_code, 200)
            self.assertEqual(worker.headers['Service-Worker-Allowed'], '/')
            self.assertIn('no-store', worker.get_data(as_text=True))
            home = client.get('/')
            self.assertIn('/manifest.webmanifest', home.get_data(as_text=True))
            self.assertIn('no-store', home.headers['Cache-Control'])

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
            db.execute(
                """
                CREATE TABLE users (
                    id INTEGER PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            db.execute(
                """
                INSERT INTO users (username, password_hash, created_at)
                VALUES (?, ?, ?)
                """,
                (
                    "legacy-blue",
                    generate_password_hash("correct-horse-battery-legacy"),
                    "2026-12-01T00:00:00+00:00",
                ),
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

    def register(self, client, username, theme="blue"):
        return client.post(
            "/register",
            data={
                "csrf_token": self.csrf_token(client, "/register"),
                "username": username,
                "password": f"correct-horse-battery-{username}",
                "theme": theme,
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

    def test_phase3d_private_calendar(self):
        owner = self.module.app.test_client()
        other = self.module.app.test_client()
        self.assertEqual(self.register(owner, "phase3d-owner").status_code, 200)
        self.assertEqual(self.register(other, "phase3d-other").status_code, 200)
        day = (date.today() + timedelta(days=2)).isoformat()
        path = "/calendar?month=" + day[:7] + "&day=" + day
        response = owner.post("/calendar", data={"csrf_token": self.csrf_token(owner,path), "kind":"todo", "title":"Private phase3d", "event_date":day})
        self.assertEqual(response.status_code,302)
        self.assertIn("Private phase3d",owner.get(path).get_data(as_text=True))
        self.assertNotIn("Private phase3d",other.get(path).get_data(as_text=True))
        self.assertIn("Private phase3d",owner.get("/dashboard").get_data(as_text=True))
        self.assertNotIn("Private phase3d",other.get("/dashboard").get_data(as_text=True))
        with closing(sqlite3.connect(self.module.DB_PATH)) as db:
            item_id=db.execute("SELECT id FROM personal_calendar_items WHERE title='Private phase3d'").fetchone()[0]
        self.assertIn(f"#personal-item-todo-{item_id}", owner.get("/dashboard").get_data(as_text=True))
        def action(client, name):
            return client.post(f"/calendar/items/{item_id}/{name}",data={"csrf_token":self.csrf_token(client,path)})
        self.assertEqual(action(other,"delete").status_code,404)
        self.assertEqual(action(owner,"toggle").status_code,302)
        self.assertEqual(action(owner,"delete").status_code,302)
        self.assertIn("Private phase3d",owner.get("/trash").get_data(as_text=True))
        self.assertNotIn("Private phase3d",other.get("/trash").get_data(as_text=True))
        self.assertEqual(action(owner,"restore").status_code,302)
        self.assertNotIn("Private phase3d",owner.get("/trash").get_data(as_text=True))

    def test_phase3c_task_progress(self):
        client = self.module.app.test_client()
        self.assertEqual(self.register(client, "phase3c-owner").status_code, 200)
        path, pid = self.create_project(client, "Progress", ["Owner"])
        with closing(sqlite3.connect(self.module.DB_PATH)) as db, db:
            mid = db.execute("SELECT id FROM members WHERE project_id=?", (pid,)).fetchone()[0]
            tid = db.execute("INSERT INTO tasks(project_id,title,due_date,status,owner_id) VALUES (?, 'Progress task', '2027-01-01','進行中',?)", (pid,mid)).lastrowid
        def update(percent, state="正常進行", note=""):
            return client.post(f"/tasks/{tid}/progress", data={"csrf_token":self.csrf_token(client,path), "progress_percent":percent,"work_state":state,"progress_note":note})
        self.assertEqual(update(101).status_code, 400)
        self.assertEqual(update(50,"遇到阻礙").status_code, 400)
        self.assertEqual(update(50,"遇到阻礙","Waiting for files").status_code, 302)
        self.assertEqual(update(100).status_code, 302)
        with closing(sqlite3.connect(self.module.DB_PATH)) as db:
            self.assertEqual(db.execute("SELECT progress_percent,status FROM tasks WHERE id=?",(tid,)).fetchone(),(100,"進行中"))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM task_progress_history WHERE task_id=?",(tid,)).fetchone()[0],2)
        self.assertEqual(client.get(path+"/tasks").status_code,200)

    def test_phase5b_project_trash(self):
        owner = self.module.app.test_client()
        guest = self.module.app.test_client()
        self.register(owner, "phase5b-owner")
        self.register(guest, "phase5b-guest")
        path, pid = self.create_project(owner, "Phase5B unique project", ["Owner", "Guest"])
        with closing(sqlite3.connect(self.module.DB_PATH)) as db, db:
            mid = db.execute("SELECT id FROM members WHERE project_id=? AND name='Guest'", (pid,)).fetchone()[0]
            uid = db.execute("SELECT id FROM users WHERE username='phase5b-guest'").fetchone()[0]
            db.execute("INSERT INTO project_memberships(project_id,user_id,member_id,role) VALUES (?,?,?,'member')", (pid,uid,mid))
            tid = db.execute("INSERT INTO tasks(project_id,title,due_date) VALUES (?, 'Phase5B task', '2027-01-01')", (pid,)).lastrowid
        ot = self.csrf_token(owner,path)
        gt = self.csrf_token(guest,path)
        self.assertEqual(guest.post(path+'/trash/delete',data={'csrf_token':gt}).status_code,403)
        self.assertEqual(owner.post(path+'/trash/delete',data={'csrf_token':ot}).status_code,302)
        for client in (owner,guest):
            for suffix in ('','/tasks','/calendar','/meetings'):
                self.assertEqual(client.get(path+suffix).status_code,404)
            self.assertNotIn('Phase5B unique project',client.get('/dashboard').get_data(as_text=True))
        self.assertEqual(guest.post(f'/tasks/{tid}/claim',data={'csrf_token':gt}).status_code,404)
        self.assertNotIn('Phase5B unique project',guest.get('/trash').get_data(as_text=True))
        self.assertIn('Phase5B unique project',owner.get('/trash').get_data(as_text=True))
        self.assertEqual(guest.post(path+'/trash/restore',data={'csrf_token':gt}).status_code,403)
        self.assertEqual(owner.post(path+'/trash/restore',data={'csrf_token':ot}).status_code,302)
        self.assertEqual(guest.get(path).status_code,200)
        self.assertIn('Phase5B task',owner.get(path+'/tasks').get_data(as_text=True))
        self.assertEqual(owner.post(path+'/trash/delete',data={'csrf_token':ot}).status_code,302)
        with closing(sqlite3.connect(self.module.DB_PATH)) as db, db:
            db.execute("UPDATE projects SET deleted_at='2000-01-01T00:00:00+00:00' WHERE id=?",(pid,))
        self.assertEqual(owner.post(path+'/trash/restore',data={'csrf_token':ot}).status_code,404)

    def test_phase3b_member_lifecycle(self):
        owner = self.module.app.test_client()
        guest = self.module.app.test_client()
        self.assertEqual(self.register(owner, "phase3b-owner").status_code, 200)
        self.assertEqual(self.register(guest, "phase3b-guest").status_code, 200)
        path, pid = self.create_project(owner, "Member lifecycle", ["Owner"])
        def post(client, suffix, data=None):
            return client.post(path + suffix, data={"csrf_token": self.csrf_token(client, path), **(data or {})})
        self.assertEqual(post(owner, "/members", {"name":"New member","group":"Design","skills":"Photo"}).status_code, 302)
        with closing(sqlite3.connect(self.module.DB_PATH)) as db, db:
            mid = db.execute("SELECT id FROM members WHERE project_id=? AND name='New member'", (pid,)).fetchone()[0]
            oid = db.execute("SELECT id FROM members WHERE project_id=? AND name='Owner'", (pid,)).fetchone()[0]
            uid = db.execute("SELECT id FROM users WHERE username='phase3b-guest'").fetchone()[0]
            db.execute("INSERT INTO project_memberships(project_id,user_id,member_id,role) VALUES (?,?,?,'member')", (pid,uid,mid))
            db.execute("INSERT INTO tasks(project_id,title,due_date,status,owner_id) VALUES (?, 'Assigned', '2027-01-01','進行中',?)", (pid,mid))
        self.assertEqual(post(guest, f"/members/{mid}/remove").status_code, 403)
        self.assertEqual(post(owner, f"/members/{oid}/remove").status_code, 403)
        self.assertEqual(post(owner, f"/members/{mid}/edit", {"name":"Edited"}).status_code, 302)
        self.assertEqual(post(owner, f"/members/{mid}/remove").status_code, 302)
        self.assertEqual(guest.get(path).status_code, 404)
        with closing(sqlite3.connect(self.module.DB_PATH)) as db:
            task_id, assigned, status = db.execute("SELECT id,owner_id,status FROM tasks WHERE project_id=?", (pid,)).fetchone()
            self.assertIsNone(assigned)
            self.assertEqual(status, "待認領")
        self.assertEqual(post(owner, "/members/assign-task", {"task_id":task_id,"member_id":oid}).status_code, 302)
        self.assertEqual(post(owner, f"/members/{mid}/restore").status_code, 302)
        self.assertEqual(guest.get(path).status_code, 200)
        with closing(sqlite3.connect(self.module.DB_PATH)) as db:
            self.assertEqual(db.execute("SELECT owner_id FROM tasks WHERE id=?", (task_id,)).fetchone()[0], oid)

    def test_phase2b_home_logout_and_duplicate_project(self):
        client = self.module.app.test_client()
        home = client.get("/").get_data(as_text=True)
        self.assertNotIn("<small>GROUP RELAY</small>", home)
        self.assertEqual(self.register(client, "phase2b-owner").status_code, 200)
        page = client.get("/projects/new").get_data(as_text=True)
        token = re.search(r'name="operation_token" value="([0-9a-f]{32})"', page)
        self.assertIsNotNone(token)
        data = {"csrf_token": self.csrf_token(client, "/projects/new"),
                "operation_token": token.group(1), "project_name": "Phase2B solo",
                "count": "1", "owner_member_index": "0", "member_name": ["Solo"],
                "group": [""], "skills": [""]}
        for _ in range(2):
            self.assertEqual(client.post("/projects/new", data=data).status_code, 302)
        with closing(sqlite3.connect(self.module.DB_PATH)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM projects WHERE name = ?",
                                        ("Phase2B solo",)).fetchone()[0], 1)
        response = client.post("/logout", data={"csrf_token": self.csrf_token(client, "/dashboard")})
        self.assertEqual(response.headers["Location"], "/")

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
            deleted = db.execute("SELECT deleted_at FROM calendar_events WHERE id = ?", (schedule_id,)).fetchone()
        self.assertIsNotNone(deleted)
        self.assertIsNotNone(deleted[0])

    def test_invitation_and_project_access_boundaries(self):
        app = self.module.app
        anonymous = app.test_client()
        login_redirect = anonymous.get("/")
        self.assertEqual(login_redirect.status_code, 200)
        self.assertIn('href="/login"', login_redirect.get_data(as_text=True))
        self.assertIn('href="/register"', login_redirect.get_data(as_text=True))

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
        landing = bob.get(invitation_path)
        self.assertEqual(landing.status_code, 200)
        self.assertIn('href="/register"', landing.get_data(as_text=True))
        self.assertIn("Shared Project", bob.get("/login").get_data(as_text=True))
        self.assertIn("Shared Project", bob.get("/register").get_data(as_text=True))
        wrong_account = self.register(bob, "wrong-invite-account")
        self.assertIn("wrong-invite-account", wrong_account.get_data(as_text=True))
        switched = bob.post(invitation_path + "/switch", data={
            "csrf_token": self.csrf_token(bob, invitation_path),
        })
        self.assertEqual(switched.status_code, 302)
        invitation_page = self.register(bob, "bob")
        self.assertEqual(invitation_page.request.path, invitation_path)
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
        self.assertIn('<span class="relay-dot" data-kind="task"></span>', calendar_html)
        self.assertIn('<span class="relay-dot" data-kind="meeting"></span>', calendar_html)
        self.assertIn("member_id=", calendar_html)
        self.assertEqual(
            alice.get(f"{project_path}/calendar.ics").status_code, 404
        )
        self.assertEqual(bob.get(project_path).status_code, 200)

        logout_response = bob.post(
            "/logout",
            data={"csrf_token": self.csrf_token(bob, "/projects")},
        )
        self.assertEqual(logout_response.status_code, 302)
        self.assertEqual(bob.get("/projects").status_code, 302)
        relogin = app.test_client()
        login_response = relogin.post(
            "/login",
            data={
                "csrf_token": self.csrf_token(relogin, "/login"),
                "username": "bob",
                "password": "correct-horse-battery-bob",
            },
            follow_redirects=True,
        )
        self.assertEqual(login_response.status_code, 200)
        self.assertEqual(login_response.request.path, "/dashboard")

    def test_personal_dashboard_is_scoped_to_each_account(self):
        app = self.module.app
        alice = app.test_client()
        bob = app.test_client()
        empty = app.test_client()

        self.assertEqual(
            self.register(alice, "dashboard-alice").status_code,
            200,
        )
        self.assertEqual(alice.get("/").headers["Location"], "/dashboard")
        self.assertEqual(
            self.register(bob, "dashboard-bob").status_code,
            200,
        )
        self.assertEqual(
            self.register(empty, "dashboard-empty").status_code,
            200,
        )

        alice_project_path, alice_project_id = self.create_project(
            alice,
            "Alice Dashboard Project",
            ["Alice", "Alice teammate"],
        )
        _, alice_other_project_id = self.create_project(
            alice,
            "Alice Other Project",
            ["Alice"],
        )
        bob_project_path, bob_project_id = self.create_project(
            bob,
            "Bob Dashboard Project",
            ["Bob"],
        )

        with closing(sqlite3.connect(self.module.DB_PATH)) as db, db:
            alice_member_id = db.execute(
                """
                SELECT id FROM members
                WHERE project_id = ? AND name = 'Alice'
                """,
                (alice_project_id,),
            ).fetchone()[0]
            alice_teammate_id = db.execute(
                """
                SELECT id FROM members
                WHERE project_id = ? AND name = 'Alice teammate'
                """,
                (alice_project_id,),
            ).fetchone()[0]
            bob_member_id = db.execute(
                "SELECT id FROM members WHERE project_id = ?",
                (bob_project_id,),
            ).fetchone()[0]

            db.execute(
                """
                INSERT INTO tasks
                    (project_id, title, due_date, status, owner_id)
                VALUES (?, 'Alice owned task', ?, '進行中', ?)
                """,
                (
                    alice_project_id,
                    (date.today() + timedelta(days=1)).isoformat(),
                    alice_member_id,
                ),
            )
            db.execute(
                """
                INSERT INTO tasks
                    (project_id, title, due_date, status, owner_id, reviewer_id)
                VALUES (?, 'Alice review task', ?, '待確認', ?, ?)
                """,
                (
                    alice_project_id,
                    (date.today() + timedelta(days=2)).isoformat(),
                    alice_teammate_id,
                    alice_member_id,
                ),
            )
            db.execute(
                """
                INSERT INTO tasks
                    (project_id, title, due_date, status, owner_id)
                VALUES (?, 'Alice completed task', ?, '已完成', ?)
                """,
                (
                    alice_project_id,
                    date.today().isoformat(),
                    alice_member_id,
                ),
            )
            db.execute(
                """
                INSERT INTO tasks
                    (project_id, title, due_date, status, owner_id)
                VALUES (?, 'Bob private task', ?, '進行中', ?)
                """,
                (
                    bob_project_id,
                    date.today().isoformat(),
                    bob_member_id,
                ),
            )

            alice_meeting_result = db.execute(
                """
                INSERT INTO meetings
                    (project_id, title, organizer_id, status)
                VALUES (?, 'Alice upcoming meeting', ?, '已定案')
                RETURNING id
                """,
                (alice_project_id, alice_member_id),
            )
            alice_meeting_id = alice_meeting_result.fetchone()[0]
            alice_meeting_result.close()
            alice_slot_result = db.execute(
                """
                INSERT INTO meeting_slots (meeting_id, starts_at, ends_at)
                VALUES (?, ?, ?) RETURNING id
                """,
                (
                    alice_meeting_id,
                    (datetime.now() + timedelta(days=1)).replace(
                        hour=10,
                        minute=0,
                        second=0,
                        microsecond=0,
                    ).isoformat(),
                    (datetime.now() + timedelta(days=1)).replace(
                        hour=11,
                        minute=0,
                        second=0,
                        microsecond=0,
                    ).isoformat(),
                ),
            )
            alice_slot_id = alice_slot_result.fetchone()[0]
            alice_slot_result.close()
            db.execute(
                "UPDATE meetings SET finalized_slot_id = ? WHERE id = ?",
                (alice_slot_id, alice_meeting_id),
            )
            db.execute(
                "INSERT INTO meeting_participants (meeting_id, member_id) VALUES (?, ?)",
                (alice_meeting_id, alice_member_id),
            )

            bob_meeting_result = db.execute(
                """
                INSERT INTO meetings
                    (project_id, title, organizer_id, status)
                VALUES (?, 'Bob private meeting', ?, '已定案')
                RETURNING id
                """,
                (bob_project_id, bob_member_id),
            )
            bob_meeting_id = bob_meeting_result.fetchone()[0]
            bob_meeting_result.close()
            bob_slot_result = db.execute(
                """
                INSERT INTO meeting_slots (meeting_id, starts_at, ends_at)
                VALUES (?, ?, ?) RETURNING id
                """,
                (
                    bob_meeting_id,
                    (datetime.now() + timedelta(days=1)).replace(
                        hour=12,
                        minute=0,
                        second=0,
                        microsecond=0,
                    ).isoformat(),
                    (datetime.now() + timedelta(days=1)).replace(
                        hour=13,
                        minute=0,
                        second=0,
                        microsecond=0,
                    ).isoformat(),
                ),
            )
            bob_slot_id = bob_slot_result.fetchone()[0]
            bob_slot_result.close()
            db.execute(
                "UPDATE meetings SET finalized_slot_id = ? WHERE id = ?",
                (bob_slot_id, bob_meeting_id),
            )
            db.execute(
                "INSERT INTO meeting_participants (meeting_id, member_id) VALUES (?, ?)",
                (bob_meeting_id, bob_member_id),
            )

        self.assertEqual(alice.get(alice_project_path).status_code, 200)
        alice_dashboard = alice.get("/dashboard")
        self.assertEqual(alice_dashboard.status_code, 200)
        alice_html = alice_dashboard.get_data(as_text=True)
        self.assertIn("dashboard-alice", alice_html)
        self.assertIn("Alice Dashboard Project", alice_html)
        self.assertIn("Alice owned task", alice_html)
        self.assertIn("Alice review task", alice_html)
        self.assertIn("Alice upcoming meeting", alice_html)
        self.assertIn("1／3 項已完成（33%）", alice_html)
        self.assertNotIn("Bob Dashboard Project", alice_html)
        self.assertNotIn("Bob private task", alice_html)
        self.assertNotIn("Bob private meeting", alice_html)

        self.assertEqual(bob.get(bob_project_path).status_code, 200)
        bob_dashboard = bob.get("/dashboard")
        self.assertEqual(bob_dashboard.status_code, 200)
        bob_html = bob_dashboard.get_data(as_text=True)
        self.assertIn("dashboard-bob", bob_html)
        self.assertIn("Bob Dashboard Project", bob_html)
        self.assertIn("Bob private task", bob_html)
        self.assertIn("Bob private meeting", bob_html)
        self.assertNotIn("Alice Dashboard Project", bob_html)
        self.assertNotIn("Alice owned task", bob_html)
        self.assertNotIn("Alice upcoming meeting", bob_html)

        empty_dashboard = empty.get("/dashboard")
        self.assertEqual(empty_dashboard.status_code, 200)
        empty_html = empty_dashboard.get_data(as_text=True)
        self.assertIn("開始建立你的第一個專案", empty_html)
        self.assertIn("建立專案", empty_html)
        empty_projects_html = empty.get("/projects").get_data(as_text=True)
        self.assertIn("目前沒有加入任何專案", empty_projects_html)
        self.assertIn("建立專案", empty_projects_html)
        self.assertIn("回到個人總覽", empty_projects_html)

        projects_response = alice.get("/projects")
        self.assertEqual(projects_response.status_code, 200)
        projects_html = projects_response.get_data(as_text=True)
        self.assertIn("完整專案列表", projects_html)
        self.assertIn("回到個人總覽", projects_html)
        self.assertIn("＋ 新增專案", projects_html)
        self.assertIn("project-card", projects_html)
        self.assertIn("Alice Dashboard Project", projects_html)
        self.assertIn("Alice Other Project", projects_html)
        self.assertIn("專案建立者", projects_html)
        self.assertIn(
            f'href="{alice_project_path}"',
            projects_html,
        )

        dashboard_link = 'href="/dashboard">個人總覽</a>'
        for project_page_path in (
            alice_project_path,
            f"{alice_project_path}/tasks",
            f"{alice_project_path}/meetings",
            f"{alice_project_path}/calendar",
        ):
            page_html = alice.get(project_page_path).get_data(as_text=True)
            self.assertIn(dashboard_link, page_html)

        self.assertEqual(
            alice.get("/dashboard").status_code,
            200,
        )

    def test_auth_themes_persist_and_legacy_accounts_default_to_blue(self):
        app = self.module.app
        alice = app.test_client()
        bob = app.test_client()

        register_page = alice.get("/register").get_data(as_text=True)
        self.assertIn("藍色", register_page)
        self.assertIn("紫色", register_page)
        self.assertIn("粉色", register_page)
        self.assertIn("黑色", register_page)
        self.assertIn("綠色", register_page)
        self.assertIn("password-toggle", register_page)
        home_page = alice.get("/").get_data(as_text=True)
        self.assertIn("工作空間預覽", home_page)
        self.assertIn("讓合作更簡單。", home_page)
        self.assertIn('href="/login"', home_page)
        self.assertIn('href="/register"', home_page)
        self.assertNotIn("工作空間預覽", register_page)
        self.assertNotIn('class="preview-card"', register_page)
        self.assertIn("@media (max-width: 760px)", register_page)
        self.assertIn("grid-template-columns: minmax(0, 1fr)", register_page)
        self.assertIn(
            "body.style.setProperty(\"--color-primary\", theme.primary)",
            register_page,
        )
        self.assertIn("--swatch: #2563EB", register_page)
        self.assertIn("--swatch: #171717", register_page)
        self.assertIn("--swatch-border: #737373", register_page)
        self.assertIn("theme-check", register_page)
        invalid_registration = alice.post(
            "/register",
            data={
                "csrf_token": self.csrf_token(alice, "/register"),
                "username": "x",
                "password": "short",
                "theme": "blue",
            },
        )
        self.assertIn(
            "aria-invalid=\"true\"",
            invalid_registration.get_data(as_text=True),
        )

        alice_registration = self.register(
            alice,
            "theme-alice",
            theme="purple",
        )
        self.assertEqual(alice_registration.status_code, 200)
        self.assertEqual(alice_registration.request.path, "/dashboard")
        self.assertIn(
            "--color-primary: #6a3a7a",
            alice_registration.get_data(as_text=True),
        )

        bob_registration = self.register(
            bob,
            "theme-bob",
            theme="green",
        )
        self.assertEqual(bob_registration.status_code, 200)
        self.assertIn(
            "--color-primary: #23825d",
            bob_registration.get_data(as_text=True),
        )

        with closing(sqlite3.connect(self.module.DB_PATH)) as db:
            alice_theme = db.execute(
                "SELECT theme FROM users WHERE username = ?",
                ("theme-alice",),
            ).fetchone()[0]
            bob_theme = db.execute(
                "SELECT theme FROM users WHERE username = ?",
                ("theme-bob",),
            ).fetchone()[0]
            legacy_theme = db.execute(
                "SELECT theme FROM users WHERE username = ?",
                ("legacy-blue",),
            ).fetchone()[0]
        self.assertEqual(alice_theme, "purple")
        self.assertEqual(bob_theme, "green")
        self.assertEqual(legacy_theme, "blue")

        alice_logout = alice.post(
            "/logout",
            data={"csrf_token": self.csrf_token(alice, "/dashboard")},
        )
        self.assertEqual(alice_logout.status_code, 302)
        alice_relogin = app.test_client()
        alice_login = alice_relogin.post(
            "/login",
            data={
                "csrf_token": self.csrf_token(alice_relogin, "/login"),
                "username": "theme-alice",
                "password": "correct-horse-battery-theme-alice",
            },
            follow_redirects=True,
        )
        self.assertEqual(alice_login.request.path, "/dashboard")
        self.assertIn(
            "--color-primary: #6a3a7a",
            alice_login.get_data(as_text=True),
        )
        quick_theme_response = alice_relogin.post(
            "/account/theme",
            data={
                "csrf_token": self.csrf_token(
                    alice_relogin,
                    "/dashboard",
                ),
                "theme": "pink",
            },
        )
        self.assertEqual(quick_theme_response.status_code, 200)
        self.assertEqual(
            quick_theme_response.get_json(),
            {"theme": "pink"},
        )
        quick_dashboard_html = alice_relogin.get("/dashboard").get_data(
            as_text=True
        )
        quick_account_html = alice_relogin.get("/account").get_data(
            as_text=True
        )
        self.assertIn("--color-primary: #a83e72", quick_dashboard_html)
        self.assertIn("主題色：粉色", quick_dashboard_html)
        self.assertRegex(
            quick_account_html,
            r'value="pink"\s+checked',
        )
        self.assertIn(
            "--color-primary: #a83e72",
            quick_account_html,
        )
        quick_reloaded = app.test_client()
        quick_relogin = quick_reloaded.post(
            "/login",
            data={
                "csrf_token": self.csrf_token(quick_reloaded, "/login"),
                "username": "theme-alice",
                "password": "correct-horse-battery-theme-alice",
            },
            follow_redirects=True,
        )
        self.assertIn(
            "--color-primary: #a83e72",
            quick_relogin.get_data(as_text=True),
        )
        failed_theme = alice_relogin.post(
            "/account/theme",
            data={
                "csrf_token": self.csrf_token(
                    alice_relogin,
                    "/dashboard",
                ),
                "theme": "not-a-theme",
            },
        )
        self.assertEqual(failed_theme.status_code, 400)
        with closing(sqlite3.connect(self.module.DB_PATH)) as db:
            self.assertEqual(
                db.execute(
                    "SELECT theme FROM users WHERE username = ?",
                    ("theme-alice",),
                ).fetchone()[0],
                "pink",
            )
        quick_dashboard_html = alice_relogin.get("/dashboard").get_data(
            as_text=True
        )
        self.assertIn("body.style.setProperty(name, value)", quick_dashboard_html)
        self.assertIn("applyTheme(previousTheme)", quick_dashboard_html)
        self.assertIn("主題儲存失敗，請稍後再試", quick_dashboard_html)
        alice_project_path, _ = self.create_project(
            alice_relogin,
            "Theme Project",
            ["Theme Alice"],
        )
        for page_path in (
            "/dashboard",
            "/projects",
            alice_project_path,
            f"{alice_project_path}/tasks",
            f"{alice_project_path}/meetings",
            f"{alice_project_path}/calendar",
        ):
            page_html = alice_relogin.get(page_path).get_data(as_text=True)
            self.assertIn(
                "--color-primary: #a83e72",
                page_html,
                page_path,
            )

        theme_expectations = {
            "blue": "#2563EB",
            "purple": "#6a3a7a",
            "pink": "#a83e72",
            "black": "#171717",
            "green": "#23825d",
        }
        for theme_name, primary_color in theme_expectations.items():
            settings_response = alice_relogin.post(
                "/account",
                data={
                    "csrf_token": self.csrf_token(
                        alice_relogin,
                        "/account",
                    ),
                    "theme": theme_name,
                },
                follow_redirects=True,
            )
            self.assertEqual(settings_response.status_code, 200)
            settings_html = settings_response.get_data(as_text=True)
            self.assertIn("主題設定已儲存", settings_html)
            self.assertIn(f"--color-primary: {primary_color}", settings_html)
            self.assertIn("theme-check", settings_html)
            self.assertIn("✓", settings_html)
            if theme_name == "black":
                self.assertIn("--color-bg: #121517", settings_html)
                self.assertIn("--color-text: #f4f6f5", settings_html)
                self.assertIn("--swatch-border: #737373", settings_html)

            dashboard_html = alice_relogin.get("/dashboard").get_data(
                as_text=True
            )
            calendar_html = alice_relogin.get(
                f"{alice_project_path}/calendar"
            ).get_data(as_text=True)
            self.assertIn(
                f"--color-primary: {primary_color}",
                dashboard_html,
            )
            self.assertIn(
                f"--color-primary: {primary_color}",
                calendar_html,
            )

            reloaded = app.test_client()
            login_response = reloaded.post(
                "/login",
                data={
                    "csrf_token": self.csrf_token(reloaded, "/login"),
                    "username": "theme-alice",
                    "password": "correct-horse-battery-theme-alice",
                },
                follow_redirects=True,
            )
            self.assertEqual(login_response.request.path, "/dashboard")
            self.assertIn(
                f"--color-primary: {primary_color}",
                login_response.get_data(as_text=True),
            )

        legacy_client = app.test_client()
        legacy_login = legacy_client.post(
            "/login",
            data={
                "csrf_token": self.csrf_token(legacy_client, "/login"),
                "username": "legacy-blue",
                "password": "correct-horse-battery-legacy",
            },
            follow_redirects=True,
        )
        self.assertEqual(legacy_login.request.path, "/dashboard")
        self.assertIn(
            "--color-primary: #2563EB",
            legacy_login.get_data(as_text=True),
        )

    def test_dashboard_items_jump_to_their_exact_project_and_id(self):
        app = self.module.app
        alice = app.test_client()
        charlie = app.test_client()
        self.assertEqual(
            self.register(alice, "jump-alice").status_code,
            200,
        )
        self.assertEqual(
            self.register(charlie, "jump-charlie").status_code,
            200,
        )

        first_project_path, first_project_id = self.create_project(
            alice,
            "First Jump Project",
            ["Alice"],
        )
        second_project_path, second_project_id = self.create_project(
            alice,
            "Second Jump Project",
            ["Alice"],
        )
        first_due_date = (date.today() + timedelta(days=1)).isoformat()
        second_due_date = (date.today() + timedelta(days=2)).isoformat()

        with closing(sqlite3.connect(self.module.DB_PATH)) as db, db:
            first_member_id = db.execute(
                "SELECT id FROM members WHERE project_id = ?",
                (first_project_id,),
            ).fetchone()[0]
            second_member_id = db.execute(
                "SELECT id FROM members WHERE project_id = ?",
                (second_project_id,),
            ).fetchone()[0]
            first_task_id = db.execute(
                """
                INSERT INTO tasks
                    (project_id, title, due_date, status, owner_id)
                VALUES (?, '完成簡報', ?, '進行中', ?)
                """,
                (first_project_id, first_due_date, first_member_id),
            ).lastrowid
            second_task_id = db.execute(
                """
                INSERT INTO tasks
                    (project_id, title, due_date, status, owner_id)
                VALUES (?, '完成簡報', ?, '進行中', ?)
                """,
                (second_project_id, second_due_date, second_member_id),
            ).lastrowid
            meeting_result = db.execute(
                """
                INSERT INTO meetings
                    (project_id, title, organizer_id, status)
                VALUES (?, '完成簡報', ?, '已定案')
                RETURNING id
                """,
                (second_project_id, second_member_id),
            )
            meeting_id = meeting_result.fetchone()[0]
            meeting_result.close()
            meeting_start = (
                datetime.now() + timedelta(days=2)
            ).replace(hour=15, minute=0, second=0, microsecond=0)
            slot_result = db.execute(
                """
                INSERT INTO meeting_slots (meeting_id, starts_at, ends_at)
                VALUES (?, ?, ?) RETURNING id
                """,
                (
                    meeting_id,
                    meeting_start.isoformat(),
                    (meeting_start + timedelta(hours=1)).isoformat(),
                ),
            )
            slot_id = slot_result.fetchone()[0]
            slot_result.close()
            db.execute(
                "UPDATE meetings SET finalized_slot_id = ? WHERE id = ?",
                (slot_id, meeting_id),
            )
            db.execute(
                "INSERT INTO meeting_participants (meeting_id, member_id) VALUES (?, ?)",
                (meeting_id, second_member_id),
            )

        dashboard_html = alice.get("/dashboard").get_data(as_text=True)
        first_task_link = (
            f"{first_project_path}/tasks?task_id={first_task_id}"
        )
        second_task_link = (
            f"{second_project_path}/tasks?task_id={second_task_id}"
        )
        self.assertIn(f'href="{first_task_link}"', dashboard_html)
        self.assertIn(f'href="{second_task_link}"', dashboard_html)
        self.assertIn(
            f"month={second_due_date[:7]}&amp;day={second_due_date}"
            f"&amp;item_kind=task&amp;item_id={second_task_id}",
            dashboard_html,
        )
        self.assertIn(
            f"month={meeting_start:%Y-%m}&amp;day={meeting_start:%Y-%m-%d}"
            f"&amp;item_kind=meeting&amp;item_id={meeting_id}",
            dashboard_html,
        )

        first_task_page = alice.get(first_task_link)
        second_task_page = alice.get(second_task_link)
        self.assertEqual(first_task_page.status_code, 200)
        self.assertEqual(second_task_page.status_code, 200)
        self.assertIn(
            f'id="task-{first_task_id}"',
            first_task_page.get_data(as_text=True),
        )
        self.assertIn(
            f'id="task-{second_task_id}"',
            second_task_page.get_data(as_text=True),
        )

        calendar_path = (
            f"{second_project_path}/calendar"
            f"?month={second_due_date[:7]}&day={second_due_date}"
            f"&item_kind=task&item_id={second_task_id}"
        )
        calendar_page = alice.get(calendar_path)
        self.assertEqual(calendar_page.status_code, 200)
        calendar_html = calendar_page.get_data(as_text=True)
        self.assertIn(
            f'id="calendar-item-task-{second_task_id}"',
            calendar_html,
        )
        self.assertIn(
            "calendar-item.is-targeted",
            calendar_html,
        )

        meeting_calendar_path = (
            f"{second_project_path}/calendar"
            f"?month={meeting_start:%Y-%m}&day={meeting_start:%Y-%m-%d}"
            f"&item_kind=meeting&item_id={meeting_id}"
        )
        meeting_calendar_page = alice.get(meeting_calendar_path)
        self.assertEqual(meeting_calendar_page.status_code, 200)
        self.assertIn(
            f'id="calendar-item-meeting-{meeting_id}"',
            meeting_calendar_page.get_data(as_text=True),
        )

        unavailable = charlie.get(
            f"{first_project_path}/tasks?task_id={first_task_id}"
        )
        self.assertEqual(unavailable.status_code, 404)
        unavailable_html = unavailable.get_data(as_text=True)
        self.assertIn("找不到指定項目", unavailable_html)
        self.assertIn("/dashboard", unavailable_html)

        with closing(sqlite3.connect(self.module.DB_PATH)) as db, db:
            db.execute("DELETE FROM tasks WHERE id = ?", (first_task_id,))
        removed = alice.get(
            f"{first_project_path}/tasks?task_id={first_task_id}"
        )
        self.assertEqual(removed.status_code, 404)
        self.assertIn("找不到指定項目", removed.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
