import calendar
import urllib.request
import urllib.error
import hashlib
import json
import os
import re
import secrets
from contextlib import closing
from functools import wraps
from pathlib import Path
from datetime import date, datetime, timedelta, timezone
from urllib.parse import urlsplit
import click
from flask import (
    Flask,
    Response,
    abort,
    flash,
    jsonify,
    redirect,
    render_template_string,
    request,
    session,
    url_for,
)
from flask_wtf.csrf import CSRFProtect, generate_csrf
from markupsafe import escape
from werkzeug.security import check_password_hash, generate_password_hash
from database import (
    IntegrityError,
    connect_database,
    database_info,
    database_url_from_environment,
    initialize_postgres,
)

app = Flask(__name__)
secret_key = os.environ.get("SECRET_KEY")
if not secret_key:
    raise RuntimeError("請先設定 SECRET_KEY 環境變數再啟動 Flask。")
app.config.update(
    SECRET_KEY=secret_key,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "").lower()
    in ("1", "true", "yes"),
)
CSRFProtect(app)


@app.errorhandler(404)
def not_found(error):
    if request.args.get("task_id") or request.args.get("item_id"):
        return render_template_string(
            TARGET_NOT_FOUND_PAGE,
            description=error.description,
        ), 404
    return error.get_response()

# 資料庫會建立在 app.py 旁邊。
DB_PATH = Path(__file__).with_name("group_relay.db")
DATABASE_URL = database_url_from_environment(os.environ)

# 防止 Vercel 雲端環境誤用本機 SQLite 資料庫
if os.environ.get("VERCEL") == "1" and not DATABASE_URL:
    raise RuntimeError("Vercel 部署必須設定 DATABASE_URL。")



THEMES = {
    "blue": {
        "label": "藍色",
        "primary": "#2563EB",
        "primary_hover": "#1D4ED8",
        "accent": "#dceeff",
    },
    "purple": {
        "label": "紫色",
        "primary": "#6a3a7a",
        "primary_hover": "#4f275b",
        "accent": "#f2e3f8",
    },
    "pink": {
        "label": "粉色",
        "primary": "#a83e72",
        "primary_hover": "#7d2954",
        "accent": "#fde3ef",
    },
    "black": {
        "label": "黑色",
        "primary": "#171717",
        "primary_hover": "#2A2A2A",
        "accent": "#30363a",
    },
    "green": {
        "label": "綠色",
        "primary": "#23825d",
        "primary_hover": "#176344",
        "accent": "#dff3e5",
    },
}
DEFAULT_THEME = "blue"


def connect_db():
    return connect_database(DATABASE_URL, DB_PATH)


def hash_invitation_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def normalize_theme(value):
    return value if value in THEMES else DEFAULT_THEME


def get_user_theme(db, user_id):
    user = db.execute(
        "SELECT theme FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    return normalize_theme(user["theme"] if user and user["theme"] else None)


def save_user_theme(db, user_id, theme_name):
    if theme_name not in THEMES:
        raise ValueError("Invalid theme")
    result = db.execute(
        "UPDATE users SET theme = ? WHERE id = ?",
        (theme_name, user_id),
    )
    if result.rowcount != 1:
        raise LookupError("User not found")


def theme_context(theme_name):
    theme_name = normalize_theme(theme_name)
    theme = THEMES[theme_name]
    is_dark = theme_name == "black"
    return {
        "theme_name": theme_name,
        "theme_label": theme["label"],
        "primary": theme["primary"],
        "primary_hover": theme["primary_hover"],
        "accent": theme["accent"],
        "swatch_border": "#737373" if theme_name == "black" else theme["primary"],
        "bg": "#121517" if is_dark else "#f7f8f5",
        "surface": "#20252a" if is_dark else "#ffffff",
        "text": "#f4f6f5" if is_dark else "#18231b",
        "muted": "#bdc6bf" if is_dark else "#526157",
        "border": "#596268" if is_dark else "#aeb8b1",
        "button_text": "#ffffff",
        "focus": "#8bc2ff" if is_dark else "#0b65c2",
    }


def theme_options():
    return [
        {
            "name": name,
            "label": values["label"],
            "color": values["primary"],
            "swatch_border": "#737373" if name == "black" else values["primary"],
        }
        for name, values in THEMES.items()
    ]


def all_theme_contexts():
    return {
        name: theme_context(name)
        for name in THEMES
    }


def get_project_membership(db, project_id, user_id):
    return db.execute(
        """
        SELECT project_memberships.member_id, project_memberships.role,
               members.name AS member_name
        FROM project_memberships
        JOIN members
            ON members.id = project_memberships.member_id
            AND members.project_id = project_memberships.project_id
        WHERE project_memberships.project_id = ?
            AND project_memberships.user_id = ?
            AND EXISTS (SELECT 1 FROM projects WHERE id=project_memberships.project_id AND deleted_at IS NULL)
        """,
        (project_id, user_id),
    ).fetchone()


def require_project_membership(db, project_id):
    membership = get_project_membership(db, project_id, session["user_id"])
    if membership is None:
        abort(404)
    return membership


@app.before_request
def validate_session_version():
    uid = session.get("user_id")
    if uid is None:
        return
    with closing(connect_db()) as db, db:
        row = db.execute("SELECT session_version FROM users WHERE id=?", (uid,)).fetchone()
    if row is None or session.get("session_version", 0) != row[0]:
        session.clear()


def login_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if session.get("user_id") is None:
            if request.method == "GET":
                session["_next"] = request.full_path.rstrip("?")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped_view


def redirect_after_login(next_url=""):
    next_url = next_url or session.pop("_next", "")
    if next_url.startswith("/") and not next_url.startswith("//"):
        return recovery_redirect(next_url) if re.fullmatch(r"/account/email/verify/[A-Za-z0-9_-]+", next_url) else redirect(next_url)
    return redirect(url_for("personal_dashboard"))


def initialize_sqlite():
    with closing(connect_db()) as db, db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS projects (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL
            )
        """)
        if "deleted_at" not in {row[1] for row in db.execute("PRAGMA table_info(projects)").fetchall()}:
            db.execute("ALTER TABLE projects ADD COLUMN deleted_at TEXT")
        db.execute("""
            CREATE TABLE IF NOT EXISTS members (
                id INTEGER PRIMARY KEY,
                project_id INTEGER NOT NULL REFERENCES projects(id),
                name TEXT NOT NULL,
                group_name TEXT NOT NULL,
                skills TEXT NOT NULL
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS tasks (
                id INTEGER PRIMARY KEY,
                project_id INTEGER NOT NULL REFERENCES projects(id),
                title TEXT NOT NULL,
                due_date TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT '待認領'
            )
        """)
        member_columns = {column[1] for column in db.execute("PRAGMA table_info(members)")}
        for column, kind in (("removed_at", "TEXT"), ("removed_user_id", "BIGINT"), ("removal_history", "TEXT")):
            if column not in member_columns:
                db.execute(f"ALTER TABLE members ADD COLUMN {column} {kind}")
        # 第一次執行時，替現有任務表補上負責人欄位。
        columns = {column[1] for column in db.execute("PRAGMA table_info(tasks)")}
        if "owner_id" not in columns:
            db.execute("ALTER TABLE tasks ADD COLUMN owner_id INTEGER REFERENCES members(id)")
        if "submission_url" not in columns:
            db.execute("ALTER TABLE tasks ADD COLUMN submission_url TEXT")
        if "reviewer_id" not in columns:
            db.execute("ALTER TABLE tasks ADD COLUMN reviewer_id INTEGER REFERENCES members(id)")
        if "return_reason" not in columns:
            db.execute("ALTER TABLE tasks ADD COLUMN return_reason TEXT")
        if "due_time" not in columns:
            db.execute("ALTER TABLE tasks ADD COLUMN due_time TEXT")
        if "cancelled_at" not in columns:
            db.execute("ALTER TABLE tasks ADD COLUMN cancelled_at TEXT")
        if "cancelled_by" not in columns:
            db.execute("ALTER TABLE tasks ADD COLUMN cancelled_by INTEGER REFERENCES members(id)")
        if "previous_status" not in columns:
            db.execute("ALTER TABLE tasks ADD COLUMN previous_status TEXT")
        for column, definition in [('progress_percent', 'INTEGER NOT NULL DEFAULT 0 CHECK (progress_percent BETWEEN 0 AND 100)'), ('work_state', "TEXT NOT NULL DEFAULT '正常進行'"), ('progress_done', "TEXT NOT NULL DEFAULT ''"), ('progress_next', "TEXT NOT NULL DEFAULT ''"), ('progress_note', "TEXT NOT NULL DEFAULT ''"), ('progress_updated_at', 'TEXT')]:
            if column not in columns:
                db.execute(f"ALTER TABLE tasks ADD COLUMN {column} {definition}")
        db.execute("""CREATE TABLE IF NOT EXISTS task_progress_history (id INTEGER PRIMARY KEY, task_id INTEGER NOT NULL REFERENCES tasks(id), member_id INTEGER NOT NULL REFERENCES members(id), progress_percent INTEGER NOT NULL, work_state TEXT NOT NULL, progress_done TEXT NOT NULL, progress_next TEXT NOT NULL, progress_note TEXT NOT NULL, created_at TEXT NOT NULL)""")
        db.execute("""
            CREATE TABLE IF NOT EXISTS calendar_events (
                id INTEGER PRIMARY KEY,
                project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                title TEXT NOT NULL,
                event_date TEXT NOT NULL,
                is_all_day INTEGER NOT NULL DEFAULT 1 CHECK (is_all_day IN (0, 1)),
                starts_at TEXT,
                ends_at TEXT,
                created_by INTEGER NOT NULL REFERENCES members(id),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        db.execute("""
            CREATE INDEX IF NOT EXISTS calendar_events_project_date_idx
            ON calendar_events(project_id, event_date, starts_at)
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS meetings (
                id INTEGER PRIMARY KEY,
                project_id INTEGER NOT NULL REFERENCES projects(id),
                title TEXT NOT NULL,
                organizer_id INTEGER NOT NULL REFERENCES members(id),
                status TEXT NOT NULL DEFAULT '徵求回覆',
                finalized_slot_id INTEGER
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS meeting_participants (
                meeting_id INTEGER NOT NULL REFERENCES meetings(id),
                member_id INTEGER NOT NULL REFERENCES members(id),
                PRIMARY KEY (meeting_id, member_id)
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS meeting_slots (
                id INTEGER PRIMARY KEY,
                meeting_id INTEGER NOT NULL REFERENCES meetings(id),
                starts_at TEXT NOT NULL,
                ends_at TEXT NOT NULL
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS meeting_responses (
                slot_id INTEGER NOT NULL REFERENCES meeting_slots(id),
                member_id INTEGER NOT NULL REFERENCES members(id),
                answer TEXT NOT NULL CHECK (answer IN ('可以', '勉強可以', '不行')),
                PRIMARY KEY (slot_id, member_id)
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                theme TEXT NOT NULL DEFAULT 'blue'
            )
        """)
        user_columns = {
            column[1] for column in db.execute("PRAGMA table_info(users)")
        }
        if "theme" not in user_columns:
            db.execute(
                "ALTER TABLE users ADD COLUMN theme TEXT NOT NULL DEFAULT 'blue'"
            )
        if "session_version" not in user_columns:
            db.execute("ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 0")
        if "verified_email" not in user_columns:
            db.execute("ALTER TABLE users ADD COLUMN verified_email TEXT")
        db.execute("CREATE UNIQUE INDEX IF NOT EXISTS users_verified_email_idx ON users(verified_email)")
        db.execute("""CREATE TABLE IF NOT EXISTS recovery_tokens (
            token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            purpose TEXT NOT NULL, email TEXT NOT NULL, expires_at TEXT NOT NULL, created_at TEXT NOT NULL
        )""")
        db.execute("""CREATE TABLE IF NOT EXISTS recovery_limits (
            scope TEXT PRIMARY KEY, next_at TEXT NOT NULL
        )""")
        db.execute("""
            CREATE TABLE IF NOT EXISTS project_memberships (
                project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                member_id INTEGER NOT NULL REFERENCES members(id) ON DELETE CASCADE,
                role TEXT NOT NULL CHECK (role IN ('owner', 'member')),
                PRIMARY KEY (project_id, user_id),
                UNIQUE (project_id, member_id)
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS project_invitations (
                id INTEGER PRIMARY KEY,
                token_hash TEXT NOT NULL UNIQUE,
                project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                member_id INTEGER NOT NULL REFERENCES members(id) ON DELETE CASCADE,
                created_by INTEGER NOT NULL REFERENCES users(id),
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                accepted_by INTEGER REFERENCES users(id),
                accepted_at TEXT,
                revoked_at TEXT
            )
        """)
        db.execute("""
            CREATE INDEX IF NOT EXISTS project_memberships_user_idx
            ON project_memberships(user_id, project_id)
        """)
        db.execute("""
            CREATE INDEX IF NOT EXISTS project_invitations_project_idx
            ON project_invitations(project_id, member_id, expires_at)
        """)


if DATABASE_URL is None:
    initialize_sqlite()
    with closing(connect_db()) as db, db:
        for table in ("calendar_events", "meetings", "projects"):
            if "deleted_at" not in {row[1] for row in db.execute(f"PRAGMA table_info({table})")}:
                db.execute(f"ALTER TABLE {table} ADD COLUMN deleted_at TEXT")
        if "vote_deadline" not in {row[1] for row in db.execute("PRAGMA table_info(meetings)")}:
            db.execute("ALTER TABLE meetings ADD COLUMN vote_deadline TEXT")
        db.execute("""CREATE TABLE IF NOT EXISTS personal_calendar_items (
 id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 kind TEXT NOT NULL CHECK(kind IN ('todo','schedule')), title TEXT NOT NULL,
 event_date TEXT NOT NULL, event_time TEXT, completed INTEGER NOT NULL DEFAULT 0 CHECK(completed IN (0,1)), deleted_at TEXT
)""")
        db.execute("""CREATE TABLE IF NOT EXISTS operation_receipts (
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    route TEXT NOT NULL,
    token TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (user_id, route, token)
)""")


@app.cli.command("db-init")
def db_init_command():
    if DATABASE_URL is None:
        raise click.ClickException("PostgreSQL 初始化需要設定 DATABASE_URL。")
    initialize_postgres(DATABASE_URL, Path(__file__).with_name("schema_postgres.sql"))
    click.echo("PostgreSQL Schema 已建立或確認完成。")


@app.cli.command("db-check")
def db_check_command():
    info = database_info(DATABASE_URL, DB_PATH)
    click.echo(f"後端：{info['backend']}")
    click.echo(f"資料庫：{info['database']}")
    click.echo(f"伺服器：{info['server']}")
    click.echo(f"使用者：{info['user']}")
    click.echo(f"版本：{info['version']}")

PAGE = """
<!doctype html>
<html lang="zh-Hant">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>小組接力</title>
    <style>
        * {
            box-sizing: border-box;
        }

        body {
            max-width: 1080px;
            margin: 0 auto;
            padding: 16px;
            line-height: 1.5;
        }

        a,
        p,
        dd,
        label {
            overflow-wrap: anywhere;
        }

        input,
        select,
        textarea,
        button {
            max-width: 100%;
            font: inherit;
        }

        input,
        select,
        textarea {
            width: 100%;
        }

        input[type="checkbox"] {
            width: auto;
        }

        input[type="radio"] {
            width: auto;
        }

        button,
        .project-nav a {
            min-height: 44px;
            padding: 8px 14px;
        }

        .project-header {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
        }

        .project-header h2,
        .project-header p {
            margin: 0;
        }

        .project-nav {
            display: flex;
            flex-wrap: wrap;
            gap: 8px;
        }

        .project-nav a {
            display: inline-flex;
            align-items: center;
            border: 1px solid #777;
            border-radius: 6px;
        }

        .page-section {
            margin-top: 28px;
            scroll-margin-top: 12px;
        }

        .filter-form,
        .publish-form,
        .task-action-form {
            display: flex;
            flex-wrap: wrap;
            align-items: end;
            gap: 12px;
        }

        .filter-form label,
        .publish-form label,
        .task-action-form label {
            display: grid;
            flex: 1 1 180px;
            gap: 4px;
            min-width: 0;
        }

        .publish-form p {
            flex: 1 1 180px;
            min-width: 0;
            margin: 0;
        }

        .publish-form p label {
            width: 100%;
        }

        .task-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(min(100%, 280px), 1fr));
            gap: 14px;
            padding: 0;
        }

        .task-card {
            min-width: 0;
            padding: 16px;
            border: 1px solid #aaa;
            border-radius: 8px;
        }

        .task-card h3 {
            margin-top: 0;
            overflow-wrap: anywhere;
        }

        .task-details {
            display: grid;
            grid-template-columns: max-content minmax(0, 1fr);
            gap: 4px 10px;
        }

        .task-details dt {
            font-weight: 600;
        }

        .task-details dd {
            margin: 0;
        }

        .task-status {
            display: inline-block;
            margin: 10px 0;
            padding: 2px 10px;
            border: 1px solid #777;
            border-radius: 999px;
        }

        @media (max-width: 600px) {
            body {
                padding: 12px;
            }

            .project-header {
                align-items: stretch;
            }

            .project-nav a {
                flex: 1 1 100px;
                justify-content: center;
                text-align: center;
            }

            .task-grid {
                grid-template-columns: minmax(0, 1fr);
            }

            .filter-form,
            .publish-form,
            .task-action-form {
                align-items: stretch;
            }

            .filter-form label,
            .task-action-form label {
                flex-basis: 100%;
            }

            .publish-form p {
                flex-basis: 100%;
            }

            .filter-form button,
            .publish-form button,
            .task-action-form button {
                width: 100%;
            }
        }
    body {background:var(--color-bg);color:var(--color-text);}
        a {color:inherit;} body > form, #members fieldset {background:var(--color-surface);border:1px solid var(--color-border);border-radius:12px;padding:20px;margin:16px 0;min-width:0;}
        input:not([type=radio]):not([type=checkbox]),select,textarea {padding:10px;border:1px solid var(--color-border);border-radius:8px;background:var(--color-surface);color:var(--color-text);min-height:44px;}
        button {background:var(--color-primary);color:white;border:1px solid var(--color-border);border-radius:8px;cursor:pointer;}
        #members {display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px;} #members fieldset {margin:0 0 16px;} #members legend {font-weight:600;}
        @media(max-width:650px){ #members{grid-template-columns:1fr;}body > form{padding:14px;}}
    </style>
</head>
<body style="--color-bg: {{ theme.bg }}; --color-surface: {{ theme.surface }}; --color-text: {{ theme.text }}; --color-muted: {{ theme.muted }}; --color-border: {{ theme.border }}; --color-primary: {{ theme.primary }}; --color-primary-hover: {{ theme.primary_hover }}; --color-accent: {{ theme.accent }}; --color-focus: {{ theme.focus }}; --color-button-text: {{ theme.button_text }};">
    <h1>小組接力</h1>
    {% if current_username %}
        <form method="post" action="{{ url_for('logout') }}">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <button type="submit">登出 {{ current_username }}</button>
        </form>
    {% endif %}

    {% if project_name %}
        <header class="project-header">
            <div>
                <h2>{{ project_name }}</h2>
                <p id="task-summary">
                    共 {{ members|length }} 位成員｜
                    <span id="task-completed-count">{{ completed_task_count }}</span>／{{ total_task_count }} 項已完成
                </p>
            </div>
            <nav class="project-nav" aria-label="專案功能">
                <a href="#tasks">任務清單</a>
                <a href="#meetings">約時間</a>
                <a href="{{ url_for('project_calendar',
                                    project_id=project_id,
                                    member_id=selected_member_id) }}">行事曆</a>
                <a href="{{ url_for('personal_dashboard') }}">個人總覽</a>
                <a href="{{ url_for('account_settings') }}">帳號設定</a>
            </nav>
        </header>

        {% with messages = get_flashed_messages(with_categories=true) %}
            {% if messages %}
                {% for category, message in messages %}
                    {% if category == 'invitation' %}
                        <p role="status">邀請連結（請在 7 天內使用一次）：
                            <a data-invite-link href="{{ message }}">{{ message }}</a> <button type="button" data-copy-invite>複製邀請連結</button> <span aria-live="polite" data-copy-status></span>
                        </p>
                    {% else %}
                        <p class="relay-notice" role="status">{{ message }}</p>
                    {% endif %}
                {% endfor %}
            {% endif %}
        {% endwith %}

        <ul>
        {% for member in members %}
            <li>
                {{ member.name }}｜{{ member.group or '無分組' }}
                {% if member.skills %}｜擅長：{{ member.skills }}{% endif %}
                {% if member.username %}｜帳號：{{ member.username }}{% endif %}
                {% if is_project_owner and not member.username %}｜尚未加入{% endif %}
            </li>
        {% endfor %}
        </ul>

        {% if is_project_owner and unlinked_members %}
            <section class="page-section">
                <h2>邀請組員</h2>
                <p>連結會在 7 天後失效，且只能使用一次。</p>
                <form method="post"
                      action="{{ url_for('create_project_invitation',
                                         project_id=project_id) }}">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                    <label>要邀請的組員名額
                        <select name="member_id" required>
                            <option value="">請選擇尚未加入的組員</option>
                            {% for member in unlinked_members %}
                                <option value="{{ member.id }}">{{ member.name }}</option>
                            {% endfor %}
                        </select>
                    </label>
                    <button type="submit">產生邀請連結</button>
                </form>
            </section>
        {% endif %}

        <section id="tasks" class="page-section">
        <h2>任務清單</h2>

        <form method="get" class="filter-form">
            <label for="task-member-filter">顯示</label>
            <select id="task-member-filter" name="member_id">
                <option value="" {% if selected_member_id is none %}selected{% endif %}>
                    全部任務
                </option>
                {% for member in members %}
                    <option value="{{ member.id }}"
                            {% if selected_member_id == member.id %}selected{% endif %}>
                        {{ member.name }} 的未完成任務
                    </option>
                {% endfor %}
            </select>
            <button type="submit">查看任務</button>
        </form>

        {% if task_error %}
            <p role="alert">{{ task_error }}</p>
        {% endif %}

        <form method="post" class="publish-form">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <p><label>任務名稱
                <input name="task_title" required maxlength="100"
                       placeholder="例如：完成簡報初稿">
            </label></p>

            <p><label>交件期限
                <input type="date" name="due_date" required>
            </label></p>
            <p><label>截止時間（選填）
                <input type="time" name="due_time">
            </label></p>

            <button type="submit">發布任務</button>
        </form>

        <div id="task-list" data-poll-url="{{ url_for('project_tasks', project_id=project_id) }}">
            {{ task_list_html|safe }}
        </div>
        </section>

        <section id="meetings" class="page-section">
        <h2>約時間</h2>
        <form method="post" action="{{ url_for('create_meeting', project_id=project_id) }}">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <p><label>會議名稱
                <input name="meeting_title" required maxlength="100">
            </label></p>

            <p>發起人：{{ current_member_name }}（目前登入帳號）</p>

            <fieldset class="participant-options">
                <legend>參加組員（至少選一位）</legend>
                {% for member in active_members %}
                    <label>
                        <input type="checkbox" name="participant_ids"
                               value="{{ member.id }}">
                        {{ member.name }}
                    </label>
                {% endfor %}
            </fieldset>

            <div class="slot-grid">
                {% for slot_number in meeting_slot_numbers %}
                    <fieldset>
                        <legend>候選時段 {{ slot_number }}</legend>
                        <label>開始
                            <input type="datetime-local" name="slot_start"
                                   {% if slot_number <= 2 %}required{% endif %}>
                        </label>
                        <label>結束
                            <input type="datetime-local" name="slot_end"
                               {% if slot_number <= 2 %}required{% endif %}>
                        </label>
                    </fieldset>
                {% endfor %}
            </div>

            <button type="submit">建立約時間</button>
        </form>

        {% if open_meetings %}
            <h2>等待回覆的會議</h2>
            {% for meeting in open_meetings %}
                <section>
                    <h3>{{ meeting.title }}</h3>
                    <p>發起人：{{ meeting.organizer_name }}</p>
                    <p>參加者：{{ meeting.participant_names|join('、') }}</p>

                    {% for slot in meeting.slots %}
                        <article>
                            <h4>{{ slot.starts_display }} 至 {{ slot.ends_display }}</h4>
                            {% if slot.unanimous %}
                                <p>全員都選「可以」</p>
                            {% elif slot.provisional %}
                                <p>暫定</p>
                            {% endif %}
                            <p>
                                可以 {{ slot.can_count }} 人｜
                                勉強可以 {{ slot.maybe_count }} 人｜
                                不行 {{ slot.no_count }} 人
                            </p>
                            <ul>
                                {% for response in slot.responses %}
                                    <li>{{ response.name }}：{{ response.answer }}</li>
                                {% endfor %}
                            </ul>
                            {% if slot.missing_names %}
                                <p>還需要等：{{ slot.missing_names|join('、') }}</p>
                            {% endif %}
                            {% if slot.unavailable_names %}
                                <p>無法出席：{{ slot.unavailable_names|join('、') }}</p>
                            {% endif %}

                            {% if current_member_id in meeting.participant_ids %}
                            <form method="post"
                                  action="{{ url_for('respond_to_meeting_slot',
                                                     meeting_id=meeting.id,
                                                     slot_id=slot.id) }}">
                                <input type="hidden" name="csrf_token"
                                       value="{{ csrf_token() }}">
                                <label>我的回覆
                                    <select name="answer" required>
                                        <option value="">請選擇</option>
                                        <option value="可以" {% if slot.answers.get(current_member_id) == '可以' %}selected{% endif %}>可以</option>
                                        <option value="勉強可以" {% if slot.answers.get(current_member_id) == '勉強可以' %}selected{% endif %}>勉強可以</option>
                                        <option value="不行" {% if slot.answers.get(current_member_id) == '不行' %}selected{% endif %}>不行</option>
                                    </select>
                                </label>
                                <button type="submit">儲存回覆</button>
                            </form>
                            {% else %}
                                <p>只有受邀參加者可以回覆。</p>
                            {% endif %}

                            {% if slot.missing_names %}
                                <p>還有人未回覆，這個時段暫不可定案。</p>
                            {% else %}
                                {% if current_member_id == meeting.organizer_id or (is_project_owner and meeting.organizer_removed) %}
                                <form method="post"
                                      action="{{ url_for('finalize_meeting',
                                                         meeting_id=meeting.id) }}">
                                    <input type="hidden" name="csrf_token"
                                           value="{{ csrf_token() }}">
                                    <input type="hidden" name="slot_id"
                                           value="{{ slot.id }}">
                                    <button type="submit">定案此時段</button>
                                </form>
                                {% endif %}
                            {% endif %}
                        </article>
                    {% endfor %}
                </section>
            {% endfor %}
        {% endif %}

        <h2>已定案會議</h2>
        {% if finalized_meetings %}
            {% for meeting in finalized_meetings %}
                <section>
                    <h3>{{ meeting.title }}</h3>
                    <p>時間：{{ meeting.final_slot.starts_display }}
                       至 {{ meeting.final_slot.ends_display }}</p>
                    <p>參加者：{{ meeting.participant_names|join('、') }}</p>
                    {% if meeting.final_slot.unavailable_names %}
                        <p>無法出席：{{ meeting.final_slot.unavailable_names|join('、') }}</p>
                    {% else %}
                        <p>全體參加者都沒有選「不行」。</p>
                    {% endif %}
                </section>
            {% endfor %}
        {% else %}
            <p>目前沒有已定案會議。</p>
        {% endif %}
        </section>
        <a href="{{ url_for('personal_dashboard') }}">回到個人總覽</a>
    {% else %}
        <h2>建立專案</h2>
        <p><a href="{{ url_for('personal_dashboard') }}">回到個人總覽</a></p>
        {% if error %}<p role="alert">{{ error }}</p>{% endif %}

        <form method="post">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <p><label>專案名稱
                <input name="project_name" required maxlength="80">
            </label></p>

            <p><label>組員人數
                <input id="count" name="count" type="number"
                       value="4" min="1" max="20" required>
            </label></p>

            <div id="members"></div>
            <button type="submit">建立並進入專案</button>
        </form>

<script>
    const count = document.querySelector("#count");
    const members = document.querySelector("#members");

    function updateMemberFields() {
        if (!count.validity.valid) return;

        const targetCount = Number(count.value);

        // 人數減少時，只移除最後多出來的欄位。
        while (members.children.length > targetCount) {
            members.lastElementChild.remove();
        }

        // 人數增加時，保留已填的資料，補上新的欄位。
        while (members.children.length < targetCount) {
            const number = members.children.length + 1;
            const fields = document.createElement("fieldset");

            fields.innerHTML =
                '<legend>成員 ' + number + '</legend>' +
                '<p><label><input type="radio" name="owner_member_index" value="' +
                (number - 1) + '" required> 這是我的資料</label></p>' +
                '<p><label>姓名 <input name="member_name" required></label></p>' +
                '<p><label>組別（選填） <input name="group"></label></p>' +
                '<p><label>擅長項目（選填） <input name="skills"></label></p>';

            members.appendChild(fields);
        }
    }

    count.addEventListener("input", updateMemberFields);
    updateMemberFields();
</script>
    {% endif %}
<script>
(() => {
    const taskList = document.getElementById("task-list");
    const taskCompletedCount = document.getElementById("task-completed-count");
    const filter = document.getElementById("task-member-filter");
    if (!taskList || !taskCompletedCount || !filter) {
        return;
    }

    let pollTimer = null;
    let requestInFlight = false;
    let updatePending = false;

    const hasActiveTaskForm = () =>
        (taskList.contains(document.activeElement) || taskList.querySelector("details[open]"));

    const pollTasks = async () => {
        if (requestInFlight || document.hidden) {
            return;
        }

        requestInFlight = true;
        const query = filter.value
            ? `?member_id=${encodeURIComponent(filter.value)}`
            : "";

        try {
            const response = await fetch(`${taskList.dataset.pollUrl}${query}`, {
                headers: {"Accept": "application/json"},
            });
            if (!response.ok) {
                return;
            }

            const data = await response.json();
            if (hasActiveTaskForm()) {
                updatePending = true;
                return;
            }

            taskList.innerHTML = data.task_list_html;
            taskCompletedCount.textContent = data.completed_count;
            updatePending = false;
        } catch {
            // 保留目前畫面，下一輪再試。
        } finally {
            requestInFlight = false;
        }
    };

    const startPolling = () => {
        if (pollTimer !== null || document.hidden) {
            return;
        }
        pollTasks();
        pollTimer = window.setInterval(pollTasks, 5000);
    };

    const stopPolling = () => {
        if (pollTimer !== null) {
            window.clearInterval(pollTimer);
            pollTimer = null;
        }
    };

    document.addEventListener("visibilitychange", () => {
        if (document.hidden) {
            stopPolling();
            return;
        }
        startPolling();
    });

    taskList.addEventListener("focusout", () => {
        window.setTimeout(() => {
            if (updatePending && !hasActiveTaskForm()) {
                pollTasks();
            }
        }, 0);
    });

    startPolling();
})();
</script>
</body>
</html>
"""

TASK_LIST_TEMPLATE = """
{% if tasks %}
    <div class="task-grid">
    {% for task in tasks %}
        <article class="task-card" id="task-{{ task.id }}"
                 data-task-id="{{ task.id }}"
                 tabindex="-1">
            <h3>{{ task.title }}</h3>
            <dl class="task-details">
                <dt>負責人</dt>
                <dd>{{ task.owner_name or '待認領' }}</dd>
                <dt>截止日</dt>
                <dd>{{ task.due_date }}{% if task.due_time %} {{ task.due_time }}{% endif %}</dd>
            </dl>
            <span class="task-status task-status--{{ {
                '待認領': 'pending',
                '進行中': 'active',
                '待確認': 'review',
                '已完成': 'done'
            }[task.status] }}">狀態：{{ task.status }}</span>

            {% if is_project_owner or task.owner_id is none or task.owner_id == current_member_id %}
            <div class="task-action-form">
                <a href="{{ url_for('project_calendar', project_id=project_id, month=task.due_date[:7], day=task.due_date, edit_kind='task', edit_id=task.id) }}">編輯任務</a>
                <form method="post" action="{{ url_for('cancel_calendar_task', project_id=project_id, task_id=task.id) }}" onsubmit="return confirm('確定取消任務？72 小時內可復原。')">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                    <input type="hidden" name="return_to" value="tasks">
                    <button type="submit">取消任務</button>
                </form>
            </div>
            {% endif %}

            <div class="task-progress-summary">
                <p>工作進度：{{ task.progress_percent }}% ｜ {{ task.work_state }}</p>
                <progress max="100" value="{{ task.progress_percent }}" style="width:100%"></progress>
                {% if task.progress_updated_at %}<p>更新：{{ task.progress_updated_at }}</p>{% endif %}
                {% if task.progress_done %}<p>已完成：{{ task.progress_done }}</p>{% endif %}
                {% if task.progress_next %}<p>下一步：{{ task.progress_next }}</p>{% endif %}
                {% if task.progress_note %}<p>備註／阻礙：{{ task.progress_note }}</p>{% endif %}
            </div>
            {% if current_member_id == task.owner_id and task.status == '進行中' %}
            <details class="progress-editor"><summary>更新工作進度</summary>
                <form method="post" class="task-action-form" action="{{ url_for('update_task_progress', task_id=task.id) }}">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                    <label>進度（%）<input type="number" name="progress_percent" min="0" max="100" required value="{{ task.progress_percent }}"></label>
                    <label>工作狀態<select name="work_state">{% for state in ['正常進行','等待中','遇到阻礙'] %}<option {% if task.work_state == state %}selected{% endif %}>{{ state }}</option>{% endfor %}</select></label>
                    <label>已完成事項<textarea name="progress_done" maxlength="1000">{{ task.progress_done }}</textarea></label>
                    <label>下一步<textarea name="progress_next" maxlength="1000">{{ task.progress_next }}</textarea></label>
                    <label>備註／阻礙<textarea name="progress_note" maxlength="1000">{{ task.progress_note }}</textarea></label>
                    <button type="submit">儲存進度</button>
                </form>
            </details>
            {% endif %}
            {% if task.history %}<details class="progress-history"><summary>進度歷史（{{ task.history|length }}）</summary>
                {% for entry in task.history %}<p>{{ entry.created_at }} ｜ {{ entry.author }} ｜ {{ entry.progress_percent }}% ｜ {{ entry.work_state }}<br>已完成：{{ entry.progress_done }}<br>下一步：{{ entry.progress_next }}<br>備註：{{ entry.progress_note }}</p>{% endfor %}
            </details>{% endif %}
            {% if task.status == '待認領' and not task.owner_id %}
                <form method="post" class="task-action-form"
                      action="{{ url_for('claim_task', task_id=task.id) }}">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                    <p>由目前登入的組員認領。</p>
                    <button type="submit">認領任務</button>
                </form>
            {% elif task.status == '進行中' and task.owner_id %}
                {% if task.return_reason %}
                    <p>退回原因：{{ task.return_reason }}</p>
                {% endif %}
                {% if current_member_id == task.owner_id %}
                <form method="post" class="task-action-form"
                      action="{{ url_for('submit_task', task_id=task.id) }}">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                    <label>交件連結
                        <input type="url" name="submission_url"
                               maxlength="2048" required>
                    </label>
                    <label>確認人
                        <select name="reviewer_id" required>
                            <option value="">請選擇確認人</option>
                            {% for member in active_members %}
                                {% if member.id != task.owner_id %}
                                    <option value="{{ member.id }}">{{ member.name }}</option>
                                {% endif %}
                            {% endfor %}
                        </select>
                    </label>
                    <button type="submit">送出交件</button>
                </form>
                {% else %}
                    <p>只有負責人可以交件。</p>
                {% endif %}
            {% endif %}

            {% if task.status in ('待確認', '已完成') %}
                {% if task.submission_url %}
                    <p>交件連結：
                        <a href="{{ task.submission_url }}"
                           target="_blank" rel="noopener noreferrer">
                            {{ task.submission_url }}
                        </a>
                    </p>
                {% endif %}
                {% if task.reviewer_name %}
                    <p>確認人：{{ task.reviewer_name }}</p>
                {% endif %}
            {% endif %}

            {% if task.status == '待確認' %}
                {% if current_member_id == task.reviewer_id %}
                <form method="post" class="task-action-form"
                      action="{{ url_for('review_task', task_id=task.id) }}">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                    <label>退回原因（退回時必填）
                        <textarea name="return_reason" maxlength="500"></textarea>
                    </label>
                    <button type="submit" name="decision" value="confirm">
                        確認完成
                    </button>
                    <button type="submit" name="decision" value="return">
                        退回修改
                    </button>
                </form>
                {% else %}
                    <p>等待指定確認人處理。</p>
                {% endif %}
            {% endif %}
        </article>
    {% endfor %}
    </div>
{% else %}
    <p>目前還沒有任務。</p>
{% endif %}
"""

PROJECT_LAYOUT = """
<!doctype html>
<html lang="zh-Hant">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>{{ project_name }}｜{{ page_title }}｜小組接力</title>
    <style>
        * { box-sizing: border-box; }
        :root {
            --color-bg: #f7f8f5;
            --color-surface: #ffffff;
            --color-text: #18231b;
            --color-muted: #526157;
            --color-border: #aeb8b1;
            --color-primary: #23643b;
            --color-primary-hover: #174927;
            --color-focus: #0b65c2;
            --radius-sm: 8px;
            --radius-md: 12px;
            --radius-pill: 999px;
            --shadow-card: 0 2px 10px rgb(24 35 27 / 8%);
        }
        body {
            max-width: 1280px;
            margin: 0 auto;
            padding: clamp(12px, 2vw, 24px);
            color: var(--color-text);
            background: var(--color-bg);
            font-size: clamp(16px, 1.1vw, 18px);
            line-height: 1.5;
        }
        h1 { font-size: clamp(1.75rem, 4vw, 2.35rem); }
        h2 { font-size: clamp(1.35rem, 3vw, 1.75rem); }
        h3 { font-size: clamp(1.15rem, 2vw, 1.35rem); }
        h1, h2, h3, p, dd, li, a, label {
            overflow-wrap: anywhere;
            word-break: normal;
        }
        a { color: var(--color-primary); }
        input, select, textarea, button {
            max-width: 100%;
            font: inherit;
        }
        input, select, textarea { width: 100%; }
        input, select, textarea {
            min-height: 44px;
            padding: 8px 10px;
            border: 1px solid var(--color-border);
            border-radius: var(--radius-sm);
            background: var(--color-surface);
        }
        input[type="checkbox"], input[type="radio"] {
            width: 20px;
            min-height: 20px;
            accent-color: var(--color-primary);
        }
        button, .project-nav a {
            min-height: 44px;
            padding: 8px 14px;
            border-radius: var(--radius-sm);
            touch-action: manipulation;
        }
        button {
            border: 1px solid var(--color-primary);
            color: var(--color-button-text);
            background: var(--color-primary);
            cursor: pointer;
        }
        button:hover { background: var(--color-primary-hover); }
        button:focus-visible, a:focus-visible, input:focus-visible,
        select:focus-visible, textarea:focus-visible {
            outline: 3px solid var(--color-focus);
            outline-offset: 2px;
        }
        .project-header {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
        }
        .project-header h1, .project-header p { margin: 0; }
        .project-header h1 { min-width: 0; }
        .project-layout {
            display: grid;
            grid-template-columns: minmax(180px, 220px) minmax(0, 1fr);
            gap: 20px;
            align-items: start;
        }
        .project-nav {
            display: grid;
            gap: 8px;
            position: sticky;
            top: 16px;
        }
        .project-nav a {
            display: inline-flex;
            align-items: center;
            border: 1px solid var(--color-border);
            border-radius: var(--radius-sm);
            color: var(--color-text);
            background: var(--color-surface);
            text-decoration: none;
        }
        .project-nav a[aria-current="page"] {
            font-weight: 700;
            border-width: 2px;
            border-color: var(--color-primary);
            color: var(--color-primary);
        }
        .project-content { min-width: 0; }
        .project-content > section {
            padding: clamp(16px, 2vw, 24px);
            border: 1px solid #d8ded9;
            border-radius: var(--radius-md);
            background: var(--color-surface);
            box-shadow: var(--shadow-card);
        }
        .page-section { margin-top: 20px; scroll-margin-top: 12px; }
        .filter-form, .publish-form, .task-action-form {
            display: flex;
            flex-wrap: wrap;
            align-items: end;
            gap: 12px;
        }
        .filter-form label, .publish-form label, .task-action-form label {
            display: grid;
            flex: 1 1 180px;
            gap: 4px;
            min-width: 0;
        }
        .publish-form p {
            flex: 1 1 180px;
            min-width: 0;
            margin: 0;
        }
        .publish-form p label { width: 100%; }
        .task-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(min(100%, 280px), 1fr));
            gap: 14px;
            padding: 0;
        }
        .task-card {
            min-width: 0;
            padding: 16px;
            border: 1px solid var(--color-border);
            border-radius: var(--radius-md);
            background: var(--color-surface);
            box-shadow: var(--shadow-card);
        }
        .task-card h3 { margin-top: 0; overflow-wrap: anywhere; }
        .task-card.is-targeted {
            border-color: var(--color-primary);
            box-shadow: 0 0 0 3px var(--color-accent),
                        var(--shadow-card);
        }
        .task-details {
            display: grid;
            grid-template-columns: max-content minmax(0, 1fr);
            gap: 4px 10px;
        }
        .task-details dt { font-weight: 600; }
        .task-details dd { margin: 0; }
        .task-status {
            display: inline-block;
            margin: 10px 0;
            padding: 2px 10px;
            border: 1px solid currentColor;
            border-radius: var(--radius-pill);
            font-weight: 700;
        }
        .task-status--pending { color: #6b4a00; background: #fff4c7; }
        .task-status--active { color: #15508c; background: #dceeff; }
        .task-status--review { color: #6a3a7a; background: #f2e3f8; }
        .task-status--done { color: #174927; background: #dff3e5; }
        .progress-track {
            width: 100%;
            height: 16px;
            overflow: hidden;
            border: 1px solid var(--color-border);
            border-radius: var(--radius-pill);
            background: #e7ebe8;
        }
        .progress-bar {
            height: 100%;
            background: var(--color-primary);
        }
        .calendar-table { border-collapse: separate; border-spacing: 8px; width: 100%; }
        .calendar-table th, .calendar-table td {
            border: 1px solid var(--color-border);
            padding: 8px;
            vertical-align: top;
            background: var(--color-surface);
        }
        .calendar-table th { border: 0; background: transparent; }
        .calendar-table td {
            height: clamp(112px, 13vw, 168px);
            width: 14.28%;
            border-radius: var(--radius-sm);
        }
        .calendar-day-link {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            min-width: 44px;
            min-height: 44px;
            border-radius: var(--radius-pill);
            font-weight: 700;
            text-decoration: none;
        }
        .calendar-day-link:hover { background: #e5efe8; }
        .calendar-items {
            display: grid;
            gap: 6px;
            margin: 4px 0 0;
            padding: 0;
            list-style: none;
        }
        .calendar-items li {
            padding: 5px 7px;
            border-left: 3px solid var(--color-primary);
            border-radius: 4px;
            background: #eef4ef;
            font-size: 0.86rem;
        }
        .calendar-items li[data-kind="meeting"] {
            border-left-color: #6a3a7a;
            background: #f5edf8;
        }
        .calendar-item.is-targeted {
            outline: 3px solid var(--color-primary);
            outline-offset: 3px;
            background: var(--color-accent);
        }
        .calendar-item.is-targeted {
            outline: 3px solid var(--color-primary);
            outline-offset: 3px;
            background: var(--color-accent);
        }
        .calendar-more {
            display: inline-flex;
            align-items: center;
            min-height: 44px;
            font-weight: 700;
        }
        .calendar-mobile-count { display: none; }
        .meeting-card {
            padding: 16px;
            border: 1px solid var(--color-border);
            border-radius: var(--radius-md);
            margin-bottom: 16px;
        }
        fieldset {
            min-width: 0;
            border: 1px solid var(--color-border);
            border-radius: var(--radius-sm);
        }
        .participant-options, .slot-grid {
            display: grid;
            gap: 12px;
        }
        .participant-options {
            grid-template-columns: repeat(auto-fit, minmax(min(100%, 180px), 1fr));
        }
        .participant-options label {
            display: flex;
            align-items: center;
            gap: 8px;
            min-height: 44px;
            padding: 8px;
        }
        .slot-grid {
            grid-template-columns: repeat(2, minmax(0, 1fr));
        }
        .calendar-mobile-list { display: none; }
        .calendar-mobile-list article {
            padding: 12px;
            border: 1px solid var(--color-border);
            border-radius: var(--radius-sm);
            margin-top: 10px;
        }
        .month-nav {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 8px;
        }
        .month-nav a {
            display: inline-flex;
            align-items: center;
            min-height: 44px;
            padding: 8px 12px;
            border: 1px solid var(--color-border);
            border-radius: var(--radius-sm);
            text-decoration: none;
        }
        .calendar-filter {
            display: grid;
            grid-template-columns: minmax(0, 1fr) auto;
            gap: 12px;
            align-items: end;
        }
        .calendar-filter label { display: grid; gap: 4px; }
        @media (max-width: 700px) {
            body { padding: 12px; }
            .project-header { align-items: stretch; }
            .project-header form { width: 100%; }
            .project-header button { width: 100%; }
            .project-layout { grid-template-columns: minmax(0, 1fr); }
            .project-nav {
                position: static;
                grid-template-columns: repeat(2, minmax(0, 1fr));
            }
            .project-nav a { justify-content: center; text-align: center; }
            .task-grid { grid-template-columns: minmax(0, 1fr); }
            .filter-form, .publish-form, .task-action-form { align-items: stretch; }
            .filter-form label, .task-action-form label,
            .publish-form p { flex-basis: 100%; }
            .filter-form button, .publish-form button,
            .task-action-form button { width: 100%; }
            .slot-grid { grid-template-columns: minmax(0, 1fr); }
            .calendar-table {
                display: table;
                border-spacing: 2px;
                table-layout: fixed;
            }
            .calendar-table th, .calendar-table td {
                padding: 3px;
            }
            .calendar-table td {
                height: 92px;
                font-size: 0.78rem;
            }
            .calendar-day-link {
                min-width: 36px;
                min-height: 36px;
            }
            .calendar-items, .calendar-more { display: none; }
            .calendar-mobile-count {
                display: inline-flex;
                align-items: center;
                justify-content: center;
                min-height: 44px;
                width: 100%;
                font-size: 0.78rem;
                font-weight: 700;
                text-align: center;
            }
            .calendar-filter { grid-template-columns: minmax(0, 1fr); }
            .calendar-filter button { width: 100%; }
            .month-nav { align-items: stretch; }
            .month-nav a { justify-content: center; text-align: center; }
        }
        @media (min-width: 701px) and (max-width: 1024px) {
            .project-layout { grid-template-columns: minmax(0, 1fr); }
            .project-nav {
                position: static;
                grid-template-columns: repeat(4, minmax(0, 1fr));
            }
            .project-nav a { justify-content: center; text-align: center; }
            .project-nav a:last-child { grid-column: 1 / -1; }
            .task-grid {
                grid-template-columns: repeat(2, minmax(0, 1fr));
            }
        }
        @media (prefers-reduced-motion: reduce) {
            *, *::before, *::after {
                scroll-behavior: auto !important;
                transition: none !important;
            }
        }
    </style>
</head>
<body style="--color-bg: {{ theme.bg }}; --color-surface: {{ theme.surface }}; --color-text: {{ theme.text }}; --color-muted: {{ theme.muted }}; --color-border: {{ theme.border }}; --color-primary: {{ theme.primary }}; --color-primary-hover: {{ theme.primary_hover }}; --color-accent: {{ theme.accent }}; --color-focus: {{ theme.focus }}; --color-button-text: {{ theme.button_text }};">
    <header class="project-header">
        <div>
            <h1>{{ project_name }}</h1>
            <p>{{ current_username }}｜{{ current_member_name }}</p>
        </div>
        <form method="post" action="{{ url_for('logout') }}">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <button type="submit">登出</button>
        </form>
    </header>

    {% with messages = get_flashed_messages(with_categories=true) %}
        {% if messages %}
            {% for category, message in messages %}
                {% if category == 'invitation' %}
                    <p role="status">邀請連結（請在 7 天內使用一次）：
                        <a data-invite-link href="{{ message }}">{{ message }}</a> <button type="button" data-copy-invite>複製邀請連結</button> <span aria-live="polite" data-copy-status></span>
                    </p>
                {% else %}
                    <p class="relay-notice" role="status">{{ message }}</p>
                {% endif %}
            {% endfor %}
        {% endif %}
    {% endwith %}

    <div class="project-layout">
        <nav class="project-nav" aria-label="專案頁面">
            <a href="{{ url_for('project_page', project_id=project_id) }}"
               {% if active_page == 'overview' %}aria-current="page"{% endif %}>概覽</a>
            <a href="{{ url_for('project_tasks_page', project_id=project_id) }}"
               {% if active_page == 'tasks' %}aria-current="page"{% endif %}>任務清單</a>
            <a href="{{ url_for('project_meetings_page', project_id=project_id) }}"
               {% if active_page == 'meetings' %}aria-current="page"{% endif %}>約時間</a>
            <a href="{{ url_for('project_calendar', project_id=project_id) }}"
               {% if active_page == 'calendar' %}aria-current="page"{% endif %}>行事曆</a>
            <a href="{{ url_for('personal_dashboard') }}">個人總覽</a>
        </nav>
        <main class="project-content">
            {{ content|safe }}
        </main>
    </div>
    {% if active_page == 'tasks' %}
    <script>
    (() => {
        const targetedTaskId = new URLSearchParams(window.location.search).get("task_id");
        if (targetedTaskId) {
            const target = document.getElementById(`task-${targetedTaskId}`);
            if (target) {
                target.scrollIntoView({ behavior: "smooth", block: "center" });
                target.focus({ preventScroll: true });
                target.classList.add("is-targeted");
                window.setTimeout(() => target.classList.remove("is-targeted"), 3000);
            }
        }

        const taskList = document.getElementById("task-list");
        const taskCompletedCount = document.getElementById("task-completed-count");
        const filter = document.getElementById("task-member-filter");
        if (!taskList || !taskCompletedCount || !filter) return;

        let pollTimer = null;
        let requestInFlight = false;
        let updatePending = false;
        const hasActiveTaskForm = () =>
            (taskList.contains(document.activeElement) || taskList.querySelector("details[open]"));

        const pollTasks = async () => {
            if (requestInFlight || document.hidden) return;
            requestInFlight = true;
            const query = filter.value
                ? `?member_id=${encodeURIComponent(filter.value)}`
                : "";
            try {
                const response = await fetch(
                    `${taskList.dataset.pollUrl}${query}`,
                    { headers: {"Accept": "application/json"} }
                );
                if (!response.ok) return;
                const data = await response.json();
                if (hasActiveTaskForm()) {
                    updatePending = true;
                    return;
                }
                taskList.innerHTML = data.task_list_html;
                taskCompletedCount.textContent = data.completed_count;
                updatePending = false;
            } catch {
                // 保留目前畫面，下一輪再試。
            } finally {
                requestInFlight = false;
            }
        };

        const startPolling = () => {
            if (pollTimer !== null || document.hidden) return;
            pollTasks();
            pollTimer = window.setInterval(pollTasks, 5000);
        };
        const stopPolling = () => {
            if (pollTimer !== null) {
                window.clearInterval(pollTimer);
                pollTimer = null;
            }
        };

        document.addEventListener("visibilitychange", () => {
            if (document.hidden) stopPolling();
            else startPolling();
        });
        taskList.addEventListener("focusout", () => {
            window.setTimeout(() => {
                if (updatePending && !hasActiveTaskForm()) pollTasks();
            }, 0);
        });
        startPolling();
    })();
    </script>
    {% endif %}
</body>
</html>
"""

OVERVIEW_PAGE = """
{% if is_project_owner %}<details><summary>專案管理</summary><form method="post" action="{{ url_for('project_trash_action',project_id=project_id,action='delete') }}" onsubmit="return confirm('確定將整個專案移至垃圾桶？所有組員將暫時無法存取。')"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><button type="submit">刪除專案</button></form></details>{% endif %}
<section>
    <h2>專案概覽</h2>
    <p>共 {{ members|length }} 位成員</p>
    <p>{{ completed_task_count }}／{{ total_task_count }} 項任務已完成</p>
    <div class="progress-track" role="progressbar"
         aria-label="任務完成進度"
         aria-valuemin="0" aria-valuemax="{{ total_task_count }}"
         aria-valuenow="{{ completed_task_count }}">
        <div class="progress-bar" style="width: {{ progress_percent }}%"></div>
    </div>
</section>

<section class="page-section">
    <h2>團隊管理（專案成員）</h2>
    {% if is_project_owner %}
    <details><summary>＋ 新增組員</summary>
    <form method="post" action="{{ url_for('manage_member', project_id=project_id) }}">
      <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
      <label>姓名<input name="name" maxlength="80" required></label>
      <label>組別<input name="group" maxlength="80"></label>
      <label>技能<input name="skills" maxlength="500"></label>
      <button type="submit">新增組員</button>
    </form></details>
    {% endif %}
    <ul>
        {% for member in members %}
            <li>
                {{ member.name }}｜{{ member.group or '無分組' }}
                {% if member.skills %}｜擅長：{{ member.skills }}{% endif %}
                {% if member.username %}｜帳號：{{ member.username }}{% endif %}
                {% if is_project_owner and not member.username %}｜尚未加入{% endif %}
                {% if is_project_owner %}
                <details><summary>編輯組員</summary>
                <form method="post" action="{{ url_for('manage_member', project_id=project_id, member_id=member.id) }}">
                  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                  <label>姓名<input name="name" value="{{ member.name }}" maxlength="80" required></label>
                  <label>組別<input name="group" value="{{ member.group }}" maxlength="80"></label>
                  <label>技能<input name="skills" value="{{ member.skills }}" maxlength="500"></label>
                  <button>儲存</button>
                </form></details>
                {% if member.id != current_member_id %}
                <form method="post" action="{{ url_for('remove_member', project_id=project_id, member_id=member.id) }}" onsubmit="return confirm('確定移除組員？未完成任務將釋出或退回重新交件。')">
                  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                  <button>移除組員</button>
                </form>
                {% endif %}{% endif %}
            </li>
        {% endfor %}
    </ul>
{% if is_project_owner and assignable_tasks %}
    <details><summary>分配待認領任務</summary>
    <form method="post" action="{{ url_for('assign_member_task', project_id=project_id) }}">
      <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
      <label>任務<select name="task_id" required>{% for task in assignable_tasks %}<option value="{{ task.id }}">{{ task.title }}</option>{% endfor %}</select></label>
      <label>負責人<select name="member_id" required>{% for member in active_members %}<option value="{{ member.id }}">{{ member.name }}</option>{% endfor %}</select></label>
      <button>指派任務</button>
    </form></details>{% endif %}
    {% if is_project_owner and removed_members %}
    <details><summary>最近移除的組員（72小時內可復原）</summary>
    {% for member in removed_members %}
    <form method="post" action="{{ url_for('restore_member', project_id=project_id, member_id=member.id) }}">
      <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
      <span>{{ member.name }}</span><button>復原組員</button>
    </form>{% endfor %}</details>{% endif %}
</section>

{% if is_project_owner and unlinked_members %}
<section class="page-section">
    <h2>邀請組員</h2>
    <p>連結會在 7 天後失效，且只能使用一次。</p>
    <form method="post"
          action="{{ url_for('create_project_invitation', project_id=project_id) }}">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <label>要邀請的組員名額
            <select name="member_id" required>
                <option value="">請選擇尚未加入的組員</option>
                {% for member in unlinked_members %}
                    <option value="{{ member.id }}">{{ member.name }}</option>
                {% endfor %}
            </select>
        </label>
        <button type="submit">產生邀請連結</button>
    </form>
</section>
{% endif %}
"""

TASKS_PAGE = """
<section>
    <h2>任務清單</h2>
    <p id="task-summary">
        <span id="task-completed-count">{{ completed_task_count }}</span>／
        {{ total_task_count }} 項已完成
    </p>
    <form method="get" class="filter-form">
        <label for="task-member-filter">顯示</label>
        <select id="task-member-filter" name="member_id">
            <option value="" {% if selected_member_id is none %}selected{% endif %}>
                全部任務
            </option>
            {% for member in members %}
                <option value="{{ member.id }}"
                        {% if selected_member_id == member.id %}selected{% endif %}>
                    {{ member.name }} 的未完成任務
                </option>
            {% endfor %}
        </select>
        <button type="submit">查看任務</button>
    </form>

    {% if task_error %}<p role="alert">{{ task_error }}</p>{% endif %}

    <form method="post" class="publish-form">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <p><label>任務名稱
            <input name="task_title" required maxlength="100"
                   placeholder="例如：完成簡報初稿">
        </label></p>
        <p><label>交件期限
            <input type="date" name="due_date" required>
        </label></p>
        <p><label>截止時間（選填，未填為全天）<input type="time" name="due_time"></label></p>
        <input type="hidden" name="check_deadline" value="1"><label><input type="checkbox" name="confirm_past" value="1"> 若截止時間已過，仍確認發布</label>
        <button type="submit">發布任務</button>
    </form>

    <div id="task-list"
         data-poll-url="{{ url_for('project_tasks_updates', project_id=project_id) }}">
        {{ task_list_html|safe }}
    </div>
</section>
"""

MEETINGS_PAGE = """
<section>
    <h2>約時間</h2>
    <form method="post">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <p><label>會議名稱
            <input name="meeting_title" required maxlength="100">
        </label></p>
        <p><label>投票截止時間（選填）<input type="datetime-local" name="vote_deadline"></label></p>
        <p>發起人：{{ current_member_name }}（目前登入帳號）</p>
        <fieldset>
            <legend>參加組員（至少選一位）</legend>
            {% for member in active_members %}
                <label>
                    <input type="checkbox" name="participant_ids"
                           value="{{ member.id }}">
                    {{ member.name }}
                </label>
            {% endfor %}
        </fieldset>
        {% for slot_number in meeting_slot_numbers %}
            <fieldset>
                <legend>候選時段 {{ slot_number }}</legend>
                <label>開始
                    <input type="datetime-local" name="slot_start"
                           {% if slot_number <= 2 %}required{% endif %}>
                </label>
                <label>結束
                    <input type="datetime-local" name="slot_end"
                           {% if slot_number <= 2 %}required{% endif %}>
                </label>
            </fieldset>
        {% endfor %}
        <button type="submit">建立約時間</button>
    </form>
</section>

{% if open_meetings %}
<section class="page-section">
    <h2>等待回覆的會議</h2>
    {% for meeting in open_meetings %}
        <section class="meeting-card" id="meeting-{{ meeting.id }}">
            <h3>{{ meeting.title }}</h3>
            {% if is_project_owner or current_member_id == meeting.organizer_id %}<form method="post" action="{{ url_for('meeting_trash_action',meeting_id=meeting.id,action='delete') }}" onsubmit="return confirm('確定刪除此會議？72小時內可復原。')"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><button type="submit">刪除會議</button></form>{% endif %}
            <p>發起人：{{ meeting.organizer_name }}</p>{% if meeting.vote_deadline %}<p>投票截止：{{ meeting.vote_deadline|replace("T", " ") }}{% if meeting.vote_closed %}（已截止）{% endif %}</p>{% endif %}
            <p>參加者：{{ meeting.participant_names|join('、') }}</p>
            {% for slot in meeting.slots %}
                <article>
                    <h4>{{ slot.starts_display }} 至 {{ slot.ends_display }}</h4>
                    {% if slot.unanimous %}<p>全員都選「可以」</p>
                    {% elif slot.provisional %}<p>暫定</p>{% endif %}
                    <p>可以 {{ slot.can_count }} 人｜勉強可以
                       {{ slot.maybe_count }} 人｜不行 {{ slot.no_count }} 人</p>
                    <ul>
                        {% for response in slot.responses %}
                            <li>{{ response.name }}：{{ response.answer }}</li>
                        {% endfor %}
                    </ul>
                    {% if slot.missing_names %}
                        <p>還需要等：{{ slot.missing_names|join('、') }}</p>
                    {% endif %}
                    {% if slot.unavailable_names %}
                        <p>無法出席：{{ slot.unavailable_names|join('、') }}</p>
                    {% endif %}
                    {% if current_member_id in meeting.participant_ids and not meeting.vote_closed %}
                    <form method="post"
                          action="{{ url_for('respond_to_meeting_slot',
                                             meeting_id=meeting.id,
                                             slot_id=slot.id) }}">
                        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                        <label>我的回覆
                            <select name="answer" required>
                                <option value="">請選擇</option>
                                <option value="可以" {% if slot.answers.get(current_member_id) == '可以' %}selected{% endif %}>可以</option>
                                <option value="勉強可以" {% if slot.answers.get(current_member_id) == '勉強可以' %}selected{% endif %}>勉強可以</option>
                                <option value="不行" {% if slot.answers.get(current_member_id) == '不行' %}selected{% endif %}>不行</option>
                            </select>
                        </label>
                        <button type="submit">儲存回覆</button>
                    </form>
                    {% else %}
                        <p>只有受邀參加者可以回覆。</p>
                    {% endif %}
                    {% if slot.missing_names %}
                        <p>還有人未回覆，這個時段暫不可定案。</p>
                    {% elif current_member_id == meeting.organizer_id or (is_project_owner and meeting.organizer_removed) %}
                    <form method="post"
                          action="{{ url_for('finalize_meeting',
                                             meeting_id=meeting.id) }}">
                        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                        <input type="hidden" name="slot_id" value="{{ slot.id }}">
                        <button type="submit">定案此時段</button>
                    </form>
                    {% endif %}
                </article>
            {% endfor %}
        </section>
    {% endfor %}
</section>
{% endif %}

<section class="page-section">
    <h2>已定案會議</h2>
    {% if finalized_meetings %}
        {% for meeting in finalized_meetings %}
            <section class="meeting-card" id="meeting-{{ meeting.id }}">
                <h3>{{ meeting.title }}</h3>
            {% if is_project_owner or current_member_id == meeting.organizer_id %}<form method="post" action="{{ url_for('meeting_trash_action',meeting_id=meeting.id,action='delete') }}" onsubmit="return confirm('確定刪除此會議？72小時內可復原。')"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><button type="submit">刪除會議</button></form>{% endif %}
                <p>時間：{{ meeting.final_slot.starts_display }}
                   至 {{ meeting.final_slot.ends_display }}</p>
                <p>參加者：{{ meeting.participant_names|join('、') }}</p>
                {% if meeting.final_slot.unavailable_names %}
                    <p>無法出席：{{ meeting.final_slot.unavailable_names|join('、') }}</p>
                {% else %}
                    <p>全體參加者都沒有選「不行」。</p>
                {% endif %}
            </section>
        {% endfor %}
    {% else %}
        <p>目前沒有已定案會議。</p>
    {% endif %}
</section>
"""

AUTH_PAGE = """
<!doctype html>
<html lang="zh-Hant">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>{{ title }}｜小組接力</title>
    <style>
        * { box-sizing: border-box; }
        :root {
            --color-bg: {{ theme.bg }};
            --color-surface: {{ theme.surface }};
            --color-text: {{ theme.text }};
            --color-muted: {{ theme.muted }};
            --color-border: {{ theme.border }};
            --color-primary: {{ theme.primary }};
            --color-primary-hover: {{ theme.primary_hover }};
            --color-accent: {{ theme.accent }};
            --color-focus: {{ theme.focus }};
            --radius-sm: 8px;
            --radius-md: 12px;
            --shadow-card: 0 2px 10px rgb(24 35 27 / 10%);
        }
        body {
            min-height: 100vh;
            margin: 0;
            padding: clamp(16px, 4vw, 48px);
            color: var(--color-text);
            background: var(--color-bg);
            font-size: clamp(16px, 1.1vw, 18px);
            line-height: 1.5;
        }
        h1 { font-size: clamp(1.75rem, 4vw, 2.35rem); }
        h2 { font-size: clamp(1.35rem, 3vw, 1.75rem); }
        h1, h2, p, label, a { overflow-wrap: anywhere; }
        a { color: var(--color-primary); }
        .auth-shell {
            width: min(100%, 960px);
            margin: 0 auto;
        }
        .auth-header { margin-bottom: 24px; }
        .auth-header h1, .auth-header p { margin: 0; }
        .auth-layout {
            display: grid;
            grid-template-columns: minmax(0, 1fr) minmax(240px, 320px);
            gap: 20px;
            align-items: start;
        }
        .auth-card, .preview-card {
            padding: clamp(18px, 3vw, 28px);
            border: 1px solid var(--color-border);
            border-radius: var(--radius-md);
            background: var(--color-surface);
            box-shadow: var(--shadow-card);
        }
        .auth-card h2 { margin-top: 0; }
        .field { display: grid; gap: 6px; margin-top: 16px; }
        input {
            width: 100%;
            min-height: 44px;
            padding: 9px 11px;
            border: 1px solid var(--color-border);
            border-radius: var(--radius-sm);
            color: var(--color-text);
            background: var(--color-bg);
            font: inherit;
        }
        input[aria-invalid="true"] { border-color: #bd2432; }
        input:focus-visible, button:focus-visible, label:focus-within {
            outline: 3px solid var(--color-focus);
            outline-offset: 2px;
        }
        .password-row {
            display: grid;
            grid-template-columns: minmax(0, 1fr) auto;
            gap: 8px;
        }
        .password-toggle, button {
            min-height: 44px;
            padding: 8px 14px;
            border: 1px solid var(--color-primary);
            border-radius: var(--radius-sm);
            color: {{ theme.button_text }};
            background: var(--color-primary);
            font: inherit;
            cursor: pointer;
        }
        .password-toggle:hover, button:hover {
            background: var(--color-primary-hover);
        }
        .field-error {
            margin: 0;
            color: #bd2432;
            font-size: 0.92rem;
        }
        .field-hint { margin: 0; color: var(--color-muted); font-size: 0.92rem; }
        .theme-options {
            display: grid;
            grid-template-columns: repeat(5, minmax(0, 1fr));
            gap: 8px;
            margin-top: 8px;
        }
        .theme-option {
            display: grid;
            justify-items: center;
            gap: 5px;
            padding: 8px 4px;
            border: 1px solid var(--color-border);
            border-radius: var(--radius-sm);
            cursor: pointer;
        }
        .theme-option:has(input:checked) {
            border: 2px solid var(--color-primary);
            background: var(--color-accent);
            box-shadow: 0 0 0 2px var(--color-surface);
        }
        .theme-option input {
            width: 20px;
            min-height: 20px;
            accent-color: var(--color-primary);
        }
        .theme-swatch {
            width: 28px;
            height: 28px;
            border: 2px solid var(--swatch-border);
            border-radius: 50%;
            background: var(--swatch);
        }
        .theme-check {
            display: none;
            padding: 0 6px;
            border-radius: 999px;
            color: var(--color-button-text);
            background: var(--color-primary);
            font-weight: 700;
        }
        .theme-option:has(input:checked) .theme-check { display: inline; }
        .submit-button { width: 100%; margin-top: 20px; }
        .auth-switch { margin-bottom: 0; text-align: center; }
        .preview-card h2 { margin-top: 0; }
        .preview-chip {
            display: inline-block;
            padding: 3px 10px;
            border-radius: 999px;
            color: {{ theme.button_text }};
            background: var(--color-primary);
            font-size: 0.85rem;
            font-weight: 700;
        }
        .preview-task {
            margin-top: 16px;
            padding: 14px;
            border: 1px solid var(--color-border);
            border-left: 4px solid var(--color-primary);
            border-radius: var(--radius-sm);
            background: var(--color-bg);
        }
        .preview-task strong { display: block; }
        .preview-task span { color: var(--color-muted); font-size: 0.92rem; }
        .preview-task-short { display: none; }
        @media (max-width: 1024px) {
            body { padding: 12px; }
            .auth-layout { grid-template-columns: minmax(0, 1fr); }
            .theme-options { grid-template-columns: repeat(3, minmax(0, 1fr)); }
            .preview-card {
                padding: 16px;
            }
            .preview-card .preview-chip,
            .preview-card h2,
            .preview-card .preview-intro,
            .preview-task { display: none; }
            .preview-task-short {
                display: block;
                margin: 0;
                padding: 14px;
                border: 1px solid var(--color-border);
                border-left: 4px solid var(--color-primary);
                border-radius: var(--radius-sm);
                background: var(--color-bg);
                font-weight: 700;
            }
            .preview-task-short span {
                display: block;
                margin-top: 3px;
                color: var(--color-muted);
                font-size: 0.92rem;
                font-weight: 400;
            }
        }
            /* Compact, accessible account entry layout. */
        body { font-family: system-ui, sans-serif; }
        .auth-layout { grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); align-items: stretch; gap: 0; border-radius: 20px; overflow: hidden; box-shadow: var(--shadow-card); }
        .auth-card, .preview-card { border: 0; border-radius: 0; box-shadow: none; padding: clamp(20px, 4vw, 40px); }
        .preview-card { order: -1; background: var(--color-primary); color: var(--color-button-text); }
        .preview-card .preview-chip, .preview-card h2, .preview-card .preview-intro, .preview-task { display: block; }
        .preview-card .preview-chip { padding: 0; background: transparent; color: inherit; }
        .preview-card h2 { margin: 12px 0; }
        .preview-task { color: var(--color-text); background: var(--color-surface); border: 0; border-radius: 12px; }
        .preview-task-short { display: none; }
        .preview-progress { height: 8px; border-radius: 8px; background: var(--color-border); overflow: hidden; margin: 12px 0; }
        .preview-progress span { display: block; width: 75%; height: 100%; background: var(--color-primary); }
        .preview-task p { margin: 8px 0; }
        .theme-options { grid-template-columns: repeat(5,minmax(0,1fr)); gap: 4px; }
        .theme-option { position: relative; border: 2px solid transparent; padding: 6px 2px; font-size: .85rem; }
        .theme-option input { position: absolute; opacity: 0; width: 1px; height: 1px; min-height: 0; }
        .theme-option .theme-check { position: absolute; top: 8px; color: white; background: #222; font-size: .75rem; }
        fieldset.field { border: 0; padding: 0; min-width: 0; }
        @media (max-width: 760px) { .auth-layout { grid-template-columns: minmax(0, 1fr); } .preview-card { padding: 20px; } }
 .auth-layout {display:block;max-width:440px;margin:32px auto;box-shadow:none;overflow:visible;}
.auth-card {border:1px solid var(--color-border);border-radius:12px;}
.auth-card h2 {text-align:center;} .theme-options {grid-template-columns:repeat(5,minmax(0,1fr));}
.password-toggle,button {color:var(--color-button-text);}
.theme-option:has(input:checked) {background:var(--color-accent);}
</style>
</head>
<body style="--color-bg: {{ theme.bg }}; --color-surface: {{ theme.surface }}; --color-text: {{ theme.text }}; --color-muted: {{ theme.muted }}; --color-border: {{ theme.border }}; --color-primary: {{ theme.primary }}; --color-primary-hover: {{ theme.primary_hover }}; --color-accent: {{ theme.accent }}; --color-focus: {{ theme.focus }}; --color-button-text: {{ theme.button_text }};">
    <main class="auth-shell">
<header class="relay-nav"><a href="{{ url_for('home') }}"><strong>小組接力</strong></a><nav aria-label="帳號"><a href="{{ url_for('home') }}" aria-current="page">⌂ 首頁</a><a href="{{ url_for('login') }}">登入</a><a class="relay-cta" href="{{ url_for('register') }}">註冊</a></nav></header>
        <div class="auth-layout">
            <section class="auth-card">
                <h2>{{ title }}</h2>
                {% if invitation %}<div class="relay-invite"><strong>受邀加入：{{ invitation.project_name }}</strong><p>加入身分：團隊成員 · {{ invitation.member_name }}</p><small>登入或註冊後，請確認身分再加入。</small></div>{% endif %}
                {% if form_error %}<p role="alert">{{ form_error }}</p>{% endif %}
                <form method="post">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                    <div class="field">
                        <label for="username">帳號</label>
                        <input id="username" name="username" minlength="3" maxlength="32"
                               autocomplete="username" value="{{ username_value }}"
                               aria-describedby="username-error"
                               {% if field_errors.username %}aria-invalid="true"{% endif %}
                               required>
                        {% if field_errors.username %}
                            <p id="username-error" class="field-error">{{ field_errors.username }}</p>
                        {% endif %}
                    </div>
                    <div class="field">
                        <label for="password">密碼</label>
                        <div class="password-row">
                            <input id="password" type="password" name="password"
                                   minlength="12" maxlength="128"
                                   autocomplete="{{ 'new-password' if mode == 'register' else 'current-password' }}"
                                   aria-describedby="password-error password-hint"
                                   {% if field_errors.password %}aria-invalid="true"{% endif %}
                                   required>
                            <button class="password-toggle" type="button"
                                    aria-controls="password" aria-pressed="false">顯示</button>
                        </div>
                        {% if field_errors.password %}
                            <p id="password-error" class="field-error">{{ field_errors.password }}</p>
                        {% endif %}
                        {% if mode == 'register' %}
                            <p id="password-hint" class="field-hint">密碼至少 12 個字元。</p>
                        {% endif %}
                    </div>
                    {% if mode == 'register' %}
                        <fieldset class="field">
                            <legend>帳號主題色</legend>
                            <div class="theme-options">
                                {% for option in theme_options %}
                                    <label class="theme-option">
                                        <input type="radio" name="theme" value="{{ option.name }}"
                                               {% if selected_theme == option.name %}checked{% endif %}>
                                        <span class="theme-swatch"
                                              style="--swatch: {{ option.color }}; --swatch-border: {{ option.swatch_border }}"></span>
                                        <span class="theme-check" aria-hidden="true">✓</span>
                                        <span>{{ option.label }}</span>
                                    </label>
                                {% endfor %}
                            </div>
                            <p class="field-hint">預設藍色，也可以略過不選。</p>
                        </fieldset>
                    {% endif %}
                    <button class="submit-button" type="submit">{{ title }}</button>
                </form>
                {% if mode == 'register' %}
                    <p class="auth-switch">已有帳號？<a href="{{ url_for('login') }}">登入</a></p>
                {% else %}
                    <p class="auth-switch"><a href="{{ url_for('recover_account', kind='username') }}">忘記帳號</a> · <a href="{{ url_for('recover_account', kind='password') }}">忘記密碼</a></p>
                    <p class="auth-switch">還沒有帳號？<a href="{{ url_for('register') }}">註冊</a></p>
                {% endif %}
            </section>

        </div>
    </main>
    <script>
    (() => {
        const password = document.getElementById("password");
        const toggle = document.querySelector(".password-toggle");
        toggle.addEventListener("click", () => {
            const show = password.type === "password";
            password.type = show ? "text" : "password";
            toggle.textContent = show ? "隱藏" : "顯示";
            toggle.setAttribute("aria-pressed", String(show));
        });

        const themeColors = {{ theme_colors|tojson }};
        const root = document.documentElement;
        const body = document.body;
        document.querySelectorAll('input[name="theme"]').forEach(input => {
            input.addEventListener("change", () => {
                const theme = themeColors[input.value];
                root.style.setProperty("--color-primary", theme.primary);
                root.style.setProperty("--color-primary-hover", theme.primary_hover);
                root.style.setProperty("--color-accent", theme.accent);
                root.style.setProperty("--color-bg", theme.bg);
                root.style.setProperty("--color-surface", theme.surface);
                root.style.setProperty("--color-text", theme.text);
                root.style.setProperty("--color-muted", theme.muted);
                root.style.setProperty("--color-border", theme.border);
                root.style.setProperty("--color-focus", theme.focus);
                root.style.setProperty("--color-button-text", theme.button_text);
                body.style.setProperty("--color-primary", theme.primary);
                body.style.setProperty("--color-primary-hover", theme.primary_hover);
                body.style.setProperty("--color-accent", theme.accent);
                body.style.setProperty("--color-bg", theme.bg);
                body.style.setProperty("--color-surface", theme.surface);
                body.style.setProperty("--color-text", theme.text);
                body.style.setProperty("--color-muted", theme.muted);
                body.style.setProperty("--color-border", theme.border);
                body.style.setProperty("--color-focus", theme.focus);
                body.style.setProperty("--color-button-text", theme.button_text);
            });
        });
    })();
    </script>
</body>
</html>
"""

TARGET_NOT_FOUND_PAGE = """
<!doctype html>
<html lang="zh-Hant">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>找不到項目｜小組接力</title>
</head>
<body>
    <main>
        <h1>找不到指定項目</h1>
        <p>{{ description or '項目可能已被移除，或你已失去存取權。' }}</p>
        <p><a href="{{ url_for('personal_dashboard') }}">回到個人總覽</a></p>
    </main>
</body>
</html>
"""

PROJECTS_PAGE = """
<!doctype html>
<html lang="zh-Hant">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>完整專案列表｜小組接力</title>
    <style>
        * { box-sizing: border-box; }
        :root {
            --color-bg: #f7f8f5;
            --color-surface: #ffffff;
            --color-text: #18231b;
            --color-muted: #526157;
            --color-border: #aeb8b1;
            --color-primary: #23643b;
            --color-primary-hover: #174927;
            --color-focus: #0b65c2;
            --radius-sm: 8px;
            --radius-md: 12px;
            --shadow-card: 0 2px 10px rgb(24 35 27 / 8%);
        }
        body {
            max-width: 1280px;
            margin: 0 auto;
            padding: clamp(12px, 2vw, 24px);
            color: var(--color-text);
            background: var(--color-bg);
            font-size: clamp(16px, 1.1vw, 18px);
            line-height: 1.5;
        }
        h1 { font-size: clamp(1.75rem, 4vw, 2.35rem); }
        h2 { font-size: clamp(1.35rem, 3vw, 1.75rem); }
        h1, h2, p, a {
            overflow-wrap: anywhere;
            word-break: normal;
        }
        a { color: var(--color-primary); }
        button, .button-link {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            min-height: 44px;
            padding: 8px 14px;
            border: 1px solid var(--color-primary);
            border-radius: var(--radius-sm);
            color: var(--color-button-text);
            background: var(--color-primary);
            font: inherit;
            text-decoration: none;
            cursor: pointer;
        }
        button:hover, .button-link:hover { background: var(--color-primary-hover); }
        button:focus-visible, a:focus-visible {
            outline: 3px solid var(--color-focus);
            outline-offset: 2px;
        }
        .page-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
            margin-bottom: 24px;
        }
        .page-header h1, .page-header p { margin: 0; }
        .page-actions {
            display: flex;
            flex-wrap: wrap;
            justify-content: flex-end;
            gap: 8px;
        }
        .page-actions form { margin: 0; }
        .project-grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 16px;
        }
        .project-card {
            display: block;
            min-width: 0;
            padding: clamp(16px, 2vw, 24px);
            border: 1px solid #d8ded9;
            border-radius: var(--radius-md);
            color: var(--color-text);
            background: var(--color-surface);
            box-shadow: var(--shadow-card);
            text-decoration: none;
        }
        .project-card:hover {
            border-color: var(--color-primary);
            background: #f9fbf9;
        }
        .project-card h2 { margin: 0 0 8px; color: var(--color-primary); }
        .project-card p { margin: 0; color: var(--color-muted); }
        .empty-state {
            padding: clamp(16px, 2vw, 24px);
            border: 1px dashed var(--color-border);
            border-radius: var(--radius-md);
            background: var(--color-surface);
        }
        @media (max-width: 699px) {
            .page-header {
                align-items: stretch;
                flex-direction: column;
            }
            .page-actions { justify-content: stretch; }
            .page-actions a,
            .page-actions button {
                flex: 1 1 140px;
                text-align: center;
            }
            .project-grid { grid-template-columns: minmax(0, 1fr); }
        }
        @media (prefers-reduced-motion: reduce) {
            *, *::before, *::after {
                scroll-behavior: auto !important;
                transition: none !important;
            }
        }
    </style>
</head>
<body style="--color-bg: {{ theme.bg }}; --color-surface: {{ theme.surface }}; --color-text: {{ theme.text }}; --color-muted: {{ theme.muted }}; --color-border: {{ theme.border }}; --color-primary: {{ theme.primary }}; --color-primary-hover: {{ theme.primary_hover }}; --color-accent: {{ theme.accent }}; --color-focus: {{ theme.focus }}; --color-button-text: {{ theme.button_text }};">
    <header class="page-header">
        <div>
            <h1>完整專案列表</h1>
            <p>{{ username }}</p>
        </div>
        <div class="page-actions">
            <a class="button-link" href="{{ url_for('personal_dashboard') }}">回到個人總覽</a>
            <a class="button-link" href="{{ url_for('create_project') }}">＋ 新增專案</a>
            <a class="button-link" href="{{ url_for('account_settings') }}">帳號設定</a>
            <form method="post" action="{{ url_for('logout') }}">
                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                <button type="submit">登出</button>
            </form>
        </div>
    </header>
    {% if projects %}
        <main class="project-grid">
            {% for project in projects %}
                <a class="project-card"
                   href="{{ url_for('project_page', project_id=project.id) }}">
                    <h2>{{ project.name }}</h2>
                    <p>{{ project.member_name }}｜{{ '專案建立者' if project.role == 'owner' else '組員' }}</p>
                </a>
            {% endfor %}
        </main>
    {% else %}
        <section class="empty-state">
            <h2>目前沒有加入任何專案</h2>
            <p>建立專案後，就能在個人總覽查看進度、任務與三日內行程。</p>
            <a class="button-link" href="{{ url_for('create_project') }}">建立專案</a>
        </section>
    {% endif %}
</body>
</html>
"""

ACCOUNT_PAGE = """
<!doctype html>
<html lang="zh-Hant">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>帳號設定｜小組接力</title>
    <style>
        * { box-sizing: border-box; }
        :root {
            --color-bg: #f7f8f5;
            --color-surface: #ffffff;
            --color-text: #18231b;
            --color-muted: #526157;
            --color-border: #aeb8b1;
            --color-primary: #23643b;
            --color-primary-hover: #174927;
            --color-focus: #0b65c2;
            --radius-sm: 8px;
            --radius-md: 12px;
            --shadow-card: 0 2px 10px rgb(24 35 27 / 8%);
        }
        body {
            max-width: 900px;
            margin: 0 auto;
            padding: clamp(12px, 2vw, 24px);
            color: var(--color-text);
            background: var(--color-bg);
            font-size: clamp(16px, 1.1vw, 18px);
            line-height: 1.5;
        }
        h1, h2 { overflow-wrap: anywhere; }
        h1 { font-size: clamp(1.75rem, 4vw, 2.35rem); }
        h2 { font-size: clamp(1.35rem, 3vw, 1.75rem); }
        a { color: var(--color-primary); }
        button, .button-link {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            min-height: 44px;
            padding: 8px 14px;
            border: 1px solid var(--color-primary);
            border-radius: var(--radius-sm);
            color: var(--color-button-text);
            background: var(--color-primary);
            font: inherit;
            text-decoration: none;
            cursor: pointer;
        }
        button:hover, .button-link:hover { background: var(--color-primary-hover); }
        button:focus-visible, a:focus-visible, label:focus-within {
            outline: 3px solid var(--color-focus);
            outline-offset: 2px;
        }
        .account-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
            margin-bottom: 24px;
        }
        .account-header h1, .account-header p { margin: 0; }
        .account-card {
            padding: clamp(18px, 3vw, 28px);
            border: 1px solid var(--color-border);
            border-radius: var(--radius-md);
            background: var(--color-surface);
            box-shadow: var(--shadow-card);
        }
        .theme-options {
            display: grid;
            grid-template-columns: repeat(5, minmax(0, 1fr));
            gap: 10px;
            margin-top: 12px;
        }
        .theme-option {
            display: grid;
            justify-items: center;
            gap: 6px;
            padding: 12px 6px;
            border: 1px solid var(--color-border);
            border-radius: var(--radius-sm);
            cursor: pointer;
        }
        .theme-option:has(input:checked) {
            border: 2px solid var(--color-primary);
            background: var(--color-accent);
            box-shadow: 0 0 0 2px var(--color-surface);
        }
        .theme-option input {
            width: 20px;
            min-height: 20px;
            accent-color: var(--color-primary);
        }
        .theme-swatch {
            width: 34px;
            height: 34px;
            border: 2px solid var(--swatch-border);
            border-radius: 50%;
            background: var(--swatch);
        }
        .theme-check {
            display: none;
            padding: 0 6px;
            border-radius: 999px;
            color: var(--color-button-text);
            background: var(--color-primary);
            font-weight: 700;
        }
        .theme-option:has(input:checked) .theme-check { display: inline; }
        .account-actions {
            display: flex;
            flex-wrap: wrap;
            gap: 8px;
            margin-top: 20px;
        }
        .account-actions button { flex: 1 1 160px; }
        .status { color: var(--color-primary); font-weight: 700; }
        @media (max-width: 699px) {
            .account-header { align-items: stretch; flex-direction: column; }
            .theme-options { grid-template-columns: repeat(3, minmax(0, 1fr)); }
        }
    </style>
</head>
<body style="--color-bg: {{ theme.bg }}; --color-surface: {{ theme.surface }}; --color-text: {{ theme.text }}; --color-muted: {{ theme.muted }}; --color-border: {{ theme.border }}; --color-primary: {{ theme.primary }}; --color-primary-hover: {{ theme.primary_hover }}; --color-accent: {{ theme.accent }}; --color-focus: {{ theme.focus }}; --color-button-text: {{ theme.button_text }};">
    <header class="account-header">
        <div>
            <h1>帳號設定</h1>
            <p>{{ username }}</p>
        </div>
        <a class="button-link" href="{{ url_for('personal_dashboard') }}">回到個人總覽</a>
    </header>
    <main class="account-card">
        {% if saved %}<p class="status" role="status">主題設定已儲存。</p>{% endif %}
        <h2>選擇帳號主題色</h2>
        <form method="post">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <fieldset>
                <legend>主題色</legend>
                <div class="theme-options">
                    {% for option in theme_options %}
                        <label class="theme-option">
                            <input type="radio" name="theme" value="{{ option.name }}"
                                   {% if selected_theme == option.name %}checked{% endif %}>
                            <span class="theme-swatch"
                                  style="--swatch: {{ option.color }}; --swatch-border: {{ option.swatch_border }}"></span>
                            <span class="theme-check" aria-hidden="true">✓</span>
                            <span>{{ option.label }}</span>
                        </label>
                    {% endfor %}
                </div>
            </fieldset>
            {% if error %}<p role="alert">{{ error }}</p>{% endif %}
            <div class="account-actions">
                <button type="submit">儲存主題</button>
                <a class="button-link" href="{{ url_for('my_projects') }}">查看完整專案列表</a>
            </div>
        </form>
        <p><a href="{{ url_for('bind_email') }}">電子郵件綁定與驗證</a></p>
        <form class="relay-account-logout" method="post" action="{{ url_for('logout') }}">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <button type="submit">登出</button>
        </form>
    </main>
    <script>
    (() => {
        const themeColors = {{ theme_colors|tojson }};
        document.querySelectorAll('input[name="theme"]').forEach(input => {
            input.addEventListener("change", () => {
                const theme = themeColors[input.value];
                const root = document.documentElement;
                root.style.setProperty("--color-bg", theme.bg);
                root.style.setProperty("--color-surface", theme.surface);
                root.style.setProperty("--color-text", theme.text);
                root.style.setProperty("--color-muted", theme.muted);
                root.style.setProperty("--color-border", theme.border);
                root.style.setProperty("--color-primary", theme.primary);
                root.style.setProperty("--color-primary-hover", theme.primary_hover);
                root.style.setProperty("--color-accent", theme.accent);
                root.style.setProperty("--color-focus", theme.focus);
                root.style.setProperty("--color-button-text", theme.button_text);
            });
        });
    })();
    </script>
</body>
</html>
"""

DASHBOARD_PAGE = """
<!doctype html>
<html lang="zh-Hant">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>個人總覽｜小組接力</title>
    <style>
        * { box-sizing: border-box; }
        :root {
            --color-bg: #f7f8f5;
            --color-surface: #ffffff;
            --color-text: #18231b;
            --color-muted: #526157;
            --color-border: #aeb8b1;
            --color-primary: #23643b;
            --color-primary-hover: #174927;
            --color-focus: #0b65c2;
            --radius-sm: 8px;
            --radius-md: 12px;
            --radius-pill: 999px;
            --shadow-card: 0 2px 10px rgb(24 35 27 / 8%);
        }
        body {
            max-width: 1280px;
            margin: 0 auto;
            padding: clamp(12px, 2vw, 24px);
            color: var(--color-text);
            background: var(--color-bg);
            font-size: clamp(16px, 1.1vw, 18px);
            line-height: 1.5;
        }
        h1 { font-size: clamp(1.75rem, 4vw, 2.35rem); }
        h2 { font-size: clamp(1.35rem, 3vw, 1.75rem); }
        h3 { font-size: clamp(1.1rem, 2vw, 1.3rem); }
        h1, h2, h3, p, dd, li, a, label {
            overflow-wrap: anywhere;
            word-break: normal;
        }
        a { color: var(--color-primary); }
        button, .button-link {
            min-height: 44px;
            padding: 8px 14px;
            border: 1px solid var(--color-primary);
            border-radius: var(--radius-sm);
            color: var(--color-button-text);
            background: var(--color-primary);
            font: inherit;
            text-decoration: none;
            cursor: pointer;
        }
        button:hover, .button-link:hover { background: var(--color-primary-hover); }
        button:focus-visible, a:focus-visible {
            outline: 3px solid var(--color-focus);
            outline-offset: 2px;
        }
        .dashboard-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
            margin-bottom: 24px;
        }
        .dashboard-header h1, .dashboard-header p { margin: 0; }
        .dashboard-user {
            display: flex;
            align-items: center;
            flex-wrap: wrap;
            gap: 8px;
        }
        .theme-picker {
            position: relative;
        }
        .theme-picker-button {
            display: inline-flex;
            align-items: center;
            gap: 7px;
            min-height: 44px;
            padding: 7px 11px;
            border: 1px solid var(--color-border);
            color: var(--color-text);
            background: var(--color-surface);
        }
        .theme-picker-button:hover {
            color: var(--color-text);
            background: var(--color-accent);
        }
        .theme-dot {
            width: 18px;
            height: 18px;
            border: 2px solid var(--theme-dot-border);
            border-radius: 50%;
            background: var(--theme-dot);
        }
        .theme-picker-panel {
            position: absolute;
            z-index: 20;
            top: calc(100% + 8px);
            left: 0;
            display: none;
            width: min(340px, calc(100vw - 24px));
            padding: 12px;
            border: 1px solid var(--color-border);
            border-radius: var(--radius-md);
            background: var(--color-surface);
            box-shadow: var(--shadow-card);
        }
        .theme-picker-panel.is-open { display: block; }
        .theme-picker-panel h2 {
            margin: 0 0 10px;
            font-size: 1rem;
        }
        .theme-picker-options {
            display: grid;
            grid-template-columns: repeat(5, minmax(0, 1fr));
            gap: 8px;
        }
        .theme-picker-option {
            display: grid;
            justify-items: center;
            gap: 5px;
            min-width: 0;
            padding: 8px 4px;
            border: 2px solid transparent;
            color: var(--color-text);
            background: var(--color-bg);
        }
        .theme-picker-option:hover {
            color: var(--color-text);
            background: var(--color-accent);
        }
        .theme-picker-option.is-selected {
            border-color: var(--color-primary);
            background: var(--color-accent);
        }
        .theme-picker-option .theme-dot {
            width: 28px;
            height: 28px;
        }
        .theme-picker-option .theme-check {
            display: none;
            font-size: 0.82rem;
            font-weight: 700;
        }
        .theme-picker-option.is-selected .theme-check { display: inline; }
        .theme-picker-status {
            min-height: 1.5em;
            margin: 8px 0 0;
            color: var(--color-muted);
            font-size: 0.88rem;
        }
        .dashboard-actions {
            display: flex;
            flex-wrap: wrap;
            justify-content: flex-end;
            gap: 8px;
        }
        .dashboard-actions form { margin: 0; }
        .dashboard-grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 16px;
        }
        .dashboard-card {
            min-width: 0;
            padding: clamp(16px, 2vw, 24px);
            border: 1px solid var(--color-border);
            border-radius: var(--radius-md);
            background: var(--color-surface);
            box-shadow: var(--shadow-card);
        }
        .dashboard-card h2 { margin-top: 0; }
        .dashboard-card ul {
            display: grid;
            gap: 10px;
            margin: 0;
            padding: 0;
            list-style: none;
        }
        .dashboard-card li {
            padding: 10px 0;
            border-bottom: 1px solid var(--color-border);
        }
        .dashboard-card li:last-child { border-bottom: 0; }
        .dashboard-card a {
            font-weight: 700;
            text-decoration-thickness: 2px;
        }
        .dashboard-meta {
            display: block;
            margin-top: 3px;
            color: var(--color-muted);
            font-size: 0.92rem;
        }
        .dashboard-count {
            margin: 0;
            font-size: clamp(2.5rem, 7vw, 4.5rem);
            font-weight: 700;
            line-height: 1;
            color: var(--color-primary);
        }
        .progress-track {
            width: 100%;
            height: 16px;
            overflow: hidden;
            border: 1px solid var(--color-border);
            border-radius: var(--radius-pill);
            background: #e7ebe8;
        }
        .progress-bar {
            height: 100%;
            background: var(--color-primary);
        }
        .task-section + .task-section {
            margin-top: 18px;
            padding-top: 18px;
            border-top: 1px solid #e2e7e3;
        }
        .task-section h3 { margin: 0 0 8px; }
        .empty-state {
            padding: 16px;
            border: 1px dashed var(--color-border);
            border-radius: var(--radius-sm);
            background: var(--color-surface);
        }
        @media (max-width: 699px) {
            .dashboard-header {
                align-items: stretch;
                flex-direction: column;
            }
            .dashboard-actions { justify-content: stretch; }
            .dashboard-actions a,
            .dashboard-actions button {
                flex: 1 1 140px;
                text-align: center;
            }
            .dashboard-grid { grid-template-columns: minmax(0, 1fr); }
            .theme-picker-panel {
                position: fixed;
                top: auto;
                right: 0;
                bottom: 0;
                left: 0;
                width: 100%;
                padding: 18px 16px calc(18px + env(safe-area-inset-bottom));
                border-radius: var(--radius-md) var(--radius-md) 0 0;
            }
            .theme-picker-options { grid-template-columns: repeat(5, minmax(0, 1fr)); }
        }
        @media (min-width: 700px) and (max-width: 1024px) {
            .dashboard-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
        }
        @media (prefers-reduced-motion: reduce) {
            *, *::before, *::after {
                scroll-behavior: auto !important;
                transition: none !important;
            }
        }
    </style>
</head>
<body style="--color-bg: {{ theme.bg }}; --color-surface: {{ theme.surface }}; --color-text: {{ theme.text }}; --color-muted: {{ theme.muted }}; --color-border: {{ theme.border }}; --color-primary: {{ theme.primary }}; --color-primary-hover: {{ theme.primary_hover }}; --color-accent: {{ theme.accent }}; --color-focus: {{ theme.focus }}; --color-button-text: {{ theme.button_text }};">
    <header class="dashboard-header">
        <div>
            <h1>個人總覽</h1>
            <div class="dashboard-user">
                <p>{{ username }}</p>
                <div class="theme-picker">
                    <button class="theme-picker-button" type="button"
                            aria-haspopup="dialog" aria-expanded="false"
                            aria-controls="dashboard-theme-panel"
                            data-theme="{{ theme.theme_name }}">
                        <span class="theme-dot"
                              style="--theme-dot: {{ theme.primary }}; --theme-dot-border: {{ theme.swatch_border }}"></span>
                        <span>主題色：{{ theme.theme_label }}</span>
                    </button>
                    <div class="theme-picker-panel" id="dashboard-theme-panel"
                         role="dialog" aria-modal="false"
                         aria-label="選擇主題色">
                        <h2>選擇主題色</h2>
                        <div class="theme-picker-options">
                            {% for option in theme_options %}
                                <button class="theme-picker-option{% if option.name == theme.theme_name %} is-selected{% endif %}"
                                        type="button" data-theme="{{ option.name }}"
                                        aria-pressed="{{ 'true' if option.name == theme.theme_name else 'false' }}">
                                    <span class="theme-dot"
                                          style="--theme-dot: {{ option.color }}; --theme-dot-border: {{ option.swatch_border }}"></span>
                                    <span class="theme-check" aria-hidden="true">✓</span>
                                    <span>{{ option.label }}</span>
                                </button>
                            {% endfor %}
                        </div>
                        <p class="theme-picker-status" role="status" aria-live="polite"></p>
                    </div>
                </div>
            </div>
        </div>
        <div class="dashboard-actions">
            <a class="button-link" href="{{ url_for('create_project') }}">＋ 新增專案</a>
            <a class="button-link" href="{{ url_for('account_settings') }}">帳號設定</a>
            <form method="post" action="{{ url_for('logout') }}">
                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                <button type="submit">登出</button>
            </form>
        </div>
    </header>

    <div class="relay-extras">
    <section class="dashboard-card relay-extra" id="my-meetings"><h2>我的會議</h2>
    {% for group in meeting_groups %}<h3>{{ group.label }}（{{ group["items"]|length }}）</h3><ul>{% for item in group["items"] %}<li><a href="{{ item.link }}">{{ item.title }}</a><span class="dashboard-meta">{{ item.project }} <span data-relay-countdown="{{ item.countdown_target or '' }}" data-ended="{{ 1 if item.countdown_ended else 0 }}" data-prefix="{{ item.countdown_prefix|default('') }}">{{ item.countdown }}</span></span></li>{% endfor %}</ul>{% endfor %}</section>
    <section class="dashboard-card relay-extra"><h2>私人待辦與行程</h2><ul>{% for item in private_items %}<li><a href="{{ item.link }}">{{ item.title }}</a><span class="dashboard-meta">{{ item.event_date }} {{ item.event_time or '全天' }}｜<span data-relay-countdown="{{ item.countdown_target or '' }}" data-ended="{{ 1 if item.countdown_ended else 0 }}" data-prefix="{{ item.countdown_prefix|default('') }}">{{ item.countdown }}</span></span></li>{% else %}<li>目前沒有未完成待辦或近期行程。</li>{% endfor %}</ul><a href="{{ url_for('personal_calendar') }}">查看個人行事曆</a></section></div>
    {% if not projects %}
        <section class="dashboard-card empty-state" data-dashboard-card="empty">
            <h2>開始建立你的第一個專案</h2>
            <p>建立專案後，就能在這裡查看進度、任務與三日內行程。</p>
            <a class="button-link" href="{{ url_for('create_project') }}">建立專案</a>
        </section>
    {% else %}
        <main class="dashboard-grid">
            <section class="dashboard-card relay-click-card" data-dashboard-card="projects">
                <h2>我的專案</h2>
                <p class="dashboard-count">{{ projects|length }}</p>
                <p>目前可存取的專案</p>
                <a href="{{ url_for('my_projects') }}">查看完整專案列表</a>
            </section>

            <section class="dashboard-card" data-dashboard-card="progress">
                <h2>進度總覽</h2>
                {% if progress_project %}
                    <p>
                        <a href="{{ url_for('project_page', project_id=progress_project.id) }}">
                            {{ progress_project.name }}
                        </a>
                    </p>
                    <p>{{ progress_project.completed_count }}／{{ progress_project.total_count }} 項已完成（{{ progress_project.progress_percent }}%）</p>
                    <div class="progress-track" role="progressbar"
                         aria-label="{{ progress_project.name }} 完成進度"
                         aria-valuemin="0"
                         aria-valuemax="100"
                         aria-valuenow="{{ progress_project.progress_percent }}">
                        <div class="progress-bar" style="width: {{ progress_project.progress_percent }}%"></div>
                    </div>
                {% else %}
                    <p>尚未開啟專案。</p>
                {% endif %}
            </section>

            <section class="dashboard-card" data-dashboard-card="tasks" id="my-tasks">
                <h2>我的任務</h2>
                <div class="task-section">
                    <h3>我負責</h3>
                    {% if owned_tasks %}
                        <ul>
                            {% for task in owned_tasks %}
                                <li data-task-id="{{ task.id }}">
                                    <a href="{{ url_for('project_tasks_page',
                                                        project_id=task.project_id,
                                                        task_id=task.id) }}">
                                        {{ task.title }}
                                    </a>
                                    <span class="dashboard-meta">
                                        {{ task.project_name }}｜{{ task.due_label }}｜<span data-relay-countdown="{{ task.countdown_target }}">{{ task.countdown }}</span>
                                    </span>
                                </li>
                            {% endfor %}
                        </ul>
                    {% else %}
                        <p>目前沒有需要處理的任務。</p>
                    {% endif %}
                </div>
                <div class="task-section">
                    <h3>等我確認</h3>
                    {% if review_tasks %}
                        <ul>
                            {% for task in review_tasks %}
                                <li data-task-id="{{ task.id }}">
                                    <a href="{{ url_for('project_tasks_page',
                                                        project_id=task.project_id,
                                                        task_id=task.id) }}">
                                        {{ task.title }}
                                    </a>
                                    <span class="dashboard-meta">
                                        {{ task.project_name }}｜{{ task.due_label }}｜<span data-relay-countdown="{{ task.countdown_target }}">{{ task.countdown }}</span>
                                    </span>
                                </li>
                            {% endfor %}
                        </ul>
                    {% else %}
                        <p>目前沒有等你確認的任務。</p>
                    {% endif %}
                </div>
            </section>

            <section class="dashboard-card" data-dashboard-card="schedule">
                <h2>三日內行程</h2>
                {% if upcoming_items %}
                    <ul>
                        {% for item in upcoming_items %}
                            <li data-schedule-kind="{{ item.kind }}" data-item-id="{{ item.id }}">
                                {% if item.kind == 'task' %}
                                    <a href="{{ url_for('project_calendar',
                                                        project_id=item.project_id,
                                                        month=item.month_value,
                                                        day=item.day_value,
                                                        item_kind=item.kind,
                                                        item_id=item.id) }}">
                                        {{ item.title }}
                                    </a>
                                {% else %}
                                    <a href="{{ url_for('project_calendar',
                                                        project_id=item.project_id,
                                                        month=item.month_value,
                                                        day=item.day_value,
                                                        item_kind=item.kind,
                                                        item_id=item.id) }}">
                                        {{ item.title }}
                                    </a>
                                {% endif %}
                                <span class="dashboard-meta">
                                    {{ item.project_name }}｜{{ item.when_label }}
                                </span>
                            </li>
                        {% endfor %}
                    </ul>
                {% else %}
                    <p>今天到後天沒有截止任務或已定案會議。</p>
                {% endif %}
            </section>
        </main>
    {% endif %}
    <script>
    (() => {
        const picker = document.querySelector(".theme-picker");
        const trigger = picker.querySelector(".theme-picker-button");
        const panel = picker.querySelector(".theme-picker-panel");
        const status = picker.querySelector(".theme-picker-status");
        const themeColors = {{ theme_colors|tojson }};
        const csrfToken = document.querySelector(
            'input[name="csrf_token"]'
        ).value;

        const setPanelOpen = (open) => {
            panel.classList.toggle("is-open", open);
            trigger.setAttribute("aria-expanded", String(open));
            panel.setAttribute("aria-modal", String(open && window.matchMedia("(max-width: 699px)").matches));
        };

        const applyTheme = (themeName) => {
            const theme = themeColors[themeName];
            const root = document.documentElement;
            const body = document.body;
            const properties = {
                "--color-bg": theme.bg,
                "--color-surface": theme.surface,
                "--color-text": theme.text,
                "--color-muted": theme.muted,
                "--color-border": theme.border,
                "--color-primary": theme.primary,
                "--color-primary-hover": theme.primary_hover,
                "--color-accent": theme.accent,
                "--color-focus": theme.focus,
                "--color-button-text": theme.button_text,
            };
            Object.entries(properties).forEach(([name, value]) => {
                root.style.setProperty(name, value);
                body.style.setProperty(name, value);
            });
            trigger.querySelector(".theme-dot").style.setProperty(
                "--theme-dot",
                theme.primary,
            );
            trigger.querySelector(".theme-dot").style.setProperty(
                "--theme-dot-border",
                theme.swatch_border,
            );
            trigger.querySelector("span:last-child").textContent =
                `主題色：${theme.theme_label}`;
            panel.querySelectorAll("[data-theme]").forEach(option => {
                const selected = option.dataset.theme === themeName;
                option.classList.toggle("is-selected", selected);
                option.setAttribute("aria-pressed", String(selected));
            });
        };

        trigger.addEventListener("click", () => {
            setPanelOpen(!panel.classList.contains("is-open"));
        });
        document.addEventListener("click", event => {
            if (!picker.contains(event.target)) setPanelOpen(false);
        });
        document.addEventListener("keydown", event => {
            if (event.key === "Escape") {
                setPanelOpen(false);
                trigger.focus();
            }
        });
        panel.querySelectorAll("[data-theme]").forEach(option => {
            option.addEventListener("click", async () => {
                const previousTheme = trigger.dataset.theme;
                const nextTheme = option.dataset.theme;
                applyTheme(nextTheme);
                status.textContent = "儲存中…";
                try {
                    const response = await fetch(
                        "{{ url_for('update_theme') }}",
                        {
                            method: "POST",
                            headers: {
                                "Content-Type": "application/x-www-form-urlencoded",
                                "X-CSRFToken": csrfToken,
                            },
                            body: new URLSearchParams({
                                csrf_token: csrfToken,
                                theme: nextTheme,
                            }),
                        },
                    );
                    if (!response.ok) throw new Error("theme save failed");
                    trigger.dataset.theme = nextTheme;
                    status.textContent = "主題已儲存";
                } catch (error) {
                    applyTheme(previousTheme);
                    trigger.dataset.theme = previousTheme;
                    status.textContent = "主題儲存失敗，請稍後再試";
                }
            });
        });
    })();
    </script>
</body>
</html>
"""

INVITATION_PAGE = """
<!doctype html>
<html lang="zh-Hant">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>接受專案邀請｜小組接力</title>
    <style>
    * { box-sizing: border-box; } body { margin: 0; padding: 24px 12px; font: 16px/1.6 system-ui,sans-serif; background: #f4f5fa; color: #202238; }
    main { max-width: 480px; margin: 5vh auto; background: white; border-radius: 20px; overflow: hidden; box-shadow: 0 12px 40px #20223818; }
    header { background: white; color: #262626; padding: 24px; border-bottom:1px solid #ddd; } header h1 { font-size: 1.7rem; margin: 12px 0; } header p { margin: 0; }
    section { padding: 24px; } .project { background: #f4f5fa; border-radius: 12px; padding: 16px; overflow-wrap: anywhere; }
    a,button { color: #262626; } .action,button { display: block; width: 100%; padding: 12px; margin: 12px 0; border: 1px solid #d4d4d4; border-radius: 10px; font: inherit; text-align: center; text-decoration: none; cursor: pointer; background: white; }
    .primary { background: #262626; color: white; } .cancel { display: block; text-align: center; margin-top: 20px; }
    </style>
</head>
<body>
    <main><header><strong>GROUP RELAY · 小組接力</strong><h1>接受專案邀請</h1><p>一起分工、掌握進度，讓合作順利接棒。</p></header><section>
    <div class="project"><strong>專案：{{ project_name }}</strong><p>組員名稱：{{ member_name }}</p><p>加入身分：團隊成員</p></div>
    {% if username %}
    <p>目前登入帳號：{{ username }}。請確認這是你要使用的帳號。</p>
    <form method="post">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <button class="primary" type="submit">以 {{ username }} 的帳號加入</button>
    </form>
    <form method="post" action="{{ url_for('switch_invitation_account', token=token) }}">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <button type="submit">切換帳號／註冊新帳號</button>
    </form>
    {% else %}
    <p>請先登入或註冊，再確認加入專案。</p>
    <a class="action primary" href="{{ url_for('login') }}">登入</a><a class="action" href="{{ url_for('register') }}">註冊</a>
    {% endif %}
    <p><a class="cancel" href="{{ url_for('home', cancel_invite=1) }}">回到首頁</a></p></section></main>
</body>
</html>
"""

CALENDAR_PAGE = """
<!doctype html>
<html lang="zh-Hant">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>{{ project_name }}｜行事曆</title>
    <style>
        * { box-sizing: border-box; }
        :root {
            --color-bg: #f7f8f5;
            --color-surface: #fff;
            --color-text: #18231b;
            --color-border: #aeb8b1;
            --color-primary: #23643b;
            --color-focus: #0b65c2;
            --radius: 12px;
        }
        body {
            max-width: 1280px;
            margin: 0 auto;
            padding: clamp(12px, 2vw, 24px);
            color: var(--color-text);
            background: var(--color-bg);
            font-size: clamp(16px, 1.1vw, 18px);
            line-height: 1.5;
        }
        h1, h2, h3, p, dd, li, a, label { overflow-wrap: anywhere; }
        a { color: var(--color-primary); }
        button, input, select, textarea {
            max-width: 100%;
            font: inherit;
        }
        input, select, textarea {
            width: 100%;
            min-height: 44px;
            padding: 8px 10px;
            border: 1px solid var(--color-border);
            border-radius: 8px;
            background: var(--color-surface);
        }
        button, .button-link {
            min-height: 44px;
            padding: 8px 14px;
            border: 1px solid var(--color-primary);
            border-radius: 8px;
            color: var(--color-button-text);
            background: var(--color-primary);
            cursor: pointer;
            text-decoration: none;
            touch-action: manipulation;
        }
        button:hover, .button-link:hover { background: #174927; }
        button:focus-visible, a:focus-visible, input:focus-visible,
        select:focus-visible, textarea:focus-visible {
            outline: 3px solid var(--color-focus);
            outline-offset: 2px;
        }
        .button-link { display: inline-flex; align-items: center; }
        .button-danger {
            border-color: #a32d26;
            background: #a32d26;
        }
        .button-secondary {
            border-color: var(--color-border);
            color: var(--color-text);
            background: var(--color-surface);
        }
        .toolbar, .month-nav, .calendar-filter {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 10px;
        }
        .month-nav { justify-content: space-between; }
        .month-nav a {
            display: inline-flex;
            align-items: center;
            min-height: 44px;
            padding: 8px 12px;
            border: 1px solid var(--color-border);
            border-radius: 8px;
            text-decoration: none;
        }
        .calendar-filter {
            display: grid;
            grid-template-columns: minmax(0, 1fr) auto;
            align-items: end;
        }
        .calendar-filter label { display: grid; gap: 4px; }
        table {
            border-collapse: separate;
            border-spacing: 8px;
            width: 100%;
            table-layout: fixed;
        }
        th, td {
            border: 1px solid var(--color-border);
            padding: 8px;
            vertical-align: top;
            background: var(--color-surface);
        }
        th { border: 0; background: transparent; }
        td {
            height: clamp(112px, 13vw, 168px);
            width: 14.28%;
            border-radius: 8px;
        }
        .calendar-day-link {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            min-width: 44px;
            min-height: 44px;
            border-radius: 999px;
            font-weight: 700;
            text-decoration: none;
        }
        .calendar-day-link:hover { background: #e5efe8; }
        .calendar-items {
            display: grid;
            gap: 6px;
            margin: 4px 0 0;
            padding: 0;
            list-style: none;
        }
        .calendar-items li {
            padding: 5px 7px;
            border-left: 3px solid var(--color-primary);
            border-radius: 4px;
            background: #eef4ef;
            font-size: 0.86rem;
        }
        .calendar-items li[data-kind="schedule"] {
            border-left-color: #6a3a7a;
            background: #f5edf8;
        }
        .calendar-items li[data-kind="task"] {
            border-left-color: #15508c;
            background: #eaf3fb;
        }
        .calendar-item.is-targeted {
            outline: 3px solid var(--color-primary);
            outline-offset: 3px;
            background: var(--color-accent);
        }
        .calendar-more, .calendar-mobile-count {
            display: inline-flex;
            align-items: center;
            min-height: 44px;
            font-weight: 700;
        }
        .calendar-mobile-count { display: none; }
        .calendar-item-actions {
            display: flex;
            flex-wrap: wrap;
            gap: 8px;
            margin-top: 8px;
        }
        .calendar-item-actions button,
        .calendar-item-actions .button-link { min-height: 44px; }
        .day-details, .cancelled-list {
            margin-top: 20px;
            padding: 16px;
            border: 1px solid var(--color-border);
            border-radius: var(--radius);
            background: var(--color-surface);
        }
        .day-details ul, .cancelled-list ul {
            margin: 0;
            padding-left: 20px;
        }
        dialog {
            width: min(680px, calc(100% - 24px));
            max-height: calc(100vh - 24px);
            padding: 0;
            border: 1px solid var(--color-border);
            border-radius: var(--radius);
            background: var(--color-surface);
        }
        dialog::backdrop { background: rgb(24 35 27 / 55%); }
        .dialog-content { padding: 20px; }
        .dialog-content fieldset {
            min-width: 0;
            border: 1px solid var(--color-border);
            border-radius: 8px;
        }
        .calendar-kind label { display: inline-flex; align-items: center; gap: 8px; margin: 8px 16px 8px 0; }
        .calendar-kind input[type="radio"] { width: 18px; height: 18px; min-height: 0; padding: 0; margin: 0; flex: none; }
        .dialog-actions {
            display: flex;
            flex-wrap: wrap;
            justify-content: flex-end;
            gap: 10px;
            margin-top: 16px;
        }
        .form-grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 12px;
        }
        .form-grid label { display: grid; gap: 4px; min-width: 0; }
        .form-grid .full-width { grid-column: 1 / -1; }
        .hidden { display: none !important; }
        @media (max-width: 700px) {
            body { padding: 12px; }
            .toolbar, .month-nav { align-items: stretch; }
            .toolbar > *, .month-nav a { flex: 1 1 130px; justify-content: center; }
            .calendar-filter { grid-template-columns: minmax(0, 1fr); }
            .calendar-filter button { width: 100%; }
            table { border-spacing: 2px; }
            th, td { padding: 3px; }
            td { height: 92px; font-size: 0.78rem; }
            .calendar-day-link { min-width: 36px; min-height: 36px; }
            .calendar-items, .calendar-more { display: none; }
            .calendar-mobile-count {
                display: inline-flex;
                justify-content: center;
                width: 100%;
                font-size: 0.78rem;
                text-align: center;
            }
            .form-grid { grid-template-columns: minmax(0, 1fr); }
            .dialog-actions button { flex: 1 1 130px; }
        }
    </style>
</head>
<body style="--color-bg: {{ theme.bg }}; --color-surface: {{ theme.surface }}; --color-text: {{ theme.text }}; --color-muted: {{ theme.muted }}; --color-border: {{ theme.border }}; --color-primary: {{ theme.primary }}; --color-primary-hover: {{ theme.primary_hover }}; --color-accent: {{ theme.accent }}; --color-focus: {{ theme.focus }}; --color-button-text: {{ theme.button_text }};">
    <h1>{{ project_name }}｜行事曆</h1>
    <div class="toolbar">
        <nav class="toolbar" aria-label="專案頁面">
            <a class="button-link button-secondary"
               href="{{ url_for('project_page', project_id=project_id) }}">概覽</a>
            <a class="button-link button-secondary"
               href="{{ url_for('project_tasks_page', project_id=project_id) }}">任務清單</a>
            <a class="button-link button-secondary"
               href="{{ url_for('project_meetings_page', project_id=project_id) }}">約時間</a>
            <a class="button-link"
               href="{{ url_for('project_calendar', project_id=project_id) }}"
               aria-current="page">行事曆</a>
        </nav>
        <a class="button-link button-secondary"
           href="{{ url_for('project_page', project_id=project_id) }}">回到專案</a>
        <a class="button-link button-secondary"
           href="{{ url_for('personal_dashboard') }}">個人總覽</a>
        <a class="button-link button-secondary"
           href="{{ url_for('account_settings') }}">帳號設定</a>
        <button type="button" id="open-calendar-dialog">＋ 新增</button>
        <form method="post" action="{{ url_for('logout') }}">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <button type="submit">登出</button>
        </form>
    </div>

    <nav class="month-nav" aria-label="月份切換">
        <a href="{{ url_for('project_calendar', project_id=project_id,
                            month=previous_month, member_id=member_filter) }}">
            上個月
        </a>
        <strong>{{ month_label }}</strong>
        <a href="{{ url_for('project_calendar', project_id=project_id,
                            month=next_month, member_id=member_filter) }}">
            下個月
        </a>
    </nav>

    <form class="calendar-filter" method="get"
          action="{{ url_for('project_calendar', project_id=project_id) }}">
        <input type="hidden" name="month" value="{{ month_value }}">
        {% if selected_day %}
            <input type="hidden" name="day" value="{{ selected_day.isoformat() }}">
        {% endif %}
        <label for="calendar-member">查看範圍</label>
        <select id="calendar-member" name="member_id">
            <option value="" {% if selected_member_id is none %}selected{% endif %}>
                全組
            </option>
            {% for member in members %}
                <option value="{{ member.id }}"
                        {% if selected_member_id == member.id %}selected{% endif %}>
                    {{ member.name }}
                </option>
            {% endfor %}
        </select>
        <button type="submit">查看</button>
    </form>
    {% macro show_item(item) %}
        <strong>{{ item.label }}</strong>｜{{ item.title }}（{{ item.time_text }}）
        {% if item.owner_name %}｜負責人：{{ item.owner_name }}{% endif %}
        {% if item.status == '已完成' %}｜已完成{% endif %}
    {% endmacro %}

    {% macro day_link(calendar_date) %}
        <a class="calendar-day-link"
           href="{{ url_for('project_calendar',
                            project_id=project_id,
                            month=month_value,
                            day=calendar_date.isoformat(),
                            new_date=calendar_date.isoformat(),
                            member_id=member_filter) }}"
           aria-label="{{ calendar_date.isoformat() }} 的完整清單並新增項目">
            {{ calendar_date.day }}
        </a>
    {% endmacro %}

    {% macro day_link(calendar_date) %}
        <a class="calendar-day-link"
           href="{{ url_for('project_calendar',
                            project_id=project_id,
                            month=month_value,
                            day=calendar_date.isoformat(),
                            member_id=member_filter) }}"
           aria-label="{{ calendar_date.isoformat() }} 的完整清單">
            {{ calendar_date.day }}
        </a>
    {% endmacro %}

    <table class="calendar-table">
        <thead>
            <tr>
                <th scope="col">一</th><th scope="col">二</th><th scope="col">三</th>
                <th scope="col">四</th><th scope="col">五</th><th scope="col">六</th>
                <th scope="col">日</th>
            </tr>
        </thead>
        <tbody>
            {% for week in calendar_weeks %}
                <tr>
                    {% for calendar_date in week %}
                        <td>
                            {% if calendar_date %}
                                {{ day_link(calendar_date) }}
                                {% if observances.get(calendar_date.strftime("%m-%d")) %}<small style="display:block;overflow-wrap:anywhere">{{ observances[calendar_date.strftime("%m-%d")] }}</small>{% endif %}
                                {% set day_items = events_by_day.get(calendar_date.isoformat(), []) %}
                                {% if day_items %}
                                    <ul class="calendar-items">
                                        {% for item in day_items[:3] %}
                                            <li data-kind="{{ item.kind }}">{{ show_item(item) }}</li>
                                        {% endfor %}
                                    </ul>
                                    {% if day_items|length > 3 %}
                                        <a class="calendar-more"
                                           href="{{ url_for('project_calendar',
                                                            project_id=project_id,
                                                            month=month_value,
                                                            day=calendar_date.isoformat(),
                                                            member_id=member_filter) }}">
                                            ＋{{ day_items|length - 3 }} 項
                                        </a>
                                    {% endif %}
                                    <a class="calendar-mobile-count"
                                       href="{{ url_for('project_calendar',
                                                        project_id=project_id,
                                                        month=month_value,
                                                        day=calendar_date.isoformat(),
                                                        member_id=member_filter) }}">
                                        {% for kind in ["task", "schedule", "meeting"] %}{% if day_items|selectattr("kind", "equalto", kind)|list %}<span class="relay-dot" data-kind="{{ kind }}"></span>{% endif %}{% endfor %}
                                    </a>
                                {% endif %}
                            {% endif %}
                        </td>
                    {% endfor %}
                </tr>
            {% endfor %}
        </tbody>
    </table>

    {% if selected_day %}
        <section class="day-details">
            <h2>{{ selected_day.isoformat() }} 的項目</h2>
            {% if observances.get(selected_day.strftime("%m-%d")) %}<p>節日：{{ observances[selected_day.strftime("%m-%d")] }}</p>{% endif %}
            {% set selected_items = events_by_day.get(selected_day.isoformat(), []) %}
            {% if selected_items %}
                <ul>
                    {% for item in selected_items %}
                        <li data-kind="{{ item.kind }}" class="calendar-item"
                            id="calendar-item-{{ item.kind }}-{{ item.id }}"
                            data-calendar-item-kind="{{ item.kind }}"
                            data-calendar-item-id="{{ item.id }}"
                            tabindex="-1">
                            {% if item.kind == "task" %}<a href="{{ url_for('project_tasks_page', project_id=project_id, task_id=item.id) }}">{{ show_item(item) }}</a>{% else %}{{ show_item(item) }}{% endif %}
                            <div class="calendar-item-actions">
                                {% if item.kind == 'schedule' %}
                                    {% if is_project_owner or item.created_by == current_member_id %}
                                    <a class="button-link"
                                       href="{{ url_for('project_calendar',
                                                        project_id=project_id,
                                                        month=month_value,
                                                        day=selected_day.isoformat(),
                                                        edit_kind='schedule',
                                                        edit_id=item.id,
                                                        member_id=member_filter) }}">編輯</a>
                                    <form method="post"
                                          action="{{ url_for('delete_calendar_item',
                                                             project_id=project_id,
                                                             kind='schedule',
                                                             item_id=item.id) }}">
                                        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                                        <input type="hidden" name="month" value="{{ month_value }}">
                                        <input type="hidden" name="member_id" value="{{ member_filter }}">
                                        <input type="hidden" name="day"
                                               value="{{ selected_day.isoformat() if selected_day else '' }}">
                                        <button class="button-danger" type="submit">刪除</button>
                                    </form>
                                    {% endif %}
                                {% elif item.kind == 'task' %}
                                    {% if is_project_owner or item.owner_id is none or item.owner_id == current_member_id %}
                                    <a class="button-link"
                                       href="{{ url_for('project_calendar',
                                                        project_id=project_id,
                                                        month=month_value,
                                                        day=selected_day.isoformat(),
                                                        edit_kind='task',
                                                        edit_id=item.id,
                                                        member_id=member_filter) }}">編輯</a>
                                    <form method="post"
                                          action="{{ url_for('cancel_calendar_task',
                                                             project_id=project_id,
                                                             task_id=item.id) }}">
                                        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                                        <input type="hidden" name="month" value="{{ month_value }}">
                                        <input type="hidden" name="member_id" value="{{ member_filter }}">
                                        <input type="hidden" name="day"
                                               value="{{ selected_day.isoformat() if selected_day else '' }}">
                                        <button class="button-danger" type="submit">取消待辦</button>
                                    </form>
                                    {% endif %}
                                {% endif %}
                            </div>
                        </li>
                    {% endfor %}
                </ul>
            {% else %}
                <p>當天沒有行事曆項目。</p>
            {% endif %}
        </section>
    {% endif %}

    {% if cancelled_tasks %}
        <section class="cancelled-list">
            <h2>已取消待辦</h2>
            <ul>
                {% for task in cancelled_tasks %}
                    <li>
                        {{ task.title }}｜{{ task.due_date }}
                        {% if task.due_time %} {{ task.due_time }}{% endif %}
                        {% if task.owner_name %}｜負責人：{{ task.owner_name }}{% endif %}
                        <form method="post"
                              action="{{ url_for('restore_calendar_task',
                                                 project_id=project_id,
                                                 task_id=task.id) }}">
                            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                            <input type="hidden" name="month" value="{{ month_value }}">
                            <input type="hidden" name="member_id" value="{{ member_filter }}">
                            <input type="hidden" name="day"
                                   value="{{ selected_day.isoformat() if selected_day else '' }}">
                            <button type="submit">復原</button>
                        </form>
                    </li>
                {% endfor %}
            </ul>
        </section>
    {% endif %}

    <dialog id="calendar-item-dialog" data-auto-open="{{ '1' if dialog_open else '0' }}">
        <form class="dialog-content"
              method="post"
              action="{{ url_for('save_calendar_item', project_id=project_id) }}">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <input type="hidden" name="month" value="{{ month_value }}">
            <input type="hidden" name="member_id" value="{{ member_filter }}">
            <input type="hidden" name="edit_kind" value="{{ edit_kind }}">
            <input type="hidden" name="edit_id" value="{{ editing_item.id if editing_item else '' }}">

            <h2>{{ '編輯項目' if editing_item else '新增項目' }}</h2>
            <fieldset class="calendar-kind">
                <legend>項目類型</legend>
                <label><input type="radio" name="kind" value="schedule"
                    {% if (editing_item and edit_kind == 'schedule') or
                          (not editing_item and initial_kind != 'task') %}checked{% endif %}>
                    行程</label>
                <label><input type="radio" name="kind" value="task"
                    {% if (editing_item and edit_kind == 'task') or
                          (not editing_item and initial_kind == 'task') %}checked{% endif %}>
                    待辦事項</label>
            </fieldset>

            <div class="form-grid">
                <label class="full-width">名稱
                    <input name="title" required maxlength="100"
                           value="{{ editing_item.title if editing_item else '' }}">
                </label>
                <label>日期
                    <input type="date" name="event_date" required
                           value="{{ editing_item.event_date if edit_kind == 'schedule' and editing_item else
                                    editing_item.due_date if edit_kind == 'task' and editing_item else
                                    new_date }}">
                </label>
                <label id="all-day-field">
                    <span>全天行程</span>
                    <input type="checkbox" name="is_all_day" value="1"
                           {% if not editing_item or editing_item.is_all_day %}checked{% endif %}>
                </label>
                <label id="start-field">開始時間
                    <input type="time" name="starts_at"
                           value="{{ editing_item.starts_at[11:16] if edit_kind == 'schedule' and editing_item and editing_item.starts_at else '' }}">
                </label>
                <label id="end-field">結束時間
                    <input type="time" name="ends_at"
                           value="{{ editing_item.ends_at[11:16] if edit_kind == 'schedule' and editing_item and editing_item.ends_at else '' }}">
                </label>
                <label id="due-time-field">截止時間（選填）
                    <input type="time" name="due_time"
                           value="{{ editing_item.due_time if edit_kind == 'task' and editing_item else '' }}">
                </label>
                <label id="owner-field">負責人（選填）
                    <select name="owner_id">
                        <option value="">待認領</option>
                        {% for member in active_members %}
                            <option value="{{ member.id }}"
                                    {% if editing_item and edit_kind == 'task' and
                                          editing_item.owner_id == member.id %}selected{% endif %}>
                                {{ member.name }}
                            </option>
                        {% endfor %}
                    </select>
                </label>
            </div>
            <div class="dialog-actions">
                <button type="button" class="button-secondary" id="close-calendar-dialog">取消</button>
                <button type="submit">儲存</button>
            </div>
        </form>
    </dialog>

    <script>
    (() => {
        const params = new URLSearchParams(window.location.search);
        const kind = params.get("item_kind");
        const itemId = params.get("item_id");
        if (!kind || !itemId) return;
        const target = document.getElementById(`calendar-item-${kind}-${itemId}`);
        if (!target) return;
        target.scrollIntoView({ behavior: "smooth", block: "center" });
        target.focus({ preventScroll: true });
        target.classList.add("is-targeted");
        window.setTimeout(() => target.classList.remove("is-targeted"), 3000);
    })();
    </script>
    <script>
    (() => {
        const dialog = document.getElementById("calendar-item-dialog");
        const openButton = document.getElementById("open-calendar-dialog");
        const closeButton = document.getElementById("close-calendar-dialog");
        const kindInputs = dialog.querySelectorAll('input[name="kind"]');
        const allDay = dialog.querySelector('input[name="is_all_day"]');
        const allDayField = document.getElementById("all-day-field");
        const startField = document.getElementById("start-field");
        const endField = document.getElementById("end-field");
        const dueTimeField = document.getElementById("due-time-field");
        const ownerField = document.getElementById("owner-field");

        const updateKind = () => {
            const kind = dialog.querySelector('input[name="kind"]:checked')?.value;
            const isSchedule = kind === "schedule";
            allDayField.classList.toggle("hidden", !isSchedule);
            startField.classList.toggle("hidden", !isSchedule || allDay.checked);
            endField.classList.toggle("hidden", !isSchedule || allDay.checked);
            dueTimeField.classList.toggle("hidden", isSchedule);
            ownerField.classList.toggle("hidden", isSchedule);
        };

        openButton.addEventListener("click", () => { if (!dialog.open) dialog.showModal(); });
        closeButton.addEventListener("click", () => dialog.close());
        dialog.addEventListener("close", () => {
            if (dialog.dataset.autoOpen === "1") {
                const url = new URL(location.href);
                for (const key of ["edit_kind", "edit_id", "new_date", "open_new", "kind"]) url.searchParams.delete(key);
                location.replace(url.href);
            }
        });
        if (dialog.dataset.autoOpen === "1") dialog.showModal();
        kindInputs.forEach(input => input.addEventListener("change", updateKind));
        allDay.addEventListener("change", updateKind);
        updateKind();
    })();
    </script>
</body>
</html>
"""


def load_meeting_views(db, project_id):
    meeting_rows = db.execute(
        """
        SELECT meetings.id, meetings.title, meetings.organizer_id,
               meetings.status, meetings.finalized_slot_id, meetings.vote_deadline,
               members.name AS organizer_name, members.removed_at AS organizer_removed_at
        FROM meetings
        JOIN members ON members.id = meetings.organizer_id
        WHERE meetings.project_id = ? AND meetings.deleted_at IS NULL
        ORDER BY meetings.id DESC
        """,
        (project_id,),
    ).fetchall()

    if not meeting_rows:
        return [], []

    participants_by_meeting = {}
    for row in db.execute("""
        SELECT mp.meeting_id, members.id, members.name
        FROM meeting_participants mp
        JOIN meetings ON meetings.id = mp.meeting_id
        JOIN members ON members.id = mp.member_id
        WHERE meetings.project_id = ? AND meetings.deleted_at IS NULL
          AND (members.removed_at IS NULL OR meetings.status = '已定案')
        ORDER BY members.id
    """, (project_id,)).fetchall():
        participants_by_meeting.setdefault(row["meeting_id"], []).append(row)

    slots_by_meeting = {}
    for row in db.execute("""
        SELECT ms.meeting_id, ms.id, ms.starts_at, ms.ends_at
        FROM meeting_slots ms JOIN meetings ON meetings.id = ms.meeting_id
        WHERE meetings.project_id = ? AND meetings.deleted_at IS NULL
    """, (project_id,)).fetchall():
        slots_by_meeting.setdefault(row["meeting_id"], []).append(row)

    responses_by_slot = {}
    for row in db.execute("""
        SELECT mr.slot_id, mr.member_id, mr.answer
        FROM meeting_responses mr JOIN meeting_slots ms ON ms.id = mr.slot_id
        JOIN meetings ON meetings.id = ms.meeting_id
        WHERE meetings.project_id = ? AND meetings.deleted_at IS NULL
    """, (project_id,)).fetchall():
        responses_by_slot.setdefault(row["slot_id"], []).append(row)

    open_meetings = []
    finalized_meetings = []
    for meeting in meeting_rows:
        participants = participants_by_meeting.get(meeting["id"], [])
        participant_ids = {p["id"] for p in participants}
        slots = slots_by_meeting.get(meeting["id"], [])
        slot_views = []
        for slot in slots:
            response_rows = responses_by_slot.get(slot["id"], [])
            answers = {row["member_id"]: row["answer"] for row in response_rows if row["member_id"] in participant_ids}
            response_details = [
                {
                    "name": participant["name"],
                    "answer": answers.get(participant["id"], "尚未回覆"),
                }
                for participant in participants
            ]
            missing_names = [
                participant["name"]
                for participant in participants
                if participant["id"] not in answers
            ]
            unavailable_names = [
                participant["name"]
                for participant in participants
                if answers.get(participant["id"]) == "不行"
            ]
            start = datetime.fromisoformat(slot["starts_at"])
            end = datetime.fromisoformat(slot["ends_at"])
            can_count = sum(answer == "可以" for answer in answers.values())
            maybe_count = sum(answer == "勉強可以" for answer in answers.values())
            no_count = sum(answer == "不行" for answer in answers.values())
            slot_views.append({
                "id": slot["id"],
                "starts_at": slot["starts_at"],
                "ends_at": slot["ends_at"],
                "starts_display": start.strftime("%Y-%m-%d %H:%M"),
                "ends_display": end.strftime("%Y-%m-%d %H:%M"),
                "responses": response_details,
                "answers": answers,
                "missing_names": missing_names,
                "unavailable_names": unavailable_names,
                "can_count": can_count,
                "maybe_count": maybe_count,
                "no_count": no_count,
                "provisional": bool(missing_names),
                "unanimous": (
                    bool(participants)
                    and all(answers.get(participant["id"]) == "可以"
                            for participant in participants)
                ),
            })

        slot_views.sort(
            key=lambda slot: (
                not slot["unanimous"],
                -slot["can_count"],
                -slot["maybe_count"],
                slot["starts_at"],
                slot["id"],
            )
        )
        meeting_view = {
            "id": meeting["id"],
            "title": meeting["title"],
            "organizer_id": meeting["organizer_id"],
            "organizer_name": meeting["organizer_name"],
            "organizer_removed": bool(meeting["organizer_removed_at"]),
            "vote_deadline": meeting["vote_deadline"],
            "vote_closed": bool(meeting["vote_deadline"] and datetime.fromisoformat(meeting["vote_deadline"]) <= datetime.now(timezone(timedelta(hours=8))).replace(tzinfo=None)),
            "participants": [
                {"id": participant["id"], "name": participant["name"]}
                for participant in participants
            ],
            "participant_ids": [participant["id"] for participant in participants],
            "participant_names": [participant["name"] for participant in participants],
            "slots": slot_views,
        }

        if meeting["status"] == "已定案":
            final_slot = next(
                (slot for slot in slot_views
                 if slot["id"] == meeting["finalized_slot_id"]),
                None,
            )
            if final_slot is None:
                raise RuntimeError(
                    f"Meeting {meeting['id']} refers to a missing finalized slot."
                )
            meeting_view["final_slot"] = final_slot
            finalized_meetings.append(meeting_view)
        else:
            open_meetings.append(meeting_view)

    return open_meetings, finalized_meetings


def resolve_task_member_filter(db, project_id, member_id_value):
    member_id_value = member_id_value.strip()
    if not member_id_value:
        return None
    try:
        member_id = int(member_id_value)
    except ValueError:
        abort(400, description="請選擇有效的組員。")

    member = db.execute(
        "SELECT id FROM members WHERE id = ? AND project_id = ? AND removed_at IS NULL",
        (member_id, project_id),
    ).fetchone()
    if member is None:
        abort(400, description="請選擇這個專案的組員。")
    return member_id


def load_project_tasks(db, project_id, selected_member_id):
    task_counts = db.execute(
        """
        SELECT COUNT(*) AS total,
               COALESCE(SUM(CASE WHEN status = '已完成' THEN 1 ELSE 0 END), 0)
                   AS completed
        FROM tasks
        WHERE project_id = ?
            AND status != '已取消'
        """,
        (project_id,),
    ).fetchone()

    task_query = """
        SELECT tasks.id, tasks.title, tasks.due_date, tasks.due_time,
               tasks.status,
               tasks.owner_id, tasks.reviewer_id, tasks.submission_url,
               tasks.return_reason, tasks.progress_percent, tasks.work_state, tasks.progress_done, tasks.progress_next, tasks.progress_note, tasks.progress_updated_at,
               members.name AS owner_name, reviewers.name AS reviewer_name
        FROM tasks
        LEFT JOIN members ON members.id = tasks.owner_id
        LEFT JOIN members AS reviewers ON reviewers.id = tasks.reviewer_id
        WHERE tasks.project_id = ?
            AND tasks.status != '已取消'
    """
    task_params = [project_id]
    if selected_member_id is not None:
        task_query += """
            AND tasks.owner_id = ?
            AND tasks.status IN ('進行中', '待確認')
        """
        task_params.append(selected_member_id)
    task_query += " ORDER BY tasks.due_date, tasks.id"
    tasks = [dict(row) for row in db.execute(task_query, task_params).fetchall()]
    history = db.execute("""SELECT h.*, members.name AS author FROM task_progress_history h JOIN tasks ON tasks.id=h.task_id JOIN members ON members.id=h.member_id WHERE tasks.project_id=? ORDER BY h.id DESC""", (project_id,)).fetchall()
    by_task = {}
    for entry in history:
        by_task.setdefault(entry["task_id"], []).append(entry)
    for task in tasks:
        task["history"] = by_task.get(task["id"], [])
    return task_counts, tasks


def render_task_list(tasks, active_members, current_member_id, project_id, is_project_owner):
    return render_template_string(
        TASK_LIST_TEMPLATE,
        tasks=tasks,
        project_id=project_id,
        is_project_owner=is_project_owner,
        active_members=active_members,
        current_member_id=current_member_id,
    )


def load_project_context(db, project_id):
    project = db.execute(
        "SELECT name FROM projects WHERE id = ?",
        (project_id,),
    ).fetchone()
    if project is None:
        abort(404)

    membership = require_project_membership(db, project_id)
    members = db.execute(
        """
        SELECT members.id, members.name, members.group_name AS "group",
               members.skills, users.username
        FROM members
        LEFT JOIN project_memberships
            ON project_memberships.project_id = members.project_id
            AND project_memberships.member_id = members.id
        LEFT JOIN users ON users.id = project_memberships.user_id
        WHERE members.project_id = ? AND members.removed_at IS NULL
        ORDER BY members.id
        """,
        (project_id,),
    ).fetchall()
    active_members = db.execute(
        """
        SELECT members.id, members.name
        FROM project_memberships
        JOIN members
            ON members.id = project_memberships.member_id
            AND members.project_id = project_memberships.project_id
        WHERE project_memberships.project_id = ?
        ORDER BY members.id
        """,
        (project_id,),
    ).fetchall()
    user = db.execute(
        "SELECT username, theme FROM users WHERE id = ?",
        (session["user_id"],),
    ).fetchone()
    task_counts, _ = load_project_tasks(db, project_id, None)

    return {
        "project_id": project_id,
        "project_name": project["name"],
        "current_username": user["username"],
        "theme": theme_context(user["theme"]),
        "current_member_id": membership["member_id"],
        "current_member_name": membership["member_name"],
        "is_project_owner": membership["role"] == "owner",
        "members": members,
        "assignable_tasks": db.execute("SELECT id,title FROM tasks WHERE project_id=? AND owner_id IS NULL AND status='待認領' ORDER BY id", (project_id,)).fetchall(),
        "removed_members": db.execute("SELECT id, name, removed_at FROM members WHERE project_id = ? AND removed_at > ? ORDER BY removed_at DESC", (project_id, (datetime.now(timezone.utc)-timedelta(hours=72)).isoformat())).fetchall(),
        "active_members": active_members,
        "unlinked_members": [
            member for member in members if member["username"] is None
        ],
        "total_task_count": task_counts["total"],
        "completed_task_count": task_counts["completed"],
    }


def render_project_page(context, active_page, page_title, content_template, **values):
    template_values = {**context, **values}
    content = render_template_string(content_template, **template_values)
    return render_template_string(
        PROJECT_LAYOUT,
        **template_values,
        active_page=active_page,
        page_title=page_title,
        content=content,
    )


HOME_PAGE = """
<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>小組接力</title><style>
*{box-sizing:border-box}body{margin:0;background:#fafafa;color:#262626;font:16px/1.6 system-ui,sans-serif}main{max-width:1040px;margin:auto;padding:20px}h1{font-size:clamp(32px,5vw,54px);line-height:1.2;margin:12px 0}p{color:#626262}.hero{display:grid;grid-template-columns:1fr 1fr;gap:40px;align-items:start;padding:12px 0}.sample{background:white;border:1px solid #ddd;border-radius:12px;padding:24px}.sample p{border-top:1px solid #eee;padding-top:10px}.progress{height:6px;background:#eee;border-radius:6px;overflow:hidden}.progress span{display:block;width:75%;height:100%;background:#525252}.features{display:grid;grid-template-columns:repeat(4,1fr);gap:20px;border-top:1px solid #ddd;padding:24px 0}.features p{font-size:14px}@media(max-width:650px){.hero{grid-template-columns:1fr;gap:24px;padding:8px 0}.features{grid-template-columns:1fr 1fr}}
</style></head><body><main><header class="relay-nav"><a href="{{ url_for('home') }}"><strong>小組接力</strong></a><nav aria-label="帳號"><a href="{{ url_for('login') }}">登入</a><a class="relay-cta" href="{{ url_for('register') }}">註冊</a></nav></header><section class="hero"><div><h1>讓合作更簡單。</h1><p>分配任務、掌握進度、安排時間。讓團隊的每一步都有方向。</p><a class="relay-cta" href="{{ url_for('register') }}">開始使用 →</a></div><div class="sample"><small>工作空間預覽 · 示範資料</small><h2>期末專案</h2><p>團隊進度 75%</p><div class="progress"><span></span></div><p>✓ 資料整理 · 已完成</p><p>○ 簡報製作 · 進行中</p><p>小組討論 · 明天 14:00</p></div></section><section class="features"><div><strong>任務分工</strong><p>清楚掌握每個人的工作。</p></div><div><strong>進度追蹤</strong><p>了解團隊目前的進度。</p></div><div><strong>整合行事曆</strong><p>集中管理重要日期。</p></div><div><strong>共同約時間</strong><p>找到適合大家的時段。</p></div></section></main></body></html>
"""

@app.get("/")
def home():
    if request.args.get("cancel_invite") == "1":
        session.pop("_next", None)
        return render_template_string(HOME_PAGE)
    if session.get("user_id") is not None:
        return redirect(url_for("personal_dashboard"))
    return render_template_string(HOME_PAGE)


def pending_invitation():
    path = session.get("_next", "")
    match = re.fullmatch(r"/invites/([A-Za-z0-9_-]+)", path)
    if not match:
        return None
    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    with closing(connect_db()) as db:
        return db.execute("""SELECT projects.name AS project_name, members.name AS member_name
            FROM project_invitations JOIN projects ON projects.id = project_invitations.project_id AND projects.deleted_at IS NULL
            JOIN members ON members.id = project_invitations.member_id AND members.project_id = projects.id
            WHERE token_hash = ? AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > ?""",
            (hash_invitation_token(match.group(1)), now)).fetchone()


@app.route("/register", methods=["GET", "POST"])
def register():
    if session.get("user_id") is not None:
        return redirect(url_for("personal_dashboard"))

    field_errors = {}
    form_error = None
    username_value = ""
    selected_theme = DEFAULT_THEME
    if request.method == "POST":
        username = request.form.get("username", "").strip().casefold()
        password = request.form.get("password", "")
        username_value = username
        selected_theme = normalize_theme(request.form.get("theme"))
        if not re.fullmatch(r"[a-z0-9_.-]{3,32}", username):
            field_errors["username"] = (
                "帳號請使用 3 到 32 個英文字母、數字、底線、句點或連字號。"
            )
        elif len(password) < 12 or len(password) > 128:
            field_errors["password"] = "密碼長度需為 12 到 128 個字元。"
        else:
            try:
                with closing(connect_db()) as db, db:
                    result = db.execute(
                        """
                        INSERT INTO users
                            (username, password_hash, created_at, theme)
                        VALUES (?, ?, ?, ?)
                        RETURNING id
                        """,
                        (
                            username,
                            generate_password_hash(password),
                            datetime.now(timezone.utc).isoformat(timespec="seconds"),
                            selected_theme,
                        ),
                    )
                    user_id = result.fetchone()[0]
                    result.close()
            except IntegrityError:
                field_errors["username"] = "這個帳號已經被使用。"
            else:
                next_url = session.get("_next", "")
                session.clear()
                session["user_id"] = user_id
                session["session_version"] = 0
                session.permanent = True
                return redirect_after_login(next_url)

    return render_template_string(
        AUTH_PAGE,
        invitation=pending_invitation(),
        mode="register",
        title="註冊",
        theme=theme_context(selected_theme),
        theme_options=theme_options(),
        theme_colors=all_theme_contexts(),
        username_value=username_value,
        field_errors=field_errors,
        form_error=form_error,
        selected_theme=selected_theme,
    ), 400 if field_errors or form_error else 200


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user_id") is not None:
        return redirect(url_for("personal_dashboard"))

    field_errors = {}
    form_error = None
    username_value = ""
    if request.method == "POST":
        username = request.form.get("username", "").strip().casefold()
        password = request.form.get("password", "")
        username_value = username
        with closing(connect_db()) as db, db:
            user = db.execute(
                "SELECT id, password_hash, theme, session_version FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        if user is None or not check_password_hash(user[1], password):
            field_errors["password"] = "帳號或密碼不正確。"
        else:
            next_url = session.get("_next", "")
            session.clear()
            session["user_id"] = user[0]
            session["session_version"] = user[3]
            session.permanent = True
            return redirect_after_login(next_url)

    return render_template_string(
        AUTH_PAGE,
        invitation=pending_invitation(),
        mode="login",
        title="登入",
        theme=theme_context(DEFAULT_THEME),
        theme_options=theme_options(),
        theme_colors=all_theme_contexts(),
        username_value=username_value,
        field_errors=field_errors,
        form_error=form_error,
        selected_theme=DEFAULT_THEME,
    ), 400 if field_errors or form_error else 200


RECOVERY_PAGE = """<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="strict-origin"><title>{{ title }}｜小組接力</title><style>body{font:16px system-ui;background:{{theme.bg}};color:{{theme.text}};margin:0;padding:24px}main{max-width:440px;margin:40px auto;background:{{theme.surface}};padding:24px;border:1px solid {{theme.border}};border-radius:12px}label,input,button{display:block;width:100%;box-sizing:border-box;margin:12px 0}input,button{font:inherit;padding:12px;border-radius:8px;border:1px solid {{theme.border}}}button{background:{{theme.primary}};color:{{theme.button_text}}}a{color:{{theme.text}}}</style></head><body><main><a href="{{url_for('account_settings') if signed_in else url_for('login')}}">返回</a><h1>{{title}}</h1>{% if message %}<p role="status">{{message}}</p>{% endif %}{% if retry_url %}<p><a href="{{retry_url}}">重新申請</a></p>{% endif %}{% if switch_url %}<form method="post" action="{{switch_url}}"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><button>切換帳號</button></form>{% endif %}{% if show_form %}<form method="post"><input type="hidden" name="csrf_token" value="{{csrf_token()}}">{% if email_field %}<label>電子郵件<input type="email" name="email" required maxlength="254"></label>{% endif %}{% if current_password %}<label>目前密碼<input type="password" name="current_password" required autocomplete="current-password"></label>{% endif %}{% if new_password %}<label>新密碼（12–128字元）<input type="password" name="password" required minlength="12" maxlength="128" autocomplete="new-password"></label>{% endif %}<button>確認</button></form>{% endif %}</main></body></html>"""


def recovery_page(title, message='', show_form=True, **fields):
    response = app.make_response(render_template_string(RECOVERY_PAGE, title=title, message=message, show_form=show_form, signed_in=bool(session.get('user_id')), theme=theme_context(DEFAULT_THEME), **fields))
    response.headers['Cache-Control'] = 'no-store'
    response.headers['Referrer-Policy'] = 'strict-origin'
    return response


def recovery_email():
    email = request.form.get('email', '').strip().casefold()
    if len(email)>254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        abort(400)
    return email


def recovery_now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def recovery_limit(db, scope):
    now = recovery_now()
    later = (datetime.now(timezone.utc)+timedelta(minutes=2)).isoformat(timespec='seconds')
    return db.execute("INSERT INTO recovery_limits(scope,next_at) VALUES (?,?) ON CONFLICT(scope) DO UPDATE SET next_at=excluded.next_at WHERE recovery_limits.next_at <= ?", (hashlib.sha256(scope.encode()).hexdigest(),later,now)).rowcount == 1


def recovery_link(endpoint, token):
    origin = os.environ.get('PUBLIC_BASE_URL','').rstrip('/')
    parts = urlsplit(origin)
    if parts.scheme != 'https' or not parts.netloc or parts.path or parts.query or parts.fragment or parts.username:
        raise RuntimeError('請設定 PUBLIC_BASE_URL 為 HTTPS 根網址')
    return origin + url_for(endpoint, token=token)


def send_recovery_mail(email, subject, body):
    key = os.environ.get('RESEND_API_KEY')
    sender = os.environ.get('RECOVERY_FROM_EMAIL')
    if not key or not sender:
        raise RuntimeError('郵件服務尚未設定')
    payload = json.dumps({'from':sender,'to':[email],'subject':subject,'text':body}).encode()
    req = urllib.request.Request('https://api.resend.com/emails', data=payload, headers={'Authorization':'Bearer '+key,'Content-Type':'application/json','User-Agent':'GroupRelay/1.0'}, method='POST')
    with urllib.request.urlopen(req, timeout=10) as response:
        if response.status not in (200,201):
            raise RuntimeError('郵件寄送失敗')


def issue_recovery_token(db, user_id, purpose, email):
    token = secrets.token_urlsafe(32)
    db.execute('DELETE FROM recovery_tokens WHERE user_id=? AND purpose=?',(user_id,purpose))
    db.execute('INSERT INTO recovery_tokens(token_hash,user_id,purpose,email,expires_at,created_at) VALUES (?,?,?,?,?,?)',(hashlib.sha256(token.encode()).hexdigest(),user_id,purpose,email,(datetime.now(timezone.utc)+timedelta(minutes=30)).isoformat(timespec='seconds'),recovery_now()))
    return token


@app.route('/account/email', methods=['GET','POST'])
@login_required
def bind_email():
    uid=session['user_id']
    message=''
    with closing(connect_db()) as db, db:
        user=db.execute('SELECT verified_email,password_hash FROM users WHERE id=?',(uid,)).fetchone()
        if not user: abort(404)
        message='目前已驗證：'+user[0] if user[0] else '尚未綁定電子郵件。'
        if request.method=='POST':
            email=recovery_email()
            if not check_password_hash(user[1],request.form.get('current_password','')):
                return recovery_page('電子郵件綁定','目前密碼不正確。',email_field=True,current_password=True)
            if not recovery_limit(db,'bind:'+str(uid)) or not recovery_limit(db,'email:'+email):
                return recovery_page('電子郵件綁定','請等待約兩分鐘再重新申請。',email_field=True,current_password=True)
            token=issue_recovery_token(db,uid,'verify',email)
    if request.method=='POST':
        try:
            send_recovery_mail(email,'小組接力：驗證信箱',recovery_link('verify_recovery_email',token))
            message='已寄出驗證連結，30分鐘內有效。'
        except (RuntimeError,OSError):
            message='目前無法寄送驗證信，請稍後再試。'
    return recovery_page('電子郵件綁定',message,email_field=True,current_password=True)


@app.route('/recover/<kind>',methods=['GET','POST'])
def recover_account(kind):
    if kind not in ('username','password'): abort(404)
    title='忘記帳號' if kind=='username' else '忘記密碼'
    if request.method=='GET': return recovery_page(title,email_field=True)
    email=recovery_email()
    user=None
    with closing(connect_db()) as db, db:
        if recovery_limit(db,'ip:'+str(request.remote_addr)) and recovery_limit(db,'email:'+email):
            user=db.execute('SELECT id,username FROM users WHERE verified_email=?',(email,)).fetchone()
            if user and kind=='password': token=issue_recovery_token(db,user[0],'reset',email)
    if user:
        try:
            body='你的帳號：'+user[1] if kind=='username' else recovery_link('reset_recovery_password',token)
            send_recovery_mail(email,'小組接力：'+title,body)
        except (RuntimeError,OSError): pass
    return recovery_page(title,'若信箱已驗證且寄送服務正常，將收到通知。若未收到，請等待約兩分鐘再試。',show_form=False)


def consume_recovery(token,purpose):
    digest=hashlib.sha256(token.encode()).hexdigest()
    retry_url = url_for('bind_email') if purpose == 'verify' else url_for('recover_account', kind='password')
    if request.method == 'GET':
        with closing(connect_db()) as db, db:
            pending = db.execute('SELECT user_id FROM recovery_tokens WHERE token_hash=? AND purpose=? AND expires_at>?', (digest,purpose,recovery_now())).fetchone()
        if not pending:
            return recovery_page('連結失效','連結已過期或已使用，請重新申請。',show_form=False,retry_url=retry_url)
        if purpose == 'verify':
            if session.get('user_id') is None:
                session['_next'] = url_for('verify_recovery_email', token=token)
                return recovery_redirect(url_for('login'))
            if session.get('user_id') != pending[0]:
                return recovery_page('帳號不符','請切換至原本申請驗證的帳號。',show_form=False,switch_url=url_for('switch_recovery_account',token=token))
        return recovery_page('驗證電子郵件' if purpose=='verify' else '重設密碼',new_password=purpose=='reset')
    password=request.form.get('password','')
    if purpose=='reset' and not 12<=len(password)<=128:
        return recovery_page('重設密碼','密碼長度不符。',new_password=True)
    try:
        with closing(connect_db()) as db, db:
            row=db.execute('DELETE FROM recovery_tokens WHERE token_hash=? AND purpose=? AND expires_at>? RETURNING user_id,email',(digest,purpose,recovery_now())).fetchone()
            if not row: return recovery_page('連結失效','連結已過期或已使用，請重新申請。',show_form=False,retry_url=retry_url)
            uid,email=row[0],row[1]
            if purpose=='verify':
                if session.get('user_id')!=uid: raise ValueError('請先登入原帳號再驗證。')
                db.execute('UPDATE users SET verified_email=? WHERE id=?',(email,uid))
            else:
                changed=db.execute('UPDATE users SET password_hash=?, session_version=session_version+1 WHERE id=? AND verified_email=?',(generate_password_hash(password),uid,email)).rowcount
                if not changed: raise ValueError('信箱已變更，請重新申請。')
            db.execute('DELETE FROM recovery_tokens WHERE user_id=?',(uid,))
    except IntegrityError:
        return recovery_page('驗證失敗','無法綁定此信箱。',show_form=False)
    except ValueError as exc:
        return recovery_page('操作未完成',str(exc),show_form=False,retry_url=retry_url, switch_url=url_for('switch_recovery_account',token=token) if purpose=='verify' else None)
    if purpose=='reset': session.clear()
    return recovery_page('操作成功','電子郵件已驗證。' if purpose=='verify' else '密碼已更新，請重新登入。',show_form=False)


def recovery_redirect(destination):
    response = redirect(destination)
    response.headers['Cache-Control'] = 'no-store'
    response.headers['Referrer-Policy'] = 'strict-origin'
    return response


@app.post('/account/email/verify/<token>/switch')
def switch_recovery_account(token):
    digest = hashlib.sha256(token.encode()).hexdigest()
    with closing(connect_db()) as db, db:
        pending = db.execute('SELECT user_id FROM recovery_tokens WHERE token_hash=? AND purpose=? AND expires_at>?', (digest,'verify',recovery_now())).fetchone()
    if not pending:
        return recovery_page('連結失效','連結已過期或已使用，請重新申請。',show_form=False,retry_url=url_for('bind_email'))
    session.clear()
    session['_next'] = url_for('verify_recovery_email',token=token)
    return recovery_redirect(url_for('login'))


@app.route('/account/email/verify/<token>',methods=['GET','POST'])
def verify_recovery_email(token):
    return consume_recovery(token,'verify')


@app.route('/recover/reset/<token>',methods=['GET','POST'])
def reset_recovery_password(token):
    return consume_recovery(token,'reset')


@app.post("/logout")
@login_required
def logout():
    session.clear()
    return redirect(url_for("home"))


def format_dashboard_date(value):
    due_date = date.fromisoformat(value)
    today = local_today()
    relative_labels = {
        today: "今天",
        today + timedelta(days=1): "明天",
        today + timedelta(days=2): "後天",
    }
    return relative_labels.get(due_date, due_date.isoformat())


def load_personal_dashboard(db, user_id):
    projects = db.execute(
        """
        SELECT projects.id, projects.name, members.name AS member_name,
               project_memberships.role
        FROM project_memberships
        JOIN projects ON projects.id = project_memberships.project_id AND projects.deleted_at IS NULL
        JOIN members ON members.id = project_memberships.member_id
        WHERE project_memberships.user_id = ?
        ORDER BY projects.id DESC
        """,
        (user_id,),
    ).fetchall()

    progress_project = None
    if projects:
        last_project_id = session.get("last_project_id")
        progress_project_row = next(
            (project for project in projects
             if project["id"] == last_project_id),
            projects[0],
        )
        task_counts = db.execute(
            """
            SELECT COUNT(*) AS total,
                   COALESCE(
                       SUM(CASE WHEN status = '已完成' THEN 1 ELSE 0 END),
                       0
                   ) AS completed
            FROM tasks
            WHERE project_id = ? AND status != '已取消'
            """,
            (progress_project_row["id"],),
        ).fetchone()
        total_count = task_counts["total"]
        completed_count = task_counts["completed"]
        progress_percent = (
            round(completed_count * 100 / total_count) if total_count else 0
        )
        progress_project = {
            "id": progress_project_row["id"],
            "name": progress_project_row["name"],
            "completed_count": completed_count,
            "total_count": total_count,
            "progress_percent": progress_percent,
        }

    task_rows = db.execute(
        """
        SELECT tasks.id, tasks.title, tasks.due_date, tasks.due_time,
               tasks.status, tasks.owner_id, tasks.reviewer_id,
               project_memberships.member_id, projects.id AS project_id,
               projects.name AS project_name
        FROM project_memberships
        JOIN projects ON projects.id = project_memberships.project_id AND projects.deleted_at IS NULL
        JOIN tasks ON tasks.project_id = project_memberships.project_id
        WHERE project_memberships.user_id = ?
            AND tasks.status != '已取消'
            AND tasks.status != '已完成'
            AND (
                tasks.owner_id = project_memberships.member_id
                OR tasks.reviewer_id = project_memberships.member_id
            )
        """,
        (user_id,),
    ).fetchall()

    owned_tasks = []
    review_tasks = []
    for task in task_rows:
        task_view = {
            "id": task["id"],
            "title": task["title"],
            "project_id": task["project_id"],
            "project_name": task["project_name"],
            "due_label": (
                f"{format_dashboard_date(task['due_date'])}"
                f"{' ' + task['due_time'] if task['due_time'] else ' 整日'}"
            ),
            "countdown": relay_countdown(task["due_date"]+"T"+(task["due_time"] or "23:59:59")),
            "countdown_target": task["due_date"]+"T"+(task["due_time"] or "23:59:59")+"+08:00",
            "sort_key": (
                task["due_date"],
                task["due_time"] or "",
                task["id"],
            ),
        }
        if task["owner_id"] == task["member_id"]:
            owned_tasks.append(task_view)
        if task["status"] == "待確認" and task["reviewer_id"] == task["member_id"]:
            review_tasks.append(task_view)

    owned_tasks.sort(key=lambda task: task["sort_key"])
    review_tasks.sort(key=lambda task: task["sort_key"])

    today = local_today()
    schedule_end = today + timedelta(days=3)
    upcoming_items = []
    deadline_rows = db.execute(
        """
        SELECT tasks.id, tasks.title, tasks.due_date, tasks.due_time,
               projects.id AS project_id, projects.name AS project_name
        FROM project_memberships
        JOIN projects ON projects.id = project_memberships.project_id AND projects.deleted_at IS NULL
        JOIN tasks ON tasks.project_id = project_memberships.project_id
        WHERE project_memberships.user_id = ?
            AND tasks.status != '已取消'
            AND tasks.due_date >= ?
            AND tasks.due_date < ?
        """,
        (user_id, today.isoformat(), schedule_end.isoformat()),
    ).fetchall()
    for task in deadline_rows:
        due_time = task["due_time"] or "00:00"
        upcoming_items.append({
            "kind": "task",
            "id": task["id"],
            "title": task["title"],
            "project_id": task["project_id"],
            "project_name": task["project_name"],
            "when_label": (
                f"{format_dashboard_date(task['due_date'])} "
                f"{task['due_time'] or '整日'}"
            ),
            "month_value": task["due_date"][:7],
            "day_value": task["due_date"],
            "sort_key": (task["due_date"], due_time, 0, task["id"]),
        })

    meeting_rows = db.execute(
        """
        SELECT meetings.id, meetings.title, meeting_slots.starts_at,
               projects.id AS project_id, projects.name AS project_name
        FROM project_memberships
        JOIN projects ON projects.id = project_memberships.project_id AND projects.deleted_at IS NULL
        JOIN meetings ON meetings.project_id = project_memberships.project_id
        JOIN meeting_slots
            ON meeting_slots.id = meetings.finalized_slot_id
            AND meeting_slots.meeting_id = meetings.id
        WHERE project_memberships.user_id = ?
            AND meetings.status = '已定案' AND meetings.deleted_at IS NULL
            AND meeting_slots.starts_at >= ?
            AND meeting_slots.starts_at < ?
        """,
        (
            user_id,
            today.isoformat() + "T00:00:00",
            schedule_end.isoformat() + "T00:00:00",
        ),
    ).fetchall()
    for meeting in meeting_rows:
        starts_at = datetime.fromisoformat(meeting["starts_at"])
        upcoming_items.append({
            "kind": "meeting",
            "id": meeting["id"],
            "title": meeting["title"],
            "project_id": meeting["project_id"],
            "project_name": meeting["project_name"],
            "when_label": (
                f"{format_dashboard_date(starts_at.date().isoformat())} "
                f"{starts_at.strftime('%H:%M')}"
            ),
            "month_value": starts_at.strftime("%Y-%m"),
            "day_value": starts_at.date().isoformat(),
            "sort_key": (
                starts_at.date().isoformat(),
                starts_at.strftime("%H:%M"),
                1,
                meeting["id"],
            ),
        })

    upcoming_items.sort(key=lambda item: item["sort_key"])
    meeting_groups, private_items = load_dashboard_extras(db,user_id)

    return {
        "projects": projects,
        "progress_project": progress_project,
        "owned_tasks": owned_tasks,
        "review_tasks": review_tasks,
        "upcoming_items": upcoming_items,
        "meeting_groups": meeting_groups, "private_items": private_items,
    }


def remember_project(project_id):
    session["last_project_id"] = project_id


@app.get("/dashboard")
@login_required
def personal_dashboard():
    user_id = session["user_id"]
    with closing(connect_db()) as db:
        user = db.execute(
            "SELECT username, theme FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if user is None:
            session.clear()
            return redirect(url_for("login"))
        dashboard = load_personal_dashboard(db, user_id)

    return render_template_string(
        DASHBOARD_PAGE,
        username=user["username"],
        theme=theme_context(user["theme"]),
        theme_options=theme_options(),
        theme_colors=all_theme_contexts(),
        **dashboard,
    )


@app.get("/projects")
@login_required
def my_projects():
    user_id = session["user_id"]
    with closing(connect_db()) as db:
        projects = db.execute(
            """
            SELECT projects.id, projects.name, members.name AS member_name,
                   project_memberships.role
            FROM project_memberships
            JOIN projects ON projects.id = project_memberships.project_id AND projects.deleted_at IS NULL
            JOIN members ON members.id = project_memberships.member_id
            WHERE project_memberships.user_id = ?
            ORDER BY projects.id DESC
            """,
            (user_id,),
        ).fetchall()
        user = db.execute(
            "SELECT username, theme FROM users WHERE id = ?", (user_id,)
        ).fetchone()

    if user is None:
        session.clear()
        return redirect(url_for("login"))
    return render_template_string(
        PROJECTS_PAGE,
        username=user[0],
        theme=theme_context(user["theme"]),
        projects=projects,
    )


@app.route("/account", methods=["GET", "POST"])
@login_required
def account_settings():
    user_id = session["user_id"]
    error = None
    saved = False
    with closing(connect_db()) as db, db:
        user = db.execute(
            "SELECT username, theme FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if user is None:
            session.clear()
            return redirect(url_for("login"))
        selected_theme = normalize_theme(user["theme"])

        if request.method == "POST":
            requested_theme = request.form.get("theme")
            try:
                save_user_theme(db, user_id, requested_theme)
            except ValueError:
                error = "請選擇有效的主題色。"
            except LookupError:
                session.clear()
                return redirect(url_for("login"))
            else:
                selected_theme = requested_theme
                saved = True

    return render_template_string(
        ACCOUNT_PAGE,
        username=user["username"],
        theme=theme_context(selected_theme),
        theme_options=theme_options(),
        theme_colors=all_theme_contexts(),
        selected_theme=selected_theme,
        error=error,
        saved=saved,
    ), 400 if error else 200


@app.post("/account/theme")
@login_required
def update_theme():
    requested_theme = request.form.get("theme")
    if requested_theme not in THEMES:
        abort(400, description="請選擇有效的主題色。")

    with closing(connect_db()) as db, db:
        try:
            save_user_theme(db, session["user_id"], requested_theme)
        except ValueError:
            abort(400, description="請選擇有效的主題色。")
        except LookupError:
            session.clear()
            abort(401)

    return jsonify(theme=requested_theme)


def reserve_operation(db):
    # Older clients without a form token retain their existing behavior.
    token = request.form.get("operation_token", "")
    if not token:
        return True
    if not re.fullmatch(r"[0-9a-f]{32}", token):
        abort(400, description="操作識別碼無效，請重新整理頁面。")
    now = datetime.now(timezone.utc)
    user_id = session["user_id"]
    db.execute("DELETE FROM operation_receipts WHERE user_id = ? AND created_at < ?",
               (user_id, (now - timedelta(days=7)).isoformat()))
    result = db.execute("""INSERT INTO operation_receipts (user_id, route, token, created_at)
        VALUES (?, ?, ?, ?) ON CONFLICT (user_id, route, token) DO NOTHING""",
        (user_id, request.path, token, now.isoformat()))
    return result.rowcount == 1


@app.route("/projects/new", methods=["GET", "POST"])
@login_required
def create_project():
    error = None
    if request.method == "POST":
        project_name = request.form.get("project_name", "").strip()
        count = request.form.get("count", type=int)
        owner_member_index = request.form.get("owner_member_index", type=int)
        names = [name.strip() for name in request.form.getlist("member_name")]
        groups = request.form.getlist("group")
        skills = request.form.getlist("skills")
        valid_count = (
            count is not None
            and 1 <= count <= 20
            and len(names) == len(groups) == len(skills) == count
        )
        if (
            not 1 <= len(project_name) <= 80
            or not valid_count
            or not all(names)
            or owner_member_index is None
            or not 0 <= owner_member_index < count
        ):
            error = "請填寫專案名稱、每位組員姓名，並標記自己的組員資料。"
        else:
            with closing(connect_db()) as db, db:
                if not reserve_operation(db):
                    return redirect(url_for("personal_dashboard"))
                result = db.execute(
                    "INSERT INTO projects (name) VALUES (?) RETURNING id",
                    (project_name,),
                )
                project_id = result.fetchone()[0]
                result.close()
                for index, (name, group, skill) in enumerate(
                    zip(names, groups, skills)
                ):
                    member_result = db.execute(
                        """
                        INSERT INTO members (project_id, name, group_name, skills)
                        VALUES (?, ?, ?, ?)
                        RETURNING id
                        """,
                        (project_id, name, group.strip(), skill.strip()),
                    )
                    member_id = member_result.fetchone()[0]
                    member_result.close()
                    if index == owner_member_index:
                        db.execute(
                            """
                            INSERT INTO project_memberships
                                (project_id, user_id, member_id, role)
                            VALUES (?, ?, ?, 'owner')
                            """,
                            (project_id, session["user_id"], member_id),
                        )
            return redirect(url_for("project_page", project_id=project_id))

    return render_template_string(
        PAGE,
        project_name=None,
        current_username=get_current_username(),
        theme=theme_context(get_current_theme()),
        error=error,
    ), 400 if error else 200


def get_current_username():
    user_id = session.get("user_id")
    if user_id is None:
        return None
    with closing(connect_db()) as db:
        user = db.execute(
            "SELECT username FROM users WHERE id = ?", (user_id,)
        ).fetchone()
    return user[0] if user else None


def get_current_theme():
    user_id = session.get("user_id")
    if user_id is None:
        return DEFAULT_THEME
    with closing(connect_db()) as db:
        return get_user_theme(db, user_id)


@app.post("/projects/<int:project_id>/invitations")
@login_required
def create_project_invitation(project_id):
    member_id = request.form.get("member_id", type=int)
    if member_id is None:
        abort(400, description="請選擇要邀請的組員名額。")

    now = datetime.now(timezone.utc).replace(microsecond=0)
    expires_at = (now + timedelta(days=7)).isoformat()
    token = secrets.token_urlsafe(32)
    with closing(connect_db()) as db, db:
        lock_member_changes(db, project_id)
        membership = require_project_membership(db, project_id)
        if membership[1] != "owner":
            abort(403)

        member = db.execute(
            """
            SELECT id FROM members
            WHERE id = ? AND project_id = ? AND removed_at IS NULL
                AND NOT EXISTS (
                    SELECT 1 FROM project_memberships
                    WHERE project_memberships.project_id = members.project_id
                        AND project_memberships.member_id = members.id
                )
            """,
            (member_id, project_id),
        ).fetchone()
        if member is None:
            abort(400, description="這個組員名額無效或已有人加入。")

        db.execute(
            """
            UPDATE project_invitations
            SET revoked_at = ?
            WHERE project_id = ? AND member_id = ?
                AND accepted_at IS NULL AND revoked_at IS NULL
            """,
            (now.isoformat(), project_id, member_id),
        )
        db.execute(
            """
            INSERT INTO project_invitations
                (token_hash, project_id, member_id, created_by,
                 created_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                hash_invitation_token(token),
                project_id,
                member_id,
                session["user_id"],
                now.isoformat(),
                expires_at,
            ),
        )

    public_origin = os.environ.get("PUBLIC_BASE_URL", "").rstrip("/")
    if public_origin:
        parsed = urlsplit(public_origin)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
            raise RuntimeError("PUBLIC_BASE_URL 必須為 HTTPS 網站根網址")
        invitation_url = public_origin + url_for("accept_invitation", token=token)
    else:
        invitation_url = url_for("accept_invitation", token=token, _external=True)
    flash(invitation_url, "invitation")
    return redirect(url_for("project_page", project_id=project_id))


@app.route("/invites/<token>", methods=["GET", "POST"])
def accept_invitation(token):
    token_hash = hash_invitation_token(token)
    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    with closing(connect_db()) as db:
        invitation = db.execute(
            """
            SELECT project_invitations.project_id, project_invitations.member_id,
                   projects.name AS project_name, members.name AS member_name
            FROM project_invitations
            JOIN projects ON projects.id = project_invitations.project_id AND projects.deleted_at IS NULL
            JOIN members ON members.id = project_invitations.member_id
                AND members.project_id = project_invitations.project_id
            WHERE project_invitations.token_hash = ?
                AND project_invitations.accepted_at IS NULL
                AND project_invitations.revoked_at IS NULL
                AND project_invitations.expires_at > ?
            """,
            (token_hash, now),
        ).fetchone()
    if invitation is None:
        abort(404)

    if session.get("user_id") is None:
        session["_next"] = request.path
        if request.method == "POST":
            return redirect(url_for("login"))

    if request.method == "POST":
        with closing(connect_db()) as db, db:
            current_invitation = db.execute(
                """
                SELECT project_id, member_id
                FROM project_invitations
                WHERE token_hash = ? AND accepted_at IS NULL
                    AND revoked_at IS NULL AND expires_at > ?
                """,
                (token_hash, now),
            ).fetchone()
            if current_invitation is None:
                abort(404)

            project_id, member_id = current_invitation
            lock_member_changes(db, project_id)
            if not db.execute("SELECT id FROM projects WHERE id=? AND deleted_at IS NULL", (project_id,)).fetchone():
                abort(404)
            if not db.execute("SELECT id FROM members WHERE id=? AND project_id=? AND removed_at IS NULL", (member_id,project_id)).fetchone():
                abort(404)
            if get_project_membership(db, project_id, session["user_id"]):
                abort(409, description="你的帳號已加入這個專案。")
            assigned_member = db.execute(
                """
                SELECT 1 FROM project_memberships
                WHERE project_id = ? AND member_id = ?
                """,
                (project_id, member_id),
            ).fetchone()
            if assigned_member:
                abort(409, description="這個組員名額已有人加入。")

            result = db.execute(
                """
                UPDATE project_invitations
                SET accepted_by = ?, accepted_at = ?
                WHERE token_hash = ? AND accepted_at IS NULL
                    AND revoked_at IS NULL AND expires_at > ?
                """,
                (session["user_id"], now, token_hash, now),
            )
            if result.rowcount != 1:
                abort(409, description="邀請已被使用，請向專案 owner 取得新連結。")
            db.execute(
                """
                INSERT INTO project_memberships
                    (project_id, user_id, member_id, role)
                VALUES (?, ?, ?, 'member')
                """,
                (project_id, session["user_id"], member_id),
            )
        session.pop("_next", None)
        flash(f"成功加入專案！你已以組員身分加入「{invitation['project_name']}」。", "success")
        return redirect(url_for("project_page", project_id=project_id))

    return render_template_string(
        INVITATION_PAGE,
        project_name=invitation["project_name"],
        member_name=invitation["member_name"],
        username=get_current_username(),
        token=token,
    )


@app.post("/invites/<token>/switch")
@login_required
def switch_invitation_account(token):
    session.clear()
    session["_next"] = url_for("accept_invitation", token=token)
    return redirect(url_for("login"))


@app.get("/projects/<int:project_id>")
@login_required
def project_page(project_id):
    with closing(connect_db()) as db, db:
        context = load_project_context(db, project_id)

    remember_project(project_id)
    total = context["total_task_count"]
    completed = context["completed_task_count"]
    progress_percent = round(completed * 100 / total) if total else 0
    return render_project_page(
        context,
        "overview",
        "概覽",
        OVERVIEW_PAGE,
        progress_percent=progress_percent,
    )


def lock_member_changes(db, project_id):
    db.execute("UPDATE projects SET name = name WHERE id = ?", (project_id,))


def require_owner(db, project_id):
    membership = require_project_membership(db, project_id)
    if membership["role"] != "owner":
        abort(403)
    return membership


@app.post("/projects/<int:project_id>/members")
@app.post("/projects/<int:project_id>/members/<int:member_id>/edit")
@login_required
def manage_member(project_id, member_id=None):
    name = request.form.get("name", "").strip()
    group = request.form.get("group", "").strip()
    skills = request.form.get("skills", "").strip()
    if not 1 <= len(name) <= 80 or len(group) > 80 or len(skills) > 500:
        abort(400, description="請檢查姓名、組別及技能長度。")
    with closing(connect_db()) as db, db:
        lock_member_changes(db, project_id)
        require_owner(db, project_id)
        if not reserve_operation(db):
            return redirect(url_for("project_page", project_id=project_id))
        if member_id is None:
            db.execute("INSERT INTO members (project_id,name,group_name,skills) VALUES (?,?,?,?)", (project_id,name,group,skills))
        else:
            result = db.execute("UPDATE members SET name=?,group_name=?,skills=? WHERE id=? AND project_id=? AND removed_at IS NULL", (name,group,skills,member_id,project_id))
            if result.rowcount != 1:
                abort(404)
    flash("組員資料已儲存。", "success")
    return redirect(url_for("project_page", project_id=project_id))


@app.post("/projects/<int:project_id>/members/assign-task")
@login_required
def assign_member_task(project_id):
    task_id = request.form.get("task_id", type=int)
    member_id = request.form.get("member_id", type=int)
    with closing(connect_db()) as db, db:
        lock_member_changes(db, project_id)
        require_owner(db, project_id)
        if not db.execute("SELECT member_id FROM project_memberships WHERE project_id=? AND member_id=?", (project_id,member_id)).fetchone():
            abort(400, description="請選擇已加入的組員。")
        result = db.execute("UPDATE tasks SET owner_id=?,status='進行中' WHERE id=? AND project_id=? AND owner_id IS NULL AND status='待認領'", (member_id,task_id,project_id))
        if result.rowcount != 1:
            abort(409, description="任務已被認領或不存在。")
    flash("任務已指派。", "success")
    return redirect(url_for("project_page", project_id=project_id))


@app.post("/projects/<int:project_id>/members/<int:member_id>/remove")
@login_required
def remove_member(project_id, member_id):
    now = datetime.now(timezone.utc).isoformat()
    with closing(connect_db()) as db, db:
        lock_member_changes(db, project_id)
        owner = require_owner(db, project_id)
        if owner["member_id"] == member_id:
            abort(403, description="不可移除專案建立者。")
        member = db.execute("SELECT id, removal_history FROM members WHERE id=? AND project_id=? AND removed_at IS NULL", (member_id,project_id)).fetchone()
        if member is None:
            abort(404)
        linked = db.execute("SELECT user_id, role FROM project_memberships WHERE project_id=? AND member_id=?", (project_id,member_id)).fetchone()
        if linked and linked["role"] == "owner":
            abort(403)
        # Preserve original assignment and submission information before releasing work.
        tasks = db.execute("SELECT id, owner_id, reviewer_id, status, submission_url, return_reason FROM tasks WHERE project_id=? AND (owner_id=? OR reviewer_id=?) AND status NOT IN ('已完成','已取消')", (project_id,member_id,member_id)).fetchall()
        history = json.loads(member["removal_history"] or "[]")
        history.append({"removed_at":now,"tasks":[dict(row) for row in tasks]})
        db.execute("UPDATE members SET removed_at=?,removed_user_id=?,removal_history=? WHERE id=? AND project_id=?", (now,linked["user_id"] if linked else None,json.dumps(history,ensure_ascii=False),member_id,project_id))
        db.execute("UPDATE project_invitations SET revoked_at=? WHERE project_id=? AND member_id=? AND revoked_at IS NULL AND accepted_at IS NULL", (now,project_id,member_id))
        db.execute("DELETE FROM project_memberships WHERE project_id=? AND member_id=?", (project_id,member_id))
        db.execute("UPDATE tasks SET owner_id=NULL,reviewer_id=NULL,status='待認領',submission_url=NULL,return_reason=NULL WHERE project_id=? AND owner_id=? AND status NOT IN ('已完成','已取消')", (project_id,member_id))
        db.execute("UPDATE tasks SET reviewer_id=NULL,status='進行中',return_reason='原確認人已離開，請重新交件。' WHERE project_id=? AND reviewer_id=? AND status='待確認'", (project_id,member_id))
    session["relay_undo"] = url_for("restore_member", project_id=project_id, member_id=member_id)
    flash("組員已移除，可於72小時內復原。未完成任務已釋出或退回。", "success")
    return redirect(url_for("project_page", project_id=project_id))


@app.post("/projects/<int:project_id>/members/<int:member_id>/restore")
@login_required
def restore_member(project_id, member_id):
    cutoff = (datetime.now(timezone.utc)-timedelta(hours=72)).isoformat()
    with closing(connect_db()) as db, db:
        lock_member_changes(db, project_id)
        require_owner(db, project_id)
        member = db.execute("SELECT removed_user_id, removal_history FROM members WHERE id=? AND project_id=? AND removed_at > ?", (member_id,project_id,cutoff)).fetchone()
        if member is None:
            abort(404, description="組員不存在或已超過復原期限。")
        user_id = member["removed_user_id"]
        if user_id is not None:
            if get_project_membership(db, project_id, user_id):
                abort(409, description="原帳號已使用其他名額加入，請先處理該名額。")
            db.execute("INSERT INTO project_memberships (project_id,user_id,member_id,role) VALUES (?,?,?,'member')", (project_id,user_id,member_id))
        db.execute("UPDATE members SET removed_at=NULL,removed_user_id=NULL WHERE id=? AND project_id=?", (member_id,project_id))
        history = json.loads(member["removal_history"] or "[]")
        for task in (history[-1]["tasks"] if history else []):
            if task["owner_id"] == member_id:
                db.execute("UPDATE tasks SET owner_id=?,status='進行中' WHERE id=? AND project_id=? AND owner_id IS NULL AND reviewer_id IS NULL AND status='待認領'", (member_id,task["id"],project_id))
    flash("組員已復原。尚未分配的原任務已恢復，現有分工不受影響。", "success")
    return redirect(url_for("project_page", project_id=project_id))


@app.route("/projects/<int:project_id>/tasks", methods=["GET", "POST"])
@login_required
def project_tasks_page(project_id):
    task_error = None
    target_task_id = request.args.get("task_id", "").strip()
    if target_task_id:
        try:
            target_task_id = int(target_task_id)
        except ValueError:
            abort(404, description="指定任務不存在或已無法存取。")
    with closing(connect_db()) as db, db:
        context = load_project_context(db, project_id)
        if request.method == "POST":
            title = request.form.get("task_title", "").strip()
            due_date = request.form.get("due_date", "").strip()
            due_time = parse_optional_calendar_time(
                request.form.get("due_time", "")
            )

            try:
                due_date = date.fromisoformat(due_date).isoformat()
            except ValueError:
                task_error = "請選擇有效的交件日期。"
            if not 1 <= len(title) <= 100:
                task_error = "請輸入 1 到 100 字的任務名稱。"
            if task_error is None and request.form.get("check_deadline") == "1" and request.form.get("confirm_past") != "1":
                local_now = datetime.now(timezone(timedelta(hours=8))).replace(tzinfo=None)
                deadline = datetime.fromisoformat(f"{due_date}T{due_time or '23:59:59'}")
                if deadline < local_now:
                    task_error = "截止時間已過，請重新填寫並勾選確認發布。"
            if task_error is None:
                if not reserve_operation(db):
                    return redirect(url_for("project_tasks_page", project_id=project_id))
                db.execute(
                    """
                    INSERT INTO tasks (project_id, title, due_date, due_time)
                    VALUES (?, ?, ?, ?)
                    """,
                    (project_id, title, due_date, due_time),
                )
                return redirect(
                    url_for("project_tasks_page", project_id=project_id)
                )

        selected_member_id = resolve_task_member_filter(
            db, project_id, request.args.get("member_id", "")
        )
        task_counts, tasks = load_project_tasks(
            db, project_id, selected_member_id
        )
        if target_task_id and not any(
            task["id"] == target_task_id for task in tasks
        ):
            abort(404, description="指定任務不存在、已被移除或已無法存取。")

    remember_project(project_id)
    return render_project_page(
        context,
        "tasks",
        "任務清單",
        TASKS_PAGE,
        task_error=task_error,
        selected_member_id=selected_member_id,
        completed_task_count=task_counts["completed"],
        total_task_count=task_counts["total"],
        task_list_html=render_task_list(
            tasks,
            context["active_members"],
            context["current_member_id"],
            project_id,
            context["is_project_owner"],
        ),
    )


@app.get("/projects/<int:project_id>/tasks/updates")
@login_required
def project_tasks_updates(project_id):
    with closing(connect_db()) as db:
        context = load_project_context(db, project_id)
        selected_member_id = resolve_task_member_filter(
            db, project_id, request.args.get("member_id", "")
        )
        task_counts, tasks = load_project_tasks(
            db, project_id, selected_member_id
        )

    return jsonify(
        task_list_html=render_task_list(
            tasks,
            context["active_members"],
            context["current_member_id"],
            project_id,
            context["is_project_owner"],
        ),
        completed_count=task_counts["completed"],
        total_count=task_counts["total"],
    )


def local_today():
    return datetime.now(timezone(timedelta(hours=8))).date()


# Fixed-date observances only; not a statutory day-off calendar.
FIXED_OBSERVANCES = {
    '01-01': '元旦', '02-28': '和平紀念日', '04-04': '兒童節',
    '05-01': '勞動節', '10-10': '國慶日', '12-25': '行憲紀念日',
}


def parse_calendar_month(month_value):
    if month_value:
        try:
            month_start = date.fromisoformat(month_value + "-01")
        except ValueError:
            abort(400, description="月份格式應為 YYYY-MM。")
        if month_start.strftime("%Y-%m") != month_value:
            abort(400, description="月份格式應為 YYYY-MM。")
    else:
        today = local_today()
        month_start = today.replace(day=1)
        month_value = month_start.strftime("%Y-%m")

    month_end = (month_start.replace(day=28) + timedelta(days=4)).replace(day=1)
    return month_value, month_start, month_end


def resolve_calendar_member(db, project_id, member_value):
    member_value = member_value.strip()
    if not member_value:
        return None
    try:
        member_id = int(member_value)
    except ValueError:
        abort(400, description="請選擇有效的組員。")

    member = db.execute(
        "SELECT id FROM members WHERE id = ? AND project_id = ? AND removed_at IS NULL",
        (member_id, project_id),
    ).fetchone()
    if member is None:
        abort(400, description="請選擇目前專案的組員。")
    return member_id


def parse_calendar_item_date(value):
    try:
        return date.fromisoformat(value).isoformat()
    except ValueError:
        abort(400, description="請選擇有效日期。")


def parse_optional_calendar_time(value):
    value = value.strip()
    if not value:
        return None
    try:
        parsed = datetime.strptime(value, "%H:%M")
    except ValueError:
        abort(400, description="請輸入有效時間。")
    return parsed.strftime("%H:%M")


def validate_calendar_owner(db, project_id, owner_value):
    owner_value = owner_value.strip()
    if not owner_value:
        return None
    try:
        owner_id = int(owner_value)
    except ValueError:
        abort(400, description="請選擇有效的負責人。")
    owner = db.execute(
        """
        SELECT member_id FROM project_memberships
        WHERE project_id = ? AND member_id = ?
        """,
        (project_id, owner_id),
    ).fetchone()
    if owner is None:
        abort(400, description="負責人必須已加入目前專案。")
    return owner_id


def calendar_can_manage_event(db, project_id, membership, event):
    if membership[1] == "owner":
        return True
    return event["created_by"] == membership[0]


def calendar_can_manage_task(db, project_id, membership, task):
    if membership[1] == "owner":
        return True
    if task["owner_id"] is None:
        return True
    return task["owner_id"] == membership[0]


def load_calendar_events(db, project_id, month_start, month_end, member_id):
    task_query = """
        SELECT tasks.id, tasks.title, tasks.due_date, tasks.due_time,
               tasks.status,
               tasks.owner_id, members.name AS owner_name
        FROM tasks
        LEFT JOIN members ON members.id = tasks.owner_id
        WHERE tasks.project_id = ?
            AND tasks.status != '已取消'
            AND tasks.due_date >= ?
            AND tasks.due_date < ?
    """
    task_params = [project_id, month_start.isoformat(), month_end.isoformat()]
    if member_id is not None:
        task_query += " AND tasks.owner_id = ?"
        task_params.append(member_id)
    task_query += " ORDER BY tasks.due_date, tasks.id"
    task_rows = db.execute(task_query, task_params).fetchall()

    meeting_query = """
        SELECT meetings.id, meetings.title,
               meeting_slots.starts_at, meeting_slots.ends_at
        FROM meetings
        JOIN meeting_slots
            ON meeting_slots.id = meetings.finalized_slot_id
            AND meeting_slots.meeting_id = meetings.id
        WHERE meetings.project_id = ? AND meetings.deleted_at IS NULL
            AND meetings.status = '已定案' AND meetings.deleted_at IS NULL
            AND meeting_slots.starts_at >= ?
            AND meeting_slots.starts_at < ?
    """
    meeting_params = [
        project_id,
        month_start.isoformat() + "T00:00:00",
        month_end.isoformat() + "T00:00:00",
    ]
    if member_id is not None:
        meeting_query += """
            AND EXISTS (
                SELECT 1
                FROM meeting_participants
                WHERE meeting_participants.meeting_id = meetings.id
                    AND meeting_participants.member_id = ?
            )
        """
        meeting_params.append(member_id)
    meeting_query += " ORDER BY meeting_slots.starts_at, meetings.id"
    meeting_rows = db.execute(meeting_query, meeting_params).fetchall()

    events = []
    for task in task_rows:
        events.append({
            "kind": "task",
            "id": task["id"],
            "date": date.fromisoformat(task["due_date"]),
            "label": "任務截止",
            "title": task["title"],
            "time_text": task["due_time"] or "全天",
            "status": task["status"],
            "owner_id": task["owner_id"],
            "owner_name": task["owner_name"],
            "sort_time": task["due_time"] or "",
        })

    event_query = """
        SELECT calendar_events.id, calendar_events.title,
               calendar_events.event_date, calendar_events.is_all_day,
               calendar_events.starts_at, calendar_events.ends_at,
               calendar_events.created_by
        FROM calendar_events
        WHERE calendar_events.project_id = ? AND calendar_events.deleted_at IS NULL
            AND calendar_events.event_date >= ?
            AND calendar_events.event_date < ?
    """
    event_params = [
        project_id,
        month_start.isoformat(),
        month_end.isoformat(),
    ]
    event_query += " ORDER BY calendar_events.event_date, calendar_events.starts_at, calendar_events.id"
    event_rows = db.execute(event_query, event_params).fetchall()

    for event in event_rows:
        event_date = date.fromisoformat(event["event_date"])
        if event["is_all_day"]:
            time_text = "全天"
            sort_time = ""
        else:
            start = datetime.fromisoformat(event["starts_at"])
            end = datetime.fromisoformat(event["ends_at"])
            time_text = (
                f"{start:%H:%M}–{end:%H:%M}"
                if start.date() == end.date()
                else f"{start:%m-%d %H:%M}–{end:%m-%d %H:%M}"
            )
            sort_time = event["starts_at"]
        events.append({
            "kind": "schedule",
            "id": event["id"],
            "date": event_date,
            "label": "行程",
            "title": event["title"],
            "time_text": time_text,
            "status": "",
            "owner_name": "",
            "sort_time": sort_time,
            "created_by": event["created_by"],
            "starts_at": start if not event["is_all_day"] else None,
            "ends_at": end if not event["is_all_day"] else None,
        })

    for meeting in meeting_rows:
        start = datetime.fromisoformat(meeting["starts_at"])
        end = datetime.fromisoformat(meeting["ends_at"])
        if start.date() == end.date():
            time_text = f"{start:%H:%M}–{end:%H:%M}"
        else:
            time_text = f"{start:%m-%d %H:%M}–{end:%m-%d %H:%M}"
        events.append({
            "kind": "meeting",
            "id": meeting["id"],
            "date": start.date(),
            "starts_at": start,
            "ends_at": end,
            "label": "會議",
            "title": meeting["title"],
            "time_text": time_text,
            "status": "",
            "owner_name": "",
            "sort_time": start.isoformat(),
        })

    events.sort(
        key=lambda event: (
            event["date"],
            event["sort_time"] != "",
            event["sort_time"],
            event["title"],
            event["id"],
        )
    )
    return events


def load_cancelled_tasks(db, project_id, member_id):
    query = """
        SELECT tasks.id, tasks.title, tasks.due_date, tasks.due_time,
               tasks.status, tasks.owner_id, tasks.previous_status,
               members.name AS owner_name
        FROM tasks
        LEFT JOIN members ON members.id = tasks.owner_id
        WHERE tasks.project_id = ?
            AND tasks.status = '已取消' AND tasks.cancelled_at > ?
    """
    params = [project_id, (datetime.now(timezone.utc)-timedelta(hours=72)).replace(microsecond=0).isoformat()]
    if member_id is not None:
        query += " AND (tasks.owner_id = ? OR tasks.owner_id IS NULL)"
        params.append(member_id)
    query += " ORDER BY tasks.due_date, tasks.due_time, tasks.id"
    return db.execute(query, params).fetchall()


@app.get("/projects/<int:project_id>/calendar")
@login_required
def project_calendar(project_id):
    month_value, month_start, month_end = parse_calendar_month(
        request.args.get("month", "").strip()
    )
    selected_day = None
    target_item_kind = request.args.get("item_kind", "").strip()
    target_item_id = request.args.get("item_id", "").strip()
    if target_item_kind and target_item_kind not in ("task", "meeting"):
        abort(404, description="指定行事曆項目不存在或已無法存取。")
    if target_item_id:
        try:
            target_item_id = int(target_item_id)
        except ValueError:
            abort(404, description="指定行事曆項目不存在或已無法存取。")
    if bool(target_item_kind) != bool(target_item_id):
        abort(404, description="指定行事曆項目不存在或已無法存取。")
    day_value = request.args.get("day", "").strip()
    if day_value:
        try:
            selected_day = date.fromisoformat(day_value)
        except ValueError:
            abort(400, description="日期格式應為 YYYY-MM-DD。")
        if (selected_day.year, selected_day.month) != (
            month_start.year,
            month_start.month,
        ):
            abort(400, description="所選日期不在目前月份。")

    with closing(connect_db()) as db, db:
        project = db.execute(
            "SELECT name FROM projects WHERE id = ?",
            (project_id,),
        ).fetchone()
        if project is None:
            abort(404)
        require_project_membership(db, project_id)
        membership = get_project_membership(
            db, project_id, session["user_id"]
        )
        remember_project(project_id)

        members = db.execute(
            """
            SELECT id, name
            FROM members
            WHERE project_id = ? AND removed_at IS NULL
            ORDER BY id
            """,
            (project_id,),
        ).fetchall()
        selected_member_id = resolve_calendar_member(
            db, project_id, request.args.get("member_id", "")
        )
        events = load_calendar_events(
            db, project_id, month_start, month_end, selected_member_id
        )
        cancelled_tasks = load_cancelled_tasks(
            db, project_id, selected_member_id
        )

        editing_item = None
        edit_kind = request.args.get("edit_kind", "")
        edit_id = request.args.get("edit_id", type=int)
        if edit_kind in ("schedule", "task") and edit_id is not None:
            if edit_kind == "schedule":
                editing_item = db.execute(
                    """
                    SELECT id, title, event_date, is_all_day,
                           starts_at, ends_at, created_by
                    FROM calendar_events
                    WHERE id = ? AND project_id = ? AND deleted_at IS NULL
                    """,
                    (edit_id, project_id),
                ).fetchone()
                if editing_item is None:
                    abort(404)
                if not calendar_can_manage_event(
                    db, project_id, membership, editing_item
                ):
                    abort(403)
            else:
                editing_item = db.execute(
                    """
                    SELECT id, title, due_date, due_time, status,
                           owner_id, submission_url, reviewer_id,
                           previous_status
                    FROM tasks
                    WHERE id = ? AND project_id = ? AND status != '已取消'
                    """,
                    (edit_id, project_id),
                ).fetchone()
                if editing_item is None:
                    abort(404)
                if not calendar_can_manage_task(
                    db, project_id, membership, editing_item
                ):
                    abort(403)

        new_date = request.args.get("new_date", "").strip()
        if new_date:
            new_date = parse_calendar_item_date(new_date)
            if date.fromisoformat(new_date).strftime("%Y-%m") != month_value:
                abort(400, description="新增日期必須在目前月份。")
        elif request.args.get("open_new") == "1":
            new_date = (
                local_today().isoformat()
                if local_today().strftime("%Y-%m") == month_value
                else month_start.isoformat()
            )

        active_members = db.execute(
            """
            SELECT members.id, members.name
            FROM project_memberships
            JOIN members
                ON members.id = project_memberships.member_id
                AND members.project_id = project_memberships.project_id
            WHERE project_memberships.project_id = ?
            ORDER BY members.id
            """,
            (project_id,),
        ).fetchall()

    events_by_day = {}
    for event in events:
        events_by_day.setdefault(event["date"].isoformat(), []).append(event)

    calendar_weeks = [
        [
            date(month_start.year, month_start.month, day) if day else None
            for day in week
        ]
        for week in calendar.monthcalendar(month_start.year, month_start.month)
    ]
    previous_month = (month_start - timedelta(days=1)).strftime("%Y-%m")
    next_month = month_end.strftime("%Y-%m")

    if selected_day is None:
        selected_day = local_today() if local_today().strftime("%Y-%m") == month_value else month_start
    if target_item_id:
        target_event = next(
            (
                event
                for event in events
                if event["kind"] == target_item_kind
                and event["id"] == target_item_id
            ),
            None,
        )
        if (
            target_event is None
            or selected_day is None
            or target_event["date"] != selected_day
        ):
            abort(404, description="指定行事曆項目不存在、已被移除或已無法存取。")

    return render_template_string(
        CALENDAR_PAGE,
        project_id=project_id,
        project_name=project["name"],
        current_username=get_current_username(),
        theme=theme_context(get_current_theme()),
        members=members,
        month_value=month_value,
        month_label=f"{month_start.year} 年 {month_start.month} 月",
        previous_month=previous_month,
        next_month=next_month,
        selected_member_id=selected_member_id,
        member_filter=selected_member_id if selected_member_id is not None else "",
        selected_day=selected_day,
        calendar_weeks=calendar_weeks,
        observances=FIXED_OBSERVANCES,
        events_by_day=events_by_day,
        active_members=active_members,
        current_member_id=membership[0],
        is_project_owner=membership[1] == "owner",
        cancelled_tasks=cancelled_tasks,
        editing_item=editing_item,
        edit_kind=edit_kind,
        dialog_open=bool(editing_item or new_date),
        new_date=new_date or month_start.isoformat(),
        initial_kind=request.args.get("kind", "schedule"),
    )


def redirect_to_calendar(project_id, month, member_id, day=None):
    return redirect(
        url_for(
            "project_calendar",
            project_id=project_id,
            month=month,
            member_id=member_id or None,
            day=day,
        )
    )


@app.post("/projects/<int:project_id>/calendar/items")
@login_required
def save_calendar_item(project_id):
    kind = request.form.get("kind", "")
    edit_kind = request.form.get("edit_kind", "")
    edit_id = request.form.get("edit_id", type=int)
    title = request.form.get("title", "").strip()
    event_date = parse_calendar_item_date(
        request.form.get("event_date", "").strip()
    )
    month = event_date[:7]
    member_id = request.form.get("member_id", "").strip()

    if kind not in ("schedule", "task"):
        abort(400, description="請選擇行程或待辦事項。")
    if not 1 <= len(title) <= 100:
        abort(400, description="名稱請輸入 1 到 100 字。")

    with closing(connect_db()) as db, db:
        lock_member_changes(db, project_id)
        membership = require_project_membership(db, project_id)
        if not reserve_operation(db):
            return redirect_to_calendar(project_id, month, member_id, event_date)
        now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()

        if kind == "schedule":
            is_all_day = request.form.get("is_all_day") == "1"
            starts_at = None
            ends_at = None
            if not is_all_day:
                start_time = parse_optional_calendar_time(
                    request.form.get("starts_at", "")
                )
                end_time = parse_optional_calendar_time(
                    request.form.get("ends_at", "")
                )
                if start_time is None or end_time is None:
                    abort(400, description="非全天行程必須填寫開始與結束時間。")
                starts_at = f"{event_date}T{start_time}:00"
                ends_at = f"{event_date}T{end_time}:00"
                if datetime.fromisoformat(ends_at) <= datetime.fromisoformat(starts_at):
                    abort(400, description="結束時間必須晚於開始時間。")

            if edit_kind == "schedule" and edit_id is not None:
                existing = db.execute(
                    """
                    SELECT id, created_by
                    FROM calendar_events
                    WHERE id = ? AND project_id = ? AND deleted_at IS NULL
                    """,
                    (edit_id, project_id),
                ).fetchone()
                if existing is None:
                    abort(404)
                if not calendar_can_manage_event(
                    db, project_id, membership, existing
                ):
                    abort(403)
                db.execute(
                    """
                    UPDATE calendar_events
                    SET title = ?, event_date = ?, is_all_day = ?,
                        starts_at = ?, ends_at = ?, updated_at = ?
                    WHERE id = ? AND project_id = ?
                    """,
                    (
                        title,
                        event_date,
                        1 if is_all_day else 0,
                        starts_at,
                        ends_at,
                        now,
                        edit_id,
                        project_id,
                    ),
                )
            else:
                db.execute(
                    """
                    INSERT INTO calendar_events
                        (project_id, title, event_date, is_all_day,
                         starts_at, ends_at, created_by, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        project_id,
                        title,
                        event_date,
                        1 if is_all_day else 0,
                        starts_at,
                        ends_at,
                        membership[0],
                        now,
                        now,
                    ),
                )
        else:
            due_time = parse_optional_calendar_time(
                request.form.get("due_time", "")
            )
            owner_id = validate_calendar_owner(
                db, project_id, request.form.get("owner_id", "")
            )

            if edit_kind == "task" and edit_id is not None:
                existing = db.execute(
                    """
                    SELECT id, status, owner_id, submission_url, reviewer_id
                    FROM tasks
                    WHERE id = ? AND project_id = ? AND status != '已取消'
                    """,
                    (edit_id, project_id),
                ).fetchone()
                if existing is None:
                    abort(404)
                if not calendar_can_manage_task(
                    db, project_id, membership, existing
                ):
                    abort(403)
                if owner_id != existing["owner_id"]:
                    if (
                        existing["submission_url"] is not None
                        or existing["reviewer_id"] is not None
                        or existing["status"] not in ("待認領", "進行中")
                    ):
                        abort(
                            400,
                            description="已有交件紀錄的待辦不能更改負責人。",
                        )
                    status = "進行中" if owner_id is not None else "待認領"
                else:
                    status = existing["status"]
                db.execute(
                    """
                    UPDATE tasks
                    SET title = ?, due_date = ?, due_time = ?,
                        owner_id = ?, status = ?
                    WHERE id = ? AND project_id = ?
                    """,
                    (
                        title,
                        event_date,
                        due_time,
                        owner_id,
                        status,
                        edit_id,
                        project_id,
                    ),
                )
            else:
                db.execute(
                    """
                    INSERT INTO tasks
                        (project_id, title, due_date, due_time, owner_id,
                         status)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        project_id,
                        title,
                        event_date,
                        due_time,
                        owner_id,
                        "進行中" if owner_id is not None else "待認領",
                    ),
                )

    return redirect_to_calendar(project_id, month, member_id, event_date)


@app.post("/projects/<int:project_id>/calendar/items/<kind>/<int:item_id>")
@login_required
def delete_calendar_item(project_id, kind, item_id):
    month = request.form.get("month", "").strip()
    member_id = request.form.get("member_id", "").strip()
    day = request.form.get("day", "").strip() or None
    if kind != "schedule":
        abort(404)

    with closing(connect_db()) as db, db:
        lock_member_changes(db, project_id)
        membership = require_project_membership(db, project_id)
        item = db.execute(
            """
            SELECT id, created_by
            FROM calendar_events
            WHERE id = ? AND project_id = ? AND deleted_at IS NULL
            """,
            (item_id, project_id),
        ).fetchone()
        if item is None:
            abort(404)
        if not calendar_can_manage_event(db, project_id, membership, item):
            abort(403)
        db.execute(
            "UPDATE calendar_events SET deleted_at=? WHERE id = ? AND project_id = ? AND deleted_at IS NULL",
            (datetime.now(timezone.utc).isoformat(), item_id, project_id),
        )

    session["relay_undo"] = url_for("restore_team_event",project_id=project_id,item_id=item_id)
    return redirect_to_calendar(project_id, month, member_id, day)


@app.post("/projects/<int:project_id>/calendar/tasks/<int:task_id>/cancel")
@login_required
def cancel_calendar_task(project_id, task_id):
    month = request.form.get("month", "").strip()
    member_id = request.form.get("member_id", "").strip()
    day = request.form.get("day", "").strip() or None
    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()

    with closing(connect_db()) as db, db:
        lock_member_changes(db, project_id)
        membership = require_project_membership(db, project_id)
        task = db.execute(
            """
            SELECT id, status, owner_id, previous_status
            FROM tasks
            WHERE id = ? AND project_id = ? AND status != '已取消'
            """,
            (task_id, project_id),
        ).fetchone()
        if task is None:
            abort(404)
        if not calendar_can_manage_task(db, project_id, membership, task):
            abort(403)
        db.execute(
            """
            UPDATE tasks
            SET status = '已取消', previous_status = ?,
                cancelled_at = ?, cancelled_by = ?
            WHERE id = ? AND project_id = ?
            """,
            (
                task["status"],
                now,
                membership[0],
                task_id,
                project_id,
            ),
        )

    session["relay_undo"] = url_for("restore_calendar_task",project_id=project_id,task_id=task_id)
    if request.form.get("return_to") == "tasks":
        return redirect(url_for("project_tasks_page", project_id=project_id))
    return redirect_to_calendar(project_id, month, member_id, day)


@app.post("/projects/<int:project_id>/calendar/tasks/<int:task_id>/restore")
@login_required
def restore_calendar_task(project_id, task_id):
    month = request.form.get("month", "").strip()
    member_id = request.form.get("member_id", "").strip()
    day = request.form.get("day", "").strip() or None

    with closing(connect_db()) as db, db:
        lock_member_changes(db, project_id)
        membership = require_project_membership(db, project_id)
        task = db.execute(
            """
            SELECT id, status, owner_id, previous_status
            FROM tasks
            WHERE id = ? AND project_id = ? AND status = '已取消' AND cancelled_at > ?
            """,
            (task_id, project_id, (datetime.now(timezone.utc)-timedelta(hours=72)).replace(microsecond=0).isoformat()),
        ).fetchone()
        if task is None:
            abort(404)
        if not calendar_can_manage_task(db, project_id, membership, task):
            abort(403)
        if task["previous_status"] is None:
            abort(409, description="這筆待辦沒有可復原的狀態。")
        db.execute(
            """
            UPDATE tasks
            SET status = CASE WHEN owner_id IN (SELECT id FROM members WHERE removed_at IS NOT NULL) THEN '待認領' ELSE ? END,
                reviewer_id = CASE WHEN owner_id IN (SELECT id FROM members WHERE removed_at IS NOT NULL) THEN NULL ELSE reviewer_id END,
                submission_url = CASE WHEN owner_id IN (SELECT id FROM members WHERE removed_at IS NOT NULL) THEN NULL ELSE submission_url END,
                owner_id = CASE WHEN owner_id IN (SELECT id FROM members WHERE removed_at IS NOT NULL) THEN NULL ELSE owner_id END,
                previous_status = NULL, cancelled_at = NULL, cancelled_by = NULL
            WHERE id = ? AND project_id = ?
            """,
            (task["previous_status"], task_id, project_id),
        )

    return redirect_to_calendar(project_id, month, member_id, day)


@app.post("/tasks/<int:task_id>/progress")
@login_required
def update_task_progress(task_id):
    percent = request.form.get("progress_percent", type=int)
    state = request.form.get("work_state", "")
    notes = [request.form.get(key, "").strip() for key in ("progress_done", "progress_next", "progress_note")]
    if percent is None or not 0 <= percent <= 100 or state not in ("正常進行", "等待中", "遇到阻礙") or any(len(note) > 1000 for note in notes):
        abort(400, description="進度或回報內容格式錯誤。")
    if state == "遇到阻礙" and not notes[2]:
        abort(400, description="請填寫阻礙說明。")
    with closing(connect_db()) as db, db:
        task = db.execute("SELECT project_id FROM tasks WHERE id=?", (task_id,)).fetchone()
        if task is None:
            abort(404)
        project_id = task[0]
        lock_member_changes(db, project_id)
        membership = require_project_membership(db, project_id)
        now = datetime.now(timezone.utc).astimezone(timezone(timedelta(hours=8))).isoformat(timespec="seconds")
        result = db.execute("""UPDATE tasks SET progress_percent=?, work_state=?, progress_done=?, progress_next=?, progress_note=?, progress_updated_at=? WHERE id=? AND owner_id=? AND status='進行中'""", (percent, state, *notes, now, task_id, membership[0]))
        if result.rowcount != 1:
            abort(403, description="只有進行中任務的負責人可以更新進度。")
        db.execute("""INSERT INTO task_progress_history (task_id,member_id,progress_percent,work_state,progress_done,progress_next,progress_note,created_at) VALUES (?,?,?,?,?,?,?,?)""", (task_id,membership[0],percent,state,*notes,now))
    return redirect(url_for("project_tasks_page", project_id=project_id, task_id=task_id))


@app.post("/tasks/<int:task_id>/claim")
@login_required
def claim_task(task_id):
    with closing(connect_db()) as db, db:
        task = db.execute(
            "SELECT project_id FROM tasks WHERE id = ?", (task_id,)
        ).fetchone()
        if task is None:
            abort(404)

        project_id = task[0]
        lock_member_changes(db, project_id)
        membership = require_project_membership(db, project_id)

        result = db.execute(
            """
            UPDATE tasks
            SET owner_id = ?, status = '進行中'
            WHERE id = ? AND owner_id IS NULL AND status = '待認領'
            """,
            (membership[0], task_id),
        )
        if result.rowcount != 1:
            abort(409, description="任務已被認領或狀態已變更。")

    return redirect(url_for("project_tasks_page", project_id=project_id))


@app.post("/tasks/<int:task_id>/submit")
@login_required
def submit_task(task_id):
    reviewer_id = request.form.get("reviewer_id", type=int)
    submission_url = request.form.get("submission_url", "").strip()
    if reviewer_id is None:
        abort(400, description="請選擇確認人。")

    if len(submission_url) > 2048:
        abort(400, description="交件連結不可超過 2048 字。")
    try:
        url_parts = urlsplit(submission_url)
    except ValueError:
        abort(400, description="請輸入有效的 http 或 https 交件連結。")
    if (
        not submission_url
        or url_parts.scheme not in ("http", "https")
        or not url_parts.netloc
    ):
        abort(400, description="請輸入有效的 http 或 https 交件連結。")

    with closing(connect_db()) as db, db:
        task = db.execute(
            "SELECT project_id, owner_id, status FROM tasks WHERE id = ?",
            (task_id,),
        ).fetchone()
        if task is None:
            abort(404)

        project_id, owner_id, status = task
        lock_member_changes(db, project_id)
        membership = require_project_membership(db, project_id)
        if status != "進行中":
            abort(400, description="只有進行中的任務可以交件。")
        if owner_id is None or membership[0] != owner_id:
            abort(403, description="只有任務負責人可以交件。")
        if reviewer_id == membership[0]:
            abort(400, description="確認人必須與負責人不同。")

        reviewer = db.execute(
            """
            SELECT member_id FROM project_memberships
            WHERE member_id = ? AND project_id = ?
            """,
            (reviewer_id, project_id),
        ).fetchone()
        if reviewer is None:
            abort(400, description="請選擇這個專案的確認人。")

        result = db.execute(
            """
            UPDATE tasks
            SET submission_url = ?, reviewer_id = ?, return_reason = NULL,
                status = '待確認'
            WHERE id = ? AND owner_id = ? AND status = '進行中'
            """,
            (submission_url, reviewer_id, task_id, owner_id),
        )
        if result.rowcount != 1:
            abort(409, description="任務狀態已變更，請重新載入頁面。")

    return redirect(url_for("project_tasks_page", project_id=project_id))


@app.post("/tasks/<int:task_id>/review")
@login_required
def review_task(task_id):
    decision = request.form.get("decision", "")
    return_reason = request.form.get("return_reason", "").strip()
    if decision not in ("confirm", "return"):
        abort(400, description="請選擇確認完成或退回修改。")
    if decision == "return" and not return_reason:
        abort(400, description="退回修改時必須填寫原因。")
    if decision == "return" and len(return_reason) > 500:
        abort(400, description="退回原因不可超過 500 字。")

    with closing(connect_db()) as db, db:
        task = db.execute(
            "SELECT project_id, reviewer_id, status FROM tasks WHERE id = ?",
            (task_id,),
        ).fetchone()
        if task is None:
            abort(404)

        project_id, reviewer_id, status = task
        lock_member_changes(db, project_id)
        membership = require_project_membership(db, project_id)
        if status != "待確認":
            abort(400, description="只有待確認的任務可以審核。")
        if reviewer_id is None or membership[0] != reviewer_id:
            abort(403, description="只有指定的確認人可以審核。")

        if decision == "confirm":
            result = db.execute(
                """
                UPDATE tasks
                SET status = '已完成'
                WHERE id = ? AND reviewer_id = ? AND status = '待確認'
                """,
                (task_id, reviewer_id),
            )
        else:
            result = db.execute(
                """
                UPDATE tasks
                SET status = '進行中', return_reason = ?
                WHERE id = ? AND reviewer_id = ? AND status = '待確認'
                """,
                (return_reason, task_id, reviewer_id),
            )
        if result.rowcount != 1:
            abort(409, description="任務狀態已變更，請重新載入頁面。")

    return redirect(url_for("project_tasks_page", project_id=project_id))


@app.route("/projects/<int:project_id>/meetings", methods=["GET", "POST"])
@login_required
def project_meetings_page(project_id):
    if request.method == "GET":
        with closing(connect_db()) as db:
            context = load_project_context(db, project_id)
            open_meetings, finalized_meetings = load_meeting_views(
                db, project_id
            )
        return render_project_page(
            context,
            "meetings",
            "約時間",
            MEETINGS_PAGE,
            meeting_slot_numbers=range(1, 6),
            open_meetings=open_meetings,
            finalized_meetings=finalized_meetings,
        )

    title = request.form.get("meeting_title", "").strip()
    vote_deadline = request.form.get("vote_deadline", "").strip() or None
    if vote_deadline:
        try:
            deadline = datetime.fromisoformat(vote_deadline)
            if deadline.tzinfo is not None or deadline <= datetime.now(timezone(timedelta(hours=8))).replace(tzinfo=None):
                raise ValueError()
            vote_deadline = deadline.isoformat(timespec="seconds")
        except ValueError:
            abort(400, description="投票截止時間必須為未來的有效時間。")
    participant_values = request.form.getlist("participant_ids")
    start_values = request.form.getlist("slot_start")
    end_values = request.form.getlist("slot_end")

    if not 1 <= len(title) <= 100:
        abort(400, description="會議名稱請輸入 1 到 100 字。")
    try:
        participant_ids = [int(value) for value in participant_values]
    except ValueError:
        abort(400, description="參加者資料無效。")
    if not participant_ids or len(set(participant_ids)) != len(participant_ids):
        abort(400, description="請選擇至少一位且不重複的參加者。")
    if len(start_values) != len(end_values) or len(start_values) > 5:
        abort(400, description="請提供 2 到 5 個完整的候選時段。")

    slots = []
    for start_value, end_value in zip(start_values, end_values):
        start_value = start_value.strip()
        end_value = end_value.strip()
        if not start_value and not end_value:
            continue
        if not start_value or not end_value:
            abort(400, description="每個候選時段都要填開始和結束時間。")
        try:
            start = datetime.fromisoformat(start_value)
            end = datetime.fromisoformat(end_value)
        except ValueError:
            abort(400, description="請輸入有效的候選時段。")
        if start.tzinfo is not None or end.tzinfo is not None:
            abort(400, description="請使用本機時間填寫候選時段。")
        if end <= start:
            abort(400, description="候選時段的結束時間必須晚於開始時間。")
        slots.append((start.isoformat(timespec="seconds"), end.isoformat(timespec="seconds")))
    if not 2 <= len(slots) <= 5:
        abort(400, description="請提供 2 到 5 個候選時段。")

    with closing(connect_db()) as db, db:
        project = db.execute(
            "SELECT id FROM projects WHERE id = ?", (project_id,)
        ).fetchone()
        if project is None:
            abort(404)
        lock_member_changes(db, project_id)
        membership = require_project_membership(db, project_id)
        organizer_id = membership[0]

        project_member_ids = {
            row[0]
            for row in db.execute(
                """
                SELECT member_id FROM project_memberships
                WHERE project_id = ?
                """,
                (project_id,),
            ).fetchall()
        }
        if not set(participant_ids).issubset(project_member_ids):
            abort(400, description="參加者必須已加入目前專案。")

        if not reserve_operation(db):
            return redirect(url_for("project_meetings_page", project_id=project_id))
        result = db.execute(
            """
            INSERT INTO meetings (project_id, title, organizer_id, vote_deadline)
            VALUES (?, ?, ?, ?)
            RETURNING id
            """,
            (project_id, title, organizer_id, vote_deadline),
        )
        meeting_id = result.fetchone()[0]
        result.close()
        db.executemany(
            """
            INSERT INTO meeting_participants (meeting_id, member_id)
            VALUES (?, ?)
            """,
            [(meeting_id, member_id) for member_id in participant_ids],
        )
        db.executemany(
            """
            INSERT INTO meeting_slots (meeting_id, starts_at, ends_at)
            VALUES (?, ?, ?)
            """,
            [
                (meeting_id, start, end)
                for start, end in slots
            ],
        )

    return redirect(url_for("project_meetings_page", project_id=project_id))


@app.post("/meetings/<int:meeting_id>/slots/<int:slot_id>/responses")
@login_required
def respond_to_meeting_slot(meeting_id, slot_id):
    answer = request.form.get("answer", "")
    if answer not in ("可以", "勉強可以", "不行"):
        abort(400, description="請選擇有效的回覆。")

    with closing(connect_db()) as db, db:
        meeting = db.execute(
            "SELECT project_id, status, vote_deadline FROM meetings WHERE id = ? AND deleted_at IS NULL",
            (meeting_id,),
        ).fetchone()
        if meeting is None:
            abort(404)
        project_id, status, vote_deadline = meeting
        if vote_deadline and datetime.fromisoformat(vote_deadline) <= datetime.now(timezone(timedelta(hours=8))).replace(tzinfo=None):
            abort(400, description="投票已截止。")
        lock_member_changes(db, project_id)
        membership = require_project_membership(db, project_id)
        if status != "徵求回覆":
            abort(400, description="這場會議已定案，不能再修改回覆。")

        participant = db.execute(
            """
            SELECT 1 FROM meeting_participants
            WHERE meeting_id = ? AND member_id = ?
            """,
            (meeting_id, membership[0]),
        ).fetchone()
        if participant is None:
            abort(400, description="只有這場會議的參加者可以回覆。")

        slot = db.execute(
            "SELECT id FROM meeting_slots WHERE id = ? AND meeting_id = ?",
            (slot_id, meeting_id),
        ).fetchone()
        if slot is None:
            abort(404)

        db.execute(
            """
            INSERT INTO meeting_responses (slot_id, member_id, answer)
            VALUES (?, ?, ?)
            ON CONFLICT(slot_id, member_id)
            DO UPDATE SET answer = excluded.answer
            """,
            (slot_id, membership[0], answer),
        )

    return redirect(url_for("project_meetings_page", project_id=project_id))



PHASE2_SCRIPT = r"""
<script>
(() => {
  async function copyInvite(button) {
    const parent = button.parentElement;
    const link = parent.querySelector('[data-invite-link]');
    const status = parent.querySelector('[data-copy-status]');
    try { await navigator.clipboard.writeText(link.href); status.textContent = '已複製'; }
    catch (_) { status.textContent = '無法自動複製，請手動選取連結。'; }
  }
  document.querySelectorAll('[data-copy-invite]').forEach(button => {
    button.addEventListener('click', () => copyInvite(button));
    copyInvite(button);
  });
  document.addEventListener('submit', async event => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement) || form.method.toLowerCase() !== 'post' || event.defaultPrevented) return;
    if (form.dataset.phase2Busy) { event.preventDefault(); return; }
    const vote = /\/meetings\/\d+\/slots\/\d+\/responses$/.test(new URL(form.action).pathname);
    const button = event.submitter || form.querySelector('button[type=submit]');
    const original = button && button.textContent;
    const payload = new FormData(form);
    if (event.submitter && event.submitter.name) payload.append(event.submitter.name, event.submitter.value);
    form.dataset.phase2Busy = '1';
    if (button) button.textContent = '處理中…請稍候';
    if (!vote) {
      // Keep the submitter enabled so its name/value is submitted normally.
      return;
    }
    event.preventDefault();
    const select = form.querySelector('select[name=answer]');
    if (button) button.disabled = true;
    if (select) select.disabled = true;
    let status = form.querySelector('[data-vote-status]');
    if (!status) { status = document.createElement('p'); status.dataset.voteStatus = '1'; status.setAttribute('role','status'); form.append(status); }
    try {
      const response = await fetch(form.action, {method:'POST', body:payload, credentials:'same-origin'});
      if (!response.ok) throw Error('HTTP ' + response.status);
      const doc = new DOMParser().parseFromString(await response.text(), 'text/html');
      const updated = Array.from(doc.querySelectorAll('form')).find(f => new URL(f.getAttribute('action') || '', location.origin).pathname === new URL(form.action).pathname);
      const article = form.closest('article');
      const fresh = updated && updated.closest('article');
      if (!article || !fresh) throw Error('無法確認回覆，請重新整理檢查登入狀態');
      const y = window.scrollY;
      article.replaceWith(fresh);
      const msg = document.createElement('p'); msg.setAttribute('role','status'); msg.textContent = '回覆已儲存'; fresh.append(msg);
      window.scrollTo(0,y);
    } catch (error) { status.textContent = '未能確認儲存結果，請重試或重新整理。' + error.message; }
    finally { delete form.dataset.phase2Busy; if (button) {button.disabled=false; button.textContent=original;} if(select) select.disabled=false; }
  });
  window.addEventListener('pageshow', event => { if(event.persisted) location.reload(); });
})();
</script>
"""

RELAY_DESIGN = '<style id="relay-design">\nbody {font-family: system-ui, -apple-system, "Noto Sans TC", sans-serif;}\nbody :is(input,select,textarea) {color:var(--color-text, #262626);}\nbody[style*="--color-bg: #121517"] :is(a,.project-card h2,.status) {color:#f4f6f5;}\nbody[style*="--color-bg: #121517"] {color-scheme:dark;}\nbody[style*="--color-bg: #121517"] :is(input,select,textarea) {background:var(--color-surface);}\nbody[style*="--color-bg: #121517"] :is(button,.project-nav a) {border-color:var(--color-border);}\n.relay-nav {display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;padding:14px 0;border-bottom:1px solid var(--color-border,#ddd);margin-bottom:24px;}\n.relay-nav a {text-decoration:none;color:inherit;}\n.relay-nav nav {display:flex;align-items:center;gap:16px;}\n.relay-nav .relay-cta,.relay-cta {display:inline-block;background:#262626;color:white!important;border-radius:8px;padding:10px 16px;text-decoration:none;}\n.relay-invite {padding:14px;border:1px solid var(--color-border,#ddd);border-radius:10px;background:var(--color-bg,#f7f7f7);overflow-wrap:anywhere;}\n</style>'

RELAY_PHASE2B = '\n<style id="relay-phase2b">\n.relay-notice {padding:12px 16px;border:1px solid var(--color-border,#b7c9bb);border-radius:10px;background:var(--color-surface,#fff);color:var(--color-text,#18231b);border-left:4px solid #23825d;overflow-wrap:anywhere;}\nbody[style*="--color-bg: #121517"] :is(.calendar-items li,.calendar-items li[data-kind],.project-card:hover,.calendar-day-link:hover) {background:#30363a;color:#f4f6f5;}\nbody[style*="--color-bg: #121517"] :is(.project-nav a[aria-current],.status,.project-card h2) {color:#f4f6f5;}\nbody[style*="--color-bg: #121517"] :is(.progress-bar) {background:#aeb8b1;}\nbody[style*="--color-bg: #121517"] :is(.calendar-items li a,.calendar-day-link) {color:#f4f6f5;}\nbody[style*="--color-bg: #121517"] :is(.task-status--pending,.task-status--active,.task-status--review,.task-status--done) {color:#18231b;}\n</style>\n'

RELAY_PHASE3A = '<style id="relay-phase3a">\n.relay-nav > a strong {font-size:1.55rem;letter-spacing:.025em;}\n.relay-nav {margin-bottom:10px;}\n.dashboard-count {color:var(--color-text);font-size:2rem;}\n.dashboard-card {padding:14px;box-shadow:none;}\n.dashboard-card h2 {font-size:1.1rem;margin:0 0 8px;}\n.dashboard-card p {margin:6px 0;}\n.dashboard-card li {padding:6px 0;}\n.dashboard-grid {gap:10px;}\n.dashboard-card[data-dashboard-card="tasks"],.dashboard-card[data-dashboard-card="schedule"] {grid-column:1/-1;}\n.relay-click-card {position:relative;}\n.relay-click-card a::after {content:"";position:absolute;inset:0;border-radius:inherit;}\n.relay-click-card:focus-within {outline:2px solid var(--color-focus);}\n.relay-global-nav {display:flex;gap:6px;flex-wrap:wrap;background:var(--color-surface,#fff);border:1px solid var(--color-border,#ddd);padding:8px;border-radius:10px;margin-bottom:14px;}\n.relay-global-nav a {display:block;padding:9px 12px;color:var(--color-text,#262626);text-decoration:none;border-radius:7px;font-size:.9rem;}\n.relay-global-nav a[aria-current="page"] {background:var(--color-accent,#eee);font-weight:700;}\n.relay-account-logout {margin-top:18px;}\nbody[style*="--color-bg: #121517"] :is(.dashboard-count,.dashboard-meta,.theme-picker-button,.project-nav a,.relay-global-nav a) {color:var(--color-text);}\nbody[style*="--color-bg: #121517"] .progress-track {background:#343b40;}\nbody[style*="--color-bg: #121517"] .progress-bar {background:#d1d5db;}\n@media(min-width:1050px){body.relay-workspace {padding-left:190px;box-sizing:border-box;max-width:1500px;}.relay-global-nav {position:fixed;left:12px;top:16px;width:160px;flex-direction:column;z-index:20;}.relay-global-nav a {width:100%;box-sizing:border-box;}}\n@media(max-width:699px){body.relay-workspace {padding-bottom:calc(78px + env(safe-area-inset-bottom));}.relay-global-nav {position:fixed;bottom:0;left:0;right:0;margin:0;border-radius:0;z-index:30;display:grid;grid-template-columns:repeat(5,minmax(0,1fr));padding:6px 4px calc(6px + env(safe-area-inset-bottom));}.relay-global-nav a {text-align:center;padding:12px 2px;font-size:.8rem;}.dashboard-grid {grid-template-columns:repeat(2,minmax(0,1fr));}.dashboard-card {padding:10px;}.dashboard-card h2 {font-size:1rem;}.dashboard-card p,.dashboard-card a {font-size:.85rem;}.dashboard-count {font-size:1.8rem!important;}.dashboard-actions a,.dashboard-actions button {flex:0 1 auto;}.dashboard-header {gap:8px;}.theme-picker-panel {bottom:64px;}.project-nav {display:flex;flex-wrap:wrap;gap:6px;}.project-nav a {flex:1 1 42%;padding:8px;}}\n</style>'

@app.after_request
def add_phase2_interactions(response):
    if response.mimetype == "text/html" and not response.direct_passthrough:
        html = response.get_data(as_text=True)
        html = re.sub(r'(<form\b[^>]*\bmethod=["\']post["\'][^>]*>)',
                      lambda m: m.group(1) + '<input type="hidden" name="operation_token" value="' + secrets.token_hex(16) + '">',
                      html, flags=re.IGNORECASE)
        html = html.replace("</head>", RELAY_DESIGN + RELAY_PHASE2B + RELAY_PHASE3A + RELAY_PHASE3D + RELAY_PHASE4C + PWA_HEAD + "</head>", 1)
        if session.get("user_id") is not None and request.endpoint in {
            "personal_dashboard", "my_projects", "account_settings", "create_project",
            "project_page", "project_tasks_page", "project_meetings_page", "project_calendar", "personal_calendar", "trash_page"
        }:
            links = [("personal_dashboard", "總覽"), ("my_projects", "專案"),
                     ("personal_calendar", "行事曆"), ("trash_page", "垃圾桶"), ("account_settings", "帳號")]
            nav = '<nav class="relay-global-nav" aria-label="主要功能">' + ''.join(
                '<a href="' + url_for(endpoint) + '"' +
                (' aria-current="page"' if request.endpoint == endpoint else '') +
                '>' + label + '</a>' for endpoint, label in links
            ) + '</nav>'
            html = re.sub(r'(<body)(\s[^>]*>)', lambda m: m.group(1) + ' class="relay-workspace"' + m.group(2) + nav, html, count=1)
        if request.method == "GET" and response.status_code == 200 and session.get("user_id") and "</body>" in html:
            undo = session.pop("relay_undo", None)
            if undo:
                notice = '<aside role="status" class="relay-notice" style="position:fixed;bottom:90px;right:12px;z-index:100;max-width:85vw">已移至垃圾桶。<form method="post" action="' + str(escape(undo)) + '"><input type="hidden" name="csrf_token" value="' + str(escape(generate_csrf())) + '"><button type="submit">立即復原</button></form><button type="button" onclick="this.parentElement.remove()">關閉</button></aside>'
                html = html.replace("</body>", notice + "</body>", 1)
        if "</body>" in html:
            response.set_data(html.replace("</body>", PHASE2_SCRIPT + RELAY_LIVE_SCRIPT + PWA_SCRIPT + '<script id="relay-past-warning">document.addEventListener(\'submit\',function(e){const f=e.target;if(!(f instanceof HTMLFormElement))return;const d=new FormData(f), dates=[];const add=(day,time)=>{if(day)dates.push(day+\'T\'+(time||\'23:59\'));};add(d.get(\'due_date\'),d.get(\'due_time\'));add(d.get(\'event_date\'),d.get(\'event_time\')||d.get(\'starts_at\')||d.get(\'due_time\'));for(const v of d.getAll(\'slot_start\'))if(v)dates.push(v);const now=new Date(Date.now()+8*3600000).toISOString().slice(0,16);if(dates.some(v=>v.slice(0,16)<now)){if(!window.confirm(\'所選時間已過，確定仍要儲存？\')){e.preventDefault();e.stopImmediatePropagation();return;}let c=f.querySelector(\'[name="confirm_past"]\');if(!c){c=document.createElement(\'input\');c.type=\'hidden\';c.name=\'confirm_past\';f.appendChild(c);}c.value=\'1\';if(c.type===\'checkbox\')c.checked=true;}},true);</script>' + "</body>", 1))
    if response.mimetype == "text/html":
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("Cache-Control", "no-store")
    return response

@app.post("/meetings/<int:meeting_id>/finalize")
@login_required
def finalize_meeting(meeting_id):
    slot_id = request.form.get("slot_id", type=int)
    if slot_id is None:
        abort(400, description="請選擇定案時段。")

    with closing(connect_db()) as db, db:
        meeting = db.execute(
            """
            SELECT project_id, organizer_id, status
            FROM meetings
            WHERE id = ? AND deleted_at IS NULL
            """,
            (meeting_id,),
        ).fetchone()
        if meeting is None:
            abort(404)
        project_id, organizer_id, status = meeting
        lock_member_changes(db, project_id)
        membership = require_project_membership(db, project_id)
        if status != "徵求回覆":
            abort(400, description="這場會議已經定案。")
        if membership[0] != organizer_id:
            removed = db.execute("SELECT removed_at FROM members WHERE id=? AND project_id=?", (organizer_id,project_id)).fetchone()
            if membership["role"] != "owner" or not removed or not removed["removed_at"]:
                abort(403, description="只有發起人可以定案。")

        slot = db.execute(
            "SELECT id FROM meeting_slots WHERE id = ? AND meeting_id = ?",
            (slot_id, meeting_id),
        ).fetchone()
        if slot is None:
            abort(400, description="請選擇這場會議的候選時段。")

        missing_names = db.execute(
            """
            SELECT members.name
            FROM meeting_participants
            JOIN members ON members.id = meeting_participants.member_id
            LEFT JOIN meeting_responses
                ON meeting_responses.slot_id = ?
                AND meeting_responses.member_id = meeting_participants.member_id
            WHERE meeting_participants.meeting_id = ?
                AND meeting_responses.member_id IS NULL AND members.removed_at IS NULL
            ORDER BY members.id
            """,
            (slot_id, meeting_id),
        ).fetchall()
        if missing_names:
            names = "、".join(row[0] for row in missing_names)
            abort(
                400,
                description=f"這個時段仍是暫定，尚未回覆：{names}",
            )

        result = db.execute(
            """
            UPDATE meetings
            SET status = '已定案', finalized_slot_id = ?
            WHERE id = ? AND organizer_id = ? AND status = '徵求回覆'
            """,
            (slot_id, meeting_id, organizer_id),
        )
        if result.rowcount != 1:
            abort(409, description="會議狀態已變更，請重新載入頁面。")

    return redirect(url_for("project_meetings_page", project_id=project_id))
RELAY_PHASE3D = '''<style>
.relay-dot {display:inline-block;width:7px;height:7px;border-radius:50%;background:#2563eb;margin:2px;}
.relay-dot[data-kind="todo"] {background:#16a34a;}.relay-dot[data-kind="schedule"] {background:#9333ea;}.relay-dot[data-kind="meeting"] {background:#d97706;}
@media(max-width:700px){.calendar-table td {height:48px!important;}.calendar-mobile-count {gap:2px;min-height:12px!important;}.calendar-table .calendar-day-link {min-height:26px;min-width:26px;}.month-nav a {flex:0 1 auto!important;}}
</style>'''

PERSONAL_CALENDAR_PAGE = '''<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>個人行事曆</title><style>
body {background:var(--color-bg);color:var(--color-text);max-width:1000px;margin:auto;padding:18px;box-sizing:border-box} a {color:var(--color-text)} .pc-panel {background:var(--color-surface);border:1px solid var(--color-border);border-radius:12px;padding:14px;margin:12px 0} .pc-head {display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap} .pc-grid {display:grid;grid-template-columns:repeat(7,minmax(0,1fr));gap:3px;text-align:center} .pc-day {min-height:48px;padding:5px 0;text-decoration:none;border-radius:8px;display:flex;flex-direction:column;align-items:center;justify-content:center} .pc-day[aria-current] {outline:2px solid var(--color-primary);background:var(--color-accent)} .pc-row {border-bottom:1px solid var(--color-border);padding:12px 0;overflow-wrap:anywhere} .pc-row:last-child {border:0} .pc-form {display:flex;flex-wrap:wrap;gap:10px;align-items:end} .pc-form label {display:grid;gap:4px;flex:1 1 135px} input,select,button {font:inherit;max-width:100%;box-sizing:border-box;padding:8px;border:1px solid var(--color-border);border-radius:7px;background:var(--color-surface);color:var(--color-text)} button {cursor:pointer} .pc-actions {display:flex;gap:8px;flex-wrap:wrap;margin-top:8px} .pc-actions form {margin:0} small {color:var(--color-muted)}
</style></head><body style="--color-bg: {{ theme.bg }}; --color-surface: {{ theme.surface }}; --color-text: {{ theme.text }}; --color-muted: {{ theme.muted }}; --color-border: {{ theme.border }}; --color-primary: {{ theme.primary }}; --color-accent: {{ theme.accent }};"><header class="pc-head"><h1>個人行事曆</h1><a href="{{ url_for('personal_dashboard') }}">回到總覽</a></header>
<section class="pc-panel"><div class="pc-head"><a href="{{ url_for('personal_calendar',month=previous) }}">‹ 上月</a><strong>{{ month }}</strong><a href="{{ url_for('personal_calendar') }}">今天</a><a href="{{ url_for('personal_calendar',month=following) }}">下月 ›</a></div><div class="pc-grid">{% for weekday in '一二三四五六日' %}<small>{{ weekday }}</small>{% endfor %}{% for day in days %}{% if day %}<a class="pc-day" href="{{ url_for('personal_calendar',month=month,day=day) }}" {% if day==selected %}aria-current="date"{% endif %}>{{ day[-2:]|int }}{% if observances.get(day[5:]) %}<small style="display:block;overflow-wrap:anywhere">{{ observances[day[5:]] }}</small>{% endif %}<span>{% for kind in ['task','todo','schedule','meeting'] %}{% if grouped.get(day,[])|selectattr('kind','equalto',kind)|list %}<i class="relay-dot" data-kind="{{ kind }}"></i>{% endif %}{% endfor %}</span></a>{% else %}<span></span>{% endif %}{% endfor %}</div><small>藍：任務　綠：待辦　紫：行程　橙：會議</small></section>
<section class="pc-panel"><h2>{{ selected }} 的項目</h2>{% if observances.get(selected[5:]) %}<p>節日：{{ observances[selected[5:]] }}</p>{% endif %}{% for item in grouped.get(selected,[]) %}<article class="pc-row" id="personal-item-{{ item.kind }}-{{ item.id }}"><i class="relay-dot" data-kind="{{ item.kind }}"></i>{% if item.completed %}<s>{{ item.title }}</s>{% else %}<strong>{{ item.title }}</strong>{% endif %} <small>{{ item.time_text }} · {{ item.source }}</small>{% if item.link %}<p><a href="{{ item.link }}">查看原始項目 ›</a></p>{% else %}<div class="pc-actions"><a href="{{ url_for('personal_calendar',month=month,day=selected,edit=item.id) }}">編輯</a>{% for action,label in [('toggle','取消完成' if item.completed else '完成'),('delete','刪除')] %}{% if action!='toggle' or item.kind=='todo' %}<form method="post" action="{{ url_for('personal_calendar_action',item_id=item.id,action=action) }}" {% if action=='delete' %}onsubmit="return confirm('確定刪除？')"{% endif %}><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><button>{{ label }}</button></form>{% endif %}{% endfor %}</div>{% endif %}</article>{% else %}<p>當天沒有項目。</p>{% endfor %}</section>
<section class="pc-panel"><h2>{{ '編輯私人項目' if editing else '新增私人項目' }}</h2><form method="post" class="pc-form"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><input type="hidden" name="edit_id" value="{{ editing.id if editing else '' }}"><label>類型<select name="kind"><option value="todo">待辦</option><option value="schedule" {% if editing and editing.kind=='schedule' %}selected{% endif %}>行程</option></select></label><label>名稱<input name="title" maxlength="100" required value="{{ editing.title if editing else '' }}"></label><label>日期<input type="date" name="event_date" required value="{{ editing.event_date if editing else selected }}"></label><label>時間（選填）<input type="time" name="event_time" value="{{ editing.event_time or '' if editing else '' }}"></label><label><span>過去時間確認</span><span><input type="checkbox" name="confirm_past" value="1"> 確認使用過去時間</span></label><button>儲存</button></form><small>未填時間為全天；私人項目只有自己能查看。</small></section>
{% if deleted %}<section class="pc-panel"><h2>最近刪除（72小時內）</h2>{% for item in deleted %}<form method="post" action="{{ url_for('personal_calendar_action',item_id=item.id,action='restore') }}"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}">{{ item.title }} <button>復原</button></form>{% endfor %}</section>{% endif %}</body></html>'''

@app.route('/calendar', methods=['GET','POST'])
@login_required
def personal_calendar():
    uid = session['user_id']
    with closing(connect_db()) as db, db:
        if request.method == 'POST':
            title = request.form.get('title','').strip()
            kind = request.form.get('kind','')
            day = parse_calendar_item_date(request.form.get('event_date',''))
            time = parse_optional_calendar_time(request.form.get('event_time',''))
            if kind not in ('todo','schedule') or not 1 <= len(title) <= 100: abort(400)
            if datetime.fromisoformat(day+'T'+(time or '23:59:59')) < datetime.now(timezone(timedelta(hours=8))).replace(tzinfo=None) and request.form.get('confirm_past') != '1':
                abort(400, description='時間已過，請返回並勾選確認。')
            if reserve_operation(db):
                edit_id = request.form.get('edit_id',type=int)
                if edit_id:
                    result = db.execute('UPDATE personal_calendar_items SET kind=?,title=?,event_date=?,event_time=? WHERE id=? AND user_id=? AND deleted_at IS NULL',(kind,title,day,time,edit_id,uid))
                    if result.rowcount != 1: abort(404)
                else:
                    db.execute('INSERT INTO personal_calendar_items(user_id,kind,title,event_date,event_time) VALUES (?,?,?,?,?)',(uid,kind,title,day,time))
            return redirect(url_for('personal_calendar',month=day[:7],day=day))
        month,start,end = parse_calendar_month(request.args.get('month',''))
        selected = request.args.get('day') or (local_today().isoformat() if local_today().strftime('%Y-%m')==month else start.isoformat())
        selected = parse_calendar_item_date(selected)
        if selected[:7]!=month: abort(400)
        grouped = {}
        def add(day,item): grouped.setdefault(day,[]).append(item)
        for row in db.execute('SELECT * FROM personal_calendar_items WHERE user_id=? AND deleted_at IS NULL AND event_date>=? AND event_date<?',(uid,start.isoformat(),end.isoformat())).fetchall():
            add(row['event_date'],dict(id=row['id'],kind=row['kind'],title=row['title'],time_text=row['event_time'] or '全天',completed=row['completed'],source='私人',link=None))
        for project in db.execute('SELECT p.id,p.name,m.member_id FROM project_memberships m JOIN projects p ON p.id=m.project_id JOIN members ON members.id=m.member_id WHERE m.user_id=? AND p.deleted_at IS NULL AND members.removed_at IS NULL',(uid,)).fetchall():
            for item in load_calendar_events(db,project['id'],start,end,project['member_id']):
                day=item['date'].isoformat(); kind=item['kind']
                link=url_for('project_tasks_page',project_id=project['id'],task_id=item['id']) if kind=='task' else url_for('project_calendar',project_id=project['id'],month=month,day=day,**({'item_kind':'meeting','item_id':item['id']} if kind=='meeting' else {}))
                add(day,dict(id=item['id'],kind=kind,title=item['title'],time_text=item['time_text'],completed=item['status']=='已完成',source=project['name'],link=link))
        for items in grouped.values(): items.sort(key=lambda item:(item['time_text']!='全天',item['time_text'],item['title']))
        editing=None
        if request.args.get('edit',type=int):
            editing=db.execute('SELECT * FROM personal_calendar_items WHERE id=? AND user_id=? AND deleted_at IS NULL',(request.args.get('edit',type=int),uid)).fetchone()
            if editing is None: abort(404)
        cutoff=(datetime.now(timezone.utc)-timedelta(hours=72)).isoformat()
        deleted=db.execute('SELECT id,title FROM personal_calendar_items WHERE user_id=? AND deleted_at>? ORDER BY deleted_at DESC',(uid,cutoff)).fetchall()
    days=[date(start.year,start.month,d).isoformat() if d else None for week in calendar.monthcalendar(start.year,start.month) for d in week]
    return render_template_string(PERSONAL_CALENDAR_PAGE,theme=theme_context(get_current_theme()),month=month,selected=selected,days=days,observances=FIXED_OBSERVANCES,grouped=grouped,editing=editing,deleted=deleted,previous=(start-timedelta(days=1)).strftime('%Y-%m'),following=end.strftime('%Y-%m'))

@app.post('/calendar/items/<int:item_id>/<action>')
@login_required
def personal_calendar_action(item_id,action):
    uid=session['user_id']; now=datetime.now(timezone.utc)
    with closing(connect_db()) as db, db:
        row=db.execute('SELECT event_date FROM personal_calendar_items WHERE id=? AND user_id=?',(item_id,uid)).fetchone()
        if row is None: abort(404)
        if action=='delete': result=db.execute('UPDATE personal_calendar_items SET deleted_at=? WHERE id=? AND user_id=? AND deleted_at IS NULL',(now.isoformat(),item_id,uid))
        elif action=='restore': result=db.execute('UPDATE personal_calendar_items SET deleted_at=NULL WHERE id=? AND user_id=? AND deleted_at>?',(item_id,uid,(now-timedelta(hours=72)).isoformat()))
        elif action=='toggle': result=db.execute("UPDATE personal_calendar_items SET completed=1-completed WHERE id=? AND user_id=? AND deleted_at IS NULL AND kind='todo'",(item_id,uid))
        else: abort(404)
        if result.rowcount!=1: abort(404)
    if action=='delete': session['relay_undo'] = url_for('personal_calendar_action',item_id=item_id,action='restore')
    return redirect(url_for('personal_calendar',month=row['event_date'][:7],day=row['event_date']))


@app.post('/projects/<int:project_id>/trash/<action>')
@login_required
def project_trash_action(project_id, action):
    if action not in ('delete','restore'):
        abort(404)
    uid=session['user_id']
    now=datetime.now(timezone.utc)
    with closing(connect_db()) as db, db:
        lock_member_changes(db,project_id)
        row=db.execute("SELECT p.deleted_at,m.role FROM projects p JOIN project_memberships m ON m.project_id=p.id WHERE p.id=? AND m.user_id=?",(project_id,uid)).fetchone()
        if row is None: abort(404)
        if row['role']!='owner': abort(403)
        if action=='delete':
            if row['deleted_at'] is not None: abort(404)
            db.execute('UPDATE projects SET deleted_at=? WHERE id=?',(now.isoformat(),project_id))
        else:
            if not row['deleted_at'] or datetime.fromisoformat(row['deleted_at'])+timedelta(hours=72)<=now: abort(404)
            db.execute('UPDATE projects SET deleted_at=NULL WHERE id=?',(project_id,))
    if action=='delete':
        session['relay_undo'] = url_for('project_trash_action',project_id=project_id,action='restore')
        if session.get('last_project_id')==project_id: session.pop('last_project_id',None)
        flash('專案已移至垃圾桶，可於72小時內復原。','success')
        return redirect(url_for('trash_page'))
    flash('專案已復原。','success')
    return redirect(url_for('project_page',project_id=project_id))


@app.cli.command("trash-purge")
@click.option("--apply", is_flag=True, help="實際清除；預設只預覽。")
def trash_purge(apply):
    cutoff=(datetime.now(timezone.utc)-timedelta(hours=72)).isoformat()
    with closing(connect_db()) as db, db:
        for table in ("personal_calendar_items", "calendar_events"):
            count=db.execute(f"SELECT COUNT(*) FROM {table} WHERE deleted_at<=?",(cutoff,)).fetchone()[0]
            click.echo(f"{table}: {count}")
            if apply:
                db.execute(f"DELETE FROM {table} WHERE deleted_at<=?",(cutoff,))
        click.echo("已保留專案、組員、任務及會議關聯歷史。")


@app.get('/trash')
@login_required
def trash_page():
    uid = session['user_id']
    now = datetime.now(timezone.utc)
    cutoff = (now-timedelta(hours=72)).isoformat()
    entries = []
    def add(title, kind, scope, stamp, action):
        remaining = (datetime.fromisoformat(stamp)+timedelta(hours=72)-now).total_seconds()
        if remaining > 0:
            minutes = int(remaining // 60)
            entries.append(dict(title=title, kind=kind, scope=scope, remaining=f'{minutes//60} 小時 {minutes%60} 分鐘', action=action, stamp=stamp))
    with closing(connect_db()) as db, db:
        for row in db.execute("SELECT p.id,p.name,p.deleted_at FROM projects p JOIN project_memberships m ON m.project_id=p.id WHERE m.user_id=? AND m.role='owner' AND p.deleted_at>?", (uid,cutoff)).fetchall():
            add(row['name'],'專案',row['name'],row['deleted_at'],url_for('project_trash_action',project_id=row['id'],action='restore'))
        # Only private items are physically purged here; shared records retain history.
        db.execute('DELETE FROM personal_calendar_items WHERE user_id=? AND deleted_at<=?', (uid,cutoff))
        for row in db.execute('SELECT id,title,kind,deleted_at FROM personal_calendar_items WHERE user_id=? AND deleted_at>?',(uid,cutoff)).fetchall():
            add(row['title'], '私人待辦' if row['kind']=='todo' else '私人行程', '私人', row['deleted_at'], url_for('personal_calendar_action',item_id=row['id'],action='restore'))
        for project in db.execute('SELECT p.id,p.name FROM projects p JOIN project_memberships m ON p.id=m.project_id WHERE m.user_id=? AND p.deleted_at IS NULL',(uid,)).fetchall():
            pid=project['id']; membership=require_project_membership(db,pid)
            for row in db.execute("SELECT id,title,owner_id,cancelled_at FROM tasks WHERE project_id=? AND status='已取消' AND cancelled_at IS NOT NULL",(pid,)).fetchall():
                if calendar_can_manage_task(db,pid,membership,row):
                    add(row['title'],'團隊任務',project['name'],row['cancelled_at'],url_for('restore_calendar_task',project_id=pid,task_id=row['id']))
            for row in db.execute('SELECT id,title,created_by,deleted_at FROM calendar_events WHERE project_id=? AND deleted_at>?',(pid,cutoff)).fetchall():
                if calendar_can_manage_event(db,pid,membership,row):
                    add(row['title'],'團隊行程',project['name'],row['deleted_at'],url_for('restore_team_event',project_id=pid,item_id=row['id']))
            for row in db.execute('SELECT id,title,organizer_id,deleted_at FROM meetings WHERE project_id=? AND deleted_at>?',(pid,cutoff)).fetchall():
                if membership['role']=='owner' or membership['member_id']==row['organizer_id']:
                    add(row['title'],'會議',project['name'],row['deleted_at'],url_for('meeting_trash_action',meeting_id=row['id'],action='restore'))
            if membership['role']=='owner':
                for row in db.execute('SELECT id,name,removed_at FROM members WHERE project_id=? AND removed_at IS NOT NULL',(pid,)).fetchall():
                    add(row['name'],'組員',project['name'],row['removed_at'],url_for('restore_member',project_id=pid,member_id=row['id']))
    entries.sort(key=lambda e:e['stamp'],reverse=True)
    return render_template_string(TRASH_PAGE, entries=entries, theme=theme_context(get_current_theme()))

TRASH_PAGE = """<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>垃圾桶</title><style>
body{max-width:1000px;margin:auto;padding:20px;background:var(--color-bg);color:var(--color-text)}
article{background:var(--color-surface);border:1px solid var(--color-border);border-radius:12px;padding:14px;margin:10px 0;display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap} h2{font-size:1.1rem;margin:0} p{margin:6px 0} button{background:var(--color-primary);color:white;border:0;border-radius:8px;padding:10px 16px;font:inherit;cursor:pointer} a{color:var(--color-text)}
</style></head><body style="--color-bg: {{theme.bg}};--color-surface: {{theme.surface}};--color-text: {{theme.text}};--color-border: {{theme.border}};--color-primary: {{theme.primary}}"><h1>垃圾桶</h1><p>刪除後72小時內可復原。僅顯示你有權復原的項目。</p><a href="{{url_for('personal_dashboard')}}">回到個人總覽</a>{% for item in entries %}<article><div><h2>{{item.title}}</h2><p>{{item.kind}} · {{item.scope}}</p><p>剩餘 {{item.remaining}}</p></div><form method="post" action="{{item.action}}"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><button type="submit">復原</button></form></article>{% else %}<p>目前沒有可復原的項目。</p>{% endfor %}</body></html>"""


@app.post('/projects/<int:project_id>/calendar/events/<int:item_id>/restore')
@login_required
def restore_team_event(project_id,item_id):
    cutoff=(datetime.now(timezone.utc)-timedelta(hours=72)).isoformat()
    with closing(connect_db()) as db, db:
        lock_member_changes(db,project_id)
        membership=require_project_membership(db,project_id)
        row=db.execute('SELECT id,created_by FROM calendar_events WHERE id=? AND project_id=? AND deleted_at>?',(item_id,project_id,cutoff)).fetchone()
        if row is None: abort(404)
        if not calendar_can_manage_event(db,project_id,membership,row): abort(403)
        db.execute('UPDATE calendar_events SET deleted_at=NULL WHERE id=? AND project_id=?',(item_id,project_id))
    flash('行程已復原。','success')
    return redirect(url_for('trash_page'))

@app.post('/meetings/<int:meeting_id>/trash/<action>')
@login_required
def meeting_trash_action(meeting_id,action):
    now=datetime.now(timezone.utc)
    with closing(connect_db()) as db, db:
        row=db.execute('SELECT project_id,organizer_id FROM meetings WHERE id=?',(meeting_id,)).fetchone()
        if row is None: abort(404)
        pid=row['project_id']; lock_member_changes(db,pid)
        membership=require_project_membership(db,pid)
        if membership['role']!='owner' and membership['member_id']!=row['organizer_id']: abort(403)
        if action=='delete':
            result=db.execute('UPDATE meetings SET deleted_at=? WHERE id=? AND deleted_at IS NULL',(now.isoformat(),meeting_id))
        elif action=='restore':
            result=db.execute('UPDATE meetings SET deleted_at=NULL WHERE id=? AND deleted_at>?',(meeting_id,(now-timedelta(hours=72)).isoformat()))
        else: abort(404)
        if result.rowcount!=1: abort(404)
    if action=='delete': session['relay_undo'] = url_for('meeting_trash_action',meeting_id=meeting_id,action='restore')
    flash('會議已刪除，可至垃圾桶復原。' if action=='delete' else '會議已復原。','success')
    return redirect(url_for('project_meetings_page',project_id=pid) if action=='delete' else url_for('trash_page'))


def relay_countdown(value, ended=False):
    target=datetime.fromisoformat(value)
    now=datetime.now(timezone(timedelta(hours=8)))
    if target.tzinfo is None: target=target.replace(tzinfo=now.tzinfo)
    seconds=(target-now).total_seconds()
    if seconds<0: return '已開始／已過時間' if ended else '已逾期'
    minutes=int(seconds//60); hours=minutes//60
    prefix='6小時內｜' if hours<6 else '24小時內｜' if hours<24 else '3日內｜' if hours<72 else ''
    return prefix+f'剩餘 {hours//24}天 {hours%24}小時 {minutes%60}分'


def load_dashboard_extras(db,uid):
    groups={label:[] for label in ('待回覆','已回覆','待定案','已定案')}
    rows=db.execute("""SELECT m.id,m.title,m.status,m.organizer_id,m.finalized_slot_id,m.vote_deadline,p.id AS pid,p.name,pm.member_id
        FROM project_memberships pm JOIN projects p ON p.id=pm.project_id JOIN meetings m ON m.project_id=p.id
        WHERE pm.user_id=? AND p.deleted_at IS NULL AND m.deleted_at IS NULL AND (m.organizer_id=pm.member_id OR EXISTS
        (SELECT 1 FROM meeting_participants mp WHERE mp.meeting_id=m.id AND mp.member_id=pm.member_id)) ORDER BY m.id DESC""",(uid,)).fetchall()
    for row in rows:
        countdown=''
        target=None
        if row['status']=='已定案':
            label='已定案'
            slot=db.execute('SELECT starts_at FROM meeting_slots WHERE id=? AND meeting_id=?',(row['finalized_slot_id'],row['id'])).fetchone()
            if slot:
                target=slot['starts_at']; countdown=relay_countdown(target,True)
        else:
            missing=db.execute("""SELECT COUNT(*) FROM meeting_slots s WHERE s.meeting_id=? AND NOT EXISTS (SELECT 1 FROM meeting_responses r WHERE r.slot_id=s.id AND r.member_id=?)""",(row['id'],row['member_id'])).fetchone()[0]
            participant=db.execute('SELECT 1 FROM meeting_participants WHERE meeting_id=? AND member_id=?',(row['id'],row['member_id'])).fetchone()
            label='待回覆' if participant and missing else '待定案' if row['organizer_id']==row['member_id'] else '已回覆'
            if row['vote_deadline']:
                target=row['vote_deadline']; countdown='投票：'+relay_countdown(target)
        groups[label].append(dict(title=row['title'],project=row['name'],countdown=countdown,countdown_target=relay_target(target),countdown_ended=row['status']=='已定案',countdown_prefix='投票：' if row['status']!='已定案' else '',link=url_for('project_meetings_page',project_id=row['pid'],_anchor='meeting-'+str(row['id']))))
    today=datetime.now(timezone(timedelta(hours=8))).date().isoformat()
    private=[]
    for row in db.execute("SELECT id,title,kind,event_date,event_time FROM personal_calendar_items WHERE user_id=? AND deleted_at IS NULL AND ((kind='todo' AND completed=0) OR (kind='schedule' AND event_date>=?)) ORDER BY event_date,event_time,id",(uid,today)).fetchall():
        private.append(dict(title=row['title'],event_date=row['event_date'],event_time=row['event_time'],countdown_target=relay_target(row['event_date']+'T'+(row['event_time'] or '23:59:59')),countdown_ended=row['kind']=='schedule',countdown=relay_countdown(row['event_date']+'T'+(row['event_time'] or '23:59:59'),row['kind']=='schedule'),link=url_for('personal_calendar',month=row['event_date'][:7],day=row['event_date'],_anchor='personal-item-'+row['kind']+'-'+str(row['id']))))
    return [dict(label=k,items=v) for k,v in groups.items()],private


def relay_target(value):
    if not value: return ''
    target=datetime.fromisoformat(value)
    if target.tzinfo is None: target=target.replace(tzinfo=timezone(timedelta(hours=8)))
    return target.isoformat()

RELAY_PHASE4C = """<style id="relay-phase4c">
.relay-extras{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin-bottom:12px}
.relay-extra h3{font-size:.95rem;margin:10px 0 4px}.relay-extra ul:empty{display:none}
.relay-workspace :is(.toolbar,.dashboard-actions,.page-actions,.project-nav){align-items:center;gap:8px;flex-wrap:wrap}
.relay-workspace :is(.toolbar,.dashboard-actions,.page-actions,.project-nav) :is(a,button){min-height:40px;height:auto;box-sizing:border-box;padding:8px 12px;flex:0 1 auto}
.relay-workspace .toolbar nav{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.relay-workspace :is(.dashboard-card,.task-card,.project-card){min-width:0;overflow-wrap:anywhere}
.relay-workspace :is(h1,h2){line-height:1.3}.relay-workspace h1{font-size:clamp(1.5rem,3vw,2rem)}
body[style*="--color-bg: #121517"] :is(.dashboard-card,.project-card,.task-card,.pc-panel,.day-details){color:#f4f6f5;background:#20252a}
body[style*="--color-bg: #121517"] .dashboard-count{color:#f4f6f5!important}
body[style*="--color-bg: #121517"] .relay-global-nav a[aria-current]{background:#414a50;color:#fff}
[data-relay-countdown]{font-variant-numeric:tabular-nums} [data-relay-countdown][data-urgent="1"]{font-weight:700}
@media(min-width:1050px){.relay-global-nav{max-height:calc(100dvh - 32px);overflow:auto}.relay-global-nav::before{content:'小組接力';font-weight:700;padding:10px 12px}.dashboard-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.dashboard-card[data-dashboard-card="tasks"],.dashboard-card[data-dashboard-card="schedule"]{grid-column:auto}}
@media(max-width:699px){.relay-extras{grid-template-columns:1fr}.relay-workspace .toolbar{display:flex;flex-wrap:wrap;align-items:center}.relay-workspace .toolbar nav{width:100%;display:grid;grid-template-columns:repeat(4,minmax(0,1fr))}.relay-workspace .toolbar nav a{padding:8px 3px;text-align:center;font-size:.85rem;min-width:0}.relay-workspace .month-nav{display:flex;align-items:center;justify-content:space-between;gap:6px}.relay-workspace .month-nav a{padding:8px;font-size:.85rem}.relay-workspace .calendar-table td{height:46px;min-height:0}.relay-workspace .calendar-table{table-layout:fixed;width:100%}.relay-workspace .calendar-filter{display:flex;flex-wrap:wrap;gap:6px;align-items:center}.relay-workspace .calendar-filter select{width:auto;max-width:100%}.relay-workspace .dashboard-actions{display:flex;flex-wrap:wrap}.relay-workspace .dashboard-actions a,.relay-workspace .dashboard-actions button{width:auto}.relay-global-nav a{min-height:44px;display:flex;align-items:center;justify-content:center}.relay-workspace .pc-row{scroll-margin-bottom:90px}}
</style>"""
RELAY_LIVE_SCRIPT = """<script id="relay-live-countdown">
(()=>{function update(){const now=Date.now();document.querySelectorAll('[data-relay-countdown]').forEach(el=>{if(!el.dataset.relayCountdown)return;const target=Date.parse(el.dataset.relayCountdown);if(!Number.isFinite(target))return;const delta=target-now;const prefix=el.dataset.prefix||'';if(delta<0){el.textContent=prefix+(el.dataset.ended==='1'?'已開始／已過時間':'已逾期');el.dataset.urgent='1';return;}const m=Math.floor(delta/60000),h=Math.floor(m/60);el.dataset.urgent=h<6?'1':'0';el.textContent=prefix+(h<6?'6小時內｜':h<24?'24小時內｜':h<72?'3日內｜':'')+'剩餘 '+Math.floor(h/24)+'天 '+h%24+'小時 '+m%60+'分';});}update();setInterval(update,15000);document.addEventListener('visibilitychange',()=>{if(!document.hidden)update();});})();
</script>"""


PWA_HEAD = '<link rel="manifest" href="/manifest.webmanifest"><meta name="theme-color" content="#2457a6"><meta name="apple-mobile-web-app-capable" content="yes"><link rel="apple-touch-icon" href="/static/pwa/icon-192.png">'
PWA_SCRIPT = "<script>(()=>{const box=document.createElement('div');box.setAttribute('role','status');box.style.cssText='position:fixed;top:8px;left:50%;transform:translateX(-50%);z-index:9999;background:#263342;color:white;padding:10px;border-radius:8px;max-width:90%;display:none';document.body.append(box);function network(){box.textContent=navigator.onLine?'':'目前離線，請勿重複送出表單。';box.style.display=navigator.onLine?'none':'block';}addEventListener('online',network);addEventListener('offline',network);network();if(!('serviceWorker' in navigator))return;let refreshing=false;let hadController=!!navigator.serviceWorker.controller;navigator.serviceWorker.addEventListener('controllerchange',()=>{if(hadController&&!refreshing){refreshing=true;location.reload();}hadController=true;});navigator.serviceWorker.register('/service-worker.js').then(reg=>{function offer(){if(!reg.waiting||!navigator.serviceWorker.controller)return;const b=document.createElement('button');b.type='button';b.textContent='新版已就緒，儲存工作後點此更新';b.style.cssText='position:fixed;right:12px;top:55px;z-index:9998;padding:10px;background:#2457a6;color:white;border:0;border-radius:8px';b.onclick=()=>reg.waiting&&reg.waiting.postMessage('ACTIVATE_UPDATE');document.body.append(b);}offer();reg.addEventListener('updatefound',()=>{const w=reg.installing;if(w)w.addEventListener('statechange',()=>{if(w.state==='installed')offer();});});}).catch(()=>{});})();</script>"
PWA_WORKER = 'const CACHE = \'relay-public-v1\';\nconst ASSETS = [\'/static/pwa/icon-192.png\',\'/static/pwa/icon-512.png\'];\nself.addEventListener(\'install\', e => {e.waitUntil(caches.open(CACHE).then(c=>c.addAll(ASSETS)));});\nself.addEventListener(\'activate\', e => {e.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>k.startsWith(\'relay-public-\')&&k!==CACHE).map(k=>caches.delete(k)))).then(()=>self.clients.claim()));});\nself.addEventListener(\'message\', e=>{if(e.data===\'ACTIVATE_UPDATE\') self.skipWaiting();});\nself.addEventListener(\'fetch\', e=>{const u=new URL(e.request.url);if(e.request.method!==\'GET\'||u.origin!==self.location.origin)return;\nif(ASSETS.includes(u.pathname)&&!u.search){e.respondWith(caches.open(CACHE).then(c=>c.match(e.request).then(r=>r||fetch(e.request))));return;}\nif(e.request.mode===\'navigate\'){e.respondWith(fetch(e.request,{cache:\'no-store\'}).catch(()=>new Response(\'<!doctype html><html lang="zh-Hant"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>小組接力｜離線</title><body style="font:18px system-ui;padding:24px"><h1>目前無法連線</h1><p>請確認網路後重新整理。私人資料不會儲存在離線快取。</p><a href="/">返回首頁</a></body></html>\',{status:503,headers:{\'Content-Type\':\'text/html; charset=utf-8\',\'Cache-Control\':\'no-store\'}})));}});'
PWA_MANIFEST = {'id': '/', 'name': '小組接力', 'short_name': '小組接力', 'lang': 'zh-Hant', 'start_url': '/', 'scope': '/', 'display': 'standalone', 'background_color': '#ffffff', 'theme_color': '#2457a6', 'icons': [{'src': '/static/pwa/icon-192.png', 'sizes': '192x192', 'type': 'image/png', 'purpose': 'any maskable'}, {'src': '/static/pwa/icon-512.png', 'sizes': '512x512', 'type': 'image/png', 'purpose': 'any maskable'}]}
@app.get('/manifest.webmanifest')
def pwa_manifest():
    return Response(json.dumps(PWA_MANIFEST, ensure_ascii=False), mimetype='application/manifest+json', headers={'Cache-Control':'no-cache'})

@app.get('/service-worker.js')
def pwa_worker():
    return Response(PWA_WORKER, mimetype='application/javascript', headers={'Cache-Control':'no-cache','Service-Worker-Allowed':'/'})
