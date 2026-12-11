import calendar
import hashlib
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
    abort,
    flash,
    jsonify,
    redirect,
    render_template_string,
    request,
    session,
    url_for,
)
from flask_wtf.csrf import CSRFProtect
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
        """,
        (project_id, user_id),
    ).fetchone()


def require_project_membership(db, project_id):
    membership = get_project_membership(db, project_id, session["user_id"])
    if membership is None:
        abort(404)
    return membership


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
        return redirect(next_url)
    return redirect(url_for("personal_dashboard"))


def initialize_sqlite():
    with closing(connect_db()) as db, db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS projects (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL
            )
        """)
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
                                {% if current_member_id == meeting.organizer_id %}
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
        taskList.querySelector("form")?.contains(document.activeElement);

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
            taskList.querySelector("form")?.contains(document.activeElement);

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
    <h2>專案成員</h2>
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
        <section class="meeting-card">
            <h3>{{ meeting.title }}</h3>
            <p>發起人：{{ meeting.organizer_name }}</p>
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
                    {% if current_member_id in meeting.participant_ids %}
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
                    {% elif current_member_id == meeting.organizer_id %}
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
            <section class="meeting-card">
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
<header class="relay-nav"><a href="{{ url_for('home') }}"><strong>小組接力</strong></a><nav aria-label="帳號"><a href="{{ url_for('login') }}">登入</a><a class="relay-cta" href="{{ url_for('register') }}">註冊</a></nav></header>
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

    {% if not projects %}
        <section class="dashboard-card empty-state" data-dashboard-card="empty">
            <h2>開始建立你的第一個專案</h2>
            <p>建立專案後，就能在這裡查看進度、任務與三日內行程。</p>
            <a class="button-link" href="{{ url_for('create_project') }}">建立專案</a>
        </section>
    {% else %}
        <main class="dashboard-grid">
            <section class="dashboard-card" data-dashboard-card="projects">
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

            <section class="dashboard-card" data-dashboard-card="tasks">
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
                                        {{ task.project_name }}｜{{ task.due_label }}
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
                                        {{ task.project_name }}｜{{ task.due_label }}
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
                                        ＋{{ day_items|length }} 項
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
            {% set selected_items = events_by_day.get(selected_day.isoformat(), []) %}
            {% if selected_items %}
                <ul>
                    {% for item in selected_items %}
                        <li data-kind="{{ item.kind }}" class="calendar-item"
                            id="calendar-item-{{ item.kind }}-{{ item.id }}"
                            data-calendar-item-kind="{{ item.kind }}"
                            data-calendar-item-id="{{ item.id }}"
                            tabindex="-1">
                            {{ show_item(item) }}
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
               meetings.status, meetings.finalized_slot_id,
               members.name AS organizer_name
        FROM meetings
        JOIN members ON members.id = meetings.organizer_id
        WHERE meetings.project_id = ?
        ORDER BY meetings.id DESC
        """,
        (project_id,),
    ).fetchall()

    open_meetings = []
    finalized_meetings = []
    for meeting in meeting_rows:
        participants = db.execute(
            """
            SELECT members.id, members.name
            FROM meeting_participants
            JOIN members ON members.id = meeting_participants.member_id
            WHERE meeting_participants.meeting_id = ?
            ORDER BY members.id
            """,
            (meeting["id"],),
        ).fetchall()
        slots = db.execute(
            """
            SELECT id, starts_at, ends_at
            FROM meeting_slots
            WHERE meeting_id = ?
            """,
            (meeting["id"],),
        ).fetchall()

        slot_views = []
        for slot in slots:
            response_rows = db.execute(
                """
                SELECT member_id, answer
                FROM meeting_responses
                WHERE slot_id = ?
                """,
                (slot["id"],),
            ).fetchall()
            answers = {row["member_id"]: row["answer"] for row in response_rows}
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
        "SELECT id FROM members WHERE id = ? AND project_id = ?",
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
               tasks.return_reason,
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
    tasks = db.execute(task_query, task_params).fetchall()
    return task_counts, tasks


def render_task_list(tasks, active_members, current_member_id):
    return render_template_string(
        TASK_LIST_TEMPLATE,
        tasks=tasks,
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
        WHERE members.project_id = ?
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
*{box-sizing:border-box}body{margin:0;background:#fafafa;color:#262626;font:16px/1.6 system-ui,sans-serif}main{max-width:1040px;margin:auto;padding:20px}h1{font-size:clamp(32px,5vw,54px);line-height:1.2;margin:12px 0}p{color:#626262}.hero{display:grid;grid-template-columns:1fr 1fr;gap:40px;align-items:center;padding:48px 0}.sample{background:white;border:1px solid #ddd;border-radius:12px;padding:24px}.sample p{border-top:1px solid #eee;padding-top:10px}.progress{height:6px;background:#eee;border-radius:6px;overflow:hidden}.progress span{display:block;width:75%;height:100%;background:#525252}.features{display:grid;grid-template-columns:repeat(4,1fr);gap:20px;border-top:1px solid #ddd;padding:24px 0}.features p{font-size:14px}@media(max-width:650px){.hero{grid-template-columns:1fr;gap:24px;padding:24px 0}.features{grid-template-columns:1fr 1fr}}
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
            FROM project_invitations JOIN projects ON projects.id = project_invitations.project_id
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
                "SELECT id, password_hash, theme FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        if user is None or not check_password_hash(user[1], password):
            field_errors["password"] = "帳號或密碼不正確。"
        else:
            next_url = session.get("_next", "")
            session.clear()
            session["user_id"] = user[0]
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


@app.post("/logout")
@login_required
def logout():
    session.clear()
    return redirect(url_for("home"))


def format_dashboard_date(value):
    due_date = date.fromisoformat(value)
    today = date.today()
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
        JOIN projects ON projects.id = project_memberships.project_id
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
        JOIN projects ON projects.id = project_memberships.project_id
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

    today = date.today()
    schedule_end = today + timedelta(days=3)
    upcoming_items = []
    deadline_rows = db.execute(
        """
        SELECT tasks.id, tasks.title, tasks.due_date, tasks.due_time,
               projects.id AS project_id, projects.name AS project_name
        FROM project_memberships
        JOIN projects ON projects.id = project_memberships.project_id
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
        JOIN projects ON projects.id = project_memberships.project_id
        JOIN meetings ON meetings.project_id = project_memberships.project_id
        JOIN meeting_slots
            ON meeting_slots.id = meetings.finalized_slot_id
            AND meeting_slots.meeting_id = meetings.id
        WHERE project_memberships.user_id = ?
            AND meetings.status = '已定案'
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
    return {
        "projects": projects,
        "progress_project": progress_project,
        "owned_tasks": owned_tasks,
        "review_tasks": review_tasks,
        "upcoming_items": upcoming_items,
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
            JOIN projects ON projects.id = project_memberships.project_id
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
        membership = require_project_membership(db, project_id)
        if membership[1] != "owner":
            abort(403)

        member = db.execute(
            """
            SELECT id FROM members
            WHERE id = ? AND project_id = ?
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
            JOIN projects ON projects.id = project_invitations.project_id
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
        ),
        completed_count=task_counts["completed"],
        total_count=task_counts["total"],
    )


def parse_calendar_month(month_value):
    if month_value:
        try:
            month_start = date.fromisoformat(month_value + "-01")
        except ValueError:
            abort(400, description="月份格式應為 YYYY-MM。")
        if month_start.strftime("%Y-%m") != month_value:
            abort(400, description="月份格式應為 YYYY-MM。")
    else:
        today = date.today()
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
        "SELECT id FROM members WHERE id = ? AND project_id = ?",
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
        task_query += " AND (tasks.owner_id = ? OR tasks.owner_id IS NULL)"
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
        WHERE meetings.project_id = ?
            AND meetings.status = '已定案'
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
            "time_text": task["due_time"] or "日期",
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
        WHERE calendar_events.project_id = ?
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
            AND tasks.status = '已取消'
    """
    params = [project_id]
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
            WHERE project_id = ?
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
                    WHERE id = ? AND project_id = ?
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
                date.today().isoformat()
                if date.today().strftime("%Y-%m") == month_value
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
                    WHERE id = ? AND project_id = ?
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
        membership = require_project_membership(db, project_id)
        item = db.execute(
            """
            SELECT id, created_by
            FROM calendar_events
            WHERE id = ? AND project_id = ?
            """,
            (item_id, project_id),
        ).fetchone()
        if item is None:
            abort(404)
        if not calendar_can_manage_event(db, project_id, membership, item):
            abort(403)
        db.execute(
            "DELETE FROM calendar_events WHERE id = ? AND project_id = ?",
            (item_id, project_id),
        )

    return redirect_to_calendar(project_id, month, member_id, day)


@app.post("/projects/<int:project_id>/calendar/tasks/<int:task_id>/cancel")
@login_required
def cancel_calendar_task(project_id, task_id):
    month = request.form.get("month", "").strip()
    member_id = request.form.get("member_id", "").strip()
    day = request.form.get("day", "").strip() or None
    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()

    with closing(connect_db()) as db, db:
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

    return redirect_to_calendar(project_id, month, member_id, day)


@app.post("/projects/<int:project_id>/calendar/tasks/<int:task_id>/restore")
@login_required
def restore_calendar_task(project_id, task_id):
    month = request.form.get("month", "").strip()
    member_id = request.form.get("member_id", "").strip()
    day = request.form.get("day", "").strip() or None

    with closing(connect_db()) as db, db:
        membership = require_project_membership(db, project_id)
        task = db.execute(
            """
            SELECT id, status, owner_id, previous_status
            FROM tasks
            WHERE id = ? AND project_id = ? AND status = '已取消'
            """,
            (task_id, project_id),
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
            SET status = ?, previous_status = NULL,
                cancelled_at = NULL, cancelled_by = NULL
            WHERE id = ? AND project_id = ?
            """,
            (task["previous_status"], task_id, project_id),
        )

    return redirect_to_calendar(project_id, month, member_id, day)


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
            INSERT INTO meetings (project_id, title, organizer_id)
            VALUES (?, ?, ?)
            RETURNING id
            """,
            (project_id, title, organizer_id),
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
            "SELECT project_id, status FROM meetings WHERE id = ?",
            (meeting_id,),
        ).fetchone()
        if meeting is None:
            abort(404)
        project_id, status = meeting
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

@app.after_request
def add_phase2_interactions(response):
    if response.mimetype == "text/html" and not response.direct_passthrough:
        html = response.get_data(as_text=True)
        html = re.sub(r'(<form\b[^>]*\bmethod=["\']post["\'][^>]*>)',
                      lambda m: m.group(1) + '<input type="hidden" name="operation_token" value="' + secrets.token_hex(16) + '">',
                      html, flags=re.IGNORECASE)
        html = html.replace("</head>", RELAY_DESIGN + RELAY_PHASE2B + "</head>", 1)
        if "</body>" in html:
            response.set_data(html.replace("</body>", PHASE2_SCRIPT + "</body>", 1))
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
            WHERE id = ?
            """,
            (meeting_id,),
        ).fetchone()
        if meeting is None:
            abort(404)
        project_id, organizer_id, status = meeting
        membership = require_project_membership(db, project_id)
        if status != "徵求回覆":
            abort(400, description="這場會議已經定案。")
        if membership[0] != organizer_id:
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
                AND meeting_responses.member_id IS NULL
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