CREATE TABLE IF NOT EXISTS projects (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS members (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id BIGINT NOT NULL REFERENCES projects(id),
    name TEXT NOT NULL,
    group_name TEXT NOT NULL,
    skills TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tasks (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id BIGINT NOT NULL REFERENCES projects(id),
    title TEXT NOT NULL,
    due_date TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT '待認領',
    owner_id BIGINT REFERENCES members(id),
    submission_url TEXT,
    reviewer_id BIGINT REFERENCES members(id),
    return_reason TEXT,
    due_time TEXT,
    cancelled_at TEXT,
    cancelled_by BIGINT REFERENCES members(id),
    previous_status TEXT
);

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS due_time TEXT;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS cancelled_at TEXT;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS cancelled_by BIGINT REFERENCES members(id);
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS previous_status TEXT;

CREATE TABLE IF NOT EXISTS calendar_events (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id BIGINT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    event_date TEXT NOT NULL,
    is_all_day INTEGER NOT NULL DEFAULT 1 CHECK (is_all_day IN (0, 1)),
    starts_at TEXT,
    ends_at TEXT,
    created_by BIGINT NOT NULL REFERENCES members(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS calendar_events_project_date_idx
    ON calendar_events(project_id, event_date, starts_at);

CREATE TABLE IF NOT EXISTS meetings (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id BIGINT NOT NULL REFERENCES projects(id),
    title TEXT NOT NULL,
    organizer_id BIGINT NOT NULL REFERENCES members(id),
    status TEXT NOT NULL DEFAULT '徵求回覆',
    finalized_slot_id BIGINT
);

CREATE TABLE IF NOT EXISTS meeting_participants (
    meeting_id BIGINT NOT NULL REFERENCES meetings(id),
    member_id BIGINT NOT NULL REFERENCES members(id),
    PRIMARY KEY (meeting_id, member_id)
);

CREATE TABLE IF NOT EXISTS meeting_slots (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    meeting_id BIGINT NOT NULL REFERENCES meetings(id),
    starts_at TEXT NOT NULL,
    ends_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS meeting_responses (
    slot_id BIGINT NOT NULL REFERENCES meeting_slots(id),
    member_id BIGINT NOT NULL REFERENCES members(id),
    answer TEXT NOT NULL CHECK (answer IN ('可以', '勉強可以', '不行')),
    PRIMARY KEY (slot_id, member_id)
);

CREATE TABLE IF NOT EXISTS users (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    theme TEXT NOT NULL DEFAULT 'blue'
);

ALTER TABLE users ADD COLUMN IF NOT EXISTS theme TEXT NOT NULL DEFAULT 'blue';

CREATE TABLE IF NOT EXISTS project_memberships (
    project_id BIGINT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    member_id BIGINT NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('owner', 'member')),
    PRIMARY KEY (project_id, user_id),
    UNIQUE (project_id, member_id)
);

CREATE TABLE IF NOT EXISTS project_invitations (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    project_id BIGINT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    member_id BIGINT NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    created_by BIGINT NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    accepted_by BIGINT REFERENCES users(id),
    accepted_at TEXT,
    revoked_at TEXT
);

CREATE INDEX IF NOT EXISTS project_memberships_user_idx
    ON project_memberships(user_id, project_id);

CREATE INDEX IF NOT EXISTS project_invitations_project_idx
    ON project_invitations(project_id, member_id, expires_at);


CREATE TABLE IF NOT EXISTS operation_receipts (
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    route TEXT NOT NULL,
    token TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (user_id, route, token)
);

ALTER TABLE members ADD COLUMN IF NOT EXISTS removed_at TEXT;
ALTER TABLE members ADD COLUMN IF NOT EXISTS removed_user_id BIGINT;
ALTER TABLE members ADD COLUMN IF NOT EXISTS removal_history TEXT;

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS progress_percent INTEGER NOT NULL DEFAULT 0 CHECK (progress_percent BETWEEN 0 AND 100);
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS work_state TEXT NOT NULL DEFAULT '正常進行';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS progress_done TEXT NOT NULL DEFAULT '';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS progress_next TEXT NOT NULL DEFAULT '';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS progress_note TEXT NOT NULL DEFAULT '';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS progress_updated_at TEXT;
CREATE TABLE IF NOT EXISTS task_progress_history (
 id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 task_id BIGINT NOT NULL REFERENCES tasks(id), member_id BIGINT NOT NULL REFERENCES members(id),
 progress_percent INTEGER NOT NULL, work_state TEXT NOT NULL, progress_done TEXT NOT NULL,
 progress_next TEXT NOT NULL, progress_note TEXT NOT NULL, created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS personal_calendar_items (
 id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 kind TEXT NOT NULL CHECK(kind IN ('todo','schedule')), title TEXT NOT NULL,
 event_date TEXT NOT NULL, event_time TEXT, completed INTEGER NOT NULL DEFAULT 0 CHECK(completed IN (0,1)), deleted_at TEXT
);

ALTER TABLE calendar_events ADD COLUMN IF NOT EXISTS deleted_at TEXT;
ALTER TABLE meetings ADD COLUMN IF NOT EXISTS deleted_at TEXT;

ALTER TABLE meetings ADD COLUMN IF NOT EXISTS vote_deadline TEXT;

ALTER TABLE projects ADD COLUMN IF NOT EXISTS deleted_at TEXT;

ALTER TABLE users ADD COLUMN IF NOT EXISTS verified_email TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS users_verified_email_idx ON users(verified_email);
CREATE TABLE IF NOT EXISTS recovery_tokens (
 token_hash TEXT PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 purpose TEXT NOT NULL, email TEXT NOT NULL, expires_at TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS recovery_limits (scope TEXT PRIMARY KEY, next_at TEXT NOT NULL);

ALTER TABLE users ADD COLUMN IF NOT EXISTS session_version INTEGER NOT NULL DEFAULT 0;
