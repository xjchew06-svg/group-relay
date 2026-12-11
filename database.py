import sqlite3
from pathlib import Path

import psycopg
from psycopg import errors


class Row(dict):
    def __getitem__(self, key):
        if isinstance(key, int):
            key = tuple(self.keys())[key]
        return super().__getitem__(key)

    def __iter__(self):
        return iter(self.values())


def row_factory(cursor):
    if cursor.description is None:
        return tuple
    column_names = [column.name for column in cursor.description]
    column_names = [column.name for column in cursor.description]

    def make_row(values):
        return Row(zip(column_names, values))

    return make_row


class Cursor:
    def __init__(self, cursor):
        self._cursor = cursor

    def fetchone(self):
        return self._cursor.fetchone()

    def fetchall(self):
        return self._cursor.fetchall()

    @property
    def rowcount(self):
        return self._cursor.rowcount

    def close(self):
        self._cursor.close()


class PostgresConnection:
    def __init__(self, database_url):
        self._connection = psycopg.connect(
            database_url,
            row_factory=row_factory,
            connect_timeout=10,
        )
        self.backend = "postgresql"

    def execute(self, query, params=()):
        return Cursor(self._connection.execute(query.replace("?", "%s"), params))

    def executemany(self, query, params):
        cursor = self._connection.cursor()
        try:
            cursor.executemany(query.replace("?", "%s"), params)
        except Exception:
            cursor.close()
            raise
        return Cursor(cursor)

    def close(self):
        self._connection.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        if exc_type is None:
            self._connection.commit()
        else:
            self._connection.rollback()
        self._connection.close()


def database_url_from_environment(environ):
    database_url = environ.get("DATABASE_URL", "").strip()
    if not database_url:
        return None
    if not database_url.startswith(("postgresql://", "postgres://")):
        raise RuntimeError("DATABASE_URL 必須使用 PostgreSQL 連線字串。")
    return database_url


def connect_database(database_url, sqlite_path):
    if database_url:
        return PostgresConnection(database_url)

    connection = sqlite3.connect(sqlite_path)
    connection.execute("PRAGMA foreign_keys = ON")
    connection.row_factory = sqlite3.Row
    return connection


def initialize_postgres(database_url, schema_path):
    if not database_url:
        raise RuntimeError("只有設定 DATABASE_URL 時才能初始化 PostgreSQL。")

    schema = Path(schema_path).read_text(encoding="utf-8")
    with psycopg.connect(database_url, autocommit=True) as connection:
        connection.execute(schema)


def database_info(database_url, sqlite_path):
    if database_url:
        with PostgresConnection(database_url) as connection:
            row = connection.execute(
                """
                SELECT current_database(), inet_server_addr()::text,
                       current_user, version()
                """
            ).fetchone()
        return {
            "backend": "postgresql",
            "database": row["current_database"],
            "server": row["inet_server_addr"] or "unknown",
            "user": row["current_user"],
            "version": row["version"],
        }

    connection = sqlite3.connect(sqlite_path)
    try:
        return {
            "backend": "sqlite",
            "database": str(sqlite_path),
            "server": "local",
            "user": "local",
            "version": connection.execute("SELECT sqlite_version()").fetchone()[0],
        }
    finally:
        connection.close()


IntegrityError = (sqlite3.IntegrityError, errors.IntegrityError)
