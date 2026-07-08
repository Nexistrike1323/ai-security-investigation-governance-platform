from __future__ import annotations

import sqlite3
from collections.abc import Iterator

from app.core.config import get_settings
from app.db.schema import SCHEMA_STATEMENTS


def get_connection() -> sqlite3.Connection:
    settings = get_settings()
    settings.database_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(settings.database_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def get_db() -> Iterator[sqlite3.Connection]:
    conn = get_connection()
    try:
        yield conn
    finally:
        conn.close()


def init_db() -> None:
    from app.db.seed import seed_database

    conn = get_connection()
    try:
        for statement in SCHEMA_STATEMENTS:
            conn.execute(statement)
        seed_database(conn)
        conn.commit()
    finally:
        conn.close()


def row_to_dict(row: sqlite3.Row | None) -> dict | None:
    if row is None:
        return None
    return {key: row[key] for key in row.keys()}
