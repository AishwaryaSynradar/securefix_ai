import sqlite3

SCHEMA = """
CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL);
"""
SEED = [("alice", "alice@example.com"), ("bob", "bob@example.com")]


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    conn.executemany("INSERT INTO users (name, email) VALUES (?, ?)", SEED)
    return conn


def find_user(conn, name):
    query = f"SELECT id, name, email FROM users WHERE name = '{name}'"
    row = conn.execute(query).fetchone()
    return dict(row) if row else None
