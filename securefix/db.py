"""MySQL connection helper. Empty credentials keep history unavailable."""

from __future__ import annotations

from securefix.store import DatabaseUnavailable, mysql_configured


def get_connection(settings):
    if not mysql_configured(settings):
        raise DatabaseUnavailable("MySQL is not configured.")
    try:
        import pymysql
    except ImportError as exc:
        raise DatabaseUnavailable("The MySQL driver is not installed.") from exc
    try:
        return pymysql.connect(
            host=settings.mysql_host,
            port=int(settings.mysql_port),
            user=settings.mysql_user,
            password=settings.mysql_password,
            database=settings.mysql_database,
            charset="utf8mb4",
            autocommit=False,
        )
    except Exception as exc:
        raise DatabaseUnavailable("MySQL is unavailable.") from exc
