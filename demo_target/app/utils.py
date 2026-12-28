import re

_REPORT_NAME = re.compile(r"[a-z0-9_]{1,32}\.txt")


def is_safe_report_name(name: str) -> bool:
    """Only plain lowercase file names like 'daily.txt' (no separators, no '..')."""
    return bool(_REPORT_NAME.fullmatch(name))
