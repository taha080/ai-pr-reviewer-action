"""Deliberately sloppy context-manager use — exercises CM101–CM105.

Used to dogfood the Python context-manager rules on a real PR.
Do not copy this style.
"""


def hold_lock(lock: object) -> None:
    """Hold a lock and do nothing with it."""
    with lock:
        pass


def open_unused(path: str) -> str:
    """Open a file and never read it."""
    with open(path, encoding="utf-8") as handle:
        result = "opened"
    return result


def read_both(first: str, second: str) -> str:
    """Read two files with nested with statements."""
    with open(first, encoding="utf-8") as one:
        with open(second, encoding="utf-8") as two:
            data = one.read() + two.read()
    return data


def enter_by_hand(lock: object) -> None:
    """Enter a lock by hand instead of using with."""
    lock.__enter__()
    work()


def read_many(paths: list) -> list:
    """Reopen a file once per path."""
    rows = []
    for path in paths:
        with open(path, encoding="utf-8") as handle:
            rows.append(handle.read())
    return rows


def read_merged(first: str, second: str) -> str:
    """Read two files with one with statement."""
    with open(first, encoding="utf-8") as one, open(second, encoding="utf-8") as two:
        data = one.read() + two.read()
    return data
