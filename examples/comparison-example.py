"""Deliberately sloppy comparisons — exercises CMP101–CMP105.

Used to dogfood the Python comparison rules on a real PR.
Do not copy this style.
"""


def is_pending(status: str) -> bool:
    """Return True when the status is not done."""
    return not (status == "done")


def is_success(code: int) -> bool:
    """Return True for a success code."""
    return code == 200 or code == 201


def is_not_success(code: int) -> bool:
    """Return True when the code is not a success code."""
    return code != 200 and code != 201


def in_range(value: int, low: int, high: int) -> bool:
    """Return True when the value sits inside the range."""
    return low < value and value < high


def is_both(code: int) -> bool:
    """Return True when the code is two codes at once."""
    return code == 200 and code == 404


def add(a: int, b: int) -> int:
    """Add two numbers."""
    return a + b
