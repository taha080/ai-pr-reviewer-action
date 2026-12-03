"""Deliberately sloppy conditionals — exercises CND101–CND105.

Used to dogfood the Python conditional rules on a real PR.
Do not copy this style.
"""


def pick(value: int, ready: bool) -> int:
    """Return the value either way."""
    return value if ready else value


def is_ready(ready: bool) -> bool:
    """Return True when ready."""
    if ready:
        return True
    else:
        return False


def check_ready(ready: bool) -> bool:
    """Return True when ready."""
    if ready:
        flag = True
    else:
        flag = False
    return flag


def label(ready: bool) -> str:
    """Return the label for the state."""
    result = "no"
    if ready:
        result = "yes"
    else:
        pass
    return result


def waiting_label(ready: bool) -> str:
    """Return the label for the state."""
    result = "no"
    if ready:
        pass
    else:
        result = "yes"
    return result


def add(a: int, b: int) -> int:
    """Add two numbers."""
    return a + b
