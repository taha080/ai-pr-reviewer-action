"""Deliberately sloppy exception handling — exercises EXC101–EXC105.

Used to dogfood the Python exception-design rules on a real PR.
Do not copy this style.
"""


def require_name(name: str) -> str:
    """Require a non-empty name."""
    if not name:
        raise Exception("name is required")
    return name


def parse_count(text: str) -> int:
    """Parse a count, re-raising without handling anything."""
    try:
        value = int(text)
    except ValueError:
        raise
    return value


def run_job() -> str:
    """Run a job whose finally block swallows the outcome."""
    result = "work"
    try:
        result = "work"
    finally:
        return "cleanup"
    return result


def render_page() -> str:
    """Render a page that is not implemented yet."""
    raise NotImplemented


def parse_port(text: str) -> int:
    """Parse a port, catching the same error twice."""
    try:
        value = int(text)
    except ValueError:
        value = 0
    except ValueError:
        value = -1
    return value


def parse_clean(text: str) -> int:
    """Parse an integer the clean way."""
    try:
        value = int(text)
    except ValueError:
        value = 0
    return value
