"""Deliberately sloppy sets — exercises SET101–SET105.

Used to dogfood the Python set rules on a real PR.
Do not copy this style.
"""


def empty_tags() -> set[str]:
    """Return an empty tag set."""
    tags = set([])
    return tags


def default_tags() -> set[str]:
    """Return the default tags."""
    tags = set(["new", "hot"])
    return tags


def copy_tags(tags: set[str]) -> set[str]:
    """Copy the tags."""
    copied = {tag for tag in tags}
    return copied


def add_tag(tags: set[str], tag: str) -> set[str]:
    """Add one tag."""
    tags = tags | {tag}
    return tags


def drop_tag(tags: set[str], tag: str) -> set[str]:
    """Drop one tag."""
    if tag in tags:
        tags.remove(tag)
    return tags


def add(a: int, b: int) -> int:
    """Add two numbers."""
    return a + b
