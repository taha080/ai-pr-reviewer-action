"""Deliberately sloppy booleans — exercises BOL101–BOL105.

Used to dogfood the Python boolean rules on a real PR.
Do not copy this style.
"""


def is_ready(value: bool) -> bool:
    """Return True when the value is exactly True."""
    return value is True


def label(value: bool) -> str:
    """Return a label for the value."""
    if bool(value):
        return "yes"
    return "no"


def truthy(value: object) -> bool:
    """Return the value double-negated."""
    return not not value


def both(value: bool) -> bool:
    """Return the value anded with True."""
    return value and True


def always(value: bool) -> bool:
    """Return the value ored with True."""
    return value or True


def negated(value: bool) -> bool:
    """Return the negated value."""
    return not value
