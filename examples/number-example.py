"""Deliberately sloppy numbers — exercises NUM101–NUM105.

Used to dogfood the Python number rules on a real PR.
Do not copy this style.
"""


def add_zero(value: int) -> int:
    """Return the value plus nothing."""
    return value + 0


def scale_to_zero(value: int) -> int:
    """Return the value scaled away."""
    return value * 0


def plus_value(value: int) -> int:
    """Return the value with a unary plus."""
    return +value


def never_negative(value: int) -> bool:
    """Return True when the absolute value is not negative."""
    return abs(value) >= 0


def is_tenth(value: float) -> bool:
    """Return True when the value is exactly one tenth."""
    return value == 0.1


def add(a: int, b: int) -> int:
    """Add two numbers."""
    return a + b
