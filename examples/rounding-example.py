"""Deliberately sloppy rounding use — exercises RND101–RND105.

Used to dogfood the Python rounding rules on a real PR.
Do not copy this style.
"""


def missing_value() -> int:
    """A round with no arguments, which raises TypeError."""
    return round()


def zero_places(price: float) -> float:
    """Rounding to zero places spelled out."""
    return round(price, 0)


def double_abs(change: float) -> float:
    """Taking the absolute value twice."""
    return abs(abs(change))


def literal_abs() -> int:
    """Absolute value of a literal, already known."""
    return abs(-5)


def double_round(price: float) -> int:
    """Rounding a whole number a second time."""
    return round(round(price))


def value_clean(price: float, change: float) -> tuple:
    """Rounding and absolute value the direct way."""
    return round(price, 2), abs(change)
