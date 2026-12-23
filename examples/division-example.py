"""Deliberately sloppy division use — exercises DIV101–DIV105.

Used to dogfood the Python division rules on a real PR.
Do not copy this style.
"""


def divide_by_zero(total: float) -> float:
    """Dividing by a literal zero, which raises ZeroDivisionError."""
    return total / 0


def divmod_missing_divisor(total: int) -> tuple:
    """A divmod with one argument, which raises TypeError."""
    return divmod(total)


def truncated_average(total: int, count: int) -> int:
    """Truncating a float division instead of floor-dividing."""
    return int(total / count)


def quotient_and_remainder(total: int, count: int) -> tuple:
    """Spelling out the pair divmod already returns."""
    return total // count, total % count


def self_remainder(total: int) -> int:
    """A remainder of a value by itself, always zero."""
    return total % total


def value_clean(total: int, count: int) -> tuple:
    """Quotient and remainder the direct way."""
    return divmod(total, count)
