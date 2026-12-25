"""Deliberately sloppy conversion use — exercises CNV101–CNV105.

Used to dogfood the Python conversion rules on a real PR.
Do not copy this style.
"""


def too_many_arguments(text: str, extra: int) -> int:
    """An int conversion with three arguments, which raises TypeError."""
    return int(text, 10, extra)


def bad_number_text() -> int:
    """An int conversion of text that is not a number."""
    return int("not-a-number")


def double_conversion(value: str) -> int:
    """An int conversion of a value that is already converted."""
    return int(int(value))


def empty_flag() -> bool:
    """A bool conversion of an empty list, which is always False."""
    return bool([])


def known_text() -> str:
    """A str conversion of a numeric literal with a known result."""
    return str(42)


def value_clean(text: str) -> int:
    """Hex text converted the direct way."""
    return int(text, 16)
