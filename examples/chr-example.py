"""Deliberately sloppy chr/ord calls — exercises CHR101–CHR105.

Used to dogfood the Python chr/ord rules on a real PR.
Do not copy this style.
"""


def two_args() -> str:
    """A chr call with two arguments, which raises TypeError."""
    return chr(65, 66)


def code_point_too_big() -> str:
    """A chr call past the last code point, raising ValueError."""
    return chr(1114112)


def two_chars() -> int:
    """An ord call on two characters, which raises TypeError."""
    return ord("ab")


def round_trip(value: str) -> str:
    """A chr call on ord, which converts there and back again."""
    return chr(ord(value))


def string_source() -> str:
    """A chr call on a string literal, which raises TypeError."""
    return chr("A")


def value_clean() -> str:
    """A plain chr call with a code point, the direct way."""
    return chr(65)
