"""Deliberately sloppy object calls — exercises OBJ101–OBJ105.

Used to dogfood the Python object identity/representation rules on a
real PR. Do not copy this style.
"""


def missing_value() -> int:
    """An id call with no argument, which raises TypeError."""
    return id()


def unhashable_value() -> int:
    """A hash call on a list literal, which raises TypeError."""
    return hash([1, 2])


def double_repr(value: object) -> str:
    """A repr of a repr, which adds an extra layer of quotes."""
    return repr(repr(value))


def same_object(left: object, right: object) -> bool:
    """An identity check spelled out through id comparisons."""
    return id(left) == id(right)


def text_hex() -> str:
    """A hex call on a string literal, which raises TypeError."""
    return hex("255")


def value_clean(value: object) -> str:
    """A plain repr call, the direct way."""
    return repr(value)
