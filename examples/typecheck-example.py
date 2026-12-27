"""Deliberately sloppy type checks — exercises TYC101–TYC105.

Used to dogfood the Python type-check rules on a real PR.
Do not copy this style.
"""


def missing_class(value: object) -> bool:
    """An isinstance call with one argument, which raises TypeError."""
    return isinstance(value)


def numeric_class(value: object) -> bool:
    """An isinstance call whose class argument is not a type."""
    return isinstance(value, 123)


def empty_classes(value: object) -> bool:
    """An isinstance call against an empty tuple, always False."""
    return isinstance(value, ())


def duplicate_classes(value: object) -> bool:
    """An isinstance tuple listing the same class twice."""
    return isinstance(value, (int, str, int))


def any_object(value: object) -> bool:
    """An isinstance check against object, always True."""
    return isinstance(value, object)


def value_clean(value: object) -> bool:
    """A plain isinstance check, the direct way."""
    return isinstance(value, str)
