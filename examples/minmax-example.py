"""Deliberately sloppy min/max use — exercises MMX101–MMX105.

Used to dogfood the Python min/max rules on a real PR.
Do not copy this style.
"""


def empty_min() -> int:
    """A min with no arguments, which raises TypeError."""
    return min()


def same_value(value: int) -> int:
    """The same value passed twice."""
    return max(value, value)


def sorted_first(items: list) -> int:
    """Sorting everything only to read the smallest value."""
    return min(sorted(items))


def identity_key(items: list) -> int:
    """An identity key that changes nothing."""
    return max(items, key=lambda item: item)


def default_two_args(first: int, second: int) -> int:
    """A default with two arguments, which raises TypeError."""
    return min(first, second, default=0)


def ends_clean(items: list) -> int:
    """The smallest value the direct way."""
    return min(items, default=0)
