"""Deliberately sloppy tuples — exercises TUP101–TUP105.

Used to dogfood the Python tuple rules on a real PR.
Do not copy this style.
"""


def empty() -> tuple:
    """Return an empty tuple."""
    return tuple()


def pair() -> tuple:
    """Return a pair."""
    return tuple([1, 2])


def frozen(items: list) -> tuple:
    """Return a tuple copy of the items."""
    return tuple(item for item in items)


def extend(items: tuple, extra: object) -> tuple:
    """Return the items with one extra element."""
    items = items + (extra,)
    return items


def middle(first: int, second: int, third: int) -> int:
    """Return the middle value."""
    return (first, second, third)[1]


def joined(first: tuple, second: tuple) -> tuple:
    """Return the two tuples joined."""
    return first + second
