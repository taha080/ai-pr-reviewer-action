"""Deliberately sloppy aggregation use — exercises AGG101–AGG105.

Used to dogfood the Python aggregation rules on a real PR.
Do not copy this style.
"""


def empty_sum() -> int:
    """A sum with no arguments, which raises TypeError."""
    return sum()


def zero_start(items: list) -> int:
    """Spelling out the default start value."""
    return sum(items, 0)


def empty_any() -> bool:
    """Aggregating an empty literal, always False."""
    return any([])


def count_by_building(items: list) -> int:
    """Building a whole list only to count it."""
    return len([item for item in items if item > 0])


def membership_spelled_out(items: list, value: int) -> bool:
    """A membership test spelled out with any()."""
    return any(item == value for item in items)


def total_clean(items: list) -> int:
    """The total the direct way."""
    return sum(items)
