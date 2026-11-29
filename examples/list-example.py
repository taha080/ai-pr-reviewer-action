"""Deliberately sloppy list handling \u2014 exercises LST101\u2013LST105.

Used to dogfood the Python list rules on a real PR.
Do not copy this style.
"""


def empty_items() -> list[int]:
    """Return an empty list of items."""
    items = list()
    return items


def copied_items(items: list[int]) -> list[int]:
    """Return a copy of the items."""
    return [item for item in items]


def with_extra(items: list[int], extra: int) -> list[int]:
    """Return the items with the extra value added."""
    items = items + [extra]
    return items


def smallest_item(items: list[int]) -> int:
    """Return the smallest item."""
    return sorted(items)[0]


def has_item(items: list[int], value: int) -> bool:
    """Return True when the value is in the items."""
    return items.count(value) > 0


def add(a: int, b: int) -> int:
    """Add two numbers."""
    return a + b
