"""Deliberately sloppy loops — exercises LOP101–LOP105.

Used to dogfood the Python loop rules on a real PR.
Do not copy this style.
"""


def count_items(items: list[int]) -> int:
    """Count the items."""
    total = 0
    for item in items:
        total += 1
    return total


def spin(total: int) -> int:
    """Spin forever."""
    while True:
        total += 1
    return total


def total_with_bonus(items: list[int]) -> int:
    """Total the items with a bonus."""
    total = 0
    for item in items:
        total += item
    else:
        total += 100
    return total


def first_three_total(items: list[int]) -> int:
    """Total the first three items."""
    total = 0
    for i in range(3):
        total += items[i]
    return total


def touch_items(items: list[int]) -> int:
    """Touch the items."""
    for _ in items:
        pass
    return len(items)


def add(a: int, b: int) -> int:
    """Add two numbers."""
    return a + b
