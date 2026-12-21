"""Deliberately sloppy length use — exercises LEN101–LEN105.

Used to dogfood the Python length rules on a real PR.
Do not copy this style.
"""


def missing_size() -> int:
    """A len with no arguments, which raises TypeError."""
    return len()


def never_negative(items: list) -> bool:
    """A length test that is always true."""
    return len(items) >= 0


def literal_size() -> int:
    """Measuring a literal whose length is already known."""
    return len([1, 2, 3])


def counted_truth(items: list) -> bool:
    """Counting everything only to ask whether anything is there."""
    return bool(len(items))


def sorted_size(items: list) -> int:
    """Sorting everything only to count it."""
    return len(sorted(items))


def size_clean(items: list) -> int:
    """The length the direct way."""
    return len(items)
