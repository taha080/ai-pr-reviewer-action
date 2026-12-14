"""Deliberately sloppy sorting — exercises SRT101–SRT105.

Used to dogfood the Python sorting rules on a real PR.
Do not copy this style.
"""


def ranked_two_passes(names: list[str]) -> list[str]:
    """Rank descending by sorting, then reversing in a second pass."""
    names.sort()
    names.reverse()
    return names


def ranked_twice(names: list[str]) -> list[str]:
    """Rank by sorting an already sorted list a second time."""
    return sorted(sorted(names))


def ranked_reversed(names: list[str]) -> list[str]:
    """Rank descending by reversing the ascending list."""
    return list(reversed(sorted(names)))


def ranked_identity_key(names: list[str]) -> list[str]:
    """Rank with a key function that returns each name unchanged."""
    return sorted(names, key=lambda name: name)


def ranked_sliced(names: list[str]) -> list[str]:
    """Rank descending by slicing the ascending list backwards."""
    return sorted(names)[::-1]


def ranked_clean(names: list[str]) -> list[str]:
    """Rank descending the direct way."""
    return sorted(names, reverse=True)
