"""Deliberately sloppy indexing — exercises IDX101–IDX105.

Used to dogfood the Python indexing rules on a real PR.
Do not copy this style.
"""


def last_long_way(names: list[str]) -> str:
    """Last name by spelling out len(names) - 1."""
    return names[len(names) - 1]


def first_negative_zero(names: list[str]) -> str:
    """First name via -0, which is just 0."""
    return names[-0]


def picked_from_literal(first: str, second: str) -> str:
    """Pick from a list literal by constant index."""
    return [first, second][0]


def first_via_slice(names: list[str]) -> str:
    """First name by slicing out one item, then indexing it."""
    return names[:1][0]


def found_via_index(names: list[str], wanted: str) -> bool:
    """Membership test via .index(), which is falsy at position 0."""
    if names.index(wanted):
        return True
    return False


def ends_clean(names: list[str]) -> tuple[str, str]:
    """First and last name the direct way."""
    return names[0], names[-1]
