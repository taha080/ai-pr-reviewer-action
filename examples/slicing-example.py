"""Deliberately sloppy slicing — exercises SLC101–SLC105.

Used to dogfood the Python slicing rules on a real PR.
Do not copy this style.
"""


def copied_long_way(names: list[str]) -> list[str]:
    """Copy by spelling out the full length as the stop bound."""
    return names[:len(names)]


def copied_double_reverse(names: list[str]) -> list[str]:
    """Copy by reversing twice, which cancels out."""
    return names[::-1][::-1]


def copied_twice(names: list[str]) -> list[str]:
    """Copy a fresh copy a second time."""
    return names[:][:]


def copied_negative_zero(names: list[str]) -> list[str]:
    """Slice from -0, which is just the start."""
    return names[-0:]


def copied_step_one(names: list[str]) -> list[str]:
    """Copy with an explicit step of one."""
    return names[::1]


def copied_clean(names: list[str]) -> list[str]:
    """Copy the direct way."""
    return names[:]
