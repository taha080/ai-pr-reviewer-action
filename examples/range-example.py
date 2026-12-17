"""Deliberately sloppy ranges — exercises RNG101–RNG105.

Used to dogfood the Python range rules on a real PR.
Do not copy this style.
"""


def explicit_start(stop: int) -> range:
    """Positions with the default 0 start spelled out."""
    return range(0, stop)


def explicit_step(start: int, stop: int) -> range:
    """Positions with the default step of 1 spelled out."""
    return range(start, stop, 1)


def empty_equal_bounds() -> range:
    """A range that starts where it stops, so it is empty."""
    return range(5, 5)


def wrong_direction() -> range:
    """Counting up from 10 to 0, so the range is empty."""
    return range(10, 0)


def zero_step(start: int, stop: int) -> range:
    """A zero step, which raises ValueError immediately."""
    return range(start, stop, 0)


def ends_clean(stop: int) -> range:
    """Positions the direct way."""
    return range(stop)
