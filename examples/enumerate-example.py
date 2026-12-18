"""Deliberately sloppy enumerate/zip use — exercises ENM101–ENM105.

Used to dogfood the Python enumerate/zip rules on a real PR.
Do not copy this style.
"""


def explicit_start(items: list) -> list:
    """Pairs with the default start of 0 spelled out."""
    return [(index, item) for index, item in enumerate(items, start=0)]


def enumerate_range(stop: int) -> list:
    """Pairs where the index and the value are the same count."""
    return [(index, value) for index, value in enumerate(range(stop))]


def empty_zip() -> list:
    """A zip with no iterables, so it is always empty."""
    return list(zip())


def same_zip(items: list) -> list:
    """Each element paired with itself."""
    return list(zip(items, items))


def unused_index(items: list) -> list:
    """An enumerate index that is never used."""
    return [item.upper() for index, item in enumerate(items)]


def ends_clean(items: list) -> list:
    """Numbered items the direct way."""
    return [(index, item) for index, item in enumerate(items, start=1)]
