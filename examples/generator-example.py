"""Deliberately sloppy generator use — exercises GEN101–GEN105.

Used to dogfood the Python generator rules on a real PR.
Do not copy this style.
"""

from collections.abc import Iterator


def stream(items: list[str]) -> Iterator[str]:
    """Stream items, re-yielding each one by hand."""
    for item in items:
        yield item


def stream_again(items: list[str]) -> Iterator[str]:
    """Stream items through an identity generator expression."""
    yield from (item for item in items)


def first(iterator: Iterator[str]) -> str:
    """Return the first item, with no default for an empty iterator."""
    return next(iterator)


def total(prices: list[float]) -> float:
    """Total doubled prices, building a whole list first."""
    return sum([price * 2 for price in prices])


def last_item(items: list[str]) -> str:
    """Return the last item, wrapping the list in iter() for nothing."""
    last = ""
    for item in iter(items):
        last = item
    return last


def stream_clean(items: list[str]) -> Iterator[str]:
    """Stream items the direct way."""
    yield from items
