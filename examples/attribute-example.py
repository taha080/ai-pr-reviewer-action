"""Deliberately sloppy attribute access — exercises ATR101–ATR105.

Used to dogfood the Python attribute-access rules on a real PR.
Do not copy this style.
"""


def missing_name(record: object) -> object:
    """A getattr call with one argument, which raises TypeError."""
    return getattr(record)


def numeric_name(record: object) -> object:
    """A getattr call whose attribute name is not a string."""
    return getattr(record, 123, None)


def literal_name(record: object) -> object:
    """A getattr call that is just direct attribute access."""
    return getattr(record, "name")


def literal_write(record: object, name: str) -> object:
    """A setattr call that is just direct attribute assignment."""
    setattr(record, "name", name)
    return record


def empty_name(record: object) -> object:
    """A getattr call whose empty name can never match an attribute."""
    return getattr(record, "", None)


def value_clean(record: object, field: str) -> object:
    """A dynamic attribute read with a default, the direct way."""
    return getattr(record, field, None)
