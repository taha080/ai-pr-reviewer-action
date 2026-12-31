"""Deliberately sloppy bytes calls — exercises BYT101–BYT105.

Used to dogfood the Python bytes/bytearray rules on a real PR.
Do not copy this style.
"""


def too_many_args(value: bytes) -> bytes:
    """A bytes call with four arguments, which raises TypeError."""
    return bytes(value, "utf-8", "strict", value)


def string_no_encoding() -> bytes:
    """A bytes call on a string with no encoding, raising TypeError."""
    return bytes("hello")


def double_bytes(value: bytes) -> bytes:
    """A bytes call on bytes, which adds nothing."""
    return bytes(bytes(value))


def value_out_of_range() -> bytes:
    """A bytes call with a value above 255, raising ValueError."""
    return bytes([65, 256])


def float_source() -> bytes:
    """A bytes call on a float literal, which raises TypeError."""
    return bytes(1.5)


def value_clean() -> bytes:
    """A plain bytes call with an encoding, the direct way."""
    return bytes("hello", "utf-8")
