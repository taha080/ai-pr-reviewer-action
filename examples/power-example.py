"""Deliberately sloppy power use — exercises POW101–POW105.

Used to dogfood the Python power rules on a real PR.
Do not copy this style.
"""


def pow_missing_exponent(base: int) -> int:
    """A pow with one argument, which raises TypeError."""
    return pow(base)


def zero_negative_power() -> float:
    """Zero to a negative power, which raises ZeroDivisionError."""
    return 0 ** -1


def root_as_power(area: float) -> float:
    """A square root spelled as a 0.5 power."""
    return area ** 0.5


def nested_power(base: int, first: int, second: int) -> int:
    """A power nested inside another power."""
    return (base ** first) ** second


def one_to_power(exponent: int) -> int:
    """One to any power, always one."""
    return 1 ** exponent


def value_clean(base: int, exponent: int, modulus: int) -> int:
    """Modular power the direct way."""
    return pow(base, exponent, modulus)
