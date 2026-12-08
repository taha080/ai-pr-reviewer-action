"""Deliberately sloppy file I/O — exercises FIO101–FIO105.

Used to dogfood the Python file-I/O rules on a real PR.
Do not copy this style.
"""

import json


def no_encoding(path: str) -> str:
    """Open a text file without an explicit encoding."""
    with open(path) as handle:
        text = handle.read()
    return text


def leaked_handle(path: str) -> bytes:
    """Open a binary file by hand and close it by hand."""
    handle = open(path, "rb")
    data = handle.read()
    handle.close()
    return data


def split_lines(path: str) -> list[str]:
    """Read the whole file, then split it into lines."""
    with open(path, encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    return lines


def loop_lines(path: str) -> int:
    """Loop over readlines() instead of the file itself."""
    total = 0
    with open(path, encoding="utf-8") as handle:
        for line in handle.readlines():
            total += len(line)
    return total


def load_json(path: str) -> dict:
    """Read the whole file into a string just to parse it."""
    with open(path, encoding="utf-8") as handle:
        data = json.loads(handle.read())
    return data


def read_clean(path: str) -> str:
    """Read a text file the clean way."""
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    return text
