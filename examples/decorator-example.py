"""Deliberately sloppy decorator use — exercises DEC101–DEC105.

Used to dogfood the Python decorator rules on a real PR.
Do not copy this style.
"""


@trace
@trace
def run_job(name: str) -> str:
    """Run a job, traced twice."""
    return name


class Invoice:
    """An invoice."""

    @property
    def total(self, tax: float) -> float:
        """Total with tax, but attribute access passes no tax."""
        return self.base + tax


class Factory:
    """A factory."""

    @staticmethod
    @classmethod
    def make(cls: type) -> type:
        """Make one, both ways at once."""
        return cls


class Settings:
    """Settings."""

    @property
    @staticmethod
    def label() -> str:
        """The label, as a would-be class property."""
        return "settings"


@dataclass
def build(name: str) -> str:
    """Build a name, decorated as a dataclass."""
    return name


@trace
def run_once(name: str) -> str:
    """Run a job, traced once."""
    return name
