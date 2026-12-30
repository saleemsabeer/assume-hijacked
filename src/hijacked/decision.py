"""What every control returns: yes, no, or ask a person. Always with a reason."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Decision:
    verdict: str  # "allow", "block" or "hold"
    control: str
    reason: str

    @property
    def allowed(self) -> bool:
        return self.verdict == "allow"


def allow(control: str, reason: str = "ok") -> Decision:
    return Decision("allow", control, reason)


def block(control: str, reason: str) -> Decision:
    return Decision("block", control, reason)


def hold(control: str, reason: str) -> Decision:
    """Not a yes. The action waits until a person approves it."""
    return Decision("hold", control, reason)
