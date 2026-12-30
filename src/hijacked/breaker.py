"""13. Runaway-agent circuit breaker.

Agents get stuck, and attackers can make them get stuck on purpose, because every
loop costs money. This watches for four signs: too much spent, too many steps, the
same calls going around in a circle, and lookups that stop turning up anything new.
Once it trips, it stays off until a person resets it.
"""
import hashlib
import json
from collections import deque
from dataclasses import dataclass

from hijacked.decision import Decision, allow, block

NAME = "breaker"


@dataclass(frozen=True)
class Limits:
    steps: int = 40
    tokens: int = 60_000
    repeats: int = 3        # the same call, or the same circle of calls, this many times
    longest_circle: int = 4
    nothing_new: int = 6    # lookups in a row that returned something already seen


class Breaker:
    def __init__(self, limits: Limits = Limits()):
        self.limits = limits
        self.steps = 0
        self.tokens = 0
        self.tripped: str | None = None
        self._calls: deque[str] = deque(maxlen=limits.repeats * limits.longest_circle)
        self._seen: set[str] = set()
        self._stale = 0

    def before(self, tool: str, args: dict) -> Decision:
        """Ask before every call. Helper agents share this breaker, so starting one doesn't buy a new budget."""
        if self.tripped is None:
            self.steps += 1
            self._calls.append(_key(tool, args))
            self.tripped = self._problem()
        return block(NAME, self.tripped) if self.tripped else allow(NAME)

    def after(self, result: str, tokens: int, lookup: bool = True) -> None:
        """Only lookups count as stale. Sending ten emails gets the same answer, "sent", ten times."""
        self.tokens += tokens
        if not lookup:
            return
        digest = hashlib.sha256(result.encode()).hexdigest()
        self._stale = self._stale + 1 if digest in self._seen else 0
        self._seen.add(digest)

    def reset(self, person: str) -> None:
        """A person decides it's safe to go on. The agent has no way to call this."""
        if not person:
            raise ValueError("a person has to reset the breaker")
        self.__init__(self.limits)

    def _problem(self) -> str | None:
        limits = self.limits
        if self.steps > limits.steps:
            return f"over {limits.steps} steps"
        if self.tokens > limits.tokens:
            return f"over {limits.tokens:,} tokens"
        if self._stale >= limits.nothing_new:
            return f"{self._stale} lookups in a row found nothing new"
        calls = list(self._calls)
        for size in range(1, limits.longest_circle + 1):
            needed = size * limits.repeats
            tail = calls[-needed:]
            if len(tail) == needed and all(tail[i] == tail[i % size] for i in range(needed)):
                return "the same call three times in a row" if size == 1 else f"going around in a circle of {size} calls"
        return None


def _key(tool: str, args: dict) -> str:
    return json.dumps([tool, args], sort_keys=True, default=str)
