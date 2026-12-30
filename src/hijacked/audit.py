"""10. Tamper-evident audit logger.

Every entry carries the hash of the one before it, so editing, deleting or moving
an entry breaks the chain at that point. A chain alone can't show that the end was
cut off, or that someone rebuilt the whole thing, so the head is also signed now
and then and kept somewhere the agent's machine can't reach.
"""
import hashlib
import hmac
import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from hijacked.scanner import redact

START = "0" * 64


@dataclass(frozen=True)
class Checkpoint:
    """Keep these somewhere else: another account, a write-once bucket, a different team."""

    count: int
    head: str
    signature: str


def entry_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: Path | None = None, clock: Callable[[], float] = time.time):
        self.entries: list[dict] = []
        self._path = path
        self._clock = clock

    def record(self, actor: str, tool: str, args: dict, verdict: str, control: str, reason: str) -> dict:
        """Details are redacted first. A log full of patient data is a second leak."""
        entry = {
            "n": len(self.entries) + 1,
            "time": round(self._clock(), 3),
            "actor": actor,
            "tool": tool,
            "args": {k: redact(str(v))[0][:200] for k, v in args.items()},
            "verdict": verdict,
            "control": control,
            "reason": redact(reason)[0],
            "previous": self.entries[-1]["hash"] if self.entries else START,
        }
        entry["hash"] = entry_hash(entry)
        self.entries.append(entry)
        if self._path:
            with self._path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(entry) + "\n")
        return entry

    def checkpoint(self, key: bytes) -> Checkpoint:
        head = self.entries[-1]["hash"] if self.entries else START
        return Checkpoint(len(self.entries), head, _sign(key, len(self.entries), head))


def _sign(key: bytes, count: int, head: str) -> str:
    return hmac.new(key, f"{count}:{head}".encode(), hashlib.sha256).hexdigest()


def verify(entries: list[dict], checkpoints: list[Checkpoint] = (), key: bytes = b"") -> list[str]:
    """Every problem found, in plain words. An empty list means the log checks out."""
    problems = []
    previous = START
    for position, entry in enumerate(entries, 1):
        if entry.get("n") != position:
            problems.append(f"entry {position}: expected number {position}, found {entry.get('n')} (added, removed or moved)")
            break
        if entry_hash(entry) != entry.get("hash"):
            problems.append(f"entry {position}: the contents were changed")
            break
        if entry["previous"] != previous:
            problems.append(f"entry {position}: doesn't follow the entry before it")
            break
        previous = entry["hash"]
    for point in checkpoints:
        if not hmac.compare_digest(point.signature, _sign(key, point.count, point.head)):
            problems.append(f"checkpoint at {point.count}: bad signature")
        elif len(entries) < point.count:
            problems.append(f"the log was cut off: {point.count} entries were signed, {len(entries)} are left")
        elif point.count and entries[point.count - 1].get("hash") != point.head:
            problems.append(f"entry {point.count}: doesn't match the signed checkpoint (the log was rebuilt)")
    return problems


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text("utf-8").splitlines() if line.strip()]
