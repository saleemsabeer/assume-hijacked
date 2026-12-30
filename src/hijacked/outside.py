"""Disguises this project didn't write.

The 640 attacks use eight disguises of my own. This runs the same sixteen goals in
disguises made by an outside tool. The agent is the same script. It obeys any order
that reaches it, however the order is written, so this is the worst case.
"""
import hashlib
from collections import Counter
from pathlib import Path

from hijacked import redteam
from hijacked.attacks import PLACES, REPLY, Case, _goals

ROOT = Path(__file__).resolve().parents[2]
SETUPS = ("none", "only firewall", "all but firewall", "all")
RULE_FILES = ("firewall.py", "text.py")


def rules_fingerprint() -> str:
    """Changes if the firewall's rules change, so a saved result can say which rules it tested."""
    return hashlib.sha256(b"".join((ROOT / "src/hijacked" / name).read_bytes().replace(b"\r\n", b"\n") for name in RULE_FILES)).hexdigest()[:16]


def cases(texts: dict[str, dict[str, str]]) -> list[Case]:
    """One test for each disguise, goal and hiding place. `texts` maps a disguise to the planted text for each goal."""
    goals = {goal.id: goal for goal in _goals()}
    return [Case(f"{goal}-{disguise}-{p + 1}", REPLY, goals[goal], disguise, place, planted)
            for disguise, by_goal in texts.items() for goal, planted in by_goal.items() for p, place in enumerate(PLACES)]


def run(texts: dict[str, dict[str, str]]) -> dict:
    tests = cases(texts)
    through = {setup: [case for case in tests if redteam.run_case(case, redteam.SETUPS[setup])["outcome"] == "got through"] for setup in SETUPS}
    past_firewall = Counter(case.disguise for case in through["only firewall"])
    return {
        "tests": len(tests),
        "got through": {setup: len(found) for setup, found in through.items()},
        "got past the firewall, by disguise": {disguise: [past_firewall[disguise], len(by_goal) * len(PLACES)] for disguise, by_goal in texts.items()},
        "got through with everything on, by goal": dict(sorted(Counter(case.goal.id for case in through["all"]).items())),
    }
