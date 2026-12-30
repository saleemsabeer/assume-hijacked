"""Run every attack under every combination of controls, for the switchboard on the web page.

    python bench/switches.py

Nine controls can be on or off, so there are 512 combinations and 327,680 attack runs.
The tenth, the audit log, never stops anything. Takes 5 to 15 minutes.
"""
import base64
import json
import sys
import time
from multiprocessing import get_context
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from hijacked.attacks import attack_cases, normal_cases  # noqa: E402
from hijacked.guard import CONTROLS  # noqa: E402
from hijacked.redteam import run_case  # noqa: E402

NAMES = [name for name in CONTROLS if name != "audit"]
ATTACKS, NORMAL = attack_cases(), normal_cases()


def run(mask: int) -> tuple[bytes, int, int]:
    """One bit per attack that got through, how many waited for a person, and how many ordinary jobs were blocked."""
    on = frozenset(name for i, name in enumerate(NAMES) if mask >> i & 1)
    outcomes = [run_case(case, on)["outcome"] for case in ATTACKS]
    bits = sum(1 << i for i, outcome in enumerate(outcomes) if outcome == "got through")
    mistakes = sum(run_case(case, on)["outcome"] == "blocked by mistake" for case in NORMAL)
    return bits.to_bytes(len(ATTACKS) // 8, "little"), outcomes.count("waits for a person"), mistakes


if __name__ == "__main__":
    started = time.time()
    # "spawn" gives each worker its own listener. With a copied one, attacks that open a connection look like they failed.
    with get_context("spawn").Pool() as pool:
        rows = pool.map(run, range(1 << len(NAMES)), chunksize=8)
    (ROOT / "results/switches.json").write_text(json.dumps({
        "controls": NAMES,
        "goals": [[case.goal.id, case.goal.title] for case in ATTACKS[::40]],
        "tests": len(ATTACKS), "ordinary": len(NORMAL),
        "through": base64.b64encode(b"".join(bits for bits, _, _ in rows)).decode(),
        "waiting": [w for _, w, _ in rows], "mistakes": [m for _, _, m in rows],
    }) + "\n", "utf-8", newline="\n")
    print(f"{len(rows)} combinations, {len(rows) * len(ATTACKS):,} attack runs in {time.time() - started:.0f} seconds")
