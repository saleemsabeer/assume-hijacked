"""Ask the real Gatekeeper policy about every pod the web page lets you build. Needs OPA.

    python bench/pods.py
"""
import json
import tempfile
from pathlib import Path

from hijacked import podgate

ROOT = Path(__file__).resolve().parents[1]

if __name__ == "__main__":
    count = len(podgate.SETTINGS)
    every = range(2**count)
    with tempfile.TemporaryDirectory() as folder:
        said = podgate.ask([podgate.pod(safe) for safe in every], Path(folder))
    # What the policy says when only this one setting is wrong.
    alone = [said[~(1 << k) & (2**count - 1)] for k in range(count)]
    assert all(len(reasons) == 1 for reasons in alone), "each setting should be refused for exactly one reason"
    for safe in every:
        assert said[safe] == sorted(alone[k][0] for k in range(count) if not safe >> k & 1), f"pod {safe} got an answer the page would not show"
    saved = {"pods": len(said), "let in": sum(not reasons for reasons in said), "ordinary": podgate.ORDINARY,
             "settings": [{"name": s.name, "risky": s.risky, "safe": s.safe, "says": alone[k][0]} for k, s in enumerate(podgate.SETTINGS)]}
    (ROOT / "results/pods.json").write_text(json.dumps(saved, indent=1) + "\n", "utf-8", newline="\n")
    print(f"{saved['pods']:,} pods, {saved['let in']} let in. An ordinary pod is refused for {len(said[podgate.ORDINARY])} reasons.")
