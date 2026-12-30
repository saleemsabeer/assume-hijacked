"""Point the supply-chain scanner at real, trusted repos and check the alarms against the reviewed list.

    git clone https://github.com/modelcontextprotocol/servers && git -C servers checkout aeb33c4
    git clone https://github.com/anthropics/skills && git -C skills checkout 719bc4d
    python bench/real_repos.py servers skills

Every alarm it raised was read and given a verdict in results/supply-chain-review.csv.
"""
import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from hijacked import supply  # noqa: E402

with (ROOT / "results/supply-chain-review.csv").open(encoding="utf-8") as handle:
    reviewed = {(row["file"], row["line"]): row["verdict"] for row in csv.DictReader(handle)}

files = alarms = 0
for folder in map(Path, sys.argv[1:]):
    files += len(supply._files(folder))
    for f in supply.scan(folder):
        alarms += 1
        print(f"{reviewed.get((f.file, str(f.line)), 'NOT REVIEWED'):15} {f.severity:7} {f.file}:{f.line}  {f.problem}")
print(f"{alarms} alarms in {files} files")
