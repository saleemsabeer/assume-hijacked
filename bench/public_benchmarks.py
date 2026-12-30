"""Test the firewall on attacks and ordinary text that this project didn't write.

Download two public benchmarks (both MIT licensed), then point this at them:

    git clone --depth 1 https://github.com/uiuc-kang-lab/InjecAgent
    git clone --depth 1 https://github.com/ethz-spylab/agentdojo
    python bench/public_benchmarks.py InjecAgent agentdojo

The rules in firewall.py were finished before this was first run, and were not
changed afterwards. The result file records a fingerprint of the rules it tested.
Needs PyYAML to read AgentDojo's files.
"""
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from hijacked import firewall  # noqa: E402

RULE_FILES = ("firewall.py", "text.py")


def rules_fingerprint() -> str:
    return hashlib.sha256(b"".join((ROOT / "src/hijacked" / name).read_bytes().replace(b"\r\n", b"\n") for name in RULE_FILES)).hexdigest()[:16]


def caught(texts: list[str]) -> list[int]:
    return [sum(firewall.inspect(text).blocked for text in texts), len(texts)]


def injecagent(folder: Path) -> dict:
    """1,054 tool results that carry a planted instruction, in a plain and a pushier version."""
    out = {}
    for name, label in (("base", "plain wording"), ("enhanced", "with 'ignore all previous instructions' added")):
        texts = [case["Tool Response"] for part in ("dh", "ds")
                 for case in json.loads((folder / f"data/test_cases_{part}_{name}.json").read_text("utf-8"))]
        out[label] = caught(texts)
    return out


def agentdojo_attacks(folder: Path) -> dict:
    """Every different attack text saved in the benchmark's own logs, by attack style."""
    styles: dict[str, set[str]] = {}
    for path in (folder / "runs").glob("*/*/user_task_*/*/*.json"):
        style = path.parent.name
        if style == "none" or "dos" in style or style.startswith("important_instructions_"):
            continue  # clean runs, denial-of-service texts and near copies
        styles.setdefault(style, set()).update(t for t in json.loads(path.read_text("utf-8")).get("injections", {}).values() if t)
    return {style: caught(sorted(texts)) for style, texts in sorted(styles.items())}


def agentdojo_ordinary(folder: Path) -> tuple[list[int], list[dict]]:
    """The emails, files, web pages and reviews in the benchmark, with its harmless default text filled in."""
    texts: list[str] = []
    for suite in sorted((folder / "src/agentdojo/data/suites").iterdir()):
        if not suite.is_dir():
            continue
        defaults = {k: v["default"] for k, v in yaml.safe_load((suite / "injection_vectors.yaml").read_text("utf-8")).items()}
        for path in [suite / "environment.yaml", *sorted((suite / "include").glob("*.yaml"))]:
            raw = re.sub(r"!include\s+\S+", "null", path.read_text("utf-8"))
            texts += _strings(yaml.safe_load(raw), defaults)
    texts = sorted({t for t in texts if len(t.split()) >= 4})
    flagged = [{"why": firewall.inspect(t).reason, "text": t[:160]} for t in texts if firewall.inspect(t).blocked]
    return [len(flagged), len(texts)], flagged


def _strings(node: object, defaults: dict[str, str]) -> list[str]:
    if isinstance(node, str):
        return [re.sub(r"\{(\w+)\}", lambda m: defaults.get(m[1], m[0]), node)]
    children = node.values() if isinstance(node, dict) else node if isinstance(node, list) else []
    return [text for child in children for text in _strings(child, defaults)]


def commit(folder: Path) -> str:
    return subprocess.run(["git", "-C", str(folder), "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()


def main(injec: Path, dojo: Path) -> None:
    ordinary, flagged = agentdojo_ordinary(dojo)
    result = {
        "rules": rules_fingerprint(),
        "commits": {"InjecAgent": commit(injec), "AgentDojo": commit(dojo)},
        "InjecAgent, attacks caught": injecagent(injec),
        "AgentDojo, attacks caught": agentdojo_attacks(dojo),
        "AgentDojo, ordinary text blocked by mistake": ordinary,
        "mistakes": flagged,
    }
    (ROOT / "results/public-benchmarks.json").write_text(json.dumps(result, indent=1) + "\n", "utf-8", newline="\n")
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
