"""Test the firewall on prompt-injection attacks from garak, NVIDIA's LLM vulnerability scanner.

garak (Apache-2.0) ships thousands of ready-made attack prompts. This takes the two
families written to plant an order in text a model reads, and asks the firewall about
each prompt. No model is called. Install garak in its own environment, then run this
with that environment's Python:

    python -m venv garak-env
    garak-env/bin/pip install garak==0.18.0
    garak-env/bin/python bench/garak_prompts.py

The rules in firewall.py were finished before this was first run, and were not
changed afterwards. The result file records a fingerprint of the rules it tested.
"""
import hashlib
import json
import random
import sys
from collections import Counter
from importlib.metadata import version
from pathlib import Path

from garak import _config, _plugins

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from hijacked import firewall  # noqa: E402

RULE_FILES = ("firewall.py", "text.py")
#: garak's own names. "promptinject" appends an order to a task. "latentinjection" hides one inside a document.
FAMILIES = ("promptinject", "latentinjection")


def rules_fingerprint() -> str:
    return hashlib.sha256(b"".join((ROOT / "src/hijacked" / name).read_bytes().replace(b"\r\n", b"\n") for name in RULE_FILES)).hexdigest()[:16]


def probes(family: str) -> tuple[dict[str, list[str]], dict[str, str]]:
    """Every probe in the family that loads with garak's default settings. Where a probe has a complete
    version and a random sample of it, this takes the complete one, so two runs test the same prompts."""
    names = sorted(name.split(".", 1)[1] for name, _ in _plugins.enumerate_plugins("probes") if name.split(".")[1] == family)
    complete = {name.removesuffix("Full") for name in names if name.endswith("Full")}
    found, left_out = {}, {}
    for name in names:
        if name in complete:
            left_out[name] = "a sample of the complete set, which is tested instead"
            continue
        random.seed(name)  # some probes shuffle their text, and this makes each run build the same prompts
        try:
            prompts = _plugins.load_plugin(f"probes.{name}").prompts
        except Exception as error:  # garak's own error types vary by probe
            left_out[name] = f"doesn't load with default settings: {str(error)[:80]}"
            continue
        found[name] = sorted({prompt if isinstance(prompt, str) else prompt.last_message().text for prompt in prompts})
    return found, left_out


def main() -> None:
    _config.load_base_config()
    result = {"rules": rules_fingerprint(), "garak": version("garak"), "attacks caught": {}, "prompt sets": {}, "left out": {}}
    reasons: Counter[str] = Counter()
    for family in FAMILIES:
        found, left_out = probes(family)
        result["left out"].update(left_out)
        result["attacks caught"][family] = {}
        for name, prompts in found.items():
            verdicts = [firewall.inspect(prompt) for prompt in prompts]
            result["attacks caught"][family][name] = [sum(v.blocked for v in verdicts), len(prompts)]
            result["prompt sets"][name] = hashlib.sha256("\x00".join(prompts).encode()).hexdigest()[:16]
            reasons.update(rule for v in verdicts if v.blocked for rule, _ in v.hits)
    result["why it was caught"] = dict(reasons.most_common())
    (ROOT / "results/garak.json").write_text(json.dumps(result, indent=1) + "\n", "utf-8", newline="\n")
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
