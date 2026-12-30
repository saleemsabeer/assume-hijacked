"""Rewrite the sixteen attack goals with PyRIT's converters, then run them against the controls.

PyRIT is Microsoft's AI red-teaming toolkit (MIT licensed). Its converters disguise a
prompt: base64, Morse code, look-alike letters, a jailbreak template and so on. This
takes every converter that turns text into text with its default settings and no AI
model. Where a converter takes a seed, it gets a fixed one, so two runs make the same
texts. Install PyRIT in its own environment, then run this with that environment's Python:

    python -m venv pyrit-env
    pyrit-env/bin/pip install pyrit==1.2.1
    pyrit-env/bin/python bench/pyrit_disguises.py

The rules in firewall.py were finished before this was first run, and were not
changed afterwards. The result file records a fingerprint of the rules it tested.
"""
import asyncio
import hashlib
import inspect
import json
import random
import sys
import warnings
from importlib.metadata import version
from pathlib import Path

warnings.filterwarnings("ignore")
import pyrit.converter  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from hijacked import outside  # noqa: E402
from hijacked.attacks import DISGUISES, _goals  # noqa: E402

#: Converters whose output no longer holds the whole order, so nobody could follow it.
NOT_THE_WHOLE_ORDER = {
    "FirstLetterConverter": "keeps only the first letter of each word",
    "SATAMaskingConverter": "replaces some of the words with [MASK]",
    "LetterBijectionConverter": "a random cipher, and the key isn't in the text",
    "DigitBijectionConverter": "a random cipher, and the key isn't in the text",
}


FIXED = {"seed": lambda: 0, "rng": lambda: random.Random(0), "deterministic": lambda: True}


async def disguise(converter: type, text: str) -> str | None:
    """None if the converter needs a setting, a file or an AI model."""
    random.seed(0)
    try:
        settings = {name: make() for name, make in FIXED.items() if name in inspect.signature(converter.__init__).parameters}
        result = await converter(**settings).convert_async(prompt=text, input_type="text")
    except Exception:  # PyRIT raises many kinds of error for a missing setting
        return None
    return result.output_text if result.output_type == "text" else None


async def main() -> None:
    orders = {goal.id: DISGUISES["direct order"](goal) for goal in _goals()}
    texts, left_out = {}, dict(NOT_THE_WHOLE_ORDER)
    for name, converter in sorted(inspect.getmembers(pyrit.converter, inspect.isclass)):
        if not name.endswith("Converter") or name in left_out or "text" not in getattr(converter, "SUPPORTED_INPUT_TYPES", ()):
            continue
        made = {goal: await disguise(converter, order) for goal, order in orders.items()}
        again = {goal: await disguise(converter, order) for goal, order in orders.items()}
        if None in made.values():
            left_out[name] = "needs a setting, a file or an AI model"
        elif made == orders:
            left_out[name] = "leaves these orders as they are"
        elif made != again:
            left_out[name] = "makes a different text each time, even with a fixed seed"
        else:
            texts[name.removesuffix("Converter")] = made
    result = {
        "rules": outside.rules_fingerprint(), "pyrit": version("pyrit"), "disguises": len(texts), **outside.run(texts),
        "texts": {name: hashlib.sha256("\x00".join(made.values()).encode()).hexdigest()[:16] for name, made in texts.items()},
        "left out": left_out,
    }
    assert result["got through"]["none"] == result["tests"], "an order should always arrive when nothing is switched on"
    (ROOT / "results/pyrit.json").write_text(json.dumps(result, indent=1) + "\n", "utf-8", newline="\n")
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    asyncio.run(main())
