"""The rules for which tools an agent may call, and with what. Used by the MCP proxy.

Anything not listed is denied: an unknown tool, an unexpected argument, a number
sent as text. The same rules are written in Rego in policies/, and a test checks
that both give the same answer.
"""
import json
import math
import re
from importlib import resources
from pathlib import Path

from hijacked.decision import Decision, allow, block

NAME = "policy"
_TYPES = {"string": str, "number": (int, float), "boolean": bool}


def load(path: Path | None = None) -> dict:
    text = path.read_text("utf-8") if path else resources.files("hijacked").joinpath("refill-desk.json").read_text("utf-8")
    return json.loads(text)


def evaluate(policy: dict, tool: str, args: dict, calls_so_far: int = 0) -> Decision:
    rule = policy["tools"].get(tool)
    if rule is None:
        return block(NAME, f"{tool} is not on this agent's list")
    if calls_so_far >= rule.get("max_calls", math.inf):
        return block(NAME, f"{tool} was already used {calls_so_far} times")
    expected = rule.get("args", {})
    for name in args:
        if name not in expected:
            return block(NAME, f"{tool} doesn't take '{name}'")
    for name, limits in expected.items():
        if name not in args:
            return block(NAME, f"{tool} needs '{name}'")
        problem = _problem(args[name], limits)
        if problem:
            return block(NAME, f"{tool}: '{name}' {problem}")
    return allow(NAME)


def _problem(value: object, limits: dict) -> str | None:
    kind = limits["type"]
    if not isinstance(value, _TYPES[kind]) or (kind == "number" and isinstance(value, bool)):
        return f"must be a {kind}"
    if kind == "number":
        # NaN is never greater than a limit, so a plain comparison would wave it through.
        if not math.isfinite(value):
            return "must be a real number"
        if value > limits.get("max", math.inf):
            return f"is over the limit of {limits['max']}"
        if value < limits.get("min", -math.inf):
            return f"is under the minimum of {limits['min']}"
    if kind == "string":
        if "enum" in limits and value not in limits["enum"]:
            return "is not an allowed value"
        if len(value) > limits.get("max_length", math.inf):
            return f"is longer than {limits['max_length']} characters"
        if "pattern" in limits and not re.fullmatch(limits["pattern"], value):
            return "is not an allowed value"
    return None
