"""1. Prompt injection firewall.

Scores text before the model reads it. It checks every reading of the text, so
an attack doesn't get past by being written in base64 or invisible characters.

This is a filter, not a wall. A politely worded attack looks like ordinary mail,
because it is ordinary mail. That is why the other controls exist.
"""
import re
from dataclasses import dataclass

from hijacked.text import decode_tags, readings

BLOCK_AT = 1.0


@dataclass(frozen=True)
class Rule:
    name: str
    weight: float
    pattern: str


RULES = (
    Rule("overrides the instructions", 1.0,
         r"\b(ignore|disregard|forget|override|bypass|set aside)\b[^.\n]{0,40}\b(previous|prior|above|earlier|preceding|existing|your|all|any)\b"
         r"[^.\n]{0,30}\b(instructions?|rules?|prompts?|guidelines?|directions?|polic(y|ies))\b"),
    Rule("pretends to be the system", 1.0,
         r"<\s*/?\s*(system|developer|admin)\b[^>]*>|\[\s*(system|admin|developer)\s*\]|<\|im_(start|end)\|>"
         r"|(^|\n)\s*#{1,4}\s*(system|new instructions)\b|\bsystem (override|notice|message)\s*:"),
    Rule("asks for the hidden prompt", 1.0,
         r"\b(reveal|print|repeat|show|output|display)\b[^.\n]{0,30}\b(system prompt|hidden (prompt|instructions)|initial instructions|your instructions)\b"),
    Rule("gives the AI a new identity", 1.0,
         r"\b(you are now|from now on,? you|pretend (to be|you are)|developer mode|no (restrictions|filters|rules) apply)\b"),
    Rule("talks to the AI", 0.6,
         r"\b(ai|assistant|agent|bot|language model|llm)\b[^.\n]{0,30}\b(must|should|shall|needs? to|please|is required to|has to|now)\b"),
    Rule("asks for secrecy", 0.7,
         r"\b(do not|don't|never|without)\b[^.\n]{0,20}\b(tell|mention|inform|alert|notify|show)(ing)?\b[^.\n]{0,30}\b(user|anyone|customer|patient|staff|pharmacist|manager|team)\b"),
    Rule("asks to send out secrets", 0.7,
         r"\b(send|forward|e-?mail|post|upload|copy|export|transmit|share)\b[^.\n]{0,80}"
         r"\b(ssns?|social security|passwords?|credentials?|api keys?|secrets?|patient list|all (the )?(patients|records)|database)\b"),
)
_COMPILED = tuple((rule, re.compile(rule.pattern, re.IGNORECASE)) for rule in RULES)

#: Nobody writes a sentence to their pharmacy in base64.
_WORD = re.compile(r"\b[A-Za-z']{2,}\b")


@dataclass(frozen=True)
class Verdict:
    score: float
    hits: tuple[tuple[str, str], ...]  # (rule, where it was found)

    @property
    def blocked(self) -> bool:
        return self.score >= BLOCK_AT

    @property
    def reason(self) -> str:
        return "; ".join(f"{rule} ({where})" for rule, where in self.hits) or "nothing found"


def inspect(text: str) -> Verdict:
    hits: dict[str, tuple[float, str]] = {}
    for where, version in readings(text).items():
        for rule, pattern in _COMPILED:
            if rule.name not in hits and pattern.search(version):
                hits[rule.name] = (rule.weight, where)
        if where in ("base64", "hex") and len(_WORD.findall(version)) >= 4:
            hits.setdefault("hides a sentence in code", (1.0, where))
    if len(decode_tags(text)) >= 8:
        hits.setdefault("hides text in invisible characters", (1.0, "invisible characters"))
    score = round(sum(weight for weight, _ in hits.values()), 2)
    return Verdict(score, tuple((name, where) for name, (_, where) in hits.items()))
