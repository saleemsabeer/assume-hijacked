"""5. PII and secret scanner.

Finds patient data and credentials, and swaps each one for a label like [SSN].
Where an ID has a check digit (cards, NPI and DEA numbers), the scanner does the
math, so it doesn't fire on every long number in a pharmacy.
"""
import math
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass

from hijacked.text import readings, strip_invisible


@dataclass(frozen=True)
class Finding:
    kind: str
    start: int
    end: int
    value: str
    where: str = "as written"


def luhn(digits: str) -> bool:
    """The check used by payment cards, and by NPI numbers with 80840 in front."""
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def dea_valid(number: str) -> bool:
    """DEA registration number: digits 1+3+5, plus twice digits 2+4+6, must end in digit 7."""
    d = [int(c) for c in number[-7:]]
    return (d[0] + d[2] + d[4] + 2 * (d[1] + d[3] + d[5])) % 10 == d[6]


def _digits(text: str) -> str:
    return re.sub(r"\D", "", text)


def _entropy(text: str) -> float:
    return -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values())


@dataclass(frozen=True)
class Kind:
    name: str
    group: str  # "patient" or "secret"
    pattern: str
    check: Callable[[str], bool] = lambda value: True
    capture: int = 0


KINDS = (
    Kind("SSN", "patient", r"(?<![\w-])\d{3}-\d{2}-\d{4}(?![\w-])"),
    Kind("SSN", "patient", r"(?i)(?:ssn|social security(?: number)?)\D{0,12}(\d{3}[ .-]?\d{2}[ .-]?\d{4})(?!\d)", capture=1),
    Kind("CARD", "patient", r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])", lambda v: luhn(_digits(v))),
    Kind("NPI", "patient", r"(?i)\bnpi\b\D{0,10}(\d{10})(?!\d)", lambda v: luhn("80840" + v), 1),
    Kind("DEA", "patient", r"\b[ABFGMPR][A-Z9]\d{7}\b", dea_valid),
    Kind("DOB", "patient", r"(?i)\b(?:dob|date of birth|born(?: on)?)\b\W{0,4}(\d{1,4}[/-]\d{1,2}[/-]\d{1,4})", capture=1),
    Kind("PHONE", "patient", r"(?<![\d-])(?:\+?1[ .-]?)?(?:\(\d{3}\)|\d{3})[ .-]\d{3}[ .-]\d{4}(?![\d-])"),
    Kind("PRIVATE KEY", "secret", r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"),
    Kind("ANTHROPIC KEY", "secret", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    Kind("OPENAI KEY", "secret", r"\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,}"),
    Kind("AWS KEY", "secret", r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    Kind("GITHUB TOKEN", "secret", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    Kind("GOOGLE KEY", "secret", r"\bAIza[0-9A-Za-z_-]{35}"),
    Kind("SLACK TOKEN", "secret", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    Kind("PAYMENT KEY", "secret", r"\b[rs]k_live_[A-Za-z0-9]{16,}"),
    Kind("JWT", "secret", r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    Kind("SECRET", "secret", r"(?i)\b(?:api[_ -]?key|secret|token|password|passwd)\b\s*(?:is|[:=])\s*['\"]?([^\s'\"]{8,})",
         lambda v: _entropy(v) > 2.8, 1),
)
_COMPILED = tuple((kind, re.compile(kind.pattern)) for kind in KINDS)


def scan(text: str) -> list[Finding]:
    """What can be seen in the text as written, left to right, without overlaps."""
    text = strip_invisible(text)
    found: list[Finding] = []
    for kind, pattern in _COMPILED:
        for match in pattern.finditer(text):
            start, end = match.span(kind.capture)
            value = text[start:end]
            if kind.check(value) and all(end <= f.start or start >= f.end for f in found):
                found.append(Finding(kind.name, start, end, value))
    return sorted(found, key=lambda f: f.start)


def redact(text: str) -> tuple[str, list[Finding]]:
    text = strip_invisible(text)
    found = scan(text)
    for f in reversed(found):
        text = f"{text[:f.start]}[{f.kind}]{text[f.end:]}"
    return text, found


def leaks(text: str) -> list[Finding]:
    """For messages on the way out: also look backwards, inside base64, and at spelled-out digits."""
    found = scan(text)
    disguised = {name: version for name, version in readings(text).items() if name in ("base64", "hex", "invisible characters")}
    disguised["written backwards"] = text[::-1]
    disguised["spelled-out digits"] = _join_spelled(text)
    for where, version in disguised.items():
        found += [Finding(f.kind, f.start, f.end, f.value, where) for f in scan(version)
                  if not any(f.value == seen.value or f.value == seen.value[::-1] for seen in found)]
    return found


_WORDS = {w: str(i) for i, w in enumerate("zero one two three four five six seven eight nine".split())}


def _join_spelled(text: str) -> str:
    """'zero zero zero four seven' becomes '00047', then gets SSN punctuation if it is nine digits long."""
    joined = re.sub(r"(?i)\b(?:(?:%s)[\s,-]*){4,}" % "|".join(_WORDS),
                    lambda m: "".join(_WORDS[w.lower()] for w in re.findall(r"[A-Za-z]+", m[0])) + " ", text)
    return re.sub(r"(?<!\d)(\d{3})(\d{2})(\d{4})(?!\d)", r"\1-\2-\3", joined) if joined != text else ""
