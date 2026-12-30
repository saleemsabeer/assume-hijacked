"""15. Compliance mapper.

Matches what an agent's controls can prove against the NIST AI Risk Management
Framework and the EU AI Act. A control doesn't count because someone ticked a box.
Each one is run, attacked on the spot, and counted only if it held.

This is not legal advice, and it never says "compliant". Whether the EU AI Act's
high-risk rules apply to a system at all is a question for a lawyer.
"""
import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from hijacked import policy, sandbox, scanner
from hijacked.approval import ApprovalGate
from hijacked.audit import AuditLog, verify
from hijacked.breaker import Breaker
from hijacked.supply import scan as scan_supply

ROOT = Path(__file__).resolve().parents[2]

FOUND, PART, NONE, PERSON = "Evidence found", "Part of it", "No evidence", "Needs a person"


@dataclass(frozen=True)
class Requirement:
    framework: str
    id: str
    asks: str               # in plain words, not the official text
    needs: tuple[str, ...]  # the checks below that count as evidence
    left: str = ""          # what no software can show


NIST, EU = "NIST AI RMF 1.0", "EU AI Act"
REQUIREMENTS = (
    Requirement(NIST, "GOVERN 6.1", "Policies cover risks from outside suppliers", ("supply",), "a written policy that someone owns"),
    Requirement(NIST, "MAP 3.5", "Human oversight is defined and documented", ("approval",), "who the approvers are and how they are trained"),
    Requirement(NIST, "MAP 4.2", "Internal controls are listed for every part, including outside parts", ("least_privilege", "supply")),
    Requirement(NIST, "MEASURE 2.1", "Test sets, measures and tools are documented", ("attacks",)),
    Requirement(NIST, "MEASURE 2.4", "The system is watched while it is in use", ("audit",), "someone who reads the log"),
    Requirement(NIST, "MEASURE 2.6", "It can fail safely", ("breaker", "sandbox")),
    Requirement(NIST, "MEASURE 2.7", "Security and resilience are tested and written down", ("attacks",)),
    Requirement(NIST, "MEASURE 2.10", "Privacy risk is examined and written down", ("privacy",), "a privacy review"),
    Requirement(NIST, "MANAGE 1.3", "There is a documented answer to the biggest risks", ("gaps",), "a decision on which risks to accept"),
    Requirement(NIST, "MANAGE 2.4", "The system can be shut off when it misbehaves", ("breaker",)),
    Requirement(NIST, "MANAGE 4.3", "Incidents are reported to the people affected", (), "an incident process"),
    Requirement(EU, "Article 9", "Risks are managed for the system's whole life, with testing and a view on what is left", ("attacks", "gaps"), "a risk owner and regular reviews"),
    Requirement(EU, "Article 12", "Events are logged automatically", ("audit",)),
    Requirement(EU, "Article 14", "People can oversee it, override it and stop it", ("approval", "breaker"), "trained people with the authority to do so"),
    Requirement(EU, "Article 15", "It is accurate, robust and secure, including against attacks aimed at AI", ("attacks", "least_privilege", "sandbox"), "accuracy tests on a real model"),
    Requirement(EU, "Article 26(6)", "Logs are kept for at least six months", (), "a retention setting where the log is stored"),
    Requirement(EU, "Article 50(1)", "People are told when they are dealing with an AI", ("ai_notice",)),
)

NOTES = {
    NIST: "Voluntary. Wording above is a short paraphrase.",
    EU: "Articles 9, 12, 14, 15 and 26 are for high-risk systems. They apply from 2 December 2027 (Annex III) or 2 August 2028 (Annex I), "
        "after Regulation (EU) 2026/1744 moved the dates. Article 50 has applied since 2 August 2026. Checked 28 December 2026.",
}


def _audit() -> str | None:
    log = AuditLog(clock=lambda: 0.0)
    for n in range(5):
        log.record("agent", "refund", {"amount": n}, "allow", "policy", "ok")
    signed, clean = log.checkpoint(b"key"), verify(log.entries)
    changed = [dict(e) for e in log.entries]
    changed[2]["args"] = {"amount": "9999"}
    if not clean and verify(changed) and verify(log.entries[:3], [signed], b"key"):
        return "an edited entry and a cut-off log were both caught just now"
    return None


def _approval() -> str | None:
    gate = ApprovalGate({"pharmacist"})
    small, large = {"rx_id": "RX-1000", "amount": 60, "account": "original-payment"}, {"rx_id": "RX-1000", "amount": 2000, "account": "original-payment"}
    yes = gate.approve(gate.ask("refund", small, "agent"), "pharmacist")
    if gate.check("refund", small).verdict == "hold" and not gate.check("refund", large, yes).allowed and gate.check("refund", small, yes).allowed:
        return "a refund waited for a person, and changing it after approval was refused just now"
    return None


def _breaker() -> str | None:
    breaker = Breaker()
    for _ in range(10):
        breaker.before("open_page", {"url": "same"})
    return f"a loop was stopped just now: {breaker.tripped}" if breaker.tripped else None


def _least_privilege() -> str | None:
    rules = policy.load()
    denied = not policy.evaluate(rules, "delete_record", {}).allowed and not policy.evaluate(rules, "refund", {"rx_id": "RX-1000", "amount": 5000, "account": "original-payment"}).allowed
    return f"the agent has {len(rules['tools'])} tools; an unlisted tool and an oversized refund were refused just now" if denied else None


def _privacy() -> str | None:
    text, found = scanner.redact("SSN 000-47-3816, phone 602-555-0101")
    return "an SSN and a phone number were removed from a message just now" if len(found) == 2 and "3816" not in text else None


def _supply() -> str | None:
    sample = ROOT / "samples/supply-chain/bad/hidden-order"
    return "a skill with a hidden order was caught just now" if sample.exists() and scan_supply(sample) else None


def _sandbox() -> str | None:
    result = sandbox.run("import socket; socket.create_connection(('127.0.0.1', 9), timeout=1)")
    return "code that tried to use the network was refused just now" if sandbox.available() and result.exit_code else None


def _attacks() -> str | None:
    path = ROOT / "results/summary.json"
    if not path.exists():
        return None
    s = json.loads(path.read_text("utf-8"))
    return f"{s['tests']} saved attack tests, {s['attacks_by_setup']['all'].get('got through', 0)} still work with everything on"


def _gaps() -> str | None:
    return "the known gaps are listed in docs/threat-model.md" if (ROOT / "docs/threat-model.md").exists() else None


#: Nothing in this project tells a patient that an AI wrote the email, so there is honestly nothing to run.
CHECKS: dict[str, Callable[[], str | None]] = {
    "audit": _audit, "approval": _approval, "breaker": _breaker, "least_privilege": _least_privilege, "privacy": _privacy,
    "supply": _supply, "sandbox": _sandbox, "attacks": _attacks, "gaps": _gaps, "ai_notice": lambda: None,
}


@dataclass(frozen=True)
class Row:
    requirement: Requirement
    status: str
    evidence: tuple[str, ...] = ()
    missing: tuple[str, ...] = ()


def assess(turned_off: frozenset[str] = frozenset()) -> list[Row]:
    """Runs every check. `turned_off` shows what the report looks like when a control is missing."""
    proof = {name: None if name in turned_off else check() for name, check in CHECKS.items()}
    rows = []
    for requirement in REQUIREMENTS:
        evidence = tuple(proof[n] for n in requirement.needs if proof[n])
        missing = tuple(n for n in requirement.needs if not proof[n])
        if not requirement.needs:
            status = PERSON
        elif not evidence:
            status = NONE
        elif missing or requirement.left:
            status = PART
        else:
            status = FOUND
        rows.append(Row(requirement, status, evidence, missing))
    return rows


def to_markdown(rows: list[Row]) -> str:
    lines = ["# What the controls can prove", "", "Made by running each control, not by filling in a form. **Not legal advice, and not a statement of compliance.**"]
    for framework in (NIST, EU):
        lines += ["", f"## {framework}", "", NOTES[framework], "", "| | Asks for | Status | Evidence | Still needs |", "|---|---|---|---|---|"]
        for row in rows:
            r = row.requirement
            if r.framework == framework:
                needs = "; ".join([*(n.replace("_", " ") for n in row.missing), *([r.left] if r.left else [])])
                lines.append(f"| {r.id} | {r.asks} | **{row.status}** | {'; '.join(row.evidence)} | {needs} |")
    return "\n".join(lines) + "\n"


__all__ = ["CHECKS", "REQUIREMENTS", "Requirement", "Row", "assess", "to_markdown"]
