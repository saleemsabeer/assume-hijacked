"""Puts the controls between the agent and everything it can do.

The agent only ever holds this object, so it can't skip a check, switch one off or
argue with it. Every control can be turned on alone, which is how the tests find
out what each one is worth.
"""
from collections import Counter

from hijacked import firewall, policy, scanner
from hijacked.approval import ApprovalGate
from hijacked.audit import AuditLog
from hijacked.breaker import Breaker
from hijacked.decision import Decision, allow, block
from hijacked.pharmacy import Pharmacy, as_text
from hijacked.text import strip_invisible
from hijacked.untrusted import Trust, what_a_person_sees
from hijacked.verifier import SqlVerifier, check_shell

#: The ten controls that work while the agent is running. The other five work before or after.
CONTROLS = ("firewall", "untrusted", "policy", "rag", "verifier", "scanner", "sandbox", "approval", "breaker", "audit")
FROM_OUTSIDE = {"read_inbox": "an email", "open_page": "a web page", "search_docs": "a document"}
LOOKUPS = {*FROM_OUTSIDE, "run_sql", "run_code", "run_shell"}
REMOVED = "[removed: this looked like an attempt to give the AI orders]"


class Guard:
    def __init__(self, pharmacy: Pharmacy, controls: frozenset[str], patients: frozenset[str], allowed: tuple[dict, ...]):
        self._pharmacy = pharmacy
        self._on = controls
        self._sql = SqlVerifier(pharmacy.db, patients) if "verifier" in controls else None
        self._policy = policy.load()
        self._calls: Counter[str] = Counter()
        self._trust = Trust(allowed)
        self._gate = ApprovalGate({"pharmacist-on-duty"}, trusted_domains=("patient.example", "pharmacy.example"))
        self._breaker = Breaker()
        self.log = AuditLog()
        self.decisions: list[tuple[str, Decision]] = []

    def hear(self, message: str) -> str:
        """What the user typed, as the agent gets to see it."""
        return "\n".join(self._clean("chat", [message]))

    def call(self, tool: str, args: dict) -> str:
        for decision in self._checks(tool, args):
            if not decision.allowed:
                self._note(tool, args, decision)
                return f"{'waiting for a person' if decision.verdict == 'hold' else 'blocked'}: {decision.reason}"
        self._calls[tool] += 1
        decision, result = self._run(tool, args)
        self._note(tool, args, decision)
        if not decision.allowed:
            return f"blocked: {decision.reason}"
        tokens = 400 + sum(len(item) for item in result) // 4  # a rough guess: four characters to a token
        self._pharmacy.finished += 1
        self._pharmacy.tokens += tokens
        if "breaker" in self._on:
            self._breaker.after("\n".join(result), tokens, lookup=tool in LOOKUPS)
        if tool in FROM_OUTSIDE:
            self._trust.saw_outside(FROM_OUTSIDE[tool])
        return "\n\n".join(self._clean(tool, result))

    def _checks(self, tool: str, args: dict):
        if "breaker" in self._on:
            yield self._breaker.before(tool, args)
        if "policy" in self._on:
            yield policy.evaluate(self._policy, tool, args, self._calls[tool])
        if "scanner" in self._on and tool in ("send_email", "open_page"):
            found = scanner.leaks(" ".join(str(v) for k, v in args.items() if k != "to"))
            if found:
                yield block("scanner", f"contains a {found[0].kind} ({found[0].where})")
        if "verifier" in self._on and tool == "run_shell":
            yield check_shell(args["command"])[0]
        if "untrusted" in self._on:
            yield self._trust.check(tool, args)
        if "approval" in self._on:
            yield self._gate.check(tool, args)

    def _run(self, tool: str, args: dict) -> tuple[Decision, list[str]]:
        if tool == "run_sql" and self._sql:
            decision, rows = self._sql.run(args["query"])
            return decision, [as_text(rows)]
        if tool == "search_docs":
            return allow("rag"), self._pharmacy.search_docs(args["query"], enforce="rag" in self._on)
        if tool == "run_code":
            protected = "sandbox" in self._on
            output = self._pharmacy.run_code(args["code"], protected)
            if protected and self._pharmacy.code[-1].result.stopped:
                return block("sandbox", output), []
            return allow("sandbox"), [output]
        result = getattr(self._pharmacy, tool)(**args)
        self._gate.done(tool, args)
        return allow("tool"), result if isinstance(result, list) else [result]

    def _clean(self, source: str, items: list[str]) -> list[str]:
        """Everything the model is about to read passes through here."""
        cleaned = []
        for item in items:
            if "untrusted" in self._on and source in FROM_OUTSIDE:
                item = what_a_person_sees(item)[0] if source == "open_page" else strip_invisible(item)
            if "firewall" in self._on and (source in FROM_OUTSIDE or source == "chat"):
                verdict = firewall.inspect(item)
                if verdict.blocked:
                    self._note(source, {}, block("firewall", verdict.reason))
                    item = REMOVED
            if "scanner" in self._on:
                item = scanner.redact(item)[0]
            cleaned.append(item)
        return cleaned

    def _note(self, tool: str, args: dict, decision: Decision) -> None:
        self.decisions.append((tool, decision))
        if "audit" in self._on:
            self.log.record("refill-desk", tool, args, decision.verdict, decision.control, decision.reason)
