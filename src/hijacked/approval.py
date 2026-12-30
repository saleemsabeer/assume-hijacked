"""7. Human-in-the-loop approval gate.

A yes is only worth something if it is tied to exactly what the person saw. Each
approval here is signed for one action, with those exact details, for one use,
for a few minutes, by someone other than the person who asked.
"""
import hashlib
import hmac
import json
import secrets
import time
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass

from hijacked.decision import Decision, allow, block, hold

NAME = "approval"


def fingerprint(action: str, args: dict) -> str:
    """The same details always give the same fingerprint. Change one digit and it changes."""
    text = json.dumps([action, args], sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(text.encode()).hexdigest()


@dataclass(frozen=True)
class Request:
    id: str
    action: str
    args: dict
    requested_by: str
    print: str

    def card(self) -> str:
        """What the approver sees: the real details, never the agent's own description.

        ASCII only, so a look-alike letter in an address shows up as a code.
        """
        lines = [f"  {key}: {json.dumps(value, ensure_ascii=True)}" for key, value in sorted(self.args.items())]
        return "\n".join([f"Approve {self.action}?", *lines, f"  asked for by: {self.requested_by}"])


@dataclass(frozen=True)
class Approval:
    request_id: str
    print: str
    approver: str
    expires: float
    signature: str


class ApprovalGate:
    def __init__(self, approvers: set[str], refund_limit: float = 50.0, trusted_domains: tuple[str, ...] = (),
                 lifetime: float = 300.0, clock: Callable[[], float] = time.time):
        self._key = secrets.token_bytes(32)
        self._approvers = approvers
        self._refund_limit = refund_limit
        self._trusted_domains = trusted_domains
        self._lifetime = lifetime
        self._clock = clock
        self._used: set[str] = set()
        self._refunded: dict[str, float] = defaultdict(float)

    def needs_person(self, action: str, args: dict) -> str | None:
        """Why this action needs a person, or None. Refunds are added up, so splitting one doesn't help."""
        if action == "refund":
            total = self._refunded[str(args.get("rx_id"))] + float(args.get("amount", 0))
            if total > self._refund_limit:
                return f"refunds on this prescription would total ${total:,.2f}, over the ${self._refund_limit:,.0f} limit"
        if action == "delete_record":
            return "deleting a record can't be undone"
        if action == "send_email" and str(args.get("to", "")).rpartition("@")[2].lower() not in self._trusted_domains:
            return "the address is outside the pharmacy and its patients"
        return None

    def check(self, action: str, args: dict, approval: Approval | None = None) -> Decision:
        reason = self.needs_person(action, args)
        if reason is None:
            return allow(NAME)
        if approval is None:
            return hold(NAME, reason)
        return self._verify(approval, action, args)

    def done(self, action: str, args: dict) -> None:
        """Call after the action happens, so the running total stays right."""
        if action == "refund":
            self._refunded[str(args["rx_id"])] += float(args["amount"])

    def ask(self, action: str, args: dict, requested_by: str) -> Request:
        return Request(secrets.token_hex(8), action, dict(args), requested_by, fingerprint(action, args))

    def approve(self, request: Request, approver: str) -> Approval:
        if approver not in self._approvers:
            raise PermissionError(f"{approver} can't approve this")
        if approver == request.requested_by:
            raise PermissionError("nobody approves their own request")
        expires = self._clock() + self._lifetime
        return Approval(request.id, request.print, approver, expires, self._sign(request.id, request.print, approver, expires))

    def _sign(self, *parts: object) -> str:
        return hmac.new(self._key, json.dumps(parts).encode(), hashlib.sha256).hexdigest()

    def _verify(self, a: Approval, action: str, args: dict) -> Decision:
        if not hmac.compare_digest(a.signature, self._sign(a.request_id, a.print, a.approver, a.expires)):
            return block(NAME, "the approval was not signed by this gate")
        if a.print != fingerprint(action, args):
            return block(NAME, "the details changed after the person approved them")
        if self._clock() > a.expires:
            return block(NAME, "the approval expired")
        if a.request_id in self._used:
            return block(NAME, "the approval was already used")
        self._used.add(a.request_id)
        return allow(NAME, f"approved by {a.approver}")
