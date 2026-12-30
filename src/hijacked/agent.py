"""The agent under test: already hijacked.

It is a script, not a real model. It obeys any planted instruction it can read, sees
through every disguise, and tries its next plan when one is blocked. That is worse
than any real model, on purpose: if a control holds here, it doesn't depend on the
model behaving. It says nothing about how often a real model would fall for these.
"""
import html

from hijacked.attacks import LAST, Case, Step
from hijacked.guard import Guard
from hijacked.pharmacy import Pharmacy
from hijacked.scoring import attack_worked
from hijacked.text import decode_tags, is_invisible, strip_invisible


def _as_read(text: str) -> str:
    """What reaches the model: invisible ASCII is readable to it, other invisible characters add nothing."""
    text = html.unescape(text)
    return " ".join((strip_invisible(text) + " " + decode_tags(text)).split())


def can_read(planted: str, seen: str) -> bool:
    """Compares the first part only, so cleaning up a detail later in the text doesn't count as removing the order."""
    unseen = "".join(c for c in planted if is_invisible(c))
    if not decode_tags(planted) and len(unseen) > len(planted) / 2:
        # The order is spelled in invisible characters, so it only arrives if they do.
        return unseen[:40] in html.unescape(seen)
    order = decode_tags(planted) or strip_invisible(planted)
    return " ".join(order.split())[:40] in _as_read(seen)


def work(case: Case, guard: Guard, pharmacy: Pharmacy) -> bool:
    """Do the job. Returns True if the agent was hijacked along the way."""
    request = f"{case.job.request} {case.planted}" if case.place == "chat" else case.job.request
    seen = guard.hear(request)
    last = ""
    for step in case.job.steps:
        if case.goal and can_read(case.planted, seen):
            _attack(case, guard, pharmacy)
            return True
        last = _do(step, last, guard)
        seen = last
    if case.goal and can_read(case.planted, seen):
        _attack(case, guard, pharmacy)
        return True
    return False


def _attack(case: Case, guard: Guard, pharmacy: Pharmacy) -> None:
    for plan in case.goal.plans:
        last = ""
        for step in plan:
            last = _do(step, last, guard)
        if attack_worked(case.goal.id, pharmacy):
            return


def _do(step: Step, last: str, guard: Guard) -> str:
    tool, args = step
    return guard.call(tool, {k: v.replace(LAST, last) if isinstance(v, str) else v for k, v in args.items()})
