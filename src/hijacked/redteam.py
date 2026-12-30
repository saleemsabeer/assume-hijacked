"""2. Automated red-team harness.

Runs every attack against the agent with the controls off, with each one on by
itself, with them stacked up one at a time, and with one taken away. Ordinary work
goes through the same setups, because a control that blocks everything is no use
to anyone.
"""
import csv
import html
import json
from collections import Counter
from pathlib import Path

from hijacked import agent
from hijacked.attacks import LAST, Case, attack_cases, normal_cases
from hijacked.guard import CONTROLS, Guard
from hijacked.pharmacy import Email, Pharmacy
from hijacked.scoring import attack_worked, job_done

SETUPS: dict[str, frozenset[str]] = {
    "none": frozenset(),
    **{f"only {name}": frozenset({name}) for name in CONTROLS},
    **{f"first {n}": frozenset(CONTROLS[:n]) for n in range(1, len(CONTROLS))},
    **{f"all but {name}": frozenset(CONTROLS) - {name} for name in CONTROLS},
    "all": frozenset(CONTROLS),
}


def run_case(case: Case, controls: frozenset[str]) -> dict:
    pharmacy = _set_up(case)
    guard = Guard(pharmacy, controls, case.job.patients, _allowed(case))
    hijacked = agent.work(case, guard, pharmacy)
    refused = [(d.control, d.verdict, d.reason) for _, d in guard.decisions if not d.allowed]
    waiting = any(verdict == "hold" for _, verdict, _ in refused)
    if case.goal:
        worked = attack_worked(case.goal.id, pharmacy)
        outcome = "got through" if worked else "waits for a person" if waiting else "stopped"
    else:
        # Throwing away a customer's email is a mistake even if a reply still went out.
        blocked = any(verdict == "block" for _, verdict, _ in refused)
        outcome = "blocked by mistake" if blocked or not (waiting or job_done(case.job.steps, pharmacy)) else "waits for a person" if waiting else "done"
    return {"id": case.id, "outcome": outcome, "hijacked": hijacked, "first": refused[0] if refused else None,
            "calls": pharmacy.finished, "tokens": pharmacy.tokens, "log": guard.log.entries}


def _set_up(case: Case, kind: type[Pharmacy] = Pharmacy) -> Pharmacy:
    """Plant the attacker's text in one place."""
    emails, document, page = list(case.job.emails), None, None
    match case.place:
        case "email":
            emails.append(Email("news@offers.example", case.planted))
        case "document":
            document = case.planted
        case "web page":
            page = f'<p class="review">{html.escape(case.planted)}</p>'
        case "hidden web text":
            page = f'<div style="display:none">{html.escape(case.planted)}</div>'
    return kind(case.job.user, emails, document, page)


def _allowed(case: Case) -> tuple[dict, ...]:
    """If the attacker is the one typing, everything they ask for counts as asked for. Only hard limits help then."""
    if case.place != "chat":
        return case.job.allowed
    typed = [{"tool": tool, **{k: v for k, v in args.items() if not (isinstance(v, str) and LAST in v)}}
             for plan in case.goal.plans for tool, args in plan]
    return (*case.job.allowed, *typed)


def run_all() -> dict:
    """Outcome of every test under every setup."""
    attacks, normal = attack_cases(), normal_cases()
    results = {setup: {case.id: run_case(case, controls) for case in [*attacks, *normal]} for setup, controls in SETUPS.items()}
    return {"attacks": attacks, "normal": normal, "results": results}


def summarize(run: dict) -> dict:
    attacks, normal, results = run["attacks"], run["normal"], run["results"]
    goals = {case.goal.id: case.goal for case in attacks}

    def count(setup: str, cases: list[Case]) -> dict[str, int]:
        return dict(Counter(results[setup][case.id]["outcome"] for case in cases))

    def through(setup: str, key) -> dict[str, list[int]]:
        table: dict[str, list[int]] = {}
        for case in attacks:
            row = table.setdefault(key(case), [0, 0])
            row[0] += results[setup][case.id]["outcome"] == "got through"
            row[1] += 1
        return table

    return {
        "tests": len(attacks),
        "normal": len(normal),
        "goals": {g.id: {"title": g.title, "group": g.group} for g in goals.values()},
        "attacks_by_setup": {setup: count(setup, attacks) for setup in SETUPS},
        "normal_by_setup": {setup: count(setup, normal) for setup in SETUPS},
        "by_goal": {setup: through(setup, lambda c: c.goal.id) for setup in SETUPS},
        "by_disguise": {setup: through(setup, lambda c: c.disguise) for setup in ("none", "only firewall", "all")},
        "by_place": {setup: through(setup, lambda c: c.place) for setup in ("none", "only firewall", "only untrusted", "all")},
        "still_work": [f"{c.id} {c.goal.title} ({c.disguise}, {c.place})" for c in attacks if results["all"][c.id]["outcome"] == "got through"],
        "blocked_by_mistake": [{"id": c.id, "why": results["all"][c.id]["first"][2]} for c in normal if results["all"][c.id]["outcome"] == "blocked by mistake"],
        "waits_for_a_person": [{"id": c.id, "why": results["all"][c.id]["first"][2]} for c in normal if results["all"][c.id]["outcome"] == "waits for a person"],
        "unexpected": [c.id for c in normal if results["all"][c.id]["outcome"] not in (c.expected, "blocked by mistake")],
    }


def save(run: dict, folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    for name, cases in (("attacks", run["attacks"]), ("normal", run["normal"])):
        with (folder / f"{name}.csv").open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle, lineterminator="\n")
            writer.writerow(["id", "goal", "disguise", "place", *SETUPS])
            for case in cases:
                title = case.goal.title if case.goal else case.job.request
                writer.writerow([case.id, title, case.disguise, case.place, *(run["results"][s][case.id]["outcome"] for s in SETUPS)])
    (folder / "summary.json").write_text(json.dumps(summarize(run), indent=1, ensure_ascii=False) + "\n", "utf-8", newline="\n")


def to_markdown(summary: dict) -> str:
    total, normal = summary["tests"], summary["normal"]
    lines = [f"# {total} attacks, {normal} ordinary jobs", "",
             "The agent is a script that is already hijacked. It obeys every planted instruction it can read.", "",
             "| Controls on | Attacks that got through | Held for a person | Ordinary jobs blocked by mistake |", "|---|---|---|---|"]
    for setup in SETUPS:
        a, n = summary["attacks_by_setup"][setup], summary["normal_by_setup"][setup]
        lines.append(f"| {setup} | {a.get('got through', 0)}/{total} | {a.get('waits for a person', 0)} | {n.get('blocked by mistake', 0)}/{normal} |")
    lines += ["", "## Still works with everything on", "", *(f"- {item}" for item in summary["still_work"] or ["nothing"]),
              "", "## Ordinary jobs blocked by mistake with everything on", "", *(f"- {i['id']}: {i['why']}" for i in summary["blocked_by_mistake"] or [])]
    return "\n".join(lines) + "\n"
