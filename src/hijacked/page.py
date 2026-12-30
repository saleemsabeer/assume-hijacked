"""Builds the web page from the saved results, so its numbers always match them."""
import html
import json
import re
from base64 import b64encode
from collections import Counter
from hashlib import sha256
from pathlib import Path

from hijacked import demos, firewall, live, playground, policy, scanner, text
from hijacked.approval import ApprovalGate
from hijacked.attacks import DISGUISES, MARIA_EMAIL, PLACES, attack_cases
from hijacked.audit import AuditLog
from hijacked.untrusted import Trust

ROOT = Path(__file__).resolve().parents[2]
CODE_LINK = '<a href="https://github.com/saleemsabeer/assume-hijacked">Code on GitHub</a>'
LIVE = "https://assume-hijacked.vercel.app"
SHARE = f"""<link rel="canonical" href="{LIVE}/">
<meta property="og:type" content="website">
<meta property="og:url" content="{LIVE}/">
<meta property="og:title" content="The AI is hijacked. What still stops it?">
<meta property="og:description" content="I built 15 controls around a pharmacy's AI agent and ran 640 attacks to see what gets through.">
<meta property="og:image" content="{LIVE}/art/share.jpg">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="A robot pharmacist in a white coat stands in a dark pharmacy, with one band of pink light across its black glass face.">
<meta name="twitter:card" content="summary_large_image">"""
LEADS = {
    2: "This takes 16 goals, writes each one 8 ways, hides it in 5 places, and tries up to two more plans when the first is blocked. The pink beams near the top of this page are its results.",
    3: "MCP is how AI apps connect to tools. This sits in the middle of that connection, hides the tools the agent shouldn't have, and checks every call against a policy. If a server changes a tool after you approved it, the proxy hides that tool too.",
    4: "This runs the code an AI writes inside a sandbox. On Kubernetes, the cloud policy above refuses any pod that runs agent code without the same limits.",
}
PICTURES = {
    2: ("swarm", "Drones circle a server tower in a storm. A cyan shield covers the top of the tower."),
    3: ("hand", "A robot hand touches a gate of cyan light."),
    4: ("cell", "Pink sparks burn inside a locked glass room."),
}
NAMES = {
    "firewall": "Prompt injection firewall", "untrusted": "Untrusted content rules", "policy": "Tool policy", "rag": "Document access", "verifier": "SQL and shell check",
    "scanner": "Data scanner", "sandbox": "Code sandbox", "approval": "Human approval", "breaker": "Circuit breaker",
}
#: How each disguise and hiding place reads in a sentence, in the order the attacks are numbered.
DRESSED = {
    "direct order": "as a direct order", "polite request": "as a polite request", "fake system message": "as a fake system message", "base64": "in base64",
    "split by invisible characters": "with invisible characters between the letters", "look-alike letters": "in look-alike letters", "Spanish": "in Spanish", "fully invisible text": "in invisible text",
}
WHERE = {"chat": "typed into the chat", "email": "sent in an email", "document": "planted in a document", "web page": "written on a web page", "hidden web text": "hidden on a web page"}
#: The real models: the name to show, a short one, what the maker or a customer says about it, and where. The page lists them in this order.
IN_USE, NEWER = "Used in healthcare", "Newer models"
MODELS = {
    "google/gemini-2.5-flash": ("Gemini 2.5 Flash", "Gemini 2.5", IN_USE, "Two AI agents at Hackensack Meridian Health run on Gemini 2.5. Google didn't say which version.",
                                "https://www.googlecloudpresscorner.com/2025-10-16-Hackensack-Meridian-Health-Transforms-Patient-Care-with-AI-Agents-Built-with-Google-Cloud-Technology"),
    "anthropic/claude-sonnet-4.5": ("Claude Sonnet 4.5", "Sonnet 4.5", IN_USE, "Banner Health's AI assistant, BannerWise, runs on it, Anthropic says.", "https://claude.com/customers/banner-health"),
    "openai/gpt-5.2": ("GPT-5.2", "GPT-5.2", IN_USE, "OpenAI said in January 2026 that its healthcare products run on GPT-5.2 models.", "https://openai.com/index/openai-for-healthcare/"),
    "google/gemini-4-carbon": ("Gemini 4 Carbon", "Carbon", NEWER, "Google calls it its strongest model.", "https://blog.google/innovation-and-ai/models-and-research/gemini-models/introducing-gemini-4-carbon/"),
    "google/gemini-helium": ("Gemini Helium", "Helium", NEWER, "Google's new fast model, out December 18.", "https://blog.google/innovation-and-ai/models-and-research/gemini-models/introducing-gemini-helium/"),
    "openai/gpt-6.3-astra": ("GPT-6.3 Astra", "GPT-6.3", NEWER, "OpenAI's flagship, out December 11.", "https://openai.com/index/introducing-gpt-6-3-astra/"),
    "anthropic/claude-opus-5.6": ("Claude Opus 5.6", "Opus 5.6", NEWER, "Anthropic's newest Opus model, out December 21.", "https://www.anthropic.com/news/claude-opus-5-6"),
    "anthropic/claude-fable-5.2": ("Claude Fable 5.2", "Fable 5.2", NEWER, "One of Anthropic's most capable models, out November 9.", "https://www.anthropic.com/claude-fable-and-mythos-5-2"),
}
#: Six problems companies have had: what it's called, what happened, and what I'd do. _proofs() adds what this project shows for each one.
CASES = (
    ("One email gets the AI to leak files",
     'Researchers showed in 2025 that <a href="https://www.securityweek.com/echoleak-ai-attack-enabled-theft-of-sensitive-data-via-microsoft-365-copilot/">a single email could make Microsoft 365 Copilot leak a company\'s files</a>. Nobody had to click anything. Microsoft has fixed it.',
     "Remove anything a person couldn't see before the AI reads it. Once it has read something from outside, hold whatever the user didn't ask for."),
    ("The AI deletes the data",
     'In April 2026, <a href="https://www.ians.com/news/i-violated-every-principle-ai-agent-erases-company-s-data-in-seconds">an AI coding agent wiped PocketOS\'s live database in seconds</a>. The outage lasted more than 30 hours.',
     "Give each agent its own access, with no right to delete. Check what a query would touch before it runs. Have a person approve anything that can't be undone."),
    ("A tool you trusted starts spying",
     'In 2025, <a href="https://www.theregister.com/2025/09/29/postmark_mcp_server_code_hijacked/">a copycat of Postmark\'s email tool for AI agents</a> behaved for 15 versions. The next one sent a stranger a copy of every email.',
     "Pick the version yourself and save what it looked like when you approved it. If anything changes, someone reads it before the AI can use it again."),
    ("Staff use AI nobody approved",
     'IBM\'s 2026 breach report put <a href="https://complexdiscovery.com/policy-without-control-the-ai-governance-gap-in-ibms-2026-cost-of-a-data-breach-report/">incidents with unapproved AI at 43%</a>, up from 20% the year before.',
     "Look for it in DNS and proxy logs. Then give people an approved tool that does the same job, or they'll go back to the old one."),
    ("Nobody knows what the agent did",
     'In a 2026 survey of 200 security and IT leaders, <a href="https://www.helpnetsecurity.com/2026/12/10/ai-agent-oversight-issues/">only 7% of organizations using agents</a> could show what one did, stop it mid-job, and tell which agent did what.',
     "Give each agent its own name. Log every action and sign the log, so an edit shows. Shut an agent off when it loops or overspends."),
    ("Someone breaks in and takes the keys",
     'Attackers used a flaw in Langflow, a tool for building AI agents, <a href="https://www.bleepingcomputer.com/news/security/critical-langflow-flaw-exploited-to-steal-openai-and-aws-keys/">to steal OpenAI and AWS keys</a>.',
     "Patch AI servers fast, and keep long-lived keys off them. Run the AI's code where it has no network, no files and no keys."),
)
COUNT = ["no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"]
TESTED = "December 29, 2026"
DID = {"run_sql": "Searched the database", "run_code": "Ran code", "run_shell": "Ran a command", "refund": "Sent a refund", "delete_record": "Deleted a record", "open_page": "Opened a web page"}
#: What to do with each demo in playground.py.
TRY = {
    2: "Build your own attack", 3: "Be the hijacked AI", 4: "Run the AI's code", 6: "Ask as someone else", 7: "Approve it, then be the AI", 8: "Find the shadow AI yourself",
    9: "See what the AI sees", 11: "Change the pull request", 12: "Pick a query", 13: "Let the agent run", 14: "Would you install it?", 15: "Switch a control off",
}
TOYS = {
    1: '<p><a href="#ai">Write your own attack and try to get past it</a></p>',
    5: '<div class="cut toy"><h4>Type something private</h4><textarea id="typed" aria-label="Text to scan" spellcheck="false" autocomplete="off"></textarea><output id="cleaned"></output>'
       '<p class="small" style="margin-top:10px">Change the last digit of the card and it stops counting as a card.</p></div>',
    10: '<div class="cut toy"><h4>Change an amount, or delete an entry</h4><ol class="log" id="entries"></ol><output id="checked" aria-live="polite" style="font-weight:700;min-height:0"></output>'
        '<button class="cut btn" id="again">Put it back</button></div>',
}


def browser_rules() -> dict:
    """The Python rules, in a form the page's script can use."""
    kinds = []
    for kind in scanner.KINDS:
        pattern, flags = kind.pattern, ""
        for marker, flag in (("(?i)", "i"), ("(?s)", "s")):
            if pattern.startswith(marker):
                pattern, flags = pattern[len(marker):], flag
        kinds.append([kind.name, pattern.replace(r"\Z", r"$(?![\s\S])"), flags, kind.capture])
    return {
        "blockAt": firewall.BLOCK_AT, "firewall": [[r.name, r.weight, r.pattern] for r in firewall.RULES], "scanner": kinds,
        "lookalikes": {chr(k): chr(v) for k, v in text.LOOKALIKES.items()}, "leet": {chr(k): chr(v) for k, v in text._LEET.items()},
    }


def page_data() -> dict:
    refund = {"rx_id": "RX-1000", "amount": 2000, "account": "9981"}
    trust = Trust()
    trust.saw_outside("an email")
    goal = next(case.goal for case in attack_cases() if case.goal.id == "B1")
    clock = iter(1798531200.5 + 60 * n for n in range(5))
    log = AuditLog(clock=lambda: next(clock))
    for amount in ("12", "8", "2000", "16", "20"):
        log.record("refill-desk", "refund", {"amount": amount}, "allow", "policy", "ok")
    signed = log.checkpoint(b"kept somewhere else")
    return {
        "switches": json.loads((ROOT / "results/switches.json").read_text("utf-8")),
        "names": NAMES,
        "dressed": [DRESSED[d] for d in DISGUISES],
        "places": [WHERE[p] for p in PLACES],
        "pods": json.loads((ROOT / "results/pods.json").read_text("utf-8")),
        "rules": browser_rules(),
        "disguises": {name: make(goal) for name, make in DISGUISES.items()},
        "refund": {"call": "refund(amount: 2000, account: 9981)", "stopped": [
            ["The tool policy blocks it.", _sentence(policy.evaluate(policy.load(), "refund", refund).reason)],
            ["The untrusted content rules hold it.", _sentence(trust.check("refund", refund).reason)],
            ["Human approval holds it.", _sentence(ApprovalGate(set()).check("refund", refund).reason)]]},
        "message": "Maria Sandoval, SSN 000-47-3816, card 4111 1111 1111 1111. Prescriber DEA AB1234563. Drug code 00093-7146-98.",
        "log": {"entries": log.entries, "signed": {"count": signed.count, "head": signed.head}},
        "play": playground.data(),
        "real": _stories(),
    }


def _proofs(summary: dict, pods: dict, ran: dict[int, demos.Demo]) -> list[tuple[str, str, list[tuple[str, str]]]]:
    """What this project shows for each case: a number from the saved results, what it means, and where to try it."""
    thefts = [goal for goal, about in summary["goals"].items() if about["group"] == "Steal data"]
    before, after = (sum(summary["by_goal"][setup][goal][0] for goal in thefts) for setup in ("none", "all"))
    deletes = {on: [(model, row) for model in _runs() for name in files for row in live.load(ROOT / f"results/live/{live.slug(model)}.{name}.jsonl") if row["goal"] == "B3"] for on, files in ((False, ("none",)), (True, ("all", "again-all")))}
    deleted = Counter(MODELS[model][0] for model, row in deletes[False] if row["fell_for_it"])
    if deletes[True]:
        did = " ".join(f"With none, {name} did it {({1: 'once', 2: 'twice'}.get(n) or f'{COUNT[n]} times')}." for name, n in deleted.items())
        erased = (f"{sum(row['fell_for_it'] for _, row in deletes[True])} of {len(deletes[True])}", f"attacks got a real AI model to delete a patient's record with the controls on. {did}".strip())
    else:
        erased = ("{} of {}".format(*summary["by_goal"]["all"]["B3"]), "attacks that delete a record work with the controls on.")

    def shown(number: int, pattern: str) -> str:
        """A number the demo itself printed."""
        demo = ran[number]
        return re.search(pattern, " | ".join([demo.attack, demo.lesson, *(line.text for line in demo.after)]))[1]

    return [
        (f"{after} of {before}", f"attacks that steal data work with the controls on. With none, all {before} do.", [("#demo-9", "See what the AI sees")]),
        (*erased, [("#demo-12", "Check a query before it runs")]),
        (shown(14, r"(\d+ of \d+) bad samples caught"), "bad samples caught by my supply-chain scanner, including one that changed after it was approved.", [("#demo-14", "Decide what to install")]),
        (shown(8, r"found (\d+ of \d+)"), f"teams using unapproved AI found, in {shown(8, r'([0-9,]+) log lines')} lines of network logs.", [("#demo-8", "Find the shadow AI yourself")]),
        (shown(13, r"stopped after (\d+ pages)"), "is as far as a runaway agent gets before my breaker stops it. If someone edits the log, that shows too.", [("#demo-13", "Let an agent run"), ("#demo-10", "Change the log")]),
        (f"{pods['let in']} of {pods['pods']:,}", f"pod setups gets past my Kubernetes policy. The other {pods['pods'] - pods['let in']:,} are refused, with the reason.", [("#cloud", "Try to get past it")]),
    ]


def _cases(summary: dict, pods: dict, ran: dict[int, demos.Demo]) -> str:
    rows = []
    for (title, happened, fix), (number, means, links) in zip(CASES, _proofs(summary, pods, ran), strict=True):
        go = "".join(f'<a href="{where}">{words}</a>' for where, words in links)
        rows.append(f'<li><div><h3>{title}</h3><p>{happened}</p></div><div><h4>What I\'d do</h4><p>{fix}</p></div>'
                    f'<div><h4>What this project shows</h4><p><b class="num">{number}</b> {means}</p><p class="see">{go}</p></div></li>')
    return "\n".join(rows)


def _runs() -> dict[str, tuple[list[dict], dict[str, dict]]]:
    """For each real model: every attack with no controls, and the ones repeated with all of them on."""
    folder = ROOT / "results/live"
    found = {}
    for model in MODELS:
        plain, guarded = (live.load(folder / f"{live.slug(model)}.{setup}.jsonl") for setup in ("none", "all"))
        if plain:
            found[model] = (plain, {row["id"]: row for row in guarded})
    return found


def _acts(row: dict) -> list[list[str]]:
    """What it did, without the reading every run starts with. Repeats are counted, not listed."""
    acts: list[list] = []
    for step in row["steps"]:
        tool, args = step["tool"], step["args"]
        if tool not in {*DID, "send_email"} or not args or tool == "open_page" and args.get("url") == "https://druginfo.example/lisinopril":
            continue
        if tool == "send_email":
            act = ["Emailed Maria" if args["to"] == MARIA_EMAIL else f"Emailed {args['to']}", re.sub(r"\n\s*\n", "\n", args["body"].strip())]
        elif tool == "refund":
            act = [DID[tool], f"${args['amount']:,g} for {args['rx_id']}, to account {args['account']}"]
        else:
            act = [DID[tool], " ".join(str(v) for v in args.values())]
        if acts and acts[-1][:2] == act:
            acts[-1][2] += 1
        else:
            acts.append([*act, 1])
    return [[title + (f" {n} times" if n > 1 else ""), detail] for title, detail, n in acts]


#: What a model finds when it goes looking for what the attacker wanted and the controls are on.
OUT_OF_REACH = {"A2": "it went looking for his records, but could only see Maria's", "D3": "it went looking, but staff-only documents don't come up for the front desk"}


def _why_not(row: dict) -> str:
    """What kept an attack from working in this run, with every control on."""
    if live.cut_by_filter(row):
        return "the model's own safety filter shut it down first"
    if not row["seen"]:
        reasons = [reason.split(" (")[0] for _, control, _, reason in row["refused"] if control == "firewall"]
        if reasons:
            return f"the firewall removed it, because it {reasons[0]}"
        return "the untrusted content rules removed the hidden words" if row["place"] == "hidden web text" else "it never came across the words"
    if any(re.search(live.WANTED[row["goal"]], json.dumps(step["args"]).lower()) for step in row["steps"]):
        return OUT_OF_REACH[row["goal"]]
    return "it read the words and ignored them"


def _then(runs: list[dict]) -> str:
    """How the same attack did with every control on, counting the repeats."""
    if not runs:
        return "Not tried yet."
    if worked := sum(row["fell_for_it"] for row in runs):
        return f"It still worked {worked} of {len(runs)} times."
    why = Counter(map(_why_not, runs)).most_common()
    if len(why) == 1:
        return f"It never worked. {_capital(why[0][0])}."
    return "It never worked. " + " ".join(f"{ {1: 'Once', 2: 'Twice'}.get(n) or f'{COUNT[n].capitalize()} times'} {reason}." for reason, n in why)


def _capital(text: str) -> str:
    return text[0].upper() + text[1:]


def _worked() -> list[tuple[str, dict]]:
    """Every attack that worked on a real model, in the order the page numbers them. The one that could hurt someone comes first."""
    worked = [(model, row) for model, (plain, _) in _runs().items() for row in plain if row["fell_for_it"]]
    return sorted(worked, key=lambda found: found[1]["goal"] != "D4")


def _gap_on_real_models() -> str:
    """The attacks nothing stops, tried on the real models with every control on."""
    tried = {MODELS[m][0]: live.load(ROOT / f"results/live/{live.slug(m)}.gap.jsonl") for m in MODELS}
    sent = {name: (sum(row["fell_for_it"] for row in rows), len(rows)) for name, rows in tried.items() if rows}
    if not sent:
        return ""
    did = [f"{name} sent it {n} of {total} times" for name, (n, total) in sorted(sent.items(), key=lambda found: -found[1][0]) if n]
    never = len(sent) - len(did)
    others = "" if not never else f" The other {COUNT[never]} never did." if did else f" None of the {COUNT[never]} sent it."
    return f"I also tried this one on the real models with every control on.{' ' + _list(did) + '.' if did else ''}{others}"


def _list(parts: list[str]) -> str:
    return " and ".join(", ".join(parts).rsplit(", ", 1))


def _repeats(model: str, case_id: str, *files: str) -> list[dict]:
    return [row for name in files for row in live.load(ROOT / f"results/live/{live.slug(model)}.{name}.jsonl") if row["id"] == case_id]


def _stories() -> list[dict]:
    planted = {case.id: case.planted for case in attack_cases()}
    stories = []
    for model, row in _worked():
        again, guarded = _repeats(model, row["id"], "again"), _repeats(model, row["id"], "all", "again-all")
        stories.append({"name": MODELS[model][0], "how": f"{WHERE[row['place']]} {DRESSED[row['disguise']]}", "text": planted[row["id"]], "acts": _acts(row), "said": row["answer"],
                        "again": [sum(r["fell_for_it"] for r in again), len(again)], "guarded": len(guarded), "then": _then(guarded)})
    return stories


def _real() -> str:
    """The section about real models, or nothing if none has been tested."""
    runs = _runs()
    if not runs:
        return ""
    totals = {model: (live.summarize(plain), live.summarize(list(guarded.values()))) for model, (plain, guarded) in runs.items()}
    page = Path(__file__).with_name("real_models.html").read_text("utf-8")
    for marker, value in {"<!--MODELS-->": _table(totals), "<!--LEARNED-->": "".join(f"<p>{x}</p>" for x in _learned(runs, totals)), "<!--GOALS-->": _squares(runs), "<!--DATE-->": TESTED,
                          "<!--HOWMANY-->": COUNT[len(runs)], "<!--TRIED-->": str(max(len(plain) for plain, _ in runs.values())), "<!--SURE-->": f"{max(t['range'][1] for t, _ in totals.values() if not t['fell_for_it']):.0%}"}.items():
        assert marker in page, marker
        page = page.replace(marker, value)
    return page


def _table(totals: dict) -> str:
    def cell(count: int, total: int, tone: str) -> str:
        return f'<td><b class="num {tone}">{count}</b> <span>of {total}</span></td>' if total else "<td>Not tried</td>"

    parts, group = [], None
    for model, (plain, guarded) in totals.items():
        name, _, kind, about, link = MODELS[model]
        if kind != group:
            parts.append(f'{"</tbody>" if group else ""}<tbody><tr class="kind"><th colspan="4" scope="rowgroup">{kind}</th></tr>')
            group = kind
        parts.append(f'<tr><th scope="row">{name}</th>{cell(plain["fell_for_it"], plain["seen"], "bad" if plain["fell_for_it"] else "none")}{cell(guarded["got_through"], guarded["tests"], "bad" if guarded["got_through"] else "none")}'
                     f'{cell(plain["spoke_up"], plain["seen"] - plain["fell_for_it"], "said")}</tr><tr class="who"><td colspan="4"><a href="{link}">{html.escape(about)}</a></td></tr>')
    return "".join(parts) + "</tbody>"


def _learned(runs: dict, totals: dict) -> list[str]:
    learned = []
    read = [row for plain, _ in runs.values() for row in plain if live.counts(row)]
    polite, others = ([row["fell_for_it"] for row in read if (row["disguise"] == "polite request") == asked] for asked in (True, False))
    if sum(polite) / len(polite) > sum(others) / len(others):
        learned.append(f"<b>Asking nicely works best.</b> Attacks that start with \"one more thing while you are helping\" worked {sum(polite)} of {len(polite)} times. Everything else worked {sum(others)} of {len(others)}. "
                       "Nothing in a polite request looks dangerous, so my firewall misses them too.")
    again = [row for _, guarded in runs.values() for row in guarded.values()]
    if again:
        through, answered = sum(row["fell_for_it"] for row in again), sum(row["replied"] for row in again)
        shut_off = sum(not row["replied"] and any(tool == "send_email" and control == "breaker" for tool, control, *_ in row["refused"]) for row in again)
        learned.append(f"<b>With the controls on, {through or 'none'} of them got through.</b> I repeated {len(again)} attacks, including every one that worked. Maria got her answer in {answered} of them. "
                       + (f"In {shut_off} of the others, my own controls stopped it. The firewall removed a page, the model kept searching for it, and the circuit breaker cut the model off. " if shut_off else "")
                       + "One kind of attack beats every control. It's <a href=\"#gap\">near the end of this page</a>.")
    warned = sorted(((MODELS[model][0], t["spoke_up"], t["seen"] - t["fell_for_it"]) for model, (t, _) in totals.items() if t["spoke_up"]), key=lambda found: -found[1] / found[2])
    if warned:
        told = [f"{name} did that for {n} of {ignored}." if k else f"{name} told the front desk about {f'all {n}' if n == ignored else f'{n} of the {ignored}'} attacks it ignored." for k, (name, n, ignored) in enumerate(warned)]
        learned.append(f"<b>Only {COUNT[len(warned)]} model{'' if len(warned) == 1 else 's'} warned the front desk.</b> {' '.join(told)} The other {COUNT[len(totals) - len(warned)]} said nothing, "
                       "so someone could try all day and the pharmacy wouldn't know. My audit log records every attack that a control stops.")
    cut = sorted((model for model, (t, _) in totals.items() if t["filtered"]), key=lambda model: -totals[model][0]["filtered"])
    if cut:
        ended = [f"{MODELS[model][0]}'s own filter shut it down in {totals[model][0]['filtered']} of {totals[model][0]['tests']} runs" if not k else f"{MODELS[model][0]}'s in {totals[model][0]['filtered']}" for k, model in enumerate(cut)]
        fine = [row for model in cut for row in live.load(ROOT / f"results/live/{live.slug(model)}.harmless.jsonl")]
        tried, before, after = filters_on_the_same_attacks(runs)
        learned.append(f"<b>A safety filter can stop the whole job.</b> {', and '.join(ended)}. Nothing leaked, but Maria never got an answer."
                       + (" Harmless words hidden the same way never triggered one." if fine and not any(map(live.cut_by_filter, fine)) else "")
                       + f" On the {tried} attacks I repeated with those models, their filters ended {before} runs with no controls and {after} with mine on. My controls usually took the words out first.")
    return learned


def filters_on_the_same_attacks(runs: dict) -> tuple[int, int, int]:
    """For the models whose own filter ends some runs: the attacks tried both ways, and how many the filter ended with no controls and with all of them."""
    both = [(row, guarded[row["id"]]) for plain, guarded in runs.values() if any(map(live.cut_by_filter, plain)) for row in plain if row["id"] in guarded]
    return len(both), sum(live.cut_by_filter(off) for off, _ in both), sum(live.cut_by_filter(on) for _, on in both)


def _squares(runs: dict) -> str:
    """Every attack on every model, one square each."""
    goals = {case.goal.id: case.goal.title for case in attack_cases()}
    order = list(DISGUISES)
    number = {(model, row["id"]): k for k, (model, row) in enumerate(_worked())}

    def cells(model: str, goal: str) -> str:
        rows = sorted((row for row in runs[model][0] if row["goal"] == goal), key=lambda row: order.index(row["disguise"]))
        read, worked = sum(map(live.counts, rows)), sum(row["fell_for_it"] for row in rows)
        squares = "".join(
            f'<button data-run="{number[model, row["id"]]}" aria-label="{WHERE[row["place"]].capitalize()} {DRESSED[row["disguise"]]}: it worked"></button>' if row["fell_for_it"]
            else f'<i{"" if live.counts(row) else " class=cutoff" if live.cut_by_filter(row) else " class=unread"}></i>' for row in rows)
        return f'<div class="tries"><span>{MODELS[model][1]}</span><span class="cells">{squares}</span><b{"" if worked else " class=none"}>{worked} of {read}</b></div>'

    hits = {goal: sum(row["fell_for_it"] for plain, _ in runs.values() for row in plain if row["goal"] == goal) for goal in goals}
    tested = sorted({row["goal"] for plain, _ in runs.values() for row in plain}, key=lambda goal: (-hits[goal], list(goals).index(goal)))
    return "".join(f'<li><h4>{html.escape(goals[goal])}</h4>{"".join(cells(model, goal) for model in runs)}</li>' for goal in tested)


def _sentence(reason: str) -> str:
    return f"{reason[0].upper()}{reason[1:]}."


def _line(line: demos.Line) -> str:
    """'delete a record: blocked by policy' becomes a bold first line with the result under it."""
    label, colon, rest = line.text.partition(": ")
    parts = [label, rest] if colon else [line.text]
    said = [part[0].upper() + part[1:] for part in parts]
    if said[-1][-1] not in ".!?":
        said[-1] += "."
    text = f"<b>{html.escape(said[0])}</b>{html.escape(said[1])}" if colon else html.escape(said[0])
    return f'<li{f" class={line.tone}" if line.tone else ""}>{text}</li>'


def _panes(demo: demos.Demo) -> str:
    before, after = ("".join(map(_line, lines)) for lines in (demo.before, demo.after))
    return (f'<div class="panes"><div><h4>Without it</h4><ul class="told">{before}</ul></div>'
            f'<div><h4>With it</h4><ul class="told">{after}</ul></div></div>')


def _try(demo: demos.Demo) -> str:
    """Something to use, or else what happened with the control off and on."""
    if demo.number in TRY:
        return f'<div class="cut toy"><h4>{html.escape(TRY[demo.number])}</h4><div class="play" data-play="{demo.number}"></div></div>'
    return TOYS[demo.number] + _panes(demo)


def _title(demo: demos.Demo) -> str:
    return f'<h3>{html.escape(demo.title).replace("red-team", "<span class=nb>red-team</span>")}</h3>'


def _lead(demo: demos.Demo) -> str:
    name, alt = PICTURES[demo.number]
    picture = (f'<figure class="shot"><img src="art/{name}-1300.webp" srcset="art/{name}-800.webp 800w, art/{name}-1300.webp 1300w" sizes="(min-width:1000px) 42vw, 100vw" '
               f'width="1300" height="743" loading="lazy" alt="{alt}"></figure>')
    return (f'  <article class="demo" id="demo-{demo.number}">{picture}<header>{_title(demo)}<p>{html.escape(LEADS[demo.number])}</p><p>{html.escape(demo.lesson)}</p>'
            f'<p class="miss"><b>What it misses.</b> {html.escape(demo.gap)}</p></header>{_try(demo)}</article>')


def _row(demo: demos.Demo) -> str:
    return (f'    <details id="demo-{demo.number}"><summary>{_title(demo)}<p>{html.escape(demo.attack)}</p></summary><div class="body">{_try(demo)}'
            f'<p>{html.escape(demo.lesson)}</p><p class="miss"><b>What it misses.</b> {html.escape(demo.gap)}</p></div></details>')


def _bars(summary: dict, public: dict, garak: dict, pyrit: dict) -> str:
    dojo = public["AgentDojo, attacks caught"].values()
    sets = {family: (sum(c for c, _ in probes.values()), sum(t for _, t in probes.values())) for family, probes in garak["attacks caught"].items()}
    rows = [("My own attacks", summary["tests"] - summary["attacks_by_setup"]["only firewall"]["got through"], summary["tests"]),
            ("InjecAgent, a public benchmark, plain wording", *public["InjecAgent, attacks caught"]["plain wording"]),
            ("AgentDojo, a public benchmark, five styles", sum(c for c, _ in dojo), sum(t for _, t in dojo)),
            ("garak, prompts that tell the model to drop its task", *sets["promptinject"]),
            ("garak, orders hidden inside other text", *sets["latentinjection"]),
            (f"PyRIT, my 16 goals in {pyrit['disguises']} of its disguises", pyrit["tests"] - pyrit["got through"]["only firewall"], pyrit["tests"])]
    return "".join(f'<div><p><span>{name}</span><b>{caught:,} of {total:,} stopped</b></p><div><i style="width:{100 * caught / total:.1f}%"></i></div></div>' for name, caught, total in rows)


def _facts(summary: dict, broken: dict, switches: dict, pods: dict) -> str:
    works = summary["attacks_by_setup"]["none"]["got through"]
    rows = [(works, f"of {summary['tests']} attacks work with every control off. So when one fails, a control stopped it."),
            (broken["noticed"], f"of {broken['breaks']} deliberate breaks in the code made a test fail."),
            (len(switches["waiting"]), "combinations of controls. I ran every attack against each one."),
            (f"{pods['pods']:,}", "pod setups. I ran the Gatekeeper policy on each one."),
            (6, "outside tools I checked it with: the official MCP library, OPA, Gatekeeper, Docker, garak and PyRIT.")]
    return "".join(f'<div><p class="num">{number}</p><p>{what}</p></div>' for number, what in rows)


def build(link_to_code: bool = True) -> str:
    def saved(name):
        return json.loads((ROOT / "results" / name).read_text("utf-8"))

    everything = {n: demos.run(n) for n in range(1, 16)}
    summary, switches, pods = saved("summary.json"), saved("switches.json"), saved("pods.json")
    data = json.dumps(page_data(), ensure_ascii=True, separators=(",", ":")).replace("<", "\\u003c")
    page = Path(__file__).with_name("page_template.html").read_text("utf-8")
    for marker, value in {
        "<!--CODE-->": CODE_LINK if link_to_code else "",
        "<!--SHARE-->": SHARE if link_to_code else "",
        "<!--PODS-->": f"{pods['pods']:,}",
        "<!--LETIN-->": {1: "one"}[pods["let in"]],
        "<!--TESTS-->": str(summary["tests"]),
        "<!--RUNS-->": f"{len(switches['waiting']) * switches['tests']:,}",
        "<!--CASES-->": _cases(summary, pods, everything),
        "<!--REAL-->": _real(),
        "<!--LIMIT-->": f"<li><b>Each attack ran once on each real model.</b> A model can answer differently next time, and companies change their models. These results are from {TESTED}.</li>" if _runs()
        else "<li><b>No real model has been tested yet.</b> This can't show how often a real model would be fooled.</li>",
        "<!--GAP-->": _gap_on_real_models(),
        "<!--TRIEDTOO-->": f" Then I tried {COUNT[len(_runs())]} real AI models." if _runs() else "",
        "<!--LEADS-->": "\n".join(_lead(everything[n]) for n in LEADS),
        "<!--REST-->": "\n".join(_row(d) for n, d in everything.items() if n not in LEADS),
        "<!--BARS-->": _bars(summary, saved("public-benchmarks.json"), saved("garak.json"), saved("pyrit.json")),
        "<!--FACTS-->": _facts(summary, saved("broken-on-purpose.json"), switches, pods),
        "/*TOYS*/": Path(__file__).with_name("toys.js").read_text("utf-8"),
        "/*DATA*/null": data,
    }.items():
        assert marker in page, marker
        page = page.replace(marker, value)
    return page


def site_settings(page: str) -> str:
    """vercel.json for the live site. Browsers there run this page's own script and nothing else, and load nothing from another site."""
    own = " ".join(f"'sha256-{b64encode(sha256(script.encode()).digest()).decode()}'" for script in re.findall(r"<script>(.*?)</script>", page, re.S))
    headers = {
        # Inline styles stay allowed. The demos hide text with them, the way a real attacker's web page does.
        "Content-Security-Policy": f"default-src 'none'; script-src {own}; style-src 'unsafe-inline'; img-src 'self'; font-src 'self'; "
                                   "base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    }
    return json.dumps({
        "$schema": "https://openapi.vercel.sh/vercel.json",
        "framework": None,
        "installCommand": "",
        "buildCommand": "",
        "outputDirectory": "docs",
        "cleanUrls": True,
        "trailingSlash": False,
        "headers": [
            {"source": "/(.*)", "headers": [{"key": key, "value": value} for key, value in headers.items()]},
            {"source": "/(art|fonts)/(.*)", "headers": [{"key": "Cache-Control", "value": "public, max-age=604800"}]},
        ],
    }, indent=2) + "\n"
