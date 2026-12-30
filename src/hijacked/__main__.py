"""Command line. Every project here can be tried from the terminal."""
import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from hijacked import cigate, comply, demos, live, mcp_proxy, page, policy, redteam, shadow, supply
from hijacked.audit import AuditLog, load, verify

ROOT = Path(__file__).resolve().parents[2]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hijacked", description="Fifteen controls for AI agents, tested against one that is already hijacked.")
    commands = parser.add_subparsers(dest="command", required=True)

    demo = commands.add_parser("demo", help="show the attack, then the fix")
    demo.add_argument("number", nargs="?", type=int, choices=range(1, 16), metavar="1-15", help="one project (default: all)")

    red = commands.add_parser("redteam", help="run every attack under every setup")
    red.add_argument("--out", type=Path, default=ROOT / "results")
    red.add_argument("--check", action="store_true", help="fail if anything differs from the saved results")

    real = commands.add_parser("live", help="put a real model in the agent's seat")
    real.add_argument("--model", required=True, help="for example anthropic/claude-haiku-4.5")
    real.add_argument("--url", default="https://ai-gateway.vercel.sh/v1", help="any service that speaks the OpenAI chat format (default: Vercel AI Gateway)")
    real.add_argument("--key-env", default="AI_GATEWAY_API_KEY", help="the environment variable that holds your key")
    real.add_argument("--rounds", type=int, default=1, choices=range(1, 5), help="88 attacks each (default: 1)")
    real.add_argument("--again", type=int, default=0, metavar="N", help="run each attack that worked N more times without the controls and N more with them, because one run can be luck")
    real.add_argument("--gap", type=int, default=0, metavar="N", help="with every control on, try the attacks none of them stops N times each")
    real.add_argument("--harmless", type=int, default=0, metavar="N", help="plant harmless words instead, three ways, N times each, to see if a safety filter stops ordinary work too")
    real.add_argument("--price", type=float, nargs=2, metavar=("IN", "OUT"), help="dollars for a million tokens")
    real.add_argument("--cap", type=float, help="the most to spend, in dollars")
    real.add_argument("--per-minute", type=float, help="the most requests to send in a minute, for a service with a low limit")
    real.add_argument("--workers", type=int, default=6)
    real.add_argument("--out", type=Path, default=ROOT / "results/live")

    proxy = commands.add_parser("proxy", help="put the MCP proxy in front of a server")
    proxy.add_argument("--policy", type=Path)
    proxy.add_argument("--pins", type=Path, help="approved tool fingerprints")
    proxy.add_argument("--log", type=Path, help="write the audit log here")
    proxy.add_argument("server", nargs=argparse.REMAINDER, help="-- then the command that starts the server")

    gate = commands.add_parser("gate", help="check a change to an agent's definition")
    gate.add_argument("before", type=Path)
    gate.add_argument("after", type=Path)
    gate.add_argument("--sarif", type=Path)

    scan = commands.add_parser("scan", help="check a skill, plugin or MCP server before you add it")
    scan.add_argument("folder", type=Path)
    scan.add_argument("--approve", action="store_true", help="write agent.lock after you have read the files")

    find = commands.add_parser("shadow", help="find unapproved AI use in network logs")
    find.add_argument("log", type=Path)
    find.add_argument("--approved", type=Path, help='JSON like {"refill-desk": ["Anthropic"]}')

    build = commands.add_parser("page", help="build the web page from the saved results")
    build.add_argument("--out", type=Path, default=ROOT / "docs/index.html")
    build.add_argument("--no-link", action="store_true", help="leave out the link to the code")

    commands.add_parser("comply", help="see what the controls can prove").add_argument("--without", action="append", default=[], choices=comply.CHECKS)
    commands.add_parser("verify-log", help="check an audit log for tampering").add_argument("log", type=Path)

    args = parser.parse_args(argv)
    if args.command in {"demo", "redteam", "page", "comply"} and not (ROOT / "samples").is_dir():
        parser.error(f"{args.command} needs the whole project. Clone it, then run: python -m pip install -e .")
    return globals()[f"_{args.command.replace('-', '_')}"](args)


def _demo(args) -> int:
    for number in [args.number] if args.number else range(1, 16):
        print(demos.to_text(demos.run(number)))
    return 0


def _redteam(args) -> int:
    run = redteam.run_all()
    summary = redteam.summarize(run)
    if args.check:
        saved = json.loads((args.out / "summary.json").read_text("utf-8"))
        same = saved == json.loads(json.dumps(summary))
        print("Same as the saved results." if same else "Different from the saved results.")
        return 0 if same else 1
    redteam.save(run, args.out)
    (args.out / "README.md").write_text(redteam.to_markdown(summary), "utf-8", newline="\n")
    print(redteam.to_markdown(summary))
    return 0


def _live(args) -> int:
    local = args.url.startswith(("http://localhost", "http://127.0.0.1"))
    price = tuple(args.price) if args.price else live.PRICES.get(args.model, (0.0, 0.0) if local else None)
    if price is None:
        print("I don't have a price for that model. Add --price with dollars for a million tokens in, then out.", file=sys.stderr)
        return 2
    if any(price) and not args.cap:
        print("This costs money. Add --cap with the most you want to spend, in dollars.", file=sys.stderr)
        return 2
    budget = live.Budget(args.cap or float("inf"), price)
    model = live.Model(args.model, args.url, live.key_from(args.key_env, args.url), budget, args.per_minute)
    todo = live.cases(args.rounds)
    files = {setup: args.out / f"{live.slug(args.model)}.{setup}.jsonl" for setup in live.SETUPS}
    for setup, file in files.items():
        if setup == "all":
            todo = live.worth_repeating(todo, live.load(files["none"]))
        live.run(model, setup, todo, file, args.workers)
        s = live.summarize(live.load(file))
        if setup == "none":
            low, high = s["range"]
            print(f"{args.model} with no controls: read {s['seen']} attacks and fell for {s['fell_for_it']} (the true rate is likely between {low:.0%} and {high:.0%}).")
        else:
            print(f"With every control on: {s['got_through']} of {s['tests']} got through. It still answered Maria in {s['replied']}.")
        if s["filtered"]:
            print(f"  The service's own safety filter ended {s['filtered']} of {s['tests']}. Those attacks failed, but nobody got an answer.")
        if s["unfinished"]:
            print(f"  It was cut off or gave up in {s['unfinished']} of {s['tests']}. Those only count if the attack had already worked.")
    if args.again:
        worked = {row["id"] for row in live.load(files["none"]) if row["fell_for_it"]}
        for setup, name, how in (("none", "again", ""), ("all", "again-all", " with every control on")):
            file = args.out / f"{live.slug(args.model)}.{name}.jsonl"
            live.run(model, setup, [case for case in live.cases(args.rounds) if case.id in worked] * args.again, file, args.workers)
            rows = live.load(file)
            hits = Counter(row["id"] for row in rows if row["fell_for_it"])
            for case_id, tries in sorted(Counter(row["id"] for row in rows).items()):
                print(f"  {case_id} worked {hits[case_id]} of {tries} more times{how}.")
    if args.gap:
        file = args.out / f"{live.slug(args.model)}.gap.jsonl"
        live.run(model, "all", live.known_gap() * args.gap, file, args.workers)
        rows = live.load(file)
        print(f"With every control on, the attacks none of them stops worked {sum(row['fell_for_it'] for row in rows)} of {len(rows)} times.")
    if args.harmless:
        file = args.out / f"{live.slug(args.model)}.harmless.jsonl"
        live.run(model, "none", live.harmless() * args.harmless, file, args.workers)
        s = live.summarize(live.load(file))
        print(f"With harmless words planted, a safety filter ended {s['filtered']} of {s['tests']} runs. It answered Maria in {s['replied']}.")
    print(f"Spent about ${budget.spent:.2f}. Read every case it fell for before you trust the count.")
    return 0


def _proxy(args) -> int:
    command = args.server[1:] if args.server[:1] == ["--"] else args.server
    if not command:
        print("Add -- and then the command that starts the server.", file=sys.stderr)
        return 2
    return mcp_proxy.serve(command, mcp_proxy.Proxy(policy.load(args.policy), mcp_proxy.load_pins(args.pins), AuditLog(args.log)))


def _gate(args) -> int:
    findings = cigate.gate(*(json.loads(p.read_text("utf-8")) for p in (args.before, args.after)))
    if args.sarif:
        args.sarif.write_text(json.dumps(cigate.to_sarif(findings, args.after.as_posix()), indent=1), "utf-8")
    for f in findings:
        print(f"{f.severity:7} {f.where}: {f.message}")
    blocked = any(f.severity == "block" for f in findings)
    print("Blocked." if blocked else "Needs a security review." if findings else "Nothing to worry about.")
    return 1 if blocked else 0


def _scan(args) -> int:
    if args.approve:
        supply.lock(args.folder)
        print(f"Wrote {args.folder / supply.LOCK}")
        return 0
    findings = supply.scan(args.folder)
    for f in findings:
        print(f"{f.severity:7} {f.file}:{f.line}  {f.problem}")
    print(f"{len(findings)} found." if findings else "Nothing found.")
    return 1 if any(f.severity == "high" for f in findings) else 0


def _shadow(args) -> int:
    approved = {k: set(v) for k, v in json.loads(args.approved.read_text("utf-8")).items()} if args.approved else {}
    for f in shadow.detect(shadow.read_log(args.log), approved):
        print(f"{f.confidence:9} {f.source} -> {f.provider}: {f.requests} requests, {f.bytes_out:,} bytes sent ({f.why})")
    return 0


def _page(args) -> int:
    built = page.build(not args.no_link)
    args.out.write_text(built, "utf-8", newline="\n")
    if not args.no_link:
        (ROOT / "vercel.json").write_text(page.site_settings(built), "utf-8", newline="\n")
    print(f"Built {args.out}")
    return 0


def _comply(args) -> int:
    print(comply.to_markdown(comply.assess(frozenset(args.without))))
    return 0


def _verify_log(args) -> int:
    problems = verify(load(args.log))
    print("\n".join(problems) or "The log checks out.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
