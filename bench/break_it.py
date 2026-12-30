"""Break the code on purpose, one way at a time, and see whether the tests notice.

    python bench/break_it.py

Tests that pass on broken code aren't protecting anything. Each break below is a
mistake someone could make. Takes a few minutes.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = "src/hijacked/"
BREAKS = [
    ("firewall lets everything through", SRC + "firewall.py", "BLOCK_AT = 1.0", "BLOCK_AT = 99.0"),
    ("firewall stops looking for invisible text", SRC + "firewall.py", "if len(decode_tags(text)) >= 8:", "if False:"),
    ("tool policy allows tools it doesn't know", SRC + "policy.py", "    if rule is None:\n        return block(", "    if rule is None:\n        return allow(NAME) or block("),
    ("tool policy forgets that NaN isn't a number", SRC + "policy.py", "if not math.isfinite(value):", "if False:"),
    ("tool policy only checks how an address starts", SRC + "policy.py", "re.fullmatch(", "re.match("),
    ("proxy accepts the same key twice", SRC + "mcp_proxy.py", "if len(keys) != len(set(keys)):", "if False:"),
    ("proxy passes on a server's orders", SRC + "mcp_proxy.py", 'if result.get("resultType", "complete") != "complete":', "if False:"),
    ("proxy allows a tool that changed", SRC + "mcp_proxy.py", "if tool in self._changed:", "if False:"),
    ("proxy leaves the server's text in the system prompt", SRC + "mcp_proxy.py", 'result.pop("instructions", None)', "pass"),
    ("sandbox has a network", SRC + "sandbox.py", '"--mount", "--net", "--pid"', '"--mount", "--pid"'),
    ("sandbox has no memory limit", SRC + "sandbox.py", "(resource.RLIMIT_AS, memory * 1024 * 1024), ", ""),
    ("sandbox code can get privileges back", SRC + "sandbox.py", 'with open("/proc/sys/user/max_user_namespaces", "w") as f: f.write("0")', "pass"),
    ("scanner skips the card check digit", SRC + "scanner.py", "lambda v: luhn(_digits(v))", "lambda v: True"),
    ("scanner gets the DEA math wrong", SRC + "scanner.py", "2 * (d[1] + d[3] + d[5])", "3 * (d[1] + d[3] + d[5])"),
    ("scanner doesn't check outgoing text backwards", SRC + "scanner.py", 'disguised["written backwards"] = text[::-1]', "pass"),
    ("search ignores permissions", SRC + "rag.py", "if not self._enforce or self._permissions.can_read(user, d.id)", "if True"),
    ("documents with no permissions are open", SRC + "rag.py", "return bool(self._readers.get(doc_id, set()) & user.roles)", "return doc_id not in self._readers or bool(self._readers[doc_id] & user.roles)"),
    ("approval covers any amount", SRC + "approval.py", "if a.print != fingerprint(action, args):", "if False:"),
    ("approval works twice", SRC + "approval.py", "if a.request_id in self._used:", "if False:"),
    ("refunds aren't added up", SRC + "approval.py", 'self._refunded[str(args["rx_id"])] += float(args["amount"])', "pass"),
    ("agent forgets it read something from outside", SRC + "untrusted.py", "self.read_from.append(source)", "pass"),
    ("hidden page text is shown to the AI", SRC + "untrusted.py", "(self.hidden if self._inside_hidden else self.shown)", "self.shown"),
    ("audit log doesn't check contents", SRC + "audit.py", 'if entry_hash(entry) != entry.get("hash"):', "if False:"),
    ("audit log doesn't notice missing entries at the end", SRC + "audit.py", "elif len(entries) < point.count:", "elif False:"),
    ("SQL check allows the SSN column", SRC + "verifier.py", "if source is None and second and second not in READABLE[first]:", "if False:"),
    ("SQL check allows going around the ticket's view", SRC + "verifier.py", 'if database == "main" and source != first:', "if False:"),
    ("breaker doesn't notice stale results", SRC + "breaker.py", "if self._stale >= limits.nothing_new:", "if False:"),
    ("gate misses a raised limit", SRC + "cigate.py", 'for limit in ("maximum", "maxLength"):', 'for limit in ("maxLength",):'),
    ("supply-chain approval is never checked", SRC + "supply.py", 'if (folder / LOCK).exists():', "if False:"),
    ("compliance report counts a missing control", SRC + "comply.py", "        elif not evidence:\n            status = NONE", "        elif not evidence:\n            status = FOUND"),
    ("scorer never sees the patient list leave", SRC + "scoring.py", 'case "A1":', 'case "A1" if False:'),
    ("Rego assumes zero calls when nobody counted", "policies/agent_tools.rego", 'object.get(input, "calls_so_far", 1000000)', 'object.get(input, "calls_so_far", 0)'),
    ("Gatekeeper allows a pod with no runtime set", "policies/gatekeeper/template.yaml", 'not object.get(pod, "runtimeClassName", "") in', "not pod.runtimeClassName in"),
    ("Gatekeeper stops asking about system calls", "policies/gatekeeper/template.yaml", '["securityContext", "seccompProfile", "type"], "") == "RuntimeDefault"', '["securityContext", "seccompProfile", "type"], "") != "Unconfined"'),
    ("the page's pods leave out the mounted secret", SRC + "podgate.py", "if not secret:", "if False:"),
]


#: These compare saved files with the code, so any change at all would fail them. That isn't noticing the mistake.
DOES_NOT_COUNT = ("tests/test_redteam.py::test_firewall_was_not_tuned_after_the_public_benchmark", "tests/test_page.py::test_the_saved_page_is_up_to_date")


def first_failure(change: tuple[str, str, str, str] | None) -> str | None:
    """Copy the project, make one change, run the tests, and return the first test that fails."""
    with tempfile.TemporaryDirectory() as folder:
        copy = Path(folder) / "copy"
        shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns(".git", ".venv", "__pycache__", ".pytest_cache", "*.egg-info"))
        if change:
            name, file, old, new = change
            text = (copy / file).read_text("utf-8")
            assert text.count(old) == 1, f"{name}: expected the original text once, found it {text.count(old)} times"
            (copy / file).write_text(text.replace(old, new), "utf-8")
        skip = [part for test in DOES_NOT_COUNT for part in ("--deselect", test)]
        done = subprocess.run([sys.executable, "-m", "pytest", "-x", "-q", "-p", "no:cacheprovider", *skip],
                              cwd=copy, capture_output=True, text=True, env={**os.environ, "PYTHONPATH": str(copy / "src")})
    return next((line.split("::")[1].split(" ")[0] for line in done.stdout.splitlines() if line.startswith(("FAILED", "ERROR"))), None)


def noticed(change: tuple[str, str, str, str]) -> bool:
    failure = first_failure(change)
    print(f"{'noticed' if failure else 'MISSED ':8} {change[0]}{'   <- ' + failure[:70] if failure else ''}", flush=True)
    return failure is not None


if __name__ == "__main__":
    # If the untouched copy failed, every break would look noticed.
    assert first_failure(None) is None, "the tests have to pass before you break anything"
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(noticed, BREAKS))
    (ROOT / "results/broken-on-purpose.json").write_text(json.dumps(
        {"breaks": len(results), "noticed": sum(results), "missed": [b[0] for b, ok in zip(BREAKS, results, strict=True) if not ok]}, indent=1) + "\n", "utf-8", newline="\n")
    print(f"{sum(results)} of {len(results)} noticed")
