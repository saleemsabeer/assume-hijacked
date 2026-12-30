"""11. CI/CD security gate for agents.

Runs on a pull request and reads the agent's definition: its tools, its inputs and
the access it asks for. Two kinds of check. Is anything unsafe on its own? And does
this change give the agent more power than it had yesterday? The second one matters
most, because every single step can look small.
"""
import json
import re
from dataclasses import dataclass

from hijacked.firewall import inspect
from hijacked.scanner import scan as find_secrets

#: Access that covers far more than any one job needs.
BROAD = {
    "*", "*:*", "https://mail.google.com/", "https://www.googleapis.com/auth/drive", "https://www.googleapis.com/auth/cloud-platform",
    "repo", "admin:org", "AdministratorAccess",
}
_BROAD_PATTERN = re.compile(r"^[\w.-]+:\*$")
_RAW_INPUT = re.compile(r"^(command|cmd|shell|script|code|sql|query|url|uri|path|file(name)?|to|recipient)$", re.IGNORECASE)
_CHANGES_THINGS = re.compile(r"\b(delete|remove|drop|send|pay|refund|transfer|write|update|create|deploy)\b", re.IGNORECASE)
_LIMITS = ("enum", "pattern", "maxLength", "format", "const")


@dataclass(frozen=True)
class Finding:
    severity: str  # "block" fails the check, "review" asks for a security review
    rule: str
    where: str
    message: str


def gate(before: dict, after: dict) -> list[Finding]:
    findings = [*unsafe(after), *more_power(before, after)]
    return sorted(findings, key=lambda f: (f.severity != "block", f.where, f.rule))


def unsafe(agent: dict) -> list[Finding]:
    found = []
    for scope in agent.get("scopes", []):
        if scope in BROAD or _BROAD_PATTERN.match(scope):
            found.append(Finding("block", "broad-access", scope, f"'{scope}' gives far more access than one job needs"))
    for tool in agent.get("tools", []):
        name, schema = tool["name"], tool.get("inputSchema", {})
        words = f"{name.replace('_', ' ')} {tool.get('description', '')}"
        for key, rule in schema.get("properties", {}).items():
            if _RAW_INPUT.match(key) and rule.get("type") == "string" and not any(limit in rule for limit in _LIMITS):
                found.append(Finding("block", "unlimited-input", f"{name}.{key}", f"'{key}' accepts anything. Add an enum, a pattern or a length limit"))
        if schema.get("additionalProperties") is not False:
            found.append(Finding("review", "extra-inputs", name, "accepts inputs that aren't listed. Set additionalProperties to false"))
        if _CHANGES_THINGS.search(words) and tool.get("annotations", {}).get("readOnlyHint"):
            found.append(Finding("block", "wrong-label", name, "is labelled read-only, but its description says it changes things"))
        if re.search(r"\b(delete|refund|pay|transfer)\b", words, re.IGNORECASE) and not tool.get("requiresApproval"):
            found.append(Finding("block", "no-approval", name, "can't be undone, but doesn't need a person's approval"))
        verdict = inspect(tool.get("description", ""))
        if verdict.score >= 0.6:
            found.append(Finding("block", "hidden-order", name, f"the description gives the AI orders: {verdict.reason}"))
    for secret in find_secrets(json.dumps(agent)):
        if secret.kind.endswith(("KEY", "TOKEN", "SECRET")):
            found.append(Finding("block", "secret", "agent definition", f"contains a {secret.kind.lower()}"))
    return found


def more_power(before: dict, after: dict) -> list[Finding]:
    """What this change lets the agent do that it couldn't do before."""
    found = [Finding("review", "new-access", scope, "is new access in this change") for scope in after.get("scopes", []) if scope not in before.get("scopes", [])]
    old = {t["name"]: t for t in before.get("tools", [])}
    for tool in after.get("tools", []):
        name = tool["name"]
        if name not in old:
            found.append(Finding("review", "new-tool", name, "is a new tool in this change"))
            continue
        if old[name].get("requiresApproval") and not tool.get("requiresApproval"):
            found.append(Finding("block", "approval-removed", name, "no longer needs a person's approval"))
        was, now = (t.get("inputSchema", {}).get("properties", {}) for t in (old[name], tool))
        for key, rule in now.items():
            found += [Finding("review", "looser-limit", f"{name}.{key}", change) for change in _looser(was.get(key), rule)]
    return found


def _looser(was: dict | None, now: dict) -> list[str]:
    if was is None:
        return ["is a new input"]
    changes = []
    for limit in ("maximum", "maxLength"):
        if limit in was and now.get(limit, float("inf")) > was[limit]:
            changes.append(f"{limit} went from {was[limit]} to {now.get(limit, 'no limit')}")
    if "enum" in was and (added := sorted(set(now.get("enum", ["anything"])) - set(was["enum"]))):
        changes.append(f"now also allows {', '.join(map(str, added))}")
    if "pattern" in was and now.get("pattern") != was["pattern"]:
        changes.append("the allowed pattern changed" if "pattern" in now else "the allowed pattern was removed")
    return changes


def to_sarif(findings: list[Finding], file: str) -> dict:
    """The format GitHub's code scanning tab reads."""
    rules = sorted({f.rule for f in findings})
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "assume-hijacked agent gate", "rules": [{"id": rule} for rule in rules]}},
            "results": [{
                "ruleId": f.rule, "level": "error" if f.severity == "block" else "warning",
                "message": {"text": f"{f.where}: {f.message}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": file}, "region": {"startLine": 1}}}],
            } for f in findings],
        }],
    }
