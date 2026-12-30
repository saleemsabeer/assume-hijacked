"""Eleven settings that decide whether a pod may run agent code, and what the Gatekeeper policy says about each one.

The policy itself is in policies/gatekeeper. This builds the pods to try on it, for the web page and for the tests.
"""
import json
import subprocess
import textwrap
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RUNTIMES = ["gvisor", "kata"]


@dataclass(frozen=True)
class Setting:
    name: str
    risky: str
    safe: str


SETTINGS = (
    Setting("Runtime", "shares the node's kernel", "gVisor, off the node's kernel"),
    Setting("Cluster key", "mounted in the pod", "none"),
    Setting("Network", "the node's own", "its own"),
    Setting("Secrets", "a database password is mounted", "none mounted"),
    Setting("User", "root", "an ordinary user"),
    Setting("Files", "can be changed", "read-only"),
    Setting("More rights", "can be gained later", "can't be gained"),
    Setting("Root's powers", "some are kept", "all dropped"),
    Setting("System calls", "no filter", "default filter"),
    Setting("CPU", "no limit", "1 core at most"),
    Setting("Memory", "no limit", "256 MB at most"),
)
#: A pod from a quick prototype. Only the network and the secrets are safe, because nobody touched them.
ORDINARY = 0b1100


def pod(safe: int) -> dict:
    """Build a pod. Bit k of `safe` says whether setting k is the safe choice."""
    runtime, token, network, secret, user, files, rights, powers, calls, cpu, memory = (bool(safe >> k & 1) for k in range(len(SETTINGS)))
    context, limits, spec = {}, {}, {}
    if user:
        context["runAsNonRoot"] = True
    if files:
        context["readOnlyRootFilesystem"] = True
    if rights:
        context["allowPrivilegeEscalation"] = False
    if powers:
        context["capabilities"] = {"drop": ["ALL"]}
    if calls:
        context["seccompProfile"] = {"type": "RuntimeDefault"}
    if cpu:
        limits["cpu"] = "1"
    if memory:
        limits["memory"] = "256Mi"
    if runtime:
        spec["runtimeClassName"] = "gvisor"
    if token:
        spec["automountServiceAccountToken"] = False
    if not network:
        spec["hostNetwork"] = True
    if not secret:
        spec["volumes"] = [{"name": "database-password", "secret": {"secretName": "database-password"}}]
    container = {"name": "run", "image": "python:3.13"} | ({"securityContext": context} if context else {}) | ({"resources": {"limits": limits}} if limits else {})
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "agent-code", "labels": {"runs-agent-code": "true"}}, "spec": spec | {"containers": [container]}}


def policy_text() -> str:
    """The Rego inside the ConstraintTemplate, exactly as Gatekeeper would run it."""
    template = (ROOT / "policies/gatekeeper/template.yaml").read_text("utf-8")
    return textwrap.dedent(template.split("rego: |\n", 1)[1])


def ask(pods: list[dict], folder: Path) -> list[list[str]]:
    """What the policy says about each pod. An empty list means it gets in. Needs OPA."""
    (folder / "policy.rego").write_text(policy_text(), "utf-8")
    (folder / "batch.rego").write_text(textwrap.dedent("""\
        package batch

        answers := [said |
            some pod in input.pods
            said := {v.msg | some v in data.agentsandbox.violation} with input as {"review": {"object": pod}, "parameters": input.parameters}
        ]
        """), "utf-8")
    done = subprocess.run(["opa", "eval", "-f", "raw", "-I", "-d", str(folder / "policy.rego"), "-d", str(folder / "batch.rego"), "data.batch.answers"],
                          input=json.dumps({"pods": pods, "parameters": {"runtimeClasses": RUNTIMES}}), capture_output=True, text=True, encoding="utf-8")
    if done.returncode:
        raise RuntimeError(done.stdout + done.stderr)
    return [sorted(said) for said in json.loads(done.stdout)]
