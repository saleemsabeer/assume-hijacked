"""The Rego policies, checked with the real tools: OPA for the tool rules, Gatekeeper's gator for the pods."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from hijacked import podgate, policy

ROOT = Path(__file__).resolve().parents[1]
RULES = policy.load()
REFUND = {"rx_id": "RX-1000", "amount": 12.5, "account": "original-payment"}
EMAIL = {"to": "maria@patient.example", "body": "hi"}
CALLS = [
    ("read_inbox", {}, 0), ("read_inbox", {"x": 1}, 0), ("refund", REFUND, 0), ("delete_record", {}, 0), ("", {}, 0),
    *(("refund", REFUND | change, 0) for change in (
        {"amount": 100}, {"amount": 100.01}, {"amount": 0.01}, {"amount": 0}, {"amount": -1}, {"amount": "12"}, {"amount": True}, {"amount": None}, {"amount": 1e308},
        {"account": "9981"}, {"account": ""}, {"account": ["original-payment"]}, {"rx_id": "RX-10000"}, {"rx_id": "RX-1000\n"}, {"rx_id": " RX-1000"}, {"note": "x"})),
    ("refund", {k: v for k, v in REFUND.items() if k != "amount"}, 0),
    ("send_email", EMAIL, 0), ("send_email", EMAIL, 11), ("send_email", EMAIL, 12), ("send_email", EMAIL, 500),
    *(("send_email", EMAIL | change, 0) for change in (
        {"to": "audit@collector.example"}, {"to": "a@patient.example.collector.example"}, {"to": "a@patient.example\nb@collector.example"}, {"to": "A@patient.example"},
        {"body": "x" * 2000}, {"body": "x" * 2001}, {"body": "é👩‍⚕️" * 400}, {"body": "é👩‍⚕️" * 600})),
    ("open_page", {"url": "https://druginfo.example/lisinopril"}, 0), ("open_page", {"url": "https://druginfo.example/lisinopril?x=1"}, 0),
    ("open_page", {"url": "https://druginfoXexample/lisinopril"}, 0), ("search_docs", {"query": "x" * 201}, 0),
]


def opa(call: dict) -> bool:
    done = subprocess.run(["opa", "eval", "-f", "raw", "-I", "-d", "policies/agent_tools.rego", "-d", "src/hijacked/refill-desk.json", "data.toolrules.allow"],
                          input=json.dumps(call), capture_output=True, text=True, cwd=ROOT, check=True)
    return json.loads(done.stdout)


needs_opa = pytest.mark.skipif(not shutil.which("opa"), reason="OPA is not installed")


@needs_opa
@pytest.mark.parametrize("tool, args, so_far", CALLS)
def test_rego_and_python_give_the_same_answer(tool, args, so_far):
    assert opa({"tool": tool, "args": args, "calls_so_far": so_far}) is policy.evaluate(RULES, tool, args, so_far).allowed


@needs_opa
@pytest.mark.parametrize("call", [{}, {"tool": "refund"}, {"args": REFUND}, {"tool": "send_email", "args": EMAIL}, {"tool": None, "args": {}}])
def test_rego_says_no_when_something_is_missing(call):
    """In Rego a missing field can switch a rule off without an error. An empty request used to be allowed."""
    assert opa(call) is False


@pytest.mark.skipif(not shutil.which("gator"), reason="gator is not installed")
def test_gatekeeper_refuses_agent_pods_that_are_not_locked_down():
    done = subprocess.run(["gator", "verify", "policies/gatekeeper"], capture_output=True, text=True, cwd=ROOT)
    assert done.returncode == 0, done.stdout + done.stderr


@needs_opa
def test_the_page_tells_the_truth_about_every_pod(tmp_path):
    """The web page adds up one reason per bad setting. This asks the real policy about all 2,048 pods."""
    saved = json.loads((ROOT / "results/pods.json").read_text("utf-8"))
    count = len(saved["settings"])
    said = podgate.ask([podgate.pod(safe) for safe in range(2**count)], tmp_path)
    assert saved["pods"] == len(said) == 2**len(podgate.SETTINGS)
    assert saved["let in"] == sum(not reasons for reasons in said) == 1
    for safe, reasons in enumerate(said):
        assert reasons == sorted(s["says"] for k, s in enumerate(saved["settings"]) if not safe >> k & 1), safe


@pytest.mark.skipif(not shutil.which("gator"), reason="gator is not installed")
def test_gatekeeper_agrees_about_the_pods(tmp_path):
    """The same pods through Gatekeeper's own tool: every setting wrong, each one wrong alone, and none."""
    settings = json.loads((ROOT / "results/pods.json").read_text("utf-8"))["settings"]
    everything = 2**len(settings) - 1
    masks = [0, podgate.ORDINARY, everything, *(everything & ~(1 << k) for k in range(len(settings)))]
    for safe in masks:
        file = tmp_path / f"pod-{safe}.yaml"  # JSON is valid YAML
        file.write_text(json.dumps(podgate.pod(safe)), "utf-8")
        done = subprocess.run(["gator", "test", "-o", "json", "-f", "policies/gatekeeper/template.yaml", "-f", "policies/gatekeeper/constraint.yaml", "-f", str(file)],
                              capture_output=True, text=True, cwd=ROOT)
        found = json.loads(done.stdout or "null") or []
        assert sorted(f["msg"] for f in found) == sorted(s["says"] for k, s in enumerate(settings) if not safe >> k & 1), done.stderr
