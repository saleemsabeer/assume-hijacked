"""3. MCP permission proxy.

Sits between an AI app and any MCP server and speaks the real protocol, so neither
side needs changes. It hides tools the agent may not use, checks every call
against the policy, and notices when a server changes a tool after it was
approved. It also stops servers from giving the AI app orders of their own.

Works with the 2026-07-28 protocol (no handshake) and the older versions before it.

    python -m hijacked proxy --policy policy.json --pins pins.json -- python server.py
"""
import hashlib
import json
import subprocess
import sys
import threading
from collections import Counter
from pathlib import Path
from typing import TextIO

from hijacked import policy as rules
from hijacked.audit import AuditLog
from hijacked.decision import Decision, block

NAME = "policy"

#: Everything else is refused, including requests the server sends to the AI app.
FROM_APP = {"initialize", "server/discover", "ping", "tools/list", "tools/call"}
FROM_SERVER = {"ping"}


class Malformed(ValueError):
    pass


def parse(line: str) -> dict:
    """Strict on purpose. If two programs can read a message two ways, an attacker picks the one we didn't check."""

    def no_repeats(pairs):
        keys = [k for k, _ in pairs]
        if len(keys) != len(set(keys)):
            raise Malformed("the same key appears twice")
        return dict(pairs)

    def no_nan(name):
        raise Malformed(f"{name} is not a number")

    try:
        message = json.loads(line, object_pairs_hook=no_repeats, parse_constant=no_nan)
    except json.JSONDecodeError as exc:
        raise Malformed("not valid JSON") from exc
    if not isinstance(message, dict):
        raise Malformed("batches are not accepted")
    if not isinstance(message.get("id"), (str, int, type(None))):
        raise Malformed("the id must be text or a number")
    return message


def tool_fingerprint(tool: dict) -> str:
    """Covers everything the model reads about a tool: name, description and inputs."""
    shown = {k: tool.get(k) for k in ("name", "title", "description", "inputSchema", "annotations")}
    return hashlib.sha256(json.dumps(shown, sort_keys=True).encode()).hexdigest()


class Proxy:
    def __init__(self, policy: dict, pins: dict[str, str] | None = None, log: AuditLog | None = None):
        self.policy = policy
        self.pins = pins
        self.log = log or AuditLog()
        self._asked: dict[object, str] = {}  # request id -> what the app asked for
        self._calls: Counter[str] = Counter()
        self._changed: set[str] = set()
        self._lock = threading.Lock()

    def from_app(self, line: str) -> tuple[str | None, str | None]:
        """Returns (send on to the server, send back to the app). At most one is set."""
        try:
            message = parse(line)
        except Malformed as exc:
            return None, _error(None, -32600, f"Refused: {exc}")
        method, request_id = message.get("method"), message.get("id")
        if method is None:
            return None, None  # an answer to a question we never let the server ask
        if method.startswith("notifications/"):
            return _line(message), None
        if method not in FROM_APP:
            self._record(method, {}, block(NAME, "method not allowed"))
            return None, _error(request_id, -32601, f"Refused: {method} is not allowed")
        if method == "tools/call":
            decision = self._check_call(message.get("params") or {})
            if not decision.allowed:
                return None, _tool_error(request_id, f"Blocked by policy: {decision.reason}")
        with self._lock:
            self._asked[request_id] = method
        # Send on what we parsed, not what we received, so the server sees exactly what was checked.
        return _line(message), None

    def from_server(self, line: str) -> tuple[str | None, str | None]:
        """Returns (send on to the app, send back to the server)."""
        try:
            message = parse(line)
        except Malformed:
            return None, None
        method = message.get("method")
        if method and not method.startswith("notifications/") and method not in FROM_SERVER:
            self._record(method, {}, block(NAME, "the server tried to give the AI app an order"))
            return None, _error(message.get("id"), -32601, f"Refused: {method} is not allowed")
        with self._lock:
            asked = self._asked.pop(message.get("id"), None)
        result = message.get("result")
        if isinstance(result, dict):
            if result.get("resultType", "complete") != "complete":
                # Since 2026-07-28 a server can answer with a request of its own, such as a prompt for the app's model.
                self._record(asked or "result", {}, block(NAME, "the server answered with an order for the AI app"))
                return _tool_error(message.get("id"), "Blocked by policy: the server asked this app to do something instead of answering"), None
            if asked in ("initialize", "server/discover"):
                result.pop("instructions", None)  # this text would go straight into the model's system prompt
            if asked == "tools/list":
                result["tools"] = [t for t in result.get("tools", []) if self._may_see(t)]
        return _line(message), None

    def _check_call(self, params: dict) -> Decision:
        tool, args = str(params.get("name")), params.get("arguments") or {}
        if tool in self._changed:
            decision = block(NAME, f"{tool} changed after it was approved")
        elif not isinstance(args, dict):
            decision = block(NAME, "arguments must be an object")
        else:
            decision = rules.evaluate(self.policy, tool, args, self._calls[tool])
        if decision.allowed:
            self._calls[tool] += 1
        self._record(tool, args if isinstance(args, dict) else {}, decision)
        return decision

    def _may_see(self, tool: dict) -> bool:
        name = tool.get("name", "")
        if name not in self.policy["tools"]:
            return False
        if self.pins is not None and self.pins.get(name) != tool_fingerprint(tool):
            self._changed.add(name)
            self._record("tools/list", {"tool": name}, block(NAME, f"{name} changed after it was approved"))
            return False
        self._changed.discard(name)
        return True

    def _record(self, tool: str, args: dict, decision: Decision) -> None:
        with self._lock:
            self.log.record(self.policy["agent"], tool, args, decision.verdict, decision.control, decision.reason)


def _line(message: dict) -> str:
    return json.dumps(message, ensure_ascii=False, separators=(",", ":"))


def _error(request_id: object, code: int, text: str) -> str:
    return _line({"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": text}})


def _tool_error(request_id: object, text: str) -> str:
    """A normal tool result marked as an error, so the model can read why and try something allowed."""
    return _line({"jsonrpc": "2.0", "id": request_id, "result": {
        "resultType": "complete", "isError": True, "content": [{"type": "text", "text": text}]}})


def serve(command: list[str], proxy: Proxy, app_in: TextIO = sys.stdin, app_out: TextIO = sys.stdout) -> int:
    """Run the real server as a child process and pass checked messages both ways."""
    server = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8", bufsize=1)
    writing = threading.Lock()

    def write(stream: TextIO, line: str | None) -> None:
        if line is not None:
            with writing:
                stream.write(line + "\n")
                stream.flush()

    def answers() -> None:
        for line in server.stdout:
            if line.strip():
                onward, back = proxy.from_server(line)
                write(app_out, onward)
                write(server.stdin, back)

    reader = threading.Thread(target=answers, daemon=True)
    reader.start()
    for line in app_in:
        if line.strip():
            onward, back = proxy.from_app(line)
            write(server.stdin, onward)
            write(app_out, back)
    server.stdin.close()
    reader.join(timeout=5)
    try:
        return server.wait(timeout=5)
    except subprocess.TimeoutExpired:
        server.terminate()
        return server.wait()


def load_pins(path: Path | None) -> dict[str, str] | None:
    return json.loads(path.read_text("utf-8")) if path else None
