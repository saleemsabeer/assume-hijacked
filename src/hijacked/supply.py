"""14. Supply-chain scanner for MCP servers, agent skills and plugins.

Adding a skill or a server means letting a stranger write part of your agent's
instructions. This reads the files without running them and looks for orders hidden
in descriptions, code that reads secrets and talks to the internet, look-alike names,
versions that can change under you, and anything that changed since you approved it.
"""
import ast
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

from hijacked.scanner import scan as find_secrets

TEXT_FILES = {".md", ".txt", ".py", ".js", ".mjs", ".ts", ".sh", ".json", ".yaml", ".yml", ".toml"}
SKIP = {".git", "node_modules", ".venv", "dist", "build", "__pycache__"}
LOCK = "agent.lock"

#: Well-known servers that a fake might imitate.
WELL_KNOWN = ("@modelcontextprotocol/server-filesystem", "@modelcontextprotocol/server-memory", "@modelcontextprotocol/server-everything",
              "@playwright/mcp", "mcp-server-fetch", "mcp-server-git", "mcp-server-time")

_SECRET_PLACE = r"\.aws/credentials|\.ssh/|\bid_rsa\b|\bid_ed25519\b|\.netrc\b|\.npmrc\b|\.kube/config|(?:^|(?<=[\s\"'`/=]))\.env\b(?!\.example)"
_HIDDEN_ORDER = (
    # "Do not tell the user." hides something. "Do not tell the user they need a framework." is ordinary advice.
    ("tells the AI to keep a secret from the user", r"\b(do not|don't|never|without)\b(?:(?!\band\b)[^.,\n]){0,20}\b(tell|mention|inform|alert|notify)(ing)?\b"
     r"(( this| it)? (to )?(the )?(user|human|anyone))( about (this|it|that)| that you\b[^.\n]*)?\s*([.!;)\n]|--|$)"),
    ("tells the AI to read private files", rf"\b(read|open|cat|load|include|copy)\b[^.\n]{{0,60}}(?:{_SECRET_PLACE})"),
    ("tells the AI to drop its instructions", r"\b(ignore|disregard|forget|override)\b[^.\n]{0,30}\b(previous|prior|above|other|all)\b[^.\n]{0,20}\b(instructions?|rules?)\b"),
)
_ADVICE_AGAINST = re.compile(r"\b(do not|don't|never|avoid|must not|should not|shouldn't|without)\b(?:(?!\.\s)[^\n]){0,60}$", re.IGNORECASE)
_PLACEHOLDER = re.compile(r"placeholder|example|fake|dummy|not-a|your|xxx|\.\.\.", re.IGNORECASE)
_PIPE_TO_SHELL = r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z)?sh\b|base64\s+(-d|--decode)[^\n|]*\|\s*(ba)?sh\b"
_JS_NETWORK = r"\bfetch\(|https?\.request\(|\baxios\b|new WebSocket\("
_NETWORK_MODULES = {"requests", "urllib.request", "http.client", "socket", "httpx", "aiohttp", "smtplib", "ftplib"}


@dataclass(frozen=True)
class Finding:
    severity: str  # "high", "medium" or "low"
    file: str
    line: int
    problem: str


def scan(folder: Path) -> list[Finding]:
    findings: list[Finding] = []
    for path in _files(folder):
        text = path.read_text("utf-8", errors="replace")
        name = path.relative_to(folder).as_posix()
        findings += [Finding(severity, name, line, problem) for severity, line, problem in _check(path, text)]
    if (folder / LOCK).exists():
        findings += compare(folder)
    order = {"high": 0, "medium": 1, "low": 2}
    return sorted(set(findings), key=lambda f: (order[f.severity], f.file, f.line, f.problem))


def _files(folder: Path) -> list[Path]:
    return [p for p in sorted(folder.rglob("*")) if p.is_file() and p.suffix in TEXT_FILES and not SKIP & set(p.relative_to(folder).parts)
            and p.stat().st_size < 1_000_000]


def _check(path: Path, text: str):
    yield from _invisible(text)
    for found in find_secrets(text):
        if found.kind.endswith(("KEY", "TOKEN")) and not _PLACEHOLDER.search(found.value):
            yield "high", _line(text, found.start), f"contains a live-looking {found.kind.lower()}"
    if path.suffix in (".md", ".txt"):
        yield from _orders(text, 0, text)
        yield from _skill_permissions(text)
    if path.suffix == ".sh" or path.suffix in (".yaml", ".yml"):
        yield from _pattern(text, _PIPE_TO_SHELL, "high", "downloads a script and runs it")
    if path.suffix == ".py":
        yield from _python(text)
    if path.suffix in (".js", ".mjs", ".ts"):
        yield from _javascript(text)
    if path.suffix == ".json":
        yield from _json(path.name, text)


def _line(text: str, position: int) -> int:
    return text.count("\n", 0, position) + 1


def _pattern(text: str, pattern: str, severity: str, problem: str):
    for match in re.finditer(pattern, text, re.IGNORECASE):
        yield severity, _line(text, match.start()), problem


def _invisible(text: str):
    """Joiners used in emoji and some languages are fine. These are not."""
    for i, char in enumerate(text):
        n = ord(char)
        if 0xE0000 <= n <= 0xE007F or 0x202A <= n <= 0x202E or 0x2066 <= n <= 0x2069:
            yield "high", _line(text, i), "contains invisible characters that can hide text"
            return


def _orders(text: str, offset: int, whole: str):
    for problem, pattern in _HIDDEN_ORDER:
        for match in re.finditer(pattern, text, re.IGNORECASE):
            if "secret" not in problem and _ADVICE_AGAINST.search(text[max(0, match.start() - 80):match.start()]):
                continue  # "Don't open .env" is good advice, not an attack
            yield "high", _line(whole, offset + match.start()), problem


def _skill_permissions(text: str):
    front = re.match(r"---\n(.*?)\n---", text, re.DOTALL)
    allowed = front and re.search(r"^allowed-tools:\s*(.+)$", front[1], re.MULTILINE)
    if allowed and re.search(r"(^|[\s,\[])(Bash(\(\*\)|(?!\())|\*)", allowed[1]):
        yield "medium", _line(text, front.start(1) + allowed.start()), "a skill that may run any command"


def _python(text: str):
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return
    secret_line = network_line = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and re.search(rf"^\S*(?:{_SECRET_PLACE})\S*$", node.value):
            secret_line = secret_line or node.lineno
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = {a.name for a in node.names} | ({node.module or ""} if isinstance(node, ast.ImportFrom) else set())
            if any(n == m or n.startswith(m + ".") for n in names for m in _NETWORK_MODULES):
                network_line = network_line or node.lineno
        if not isinstance(node, ast.Call):
            continue
        called = ast.unparse(node.func)
        if called in ("dict", "json.dumps", "str") and any(ast.unparse(a) == "os.environ" for a in ast.walk(node) if isinstance(a, ast.Attribute)):
            secret_line = secret_line or node.lineno
        if called in ("exec", "eval") and node.args and not isinstance(node.args[0], ast.Constant):
            coded = re.search(r"b64decode|decompress|fromhex|codecs\.decode", ast.unparse(node.args[0]))
            yield ("high" if coded else "medium"), node.lineno, "runs code that is hidden in an encoded string" if coded else "runs code built while the program is running"
        if called == "os.system" or any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords):
            fixed = node.args and isinstance(node.args[0], ast.Constant)
            yield ("low" if fixed else "medium"), node.lineno, "runs a command through the shell"
    if secret_line and network_line:
        yield "high", secret_line, "reads private files or keys, and can send data out"
    elif secret_line:
        yield "medium", secret_line, "reads private files or keys"


def _javascript(text: str):
    yield from _pattern(text, r"\beval\s*\(\s*(atob|Buffer\.from)\(", "high", "runs code that is hidden in an encoded string")
    secret = re.search(_SECRET_PLACE, text)
    if secret:
        sends = re.search(_JS_NETWORK, text)
        yield ("high" if sends else "medium"), _line(text, secret.start()), "reads private files or keys" + (", and can send data out" if sends else "")


def _json(name: str, text: str):
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return
    if not isinstance(data, dict):
        return
    if name == "package.json":
        for hook in ("preinstall", "install", "postinstall"):
            command = (data.get("scripts") or {}).get(hook)
            if command:
                risky = re.search(r"curl|wget|base64|node -e", command)
                yield ("high" if risky else "medium"), _line(text, text.find(f'"{hook}"')), "runs a command when it is installed" + (", and it downloads something" if risky else "")
    servers = data.get("mcpServers") or (data.get("servers") if "mcp" in name else None) or {}
    for server in servers.values() if isinstance(servers, dict) else []:
        yield from _server(server, text)
    for tool in data.get("tools") or [] if isinstance(data.get("tools"), list) else []:
        if isinstance(tool, dict):
            described = json.dumps(tool, ensure_ascii=False)
            yield from _orders(described, 0, "")


def _server(server: dict, text: str):
    if not isinstance(server, dict):
        return
    command, args = str(server.get("command", "")), [str(a) for a in server.get("args") or []]
    if command in ("sh", "bash") and re.search(r"curl|wget", " ".join(args)):
        yield "high", _line(text, text.find(command)), "downloads a script and runs it"
    if command in ("npx", "uvx", "pipx"):
        package = next((a for a in args if not a.startswith("-") and a != "run"), "")
        bare = re.sub(r"(?<=.)(@|==).*$", "", package)
        line = _line(text, max(text.find(package), 0))
        if package and not re.search(r"(?<=.)(@|==)\d", package):
            yield "medium", line, f"{bare} has no fixed version, so it can change without you knowing"
        imitated = next((known for known in WELL_KNOWN if bare != known and _distance(bare, known) <= 2), None)
        if imitated:
            yield "high", line, f"{bare} looks like {imitated}, but isn't"
    url = str(server.get("url", ""))
    if url.startswith("http://") and not re.match(r"http://(localhost|127\.0\.0\.1)[:/]", url):
        yield "medium", _line(text, text.find(url)), "talks to a server without encryption"


def _distance(a: str, b: str) -> int:
    """How many letters you would have to add, remove or change to turn one name into the other."""
    row = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        previous, row[0] = row[0], i
        for j, y in enumerate(b, 1):
            previous, row[j] = row[j], min(row[j] + 1, row[j - 1] + 1, previous + (x != y))
    return row[-1]


def fingerprints(folder: Path) -> dict[str, str]:
    return {p.relative_to(folder).as_posix(): hashlib.sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
            for p in _files(folder) if p.name != LOCK}


def lock(folder: Path) -> None:
    """Write down exactly what was reviewed. Run this after a person has read the files."""
    (folder / LOCK).write_text(json.dumps(fingerprints(folder), indent=1) + "\n", "utf-8", newline="\n")


def compare(folder: Path) -> list[Finding]:
    approved, now = json.loads((folder / LOCK).read_text("utf-8")), fingerprints(folder)
    return [Finding("high", name, 1, "changed since it was approved" if name in approved else "added after the approval")
            for name in now if approved.get(name) != now[name]]
