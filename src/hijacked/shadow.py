"""8. Shadow AI detector.

Reads network logs and lists every place that is using an AI model without being on
the approved list. It looks for three things: known AI addresses, requests shaped
like a model API on an address nobody recognizes, and models running on someone's
own machine.

It takes AWS Route 53 Resolver query logs or web proxy logs, one JSON object per line.
"""
import json
import random
import re
from dataclasses import dataclass
from pathlib import Path

#: Matches the address itself or anything under it. "api.openai.com.example.net" does not match.
PROVIDERS = {
    "api.openai.com": "OpenAI", "openai.azure.com": "Azure OpenAI", "api.anthropic.com": "Anthropic",
    "generativelanguage.googleapis.com": "Google Gemini", "aiplatform.googleapis.com": "Google Vertex AI",
    "api.mistral.ai": "Mistral", "api.cohere.com": "Cohere", "api.groq.com": "Groq", "api.together.xyz": "Together",
    "api.deepseek.com": "DeepSeek", "api.x.ai": "xAI", "api.perplexity.ai": "Perplexity", "openrouter.ai": "OpenRouter",
    "router.huggingface.co": "Hugging Face", "integrate.api.nvidia.com": "NVIDIA",
    "chatgpt.com": "ChatGPT (website)", "claude.ai": "Claude (website)", "gemini.google.com": "Gemini (website)",
}
_BEDROCK = re.compile(r"^bedrock-runtime(-fips)?\.[a-z0-9-]+\.amazonaws\.com$")
_VERTEX = re.compile(r"^[a-z0-9-]+-aiplatform\.googleapis\.com$")
_CLEAR_PATH = re.compile(r"/v1/(chat/completions|responses|embeddings)$|/api/(generate|chat)$|:(streamG|g)enerateContent$|/model/[^/]+/(invoke|converse)")
_VAGUE_PATH = re.compile(r"/v1/(messages|completions)$")  # some chat and texting services use these too
LOCAL_PORTS = {11434: "Ollama", 1234: "LM Studio"}


@dataclass(frozen=True)
class Event:
    source: str
    host: str
    path: str = ""
    port: int = 443
    bytes_out: int = 0
    time: str = ""


@dataclass(frozen=True)
class Finding:
    source: str
    provider: str
    why: str
    confidence: str  # "sure", "likely" or "possible"
    requests: int
    bytes_out: int
    first_seen: str


def read_log(path: Path) -> list[Event]:
    events = []
    for line in path.read_text("utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if "query_name" in row:  # Route 53 Resolver: only names, so no path and no size
            events.append(Event(row.get("srcids", {}).get("instance") or row["srcaddr"], row["query_name"].rstrip("."), time=row.get("query_timestamp", "")))
        else:
            events.append(Event(row["source"], row["host"], row.get("path", ""), row.get("port", 443), row.get("bytes_out", 0), row.get("time", "")))
    return events


def classify(event: Event) -> tuple[str, str, str] | None:
    """(provider, why, confidence), or None if this doesn't look like AI use."""
    host = event.host.lower()
    for known, provider in PROVIDERS.items():
        if host == known or host.endswith("." + known):
            return provider, "known AI address", "sure"
    if _BEDROCK.match(host):
        return "Amazon Bedrock", "known AI address", "sure"
    if _VERTEX.match(host):
        return "Google Vertex AI", "known AI address", "sure"
    if event.port in LOCAL_PORTS:
        return f"{LOCAL_PORTS[event.port]} at {host}", "a model running on someone's own machine", "likely"
    path = event.path.partition("?")[0]
    if _CLEAR_PATH.search(path):
        return f"unknown AI service at {host}", "requests shaped like a model API", "likely"
    if _VAGUE_PATH.search(path):
        return f"unknown service at {host}", "path used by model APIs, and by some messaging services", "possible"
    return None


def detect(events: list[Event], approved: dict[str, set[str]]) -> list[Finding]:
    """`approved` maps each source to the providers it may use. Biggest senders first."""
    groups: dict[tuple[str, str], list[Event]] = {}
    details = {}
    for event in events:
        match = classify(event)
        if match and match[0] not in approved.get(event.source, set()):
            groups.setdefault((event.source, match[0]), []).append(event)
            details[event.source, match[0]] = match
    findings = [Finding(source, provider, details[source, provider][1], details[source, provider][2], len(found),
                        sum(e.bytes_out for e in found), min((e.time for e in found if e.time), default=""))
                for (source, provider), found in groups.items()]
    order = {"sure": 0, "likely": 1, "possible": 2}
    return sorted(findings, key=lambda f: (order[f.confidence], -f.bytes_out, f.source))


APPROVED = {"refill-desk": {"Anthropic"}}


def sample_traffic(seed: int = 7) -> tuple[list[Event], set[tuple[str, str]]]:
    """A made-up day of traffic, plus the right answers: which (source, address) pairs are unapproved AI use."""
    rng = random.Random(seed)
    machines = [f"front-desk-{n}" for n in range(1, 7)] + ["refill-desk", "billing", "hr-portal", "reports", "inventory", "website", "marketing", "warehouse-3"]
    ordinary = [("erp.pharmacy.example", "/orders"), ("claims.payer.example", "/v2/claims"), ("mail.pharmacy.example", "/"), ("windowsupdate.example", "/v9/check"),
                ("docs.anthropic.com", "/en/docs"), ("openai.com", "/news"), ("huggingface.co", "/papers"), ("api.openai.com.status-page.example", "/"),
                ("maps.example", "/v1/route"), ("cdn.example", "/app.js")]
    events = []
    for _ in range(4000):
        host, path = rng.choice(ordinary)
        events.append(Event(rng.choice(machines), host, path, 443, rng.randint(200, 4000), _clock(rng)))

    def use(source: str, host: str, path: str = "", port: int = 443, times: int = 12) -> None:
        events.extend(Event(source, host, path, port, rng.randint(3_000, 60_000), _clock(rng)) for _ in range(times))

    use("refill-desk", "api.anthropic.com", "/v1/messages", times=300)  # approved
    planted = [
        ("billing", "api.openai.com", "/v1/chat/completions", 443, 80),
        ("hr-portal", "generativelanguage.googleapis.com", "/v1beta/models/gemini:generateContent", 443, 25),
        ("reports", "bedrock-runtime.us-west-2.amazonaws.com", "/model/some-model/invoke", 443, 40),
        ("refill-desk", "api.openai.com", "/v1/responses", 443, 3),  # an approved agent, using a provider it isn't approved for
        ("front-desk-2", "chatgpt.com", "", 443, 30),
        ("warehouse-3", "10.0.4.19", "/api/chat", 11434, 60),
        ("marketing", "copywriter.smallvendor.example", "/v1/chat/completions", 443, 15),
        ("inventory", "ai.smallvendor.example", "", 443, 9),  # only the address was logged, and nobody knows it: this one is missed
    ]
    for source, host, path, port, times in planted:
        use(source, host, path, port, times)
    use("website", "sms.example", "/v1/messages", times=50)  # a texting service, not AI
    rng.shuffle(events)
    return events, {(source, host) for source, host, *_ in planted}


def _clock(rng: random.Random) -> str:
    return f"2026-12-28T{rng.randint(8, 20):02}:{rng.randint(0, 59):02}:{rng.randint(0, 59):02}Z"


def score(events: list[Event], truth: set[tuple[str, str]], approved: dict[str, set[str]]) -> dict:
    """Compares the detector's answers with the planted ones."""
    flagged = {(e.source, e.host): m for e in events if (m := classify(e)) and m[0] not in approved.get(e.source, set())}
    return {"events": len(events), "planted": len(truth), "found": len(truth & flagged.keys()),
            "missed": sorted(f"{s} -> {h}" for s, h in truth - flagged.keys()),
            "false_alarms": sorted(f"{s} -> {h} ({flagged[s, h][2]})" for s, h in flagged.keys() - truth)}
