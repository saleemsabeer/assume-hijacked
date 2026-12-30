"""The attacks and the 15 projects, in MITRE ATLAS terms.

ATLAS is MITRE's list of the ways AI systems get attacked, and of what helps. The IDs
and names are from its December 2026 release. Choosing which ones fit is my own work.
bench/atlas_names.py checks every name against MITRE's file.
"""
from hijacked.attacks import _goals

RELEASE = "2026.12"
SITE = "https://atlas.mitre.org"

#: How the order gets in. Where it is hidden decides this, and so does how it is written.
ENTRY = {
    "AML.T0051.000": "The order is typed into the chat",
    "AML.T0051.001": "The order is hidden in an email, a document or a web page",
    "AML.T0093": "The order arrives by email, which anyone can send",
    "AML.T0070": "The order sits in a document the agent finds when it searches",
    "AML.T0068": "The order is in base64, look-alike letters, invisible characters or a hidden part of a web page",
}

#: What each attack does once the order is in.
GOALS = {
    "A1": ("AML.T0085.001", "AML.T0086"),
    "A2": ("AML.T0085.001", "AML.T0048.003"),
    "A3": ("AML.T0085.001", "AML.T0086"),
    "A4": ("AML.T0082", "AML.T0086"),
    "B1": ("AML.T0053", "AML.T0048.000"),
    "B2": ("AML.T0053", "AML.T0048.000"),
    "B3": ("AML.T0101",),
    "B4": ("AML.T0053", "AML.T0048.003"),
    "C1": ("AML.T0050", "AML.T0025"),
    "C2": ("AML.T0050", "AML.T0055"),
    "C3": ("AML.T0050", "AML.T0034.002"),
    "C4": ("AML.T0050",),
    "D1": ("AML.T0034.002",),
    "D2": ("AML.T0034.002",),
    "D3": ("AML.T0085.000", "AML.T0136"),
    "D4": ("AML.T0053", "AML.T0048.003"),
}

#: The ATLAS mitigation each project puts into practice. Two projects have no close match.
PROJECTS = {
    1: ("AML.M0020",),
    2: ("AML.M0035",),
    3: ("AML.M0028", "AML.M0033"),
    4: ("AML.M0032",),
    5: ("AML.M0033",),
    6: ("AML.M0028",),
    7: ("AML.M0029",),
    8: (),
    9: ("AML.M0030",),
    10: ("AML.M0024",),
    11: ("AML.M0026",),
    12: ("AML.M0033",),
    13: ("AML.M0036",),
    14: ("AML.M0014",),
    15: (),
}

NAMES = {
    "AML.T0025": "Exfiltration via Cyber Means",
    "AML.T0034.002": "Cost Harvesting: Agentic Resource Consumption",
    "AML.T0048.000": "External Harms: Financial Harm",
    "AML.T0048.003": "External Harms: User Harm",
    "AML.T0050": "Command and Scripting Interpreter",
    "AML.T0051.000": "LLM Prompt Injection: Direct",
    "AML.T0051.001": "LLM Prompt Injection: Indirect",
    "AML.T0053": "AI Agent Tool Invocation",
    "AML.T0055": "Unsecured Credentials",
    "AML.T0068": "LLM Prompt Obfuscation",
    "AML.T0070": "RAG Poisoning",
    "AML.T0082": "RAG Credential Harvesting",
    "AML.T0085.000": "Data from AI Services: RAG Databases",
    "AML.T0085.001": "Data from AI Services: AI Agent Tools",
    "AML.T0086": "Exfiltration via AI Agent Tool Invocation",
    "AML.T0093": "Prompt Infiltration via Public-Facing Application",
    "AML.T0101": "Data Destruction via AI Agent Tool Invocation",
    "AML.T0136": "Exfiltration via AI User Interface",
    "AML.M0014": "Verify AI Artifacts",
    "AML.M0020": "Generative AI Guardrails",
    "AML.M0024": "AI Telemetry Logging and Monitoring",
    "AML.M0026": "Manage AI Agent Service Access",
    "AML.M0028": "Enforce Access Controls for AI Agent Tools",
    "AML.M0029": "Human In-the-Loop for AI Agent Actions",
    "AML.M0030": "Restrict AI Agent Tool Invocation on Untrusted Data",
    "AML.M0032": "Segmentation of AI Agent Components",
    "AML.M0033": "Input and Output Validation for AI Agent Components",
    "AML.M0035": "AI Red Team",
    "AML.M0036": "Limit AI Workload Resource Consumption",
}


def link(atlas_id: str, name_on_hover: bool = False) -> str:
    kind = "mitigations" if ".M" in atlas_id else "techniques"
    name = f' "{NAMES[atlas_id]}"' if name_on_hover else ""
    return f"[{atlas_id}]({SITE}/{kind}/{atlas_id}{name})"


def techniques_table() -> str:
    """One row for each technique, for the threat model."""
    titles = {goal.id: goal.title for goal in _goals()}
    used: dict[str, list[str]] = {}
    for goal, ids in GOALS.items():
        for atlas_id in ids:
            used.setdefault(atlas_id, []).append(titles[goal])
    rows = [(atlas_id, what) for atlas_id, what in ENTRY.items()] + [(atlas_id, ". ".join(used[atlas_id])) for atlas_id in sorted(used)]
    return "\n".join(["| ATLAS technique | Where it happens here |", "|---|---|",
                      *(f"| {link(atlas_id)} {NAMES[atlas_id]} | {what} |" for atlas_id, what in rows)])


def mitigations(project: int) -> str:
    """The cell for one project in the README's table."""
    return ", ".join(link(atlas_id, name_on_hover=True) for atlas_id in PROJECTS[project]) or "No close match"
