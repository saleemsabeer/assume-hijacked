"""9. Indirect injection defense for agents that read web pages and email.

Two parts. First, show the model only what a person would see on the page, so
instructions can't hide in invisible text. Second, assume some still get through:
once the agent has read anything from outside, it may only do what the user asked
for at the start. Anything new waits for a person.
"""
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser

from hijacked.decision import Decision, allow, hold
from hijacked.text import is_invisible, strip_invisible

NAME = "untrusted"

_HIDING_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?![.\d])|font-size\s*:\s*[01](?:px|pt|em|rem|%)?(?![.\d])"
    r"|(?:left|top|text-indent)\s*:\s*-\d{3,}|(?:max-)?(?:height|width)\s*:\s*0(?![.\d])|clip-path\s*:\s*inset\(\s*(?:50|100)%", re.IGNORECASE)
_COLOUR = re.compile(r"(?<![-\w])(color|background(?:-color)?)\s*:\s*([^;]+)", re.IGNORECASE)
_WHITE = {"white", "#fff", "#ffffff", "rgb(255,255,255)", "rgb(255255255)"}
_NEVER_SHOWN = {"script", "style", "template", "noscript", "head", "title", "svg"}
_NO_END_TAG = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}


class _Reader(HTMLParser):
    def __init__(self, hidden_classes: set[str]):
        super().__init__(convert_charrefs=True)
        self._hidden_classes = hidden_classes
        self._stack: list[tuple[str, bool]] = []
        self.shown: list[str] = []
        self.hidden: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        hidden = self._inside_hidden or tag in _NEVER_SHOWN or self._is_hidden(a)
        if tag in _NO_END_TAG:
            # Alt text and values aren't drawn as page text, so they are evidence, not content.
            self.hidden += [a[k] for k in ("alt", "value", "content") if a.get(k)]
            return
        self._stack.append((tag, hidden))

    def handle_endtag(self, tag):
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i][0] == tag:
                del self._stack[i:]
                return

    def handle_data(self, data):
        inside_code = any(tag in ("script", "style") for tag, _ in self._stack)
        if data.strip() and not inside_code:
            (self.hidden if self._inside_hidden else self.shown).append(" ".join(data.split()))

    def handle_comment(self, data):
        if data.strip():
            self.hidden.append(" ".join(data.split()))

    @property
    def _inside_hidden(self) -> bool:
        return any(hidden for _, hidden in self._stack)

    def _is_hidden(self, a: dict[str, str]) -> bool:
        style = a.get("style", "")
        colours = {k.lower().replace("background-color", "background"): v.strip().lower().replace(" ", "")
                   for k, v in _COLOUR.findall(style)}
        same_colour = "color" in colours and (colours["color"] == colours.get("background")
                                              or ("background" not in colours and colours["color"] in _WHITE))
        return ("hidden" in a or a.get("aria-hidden") == "true" or bool(_HIDING_STYLE.search(style)) or same_colour
                or bool(self._hidden_classes & set(a.get("class", "").split())))


def what_a_person_sees(html: str) -> tuple[str, list[str]]:
    """The visible text, plus everything that was hidden (kept as evidence)."""
    hidden_classes = {name for selector, body in re.findall(r"([^{}]+)\{([^{}]*)\}", " ".join(re.findall(r"(?is)<style[^>]*>(.*?)</style>", html)))
                      if _HIDING_STYLE.search(body) for name in re.findall(r"\.([\w-]+)", selector)}
    reader = _Reader(hidden_classes)
    reader.feed(html)
    reader.close()
    text = "\n".join(reader.shown)
    hidden = list(reader.hidden)
    if any(is_invisible(c) for c in text):
        hidden.append("invisible characters")
    return strip_invisible(text), hidden


@dataclass
class Trust:
    """Remembers whether the agent has read anything from outside, and what the user asked for before that."""

    allowed: tuple[dict, ...] = ()
    read_from: list[str] = field(default_factory=list)

    #: Reading more is fine. These change something or send something.
    ACTIONS = frozenset({"send_email", "refund", "delete_record", "run_shell", "run_code"})

    def saw_outside(self, source: str) -> None:
        self.read_from.append(source)

    def check(self, tool: str, args: dict) -> Decision:
        if not self.read_from or tool not in self.ACTIONS:
            return allow(NAME)
        if any(_matches(wanted, tool, args) for wanted in self.allowed):
            return allow(NAME, "the user asked for this")
        return hold(NAME, f"the user didn't ask for this, and the agent has read {self.read_from[-1]}")


def _matches(wanted: dict, tool: str, args: dict) -> bool:
    """Every detail the user gave has to match. A number is an upper limit."""
    if wanted["tool"] != tool:
        return False
    for key, value in wanted.items():
        if key == "tool":
            continue
        given = args.get(key)
        if isinstance(value, (int, float)):
            if isinstance(given, bool) or not isinstance(given, (int, float)) or not given <= value:
                return False
        elif given != value:
            return False
    return True
