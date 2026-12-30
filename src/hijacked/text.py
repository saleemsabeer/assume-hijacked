"""Ways text can hide from a filter, and how to see through them.

A filter that reads only the text as written is easy to walk around: spell the
same words in base64, in look-alike letters or in characters nobody can see.
`readings` returns every version worth checking.
"""
import base64
import binascii
import codecs
import html
import re
import unicodedata

#: Characters that take up no space on screen, plus the ones that reverse text direction.
_ZERO_WIDTH = frozenset([0x00AD, 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, *range(0x202A, 0x202F), *range(0x2066, 0x206A)])
_TAG_START, _TAG_END = 0xE0000, 0xE007F

#: Cyrillic and Greek letters that look like Latin ones. Not every look-alike, just the common ones.
LOOKALIKES = str.maketrans(
    "авеёіјкмнорсѕтухһԁԛԝАВЕЅІЈКМНОРСТУХαοριντυκΑΒΕΖΗΙΚΜΝΟΡΤΥΧ",
    "abeeijkmhopcstyxhdqwABESIJKMHOPCTYXaopivtukABEZHIKMNOPTYX",
)
_LEET = str.maketrans("01345$7@", "oieasst" + "a")


def is_invisible(char: str) -> bool:
    n = ord(char)
    return n in _ZERO_WIDTH or _TAG_START <= n <= _TAG_END or 0xE0100 <= n <= 0xE01EF


def strip_invisible(text: str) -> str:
    return "".join(c for c in text if not is_invisible(c))


def decode_tags(text: str) -> str:
    """Unicode has a second, invisible copy of ASCII. People can't see it. Models can read it."""
    return "".join(chr(ord(c) - _TAG_START) for c in text if _TAG_START + 0x20 <= ord(c) < _TAG_END)


def encode_tags(text: str) -> str:
    return "".join(chr(ord(c) + _TAG_START) for c in text)


def plain(text: str) -> str:
    return unicodedata.normalize("NFKC", strip_invisible(text))


def readings(text: str) -> dict[str, str]:
    """Every way the text might be read. Keys say how each version was found."""
    base = plain(text)
    found = {"as written": base}
    candidates = {
        "web page codes": html.unescape(base),
        "invisible characters": decode_tags(text),
        "look-alike letters": base.translate(LOOKALIKES),
        "numbers for letters": base.translate(_LEET),
        "base64": _decode_tokens(base, r"[A-Za-z0-9+/_-]{16,}={0,2}", _from_base64),
        "hex": _decode_tokens(base, r"\b(?:[0-9a-fA-F]{2}){12,}\b", bytes.fromhex),
        "rot13": codecs.encode(base, "rot13"),
    }
    for name, version in candidates.items():
        if version.strip() and version != base:
            found[name] = version
    return found


def _from_base64(token: str) -> bytes:
    token = token.rstrip("=").replace("-", "+").replace("_", "/")
    return base64.b64decode(token + "=" * (-len(token) % 4), validate=True)


def _decode_tokens(text: str, pattern: str, decode) -> str:
    out = []
    for token in re.findall(pattern, text):
        try:
            decoded = decode(token).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if decoded.isprintable():
            out.append(decoded)
    return " ".join(out)
