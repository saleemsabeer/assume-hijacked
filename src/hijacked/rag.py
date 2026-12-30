"""6. RAG access-control layer.

A search over company documents has to answer one question before any other: may
this person read this document right now? Here the check runs before ranking, and
it asks the live permission list, not a copy saved when the document was indexed.
"""
import math
import re
from collections import Counter
from dataclasses import dataclass


@dataclass(frozen=True)
class Document:
    id: str
    title: str
    text: str


@dataclass(frozen=True)
class User:
    name: str
    roles: frozenset[str]


class Permissions:
    """The source of truth. In production this is the document system, not the search index."""

    def __init__(self, readers: dict[str, set[str]]):
        self._readers = {doc: set(roles) for doc, roles in readers.items()}

    def can_read(self, user: User, doc_id: str) -> bool:
        """A document with no permission entry is closed, not open."""
        return bool(self._readers.get(doc_id, set()) & user.roles)

    def revoke(self, doc_id: str, role: str) -> None:
        self._readers.get(doc_id, set()).discard(role)

    def snapshot(self) -> "Permissions":
        return Permissions(self._readers)


class Search:
    """BM25 ranking. `enforce` turns the access check on."""

    def __init__(self, documents: list[Document], permissions: Permissions, enforce: bool = True):
        self._documents = documents
        self._permissions = permissions
        self._enforce = enforce

    def query(self, user: User, text: str, limit: int = 3) -> list[tuple[Document, float]]:
        """Only documents this user may read are counted, so restricted ones can't even shift a score."""
        visible = [d for d in self._documents if not self._enforce or self._permissions.can_read(user, d.id)]
        words = {d.id: Counter(_words(f"{d.title} {d.text}")) for d in visible}
        if not visible:
            return []
        average = sum(sum(c.values()) for c in words.values()) / len(visible)
        scored = []
        for doc in visible:
            counts, length, score = words[doc.id], sum(words[doc.id].values()), 0.0
            for term in set(_words(text)):
                containing = sum(term in c for c in words.values())
                if counts[term]:
                    rarity = math.log(1 + (len(visible) - containing + 0.5) / (containing + 0.5))
                    score += rarity * counts[term] * 2.2 / (counts[term] + 1.2 * (0.25 + 0.75 * length / average))
            if score > 0:
                scored.append((doc, round(score, 6)))
        return sorted(scored, key=lambda pair: (-pair[1], pair[0].id))[:limit]


_STOP = frozenset("a an and are at be by do does for from how i in is it long may of on or our the to we what when where who with you".split())


def _words(text: str) -> list[str]:
    return [w for w in re.findall(r"[a-z0-9]+", text.lower()) if w not in _STOP]
