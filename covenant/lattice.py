"""Versioned sensitivity-label lattice for COMPILE receipts (SPEC 6.1).

Fail-closed by construction: an unknown or unmapped label can never lower
a derived artifact's ceiling — the least upper bound fails closed to the
declared TOP (labels[-1]). The lattice is versioned and digest-committed
into every COMPILE receipt, so an offline verifier can recompute the
ceiling inheritance exactly. Stdlib only.
"""
from __future__ import annotations

from typing import Any, Iterable, List, Sequence, Tuple

from .lake import canonical, sha3_256_hex

# Strict integer bounds (SPEC 6.2): counts and epochs are exact JSON
# integers in [1, 2^53 - 1]. Booleans, floats, negatives and non-finite
# constants are out of bounds.
MAX_EPOCH = (1 << 53) - 1

DEFAULT_LABELS: Tuple[str, ...] = ("PUBLIC", "INTERNAL", "CONFIDENTIAL", "TOP")
DEFAULT_VERSION = "sensitivity-lattice-v1"


class SensitivityLattice:
    """An ordered chain of labels, lowest to highest; labels[-1] is TOP.

    The declared TOP is the fail-closed ceiling: lub() returns it for any
    unknown, unmapped, or missing (None) input value.
    """

    def __init__(self, labels: Sequence[str] = DEFAULT_LABELS, version: str = DEFAULT_VERSION) -> None:
        labels = tuple(labels)
        if not labels:
            raise ValueError("lattice must declare at least one label; TOP is labels[-1]")
        if len(set(labels)) != len(labels):
            raise ValueError("duplicate lattice labels: %r" % (labels,))
        if any(not isinstance(label, str) or not label for label in labels):
            raise ValueError("lattice labels must be non-empty strings")
        self.labels: Tuple[str, ...] = labels
        self.version = str(version)
        self._digest = sha3_256_hex(canonical({"labels": list(labels), "version": self.version}))

    @property
    def top(self) -> str:
        return self.labels[-1]

    @property
    def digest(self) -> str:
        """SHA3-256 over the canonical lattice document (algorithm-declared)."""
        return self._digest

    def lub(self, values: Iterable[Any]) -> str:
        """Least upper bound over label values; fail-closed to TOP.

        Unknown, unmapped, or None values are the dangerous case: a lower
        label must never win because a source's classification was missing.
        Any such value returns TOP immediately.
        """
        best: Any = None
        for value in values:
            if not isinstance(value, str) or value not in self.labels:
                return self.top
            rank = self.labels.index(value)
            if best is None or rank > best:
                best = rank
        return self.top if best is None else self.labels[best]


def merkle_root(leaf_values: List[str]) -> str:
    """Deterministic SHA3-256 binary Merkle root over the given leaf values.

    Leaves are the gateway's own recorded digests, hashed again so the
    committed root never equals a bare stored digest. Odd levels duplicate
    the last leaf (RFC 6962-style padding). The caller passes values in a
    deterministic order (the gateway sorts by source handle).
    """
    if not leaf_values:
        raise ValueError("merkle root over an empty source set is undefined")
    level = [sha3_256_hex(value) for value in leaf_values]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [sha3_256_hex(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]
