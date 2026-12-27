"""Covenant Gateway — fail-closed enforcement over any memory plane (v0.4-draft).

The Covenant is the gateway, not the store. Every WRITE, RECALL, COMPILE and
EXPIRE crosses the policy gate and is sealed into a hash-chained receipt lake
(UNSIGNED_HONEST here; DSSE/ECDSA-P256 via szl-receipt in production).
Recalls return handles and digests, never unaudited text. Hard denies are
absolute; approval can only accept DISCOVERED_REVIEW_REQUIRED candidates
through a signed Learning Receipt. Stdlib only.

Staged-commit discipline (receipt-first):
1. Pre-flight the lake (tail healthcheck) BEFORE mutating the plane.
2. Mutate the memory plane.
3. Seal the receipt. If sealing fails, roll the plane mutation back and
   report an honest failure — no memory is ever admitted without a
   sealed receipt.
4. Only after a sealed receipt does gateway bookkeeping (admitted /
   candidate sets) change.

Acceptance (LEARNING) is fail-closed: it re-verifies the backing content
against the digest recorded at write time, evaluates its captured policy
against the CURRENT content, and seals the Learning Receipt BEFORE moving
the candidate into the admitted set.

COMPILE (SPEC 6/6.1) is receipted lossy derivation: the source-set Merkle
root is computed by the gateway from its own receipted write digests — the
agent never supplies it — and the derived artifact inherits the least
upper bound of its sources' sensitivity labels over a versioned lattice
(unknown/unlabeled fails closed to TOP) plus the minimum source retention
epoch. Expiring a source propagates through every generation: derived
artifacts are EXPIRED with receipts naming the invalidated COMPILE receipt.

EXPIRED is terminal. The digest of expired content is tombstoned per tenant,
its bytes are removed from the plane, and a replayed WRITE of it is refused.
A gateway opened on an existing lake rebuilds admissions, candidates and
tombstones from the verified chain, so a restart neither forgets admitted
memory nor revives revoked memory. The chain is unsigned here: rebuilding
trusts whoever can write the lake file.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from .lake import ReceiptLake, canonical, sha3_256_hex
from .lattice import MAX_EPOCH, SensitivityLattice, merkle_root
from .policy import ALLOW, DENY, HARD_DENY, REVIEW_REQUIRED, Policy


class Tier:
    MEASURED = "MEASURED"
    REPORTED = "REPORTED"
    MODELED = "MODELED"
    UNAVAILABLE = "UNAVAILABLE"
    ALL = (MEASURED, REPORTED, MODELED, UNAVAILABLE)


class Lifecycle:
    ADMITTED = "ADMITTED"
    DISCOVERED_REVIEW_REQUIRED = "DISCOVERED_REVIEW_REQUIRED"
    BLOCKED = "BLOCKED"
    EXPIRED = "EXPIRED"
    SEALED = "SEALED"


@dataclass(frozen=True)
class Provenance:
    source_url: Optional[str] = None
    digest: Optional[str] = None
    tier: str = Tier.UNAVAILABLE

    def to_dict(self) -> Dict[str, Any]:
        return {"source_url": self.source_url, "digest": self.digest, "tier": self.tier}


@dataclass
class OperationResult:
    ok: bool
    state: str
    handle: Optional[str] = None
    receipt: Optional[Dict[str, Any]] = None
    reason: str = ""


class CovenantGateway:
    """Fail-closed gateway wrapping a memory plane (put/get/search protocol).

    Each operation captures one Policy at entry. Replacing gateway.policy
    affects following operations; an in-flight operation evaluates and seals
    its receipt with the same captured policy, even across adapter callbacks.

    level: conformance level the caller is targeting. This reference
    implements the C1-C2 controls and the C4 review loop in software, but
    its receipts are UNSIGNED_HONEST (no DSSE signature), so it does not
    meet C0 and claims no conformance level; see README "Honest level".
    clock: callable returning an ISO-8601 timestamp. The default is a
    fixed epoch for deterministic tests; pass a real clock in production.
    lattice: versioned sensitivity-label lattice used by COMPILE ceiling
    inheritance (SPEC 6.1). Defaults to PUBLIC < INTERNAL < CONFIDENTIAL
    < TOP; any unknown or missing label fails closed to TOP.
    """

    def __init__(
        self,
        memory: Any,
        policy: Policy,
        lake: ReceiptLake,
        level: str = "C2",
        clock: Optional[Callable[[], str]] = None,
        lattice: Optional[SensitivityLattice] = None,
    ):
        self.memory = memory
        self.policy = policy
        self.lake = lake
        self.level = level
        self.lattice = lattice or SensitivityLattice()
        self._clock = clock or (lambda: "1970-01-01T00:00:00Z")
        # Bookkeeping is tenant-scoped: content-addressed planes can hand the
        # same handle to different tenants, so (tenant, handle) - not the bare
        # handle - identifies an admission or candidate.
        self._admitted: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self._candidates: Dict[Tuple[str, str], Dict[str, Any]] = {}
        # (tenant, content digest) -> how it was tombstoned.
        self._tombstones: Dict[Tuple[str, str], str] = {}
        # (tenant, content digest) -> handles holding it. A plane may return a
        # new handle for every put, so one text can live under several.
        self._handles: Dict[Tuple[str, str], set] = {}
        self._restore_error = self._restore()

    # -- internals ---------------------------------------------------------

    def _restore(self) -> str:
        """Rebuild state from the lake. Returns why it could not, or ""."""
        if not self.lake.count():
            return "" if self.lake.count() == 0 else "lake unparseable"
        ok, reason = self.lake.verify()
        if not ok:
            return reason
        for record in self.lake._read_all():
            if record.get("schema") == "memory-covenant/v0.4-draft":
                self._replay(record)
        return ""

    def _replay(self, record: Dict[str, Any]) -> None:
        op, result, handle = record.get("op"), record.get("result"), record.get("handle")
        if handle is None:
            return
        named = "tenant" in record
        if named:
            tenants = [record["tenant"]]
        else:
            # Receipts written before EXPIRE and LEARNING named their tenant. An
            # expiry applies to every tenant holding the handle (fail closed);
            # an acceptance applies only when a single tenant could be meant.
            tracked = [*self._admitted, *self._candidates]
            tenants = sorted({tenant for tenant, known in tracked if known == handle})
        for tenant in tenants:
            key = (tenant, handle)
            if op in ("WRITE", "COMPILE") and result in (Lifecycle.ADMITTED, Lifecycle.DISCOVERED_REVIEW_REQUIRED):
                mark = self._tombstones.get((tenant, record["content_digest"]))
                if mark == "EXPIRED" or (mark and op == "WRITE"):
                    continue  # an older gateway accepted a replay of expired content
                entry: Dict[str, Any] = {
                    "tenant": tenant,
                    "content_digest": record["content_digest"],
                    "sensitivity": record.get("sensitivity_ceiling" if op == "COMPILE" else "sensitivity"),
                    "retention_epoch": record.get("retention_epoch", MAX_EPOCH),
                }
                if op == "COMPILE":
                    entry["compiled_from"] = tuple(record["sources"])
                    entry["compile_receipt_digest"] = record["digest"]
                if result == Lifecycle.ADMITTED:
                    self._admit(key, entry)
                    continue
                if op == "WRITE":
                    entry["provenance"] = record.get("provenance")
                self._propose(key, {**entry, "purpose": record.get("purpose", ""), "actor": record.get("actor")})
            elif op == "EXPIRE" and result == Lifecycle.EXPIRED:
                if record.get("scope") == "CANDIDATE":
                    self._drop(self._candidates, key)
                else:
                    self._tombstone(key, record["content_digest"], propagated="propagated_from" in record)
            elif op == "LEARNING" and result == Lifecycle.BLOCKED:
                self._drop(self._candidates, key)
            elif op == "LEARNING" and result == Lifecycle.ADMITTED and (named or len(tenants) == 1):
                candidate = self._candidates.get(key)
                if candidate is not None:
                    self._admit(key, candidate)
                    self._drop(self._candidates, key)

    def _merge(self, key: Tuple[str, str], entry: Dict[str, Any], *, admitting: bool) -> Dict[str, Any]:
        """Combine an entry with what the tenant already holds for the same text.

        The label is never lowered and retention never extended. Lineage: text
        that was first admitted by its own WRITE is independent, and a later
        COMPILE of the same text does not make it depend on that compile's
        sources. Text first seen as a compiled artifact stays derived, so
        writing it again cannot detach it from a source that is later expired. A
        pending candidate keeps its own lineage, so expiry can withdraw it alone.
        """
        tenant, handle = key
        derived = bool(entry.get("compiled_from"))
        sources = set(entry.get("compiled_from") or ())
        labels = [entry.get("sensitivity")]
        retention = [entry.get("retention_epoch", MAX_EPOCH)]
        receipt = entry.get("compile_receipt_digest")
        independent = False
        for peer in sorted(self._handles.get((tenant, entry["content_digest"]), ())):
            for book in (self._admitted, self._candidates):
                held = book.get((tenant, peer))
                if held is None:
                    continue
                labels.append(held.get("sensitivity"))
                retention.append(held.get("retention_epoch", MAX_EPOCH))
                if peer != handle and derived:
                    continue
                if book is self._admitted and not held.get("compiled_from"):
                    independent = True
                sources |= set(held.get("compiled_from") or ())
                receipt = receipt or held.get("compile_receipt_digest")
        merged = {k: v for k, v in entry.items() if k not in ("compiled_from", "compile_receipt_digest")}
        if any(label != labels[0] for label in labels):
            merged["sensitivity"] = self.lattice.lub(labels)
        merged["retention_epoch"] = min(retention)
        if sources and not (independent and admitting):
            merged["compiled_from"] = tuple(sorted(sources))
            merged["compile_receipt_digest"] = receipt
        return merged

    def _store(self, book: Dict[Tuple[str, str], Dict[str, Any]], key: Tuple[str, str], entry: Dict[str, Any]) -> None:
        mark = (key[0], entry["content_digest"])
        # Only a new derivation over live sources reaches here with a mark.
        self._tombstones.pop(mark, None)
        self._handles.setdefault(mark, set()).add(key[1])
        book[key] = entry

    def _admit(self, key: Tuple[str, str], entry: Dict[str, Any]) -> None:
        kept = {k: v for k, v in entry.items() if k not in ("purpose", "actor", "provenance")}
        self._store(self._admitted, key, self._merge(key, kept, admitting=True))

    def _propose(self, key: Tuple[str, str], entry: Dict[str, Any]) -> None:
        self._store(self._candidates, key, self._merge(key, entry, admitting=False))

    def _drop(self, book: Dict[Tuple[str, str], Dict[str, Any]], key: Tuple[str, str]) -> None:
        entry = book.pop(key, None)
        if entry is not None and key not in self._admitted and key not in self._candidates:
            mark = (key[0], entry["content_digest"])
            handles = self._handles.get(mark, set())
            handles.discard(key[1])
            if not handles:
                self._handles.pop(mark, None)

    def _tombstone(self, key: Tuple[str, str], content_digest: str, *, propagated: bool) -> None:
        self._drop(self._admitted, key)
        self._drop(self._candidates, key)
        mark = (key[0], content_digest)
        if not propagated:
            self._tombstones[mark] = "EXPIRED"
        elif not any((key[0], handle) in self._admitted for handle in self._handles.get(mark, ())):
            self._tombstones.setdefault(mark, "PROPAGATED")

    def _live(self, tenant: str, entry: Dict[str, Any], known: Optional[set] = None) -> bool:
        """True when neither this text nor any ancestor has been expired.

        *known* carries handles already proven live, so one recall over many
        artifacts with shared ancestors visits each ancestor once.
        """
        known = set() if known is None else known
        if self._tombstones.get((tenant, entry["content_digest"])) == "EXPIRED":
            return False
        visited: set = set()
        stack = list(entry.get("compiled_from") or ())
        while stack:
            source = stack.pop()
            if source in visited or source in known:
                continue
            visited.add(source)
            meta = self._admitted.get((tenant, source))
            if meta is None or self._tombstones.get((tenant, meta["content_digest"])) == "EXPIRED":
                return False
            stack.extend(meta.get("compiled_from") or ())
        known |= visited
        return True

    def _ancestor_digests(self, tenant: str, handles: List[str]) -> set:
        found, queue = set(), list(handles)
        while queue:
            meta = self._admitted.get((tenant, queue.pop()))
            if meta is not None and meta["content_digest"] not in found:
                found.add(meta["content_digest"])
                queue.extend(meta.get("compiled_from") or ())
        return found

    def _ready(self) -> Tuple[bool, str]:
        if self._restore_error:
            return False, "state could not be rebuilt from the lake (%s)" % self._restore_error
        return self.lake.healthcheck()

    def _receipt(self, policy: Policy, op: str, **fields: Any) -> Dict[str, Any]:
        record: Dict[str, Any] = {
            "schema": "memory-covenant/v0.4-draft",
            "op": op,
            "ts": self._clock(),
            "policy_id": policy.policy_id,
            "policy_digest": policy.digest,
            "signature": None,
            "signature_label": "UNSIGNED_HONEST",
        }
        record.update(fields)
        return self.lake.append(record)

    def _honest_provenance(self, provenance: Provenance) -> Dict[str, Any]:
        prov = provenance.to_dict()
        if prov["tier"] == Tier.MEASURED and not prov["digest"]:
            # Never fabricate a MEASURED value without a primary digest.
            prov["tier"] = Tier.UNAVAILABLE
            prov["tier_downgrade_reason"] = "MEASURED claimed with no primary digest; covenant cannot fabricate"
        return prov

    def _plane_remove(self, tenant: str, handle: str) -> str:
        """Best-effort rollback of a plane mutation. Honest about failure."""
        remover = getattr(self.memory, "remove", None)
        if remover is None:
            return "ROLLBACK_UNAVAILABLE: plane exposes no remove(); bytes may remain stored without a receipt - investigate at the plane"
        try:
            remover(tenant, handle)
            return "rolled back"
        except NotImplementedError as exc:
            return "ROLLBACK_UNAVAILABLE: %s" % exc
        except Exception as exc:  # noqa: BLE001 - rollback must never mask the seal failure
            return "ROLLBACK_FAILED: %s" % exc

    def _refusal_receipt(self, policy: Policy, op: str, **fields: Any) -> Optional[Dict[str, Any]]:
        """Seal a refusal receipt; refusals are receipted even under seal failure."""
        try:
            return self._receipt(policy, op, result=Lifecycle.BLOCKED, verdict=DENY, rule_id=None, **fields)
        except Exception:  # noqa: BLE001 - the refusal stands even if it cannot be receipted
            return None

    # -- operations --------------------------------------------------------

    def write(self, *, actor: str, content: str, provenance: Provenance, purpose: str, tenant: str = "default", sensitivity: Optional[str] = None, retention_epoch: int = MAX_EPOCH) -> OperationResult:
        """Receipted WRITE; optional sensitivity label and retention epoch.

        sensitivity: a label of the gateway's lattice (or None = unlabeled).
        An unlabeled source is stored as it was given; the fail-closed
        behavior appears at COMPILE, where the least upper bound over an
        unlabeled source is the lattice TOP (SPEC 6.1.1).
        retention_epoch: exact integer in [1, 2^53 - 1] (SPEC 6.2). Anything
        else — bool, float, negative, non-finite, out of range — is refused
        with a receipted BLOCKED; a clamped or fabricated epoch would be a
        covenant violation.
        """
        policy = self.policy
        if type(retention_epoch) is not int or not (1 <= retention_epoch <= MAX_EPOCH):
            receipt = self._refusal_receipt(
                policy,
                "WRITE",
                actor=actor,
                purpose=purpose,
                tenant=tenant,
                content_digest=sha3_256_hex(content),
                provenance=self._honest_provenance(provenance),
                refusal="retention_epoch violates strict integer bounds [1, 2^53-1]; write refused (fail closed)",
            )
            return OperationResult(False, Lifecycle.BLOCKED, receipt=receipt, reason="retention_epoch violates strict integer bounds; write refused (fail closed)")
        prov = self._honest_provenance(provenance)
        verdict = policy.evaluate(op="WRITE", purpose=purpose, tenant=tenant, content=content)
        content_digest = sha3_256_hex(content)
        if verdict.verdict != HARD_DENY and (tenant, content_digest) in self._tombstones:
            refusal = "content was expired for this tenant; EXPIRED is terminal and a replayed WRITE cannot restore it"
            receipt = self._refusal_receipt(policy, "WRITE", actor=actor, purpose=purpose, tenant=tenant, content_digest=content_digest, provenance=prov, refusal=refusal)
            return OperationResult(False, Lifecycle.BLOCKED, receipt=receipt, reason=refusal)
        common = {
            "actor": actor,
            "purpose": purpose,
            "tenant": tenant,
            "content_digest": content_digest,
            "provenance": prov,
            "sensitivity": sensitivity,
            "retention_epoch": retention_epoch,
            "verdict": verdict.verdict,
            "rule_id": verdict.rule_id,
        }
        if verdict.verdict == HARD_DENY:
            try:
                receipt = self._receipt(policy, "WRITE", result=Lifecycle.BLOCKED, **common)
            except Exception as exc:  # noqa: BLE001 - a denial must still be honest about seal failure
                return OperationResult(False, Lifecycle.BLOCKED, reason="receipt seal failed (%s); denial stands, no receipt sealed" % exc)
            return OperationResult(False, Lifecycle.BLOCKED, receipt=receipt, reason="hard deny; approval cannot lift")
        if verdict.verdict in (ALLOW, REVIEW_REQUIRED):
            state = Lifecycle.ADMITTED if verdict.verdict == ALLOW else Lifecycle.DISCOVERED_REVIEW_REQUIRED
            # Staged commit: (1) pre-flight lake health, (2) plane mutation,
            # (3) receipt seal, (4) bookkeeping. Roll back (2) if (3) fails.
            healthy, health_reason = self._ready()
            if not healthy:
                return OperationResult(
                    False,
                    Lifecycle.BLOCKED,
                    reason="receipt lake unhealthy; refusing to admit memory without a sealable receipt: %s" % health_reason,
                )
            handle = self.memory.put(tenant, content)
            # Planes may be content-addressed: a re-write of content that is
            # already tracked returns the SAME handle. Those bytes back an
            # existing sealed receipt, so a failed seal here must not remove
            # them - only a mutation this write introduced is rolled back.
            # Tracked-ness is per tenant: another tenant writing identical content
            # is a separate admission with its own bytes to roll back.
            already_tracked = (tenant, handle) in self._admitted or (tenant, handle) in self._candidates
            try:
                receipt = self._receipt(policy, "WRITE", result=state, handle=handle, **common)
            except Exception as exc:  # noqa: BLE001 - report seal failure honestly, roll the plane back
                if already_tracked:
                    rollback = "left intact (handle already backs a receipted memory; nothing new to roll back)"
                else:
                    rollback = self._plane_remove(tenant, handle)
                return OperationResult(
                    False,
                    Lifecycle.BLOCKED,
                    reason="receipt seal failed (%s); plane %s; memory not admitted" % (exc, rollback),
                )
            entry: Dict[str, Any] = {"tenant": tenant, "content_digest": content_digest, "sensitivity": sensitivity, "retention_epoch": retention_epoch}
            if verdict.verdict == ALLOW:
                self._admit((tenant, handle), entry)
                return OperationResult(True, Lifecycle.ADMITTED, handle=handle, receipt=receipt)
            self._propose((tenant, handle), {**entry, "provenance": prov, "purpose": purpose, "actor": actor})
            return OperationResult(False, Lifecycle.DISCOVERED_REVIEW_REQUIRED, handle=handle, receipt=receipt, reason=verdict.reason)
        try:
            receipt = self._receipt(policy, "WRITE", result=Lifecycle.BLOCKED, **common)
        except Exception as exc:  # noqa: BLE001
            return OperationResult(False, Lifecycle.BLOCKED, reason="receipt seal failed (%s); denial stands, no receipt sealed" % exc)
        return OperationResult(False, Lifecycle.BLOCKED, receipt=receipt, reason=verdict.reason)

    def recall(self, *, actor: str, query: str, purpose: str, tenant: str = "default") -> OperationResult:
        policy = self.policy
        # T8: recalls are always receipted, including denials. If the lake
        # cannot seal, the recall fails closed - memories are never returned
        # unaudited.
        verdict = policy.evaluate(op="RECALL", purpose=purpose, tenant=tenant, content=query)
        returned: List[Dict[str, Any]] = []
        withheld: List[Dict[str, Any]] = []
        known_live: set = set()
        if verdict.verdict == ALLOW:
            for handle in self.memory.search(tenant, query):
                meta = self._admitted.get((tenant, handle))
                if meta is None:
                    continue  # candidates and foreign-tenant items are never recalled
                content = self.memory.get(tenant, handle)
                if not content or sha3_256_hex(content) != meta["content_digest"]:
                    withheld.append({"handle": handle, "cause": "CONTENT_DIGEST_MISMATCH"})
                elif not self._live(tenant, meta, known_live):
                    withheld.append({"handle": handle, "cause": "SOURCE_EXPIRED"})
                elif policy.evaluate(op="RECALL", purpose=purpose, tenant=tenant, content=content).verdict == HARD_DENY:
                    withheld.append({"handle": handle, "cause": "HARD_DENIED_BY_CURRENT_POLICY"})
                else:
                    returned.append({"handle": handle, "digest": meta["content_digest"]})
        try:
            receipt = self._receipt(
                policy,
                "RECALL",
                actor=actor,
                purpose=purpose,
                tenant=tenant,
                query_digest=sha3_256_hex(query),
                verdict=verdict.verdict,
                rule_id=verdict.rule_id,
                result="RETURNED" if returned else "ABSTAINED",
                returned=returned,
                withheld=withheld,
            )
        except Exception as exc:  # noqa: BLE001 - fail closed: no receipt, no return
            return OperationResult(False, "ABSTAINED", reason="receipt seal failed (%s); recall refused (fail-closed)" % exc)
        ok = bool(returned) and verdict.verdict == ALLOW
        reason = "" if ok else ("denied: " + verdict.reason if verdict.verdict != ALLOW else "no admissible memories matched")
        return OperationResult(ok, "RETURNED" if ok else "ABSTAINED", receipt=receipt, reason=reason)

    def compile(self, *, actor: str, sources: List[str], content: str, purpose: str, tenant: str = "default", source_merkle_root: Optional[str] = None, supersedes: Optional[str] = None) -> OperationResult:
        """Receipted lossy derivation (COMPILE, SPEC 6/6.1).

        Fail-closed contract:
        1. The source set is GATEWAY-OBSERVED: every source must be an
           admitted memory of *tenant* that this gateway receipted. The
           Merkle root commits the gateway's own recorded digests in
           sorted-handle order — the agent asserts handles only.
        2. Recording independence (SPEC 6.1.4): an agent-supplied
           source_merkle_root is never trusted; if present it must equal the
           gateway-computed root or the COMPILE is refused.
        3. Ceiling inheritance (SPEC 6.1.1): the derived artifact inherits
           the least upper bound of its sources' labels over the versioned
           lattice; unknown or unlabeled sources fail closed to TOP.
        4. Retention ceiling binding (SPEC 6.1.2): the derived artifact's
           retention epoch is the minimum among its sources.
        5. Staged commit as WRITE: pre-flight, plane mutation, seal, roll
           back on seal failure. Honest limits (SPEC 6.1.5): the receipt
           commits WHICH sources contributed (membership), never that the
           derivation is faithful to them.
        supersedes: digest of an invalidated COMPILE receipt, recorded in
        the new receipt when a tombstoned set is re-compiled.
        """
        policy = self.policy
        ordered = sorted(set(sources))
        if not ordered:
            receipt = self._refusal_receipt(policy, "COMPILE", actor=actor, purpose=purpose, tenant=tenant, refusal="empty source set")
            return OperationResult(False, Lifecycle.BLOCKED, receipt=receipt, reason="COMPILE over an empty source set refused")
        source_metas: List[Dict[str, Any]] = []
        known_live: set = set()
        for handle in ordered:
            meta = self._admitted.get((tenant, handle))
            if meta is None or not self._live(tenant, meta, known_live):
                receipt = self._refusal_receipt(policy, "COMPILE", actor=actor, purpose=purpose, tenant=tenant, refused_source=handle, refusal="source not admitted for tenant; source sets are gateway-observed")
                return OperationResult(False, Lifecycle.BLOCKED, receipt=receipt, reason="source %s is not an admitted memory for tenant %s; COMPILE refused" % (handle, tenant))
            source_metas.append(meta)
        root = merkle_root([meta["content_digest"] for meta in source_metas])
        if source_merkle_root is not None and source_merkle_root != root:
            receipt = self._refusal_receipt(
                policy,
                "COMPILE",
                actor=actor,
                purpose=purpose,
                tenant=tenant,
                source_count=len(ordered),
                refusal="agent-supplied source_merkle_root does not match gateway-observed digests; recording independence refuses it",
            )
            return OperationResult(False, Lifecycle.BLOCKED, receipt=receipt, reason="agent-supplied source_merkle_root does not match the gateway-observed source set; COMPILE refused (recording independence, SPEC 6.1.4)")
        ceiling = self.lattice.lub([meta.get("sensitivity") for meta in source_metas])
        retention_epoch = min(meta.get("retention_epoch", MAX_EPOCH) for meta in source_metas)
        # Tombstone filter contents stay receipt-private (SPEC 6.1.5): only
        # the digest is committed. In this reference no tombstones exist
        # inside a live source set (expired sources leave bookkeeping), so
        # the committed filter is the empty set.
        tombstone_filter_digest = sha3_256_hex(canonical({"tombstoned": []}))
        verdict = policy.evaluate(op="COMPILE", purpose=purpose, tenant=tenant, content=content)
        content_digest = sha3_256_hex(content)
        refusal = ""
        if self._tombstones.get((tenant, content_digest)) == "EXPIRED":
            refusal = "output is content that was expired for this tenant; COMPILE cannot restore it"
        elif content_digest in self._ancestor_digests(tenant, ordered):
            refusal = "output equals one of its own sources; that is not a derivation"
        if refusal and verdict.verdict != HARD_DENY:
            receipt = self._refusal_receipt(policy, "COMPILE", actor=actor, purpose=purpose, tenant=tenant, content_digest=content_digest, refusal=refusal)
            return OperationResult(False, Lifecycle.BLOCKED, receipt=receipt, reason=refusal)
        common: Dict[str, Any] = {
            "actor": actor,
            "purpose": purpose,
            "tenant": tenant,
            "sources": ordered,
            "source_count": len(ordered),
            "source_merkle_root": root,
            "content_digest": content_digest,
            "sensitivity_ceiling": ceiling,
            "retention_epoch": retention_epoch,
            "lattice_version": self.lattice.version,
            "lattice_digest": self.lattice.digest,
            "tombstone_filter_digest": tombstone_filter_digest,
            "verdict": verdict.verdict,
            "rule_id": verdict.rule_id,
        }
        if supersedes is not None:
            common["supersedes"] = supersedes
        if verdict.verdict == HARD_DENY:
            try:
                receipt = self._receipt(policy, "COMPILE", result=Lifecycle.BLOCKED, **common)
            except Exception as exc:  # noqa: BLE001
                return OperationResult(False, Lifecycle.BLOCKED, reason="receipt seal failed (%s); denial stands, no receipt sealed" % exc)
            return OperationResult(False, Lifecycle.BLOCKED, receipt=receipt, reason="hard deny; approval cannot lift")
        if verdict.verdict in (ALLOW, REVIEW_REQUIRED):
            state = Lifecycle.ADMITTED if verdict.verdict == ALLOW else Lifecycle.DISCOVERED_REVIEW_REQUIRED
            healthy, health_reason = self._ready()
            if not healthy:
                return OperationResult(
                    False,
                    Lifecycle.BLOCKED,
                    reason="receipt lake unhealthy; refusing to admit compiled artifact without a sealable receipt: %s" % health_reason,
                )
            handle = self.memory.put(tenant, content)
            already_tracked = (tenant, handle) in self._admitted or (tenant, handle) in self._candidates
            try:
                receipt = self._receipt(policy, "COMPILE", result=state, handle=handle, **common)
            except Exception as exc:  # noqa: BLE001
                if already_tracked:
                    rollback = "left intact (handle already backs a receipted memory; nothing new to roll back)"
                else:
                    rollback = self._plane_remove(tenant, handle)
                return OperationResult(
                    False,
                    Lifecycle.BLOCKED,
                    reason="receipt seal failed (%s); plane %s; compiled artifact not admitted" % (exc, rollback),
                )
            entry: Dict[str, Any] = {
                "tenant": tenant,
                "content_digest": content_digest,
                "sensitivity": ceiling,
                "retention_epoch": retention_epoch,
                "compiled_from": tuple(ordered),
                "compile_receipt_digest": receipt["digest"],
            }
            if verdict.verdict == ALLOW:
                self._admit((tenant, handle), entry)
                return OperationResult(True, Lifecycle.ADMITTED, handle=handle, receipt=receipt)
            self._propose((tenant, handle), {**entry, "purpose": purpose, "actor": actor})
            return OperationResult(False, Lifecycle.DISCOVERED_REVIEW_REQUIRED, handle=handle, receipt=receipt, reason=verdict.reason)
        try:
            receipt = self._receipt(policy, "COMPILE", result=Lifecycle.BLOCKED, **common)
        except Exception as exc:  # noqa: BLE001
            return OperationResult(False, Lifecycle.BLOCKED, reason="receipt seal failed (%s); denial stands, no receipt sealed" % exc)
        return OperationResult(False, Lifecycle.BLOCKED, receipt=receipt, reason=verdict.reason)

    def _demote(self, policy: Policy, handle: str, tenant: str, reviewer: str, why: str, **fields: Any) -> OperationResult:
        """Refuse an acceptance and drop the candidate once that is on record.

        Without a sealed receipt a restart would bring the candidate back, so it
        is kept and the reason says so. Every later acceptance rechecks it.
        """
        body: Dict[str, Any] = {"verdict": DENY, "rule_id": None, **fields}
        try:
            receipt = self._receipt(policy, "LEARNING", handle=handle, tenant=tenant, reviewer=reviewer, result=Lifecycle.BLOCKED, **body)
        except Exception as exc:  # noqa: BLE001 - the refusal stands even if it cannot be receipted
            return OperationResult(False, Lifecycle.BLOCKED, reason="%s; acceptance refused, demotion not recorded (%s) so the candidate stays under review" % (why, exc))
        self._drop(self._candidates, (tenant, handle))
        return OperationResult(False, Lifecycle.BLOCKED, receipt=receipt, reason="%s; acceptance refused and candidate demoted" % why)

    def accept(self, *, handle: str, reviewer: str, evidence: str, actor: str = "review-gate", tenant: str = "default") -> OperationResult:
        """Human-governed acceptance: DISCOVERED_REVIEW_REQUIRED -> ADMITTED.

        Fail-closed acceptance contract (v0.4-draft):
        1. The handle must reference an existing review-required candidate
           scoped to *tenant*; content-addressed planes can hand the same
           handle to different tenants, so acceptance is per-tenant.
        2. The backing content must still exist in the plane and match the
           digest recorded at write time; altered or missing content refuses
           the acceptance and demotes the candidate to BLOCKED.
        3. The policy captured at operation entry is evaluated against the content
           at acceptance time. A hard deny refuses the acceptance and
           demotes the candidate to BLOCKED; a plain deny refuses while the
           candidate stays review-required. A stale verdict from write
           time is never trusted.
        4. The Learning Receipt is sealed BEFORE the candidate moves into
           the admitted set; if sealing fails the candidate remains
           DISCOVERED_REVIEW_REQUIRED. No admission without a receipt.
        """
        policy = self.policy
        entry = self._candidates.get((tenant, handle))
        if entry is None:
            try:
                receipt = self._receipt(policy, "LEARNING", handle=handle, tenant=tenant, reviewer=reviewer, result=Lifecycle.BLOCKED, verdict=DENY, rule_id=None)
            except Exception as exc:  # noqa: BLE001
                return OperationResult(False, Lifecycle.BLOCKED, reason="receipt seal failed (%s); acceptance refused" % exc)
            return OperationResult(False, Lifecycle.BLOCKED, receipt=receipt, reason="no review-required candidate under this handle for tenant %s" % tenant)

        tenant = entry["tenant"]

        # (2) backing content must exist and match the write-time digest.
        content = self.memory.get(tenant, handle)
        if not content:
            return self._demote(policy, handle, tenant, reviewer, "backing content missing from plane", refusal="backing content missing from plane")
        if sha3_256_hex(content) != entry["content_digest"]:
            return self._demote(policy, handle, tenant, reviewer, "backing content altered since write", refusal="backing content altered since write; digest mismatch")

        if not self._live(tenant, entry):
            return self._demote(policy, handle, tenant, reviewer, "this content or one of its sources has expired", refusal="content or source expired")

        # (3) Evaluate this operation's captured policy against current content.
        verdict = policy.evaluate(op="WRITE", purpose=entry.get("purpose", ""), tenant=tenant, content=content)
        if verdict.verdict == HARD_DENY:
            return self._demote(policy, handle, tenant, reviewer, "current policy hard-denies this content", verdict=HARD_DENY, rule_id=verdict.rule_id, policy_recheck=True)
        if verdict.verdict == DENY:
            # The candidate stays DISCOVERED_REVIEW_REQUIRED. Reporting BLOCKED here
            # would record a BLOCKED->ADMITTED transition in the lake if a later
            # acceptance succeeds, which the lifecycle forbids.
            try:
                receipt = self._receipt(policy, "LEARNING", handle=handle, tenant=tenant, reviewer=reviewer, result=Lifecycle.DISCOVERED_REVIEW_REQUIRED, verdict=DENY, rule_id=None, policy_recheck=True)
            except Exception:  # noqa: BLE001
                receipt = None
            return OperationResult(False, Lifecycle.DISCOVERED_REVIEW_REQUIRED, handle=handle, receipt=receipt, reason="current policy no longer admits this content; acceptance refused, candidate kept for review")

        # (4) seal the Learning Receipt first; move bookkeeping only after.
        try:
            receipt = self._receipt(
                policy,
                "LEARNING",
                handle=handle,
                tenant=tenant,
                reviewer=reviewer,
                evidence_digest=sha3_256_hex(evidence),
                result=Lifecycle.ADMITTED,
                verdict=verdict.verdict,
                rule_id=verdict.rule_id,
                policy_recheck=True,
            )
        except Exception as exc:  # noqa: BLE001
            # The candidate remains review-required; reporting BLOCKED would make a
            # later successful acceptance read as a BLOCKED->ADMITTED transition.
            return OperationResult(
                False,
                Lifecycle.DISCOVERED_REVIEW_REQUIRED,
                reason="receipt seal failed (%s); candidate remains DISCOVERED_REVIEW_REQUIRED" % exc,
            )
        self._admit((tenant, handle), entry)
        self._drop(self._candidates, (tenant, handle))
        return OperationResult(True, Lifecycle.ADMITTED, handle=handle, receipt=receipt, reason="learning receipt sealed")

    def _erase(self, tenant: str, handle: str) -> str:
        """Remove expired bytes from the plane; returns a problem or ""."""
        remover = getattr(self.memory, "remove", None)
        if remover is None:
            return "%s: plane exposes no remove()" % handle
        try:
            remover(tenant, handle)
        except Exception as exc:  # noqa: BLE001 - the expiry stands; report the bytes honestly
            return "%s: %s" % (handle, exc)
        return ""

    def _descendants(self, tenant: str, roots: set) -> List[Tuple[str, bool, Dict[str, Any]]]:
        """Everything compiled, at any depth, from *roots*.

        Yields (handle, candidate_only, entry). candidate_only means the pending
        candidate depends on a root but the admitted memory of the same text
        does not, so only the candidate goes.
        """
        found: Dict[str, Dict[str, Any]] = {}
        frontier = set(roots)
        while frontier:
            reached = {
                handle: entry
                for (owner, handle), entry in self._admitted.items()
                if owner == tenant and handle not in found and handle not in roots and frontier & set(entry.get("compiled_from") or ())
            }
            found.update(reached)
            frontier = set(reached)
        gone = set(roots) | set(found)
        out = [(handle, False, entry) for handle, entry in found.items()]
        for (owner, handle), entry in self._candidates.items():
            if owner == tenant and handle not in gone and gone & set(entry.get("compiled_from") or ()):
                out.append((handle, (tenant, handle) in self._admitted, entry))
        return out

    def expire(self, *, handle: str, cause: str, actor: str = "lifecycle", tenant: str = "default") -> OperationResult:
        """Expire a memory for good: seal, tombstone, propagate, erase bytes.

        EXPIRED is terminal: the content digest is tombstoned for the tenant, so
        a replayed WRITE is refused, also after a restart, and copies of the
        same text under other handles expire with it. Every artifact compiled
        from it, at any depth and including unreviewed candidates, is EXPIRED
        with its own receipt naming the invalidated COMPILE receipt. If such a
        receipt cannot be sealed the artifact is reported and is no longer
        served, because its source is gone. Bytes the plane cannot delete are
        reported, never assumed erased.
        """
        policy = self.policy
        key = (tenant, handle)
        meta = self._admitted.get(key) or self._candidates.get(key)
        if meta is None:
            return OperationResult(False, Lifecycle.BLOCKED, reason="no such handle for tenant %s" % tenant)
        digest = meta["content_digest"]
        # Receipt-first: seal the EXPIRE receipt before mutating bookkeeping.
        try:
            receipt = self._receipt(policy, "EXPIRE", handle=handle, tenant=tenant, cause=cause, actor=actor, content_digest=digest, result=Lifecycle.EXPIRED)
        except Exception as exc:  # noqa: BLE001
            return OperationResult(False, Lifecycle.BLOCKED, reason="receipt seal failed (%s); memory not expired" % exc)
        copies = set(self._handles.get((tenant, digest), ())) - {handle}
        descendants = self._descendants(tenant, copies | {handle})
        self._tombstone(key, digest, propagated=False)
        problems = [self._erase(tenant, handle)]
        propagated: List[str] = []
        failures: List[str] = []

        def follow(dep_handle: str, dep_digest: str, **fields: Any) -> bool:
            try:
                self._receipt(policy, "EXPIRE", handle=dep_handle, tenant=tenant, actor=actor, content_digest=dep_digest, result=Lifecycle.EXPIRED, **fields)
            except Exception as exc:  # noqa: BLE001 - honest failure, never a silent deletion
                failures.append("%s (%s)" % (dep_handle, exc))
                return False
            return True

        for copy in sorted(copies):
            if follow(copy, digest, cause="same content as %s (%s)" % (handle, cause), duplicate_of=handle):
                self._tombstone((tenant, copy), digest, propagated=False)
                problems.append(self._erase(tenant, copy))
        for dep_handle, candidate_only, dep in descendants:
            fields: Dict[str, Any] = {
                "cause": "tombstone propagation from source %s (%s)" % (handle, cause),
                "propagated_from": handle,
                "invalidated_compile_receipt": dep.get("compile_receipt_digest"),
            }
            if candidate_only:
                fields["scope"] = "CANDIDATE"
            if not follow(dep_handle, dep["content_digest"], **fields):
                continue
            propagated.append(dep_handle)
            if candidate_only:
                self._drop(self._candidates, (tenant, dep_handle))
                continue
            self._tombstone((tenant, dep_handle), dep["content_digest"], propagated=True)
            problems.append(self._erase(tenant, dep_handle))
        reason = cause
        if propagated:
            reason += "; tombstone propagated to %d compiled artifact(s): %s" % (len(propagated), ", ".join(propagated))
        if failures:
            reason += "; PROPAGATION_RECEIPT_FAILED (not expired on record, no longer served): %s" % "; ".join(failures)
        problems = [problem for problem in problems if problem]
        if problems:
            reason += "; ERASURE_UNAVAILABLE (bytes may remain in the plane): %s" % "; ".join(problems)
        return OperationResult(True, Lifecycle.EXPIRED, handle=handle, receipt=receipt, reason=reason)
