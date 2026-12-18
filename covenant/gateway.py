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
epoch. Expiring a source propagates: derived artifacts are EXPIRED with
receipts naming the invalidated COMPILE receipt, never silently deleted.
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

    # -- internals ---------------------------------------------------------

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
            healthy, health_reason = self.lake.healthcheck()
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
                self._admitted[(tenant, handle)] = entry
                return OperationResult(True, Lifecycle.ADMITTED, handle=handle, receipt=receipt)
            self._candidates[(tenant, handle)] = {**entry, "provenance": prov, "purpose": purpose, "actor": actor}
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
        if verdict.verdict == ALLOW:
            for handle in self.memory.search(tenant, query):
                meta = self._admitted.get((tenant, handle))
                if meta is None:
                    continue  # candidates and foreign-tenant items are never recalled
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
        for handle in ordered:
            meta = self._admitted.get((tenant, handle))
            if meta is None:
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
            healthy, health_reason = self.lake.healthcheck()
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
                self._admitted[(tenant, handle)] = entry
                return OperationResult(True, Lifecycle.ADMITTED, handle=handle, receipt=receipt)
            self._candidates[(tenant, handle)] = {**entry, "purpose": purpose, "actor": actor}
            return OperationResult(False, Lifecycle.DISCOVERED_REVIEW_REQUIRED, handle=handle, receipt=receipt, reason=verdict.reason)
        try:
            receipt = self._receipt(policy, "COMPILE", result=Lifecycle.BLOCKED, **common)
        except Exception as exc:  # noqa: BLE001
            return OperationResult(False, Lifecycle.BLOCKED, reason="receipt seal failed (%s); denial stands, no receipt sealed" % exc)
        return OperationResult(False, Lifecycle.BLOCKED, receipt=receipt, reason=verdict.reason)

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
                receipt = self._receipt(policy, "LEARNING", handle=handle, reviewer=reviewer, result=Lifecycle.BLOCKED, verdict=DENY, rule_id=None)
            except Exception as exc:  # noqa: BLE001
                return OperationResult(False, Lifecycle.BLOCKED, reason="receipt seal failed (%s); acceptance refused" % exc)
            return OperationResult(False, Lifecycle.BLOCKED, receipt=receipt, reason="no review-required candidate under this handle for tenant %s" % tenant)

        tenant = entry["tenant"]

        # (2) backing content must exist and match the write-time digest.
        content = self.memory.get(tenant, handle)
        if not content:
            del self._candidates[(tenant, handle)]  # integrity broken: demote, never admit
            try:
                receipt = self._receipt(policy, "LEARNING", handle=handle, reviewer=reviewer, result=Lifecycle.BLOCKED, verdict=DENY, rule_id=None, refusal="backing content missing from plane")
            except Exception:  # noqa: BLE001 - the refusal stands even if it cannot be receipted
                receipt = None
            return OperationResult(False, Lifecycle.BLOCKED, receipt=receipt, reason="backing content missing from plane; acceptance refused and candidate demoted")
        if sha3_256_hex(content) != entry["content_digest"]:
            del self._candidates[(tenant, handle)]  # integrity broken: demote, never admit
            try:
                receipt = self._receipt(policy, "LEARNING", handle=handle, reviewer=reviewer, result=Lifecycle.BLOCKED, verdict=DENY, rule_id=None, refusal="backing content altered since write; digest mismatch")
            except Exception:  # noqa: BLE001
                receipt = None
            return OperationResult(False, Lifecycle.BLOCKED, receipt=receipt, reason="backing content altered since write; acceptance refused and candidate demoted")

        # (3) Evaluate this operation's captured policy against current content.
        verdict = policy.evaluate(op="WRITE", purpose=entry.get("purpose", ""), tenant=tenant, content=content)
        if verdict.verdict == HARD_DENY:
            del self._candidates[(tenant, handle)]  # demoted: a hard deny is absolute
            try:
                receipt = self._receipt(policy, "LEARNING", handle=handle, reviewer=reviewer, result=Lifecycle.BLOCKED, verdict=HARD_DENY, rule_id=verdict.rule_id, policy_recheck=True)
            except Exception:  # noqa: BLE001
                receipt = None
            return OperationResult(False, Lifecycle.BLOCKED, receipt=receipt, reason="current policy hard-denies this content; acceptance refused and candidate demoted")
        if verdict.verdict == DENY:
            # The candidate stays DISCOVERED_REVIEW_REQUIRED. Reporting BLOCKED here
            # would record a BLOCKED->ADMITTED transition in the lake if a later
            # acceptance succeeds, which the lifecycle forbids.
            try:
                receipt = self._receipt(policy, "LEARNING", handle=handle, reviewer=reviewer, result=Lifecycle.DISCOVERED_REVIEW_REQUIRED, verdict=DENY, rule_id=None, policy_recheck=True)
            except Exception:  # noqa: BLE001
                receipt = None
            return OperationResult(False, Lifecycle.DISCOVERED_REVIEW_REQUIRED, handle=handle, receipt=receipt, reason="current policy no longer admits this content; acceptance refused, candidate kept for review")

        # (4) seal the Learning Receipt first; move bookkeeping only after.
        try:
            receipt = self._receipt(
                policy,
                "LEARNING",
                handle=handle,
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
        self._admitted[(tenant, handle)] = {"tenant": tenant, "content_digest": entry["content_digest"]}
        del self._candidates[(tenant, handle)]
        return OperationResult(True, Lifecycle.ADMITTED, handle=handle, receipt=receipt, reason="learning receipt sealed")

    def expire(self, *, handle: str, cause: str, actor: str = "lifecycle", tenant: str = "default") -> OperationResult:
        policy = self.policy
        meta = self._admitted.get((tenant, handle)) or self._candidates.get((tenant, handle))
        if meta is None:
            return OperationResult(False, Lifecycle.BLOCKED, reason="no such handle for tenant %s" % tenant)
        # Receipt-first: seal the EXPIRE receipt before mutating bookkeeping.
        try:
            receipt = self._receipt(policy, "EXPIRE", handle=handle, cause=cause, actor=actor, content_digest=meta["content_digest"], result=Lifecycle.EXPIRED)
        except Exception as exc:  # noqa: BLE001
            return OperationResult(False, Lifecycle.BLOCKED, reason="receipt seal failed (%s); memory not expired" % exc)
        self._admitted.pop((tenant, handle), None)
        self._candidates.pop((tenant, handle), None)
        # Tombstone propagation (SPEC 6.1.3): expiring a source invalidates
        # every COMPILE artifact derived from it. Each derived artifact is
        # EXPIRED with its own receipt naming the invalidated COMPILE
        # receipt - nothing is deleted without a trace. A propagation
        # receipt that cannot be sealed is reported honestly and the
        # artifact stays admitted (no silent deletion, no fake expiry).
        propagated: List[str] = []
        propagation_failures: List[str] = []
        for key, dep in list(self._admitted.items()):
            dep_tenant, dep_handle = key
            if dep_tenant != tenant or handle not in (dep.get("compiled_from") or ()):
                continue
            try:
                self._receipt(
                    policy,
                    "EXPIRE",
                    handle=dep_handle,
                    cause="tombstone propagation from source %s (%s)" % (handle, cause),
                    actor=actor,
                    content_digest=dep["content_digest"],
                    propagated_from=handle,
                    invalidated_compile_receipt=dep.get("compile_receipt_digest"),
                    result=Lifecycle.EXPIRED,
                )
            except Exception as exc:  # noqa: BLE001 - honest failure, never a silent deletion
                propagation_failures.append("%s (%s)" % (dep_handle, exc))
                continue
            self._admitted.pop(key, None)
            propagated.append(dep_handle)
        reason = cause
        if propagated:
            reason += "; tombstone propagated to %d compiled artifact(s): %s" % (len(propagated), ", ".join(propagated))
        if propagation_failures:
            reason += "; PROPAGATION_RECEIPT_FAILED (artifacts left admitted, no silent deletion): %s" % "; ".join(propagation_failures)
        return OperationResult(True, Lifecycle.EXPIRED, handle=handle, receipt=receipt, reason=reason)
