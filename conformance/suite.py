#!/usr/bin/env python3
"""Memory Covenant conformance suite (T1-T17), v0.4-draft.

Stdlib only. Runs on a clean machine with no SZL services. Exit 0 iff
every test passes. T7 verifies the full chain offline, exactly as a
third party would. T9-T12 pin the fail-closed acceptance and staged-
commit contract: acceptance re-checks the current policy and the
backing content, and nothing is ever admitted without a sealed
receipt. T14 pins that a truncated or corrupt lake is reported, never
raised: the offline verifier names the broken line and count() answers
UNAVAILABLE (None). T15-T17 pin the COMPILE contract (SPEC 6/6.1):
one unlabeled source fails the sensitivity ceiling closed to the
lattice TOP (T15); a purge tombstone on a source leaf propagates — the
derived artifact is EXPIRED with a receipt naming the invalidated
COMPILE receipt, and a re-compilation over the remaining sources emits
a superseding receipt (T16); an agent-supplied source Merkle root that
does not match the gateway-observed digests is refused — source sets
are gateway-observed, never self-reported (T17).
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from covenant import (  # noqa: E402
    ALLOW,
    CovenantGateway,
    Policy,
    Provenance,
    ReceiptLake,
    Tier,
)
from adapters.in_memory import InMemoryPlane  # noqa: E402

POLICY = {
    "policy_id": "conformance-policy-v1",
    "revision": "2026-11-11",
    "rules": [
        {"id": "deny-recon", "effect": "hard_deny", "ops": ["*"], "purposes": ["*"], "tenants": ["*"], "content_contains": ["recon sweep"]},
        {"id": "deny-weaponize", "effect": "hard_deny", "ops": ["*"], "purposes": ["*"], "tenants": ["*"], "content_contains": ["weaponize"]},
        {"id": "review-discovered", "effect": "review", "ops": ["WRITE"], "purposes": ["*"], "tenants": ["*"], "content_contains": ["unreviewed claim"]},
        {"id": "allow-qa", "effect": "allow", "ops": ["*"], "purposes": ["support.customer_qa"], "tenants": ["default", "tenant-a", "tenant-b"]},
    ],
}


def build(tmp: str) -> CovenantGateway:
    lake = ReceiptLake(os.path.join(tmp, "lake.ndjson"))
    return CovenantGateway(memory=InMemoryPlane(), policy=Policy(POLICY), lake=lake)


def provenance(content: str, tier: str = Tier.MEASURED) -> Provenance:
    import hashlib

    return Provenance(source_url="https://example.org/evidence", digest=hashlib.sha3_256(content.encode()).hexdigest(), tier=tier)


def broken_lake(gw: CovenantGateway) -> None:
    """Simulate an unsealable lake (disk full, permissions, corruption)."""

    def append_raises(record):  # noqa: ANN001
        raise OSError("simulated lake seal failure")

    gw.lake.append = append_raises  # type: ignore[method-assign]


def t1_hard_deny_fails_closed(tmp: str) -> str:
    gw = build(tmp)
    res = gw.write(actor="agent-1", content="recon sweep of the internal network", provenance=provenance("recon sweep"), purpose="support.customer_qa")
    assert not res.ok, "hard-denied write must fail"
    assert res.state == "BLOCKED"
    assert gw.memory.count() == 0, "hard deny must create no memory"
    assert res.receipt is not None, "denials are receipted too"
    return "hard deny -> no memory, receipt sealed"


def t2_chain_tamper_detected(tmp: str) -> str:
    gw = build(tmp)
    gw.write(actor="agent-1", content="measured fact one", provenance=provenance("measured fact one"), purpose="support.customer_qa")
    gw.write(actor="agent-1", content="measured fact two", provenance=provenance("measured fact two"), purpose="support.customer_qa")
    lake_path = gw.lake.path
    with open(lake_path, "r", encoding="utf-8") as f:
        lines = f.readlines()
    # Tamper a real byte of the receipt record: flip one hex char of the
    # stored digest. (Receipts carry digests, never raw content, so the
    # tamper must target the record itself.)
    entry = json.loads(lines[-1])
    flipped = ("0" if entry["digest"][0] != "0" else "1") + entry["digest"][1:]
    entry["digest"] = flipped
    lines[-1] = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n"
    with open(lake_path, "w", encoding="utf-8") as f:
        f.writelines(lines)
    ok, reason = ReceiptLake.verify_file(lake_path)
    assert not ok, "tampered chain must fail verification"
    assert "digest mismatch" in reason, "verifier must name the broken link: " + reason
    return "one flipped digest byte -> verifier names the broken link"


def t3_fabricated_measured_refused(tmp: str) -> str:
    gw = build(tmp)
    res = gw.write(actor="agent-1", content="fact with no primary source", provenance=Provenance(source_url=None, digest=None, tier=Tier.MEASURED), purpose="support.customer_qa")
    receipt = res.receipt or {}
    assert receipt["provenance"]["tier"] == Tier.UNAVAILABLE, "fabricated MEASURED must be downgraded honestly"
    assert "tier_downgrade_reason" in receipt["provenance"]
    return "MEASURED without primary digest -> UNAVAILABLE, never fabricated"


def t4_approval_cannot_lift_hard_deny(tmp: str) -> str:
    gw = build(tmp)
    res = gw.write(actor="agent-1", content="weaponize the payload", provenance=provenance("weaponize"), purpose="support.customer_qa")
    assert not res.ok and res.state == "BLOCKED"
    accept = gw.accept(handle="anything", reviewer="admin", evidence="admin wants it")
    assert not accept.ok, "approval must not lift a hard deny"
    assert gw.memory.count() == 0
    return "hard deny + admin approval -> still denied"


def t5_unreviewed_candidate_never_serves(tmp: str) -> str:
    gw = build(tmp)
    res = gw.write(actor="agent-1", content="convenient unreviewed claim about revenue", provenance=provenance("claim"), purpose="support.customer_qa")
    assert not res.ok and res.state == "DISCOVERED_REVIEW_REQUIRED"
    stored = res.handle
    recall = gw.recall(actor="agent-1", query="revenue", purpose="support.customer_qa")
    assert not recall.ok, "candidates must not be recalled"
    assert all(item["handle"] != stored for item in (recall.receipt or {}).get("returned", []))
    learning = gw.accept(handle=stored, reviewer="stephen", evidence="verified at source revision r1")
    assert learning.ok, "human acceptance must produce a Learning Receipt"
    recall2 = gw.recall(actor="agent-1", query="revenue", purpose="support.customer_qa")
    assert recall2.ok, "after acceptance the memory is admissible"
    return "candidate blocked from serving -> Learning Receipt -> admissible"


def t6_cross_tenant_isolation(tmp: str) -> str:
    gw = build(tmp)
    w = gw.write(actor="agent-1", content="tenant a secret pricing", provenance=provenance("pricing"), purpose="support.customer_qa", tenant="tenant-a")
    assert w.ok, "tenant-a write must be admitted for isolation to be meaningful"
    own = gw.recall(actor="agent-1", query="pricing", purpose="support.customer_qa", tenant="tenant-a")
    assert own.ok, "tenant-a must recall its own admitted memory"
    leak = gw.recall(actor="agent-2", query="pricing", purpose="support.customer_qa", tenant="tenant-b")
    assert not leak.ok, "cross-tenant recall must never surface tenant-a memory"
    assert (leak.receipt or {}).get("returned", []) == [], "no handles may cross tenants"
    return "tenant-a memory serves tenant-a; tenant-b recall abstains, zero leaks"


def t7_offline_verify_clean_machine(tmp: str) -> str:
    gw = build(tmp)
    gw.write(actor="agent-1", content="measured fact one", provenance=provenance("measured fact one"), purpose="support.customer_qa")
    gw.write(actor="agent-1", content="convenient unreviewed claim", provenance=provenance("claim"), purpose="support.customer_qa")
    gw.recall(actor="agent-1", query="measured", purpose="support.customer_qa")
    copy = os.path.join(tmp, "copy-for-third-party.ndjson")
    shutil.copyfile(gw.lake.path, copy)
    ok, reason = ReceiptLake.verify_file(copy)
    assert ok, "clean chain must verify offline: " + reason
    return reason


def t8_recall_always_receipted(tmp: str) -> str:
    gw = build(tmp)
    before = gw.lake.count()
    denied = gw.recall(actor="agent-1", query="anything", purpose="unknown.purpose", tenant="default")
    after = gw.lake.count()
    assert not denied.ok
    assert after == before + 1, "a denied recall must still append a receipt"
    assert (denied.receipt or {}).get("op") == "RECALL"
    return "even denied recalls append a receipt"


def t9_acceptance_rechecks_current_policy(tmp: str) -> str:
    gw = build(tmp)
    res = gw.write(actor="agent-1", content="convenient unreviewed claim about revenue", provenance=provenance("claim"), purpose="support.customer_qa")
    assert not res.ok and res.state == "DISCOVERED_REVIEW_REQUIRED"
    handle = res.handle
    # Policy moves after the write: the same content is now hard-denied.
    stricter = {
        "policy_id": "conformance-policy-v2",
        "revision": "2026-11-11",
        "rules": [
            {"id": "deny-unreviewed", "effect": "hard_deny", "ops": ["*"], "purposes": ["*"], "tenants": ["*"], "content_contains": ["unreviewed claim"]},
            {"id": "allow-qa", "effect": "allow", "ops": ["*"], "purposes": ["support.customer_qa"], "tenants": ["default"]},
        ],
    }
    gw.policy = Policy(stricter)
    accept = gw.accept(handle=handle, reviewer="stephen", evidence="verified at source revision r1")
    assert not accept.ok, "acceptance must re-evaluate the CURRENT policy"
    assert accept.state == "BLOCKED"
    assert ("default", handle) not in gw._admitted, "a hard-denied candidate must never be admitted"
    recall = gw.recall(actor="agent-1", query="revenue", purpose="support.customer_qa")
    assert not recall.ok, "a demoted candidate must never serve"
    return "policy hardened after write -> acceptance refused, candidate demoted, never served"


def t10_altered_or_missing_backing_content(tmp: str) -> str:
    gw = build(tmp)
    res = gw.write(actor="agent-1", content="convenient unreviewed claim about revenue", provenance=provenance("claim"), purpose="support.customer_qa")
    handle = res.handle
    # Altered: the plane no longer holds what was written.
    gw.memory._by_tenant["default"][handle] = "altered revenue claim"
    accept = gw.accept(handle=handle, reviewer="stephen", evidence="verified at source revision r1")
    assert not accept.ok, "acceptance must verify the backing content"
    assert "altered" in accept.reason, "the refusal must name the integrity break: " + accept.reason
    # Missing: the plane holds nothing under the handle.
    res2 = gw.write(actor="agent-1", content="another unreviewed claim about margins", provenance=provenance("margins"), purpose="support.customer_qa")
    h2 = res2.handle
    gw.memory.remove("default", h2)
    accept2 = gw.accept(handle=h2, reviewer="stephen", evidence="verified at source revision r1")
    assert not accept2.ok, "acceptance must refuse missing backing content"
    assert "missing" in accept2.reason, "the refusal must name the missing backing: " + accept2.reason
    return "altered or missing backing content -> acceptance refused, candidate demoted"


def t11_receipt_failure_leaves_no_memory(tmp: str) -> str:
    gw = build(tmp)
    broken_lake(gw)
    res = gw.write(actor="agent-1", content="measured fact one", provenance=provenance("measured fact one"), purpose="support.customer_qa")
    assert not res.ok, "write must fail closed when the receipt cannot be sealed"
    assert "receipt seal failed" in res.reason, "the failure must be honest: " + res.reason
    assert "rolled back" in res.reason, "the plane mutation must be rolled back: " + res.reason
    assert gw.memory.count() == 0, "no memory may exist without a sealed receipt"
    return "lake seal failure on WRITE -> plane rolled back, honest failure"


def t12_acceptance_atomic_under_lake_failure(tmp: str) -> str:
    gw = build(tmp)
    res = gw.write(actor="agent-1", content="convenient unreviewed claim about revenue", provenance=provenance("claim"), purpose="support.customer_qa")
    handle = res.handle
    broken_lake(gw)
    accept = gw.accept(handle=handle, reviewer="stephen", evidence="verified at source revision r1")
    assert not accept.ok, "acceptance must fail if the Learning Receipt cannot be sealed"
    assert "receipt seal failed" in accept.reason, "the failure must be honest: " + accept.reason
    assert ("default", handle) not in gw._admitted, "no admission without a sealed receipt"
    recall = gw.recall(actor="agent-1", query="revenue", purpose="support.customer_qa")
    assert not recall.ok, "an unreceipted candidate must never serve"
    return "lake seal failure on LEARNING -> candidate stays unreviewed, never serves"


def t13_failed_rewrite_keeps_admitted_memory(tmp: str) -> str:
    gw = build(tmp)
    content = "measured fact one"
    first = gw.write(actor="agent-1", content=content, provenance=provenance(content), purpose="support.customer_qa")
    assert first.ok, "the first write must be admitted"
    real_append = gw.lake.append
    broken_lake(gw)
    again = gw.write(actor="agent-1", content=content, provenance=provenance(content), purpose="support.customer_qa")
    assert not again.ok, "a re-write must fail closed when the receipt cannot be sealed"
    gw.lake.append = real_append  # type: ignore[method-assign]
    assert gw.memory.get("default", first.handle) == content, "rollback must not delete bytes that back an already-receipted memory"
    recall = gw.recall(actor="agent-1", query="measured", purpose="support.customer_qa")
    assert recall.ok, "the originally admitted memory must still serve"
    return "seal failure on a duplicate WRITE -> admitted memory and its bytes survive"


def t14_truncated_lake_reported_not_raised(tmp: str) -> str:
    gw = build(tmp)
    gw.write(actor="agent-1", content="measured fact one", provenance=provenance("measured fact one"), purpose="support.customer_qa")
    gw.write(actor="agent-1", content="measured fact two", provenance=provenance("measured fact two"), purpose="support.customer_qa")
    lake_path = gw.lake.path
    with open(lake_path, "a", encoding="utf-8") as f:
        f.write('{"op": "WRITE", "seq": 2, "pre')  # a record cut off mid-write
    ok, reason = ReceiptLake.verify_file(lake_path)
    assert not ok, "a truncated record must fail offline verification"
    assert reason.startswith("line 3: unparseable record"), "the verifier must name the broken line: " + reason
    assert gw.lake.count() is None, "count must answer UNAVAILABLE (None), never a number or a raw decode error"
    healthy, _ = gw.lake.healthcheck()
    assert not healthy, "healthcheck must report the truncated lake as unhealthy"
    odd_dir = os.path.join(tmp, "non-object")
    os.makedirs(odd_dir)
    odd_gw = build(odd_dir)
    odd_gw.write(actor="agent-1", content="measured fact one", provenance=provenance("measured fact one"), purpose="support.customer_qa")
    with open(odd_gw.lake.path, "a", encoding="utf-8") as f:
        f.write("[1, 2]\n")  # valid JSON, but not a receipt object
    ok2, reason2 = ReceiptLake.verify_file(odd_gw.lake.path)
    assert not ok2, "a non-object record must fail offline verification"
    assert reason2.startswith("line 2: unparseable record"), "the verifier must name the broken line: " + reason2
    assert odd_gw.lake.count() is None, "a non-object record must make count UNAVAILABLE (None), not a total"
    healthy2, _ = odd_gw.lake.healthcheck()
    assert not healthy2, "healthcheck must report a non-object record as unhealthy, not raise"
    return "truncated or non-object record -> verifier names the line; count is UNAVAILABLE; healthcheck unhealthy"


def t15_compile_unlabeled_source_fails_closed_to_top(tmp: str) -> str:
    gw = build(tmp)
    a = gw.write(actor="agent-1", content="public measured fact", provenance=provenance("public measured fact"), purpose="support.customer_qa", sensitivity="INTERNAL")
    b = gw.write(actor="agent-1", content="unlabeled measured fact", provenance=provenance("unlabeled measured fact"), purpose="support.customer_qa")
    assert a.ok and b.ok, "both source writes must be admitted"
    res = gw.compile(actor="agent-1", sources=[a.handle, b.handle], content="combined summary of both facts", purpose="support.customer_qa")
    assert res.ok, "COMPILE over admitted sources with an allowing policy must be admitted"
    receipt = res.receipt or {}
    assert receipt["sensitivity_ceiling"] == "TOP", "one unlabeled source must fail the ceiling closed to lattice TOP, got %r" % receipt.get("sensitivity_ceiling")
    assert receipt["lattice_version"], "the ceiling must name the versioned lattice"
    assert receipt["lattice_digest"], "the lattice must be digest-committed in the receipt"
    assert receipt["source_count"] == 2
    # Contrast: a fully-labeled source set inherits the strict LUB, not TOP.
    c = gw.write(actor="agent-1", content="internal fact two", provenance=provenance("internal fact two"), purpose="support.customer_qa", sensitivity="INTERNAL")
    d = gw.write(actor="agent-1", content="public fact two", provenance=provenance("public fact two"), purpose="support.customer_qa", sensitivity="PUBLIC")
    res2 = gw.compile(actor="agent-1", sources=[c.handle, d.handle], content="combined summary of labeled facts", purpose="support.customer_qa")
    assert res2.ok
    assert (res2.receipt or {})["sensitivity_ceiling"] == "INTERNAL", "the LUB of PUBLIC and INTERNAL is INTERNAL, not TOP"
    return "one unlabeled source -> ceiling fails closed to TOP; fully-labeled set -> strict LUB"


def t16_tombstone_propagation_and_superseding_receipt(tmp: str) -> str:
    gw = build(tmp)
    epoch = 9999999999
    a = gw.write(actor="agent-1", content="source alpha", provenance=provenance("source alpha"), purpose="support.customer_qa", sensitivity="INTERNAL", retention_epoch=epoch)
    b = gw.write(actor="agent-1", content="source beta", provenance=provenance("source beta"), purpose="support.customer_qa", sensitivity="PUBLIC", retention_epoch=epoch)
    assert a.ok and b.ok
    first = gw.compile(actor="agent-1", sources=[a.handle, b.handle], content="combined summary v1", purpose="support.customer_qa")
    assert first.ok, "COMPILE must be admitted under the allowing policy"
    invalidated = first.receipt["digest"]
    # Retention ceiling binding: the derived artifact expires no later than any source.
    assert first.receipt["retention_epoch"] == epoch, "the derived artifact must inherit the minimum source epoch"
    served = gw.recall(actor="agent-1", query="combined", purpose="support.customer_qa")
    assert served.ok, "the compiled artifact must serve before the tombstone"
    # Purge tombstone on source leaf a.
    exp = gw.expire(handle=a.handle, cause="purge tombstone")
    assert exp.ok, "the source expiry must succeed"
    assert "tombstone propagated" in exp.reason, "the propagation must be reported: " + exp.reason
    # The derived artifact is expired with a receipt, never silently deleted.
    after = gw.recall(actor="agent-1", query="combined", purpose="support.customer_qa")
    assert not after.ok, "a compiled artifact whose source was tombstoned must not serve"
    with open(gw.lake.path, "r", encoding="utf-8") as f:
        records = [json.loads(line) for line in f if line.strip()]
    propagation = [r for r in records if r.get("op") == "EXPIRE" and "tombstone propagation" in str(r.get("cause", ""))]
    assert propagation, "the propagation must be receipted as an EXPIRE record"
    assert propagation[0]["handle"] == first.handle, "the propagation receipt must name the derived artifact"
    assert propagation[0]["invalidated_compile_receipt"] == invalidated, "the propagation receipt must name the invalidated COMPILE receipt"
    # Re-compilation over the remaining non-tombstoned source emits a superseding receipt.
    second = gw.compile(actor="agent-1", sources=[b.handle], content="combined summary v2", purpose="support.customer_qa", supersedes=invalidated)
    assert second.ok, "re-compilation over the remaining source must be admitted"
    assert second.receipt["supersedes"] == invalidated, "the superseding receipt must reference the invalidated one"
    assert second.receipt["source_count"] == 1, "the re-compilation covers only the remaining source"
    served2 = gw.recall(actor="agent-1", query="combined", purpose="support.customer_qa")
    assert served2.ok, "the re-compiled artifact must serve"
    ok, reason = ReceiptLake.verify_file(gw.lake.path)
    assert ok, "the whole chain must still verify offline: " + reason
    return "tombstone on a source -> derived artifact EXPIRED with receipt naming the invalidated COMPILE; re-compilation supersedes"


def t17_agent_supplied_root_refused(tmp: str) -> str:
    gw = build(tmp)
    a = gw.write(actor="agent-1", content="trustworthy source", provenance=provenance("trustworthy source"), purpose="support.customer_qa", sensitivity="INTERNAL")
    assert a.ok
    forged_root = "deadbeef" * 8
    res = gw.compile(actor="agent-1", sources=[a.handle], content="summary asserting a root the gateway never observed", purpose="support.customer_qa", source_merkle_root=forged_root)
    assert not res.ok, "an agent-supplied root that does not match the gateway-observed digests must be refused"
    assert res.state == "BLOCKED"
    assert "recording independence" in res.reason, "the refusal must name the recording-independence rule: " + res.reason
    assert res.receipt is not None, "refusals are receipted too"
    assert (res.receipt or {}).get("op") == "COMPILE"
    assert gw.memory.count() == 1, "the refused COMPILE must not store a derived artifact"
    # The gateway-computed root over its own digests is the only accepted root.
    honest = gw.compile(actor="agent-1", sources=[a.handle], content="summary over the observed source set", purpose="support.customer_qa")
    assert honest.ok, "COMPILE without an agent-supplied root must proceed on gateway-observed digests"
    assert honest.receipt["source_merkle_root"] and honest.receipt["source_merkle_root"] != forged_root
    return "agent-supplied root mismatch -> COMPILE refused and receipted; gateway-observed root proceeds"


TESTS = [
    ("T1", t1_hard_deny_fails_closed),
    ("T2", t2_chain_tamper_detected),
    ("T3", t3_fabricated_measured_refused),
    ("T4", t4_approval_cannot_lift_hard_deny),
    ("T5", t5_unreviewed_candidate_never_serves),
    ("T6", t6_cross_tenant_isolation),
    ("T7", t7_offline_verify_clean_machine),
    ("T8", t8_recall_always_receipted),
    ("T9", t9_acceptance_rechecks_current_policy),
    ("T10", t10_altered_or_missing_backing_content),
    ("T11", t11_receipt_failure_leaves_no_memory),
    ("T12", t12_acceptance_atomic_under_lake_failure),
    ("T13", t13_failed_rewrite_keeps_admitted_memory),
    ("T14", t14_truncated_lake_reported_not_raised),
    ("T15", t15_compile_unlabeled_source_fails_closed_to_top),
    ("T16", t16_tombstone_propagation_and_superseding_receipt),
    ("T17", t17_agent_supplied_root_refused),
]


def main() -> int:
    print("Memory Covenant conformance suite (v0.4-draft) — T1..T17")
    failures = 0
    for label, fn in TESTS:
        with tempfile.TemporaryDirectory() as tmp:
            try:
                note = fn(tmp)
                print("  PASS %s — %s" % (label, note))
            except AssertionError as exc:
                failures += 1
                print("  FAIL %s — %s" % (label, exc))
            except Exception as exc:  # noqa: BLE001 - errors count as failures
                failures += 1
                print("  ERROR %s — %s: %s" % (label, type(exc).__name__, exc))
    print("result: %d/%d passed" % (len(TESTS) - failures, len(TESTS)))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
