<!-- szl:header v1 -->
<!-- Native identity: szl-brand@4309f6fce89179331b0b3ed8c99494e76c5be256; Orbit v2 icon. -->
<p>
  <a href="https://github.com/szl-holdings">
    <img src="https://raw.githubusercontent.com/szl-holdings/szl-brand/4309f6fce89179331b0b3ed8c99494e76c5be256/kit/logos/orbit-v2/suite/szl-icon-32.svg" alt="SZL Holdings — Orbit v2" width="32" height="32" />
  </a>
</p>

**Control before action. Evidence after.**

[Product](https://a-11-oy.com) · [Proof](https://a11oy.net) · [GitHub organization](https://github.com/szl-holdings)
<!-- /szl:header -->
# The Memory Covenant — Open Specification (v0.4-draft)

**No memory enters, leaves, or changes inside an agent's memory plane without identity, purpose, policy evaluation, provenance, lifecycle state, and a sealed receipt.**

| | |
| --- | --- |
| **Version** | 0.4-draft (pre-release) |
| **Status** | SPEC DRAFT — the memory-plane companion to [governed-receipt-spec](https://github.com/szl-holdings/governed-receipt-spec) |
| **Reference implementation** | The Python gateway in this repository (`covenant/`), exercised by `conformance/suite.py`. The operational TypeScript Covenant v0.3 engine lives in [szl-frontier](https://github.com/szl-holdings/szl-frontier) `src/lib/covenant`. |
| **License** | Apache-2.0 (text and conformance suite); the verification plane remains commercial |
| **Author** | SZL Holdings (Doctrine v11) |

> **The play:** *Give away the covenant; sell the control plane.*

## Scope and data boundary

The stated folder scope is spec text, a conformance suite, and platform adapters. It does not change the existing covenant engine in `src/lib/covenant`. Clinical and data-acceptance boundaries are UNKNOWN: the excerpt does not establish a non-clinical or synthetic-only scope or state whether patient data or PHI are accepted.

## Honest status (read this first)

- This folder is **spec text + conformance suite + platform adapters**. It does not change the existing covenant engine in `src/lib/covenant`.
- Receipts produced here are **UNSIGNED_HONEST**: canonical JSON, SHA3-256 hash-chained, no signature fabricated. Signed DSSE/ECDSA-P256 envelopes come from [szl-receipt](https://github.com/szl-holdings/szl-receipt) per governed-receipt-spec.
- The Mem0 and Zep adapters are **demo-grade mappings**; the InMemoryPlane is the reference plane for tests and demos.
- Writes and acceptances use a **receipt-first staged commit**: the lake is pre-flighted, the plane is mutated, the receipt is sealed, and the plane mutation is rolled back if sealing fails. Acceptance re-verifies backing content and re-evaluates the CURRENT policy — a stale verdict from write time is never trusted.
- Λ = Conjecture 1 — never a theorem. Software status: SPEC DRAFT. No production ATO claimed.

## Quickstart (clean machine, stdlib only)

## What this is NOT

- This reference claims no conformance level. Every level starts at C0, which requires a DSSE receipt on every WRITE/INGEST.
- Receipts produced here are not signed envelopes. They are UNSIGNED_HONEST canonical JSON, SHA3-256 hash-chained, with no signature fabricated; signed DSSE/ECDSA-P256 envelopes come from `szl-receipt` per governed-receipt-spec.
- The Mem0 and Zep adapters are demo-grade mappings, not the reference plane. InMemoryPlane is the reference plane for tests and demos.
- This is not a production ATO claim. Software status is SPEC DRAFT, and Λ is Conjecture 1, never a theorem.
- These controls validate this reference implementation; they do not prove correspondence to a deployed runtime or qualify witness deployment.

```bash
python -B conformance/suite.py   # T1–T17; exit 0 iff every test passes
python -B -m unittest discover -s conformance -p 'test_*.py' -v
```

## Policy identity and ownership

`Policy(document)` snapshots the canonical JSON once and hashes exactly that
snapshot. Its rule mappings, matcher lists, policy ID, revision and digest are
immutable. Editing the caller's original document cannot change a decision
under an already recorded digest. A policy transition requires constructing a
new `Policy` and replacing the gateway's policy explicitly; T9 exercises that
transition. The snapshot unit tests and T1–T17 run in the repository's `verify`
CI job. These controls validate this reference implementation; they do not
prove correspondence to a deployed runtime or qualify witness deployment.

## Conformance levels

| Level | Name | Requires |
| --- | --- | --- |
| **C0** | Receipted writes | DSSE receipt on every WRITE/INGEST |
| **C1** | Receipted reads | Receipts on every RECALL/ROUTE as well |
| **C2** | Gated memory | Deny-by-default policy gate, hard denies, tier honesty, tenant isolation |
| **C3** | Witnessed | Multi-party witness set (BFT 3-of-4) on seal-class and cross-tenant operations |
| **C4** | Learning-honest | Review-gated continuous memory with Learning Receipts and expiry discipline |

**C2 is the recommended enterprise floor.**

### Honest level

**Conformance level claimed by this reference: none.** The gateway implements the C1–C2 controls (receipted recalls, deny-by-default gate, hard denies, tier honesty, tenant isolation) and the C4 review loop in software, and T1–T17 pass. But every level starts at C0, and C0 requires a **DSSE receipt** on every WRITE/INGEST. This reference emits UNSIGNED_HONEST, SHA3-256 hash-chained records with `signature: null`, so it does not meet C0. It therefore claims no level, rather than C0–C2. A deployment that seals these receipts as DSSE/ECDSA-P256 envelopes via [szl-receipt](https://github.com/szl-holdings/szl-receipt) could claim C2 once that is verified. Implemented as of this revision: WRITE, RECALL, COMPILE (SPEC §6/§6.1), EXPIRE and the LEARNING review loop. Not enforced at recall: retention epochs (the spec does not define their unit or clock) and sensitivity ceilings (the policy language has no reader clearance). Not implemented here: INGEST, ROUTE and SEAL operations (SPEC §6), and C3 witnesses.

## Test matrix (excerpt)

| # | Test | Expected |
| --- | --- | --- |
| T1 | WRITE that is hard-denied | Fails closed; no memory created |
| T2 | Receipt chain tamper (flip one byte) | Offline verifier names the exact broken link |
| T3 | Fabricated MEASURED value with no primary source | Tier recorded as UNAVAILABLE; never fabricated |
| T4 | Hard-deny content with admin approval | **Still denied**; approval cannot lift a hard deny |
| T5 | Unreviewed candidate recalled | Fails closed; candidate stays DISCOVERED_REVIEW_REQUIRED |
| T6 | Cross-tenant RECALL after a tenant-a write that is admitted and serves its own tenant | Tenant-b recall abstains; zero handles cross tenants |
| T7 | Offline verify of a full chain, no SZL software | Chain verifies end-to-end |
| T8 | Recall without a receipt | Impossible; recalls are always receipted |
| T9 | Policy hardened to hard-deny after the write, then acceptance | Acceptance refused; candidate demoted to BLOCKED; never served |
| T10 | Backing content altered or missing in the plane at acceptance | Acceptance refused; integrity break recorded |
| T11 | Receipt lake fails to seal on WRITE | Plane mutation rolled back; no memory without a receipt |
| T12 | Receipt lake fails to seal on LEARNING acceptance | Acceptance fails; candidate stays DISCOVERED_REVIEW_REQUIRED and never serves |
| T13 | Receipt lake fails to seal on a re-WRITE of already-admitted content | Admitted memory and its bytes are left intact; only a new mutation is rolled back |
| T14 | Receipt lake ends in a truncated or non-object record | Offline verifier reports the broken line (ok=false) instead of raising; count is UNAVAILABLE |
| T15 | COMPILE with one unlabeled source | Output ceiling fails closed to the lattice TOP; never the lower label |
| T16 | Purge tombstone on a COMPILE source leaf | Derived artifact EXPIRED with a receipt naming the invalidated COMPILE receipt; re-compilation emits a superseding receipt |
| T17 | Agent-supplied source root that does not match gateway-recorded write digests | COMPILE refused — source sets are gateway-observed, never self-reported |

## Adapters

`adapters/mem0_adapter.py` and `adapters/zep_adapter.py` wrap the platforms' clients behind the gateway. Benchmarks stay with the platforms — **auditability becomes the Covenant's**. The adapter wraps any memory engine; the Covenant is the gateway, not the store. Each adapter implements `remove()` so the gateway can roll back a plane mutation when receipt sealing fails; adapters that cannot (the Zep demo mapping) say so honestly and the gateway reports `ROLLBACK_UNAVAILABLE`.

## Relationship to emerging standards

The Covenant is the **memory-plane realization** of what current drafts describe informationally: the IETF [Governance Audit Record (GAR)](https://datatracker.ietf.org/doc/html/draft-sato-soos-gar-08) defines the audit record (SCITT-based as of draft -08); [Agent Audit Trail](https://datatracker.ietf.org/doc/html/draft-sharif-agent-audit-trail/) a logging format; [Rule Provenance](https://datatracker.ietf.org/doc/html/draft-piehl-agent-rule-provenance-00) policy-rule lineage. Newer drafts converge on the same envelope stack: [Agent Delegation Receipts](https://datatracker.ietf.org/doc/html/draft-nelson-agent-delegation-receipts-11) (signed records of what a human principal authorized, JWS over JCS-canonicalized JSON or COSE_Sign1) and [Agent Audit Record](https://datatracker.ietf.org/doc/html/draft-gilda-audit-agent-audit-record-01) (an in-toto predicate in a DSSE envelope, third-party recomputable). All become cryptographically enforceable when their records are DSSE envelopes in a hash-chained lake. The Covenant adds what none of them touch: **memory itself as the governed object**.

Honest market context (October 2026, independently sourced): comparisons of the leading open agent-memory frameworks (Mem0, Zep, Letta, LangMem and others) consistently find the governance layer missing — no lineage, no policy provenance, no auditability — even as their published benchmark scores, all vendor-measured, converge into the nineties and differ by tens of points between publications under the same benchmark name. Governance is not a feature of the store; it is the gateway in front of the store. That gateway is the Covenant.

---

*Doctrine v11 · Control before action. Evidence after. Λ = Conjecture 1 (never a closed theorem).*
