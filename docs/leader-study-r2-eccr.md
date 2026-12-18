# memory-covenant-spec domain leader study r2 (propose-only)

Date: 2026-12-18. Method: weekly competitive watch deep-study + owner-directed Kimi Pro consult (nonce SZL-G167-KIMI-COVENANT-ECCR-ABSORB-20261218, echoed exact, RULING SZL-G167-ADOPT_ALL, rank C>A>B>D, kimi-k3.1-pro:cloud, 10,884 ms, 2,000 eval tokens, raw archived on the device rail at C:\SZL\nemotron_last.json). Study pinned to memory-covenant-spec HEAD 400200f77c6a7c42d573557e0c9460d28a837f6e, fetched 2026-12-18. This card is documentation only; it changes no code, CI, or config. Absorb actions are FUTURE PROPOSALS except where draft PR #4 (branch g167-eccr-absorb, commit a18df3d) implements them as spec text — that PR stays a draft and merges remain owner-gated. No endorsement by, of, or alignment with the IETF, Microsoft, Zep, or any draft author is implied or claimed; their drafts are cited as prior work only. L Conjecture 1: OPEN (advisory, never a closed theorem). No speedup, energy, or proven-trust claims; upstream claims are labeled as upstream claims only.

## Domain: the memory-governance competitive landscape moved from accuracy benchmarks to auditability — the first standards-track cryptographic receipt for a memory operation appeared in November 2026

## Landscape line

Zep ships lineage without receipts. ECCR drafts receipts without a memory plane. Nobody ships both. The accuracy argument is over (vendor benchmarks converged into the nineties); the auditability argument is arriving through standards bodies, not products. The open window for the Covenant is full-plane receipts with recording independence.

## Leaders studied (web-verified 2026-12-17/18)

1. ECCR, draft-durga-agent-ephemeral-lineage-01 (https://datatracker.ietf.org/doc/html/draft-durga-agent-ephemeral-lineage-01) (Microsoft, individual submission, Nov 2026) — first standards-track cryptographic receipt for a memory operation: a signed receipt per lossy compaction, Merkle root over sources, least-upper-bound sensitivity-ceiling inheritance, retention-epoch binding, tombstone Bloom filter, fail-closed verifier invariants (duplicate-key rejection, strict integer bounds, lattice fail-closed, JCS pre-image, verification clock). Gaps: the emitting subsystem self-reports its own source roots (no recording independence), and only the compaction boundary is receipted — never writes, recalls, routes, or expirations.
2. Agent Audit Trail rev -12 (https://datatracker.ietf.org/doc/html/draft-sharif-agent-audit-trail-12) (CyberSecAI, Dec 11 2026) — tamper-evident evidence records for agent actions: mandatory principal binding, hash chaining per RFC 8785, recording independence MUST at trust level L2+, pre-execution recording, decision reproducibility with attestation closure, optional RFC 6962 Merkle anchoring. Not memory-scoped, but it standardizes the auditability framing (EU AI Act Art. 12).
3. Zep provenance (https://www.getzep.com/blog/how-zep-tracks-provenance-in-agent-memory/) (Jul 2026, production) — lineage as graph structure: episodes kept verbatim, derived nodes/edges associated to source episodes at construction, associations preserved through entity merges and bi-temporal invalidation, ABAC policies evaluated over projected episode metadata, remove_episode cascade for right-to-be-forgotten. Zero cryptography: the associations are trusted store state, not verifiable evidence.

## Absorb actions (this lap, FUTURE PROPOSALS except PR #4)

1. PR #4 draft: SPEC §6 COMPILE operation (receipted lossy derivation), §6.1 ceiling lattice (versioned, declared TOP, unknown fails closed to TOP), retention-ceiling binding, tombstone propagation with superseding receipts, gateway-observed source sets, honest limits (Merkle membership is not summary fidelity; tombstone filter contents stay receipt-private, digest-committed), §6.2 verifier hardening invariants, proposed tests T15–T17 (explicitly NOT implemented), §12 ECCR prior-work citation with the three normative differences.
2. Recording independence normative at C3 (Kimi correction C): a witness that merely co-signs agent assertions is not independent; it must hold independently verifiable append-only evidence of the source set.
3. Not absorbed this lap (future proposals): ECCR's hybrid post-quantum signature profile (Ed25519 + ML-DSA-65); AAT's decision-reproducibility/attestation-closure section; Zep's AND/OR episode-metadata predicate groups as a policy-gate feature note.

## Do not do (per governing seat and Kimi ruling)

Do not merge PR #4 without owner review. Do not claim T15–T17 as implemented. Do not imply IETF, Microsoft, Zep, or draft-author endorsement. Do not claim any conformance level for the reference implementation. Do not claim the superset position before §6.1/§6.2 are normative in a merged spec.
