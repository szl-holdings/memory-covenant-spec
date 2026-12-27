"""Revocation is terminal, transitive and survives a restart."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapters.in_memory import InMemoryPlane
from covenant import CovenantGateway, Policy, Provenance, ReceiptLake, Tier

ALLOW = {"id": "allow", "effect": "allow"}
REVIEW_COMPILE = {"id": "review-compile", "effect": "review", "ops": ["COMPILE"]}
REVIEW_WRITE = {"id": "review-write", "effect": "review", "ops": ["WRITE"]}


class RevocationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = str(Path(tmp.name) / "lake.ndjson")
        self.plane = InMemoryPlane()
        self.gw = self.open(ALLOW)

    def open(self, *rules, plane=None):
        policy = Policy({"policy_id": "p", "revision": "1", "rules": list(rules)})
        return CovenantGateway(plane or self.plane, policy, ReceiptLake(self.path))

    def write(self, content, gw=None, **over):
        args = dict(actor="a", purpose="qa", tenant="t", provenance=Provenance(tier=Tier.UNAVAILABLE))
        return (gw or self.gw).write(content=content, **{**args, **over})

    def compile(self, content, *sources, gw=None, **over):
        args = dict(actor="a", purpose="qa", tenant="t")
        return (gw or self.gw).compile(content=content, sources=[s.handle for s in sources], **{**args, **over})

    def recall(self, query, gw=None, tenant="t"):
        return (gw or self.gw).recall(actor="a", query=query, purpose="qa", tenant=tenant)

    def expire(self, res, gw=None):
        out = (gw or self.gw).expire(handle=res.handle, cause="revoked", tenant="t")
        self.assertTrue(out.ok, out.reason)
        return out

    def test_replayed_write_stays_revoked_across_restart_and_only_for_its_tenant(self):
        self.expire(self.write("revoked fact"))
        self.assertEqual(self.plane.count("t"), 0)
        for reopened in (False, True):
            gw = self.open(ALLOW) if reopened else self.gw
            again = self.write("revoked fact", gw)
            self.assertEqual(again.state, "BLOCKED")
            self.assertIn("terminal", again.receipt["refusal"])
            self.assertFalse(self.recall("revoked", gw).ok)
            self.assertEqual(self.plane.count("t"), 0)
        self.assertTrue(self.write("revoked fact", self.open(ALLOW), tenant="other").ok)

    def test_restart_restores_admitted_candidate_and_compiled_state(self):
        self.gw = self.open(REVIEW_COMPILE, ALLOW)
        source = self.write("alpha source", sensitivity="CONFIDENTIAL", retention_epoch=9)
        reviewed = self.compile("alpha summary", source)
        self.assertTrue(self.gw.accept(handle=reviewed.handle, reviewer="r", evidence="e", tenant="t").ok)
        self.compile("alpha pending", source)
        restored = self.open(REVIEW_COMPILE, ALLOW)
        self.assertEqual(restored._admitted, self.gw._admitted)
        self.assertEqual(restored._candidates, self.gw._candidates)
        meta = restored._admitted[("t", reviewed.handle)]
        self.assertEqual((meta["sensitivity"], meta["retention_epoch"]), ("CONFIDENTIAL", 9))
        self.assertEqual(meta["compiled_from"], (source.handle,))
        self.expire(source, restored)
        self.assertFalse(self.recall("alpha", restored).ok)

    def test_expiry_reaches_every_generation_and_candidates(self):
        source = self.write("beta source")
        first = self.compile("beta one", source)
        second = self.compile("beta two", first)
        self.gw.policy = self.open(REVIEW_COMPILE, ALLOW).policy
        pending = self.compile("beta pending", second)
        self.expire(source)
        self.assertFalse(self.recall("beta").ok)
        self.assertEqual(self.plane.count("t"), 0)
        self.assertFalse(self.gw.accept(handle=pending.handle, reviewer="r", evidence="e", tenant="t").ok)
        records = [json.loads(line) for line in Path(self.path).read_text(encoding="utf-8").splitlines()]
        expired = {r["handle"] for r in records if r["op"] == "EXPIRE" and r.get("propagated_from")}
        self.assertEqual(expired, {first.handle, second.handle, pending.handle})

    def test_propagated_text_may_be_recompiled_from_live_sources_but_not_rewritten(self):
        gone, kept = self.write("gamma one"), self.write("gamma two")
        self.compile("gamma summary", gone, kept)
        self.expire(gone)
        self.assertEqual(self.write("gamma summary").state, "BLOCKED")
        self.assertEqual(self.compile("gamma one", kept).state, "BLOCKED")
        self.assertTrue(self.compile("gamma summary", kept).ok)
        self.assertTrue(self.recall("summary", self.open(ALLOW)).ok)

    def test_unsealed_propagation_is_reported_and_not_served(self):
        source = self.write("delta source")
        derived = self.compile("delta summary", source)
        real = self.gw.lake.append

        def fail_for_derived(record):
            if record.get("propagated_from"):
                raise OSError("disk full")
            return real(record)

        self.gw.lake.append = fail_for_derived
        self.assertIn("PROPAGATION_RECEIPT_FAILED", self.expire(source).reason)
        self.gw.lake.append = real
        for reopened in (False, True):
            gw = self.open(ALLOW) if reopened else self.gw
            res = self.recall("delta", gw)
            self.assertFalse(res.ok)
            self.assertEqual(res.receipt["withheld"], [{"handle": derived.handle, "cause": "SOURCE_EXPIRED"}])
            self.assertFalse(self.compile("delta again", derived, gw=gw).ok)

    def test_rewriting_a_compiled_text_keeps_its_lineage_and_label(self):
        source = self.write("eps source", sensitivity="CONFIDENTIAL", retention_epoch=5)
        self.compile("eps summary", source)
        self.assertTrue(self.write("eps summary", sensitivity="PUBLIC").ok)
        meta = self.gw._admitted[("t", self.compile("eps summary", source).handle)]
        self.assertEqual((meta["sensitivity"], meta["retention_epoch"]), ("CONFIDENTIAL", 5))
        self.expire(source)
        self.assertFalse(self.recall("summary").ok)

    def test_output_equal_to_an_ancestor_is_refused(self):
        source = self.write("zeta source")
        first = self.compile("zeta one", source)
        self.assertEqual(self.compile("zeta source", first).state, "BLOCKED")

    def test_recall_checks_stored_bytes_and_current_policy(self):
        res = self.write("eta weaponize note")
        self.gw.policy = Policy({"policy_id": "p2", "rules": [
            {"id": "deny", "effect": "hard_deny", "content_contains": ["weaponize"]}, ALLOW]})
        self.assertEqual(self.recall("eta").receipt["withheld"][0]["cause"], "HARD_DENIED_BY_CURRENT_POLICY")
        self.gw.policy = Policy({"policy_id": "p", "rules": [ALLOW]})
        self.plane._by_tenant["t"][res.handle] = "eta altered"
        self.assertEqual(self.recall("eta").receipt["withheld"][0]["cause"], "CONTENT_DIGEST_MISMATCH")

    def test_plane_that_cannot_delete_is_reported(self):
        res = self.write("theta fact")
        self.plane.remove = None
        self.assertIn("ERASURE_UNAVAILABLE", self.expire(res).reason)
        self.assertFalse(self.recall("theta").ok)

    def test_tampered_history_blocks_new_admissions(self):
        for text in ("iota one", "iota two", "iota three"):
            self.write(text)
        lines = Path(self.path).read_text().splitlines()
        lines[0] = lines[0].replace('"actor":"a"', '"actor":"b"')
        Path(self.path).write_text("\n".join(lines) + "\n")
        gw = self.open(ALLOW)
        self.assertFalse(self.recall("iota", gw).ok)
        res = self.write("iota four", gw)
        self.assertFalse(res.ok)
        self.assertIn("could not be rebuilt", res.reason)

    def test_receipts_without_a_tenant_still_revoke(self):
        """EXPIRE receipts sealed before this revision did not name a tenant."""
        res = self.write("kappa fact")
        self.gw.lake.append({"schema": "memory-covenant/v0.4-draft", "op": "EXPIRE", "handle": res.handle,
                             "content_digest": res.receipt["content_digest"], "result": "EXPIRED"})
        gw = self.open(ALLOW)
        self.assertFalse(self.recall("kappa", gw).ok)
        self.assertEqual(self.write("kappa fact", gw).state, "BLOCKED")

    def legacy(self, **fields):
        return self.gw.lake.append({"schema": "memory-covenant/v0.4-draft", **fields})

    def test_older_lake_with_a_readmitted_revocation_is_not_revived(self):
        source, other = self.write("lam source"), self.write("lam other")
        self.expire(source)
        digest = source.receipt["content_digest"]
        self.plane.put("t", "lam source")
        common = dict(handle=source.handle, tenant="t", content_digest=digest, result="ADMITTED")
        self.legacy(op="WRITE", **common)
        self.legacy(op="COMPILE", sources=[other.handle], **common)
        gw = self.open(ALLOW)
        self.assertEqual([r["handle"] for r in self.recall("lam", gw).receipt["returned"]], [other.handle])
        self.assertEqual(self.write("lam source", gw).state, "BLOCKED")

    def test_older_acceptance_without_a_tenant_applies_when_unambiguous(self):
        self.gw = self.open(REVIEW_WRITE, ALLOW)
        res = self.write("mu fact")
        self.legacy(op="LEARNING", handle=res.handle, result="ADMITTED")
        self.assertTrue(self.recall("mu", self.open(ALLOW)).ok)

    def test_lineage_cycle_in_an_older_lake_does_not_crash(self):
        a, b = self.write("nu one"), self.write("nu two")
        for out, source in ((a, b), (b, a)):
            self.legacy(op="COMPILE", handle=out.handle, tenant="t", sources=[source.handle],
                        content_digest=out.receipt["content_digest"], result="ADMITTED")
        self.assertTrue(self.recall("nu", self.open(ALLOW)).ok)
        c = {"tenant": "t", "content_digest": a.receipt["content_digest"], "compiled_from": (b.handle,)}
        d = {"tenant": "t", "content_digest": b.receipt["content_digest"], "compiled_from": (a.handle,)}
        self.gw._admitted = {("t", a.handle): c, ("t", b.handle): d}
        self.assertTrue(self.recall("nu").ok)
        self.expire(a)
        self.assertFalse(self.recall("nu").ok)

    def test_deep_and_wide_lineage_is_linear(self):
        entry = {"tenant": "t", "content_digest": "d", "sensitivity": None}
        self.gw._admitted[("t", "0")] = dict(entry)
        for i in range(1, 3000):
            sources = tuple(str(j) for j in range(max(0, i - 2), i))
            self.gw._admitted[("t", str(i))] = {**entry, "content_digest": "d%d" % i, "compiled_from": sources}
        self.assertTrue(self.gw._live("t", self.gw._admitted[("t", "2999")]))
        self.assertEqual(len(self.gw._descendants("t", {"0"})), 2999)

    def test_review_write_cannot_strip_a_pending_artifact(self):
        self.gw = self.open(REVIEW_COMPILE, ALLOW)
        source = self.write("xi source", sensitivity="CONFIDENTIAL", retention_epoch=5)
        pending = self.compile("xi summary", source)
        for rules in ((REVIEW_WRITE, REVIEW_COMPILE, ALLOW), (REVIEW_COMPILE, ALLOW)):
            self.gw.policy = self.open(*rules).policy
            self.write("xi summary", sensitivity="PUBLIC")
        for gw in (self.gw, self.open(ALLOW)):
            for book in (gw._admitted, gw._candidates):
                meta = book[("t", pending.handle)]
                self.assertEqual((meta["sensitivity"], meta["retention_epoch"]), ("CONFIDENTIAL", 5))
                self.assertEqual(meta["compiled_from"], (source.handle,))
        self.expire(source)
        self.assertFalse(self.recall("summary").ok)
        self.assertFalse(self.gw.accept(handle=pending.handle, reviewer="r", evidence="e", tenant="t").ok)

    def test_compile_of_the_same_text_cannot_destroy_an_independent_memory(self):
        for rules in ((REVIEW_COMPILE, ALLOW), (ALLOW,)):
            with self.subTest(rules=len(rules)):
                self.path += str(len(rules))  # one lake per case
                self.gw = self.open(*rules)
                own, source = self.write("omi own %d" % len(rules)), self.write("omi source %d" % len(rules))
                self.compile("omi own %d" % len(rules), source)
                self.expire(source)
                for gw in (self.gw, self.open(ALLOW)):
                    self.assertTrue(self.recall("omi own %d" % len(rules), gw).ok)
                    self.assertNotIn(("t", own.handle), gw._candidates)

    def test_every_copy_expires_when_the_plane_issues_new_handles(self):
        class FreshHandles(InMemoryPlane):
            def put(self, tenant, content):
                bucket = self._by_tenant.setdefault(tenant, {})
                bucket["id-%d" % (len(self.seen) + 1)] = content
                self.seen.append(content)
                return "id-%d" % len(self.seen)

        plane = FreshHandles()
        plane.seen = []
        self.gw = self.open(ALLOW, plane=plane)
        first, _ = self.write("pi fact"), self.write("pi fact")
        self.gw.policy = self.open(REVIEW_WRITE, ALLOW).policy
        pending = self.write("pi fact")
        self.gw.policy = self.open(ALLOW).policy
        source = self.write("pi source")
        self.compile("pi summary", source)
        self.write("pi summary")
        self.expire(first)
        self.expire(source)
        self.assertEqual(plane.count("t"), 0)
        for gw in (self.gw, self.open(ALLOW, plane=plane)):
            self.assertFalse(self.recall("pi", gw).ok)
            self.assertFalse(gw.accept(handle=pending.handle, reviewer="r", evidence="e", tenant="t").ok)

    def test_unsealed_demotion_keeps_live_and_restored_state_equal(self):
        self.gw = self.open(REVIEW_WRITE, ALLOW)
        res = self.write("rho fact")
        self.plane._by_tenant["t"][res.handle] = "altered"
        real = self.gw.lake.append

        def fail(record):
            raise OSError("disk full")

        self.gw.lake.append = fail
        out = self.gw.accept(handle=res.handle, reviewer="r", evidence="e", tenant="t")
        self.gw.lake.append = real
        self.assertFalse(out.ok)
        self.assertIn("demotion not recorded", out.reason)
        self.assertEqual(self.gw._candidates, self.open(ALLOW)._candidates)

    def test_unknown_policy_effect_is_rejected(self):
        for effect in ("deny", "Allow", None, ""):
            with self.subTest(effect=effect), self.assertRaisesRegex(ValueError, "effect"):
                Policy({"rules": [{"id": "x", "effect": effect}, ALLOW]})


if __name__ == "__main__":
    unittest.main()
