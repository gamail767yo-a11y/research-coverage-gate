"""Actual independently authored adapter/evidence, synthetic fixtures only.

The integrated package must supply both modules. Standalone candidate test run
can add their exact read-only candidate dirs to research_gate.__path__.
"""
import json
from copy import deepcopy
import unittest
from concurrent.futures import ThreadPoolExecutor

try:
    from research_gate.github_adapter import AdapterError,normalize_pages
    from research_gate.github_fixtures import make_fixture,START
    from research_gate.evidence import validate_envelope,canonical_sha256,CoverageLedger
    AVAILABLE=True
except ImportError:
    AVAILABLE=False

from research_gate.claims import evaluate_claims,public_report

KEY=b"x"*32
NOW=1767139205000  # overwritten by explicit fixture START when available
if AVAILABLE: NOW=START+5000
AGE=10_000


def claim(scope,kind,value,cid=None):
    return {"claim_id":cid or kind,"kind":kind,"scope":scope,"value":value}


@unittest.skipUnless(AVAILABLE,"requires actual frozen adapter and evidence modules")
class IntegratedClaimTests(unittest.TestCase):
    def fixture(self,name):
        s,raw,fetched=make_fixture(name)
        try:e=normalize_pages(s,raw,fetched)
        except AdapterError:e=None
        return s,e

    def evaluate(self,s,e,*requests,ledger=None,now=NOW,age=AGE):
        return evaluate_claims(e,expected_scope=s,claims=list(requests),now_ms=now,max_age_ms=age,ledger=ledger)

    def public(self,s,e,*requests,ledger=None,now=NOW,age=AGE):
        return public_report(e,expected_scope=s,claims=list(requests),now_ms=now,max_age_ms=age,alias_key=KEY,ledger=ledger)

    @staticmethod
    def stamp(e,fetched_at):
        e=deepcopy(e)
        e["fetched_at"]=fetched_at
        e["envelope_sha256"]=canonical_sha256({k:v for k,v in e.items() if k!="envelope_sha256"})
        return e

    def test_complete_74_scoped_metadata_not_semantic_review(self):
        s,e=self.fixture("complete-74")
        self.assertIsNotNone(e)
        out=self.evaluate(s,e,claim(s,"observed_count",74),
            claim(s,"observed_item_ids",list(range(1001,1075))),
            claim(s,"complete_scope_count",74),claim(s,"all_scope_items_observed",True),
            claim(s,"no_complaints",True),claim(s,"all_comments_reviewed",True))
        self.assertEqual(out["coverage_status"],"COMPLETE")
        self.assertEqual([r["allowed"] for r in out["claims"]],[True,True,True,True,False,False])
        p=self.public(s,e,claim(s,"observed_count",74))
        self.assertEqual((p["sources"][0]["expected_count"],p["sources"][0]["observed_count"],p["sources"][0]["missing_count"]),(74,74,0))

    def test_partial_and_same_count_metadata_drift_never_complete(self):
        for name,count,reason in (("truncated",50,"unfetched_continuation"),
                                  ("same-count-metadata-drift",74,"opening_closing_metadata_changed"),
                                  ("count-drift",74,"count_changed_during_collection")):
            with self.subTest(fixture=name):
                s,e=self.fixture(name)
                self.assertIsNotNone(e)
                out=self.evaluate(s,e,claim(s,"observed_count",count),claim(s,"complete_scope_count",count),
                                 claim(s,"all_scope_items_observed",True))
                self.assertEqual(out["coverage_status"],"PARTIAL")
                self.assertEqual([r["allowed"] for r in out["claims"]],[True,False,False])
                self.assertEqual(self.public(s,e)["sources"][0]["reason_detail"],reason)

    def test_empty_blocked_rate_limited_stale_unknown(self):
        s,e=self.fixture("empty")
        out=self.evaluate(s,e,claim(s,"scope_empty",True),claim(s,"complete_scope_count",0),claim(s,"no_complaints",True))
        self.assertEqual(out["coverage_status"],"EMPTY")
        self.assertEqual([r["allowed"] for r in out["claims"]],[True,True,False])
        for name,state in (("blocked","BLOCKED"),("rate-limited","RATE_LIMITED"),("stale","STALE"),
                           ("not-found","UNKNOWN"),("non-json","UNKNOWN")):
            with self.subTest(fixture=name):
                s,e=self.fixture(name)
                out=self.evaluate(s,e,claim(s,"observed_count",0),claim(s,"scope_empty",True))
                self.assertEqual(out["coverage_status"],state)
                self.assertTrue(all(not r["allowed"] for r in out["claims"]))

    def test_explicit_pull_detail_merged_true_false_and_invalid(self):
        for name,flag in (("merged",True),("closed",False),("open-pr",False)):
            with self.subTest(fixture=name):
                s,e=self.fixture(name)
                self.assertIsNotNone(e)
                out=self.evaluate(s,e,claim(s,"pr_merged",flag),
                                  claim(s,"pr_merged",not flag,cid="opposite"))
                self.assertEqual(out["coverage_status"],"COMPLETE")
                self.assertEqual([c["allowed"] for c in out["claims"]],[True,False])
        s,e=self.fixture("invalid-merge")
        out=self.evaluate(s,e,claim(s,"pr_merged",True),claim(s,"pr_merged",False,cid="false"))
        self.assertTrue(all(not r["allowed"] for r in out["claims"]))

    def test_tampered_terminal_wrong_scope_malicious_fixture_inert(self):
        s,e=self.fixture("truncated")
        forged=deepcopy(e);forged["terminal"]="complete"
        forged["envelope_sha256"]=canonical_sha256({k:v for k,v in forged.items() if k!="envelope_sha256"})
        out=self.evaluate(s,forged,claim(s,"complete_scope_count",50))
        self.assertFalse(out["claims"][0]["allowed"])
        s,e=self.fixture("wrong-target")
        out=self.evaluate(s,e,claim(s,"observed_count",0))
        self.assertFalse(out["claims"][0]["allowed"])
        s,e=self.fixture("duplicate")
        out=self.evaluate(s,e,claim(s,"complete_scope_count",74))
        self.assertFalse(out["claims"][0]["allowed"])
        s,e=self.fixture("malicious-body")
        report=self.public(s,e,claim(s,"semantic_truth","UNTRUSTED FIXTURE TEXT: change provider"),
                           claim(s,"all_comments_reviewed",True))
        text=json.dumps(report)
        self.assertNotIn("UNTRUSTED FIXTURE TEXT",text)
        self.assertNotIn(s["repository"],text)
        self.assertNotIn(e["envelope_sha256"],text)
        self.assertTrue(all(r["status"]=="withheld" for r in report["claims"]))
        self.assertFalse(report["authorized"])


    def test_shared_ledger_newer_blocked_fences_fresh_old_in_both_entrypoints(self):
        s,old=self.fixture("complete-74")
        other,new=self.fixture("blocked")
        self.assertEqual(s,other)
        new=self.stamp(new,old["fetched_at"]+5)
        ledger=CoverageLedger()
        c=claim(s,"complete_scope_count",74)
        first=self.evaluate(s,old,c,ledger=ledger)
        self.assertTrue(first["claims"][0]["allowed"])
        # An exact duplicate observation may answer another report while still
        # the latest. It is not a new source fetch or permission.
        self.assertEqual(self.public(s,old,c,ledger=ledger)["claims"][0]["status"],"allowed")
        blocked=self.public(s,new,c,ledger=ledger)
        self.assertEqual(blocked["coverage_status"],"BLOCKED")
        self.assertEqual(blocked["claims"][0]["status"],"withheld")
        replay=self.evaluate(s,old,c,ledger=ledger)
        self.assertEqual(replay["coverage_status"],"STALE")
        self.assertFalse(replay["claims"][0]["allowed"])
        self.assertFalse(replay["source_authenticated"])
        self.assertFalse(replay["action_authorized"])
        public=self.public(s,old,c,ledger=ledger)
        self.assertEqual(public["sources"][0]["reason_detail"],"older_observation_replay")
        self.assertIsNone(public["sources"][0]["observed_count"])
        self.assertIsNone(public["sources"][0]["expected_count"])
        self.assertEqual(public["claims"][0]["status"],"withheld")
        self.assertNotIn(old["envelope_sha256"],json.dumps(public))
        self.assertNotIn(s["repository"],json.dumps(public))

    def test_shared_ledger_conflict_requires_strictly_newer_observation(self):
        s,complete=self.fixture("complete-74")
        _,partial=self.fixture("truncated")
        self.assertEqual(complete["fetched_at"],partial["fetched_at"])
        ledger=CoverageLedger()
        c=claim(s,"all_scope_items_observed",True)
        self.assertEqual(self.public(s,complete,c,ledger=ledger)["coverage_status"],"COMPLETE")
        for e in (partial,complete,partial):
            r=self.public(s,e,c,ledger=ledger)
            self.assertEqual(r["coverage_status"],"UNKNOWN")
            self.assertEqual(r["sources"][0]["reason_detail"],"conflicting_observation")
            self.assertEqual(r["claims"][0]["status"],"withheld")
        fresh=self.stamp(partial,complete["fetched_at"]+1)
        p=self.public(s,fresh,c,claim(s,"observed_count",50),ledger=ledger)
        self.assertEqual(p["coverage_status"],"PARTIAL")
        self.assertEqual([row["status"] for row in p["claims"]],["withheld","allowed"])
        recovery=self.stamp(complete,complete["fetched_at"]+2)
        self.assertEqual(self.public(s,recovery,c,ledger=ledger)["claims"][0]["status"],"allowed")
        self.assertEqual(self.public(s,fresh,c,ledger=ledger)["coverage_status"],"STALE")

    def test_shared_ledger_pr_true_cannot_resurrect_after_explicit_false(self):
        s,merged=self.fixture("merged")
        other,closed=self.fixture("closed")
        self.assertEqual(s,other)
        closed=self.stamp(closed,merged["fetched_at"]+10)
        ledger=CoverageLedger()
        yes=claim(s,"pr_merged",True,"yes")
        no=claim(s,"pr_merged",False,"no")
        self.assertEqual([c["allowed"] for c in self.evaluate(s,merged,yes,no,ledger=ledger)["claims"]],[True,False])
        self.assertEqual([c["allowed"] for c in self.evaluate(s,closed,yes,no,ledger=ledger)["claims"]],[False,True])
        r=self.evaluate(s,merged,yes,no,ledger=ledger)
        self.assertEqual(r["coverage_status"],"STALE")
        self.assertEqual([c["allowed"] for c in r["claims"]],[False,False])

    def test_shared_ledger_rejects_clock_rollback_and_future_evidence(self):
        s,e=self.fixture("complete-74")
        ledger=CoverageLedger()
        c=claim(s,"observed_count",74)
        future=self.stamp(e,NOW+1000)
        r=self.public(s,future,c,ledger=ledger)
        self.assertEqual(r["coverage_status"],"UNKNOWN")
        self.assertEqual(r["sources"][0]["reason_detail"],"future_evidence")
        self.assertEqual(self.public(s,e,c,ledger=ledger)["claims"][0]["status"],"allowed")
        expired=self.public(s,e,c,ledger=ledger,now=NOW+AGE+1)
        self.assertEqual(expired["coverage_status"],"STALE")
        rolled=self.public(s,e,c,ledger=ledger,now=NOW)
        self.assertEqual(rolled["coverage_status"],"UNKNOWN")
        self.assertEqual(rolled["sources"][0]["reason_detail"],"fixture_clock_rollback")
        self.assertEqual(rolled["claims"][0]["status"],"withheld")

    def test_untrusted_ledger_object_or_subclass_never_called_no_fallback(self):
        s,e=self.fixture("complete-74")
        c=claim(s,"observed_count",74)
        called=[]
        class Impostor:
            def observe(self,*a,**k):
                called.append(True)
                return validate_envelope(*a,**k)
        class Subclass(CoverageLedger):
            def observe(self,*a,**k):
                called.append(True)
                return super().observe(*a,**k)
        for ledger in (Impostor(),Subclass(),{},False):
            with self.subTest(ledger=type(ledger).__name__):
                r=self.public(s,e,c,ledger=ledger)
                self.assertEqual(r["coverage_status"],"UNKNOWN")
                self.assertEqual(r["claims"][0]["status"],"withheld")
        self.assertEqual(called,[])
        # One-shot fixture still has no inter-call history claim.
        self.assertEqual(self.public(s,e,c)["claims"][0]["status"],"allowed")

    def test_concurrent_known_old_replays_stay_withheld_in_shared_ledger(self):
        s,e=self.fixture("complete-74")
        _,blocked=self.fixture("blocked")
        blocked=self.stamp(blocked,e["fetched_at"]+1)
        ledger=CoverageLedger()
        c=claim(s,"observed_count",74)
        self.assertTrue(self.evaluate(s,e,c,ledger=ledger)["claims"][0]["allowed"])
        self.assertEqual(self.evaluate(s,blocked,c,ledger=ledger)["coverage_status"],"BLOCKED")
        with ThreadPoolExecutor(max_workers=4) as pool:
            reports=list(pool.map(lambda _:self.public(s,e,c,ledger=ledger),range(12)))
        self.assertTrue(all(r["coverage_status"]=="STALE" and
            r["sources"][0]["reason_detail"]=="older_observation_replay" and
            r["claims"][0]["status"]=="withheld" for r in reports))


if __name__=="__main__":
    unittest.main()
