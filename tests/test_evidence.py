"""Selected synthetic GitHub-shaped normalized envelopes; no network or posts."""
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
import unittest

from research_gate.evidence import (make_scope,validate_envelope,CoverageState,CoverageLedger,
                                    CoverageResult,public_summary,canonical_sha256,EvidenceError)


def h(s):
    return sha256(s.encode("ascii")).hexdigest()


def seal(value,field):
    value[field]=canonical_sha256({k:v for k,v in value.items() if k!=field})
    return value


def page(scope,seq,ids,*,next_page=None,known=True,status=200,outcome="ok",
         observed_at=None,mime="application/json",raw_hash=None):
    if observed_at is None:observed_at=1000+seq*10
    return seal({"seq":seq,"request_page":seq,"next_page":next_page,"continuation_known":known,
        "scope_key":scope["scope_key"],"observed_at":observed_at,"http_status":status,"content_type":mime,
        "body_sha256":h("fixture-page-"+str(seq)) if raw_hash is None else raw_hash,
        "item_ids":list(ids),"records":[{"item_id":i,"created_at":900,"updated_at":950,
                  "author_association":"NONE","body_sha256":h("synthetic-omitted-comment-"+str(i))} for i in ids],
        "outcome":outcome},"page_sha256")


def envelope(scope,pages,*,start=74,end=74,terminal="complete",fetched_at=1100,
             opening=1000,closing=1090,opening_sha=None,closing_sha=None,pr_state="unknown",pr_merged=None):
    digest=h("stable-fixture-target-metadata")
    return seal({"schema":"research-coverage.github.v1","simulated":True,"scope":deepcopy(scope),
        "fetched_at":fetched_at,"expected_count_start":start,"expected_count_end":end,
        "opening_observed_at":opening,"closing_observed_at":closing,
        "opening_sha256":digest if opening_sha is None else opening_sha,
        "closing_sha256":digest if closing_sha is None else closing_sha,
        "pages":deepcopy(pages),"pr_state":pr_state,"pr_merged":pr_merged,"terminal":terminal},"envelope_sha256")


def complete(scope):
    return envelope(scope,[page(scope,1,range(1,51),next_page=2),page(scope,2,range(51,75))])


def reseal(env):
    for p in env["pages"]:seal(p,"page_sha256")
    return seal(env,"envelope_sha256")


class CoverageTests(unittest.TestCase):
    def setUp(self):
        self.scope=make_scope("fixture-owner/fixture-repo","issue",17)
        self.good=complete(self.scope)

    def run_evidence(self,e=None,*,scope=None,now=1120,max_age=1000):
        return validate_envelope(self.good if e is None else e,
            expected_scope=self.scope if scope is None else scope,now_ms=now,max_age_ms=max_age)

    def assert_state(self,e,state,reason=None,**kwargs):
        out=self.run_evidence(e,**kwargs)
        self.assertEqual(out.state,state)
        if reason:self.assertEqual(out.reason,reason)
        self.assertFalse(out.source_authenticated)
        self.assertFalse(out.snapshot_stability_proven)
        self.assertFalse(out.global_no_complaints)
        self.assertFalse(out.action_authorized)
        return out

    def test_74_comments_two_exact_pages_complete_selected_scope_only(self):
        out=self.assert_state(self.good,CoverageState.COMPLETE,"selected_coverage_consistent")
        self.assertEqual(out.observed_unique_count,74)
        self.assertEqual(out.expected_count,74)
        self.assertEqual(out.verified_item_ids,tuple(range(1,75)))
        self.assertEqual(out.pages_observed,2)
        self.assertIsNone(out.pr_merged)
        self.assertEqual(out.scope_key,self.scope["scope_key"])

    def test_50_only_partial_even_if_adapter_claims_complete(self):
        one=envelope(self.scope,[page(self.scope,1,range(1,51),next_page=2)])
        out=self.assert_state(one,CoverageState.PARTIAL,"unfetched_continuation")
        self.assertEqual(out.observed_unique_count,50)
        self.assertEqual(out.expected_count,74)
        one=envelope(self.scope,[page(self.scope,1,range(1,51))])
        self.assert_state(one,CoverageState.PARTIAL,"unique_count_mismatch")
        one=envelope(self.scope,[page(self.scope,1,range(1,51),known=False)])
        self.assert_state(one,CoverageState.PARTIAL,"unknown_continuation")

    def test_empty_requires_actual_terminal_page_and_stable_zero(self):
        empty=envelope(self.scope,[page(self.scope,1,())],start=0,end=0,terminal="empty")
        out=self.assert_state(empty,CoverageState.EMPTY,"selected_empty_fixture_endpoint")
        self.assertEqual(out.verified_item_ids,())
        self.assertEqual(out.observed_unique_count,0)
        missing=envelope(self.scope,[],start=0,end=0,terminal="empty")
        out=self.assert_state(missing,CoverageState.UNKNOWN,"no_page_evidence")
        self.assertIsNone(out.observed_unique_count)
        self.assertIsNone(out.verified_item_ids)
        no_terminal=envelope(self.scope,[page(self.scope,1,(),known=False)],start=0,end=0,terminal="empty")
        self.assert_state(no_terminal,CoverageState.PARTIAL,"unknown_continuation")

    def test_equal_count_but_changed_metadata_and_count_changed_partial(self):
        changed=deepcopy(self.good);changed["expected_count_end"]=75
        out=self.assert_state(reseal(changed),CoverageState.PARTIAL,"count_changed_during_collection")
        self.assertIsNone(out.expected_count)
        self.assertEqual((out.known_opening_count,out.known_closing_count),(74,75))
        changed=deepcopy(self.good);changed["closing_sha256"]=h("different-metadata")
        out=self.assert_state(reseal(changed),CoverageState.PARTIAL,"opening_closing_metadata_changed")
        self.assertIsNone(out.expected_count)
        self.assertEqual(out.observed_unique_count,74)
        changed=deepcopy(self.good);changed["expected_count_start"]=50;changed["expected_count_end"]=50
        out=self.assert_state(reseal(changed),CoverageState.PARTIAL,"unique_count_mismatch")
        self.assertEqual(out.expected_count,50)
        self.assertEqual(out.observed_unique_count,74)

    def test_short_nonterminal_page_cannot_mark_complete(self):
        altered=envelope(self.scope,[page(self.scope,1,range(1,31),next_page=2),
                                     page(self.scope,2,range(31,75))])
        self.assert_state(altered,CoverageState.PARTIAL,"short_continuation_page")

    def test_missing_count_or_metadata_time_not_certainty(self):
        for field in ("expected_count_end","opening_observed_at","closing_sha256"):
            missing=deepcopy(self.good);missing[field]=None
            out=self.assert_state(reseal(missing),CoverageState.PARTIAL,"missing_stable_count_evidence")
            self.assertIsNone(out.expected_count)
        missing=deepcopy(self.good);missing["pages"][1]["observed_at"]=None
        out=self.assert_state(reseal(missing),CoverageState.UNKNOWN,"missing_page_observation_time")
        self.assertIsNone(out.observed_unique_count)
        self.assertIsNone(out.verified_item_ids)

    def test_hash_tamper_page_and_envelope_even_if_counts_look_good(self):
        changed=deepcopy(self.good);changed["expected_count_end"]=75
        out=self.assert_state(changed,CoverageState.UNKNOWN,"envelope_digest_mismatch")
        self.assertIsNone(out.scope_key);self.assertIsNone(out.observed_unique_count)
        changed=deepcopy(self.good);changed["pages"][0]["body_sha256"]=h("tampered")
        seal(changed,"envelope_sha256")
        self.assert_state(changed,CoverageState.UNKNOWN,"page_digest_mismatch")

    def test_wrong_repo_target_scope_key_and_wrong_page_scope_block_certainty(self):
        for foreign in (make_scope("other-owner/fixture-repo","issue",17),
                        make_scope("fixture-owner/fixture-repo","pull",17),
                        make_scope("fixture-owner/fixture-repo","issue",18)):
            self.assert_state(self.good,CoverageState.UNKNOWN,"scope_mismatch",scope=foreign)
        wrong=deepcopy(self.good);wrong["scope"]["repository"]="other-owner/repo"
        self.assert_state(reseal(wrong),CoverageState.UNKNOWN,"scope_digest_mismatch")
        wrong=deepcopy(self.good);wrong["pages"][1]["scope_key"]="a"*64
        self.assert_state(reseal(wrong),CoverageState.UNKNOWN,"invalid_page_identity_or_metadata")

    def test_duplicate_item_and_record_mismatch_reject_not_silent_dedup(self):
        duplicate=deepcopy(self.good)
        duplicate["pages"][1]["item_ids"][0]=1
        duplicate["pages"][1]["records"][0]["item_id"]=1
        self.assert_state(reseal(duplicate),CoverageState.UNKNOWN,"duplicate_item_identity")
        mismatch=deepcopy(self.good);mismatch["pages"][1]["records"][0]["item_id"]=999
        self.assert_state(reseal(mismatch),CoverageState.UNKNOWN,"page_record_identity_mismatch")
        duplicate=deepcopy(self.good);duplicate["pages"][0]["item_ids"][1]=1
        duplicate["pages"][0]["records"][1]["item_id"]=1
        self.assert_state(reseal(duplicate),CoverageState.UNKNOWN,"invalid_page_items")

    def test_reordered_missing_continuation_and_extra_page_denied(self):
        wrong=deepcopy(self.good);wrong["pages"].reverse()
        self.assert_state(reseal(wrong),CoverageState.UNKNOWN,"invalid_page_identity_or_metadata")
        wrong=deepcopy(self.good);wrong["pages"][0]["next_page"]=None
        self.assert_state(reseal(wrong),CoverageState.UNKNOWN,"page_chain_gap_or_reorder")
        wrong=deepcopy(self.good);wrong["pages"][1]["next_page"]=4
        self.assert_state(reseal(wrong),CoverageState.UNKNOWN,"invalid_page_continuation")
        wrong=deepcopy(self.good);wrong["pages"][1]["observed_at"]=1005
        self.assert_state(reseal(wrong),CoverageState.UNKNOWN,"page_time_reorder")

    def test_item_order_and_canonical_repository_match_adapter(self):
        self.assertEqual(make_scope("Fixture-Owner/Fixture-Repo","issue",17),self.scope)
        bad=deepcopy(self.good);bad["pages"][0]["item_ids"].reverse();bad["pages"][0]["records"].reverse()
        self.assert_state(reseal(bad),CoverageState.UNKNOWN,"invalid_page_items")
        # Both pages individually sorted, but the second consumes a lower
        # identity than the previous page; no silent reordering.
        reversed_ids=envelope(self.scope,[page(self.scope,1,range(25,75),next_page=2),
                                          page(self.scope,2,range(1,25))])
        self.assert_state(reversed_ids,CoverageState.UNKNOWN,"reordered_item_identity")
        with self.assertRaises(EvidenceError):make_scope("owner-/repo","issue",1)

    def test_old_opening_current_fetch_or_future_page_not_fresh(self):
        old=deepcopy(self.good);old["opening_observed_at"]=1
        out=self.assert_state(reseal(old),CoverageState.STALE,"stale_evidence",now=1120,max_age=500)
        self.assertEqual(out.observed_unique_count,74)
        self.assert_state(self.good,CoverageState.STALE,"stale_evidence",now=3000,max_age=500)
        self.assert_state(self.good,CoverageState.UNKNOWN,"future_evidence",now=1099)
        future=deepcopy(self.good);future["pages"][1]["observed_at"]=1101
        self.assert_state(reseal(future),CoverageState.UNKNOWN,"collection_time_inconsistent")
        self.assert_state(self.good,CoverageState.UNKNOWN,"invalid_query_clock_or_freshness",now=True)

    def test_http_block_rate_not_found_and_unknown_body(self):
        for status,outcome,state,reason in [(403,"blocked",CoverageState.BLOCKED,"http_blocked"),
            (401,"blocked",CoverageState.BLOCKED,"http_blocked"),(429,"rate_limited",CoverageState.RATE_LIMITED,"http_rate_limited"),
            (403,"rate_limited",CoverageState.RATE_LIMITED,"http_rate_limited"),(404,"not_found",CoverageState.UNKNOWN,"http_not_found_or_inaccessible"),
            (500,"unknown",CoverageState.UNKNOWN,"page_outcome_unknown"),(200,"unknown",CoverageState.UNKNOWN,"page_outcome_unknown")]:
            with self.subTest(status=status,outcome=outcome):
                p=page(self.scope,1,(),status=status,outcome=outcome,known=False,mime="text/html")
                e=envelope(self.scope,[p],start=None,end=None,terminal=outcome if outcome!="unknown" else "unknown")
                out=self.assert_state(e,state,reason)
                self.assertIsNone(out.verified_item_ids)
                self.assertIsNone(out.observed_unique_count)
        pages=[page(self.scope,1,range(1,51),next_page=2),page(self.scope,2,(),status=429,outcome="rate_limited",known=False)]
        out=self.assert_state(envelope(self.scope,pages,terminal="rate_limited"),CoverageState.RATE_LIMITED,"http_rate_limited")
        self.assertEqual(out.verified_item_ids,tuple(range(1,51)))
        self.assertEqual(out.observed_unique_count,50)

    def test_malformed_body_or_unknown_record_never_counts_and_invalid_types(self):
        malformed=deepcopy(self.good);malformed["pages"][0]["records"][0]["created_at"]=None
        self.assert_state(reseal(malformed),CoverageState.UNKNOWN,"missing_ok_page_record_evidence")
        malformed=deepcopy(self.good);malformed["pages"][0]["records"][0]["author_association"]="unknown-secret"
        self.assert_state(reseal(malformed),CoverageState.UNKNOWN,"invalid_record")
        malformed=deepcopy(self.good);malformed["pages"][0]["records"][0]["updated_at"]=1200
        self.assert_state(reseal(malformed),CoverageState.UNKNOWN,"record_time_inconsistent")
        malformed=deepcopy(self.good);malformed["pages"][0]["records"][0]["raw_body"]="fake-secret"
        self.assert_state(reseal(malformed),CoverageState.UNKNOWN,"invalid_record")
        malformed=deepcopy(self.good);malformed["pages"][0]["http_status"]=403
        self.assert_state(reseal(malformed),CoverageState.UNKNOWN,"inconsistent_http_outcome")
        malformed=deepcopy(self.good);malformed["pages"][0]["outcome"]="unknown"
        self.assert_state(reseal(malformed),CoverageState.UNKNOWN,"invalid_page_continuation")
        malformed=deepcopy(self.good);malformed["expected_count_start"]=True
        self.assert_state(reseal(malformed),CoverageState.UNKNOWN,"invalid_envelope_metadata")
        malformed=deepcopy(self.good);malformed["simulated"]=False
        self.assert_state(reseal(malformed),CoverageState.UNKNOWN,"invalid_envelope_metadata")

    def test_adapter_terminal_hint_cannot_promote_or_conceal_partial(self):
        changed=deepcopy(self.good);changed["terminal"]="partial"
        self.assert_state(reseal(changed),CoverageState.PARTIAL,"adapter_terminal_disagrees")
        partial=envelope(self.scope,[page(self.scope,1,range(1,51),next_page=2)],terminal="complete")
        self.assert_state(partial,CoverageState.PARTIAL,"unfetched_continuation")

    def test_exact_pull_detail_explicit_merged_and_closed_unmerged_not_inferred(self):
        scope=make_scope("fixture-owner/fixture-repo","pull",17,"pull-detail")
        raw=h("stable-fixture-target-metadata")
        p=page(scope,1,[81],raw_hash=raw)
        for state,merged in (("merged",True),("closed_unmerged",False),("open",False)):
            e=envelope(scope,[p],start=1,end=1,pr_state=state,pr_merged=merged)
            out=self.assert_state(e,CoverageState.COMPLETE,"selected_coverage_consistent",scope=scope)
            self.assertIs(out.pr_merged,merged)
        e=envelope(scope,[p],start=1,end=1,pr_state="closed_unmerged",pr_merged=None)
        self.assert_state(e,CoverageState.UNKNOWN,"missing_exact_pull_detail_metadata",scope=scope)
        e=envelope(scope,[p],start=1,end=1,pr_state="merged",pr_merged=False)
        self.assert_state(e,CoverageState.UNKNOWN,"inconsistent_pr_metadata",scope=scope)
        e=envelope(scope,[page(scope,1,[81])],start=1,end=1,pr_state="merged",pr_merged=True)
        self.assert_state(e,CoverageState.UNKNOWN,"missing_exact_pull_detail_metadata",scope=scope)
        comments=make_scope("fixture-owner/fixture-repo","pull",17)
        e=complete(comments);e["pr_state"]="merged";e["pr_merged"]=None
        self.assertIsNone(self.assert_state(reseal(e),CoverageState.COMPLETE,scope=comments).pr_merged)
        e["pr_merged"]=True
        self.assert_state(reseal(e),CoverageState.UNKNOWN,"inconsistent_pr_metadata",scope=comments)

    def test_bounded_pages_items_scope_and_metadata(self):
        bad=deepcopy(self.good);bad["pages"]=[bad["pages"][0]]*21
        self.assert_state(seal(bad,"envelope_sha256"),CoverageState.UNKNOWN,"invalid_envelope_metadata")
        bad=envelope(self.scope,[page(self.scope,1,range(1,52))],start=51,end=51)
        self.assert_state(bad,CoverageState.UNKNOWN,"page_item_capacity")
        with self.assertRaises(EvidenceError):make_scope("owner/repo/secret","issue",1)
        with self.assertRaises(EvidenceError):make_scope("owner/repo","issue",True)
        with self.assertRaises(EvidenceError):make_scope("owner/repo","issue",1,"pull-detail")

    def test_ledger_exact_duplicate_new_partial_fences_old_complete_and_conflict(self):
        l=CoverageLedger()
        original=l.observe(self.good,expected_scope=self.scope,now_ms=1120)
        self.assertEqual(original.state,CoverageState.COMPLETE)
        duplicate=l.observe(self.good,expected_scope=self.scope,now_ms=1121)
        self.assertTrue(duplicate.duplicate)
        self.assertEqual(duplicate.state,CoverageState.COMPLETE)
        newer=envelope(self.scope,[page(self.scope,1,range(1,51),next_page=2,observed_at=1200)],
                       fetched_at=1300,opening=1190,closing=1290,terminal="partial")
        self.assertEqual(l.observe(newer,expected_scope=self.scope,now_ms=1310).state,CoverageState.PARTIAL)
        stale=l.observe(self.good,expected_scope=self.scope,now_ms=1310)
        self.assertEqual((stale.state,stale.reason),(CoverageState.STALE,"older_observation_replay"))
        conflicting=deepcopy(newer);conflicting["expected_count_end"]=73
        self.assertEqual(l.observe(reseal(conflicting),expected_scope=self.scope,now_ms=1310).reason,"conflicting_observation")
        self.assertEqual(l.observe(newer,expected_scope=self.scope,now_ms=1311).state,CoverageState.UNKNOWN)
        self.assertEqual(l.observe(newer,expected_scope=self.scope,now_ms=1300).reason,"fixture_clock_rollback")

    def test_public_summary_redacts_repo_hashes_ids_and_malformed_numeric(self):
        result=self.run_evidence()
        key=b"x"*32
        public=public_summary(result,alias_key=key)
        text=json.dumps(public)
        for raw in (self.scope["repository"],self.scope["scope_key"],self.good["envelope_sha256"],
                    self.good["opening_sha256"],self.good["pages"][0]["body_sha256"],key.hex()):
            self.assertNotIn(raw,text)
        self.assertNotIn("verified_item_ids",public)
        self.assertEqual(public["state"],"COMPLETE")
        self.assertFalse(public["source_authenticated"]);self.assertFalse(public["global_no_complaints"])
        self.assertEqual(public,public_summary(result,alias_key=key))
        self.assertNotEqual(public,public_summary(result,alias_key=b"y"*32))
        for forged in (replace(result,observed_unique_count="fake-secret"),replace(result,reason="fake-secret"),
                       replace(result,verified_item_ids=(1,1)),replace(result,action_authorized=True),
                       replace(result,state=CoverageState.BLOCKED),replace(result,pr_merged=True)):
            with self.assertRaises(EvidenceError) as caught:public_summary(forged,alias_key=key)
            self.assertNotIn("fake-secret",str(caught.exception))


if __name__=="__main__":unittest.main()
