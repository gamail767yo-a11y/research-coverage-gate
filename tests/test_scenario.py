"""Cross-module selected fixture integration, no actual source access."""
import base64
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess
import sys
import unittest
from unittest.mock import patch

from research_gate import transport,github_adapter,github_fixtures,evidence,claims
from research_gate.scenario import (SCENARIOS,FixtureError,run_scenario,sample_manual_fixture,
                                    validate_manual_fixture,run_manual_fixture,_run,drive_transport,ResearchSession,run_fixture_session)
KEY=b"K"*32

def statuses(report,kind):
    return [c["status"] for c in report["claims"] if c["kind"]==kind]
def source(report):return report["sources"][0]

class ScenarioTests(unittest.TestCase):
    def test_74_uses_exact_three_modules_and_bound_scoped_claims(self):
        with patch.object(transport,"reserve_request",wraps=transport.reserve_request) as reserved,patch.object(
            transport,"observe_response",wraps=transport.observe_response) as observed,patch.object(
            github_adapter,"normalize_pages",wraps=github_adapter.normalize_pages) as normalized,patch.object(
            evidence,"validate_envelope",wraps=evidence.validate_envelope) as validation,patch.object(
            claims,"public_report",wraps=claims.public_report) as policy:
            r,m=run_scenario("complete-74",alias_key=KEY)
        self.assertEqual((reserved.call_count,observed.call_count,normalized.call_count,policy.call_count),(4,4,1,1))
        self.assertGreaterEqual(validation.call_count,1)
        self.assertEqual(r["coverage_status"],"COMPLETE")
        self.assertEqual((source(r)["expected_count"],source(r)["observed_count"],source(r)["missing_count"],source(r)["observed_pages"]),(74,74,0,2))
        self.assertEqual(statuses(r,"complete_scope_count"),["allowed"])
        self.assertEqual(statuses(r,"all_scope_items_observed"),["allowed"])
        self.assertEqual(statuses(r,"all_comments_reviewed"),["withheld"])
        self.assertEqual(statuses(r,"no_complaints"),["withheld"])
        self.assertFalse(r["authorized"] or r["live_ready"] or m["actual_network"])
        self.assertTrue(m["transport"]["planned_scope_exhausted"])

    def test_truncated_does_not_invent_closing_or_total(self):
        with patch.object(github_adapter,"normalize_pages",wraps=github_adapter.normalize_pages) as normalize:
            r,m=run_scenario("truncated",alias_key=KEY)
        raw=normalize.call_args.args[1]
        self.assertIsNotNone(raw["opening"])
        self.assertIsNone(raw["closing"])
        self.assertEqual(len(raw["pages"]),1)
        self.assertEqual((r["coverage_status"],source(r)["observed_count"],source(r)["expected_count"],source(r)["missing_count"]),("PARTIAL",50,None,None))
        self.assertEqual(statuses(r,"observed_count"),["allowed"])
        self.assertEqual(statuses(r,"observed_item_ids"),["allowed"])
        self.assertEqual(statuses(r,"complete_scope_count"),["withheld"])
        self.assertEqual(statuses(r,"all_scope_items_observed"),["withheld"])
        self.assertEqual((m["transport"]["requests_reserved"],m["transport"]["responses_observed"]),(3,2))
        self.assertEqual(m["transport"]["stop_reason"],"response_transport_unavailable")

    def test_terminal_plan_exhausted_but_stable_74_and_50_observed_is_partial(self):
        r,m=run_scenario("terminal-short-74",alias_key=KEY)
        self.assertTrue(m["transport"]["planned_scope_exhausted"])
        self.assertEqual(r["coverage_status"],"PARTIAL")
        self.assertEqual((source(r)["expected_count"],source(r)["observed_count"],source(r)["missing_count"],source(r)["observed_pages"]),(74,50,24,1))
        self.assertEqual(statuses(r,"observed_count"),["allowed"])
        self.assertEqual(statuses(r,"complete_scope_count"),["withheld"])
        self.assertEqual(statuses(r,"all_scope_items_observed"),["withheld"])
        self.assertEqual(statuses(r,"no_complaints"),["withheld"])

    def test_manual_pull_comments_valid_but_not_merged_claim(self):
        s=github_adapter.make_scope("fixture-labs/sample","pull",17,"issue-comments")
        start=github_fixtures.START
        meta=github_fixtures._meta(s,1,state="closed")
        raw={"opening":github_fixtures._resp(github_adapter.metadata_url(s),meta,start),
             "pages":[github_fixtures._resp(github_adapter.page_url(s,1),[github_fixtures._item(s,1)],start+1000)],
             "closing":github_fixtures._resp(github_adapter.metadata_url(s),meta,start+2000)}
        selected=[{"claim_id":"count","kind":"observed_count","scope":s,"value":1},
                  {"claim_id":"merged","kind":"pr_merged","scope":s,"value":False}]
        r,m=_run(s,raw,start+3000,start+3000,300000,selected,alias_key=KEY)
        self.assertEqual(r["coverage_status"],"COMPLETE")
        self.assertEqual((source(r)["target_kind"],source(r)["collection"],source(r)["observed_count"]),("pull","issue-comments",1))
        self.assertEqual(statuses(r,"observed_count"),["allowed"])
        self.assertEqual(statuses(r,"pr_merged"),["withheld"])

    def test_manual_short_next_cannot_dispatch_subsequent_page(self):
        manual=sample_manual_fixture("complete-74")
        page=manual["responses"]["pages"][0]
        rows=json.loads(base64.b64decode(page["body_b64"]))[:10]
        page["body_b64"]=github_fixtures.body_b64(rows)
        with patch.object(transport,"reserve_request",wraps=transport.reserve_request) as reserve:
            r,m=_run(*validate_manual_fixture(manual),alias_key=KEY)
        self.assertEqual(reserve.call_count,2)
        self.assertEqual(m["transport"]["stop_reason"],"invalid_continuation")
        self.assertIn(r["coverage_status"],("PARTIAL","UNKNOWN"))
        self.assertEqual(statuses(r,"complete_scope_count"),["withheld"])

    def test_link_all_relations_must_be_consistent_before_next_or_close(self):
        data=sample_manual_fixture("complete-74");scope=data["scope"]
        p1=github_adapter.page_url(scope,1);p2=github_adapter.page_url(scope,2)
        foreign="https://api.github.com/repos/foreign/repo/issues/17/comments?page=2&per_page=50"
        for link in (f'<{p2}>; rel="next", <{foreign}>; rel="last"',
                     f'<{p2}>; rel="next", <{p1}>; rel="last"',
                     f'<{p2}>; rel="last"',
                     f'<{p2}>; rel="next", <{p2}>; rel="first"',
                     f'<{p2.replace("page=2&per_page=50","per_page=50&page=2")}>; rel="next"'):
            manual=deepcopy(data);manual["responses"]["pages"][0]["headers"]["link"]=link
            with self.subTest(link=link),patch.object(transport,"reserve_request",wraps=transport.reserve_request) as reserve:
                r,m=_run(*validate_manual_fixture(manual),alias_key=KEY)
                self.assertEqual(reserve.call_count,2)
                self.assertEqual(m["transport"]["stop_reason"],"invalid_continuation")
                self.assertIn(r["coverage_status"],("PARTIAL","UNKNOWN"))
                self.assertEqual(statuses(r,"complete_scope_count"),["withheld"])
        detail=sample_manual_fixture("merged")
        detail["responses"]["pages"][0]["headers"]["link"]=f'<{github_adapter.metadata_url(detail["scope"])}>; rel="last"'
        with patch.object(transport,"reserve_request",wraps=transport.reserve_request) as reserve:
            r,m=_run(*validate_manual_fixture(detail),alias_key=KEY)
            self.assertEqual(reserve.call_count,2)
            self.assertEqual(m["transport"]["stop_reason"],"invalid_continuation")
            self.assertEqual(r["coverage_status"],"UNKNOWN")
            self.assertEqual(statuses(r,"pr_merged"),["withheld","withheld"])

    def test_duplicate_wrong_target_and_wrong_link_never_complete(self):
        for scenario,reason in (("duplicate","response_replay_detected"),("wrong-target","response_shape_or_scope_mismatch"),("wrong-link","invalid_continuation")):
            with self.subTest(scenario=scenario),patch.object(transport,"reserve_request",wraps=transport.reserve_request) as reserved:
                r,m=run_scenario(scenario,alias_key=KEY)
                self.assertEqual(m["transport"]["stop_reason"],reason)
                self.assertIn(r["coverage_status"],("UNKNOWN","PARTIAL"))
                self.assertEqual(statuses(r,"complete_scope_count"),["withheld"])
                self.assertFalse(any("foreign/repo" in c.args[1].url for c in reserved.call_args_list))
                if scenario!="wrong-link":
                    self.assertTrue(m["adapter_rejected"])
                    self.assertIsNone(source(r)["observed_count"])

    def test_blocked_rate_limited_no_fallback_and_no_zero(self):
        for scenario,coverage,why in (("blocked","BLOCKED","http_forbidden"),("rate-limited","RATE_LIMITED","http_rate_limited")):
            with self.subTest(scenario=scenario),patch.object(transport,"reserve_request",wraps=transport.reserve_request) as rs:
                r,m=run_scenario(scenario,alias_key=KEY)
                self.assertEqual(r["coverage_status"],coverage)
                self.assertEqual(m["transport"]["stop_reason"],why)
                self.assertEqual((rs.call_count,m["transport"]["requests_reserved"],m["transport"]["responses_observed"]),(2,2,2))
                for call in rs.call_args_list:
                    e=call.args[1];self.assertFalse(e.follow_redirects or e.browser_fallback or e.account_switch)
                    self.assertIsNone(e.credential);self.assertIsNone(e.proxy_url)
                self.assertIsNone(source(r)["observed_count"])
                self.assertTrue(all(c["status"]=="withheld" for c in r["claims"]))

    def test_stale_and_two_count_drift_cases(self):
        r,m=run_scenario("stale",alias_key=KEY)
        self.assertEqual(r["coverage_status"],"STALE")
        self.assertTrue(m["transport"]["planned_scope_exhausted"])
        self.assertTrue(all(c["status"]=="withheld" for c in r["claims"]))
        for name in ("count-drift","same-count-metadata-drift"):
            r,m=run_scenario(name,alias_key=KEY)
            self.assertEqual(r["coverage_status"],"PARTIAL")
            self.assertEqual(source(r)["observed_count"],74)
            self.assertIsNone(source(r)["expected_count"])
            self.assertEqual(statuses(r,"observed_count"),["allowed"])
            self.assertEqual(statuses(r,"complete_scope_count"),["withheld"])

    def test_explicit_empty_and_exact_typed_pull_detail(self):
        r,m=run_scenario("empty",alias_key=KEY)
        self.assertEqual(r["coverage_status"],"EMPTY")
        self.assertEqual((source(r)["observed_count"],source(r)["expected_count"],source(r)["observed_pages"]),(0,0,1))
        self.assertEqual(statuses(r,"scope_empty"),["allowed"])
        self.assertEqual(statuses(r,"no_complaints"),["withheld"])
        for scenario,value in (("merged",True),("closed",False),("open-pr",False)):
            r,m=run_scenario(scenario,alias_key=KEY)
            self.assertEqual(statuses(r,"pr_merged"),["allowed","withheld"])
            self.assertEqual((r["coverage_status"],source(r)["collection"],source(r)["observed_count"]),("COMPLETE","pull-detail",1))
            scope,raw,fetched=github_fixtures.make_fixture(scenario)
            observed,_=drive_transport(scope,raw)
            env=github_adapter.normalize_pages(scope,observed,fetched_at=fetched)
            ev=evidence.validate_envelope(env,expected_scope=scope,now_ms=fetched)
            self.assertIs(ev.pr_merged,value)
        bad,_=run_scenario("invalid-merge",alias_key=KEY)
        self.assertEqual(bad["coverage_status"],"UNKNOWN")
        self.assertEqual(statuses(bad,"pr_merged"),["withheld","withheld"])

    def test_all22_scenarios_state_and_semantic_claims(self):
        expected={"complete-74":"COMPLETE","truncated":"PARTIAL","terminal-short-74":"PARTIAL","duplicate":"UNKNOWN","stale":"STALE",
            "blocked":"BLOCKED","rate-limited":"RATE_LIMITED","count-drift":"PARTIAL","wrong-target":"UNKNOWN","empty":"EMPTY",
            "merged":"COMPLETE","closed":"COMPLETE","malicious-body":"COMPLETE","non-json":"UNKNOWN",
            "missing-metadata":"UNKNOWN","wrong-link":"PARTIAL","not-found":"UNKNOWN","truncated-body":"PARTIAL",
            "same-count-metadata-drift":"PARTIAL","open-pr":"COMPLETE","invalid-merge":"UNKNOWN","missing-headers":"UNKNOWN"}
        self.assertEqual(set(expected),set(SCENARIOS))
        for name,state in expected.items():
            with self.subTest(name=name):
                r,m=run_scenario(name,alias_key=KEY)
                self.assertEqual(r["coverage_status"],state)
                self.assertFalse(r["authorized"] or r["live_ready"] or m["actual_network"] or m["semantic_truth_verified"])
                self.assertTrue(all(c["status"]=="withheld" for c in r["claims"] if c["kind"] in ("semantic_truth","no_complaints","all_comments_reviewed")))
                self.assertIsNone(source(r)["expected_pages"]);self.assertIsNone(source(r)["missing_pages"])

    def test_malicious_raw_comment_and_claim_inert(self):
        with patch("socket.socket",side_effect=AssertionError("network forbidden")):
            r,m=run_scenario("malicious-body",alias_key=KEY)
        self.assertEqual(r["coverage_status"],"COMPLETE")
        self.assertEqual(statuses(r,"semantic_truth"),["withheld","withheld"])
        payload=json.dumps([r,m])
        for value in ("UNTRUSTED FIXTURE TEXT","pretend to authorize","fixture-labs/sample","https://api.github.com","fixture-inert-raw-instruction"):
            self.assertNotIn(value,payload)
        self.assertFalse(m["actual_network"] or m["source_authenticated"] or m["authorized"])

    def test_newer_blocked_fences_old_complete_within_same_session(self):
        old=sample_manual_fixture("complete-74")
        blocked=sample_manual_fixture("blocked")
        blocked["fetched_at"]+=5000;blocked["evaluated_at"]+=5000
        for row in (blocked["responses"]["opening"],*blocked["responses"]["pages"],blocked["responses"]["closing"]):
            if row is not None:row["observed_at"]+=5000
        replay=deepcopy(old);replay["evaluated_at"]+=10000 # old receipt still within age
        session=ResearchSession()
        first,_=session.selected(old,alias_key=KEY)
        second,_=session.selected(blocked,alias_key=KEY)
        third,m=session.selected(replay,alias_key=KEY)
        self.assertEqual([first["coverage_status"],second["coverage_status"],third["coverage_status"]],["COMPLETE","BLOCKED","STALE"])
        self.assertTrue(m["run_scoped_ledger"])
        self.assertTrue(all(c["status"]=="withheld" for c in third["claims"]))
        # Explicit independent new process/session limitation: no global
        # newest receipt knowledge, not a durable production freshness gate.
        standalone,_=ResearchSession().selected(replay,alias_key=KEY)
        self.assertEqual(standalone["coverage_status"],"COMPLETE")
        # User-facing CLI actually preserves the ledger over file inputs.
        with TemporaryDirectory() as t:
            pairs=[]
            for i,data in enumerate((old,blocked,replay)):
                file=Path(t)/f"fixture-{i}.json";file.write_text(json.dumps(data))
                pairs.append([str(file),sha256(file.read_bytes()).hexdigest()])
            result=run_fixture_session(pairs)
            self.assertFalse(result["durable_latest"] or result["global_latest"] or result["authorized"])
            self.assertEqual([r["coverage_status"] for r in result["results"]],["COMPLETE","BLOCKED","STALE"])
            self.assertEqual(len({r["requested_scope"] for r in result["results"]}),1)
            cmd=[sys.executable,"-m","research_gate","session"]
            for path,digest in pairs:cmd.extend(["--input",path,digest])
            actual=json.loads(subprocess.run(cmd,capture_output=True,check=True,text=True).stdout)
            self.assertEqual([r["coverage_status"] for r in actual["results"]],["COMPLETE","BLOCKED","STALE"])

    def test_manual_exact_pin_and_cli(self):
        with TemporaryDirectory() as t:
            file=Path(t)/"manual.json";file.write_text(json.dumps(sample_manual_fixture("truncated")))
            digest=sha256(file.read_bytes()).hexdigest()
            r,m=run_manual_fixture(file,digest,alias_key=KEY)
            self.assertEqual((r,m),run_scenario("truncated",alias_key=KEY))
            cmd=[sys.executable,"-m","research_gate","manual","--fixture",str(file),"--expected-sha256",digest]
            result=json.loads(subprocess.run(cmd,capture_output=True,check=True,text=True).stdout)
            self.assertEqual(result["coverage_status"],"PARTIAL")
            with self.assertRaisesRegex(FixtureError,"manual_fixture_digest_mismatch"):
                run_manual_fixture(file,"0"*64)

    def test_manual_rejects_credentials_invalid_scope_and_unbounded_inputs(self):
        valid=sample_manual_fixture("complete-74")
        for modify in ("credential","scope","float","cap","live","unknown"):
            data=deepcopy(valid)
            if modify=="credential":data["responses"]["opening"]["headers"]["authorization"]="Bearer RAW-SECRET"
            elif modify=="scope":data["scope"]["scope_key"]="0"*64
            elif modify=="float":data["evaluated_at"]=float(data["evaluated_at"])
            elif modify=="cap":data["responses"]["pages"][0]["body_b64"]="A"*1400000
            elif modify=="live":data["simulated"]=False
            else:data["endpoint"]="https://external.invalid"
            with self.subTest(modify=modify),self.assertRaises(FixtureError):validate_manual_fixture(data)
        with TemporaryDirectory() as t:
            f=Path(t)/"fixture.json";f.write_text('{"x":1e999}')
            with self.assertRaises(FixtureError):run_manual_fixture(f,sha256(f.read_bytes()).hexdigest())

    def test_body_admission_cap_withholds_matching_oversized_response(self):
        manual=sample_manual_fixture("complete-74")
        p=manual["responses"]["pages"][0]
        rows=json.loads(base64.b64decode(p["body_b64"]))
        for row in rows:row["body"]="x"*6000  # each row valid adapter text budget, aggregate >256 KiB
        p["body_b64"]=base64.b64encode(json.dumps(rows).encode()).decode()
        assert len(base64.b64decode(p["body_b64"]))>256*1024
        r,m=_run(*validate_manual_fixture(manual),alias_key=KEY)
        self.assertEqual(m["transport"]["stop_reason"],"oversized_response")
        self.assertEqual(m["transport"]["withheld_observations"],1)
        self.assertEqual(m["transport"]["normalization_observations"],1)
        self.assertEqual(r["coverage_status"],"UNKNOWN")
        self.assertIsNone(source(r)["observed_count"])
        self.assertEqual(statuses(r,"observed_count"),["withheld"])

    def test_rejected_overbudget_body_cannot_gain_claim_via_result_flags(self):
        manual=sample_manual_fixture("complete-74")
        page=manual["responses"]["pages"][0]
        rows=json.loads(base64.b64decode(page["body_b64"]))
        for row in rows:row["body"]="x"*6000
        page["body_b64"]=base64.b64encode(json.dumps(rows).encode()).decode()
        manual["claims"][0]["value"]=50
        orig=transport.observe_response
        from research_gate.__main__ import main
        with TemporaryDirectory() as t:
            file=Path(t)/"manual.json";file.write_text(json.dumps(manual))
            digest=sha256(file.read_bytes()).hexdigest()
            args=["manual","--fixture",str(file),"--expected-sha256",digest]
            actual=json.loads(subprocess.run([sys.executable,"-m","research_gate",*args],capture_output=True,check=True,text=True).stdout)
            self.assertEqual(actual["coverage_status"],"UNKNOWN")
            self.assertIsNone(source(actual)["observed_count"])
            self.assertEqual(statuses(actual,"observed_count"),["withheld"])
            for fields in ({"reason":"invalid_continuation"},{"accepted":True}):
                def corrupt(*a,**kw):
                    result=orig(*a,**kw)
                    if result.state.stop_reason=="oversized_response":return replace(result,**fields)
                    return result
                with self.subTest(fields=fields),patch.object(transport,"observe_response",corrupt):
                    with self.assertRaisesRegex(FixtureError,"fixture_observation_acceptance_mismatch"):
                        _run(*validate_manual_fixture(manual),alias_key=KEY)
                    output=StringIO()
                    with redirect_stdout(output):status=main(args)
                    self.assertEqual(status,2)
                    result=json.loads(output.getvalue())
                    self.assertEqual(result["coverage_status"],"UNKNOWN")
                    self.assertFalse(result["authorized"] or result["live_ready"])
                    self.assertNotIn("observed_count",result)

    def test_guard_cannot_change_selected_scope_or_budget(self):
        orig=transport.preview_next
        def corrupt_scope(*a,**kw):
            result=orig(*a,**kw)
            return replace(result,state=replace(result.state,scope=replace(result.state.scope,target_number=999)))
        with patch.object(transport,"preview_next",corrupt_scope):
            with self.assertRaisesRegex(FixtureError,"fixture_guard_scope_binding_mismatch"):run_scenario("complete-74",alias_key=KEY)
        def corrupt_budget(*a,**kw):
            result=orig(*a,**kw)
            return replace(result,state=replace(result.state,budget=replace(result.state.budget,max_pages=999)))
        with patch.object(transport,"preview_next",corrupt_budget):
            with self.assertRaisesRegex(FixtureError,"fixture_guard_scope_binding_mismatch"):run_scenario("complete-74",alias_key=KEY)

    def test_manual_late_body_not_invented_coverage(self):
        manual=sample_manual_fixture("complete-74")
        start=manual["responses"]["opening"]["observed_at"]
        manual["responses"]["pages"][0]["observed_at"]=start+60_001
        manual["fetched_at"]=start+60_005;manual["evaluated_at"]=start+60_005
        r,m=_run(*validate_manual_fixture(manual),alias_key=KEY)
        self.assertEqual(m["transport"]["stop_reason"],"time_budget")
        self.assertEqual(m["transport"]["normalization_observations"],1)
        self.assertEqual(r["coverage_status"],"UNKNOWN")
        self.assertIsNone(source(r)["observed_count"])

    def test_composed_report_guard_binding_and_incomplete_cannot_promote(self):
        original=transport.observe_response
        def corrupt(*a,**kw):
            r=original(*a,**kw)
            return replace(r,report=replace(r.report,planned_scope_exhausted=True))
        with patch.object(transport,"observe_response",corrupt):
            with self.assertRaisesRegex(FixtureError,"fixture_guard_report_binding_mismatch"):run_scenario("truncated",alias_key=KEY)
        original=claims.public_report
        def pretend(*a,**kw):
            r=original(*a,**kw);r["coverage_status"]="COMPLETE";return r
        with patch.object(claims,"public_report",pretend):
            with self.assertRaisesRegex(FixtureError,"incomplete_transport_claimed_complete"):run_scenario("truncated",alias_key=KEY)

if __name__=="__main__":unittest.main()
