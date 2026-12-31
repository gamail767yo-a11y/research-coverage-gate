import copy
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from research_gate import evidence,matrix
from research_gate.github_fixtures import START
from research_gate.scenario import sample_manual_fixture,FixtureError

def fixture_source(repo,num,case=None,kind="issue",coll="issue-comments"):
    return {"scope":evidence.make_scope(repo,kind,num,coll),"observations":[] if case is None else [{"kind":"builtin","scenario":case}]}

class MatrixTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=pathlib.Path(self.temp.name)
    def write(self,name,obj):
        p=self.root/name
        b=json.dumps(obj,sort_keys=True).encode();p.write_bytes(b)
        return p,hashlib.sha256(b).hexdigest()
    def run_plan(self,plan):
        p,h=self.write("plan.json",plan)
        return matrix.run_plan(p,h)
    def manual(self,name,obj):
        _,h=self.write(name,obj)
        return {"kind":"manual","filename":name,"sha256":h}
    def test_actual_demo_matrix_deterministic(self):
        p=matrix.demo_plan()
        a=self.run_plan(p);b=self.run_plan(p)
        self.assertEqual(a,b)
        self.assertEqual([r["status"] for r in a["sources"]],["COMPLETE","PARTIAL","BLOCKED","MISSING","EMPTY"])
        self.assertEqual((a["covered_source_count"],a["incomplete_source_count"]),(2,3))
        self.assertEqual(a["overall_status"],"INCOMPLETE")
        self.assertEqual(a["sources"][1]["missing_count"],24)
        self.assertEqual([r["source_slot"] for r in a["missing_sources"]],["S02","S03","S04"])
        self.assertTrue(a["plan_file_sha256_verified"]);self.assertFalse(a["global_coverage"])
        encoded=json.dumps(a)+matrix.render_matrix(a)
        for x in ("fixture-alpha","fixture-beta","scope_key","body_sha256","Synthetic comment"):
            self.assertNotIn(x,encoded)
    def test_truncated_unknown_gap_is_not_invented(self):
        p=matrix.make_plan([fixture_source("fixture-truncated/demo",1,"truncated")],evaluation_ms=START+4000)
        r=self.run_plan(p)["sources"][0]
        self.assertEqual(r["status"],"PARTIAL");self.assertEqual(r["observed_count"],50)
        self.assertIsNone(r["expected_count"]);self.assertIsNone(r["missing_count"])
    def test_every_selected_complete_or_empty(self):
        p=matrix.make_plan([fixture_source("fixture-one/demo",1,"complete-74"),
                            fixture_source("fixture-two/demo",2,"empty"),
                            fixture_source("fixture-pr/demo",3,"merged","pull","pull-detail")],evaluation_ms=START+4000)
        r=self.run_plan(p)
        self.assertEqual(r["overall_status"],"COMPLETE");self.assertEqual(r["covered_source_count"],3)
        self.assertFalse(r["global_coverage"]);self.assertFalse(r["semantic_truth_verified"])
        self.assertEqual(r["missing_sources"],[])
    def test_missing_is_not_empty(self):
        p=matrix.make_plan([fixture_source("fixture-x/demo",1)],evaluation_ms=START+4000)
        x=self.run_plan(p)["sources"][0]
        self.assertEqual(x["status"],"MISSING");self.assertIsNone(x["observed_count"])
    def test_independent_scope_freshness_same_plan_time(self):
        p=matrix.make_plan([fixture_source("fixture-a/demo",1,"stale"),
                            fixture_source("fixture-b/demo",2,"complete-74")],evaluation_ms=START+4000)
        self.assertEqual([x["status"] for x in self.run_plan(p)["sources"]],["STALE","COMPLETE"])
    def test_old_complete_newer_blocked_old_replay(self):
        base=pathlib.Path(__file__).resolve().parents[1]/"qa"/"fixtures"
        items=[];scope=None
        for name in ("session-1-old-complete.json","session-2-newer-blocked.json","session-3-old-replay.json"):
            packet=json.loads((base/name).read_bytes());scope=packet["scope"];items.append(self.manual(name,packet))
        p=matrix.make_plan([{"scope":scope,"observations":items},fixture_source("fixture-other/demo",7,"complete-74")],
                            evaluation_ms=START+14000)
        r=self.run_plan(p)
        self.assertEqual([x["status"] for x in r["sources"]],["STALE","COMPLETE"])
        self.assertEqual(r["sources"][0]["observations_processed"],3)
        self.assertEqual(r["overall_status"],"INCOMPLETE")
    def test_unrecognized_receipt_fences_equal_completion_but_strict_newer_recovers(self):
        a=fixture_source("fixture-unknown/demo",1,"wrong-target")
        a["observations"].append({"kind":"builtin","scenario":"complete-74"})
        r=self.run_plan(matrix.make_plan([a],evaluation_ms=START+4000))
        self.assertEqual(r["sources"][0]["status"],"UNKNOWN");self.assertEqual(r["sources"][0]["reason"],"unresolved_newer_observation")
        obj=sample_manual_fixture("complete-74",scope=a["scope"])
        obj["fetched_at"]+=5000;obj["evaluated_at"]+=5000
        raw=obj["responses"]
        for row in (raw["opening"],*raw["pages"],raw["closing"]):row["observed_at"]+=5000
        a["observations"].append(self.manual("newer.json",obj))
        r=self.run_plan(matrix.make_plan([a],evaluation_ms=START+9000))
        self.assertEqual(r["sources"][0]["status"],"COMPLETE")
    def test_scope_mismatch_never_reuses_prior_complete(self):
        source=fixture_source("fixture-selected/demo",1,"complete-74")
        foreign=sample_manual_fixture("complete-74")
        source["observations"].append(self.manual("foreign.json",foreign))
        p=matrix.make_plan([source],evaluation_ms=START+4000);r=self.run_plan(p)
        self.assertEqual(r["sources"][0]["status"],"UNKNOWN")
        self.assertEqual(r["sources"][0]["reason"],"selected_scope_mismatch")
        self.assertIsNone(r["sources"][0]["observed_count"])
    def test_evaluation_clock_rollback_withholds(self):
        source=fixture_source("fixture-clock/demo",1,"complete-74")
        packet=sample_manual_fixture("complete-74",scope=source["scope"])
        packet["evaluated_at"]-=1
        source["observations"].append(self.manual("badclock.json",packet))
        r=self.run_plan(matrix.make_plan([source],evaluation_ms=START+4000))
        self.assertEqual(r["sources"][0]["reason"],"observation_clock_mismatch")
        self.assertNotEqual(r["overall_status"],"COMPLETE")
    def test_pin_and_canonical_digest_tamper(self):
        p,h=self.write("plan.json",matrix.demo_plan())
        with self.assertRaises(FixtureError):matrix.run_plan(p,"0"*64)
        bad=matrix.demo_plan();bad["evaluation_ms"]+=1
        p,h=self.write("plan.json",bad)
        with self.assertRaisesRegex(matrix.MatrixError,"matrix_plan_digest_mismatch"):matrix.run_plan(p,h)
    def test_duplicate_scope_and_path_escape_rejected(self):
        a=fixture_source("fixture-dup/demo",1,"empty")
        with self.assertRaisesRegex(matrix.MatrixError,"duplicate_matrix_scope"):matrix.make_plan([a,a],evaluation_ms=START)
        a["observations"]=[{"kind":"manual","filename":"../secret.json","sha256":"0"*64}]
        with self.assertRaises(matrix.MatrixError):matrix.make_plan([a],evaluation_ms=START)
    def test_builtin_namespace_and_kind_enforced(self):
        with self.assertRaises(matrix.MatrixError):matrix.make_plan([fixture_source("real/repo",1,"empty")],evaluation_ms=START)
        with self.assertRaises(matrix.MatrixError):matrix.make_plan([fixture_source("fixture-a/demo",1,"merged")],evaluation_ms=START)
    def test_missing_file_and_symlink_never_complete(self):
        a=fixture_source("fixture-a/demo",1)
        a["observations"]=[{"kind":"manual","filename":"unknown.json","sha256":"0"*64}]
        r=self.run_plan(matrix.make_plan([a],evaluation_ms=START))
        self.assertEqual(r["sources"][0]["status"],"MISSING")
        packet=sample_manual_fixture("empty",scope=a["scope"]);obs=self.manual("selected.json",packet)
        (self.root/"alias.json").symlink_to(self.root/"selected.json")
        a["observations"]=[{**obs,"filename":"alias.json"}]
        r=self.run_plan(matrix.make_plan([a],evaluation_ms=START+4000))
        self.assertEqual(r["sources"][0]["status"],"UNKNOWN")
    def test_manual_digest_mismatch_and_budget(self):
        a=fixture_source("fixture-a/demo",1)
        obs=self.manual("selected.json",sample_manual_fixture("empty",scope=a["scope"]))
        a["observations"]=[{**obs,"sha256":"0"*64}]
        r=self.run_plan(matrix.make_plan([a],evaluation_ms=START+4000))
        self.assertEqual(r["sources"][0]["reason"],"invalid_selected_input")
        a["observations"]=[obs]
        with patch.object(matrix,"MAX_TOTAL_INPUT_BYTES",10):
            r=self.run_plan(matrix.make_plan([a],evaluation_ms=START+4000))
        self.assertEqual(r["sources"][0]["reason"],"input_budget")
    def test_forged_complete_dashboard_rejected(self):
        r=self.run_plan(matrix.demo_plan());r["overall_status"]="COMPLETE"
        with self.assertRaises(matrix.MatrixError):matrix.render_matrix(r)
        r=self.run_plan(matrix.demo_plan());r["sources"][3]["observed_count"]=0
        with self.assertRaises(matrix.MatrixError):matrix.render_matrix(r)
    def test_impossible_page_capacity_unavailable_counts_empty_pull_defended(self):
        r=self.run_plan(matrix.demo_plan());rows=r["sources"]
        rows[0]["observed_pages"]=1
        with self.assertRaisesRegex(matrix.MatrixError,"impossible_matrix_page_capacity"):
            matrix.render_matrix(matrix._summary(rows,True,r["evaluation_ms"],r["max_age_ms"]))
        r=self.run_plan(matrix.demo_plan());rows=r["sources"]
        rows[0].update(status="STALE",next_step="refresh_selected_scope")
        with self.assertRaisesRegex(matrix.MatrixError,"unavailable_matrix_item_counts"):
            matrix.render_matrix(matrix._summary(rows,True,r["evaluation_ms"],r["max_age_ms"]))
        r=self.run_plan(matrix.demo_plan());rows=r["sources"]
        rows[4].update(target_kind="pull",collection="pull-detail")
        with self.assertRaisesRegex(matrix.MatrixError,"invalid_matrix_pull_detail"):
            matrix.render_matrix(matrix._summary(rows,True,r["evaluation_ms"],r["max_age_ms"]))
        r=self.run_plan(matrix.demo_plan());rows=r["sources"]
        rows[0]["observed_pages"]=3
        with self.assertRaisesRegex(matrix.MatrixError,"impossible_matrix_complete_page_count"):
            matrix.render_matrix(matrix._summary(rows,True,r["evaluation_ms"],r["max_age_ms"]))
    def test_cli_exact_matrix_plan_and_html(self):
        root=pathlib.Path(__file__).resolve().parents[1]
        a=subprocess.run([sys.executable,"-m","research_gate","matrix-demo-plan"],cwd=root,check=True,capture_output=True)
        p=self.root/"generated.json";p.write_bytes(a.stdout);h=hashlib.sha256(a.stdout).hexdigest()
        cmd=[sys.executable,"-m","research_gate","matrix-run","--plan",str(p),"--expected-sha256",h]
        b=subprocess.run(cmd,cwd=root,check=True,capture_output=True)
        self.assertEqual(json.loads(b.stdout)["overall_status"],"INCOMPLETE")
        c=subprocess.run(cmd+["--html"],cwd=root,check=True,capture_output=True)
        self.assertIn(b"Missing or incomplete sources",c.stdout);self.assertNotIn(b"<script",c.stdout)
