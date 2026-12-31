import base64
import copy
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from research_gate.dashboard import (normalize_public_report,render_coverage_report,ReportError,STATES,STATIC)

KEY=b"V"*32
def alias(name,n):return name+":"+("%032x"%n)
SOURCE_REASONS={
 "COMPLETE":"coverage_complete","EMPTY":"scoped_empty_observed",
 "PARTIAL":"coverage_partial","BLOCKED":"coverage_blocked",
 "RATE_LIMITED":"coverage_rate_limited","STALE":"coverage_stale","UNKNOWN":"coverage_unknown",
}
def fixture(status="PARTIAL", *, pull=False, pull_comments=False):
 scope=alias("scope",1)
 exp,obs,gap,pages={"COMPLETE":(5,5,0,1),"EMPTY":(0,0,0,1),
                    "PARTIAL":(5,2,3,1),"BLOCKED":(None,None,None,0),
                    "RATE_LIMITED":(None,None,None,1),"STALE":(None,None,None,1),
                    "UNKNOWN":(None,None,None,None)}[status]
 if pull and status=="COMPLETE":exp,obs,gap=1,1,0
 r={"schema":"research-coverage.public-report.v1","mode":"offline_fixture",
    "live_ready":False,"authorized":False,"coverage_status":status,"requested_scope":scope,
    "sources":[{"source_alias":alias("source",2),"scope_alias":scope,"receipt_alias":alias("receipt",3),
        "collection":"pull-detail" if pull else "issue-comments","target_kind":"pull" if pull or pull_comments else "issue",
        "status":status,"expected_count":exp,"observed_count":obs,"missing_count":gap,
        "expected_pages":None,"observed_pages":pages,"missing_pages":None,"reason":SOURCE_REASONS[status],
        "reason_detail":{"COMPLETE":"selected_coverage_consistent","EMPTY":"selected_empty_fixture_endpoint","PARTIAL":"unfetched_continuation","BLOCKED":"http_blocked","RATE_LIMITED":"http_rate_limited","STALE":"stale_evidence","UNKNOWN":"page_outcome_unknown"}[status]}],
    "claims":[]}
 def claim(kind,allowed,reason):
  r["claims"].append({"claim_alias":alias("claim",10+len(r["claims"])),
                              "kind":kind,"status":"allowed" if allowed else "withheld","reason":reason})
 observed=status in ("PARTIAL","COMPLETE","EMPTY")
 claim("observed_count",observed,"scoped_observed_count" if observed else "current_verified_coverage_required")
 complete=status in ("COMPLETE","EMPTY")
 claim("all_scope_items_observed",complete,"scoped_all_items_observed" if complete else "complete_scope_required")
 claim("scope_empty",status=="EMPTY","scoped_empty_observed" if status=="EMPTY" else "scoped_empty_not_observed")
 claim("no_complaints",False,"unsupported_semantic_or_global_claim")
 claim("all_comments_reviewed",False,"unsupported_semantic_or_global_claim")
 if pull:claim("pr_merged",status=="COMPLETE","exact_pull_detail_merged_flag" if status=="COMPLETE" else "complete_pull_detail_required")
 return r

def embedded(html):
 return json.loads(re.search(r'<script id="coverage-model" type="application/json">(.*?)</script>',html,re.S)[1])

class DashboardTests(unittest.TestCase):
 def invalid(self,r):
  with self.assertRaises(ReportError):normalize_public_report(r,alias_key=KEY)
 def test_seven_status_distinct_no_empty_inference(self):
  for state in STATES:
   with self.subTest(state=state):
    r=fixture(state);m=normalize_public_report(r,alias_key=KEY)
    self.assertEqual(m["coverage_status"],state)
    s=m["sources"][0]
    self.assertEqual(s["expected_count"],r["sources"][0]["expected_count"])
    self.assertEqual(s["observed_count"],r["sources"][0]["observed_count"])
    self.assertIsNone(s["expected_pages"]);self.assertIsNone(s["missing_pages"])
    self.assertFalse(m["authorized"]);self.assertFalse(m["live_ready"])
    self.assertIn("Coverage ≠ truth",render_coverage_report(r,alias_key=KEY))
  r=fixture("PARTIAL");r["sources"][0].update(observed_count=8,missing_count=None)
  self.assertEqual(normalize_public_report(r,alias_key=KEY)["coverage_status"],"PARTIAL")
 def test_unknown_absent_source_requires_unknown_scope(self):
  r=fixture("UNKNOWN");r.update(requested_scope=None,sources=[])
  self.assertEqual(normalize_public_report(r,alias_key=KEY)["sources"],[])
  r["requested_scope"]=alias("scope",1);self.invalid(r)
  r=fixture("UNKNOWN");r["sources"][0]["scope_alias"]=alias("scope",99);self.invalid(r)
 def test_false_complete_empty_and_known_counts_denied(self):
  r=fixture("COMPLETE")
  for patch in [{"observed_count":4},{"missing_count":None},{"receipt_alias":None},{"expected_count":0},
                {"expected_pages":1},{"missing_pages":0},{"observed_count":True},{"expected_count":-1},
                {"expected_count":1_000_001},{"observed_pages":1.5}]:
   bad=copy.deepcopy(r);bad["sources"][0].update(patch);self.invalid(bad)
  r=fixture("EMPTY");r["sources"][0]["observed_count"]=1;self.invalid(r)
  r=fixture("BLOCKED");r["sources"][0].update(expected_count=0,observed_count=0,missing_count=0);self.invalid(r)
  r=fixture("PARTIAL");r["sources"][0]["missing_count"]=4;self.invalid(r)
  r=fixture("PARTIAL");r["sources"][0].update(observed_count=None,missing_count=None);self.invalid(r)
  r=fixture("PARTIAL");r["sources"][0].update(observed_count=1001,missing_count=None);self.invalid(r)
 def test_exact_collection_pair_and_observed_bounds(self):
  r=fixture("COMPLETE",pull_comments=True)
  model=normalize_public_report(r,alias_key=KEY)
  self.assertEqual(model["sources"][0]["collection"],"issue-comments")
  self.assertEqual(model["sources"][0]["target_kind"],"pull")
  for patch in [{"target_kind":"user"},{"collection":"custom/comments"},{"collection":"pull-detail","target_kind":"issue"}]:
   bad=copy.deepcopy(r);bad["sources"][0].update(patch);self.invalid(bad)
  for state in STATES:
   r=fixture(state);r["sources"][0]["observed_pages"]=21;self.invalid(r)
  r=fixture("PARTIAL");r["sources"][0].update(observed_count=1001,missing_count=None);self.invalid(r)
  r=fixture("COMPLETE",pull=True)
  self.assertEqual(normalize_public_report(r,alias_key=KEY)["sources"][0]["observed_count"],1)
  for patch in [{"expected_count":74,"observed_count":74},{"observed_pages":2},{"expected_count":2,"observed_count":2,"observed_pages":2}]:
   bad=copy.deepcopy(r);bad["sources"][0].update(patch);self.invalid(bad)
  self.invalid(fixture("EMPTY",pull=True))
  r=fixture("PARTIAL",pull=True);r["sources"][0].update(observed_count=2,expected_count=2,missing_count=0,observed_pages=1);self.invalid(r)
  r=fixture("PARTIAL",pull=True);r["sources"][0].update(observed_count=1,expected_count=2,missing_count=1,observed_pages=1)
  self.assertEqual(normalize_public_report(r,alias_key=KEY)["coverage_status"],"PARTIAL")
  r=fixture("COMPLETE",pull_comments=True);r["claims"].append({"claim_alias":alias("claim",99),"kind":"pr_merged","status":"allowed","reason":"exact_pull_detail_merged_flag"});self.invalid(r)
 def test_fixed_fixture_page_capacity_no_inferred_page_totals(self):
  for n in (74,1000):
   r=fixture("COMPLETE");r["sources"][0].update(expected_count=n,observed_count=n,missing_count=0,observed_pages=1)
   self.invalid(r)
  r=fixture("COMPLETE");r["sources"][0].update(expected_count=74,observed_count=74,missing_count=0,observed_pages=2)
  m=normalize_public_report(r,alias_key=KEY)
  self.assertEqual(m["coverage_status"],"COMPLETE")
  self.assertIsNone(m["sources"][0]["expected_pages"]);self.assertIsNone(m["sources"][0]["missing_pages"])
  r=fixture("EMPTY");r["sources"][0]["observed_pages"]=2;self.invalid(r)
  r=fixture("PARTIAL");r["sources"][0].update(expected_count=74,observed_count=50,missing_count=24,observed_pages=1)
  m=normalize_public_report(r,alias_key=KEY)
  self.assertEqual(m["coverage_status"],"PARTIAL");self.assertEqual(m["sources"][0]["missing_count"],24)
  self.assertIsNone(m["sources"][0]["expected_pages"]);self.assertIsNone(m["sources"][0]["missing_pages"])
  r["sources"][0].update(expected_count=None,observed_count=50,missing_count=None)
  self.assertEqual(normalize_public_report(r,alias_key=KEY)["coverage_status"],"PARTIAL")
  r["sources"][0]["observed_count"]=51;self.invalid(r)
  r=fixture("COMPLETE",pull_comments=True);r["sources"][0].update(expected_count=74,observed_count=74,missing_count=0,observed_pages=1)
  self.invalid(r)
 def test_reason_detail_closed_and_state_bound(self):
  r=fixture("PARTIAL");m=normalize_public_report(r,alias_key=KEY)
  self.assertIn("continuation was not fetched",m["sources"][0]["reason_detail_label"])
  for detail in ["stale_evidence","source access token xyz","<script>alert(1)</script>",{"reason":"raw"},37]:
   bad=copy.deepcopy(r);bad["sources"][0]["reason_detail"]=detail;self.invalid(bad)
  r["sources"][0]["reason_detail"]=None
  self.assertIsNone(normalize_public_report(r,alias_key=KEY)["sources"][0]["reason_detail_label"])
 def test_claims_fail_closed(self):
  r=fixture("PARTIAL")
  for patch in [
   {"kind":"global","status":"allowed","reason":"scoped_observed_count"},
   {"kind":"scope_empty","status":"allowed","reason":"scoped_empty_observed"},
   {"kind":"pr_merged","status":"allowed","reason":"exact_pull_detail_merged_flag"},
   {"kind":"all_scope_items_observed","status":"allowed","reason":"scoped_all_items_observed"},
   {"kind":"observed_count","status":"allowed","reason":"scoped_empty_observed"},
   {"kind":"x/secret","status":"withheld","reason":"unsupported_claim_kind"},
   {"kind":"observed_item_ids","status":"allowed","reason":"scoped_observed_item_ids","value":["private"]}]:
   bad=copy.deepcopy(r);bad["claims"][0].update(patch);self.invalid(bad)
  m=normalize_public_report(fixture("COMPLETE",pull=True),alias_key=KEY)
  self.assertTrue(any(x["kind_label"]=="Explicit recorded merge field" and x["status"]=="allowed" for x in m["claims"]))
 def test_alias_and_scope_privacy(self):
  r=fixture("COMPLETE");h=render_coverage_report(r,alias_key=KEY);m=embedded(h)
  for s in r["sources"]:
   for k in ("source_alias","scope_alias","receipt_alias"):self.assertNotIn(s[k],h)
  for c in r["claims"]:self.assertNotIn(c["claim_alias"],h)
  self.assertEqual(m["requested_scope"],m["sources"][0]["scope_alias"])
  self.assertNotEqual(embedded(render_coverage_report(r,alias_key=b"Q"*32))["requested_scope"],m["requested_scope"])
  for k,v in [("source_alias","source:12345:secret"),("source_alias","/path/to/repo"),("receipt_alias","</script><script>")]:
   bad=copy.deepcopy(r);bad["sources"][0][k]=v;self.invalid(bad)
  for key in ("comment","source_url","token","repo_id"):
   bad=copy.deepcopy(r);bad["sources"][0][key]="PRIVATE_SENTINEL";self.invalid(bad)
  for key in ("live_ready","authorized"):
   bad=copy.deepcopy(r);bad[key]=True;self.invalid(bad)
  with self.assertRaises(ReportError):normalize_public_report(r,alias_key=b"short")
 def test_offline_csp_and_touch_targets(self):
  r=fixture();h=render_coverage_report(r,alias_key=KEY)
  script=(STATIC/"coverage.js").read_text()
  hash=base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
  self.assertIn("script-src 'sha256-"+hash+"'",h)
  for flag in ("connect-src 'none'","img-src 'none'","form-action 'none'","object-src 'none'","frame-src 'none'"):
   self.assertIn(flag,h)
  self.assertNotIn("https://",h)
  self.assertIn("disabled>Live research unavailable",h)
  self.assertNotRegex(script,r"\b(fetch|WebSocket|XMLHttpRequest|eval)\s*\(|\binnerHTML\b")
  mobile=(STATIC/"coverage.css").read_text().split("@media(max-width:640px)",1)[1]
  self.assertRegex(mobile,r"\.filters button\{min-height:44px;min-width:44px;")
  self.assertIn("min-height:44px;min-width:44px",mobile)
 def test_production_dom_seven_states(self):
  if not shutil.which("node"):self.fail("Node is required for deterministic DOM validation")
  with tempfile.TemporaryDirectory() as d:
   f=Path(d)/"view.json";harness=Path(__file__).with_name("coverage_dom_harness.js")
   for status,kwargs in [(x,{}) for x in sorted(STATES)]+[("COMPLETE",{"pull_comments":True}),("COMPLETE",{"pull":True})]:
    f.write_text(json.dumps(normalize_public_report(fixture(status,**kwargs),alias_key=KEY)))
    result=subprocess.run(["node",str(harness),str(f),str(STATIC/"coverage.js")],capture_output=True,text=True)
    self.assertEqual(result.returncode,0,result.stderr);self.assertIn("DOM_FIXTURE_OK "+status,result.stdout)
 def test_session_chronology_limit_visible(self):
  html=(STATIC/"coverage.html").read_text()
  self.assertIn("chronology covers validated observations of the same scope only",html)
  self.assertIn("Invalid or unbound attempts do not replace a prior valid receipt",html)
  self.assertIn("No global or restart history is established",html)

 def test_cli_fresh_path_and_error(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);src=p/"report.json";out=p/"report.html"
   src.write_text(json.dumps(fixture()))
   cmd=[sys.executable,"-m","research_gate.dashboard","--report",str(src),"--output",str(out)]
   self.assertEqual(subprocess.run(cmd,capture_output=True).returncode,0)
   original=out.read_bytes();self.assertEqual(subprocess.run(cmd,capture_output=True).returncode,2)
   self.assertEqual(out.read_bytes(),original)
   for invalid in ['{"schema":"x","schema":"y"}','{"schema": NaN}','{"schema": "PRIVATE_SENTINEL"}']:
    src.write_text(invalid);res=subprocess.run(cmd[:-1]+[str(p/"bad.html")],capture_output=True)
    self.assertEqual(res.returncode,2);self.assertNotIn(b"PRIVATE_SENTINEL",res.stderr);self.assertFalse((p/"bad.html").exists())
if __name__=="__main__":unittest.main()
