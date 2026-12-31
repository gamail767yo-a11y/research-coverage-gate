"""Clean-room synthetic REST-shaped fixture tests; no live network."""
import base64
import hashlib
import json
import subprocess
import sys
import unittest
from copy import deepcopy
from research_gate.github_adapter import (AdapterError,normalize_pages,make_scope,metadata_url,page_url,
    MAX_PAGES,MAX_RESPONSE_BYTES,MAX_BATCH_BYTES,PAGE_SIZE,SCHEMA,_data)
from research_gate.github_fixtures import FIXTURE_NAMES,make_fixture,body_b64

def decode(r):return json.loads(base64.b64decode(r["body_b64"]))
def rebody(r,o):r["body_b64"]=body_b64(o)
def canon(obj):return json.dumps(obj,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")
def digest(obj):return hashlib.sha256(canon(obj)).hexdigest()

class AdapterTests(unittest.TestCase):
    def valid(self):return make_fixture("complete-74")
    def fixture(self,name):return normalize_pages(*make_fixture(name))

    def test_complete_exact_74_and_integrity(self):
        s,r,t=self.valid();o=normalize_pages(s,r,t)
        self.assertEqual((o["schema"],o["simulated"],o["terminal"]),(SCHEMA,True,"complete"))
        self.assertEqual((o["expected_count_start"],o["expected_count_end"]),(74,74))
        self.assertEqual([p["request_page"] for p in o["pages"]],[1,2])
        self.assertEqual([p["next_page"] for p in o["pages"]],[2,None])
        self.assertEqual([len(p["item_ids"]) for p in o["pages"]],[50,24])
        self.assertTrue(all(p["continuation_known"] for p in o["pages"]))
        self.assertEqual([i for p in o["pages"] for i in p["item_ids"]],list(range(1001,1075)))
        self.assertEqual(o["scope"]["scope_key"],digest({k:v for k,v in s.items() if k!="scope_key"}))
        for p,raw in zip(o["pages"],r["pages"]):
            self.assertEqual(p["body_sha256"],hashlib.sha256(base64.b64decode(raw["body_b64"])).hexdigest())
            self.assertEqual(p["page_sha256"],digest({k:v for k,v in p.items() if k!="page_sha256"}))
        self.assertEqual(o["envelope_sha256"],digest({k:v for k,v in o.items() if k!="envelope_sha256"}))
        self.assertEqual(o["opening_sha256"],o["closing_sha256"])
        self.assertEqual(o["pages"][-1]["records"][-1]["author_association"],"OWNER")
        self.assertEqual(o,normalize_pages(s,r,t))

    def test_partial_without_false_empty(self):
        for name,observed in (("truncated",50),("wrong-link",50),("count-drift",74),
            ("same-count-metadata-drift",74),("missing-metadata",74),("truncated-body",50)):
            with self.subTest(name=name):
                o=self.fixture(name);self.assertEqual(o["terminal"],"partial")
                self.assertEqual(sum(len(p["item_ids"]) for p in o["pages"]),observed)
        self.assertIsNone(self.fixture("truncated-body")["pages"][-1]["body_sha256"])
        self.assertFalse(self.fixture("wrong-link")["pages"][0]["continuation_known"])
        self.assertEqual(self.fixture("same-count-metadata-drift")["expected_count_end"],74)
        self.assertNotEqual(self.fixture("same-count-metadata-drift")["opening_sha256"],self.fixture("same-count-metadata-drift")["closing_sha256"])

    def test_malformed_metadata_retains_only_observation_and_raw_hash(self):
        s,r,t=self.valid()
        x=decode(r["opening"]);del x["comments"];rebody(r["opening"],x)
        o=normalize_pages(s,r,t)
        self.assertEqual(o["terminal"],"partial")
        self.assertIsNone(o["expected_count_start"])
        self.assertEqual(o["opening_observed_at"],r["opening"]["observed_at"])
        self.assertEqual(o["opening_sha256"],hashlib.sha256(base64.b64decode(r["opening"]["body_b64"])).hexdigest())
        self.assertEqual(o["expected_count_end"],74)
        self.assertIsNone(o["pr_merged"])

    def test_true_bounded_empty_requires_two_counts_and_page(self):
        s,r,t=make_fixture("empty");o=normalize_pages(s,r,t)
        self.assertEqual((o["terminal"],o["expected_count_start"],o["expected_count_end"]),("empty",0,0))
        self.assertEqual(o["pages"][0]["item_ids"],[])
        self.assertTrue(o["pages"][0]["continuation_known"])
        for missing in ("opening","closing"):
            x=deepcopy(r);x[missing]=None
            self.assertEqual(normalize_pages(s,x,t)["terminal"],"unknown")
        x=deepcopy(r);x["pages"]=[]
        self.assertEqual(normalize_pages(s,x,t)["terminal"],"unknown")

    def test_access_failure_not_empty(self):
        for name,expected in (("blocked","blocked"),("rate-limited","rate_limited"),("not-found","not_found"),("non-json","unknown"),("missing-headers","unknown")):
            o=self.fixture(name)
            self.assertEqual(o["terminal"],expected)
            self.assertEqual(o["pages"][0]["item_ids"],[])
            self.assertEqual(o["pages"][0]["records"],[])
            self.assertFalse(o["pages"][0]["continuation_known"])
        s,r,t=make_fixture("blocked")
        r["pages"][0]["headers"]["x-ratelimit-remaining"]="0"
        self.assertEqual(normalize_pages(s,r,t)["terminal"],"rate_limited")

    def test_explicit_pull_detail_merged_closed_open(self):
        for name,state,merged in (("merged","merged",True),("closed","closed_unmerged",False),("open-pr","open",False)):
            o=self.fixture(name)
            self.assertEqual((o["terminal"],o["pr_state"],o["pr_merged"]),("complete",state,merged))
            self.assertIs(type(o["pr_merged"]),bool)
            self.assertEqual(o["scope"]["collection"],"pull-detail")
            self.assertEqual((o["expected_count_start"],o["expected_count_end"]),(1,1))
            self.assertEqual(len(o["pages"][0]["item_ids"]),1)
        bad=self.fixture("invalid-merge")
        self.assertEqual((bad["terminal"],bad["pr_state"],bad["pr_merged"]),("unknown","unknown",None))
        s,r,t=make_fixture("merged");r["closing"]=None
        o=normalize_pages(s,r,t)
        self.assertNotEqual(o["terminal"],"complete");self.assertIsNone(o["pr_merged"])

    def test_no_pr_claim_from_issue_comments_scope(self):
        self.assertIsNone(self.fixture("complete-74")["pr_merged"])
        # Same selected PR, actual conversation comments only, must not give detail claim.
        s,_,t=make_fixture("merged")
        from research_gate.github_fixtures import _meta,_resp,_item,START
        scope=make_scope(s["repository"],"pull",s["target_number"],"issue-comments")
        m=_meta(scope,count=1,state="merged")
        r={"opening":_resp(metadata_url(scope),m,START),
           "pages":[_resp(page_url(scope,1),[_item(scope,1)],START+1000)],
           "closing":_resp(metadata_url(scope),m,START+3000)}
        o=normalize_pages(scope,r,t)
        self.assertEqual((o["terminal"],o["pr_state"]),("complete","merged"))
        self.assertIsNone(o["pr_merged"])

    def test_pr_state_nonboolean_inconsistent_timestamps_metadata_drift(self):
        for key,val in (("merged",1),("merged","true"),("merged_at",None),("state","open"),("closed_at",None)):
            s,r,t=make_fixture("merged")
            for cap in (r["opening"],r["pages"][0],r["closing"]):
                x=decode(cap);x[key]=val;rebody(cap,x)
            o=normalize_pages(s,r,t)
            self.assertNotEqual(o["terminal"],"complete");self.assertIsNone(o["pr_merged"])
        s,r,t=make_fixture("merged")
        x=decode(r["pages"][0]);x["number"]=18;rebody(r["pages"][0],x)
        with self.assertRaisesRegex(AdapterError,"metadata_number_mismatch"):normalize_pages(s,r,t)

    def test_pull_close_and_merge_cannot_postdate_observed_update(self):
        for name in ("merged","closed"):
            s,r,t=make_fixture(name)
            for cap in (r["opening"],r["pages"][0],r["closing"]):
                x=decode(cap);x["closed_at"]="2026-12-28T09:00:00Z"
                if name=="merged":x["merged_at"]="2026-12-28T09:00:00Z"
                rebody(cap,x)
            o=normalize_pages(s,r,t)
            self.assertEqual((o["terminal"],o["pr_state"],o["pr_merged"]),("unknown","unknown",None))

    def test_wrong_scope_and_duplicate_reject_precisely(self):
        for name,code in (("wrong-target","comment_target_mismatch"),("duplicate","duplicate_or_reordered_item_ids")):
            with self.assertRaisesRegex(AdapterError,code):self.fixture(name)
        s,r,t=self.valid();r["pages"][0]["request_url"]=r["pages"][0]["request_url"].replace("fixture-labs/sample","other/repo")
        with self.assertRaises(AdapterError):normalize_pages(s,r,t)
        s,r,t=self.valid();x=decode(r["closing"]);x["id"]=123;rebody(r["closing"],x)
        with self.assertRaisesRegex(AdapterError,"metadata_identity_changed"):normalize_pages(s,r,t)

    def test_scope_canonical_and_no_arbitrary_urls(self):
        self.assertEqual(make_scope("Fixture-Labs/Sample","issue",17),make_scope("fixture-labs/sample","issue",17))
        for repo in ("../test","bad/..","x/y/z","x/y?","https://host","-x/y","x/"):
            with self.assertRaises(AdapterError):make_scope(repo,"issue",17)
        for kind,num,c in (("issue",True,"issue-comments"),("other",1,"issue-comments"),("issue",1,"pull-detail"),("pull",1,"arbitrary")):
            with self.assertRaises(AdapterError):make_scope("fixture-labs/sample",kind,num,c)
        s,r,t=self.valid()
        for mutate in (lambda x:x.replace("api.github.com","evil.example"),
                       lambda x:x.replace("https://","http://"),lambda x:x.replace("api.github.com","u@api.github.com"),
                       lambda x:x+"&token=fixture",lambda x:x.replace("page=1","page=2"),
                       lambda x:x.replace("per_page=50","per_page=100"),lambda x:x+"#frag"):
            v=deepcopy(r);v["pages"][0]["request_url"]=mutate(v["pages"][0]["request_url"])
            with self.assertRaises(AdapterError):normalize_pages(s,v,t)
        s["scope_key"]="0"*64
        with self.assertRaises(AdapterError):normalize_pages(s,r,t)

    def test_no_unsafe_methods_credentials_or_full_payload_echo(self):
        s,r,t=self.valid()
        for changed in ({"method":"POST"},{"headers":{"authorization":"secret-test-only"}},
                        {"headers":{"set-cookie":"secret-test-only"}},{"request_url":"https://api.github.com@evil.example/private"}):
            v=deepcopy(r);v["pages"][0].update(changed)
            with self.assertRaises(AdapterError) as cm:normalize_pages(s,v,t)
            self.assertNotIn("secret-test-only",str(cm.exception))
        o=self.fixture("malicious-body");x=json.dumps(o)
        self.assertEqual(o["terminal"],"complete")
        self.assertNotIn("UNTRUSTED FIXTURE TEXT",x);self.assertNotIn("authorize changing a provider",x)
        self.assertNotIn("body_b64",x);self.assertNotIn("request_url",x);self.assertNotIn("headers",x)
        self.assertEqual(len(o["pages"][0]["records"][10]["body_sha256"]),64)

    def test_comment_malformed_unknown_not_partial_record_set(self):
        for key,val in (("id",True),("created_at","2027-01-01T00:00:00Z"),("updated_at","2026-12-01T00:00:00Z"),
                        ("author_association","NOT_A_ROLE"),("body",None)):
            s,r,t=self.valid();r["pages"]=r["pages"][:1]
            x=decode(r["pages"][0]);x[12][key]=val;rebody(r["pages"][0],x)
            o=normalize_pages(s,r,t)
            self.assertEqual(o["terminal"],"unknown")
            self.assertEqual(o["pages"][0]["records"],[])

    def test_duplicate_json_unexpected_shape_and_utf8_unknown(self):
        for raw in (b'{"a":1,"a":2}',b'{"message":"not comments"}',b'{"a":NaN}',b'\xff'):
            s,r,t=self.valid();r["pages"]=r["pages"][:1]
            r["pages"][0]["body_b64"]=base64.b64encode(raw).decode()
            o=normalize_pages(s,r,t)
            self.assertEqual(o["terminal"],"unknown")
            self.assertEqual(o["pages"][0]["body_sha256"],hashlib.sha256(raw).hexdigest())

    def test_nonfinite_ignored_json_field_not_silent_complete(self):
        s,r,t=self.valid();r["pages"]=r["pages"][:1]
        raw=base64.b64decode(r["pages"][0]["body_b64"]).replace(b'"id": 1001',b'"id": 1001, "fixture_ignored_nonfinite": 1e999',1)
        r["pages"][0]["body_b64"]=base64.b64encode(raw).decode()
        o=normalize_pages(s,r,t)
        self.assertEqual(o["terminal"],"unknown")
        self.assertEqual(o["pages"][0]["records"],[])
        self.assertEqual(o["pages"][0]["body_sha256"],hashlib.sha256(raw).hexdigest())

    def test_no_later_read_after_observed_access_failure(self):
        s,r,t=self.valid()
        for status in (401,403,404,429):
            x=deepcopy(r);x["opening"]["http_status"]=status
            with self.assertRaisesRegex(AdapterError,"unexpected_read_after_access_failure"):normalize_pages(s,x,t)
            x=deepcopy(r);x["pages"]=x["pages"][:1];x["pages"][0]["http_status"]=status
            with self.assertRaisesRegex(AdapterError,"unexpected_read_after_access_failure"):normalize_pages(s,x,t)

    def test_link_inconsistency_and_short_next_no_complete(self):
        s,r,t=self.valid()
        for link in ('<https://api.github.com/repos/fixture-labs/sample/issues/17/comments?page=3&per_page=50>; rel="next"',
                     '<https://api.github.com/repositories/2/issues/17/comments?page=2&per_page=50>; rel="next"',
                     '<https://api.github.com/repos/fixture-labs/sample/issues/17/comments?page=2&per_page=100>; rel="next"'):
            v=deepcopy(r);v["pages"]=v["pages"][:1];v["pages"][0]["headers"]["link"]=link
            o=normalize_pages(s,v,t)
            self.assertEqual(o["terminal"],"partial");self.assertFalse(o["pages"][0]["continuation_known"])
        v=deepcopy(r);v["pages"]=v["pages"][:1]
        x=decode(v["pages"][0]);rebody(v["pages"][0],x[:-1])
        self.assertFalse(normalize_pages(s,v,t)["pages"][0]["continuation_known"])

    def test_extra_page_after_terminal_and_reordered_time_rejected(self):
        s,r,t=self.valid()
        v=deepcopy(r);del v["pages"][0]["headers"]["link"]
        with self.assertRaisesRegex(AdapterError,"unexpected_page_after_terminal"):normalize_pages(s,v,t)
        v=deepcopy(r);v["pages"][1]["observed_at"]=v["pages"][0]["observed_at"]-1
        with self.assertRaisesRegex(AdapterError,"unordered_capture_time"):normalize_pages(s,v,t)
        v=deepcopy(r);v["closing"]["observed_at"]=t+1
        with self.assertRaisesRegex(AdapterError,"unordered_capture_time"):normalize_pages(s,v,t)
        with self.assertRaises(AdapterError):normalize_pages(s,r,True)

    def test_byte_and_page_budgets(self):
        s,r,t=self.valid()
        v=deepcopy(r);v["pages"]=[v["pages"][0]]*(MAX_PAGES+1)
        with self.assertRaisesRegex(AdapterError,"page_budget"):normalize_pages(s,v,t)
        v=deepcopy(r);v["pages"][0]["body_b64"]="A"*(4*((MAX_RESPONSE_BYTES+2)//3)+4)
        with self.assertRaisesRegex(AdapterError,"response_byte_budget"):normalize_pages(s,v,t)
        budget=[MAX_BATCH_BYTES]
        with self.assertRaisesRegex(AdapterError,"batch_byte_budget"):_data(r["pages"][0],budget=budget)

    def test_cli_real_entrypoint_all_fixtures(self):
        for name in FIXTURE_NAMES:
            p=subprocess.run([sys.executable,"-m","research_gate.github_adapter","--fixture",name],
                             capture_output=True,text=True,timeout=5)
            result=json.loads(p.stdout)
            self.assertEqual(result["simulated"],True)
            if name in ("wrong-target","duplicate"):
                self.assertEqual(p.returncode,2);self.assertTrue(result["rejected"])
            else:
                self.assertEqual(p.returncode,0);self.assertEqual(result,self.fixture(name))

if __name__=="__main__":unittest.main()
