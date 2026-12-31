"""All endpoint envelopes and response bytes invented; no network or credentials."""
from dataclasses import asdict,replace
import json
import random
import unittest

from research_gate.transport import (MAX_INT,MAX_PAGES,MAX_FRONTIER, Budget, GitHubScope,HNThreadScope,
    GuardInputError,RequestEnvelope,ResponseEnvelope,create_guard,preview_next,reserve_request,
    observe_response,inspect,stop_unavailable)

GH=GitHubScope("fixture-owner/fixture-repo","issue",42,per_page=2)
ISSUE="https://api.github.com/repos/fixture-owner/fixture-repo/issues/42"
COMMENTS=ISSUE+"/comments"
HN="https://hacker-news.firebaseio.com/v0/item/"


def data(v):return json.dumps(v,separators=(",",":")).encode()


def meta(scope=GH):
    kind="issues" if scope.target_kind=="issue" else "pulls"
    return {"number":scope.target_number,"comments":3,"url":f"https://api.github.com/repos/{scope.repository}/{kind}/{scope.target_number}"}


def comment(i,scope=GH):
    return {"id":i,"issue_url":f"https://api.github.com/repos/{scope.repository}/issues/{scope.target_number}",
            "url":f"https://api.github.com/repos/{scope.repository}/issues/comments/{i}","body":"fixture private-like content"}


def request(s,now=0):
    p=preview_next(s,now_ms=now)
    assert p.accepted,p.reason
    r=reserve_request(p.state,p.request,now_ms=now)
    assert r.accepted,r.reason
    return r


def response(r,body,now,**kw):
    return ResponseEnvelope(r.permit.request_sha256,r.permit.envelope.url,200,"application/json",data(body) if type(body) is not bytes else body,now,**kw)


def accept(r,body,now,**kw):return observe_response(r.state,response(r,body,now,**kw),now_ms=now)


def gh_comments(scope=GH,budget=Budget()):
    r=request(create_guard(scope,now_ms=0,budget=budget));a=accept(r,meta(scope),1)
    assert a.accepted,a.reason
    return a.state


def complete_gh(scope=GH):
    s=gh_comments(scope);r=request(s,1)
    nxt=f"https://api.github.com/repos/{scope.repository}/issues/{scope.target_number}/comments?page=2&per_page={scope.per_page}"
    a=accept(r,[comment(100,scope),comment(101,scope)],2,continuation_status="next",next_url=nxt)
    r=request(a.state,2);b=accept(r,[comment(102,scope)],3,continuation_status="end")
    r=request(b.state,3);return accept(r,meta(scope),4)


class TransportTests(unittest.TestCase):
    def test_exact_github_open_comments_close_and_private_report(self):
        r=complete_gh()
        self.assertTrue(r.accepted);self.assertEqual(r.report.stop_reason,"scope_exhausted")
        self.assertTrue(r.report.planned_scope_exhausted)
        self.assertEqual((r.report.requests_reserved,r.report.responses_observed,r.report.pages_accepted),(4,4,4))
        self.assertFalse(r.report.authorized);self.assertFalse(r.report.live_network)
        p=json.dumps(asdict(r.report));
        for secret in (GH.repository,ISSUE,"fixture private-like content","request_sha256","continuation_token"):
            self.assertNotIn(secret,p)
        self.assertFalse(preview_next(r.state,now_ms=5).accepted)

    def test_pull_detail_exact_collection_three_identical_metadata_routes(self):
        scope=GitHubScope("fixture-owner/fixture-repo","pull",42,collection="pull-detail")
        s=create_guard(scope,now_ms=0);stages=[]
        for n in range(3):
            r=request(s,n);stages.append(r.permit.continuation.stage)
            self.assertEqual(r.permit.envelope.url,"https://api.github.com/repos/fixture-owner/fixture-repo/pulls/42")
            a=accept(r,meta(scope),n);self.assertTrue(a.accepted);s=a.state
        self.assertEqual(stages,["gh_open","gh_detail","gh_close"])
        self.assertEqual(a.report.pages_accepted,3);self.assertTrue(a.report.planned_scope_exhausted)
        with self.assertRaises(GuardInputError):create_guard(replace(scope,target_kind="issue"),now_ms=0)

    def test_url_injection_method_headers_and_no_fallback(self):
        s=create_guard(GH,now_ms=0);p=preview_next(s,now_ms=0)
        for e in (replace(p.request,url="https://evil.example/repos/fixture-owner/fixture-repo/issues/42"),
                  replace(p.request,url="https://api.github.com@evil.example/repos/fixture-owner/fixture-repo/issues/42"),
                  replace(p.request,url=p.request.url+"#fragment"),replace(p.request,url=p.request.url+"?token=x"),
                  replace(p.request,url=p.request.url.replace("/issues/42","/issues/43")),
                  replace(p.request,url=p.request.url.replace("/repos/","/%72epos/")),
                  replace(p.request,method="POST"),replace(p.request,headers=(("Authorization","Bearer secret"),*p.request.headers)),
                  replace(p.request,proxy_url="http://proxy.invalid"),replace(p.request,credential="secret"),
                  replace(p.request,account_id="another"),replace(p.request,account_switch=True),
                  replace(p.request,browser_fallback=True),replace(p.request,follow_redirects=True),
                  replace(p.request,source_kind="live"),replace(p.request,continuation_token="0"*64)):
            r=reserve_request(s,e,now_ms=0);self.assertFalse(r.accepted)
            self.assertEqual(r.report.stop_reason,"invalid_request_envelope");self.assertEqual(r.report.requests_reserved,0)
            self.assertFalse(preview_next(r.state,now_ms=1).accepted)

    def test_scope_malformed_and_pathological_types(self):
        for scope in (GitHubScope("owner/../repo","issue",42),GitHubScope("owner/repo?x=id","issue",42),
                      GitHubScope("OWNER/repo","issue",42),GitHubScope("owner/..","issue",42),
                      GitHubScope("owner/repo","issue",True),GitHubScope("owner/repo","issue",42,per_page=101),
                      GitHubScope("owner/repo","issue",42,collection="wrong"),HNThreadScope(0),HNThreadScope(True),
                      GitHubScope("a"*100000+"/repo","issue",42)):
            with self.assertRaises(GuardInputError):create_guard(scope,now_ms=0)
        for budget in (Budget(max_pages=129),Budget(max_response_bytes=2**40),Budget(max_elapsed_ms=False),Budget(max_total_bytes=0)):
            with self.assertRaises(GuardInputError):create_guard(GH,now_ms=0,budget=budget)

    def test_block_rate_limit_login_redirect_unknown_terminal(self):
        cases=[("http_forbidden",{"status_code":403}),("http_rate_limited",{"status_code":429}),
               ("http_auth_required",{"status_code":401}),("http_auth_required",{"status_code":407}),
               ("http_redirect",{"status_code":302}),("http_redirect",{"redirected":True}),
               ("http_redirect",{"location":"https://evil.invalid"}),("login_or_block_observed",{"login_required":True}),
               ("login_or_block_observed",{"blocked":True}),("response_transport_unavailable",{"status_code":None}),
               ("http_status_unavailable",{"status_code":500}),("http_status_unavailable",{"status_code":404}),
               ("non_json_response",{"content_type":"text/html"}),("response_target_mismatch",{"final_url":"https://evil.invalid/"})]
        for reason,kw in cases:
            with self.subTest(reason=reason,kw=kw):
                r=request(create_guard(GH,now_ms=0));a=observe_response(r.state,replace(response(r,meta(),1),**kw),now_ms=1)
                self.assertFalse(a.accepted);self.assertEqual(a.report.stop_reason,reason)
                self.assertEqual((a.report.requests_reserved,a.report.responses_observed,a.report.pages_accepted),(1,1,0))
                self.assertFalse(preview_next(a.state,now_ms=2).accepted)
                self.assertFalse(reserve_request(a.state,r.permit.envelope,now_ms=2).accepted)
                self.assertFalse(observe_response(a.state,response(r,meta(),2),now_ms=2).accepted)
                self.assertFalse(a.report.planned_scope_exhausted)

    def test_exact_next_url_no_alias_or_fallback(self):
        s=gh_comments();r=request(s,1)
        for nxt in (COMMENTS+"?page=3&per_page=2",COMMENTS+"?page=2&per_page=3",
                    COMMENTS+"?per_page=2&page=2",COMMENTS+"?page=2&per_page=2&x=1",
                    "https://api.github.com/repositories/99/issues/42/comments?page=2&per_page=2",
                    "https://api.github.com@evil.invalid/repos/fixture-owner/fixture-repo/issues/42/comments?page=2&per_page=2",
                    COMMENTS+"?page=2&per_page=2#x",None):
            a=accept(r,[comment(1),comment(2)],2,continuation_status="next",next_url=nxt)
            self.assertEqual(a.report.stop_reason,"invalid_continuation")
        a=accept(r,[comment(1)],2,continuation_status="unknown")
        self.assertEqual(a.report.stop_reason,"invalid_continuation")
        a=accept(r,[],2,continuation_status="next",next_url=COMMENTS+"?page=2&per_page=2")
        self.assertEqual(a.report.stop_reason,"invalid_continuation")

    def test_short_next_and_reordered_ids_never_preview_more(self):
        s=gh_comments();r=request(s,1);nxt=COMMENTS+"?page=2&per_page=2"
        short=accept(r,[comment(1)],2,continuation_status="next",next_url=nxt)
        self.assertEqual(short.report.stop_reason,"invalid_continuation")
        self.assertFalse(preview_next(short.state,now_ms=3).accepted)
        reordered=accept(r,[comment(2),comment(1)],2,continuation_status="next",next_url=nxt)
        self.assertEqual(reordered.report.stop_reason,"response_replay_detected")
        first=accept(r,[comment(10),comment(11)],2,continuation_status="next",next_url=nxt)
        r2=request(first.state,2);second=accept(r2,[comment(9)],3,continuation_status="end")
        self.assertEqual(second.report.stop_reason,"response_replay_detected")
        with self.assertRaises(GuardInputError):create_guard(replace(GH,repository="owner-/repo"),now_ms=0)

    def test_body_exact_repo_and_target_identity(self):
        for changed in (dict(meta(),url="https://api.github.com/repos/other/repo/issues/42"),dict(meta(),number=43),
                        dict(meta(),number=True),{"number":42,"comments":0},dict(meta(),comments=False)):
            r=request(create_guard(GH,now_ms=0));self.assertEqual(accept(r,changed,1).report.stop_reason,"response_shape_or_scope_mismatch")
        s=gh_comments();r=request(s,1)
        for rows in ([dict(comment(1),issue_url="https://api.github.com/repos/other/repo/issues/42")],
                     [dict(comment(1),issue_url=ISSUE+"?token=x")],[dict(comment(1),url="https://api.github.com/repos/fixture-owner/fixture-repo/issues/comments/999")],[{"id":1}], [dict(comment(1),id=True)],
                     [comment(1),comment(2),comment(3)]):
            self.assertEqual(accept(r,rows,2,continuation_status="end").report.stop_reason,"response_shape_or_scope_mismatch")

    def test_replay_pending_scope_token_and_comment_duplicates(self):
        p=preview_next(create_guard(GH,now_ms=0),now_ms=0);r=reserve_request(p.state,p.request,now_ms=0)
        self.assertEqual(reserve_request(r.state,p.request,now_ms=0).reason,"request_already_pending")
        r1=accept(r,meta(),1);r2=request(r1.state,1)
        replay=observe_response(r2.state,response(r,meta(),1),now_ms=1)
        self.assertEqual(replay.reason,"unmatched_or_replayed_response")
        self.assertEqual(replay.state.pending,r2.permit)
        page=accept(r2,[comment(1),comment(2)],2,continuation_status="next",next_url=COMMENTS+"?page=2&per_page=2")
        r3=request(page.state,2)
        same=accept(r3,[comment(1),comment(2)],3,continuation_status="end")
        self.assertEqual(same.report.stop_reason,"response_replay_detected")
        duplicate_id=accept(r3,[comment(2),comment(3)],3,continuation_status="end")
        self.assertEqual(duplicate_id.report.stop_reason,"response_replay_detected")
        repeated=accept(r2,[comment(2),comment(2)],2,continuation_status="end")
        self.assertEqual(repeated.report.stop_reason,"response_replay_detected")

    def test_exact_pages_budget_includes_metadata_and_partial_scope(self):
        s=create_guard(GH,now_ms=0,budget=Budget(max_pages=2));r=request(s);a=accept(r,meta(),1)
        r=request(a.state,1);b=accept(r,[comment(1)],2,continuation_status="end")
        self.assertTrue(b.accepted);self.assertEqual(b.report.stop_reason,"page_budget")
        self.assertFalse(b.report.planned_scope_exhausted);self.assertEqual(b.report.pages_accepted,2)
        self.assertFalse(preview_next(b.state,now_ms=2).accepted)
        s=create_guard(GH,now_ms=0,budget=Budget(max_pages=3));r=request(s);a=accept(r,meta(),1)
        r=request(a.state,1);b=accept(r,[],2,continuation_status="end");r=request(b.state,2);c=accept(r,meta(),3)
        self.assertEqual(c.report.stop_reason,"scope_exhausted");self.assertEqual(c.report.pages_accepted,3)

    def test_byte_budget_and_oversize_report_actual_supplied_bytes(self):
        m=data(meta());budget=Budget(max_total_bytes=len(m)+10,max_response_bytes=len(m))
        s=create_guard(GH,now_ms=0,budget=budget);r=request(s);a=accept(r,m,1);self.assertEqual(a.report.remaining_bytes,10)
        r=request(a.state,1);self.assertEqual(r.permit.byte_limit,10)
        b=accept(r,b" "*11,2,continuation_status="end")
        self.assertEqual(b.report.stop_reason,"oversized_response")
        self.assertEqual(b.report.supplied_body_bytes,len(m)+11);self.assertEqual(b.report.remaining_bytes,0)
        s=create_guard(GH,now_ms=0,budget=Budget(max_total_bytes=len(m),max_response_bytes=len(m)))
        a=accept(request(s),m,1);self.assertEqual(a.report.stop_reason,"byte_budget")
        r=request(create_guard(GH,now_ms=0));a=accept(r,meta(),1,declared_length=1)
        self.assertEqual(a.report.stop_reason,"response_length_mismatch")

    def test_virtual_time_budget_clock_rollback_timeout_and_no_retry(self):
        s=create_guard(GH,now_ms=10,budget=Budget(max_elapsed_ms=10));r=request(s,10)
        bad=inspect(r.state,now_ms=9);self.assertFalse(bad.accepted);self.assertIsNone(bad.report)
        timed=inspect(r.state,now_ms=20);self.assertEqual(timed.report.stop_reason,"time_budget")
        self.assertFalse(observe_response(timed.state,response(r,meta(),19),now_ms=20).accepted)
        r=request(s,10);late=observe_response(r.state,response(r,meta(),21),now_ms=20)
        self.assertEqual(late.report.stop_reason,"time_budget")
        r=request(s,10);missing=stop_unavailable(r.state,r.permit.request_sha256,now_ms=11)
        self.assertEqual(missing.report.stop_reason,"response_transport_unavailable")
        self.assertFalse(preview_next(missing.state,now_ms=12).accepted)
        self.assertEqual(preview_next(create_guard(GH,now_ms=MAX_INT),now_ms=MAX_INT).report.stop_reason,"time_budget")

    def test_late_matching_bytes_counted_without_parse_and_impossible_exhaustion(self):
        s=create_guard(GH,now_ms=0,budget=Budget(max_elapsed_ms=10));r=request(s)
        late=observe_response(r.state,response(r,b"not JSON",10),now_ms=10)
        self.assertEqual(late.report.stop_reason,"time_budget")
        self.assertEqual((late.report.responses_observed,late.report.supplied_body_bytes,late.report.pages_accepted),(1,8,0))
        self.assertFalse(late.report.planned_scope_exhausted)
        initial=create_guard(GH,now_ms=0)
        for malformed in (replace(initial,frontier=()),replace(initial,frontier=(),stop_reason="scope_exhausted")):
            invalid=preview_next(malformed,now_ms=0)
            self.assertEqual(invalid.reason,"invalid_guard_state");self.assertIsNone(invalid.report)

    def test_malformed_response_json_duplicate_nonfinite_and_clock(self):
        for body in (b'{"number":42,"number":42,"comments":0}',b'{"x":NaN}',b'{"x":1e999}',b'\xff',b'['*10000):
            r=request(create_guard(GH,now_ms=0));a=accept(r,body,1);self.assertEqual(a.report.stop_reason,"invalid_json_response")
        r=request(create_guard(GH,now_ms=10),10)
        for resp in (replace(response(r,meta(),11),observed_ms=9),replace(response(r,meta(),11),observed_ms=12),
                     replace(response(r,meta(),11),status_code=True),replace(response(r,meta(),11),body=bytearray(b"x")),
                     replace(response(r,meta(),11),source_kind="live")):
            self.assertEqual(observe_response(r.state,resp,now_ms=11).report.stop_reason,"response_metadata_unknown")

    def test_HN_selected_thread_breadth_first_children_and_scope(self):
        s=create_guard(HNThreadScope(100),now_ms=0);r=request(s)
        self.assertEqual(r.permit.envelope.url,HN+"100.json")
        a=accept(r,{"id":100,"type":"story","kids":[101,102],"text":"fixture content"},1)
        r=request(a.state,1);self.assertEqual(r.permit.envelope.url,HN+"101.json")
        a=accept(r,{"id":101,"type":"comment","parent":100,"kids":[103]},2)
        r=request(a.state,2);self.assertEqual(r.permit.envelope.url,HN+"102.json")
        a=accept(r,{"id":102,"type":"comment","parent":100},3)
        r=request(a.state,3);self.assertEqual(r.permit.envelope.url,HN+"103.json")
        a=accept(r,{"id":103,"type":"comment","parent":101},4)
        self.assertEqual(a.report.stop_reason,"scope_exhausted");self.assertEqual(a.report.pages_accepted,4)
        self.assertNotIn(HN,json.dumps(asdict(a.report)))

    def test_HN_wrong_parent_wrong_item_cycle_and_no_external_continuation(self):
        r=request(create_guard(HNThreadScope(100),now_ms=0));
        for body in ({"id":99,"type":"story"},{"id":100,"type":"story","kids":[100]},
                     {"id":100,"type":"story","kids":[101,101]},{"id":100,"type":"story","kids":[True]},
                     {"id":100,"type":"story","kids":list(range(101,358))}):
            a=accept(r,body,1);self.assertFalse(a.accepted);self.assertIn(a.report.stop_reason,("invalid_continuation","response_shape_or_scope_mismatch"))
        a=accept(r,{"id":100,"type":"story","kids":[101]},1);c=request(a.state,1)
        for body in ({"id":101,"type":"comment","parent":999},{"id":999,"type":"comment","parent":100},{"id":101,"type":"story","parent":100}):
            self.assertEqual(accept(c,body,2).report.stop_reason,"response_shape_or_scope_mismatch")
        x=accept(c,{"id":101,"type":"comment","parent":100},2,continuation_status="next",next_url=HN+"999.json")
        self.assertEqual(x.report.stop_reason,"invalid_continuation")

    def test_HN_bounded_frontier_capacity(self):
        r=request(create_guard(HNThreadScope(100),now_ms=0));a=accept(r,{"id":100,"type":"story","kids":list(range(101,357))},1)
        r=request(a.state,1);a=accept(r,{"id":101,"type":"comment","parent":100,"kids":list(range(1000,1256))},2)
        self.assertTrue(a.accepted);self.assertEqual(len(a.state.frontier),511)
        r=request(a.state,2);a=accept(r,{"id":102,"type":"comment","parent":100,"kids":[9000,9001,9002]},3)
        self.assertEqual(a.report.stop_reason,"continuation_capacity")

    def test_bounded_stress_128_pages_no_duplicate_requests(self):
        scope=replace(GH,per_page=50);s=create_guard(scope,now_ms=0,budget=Budget(max_pages=MAX_PAGES));digests=[]
        r=request(s);digests.append(r.permit.request_sha256);a=accept(r,meta(scope),1);s=a.state
        for page in range(1,126):
            r=request(s,page);digests.append(r.permit.request_sha256)
            nxt=COMMENTS+f"?page={page+1}&per_page=50"
            a=accept(r,[comment(page*50+i,scope) for i in range(50)],page+1,continuation_status="next",next_url=nxt);self.assertTrue(a.accepted);s=a.state
        r=request(s,126);digests.append(r.permit.request_sha256)
        a=accept(r,[comment(126*50,scope)],127,continuation_status="end")
        r=request(a.state,127);digests.append(r.permit.request_sha256);a=accept(r,meta(scope),128)
        self.assertEqual(a.report.pages_accepted,128);self.assertEqual(len(digests),len(set(digests)))
        self.assertTrue(a.report.planned_scope_exhausted)


if __name__=="__main__":unittest.main()
