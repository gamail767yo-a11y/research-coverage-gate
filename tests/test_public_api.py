import io
import json
import email.message
import http.client
import unittest
from unittest.mock import Mock,patch
import urllib.error

from research_gate import public_api,github_adapter
from research_gate.github_fixtures import _meta,START

class Response:
    def __init__(self,url,status=200,body=b"",headers=None):
        self.url=url;self.status=status;self.body=io.BytesIO(body)
        self.headers=email.message.Message()
        for k,v in (headers or [("Content-Type","application/json"),("Content-Length",str(len(body)))]):self.headers[k]=v
        self.reads=0
    def geturl(self):return self.url
    def getcode(self):return self.status
    def read1(self,n):self.reads+=1;return self.body.read(n)
    def __enter__(self):return self
    def __exit__(self,*a):pass

class PublicTests(unittest.TestCase):
    def setUp(self):
        self.scope=public_api.make_scope("fixture-labs/demo","issue",1)
        self.url=github_adapter.metadata_url(self.scope)
    def run_fake(self,response):
        opener=Mock();opener.open.return_value=response
        with patch.object(public_api.urllib.request,"getproxies",return_value={}),patch.object(public_api.urllib.request,"build_opener",return_value=opener),patch.object(public_api.time,"time",return_value=(START+4000)/1000):
            result=public_api.fetch_public_metadata(self.scope,confirm_public_get=True)
        opener.open.assert_called_once()
        req=opener.open.call_args.args[0]
        self.assertEqual(req.full_url,self.url);self.assertEqual(req.method,"GET")
        self.assertNotIn("Authorization",req.headers);self.assertNotIn("Cookie",req.headers)
        self.assertEqual(result["coverage_status"],"UNKNOWN")
        self.assertFalse(result["simulated"]);self.assertFalse(result["authorized"])
        return result
    def test_valid_metadata_only_never_complete(self):
        obj=_meta(self.scope,count=74);obj["body"]="INERT BODY SECRET-LIKE TEXT"
        body=json.dumps(obj).encode();r=self.run_fake(Response(self.url,body=body))
        self.assertEqual(r["metadata_status"],"metadata_observed");self.assertEqual(r["declared_comment_count"],74)
        self.assertIsNone(r["comments_observed"]);self.assertEqual(r["exact_body_bytes"],len(body))
        self.assertNotIn("INERT",json.dumps(r));self.assertIsNotNone(r["exact_body_sha256"])
    def test_zero_declared_not_empty_coverage(self):
        r=self.run_fake(Response(self.url,body=json.dumps(_meta(self.scope,count=0)).encode()))
        self.assertEqual(r["declared_comment_count"],0);self.assertIsNone(r["comments_observed"])
    def test_wrong_target_and_nonjson(self):
        obj=_meta(self.scope);obj["number"]=2
        r=self.run_fake(Response(self.url,body=json.dumps(obj).encode()))
        self.assertEqual(r["metadata_status"],"metadata_scope_or_shape_unknown");self.assertIsNone(r["declared_comment_count"])
        r=self.run_fake(Response(self.url,body=b"html",headers=[("Content-Type","text/html")]))
        self.assertEqual(r["metadata_status"],"metadata_unrecognized")
    def test_no_rate_retry_and_no_error_body(self):
        fake=Response(self.url,429,b"body",headers=[("Retry-After","60")])
        r=self.run_fake(fake);self.assertEqual(r["metadata_status"],"rate_limited");self.assertEqual(fake.reads,0)
        self.assertFalse(r["automatic_retry"]);self.assertIsNone(r["exact_body_sha256"])
    def test_wrong_url_redirect_and_duplicate_header(self):
        fake=Response("https://elsewhere.example/",body=b"{}")
        self.assertEqual(self.run_fake(fake)["metadata_status"],"response_scope_unknown");self.assertEqual(fake.reads,0)
        fake=Response(self.url,302,b"redirect",headers=[("Location","https://elsewhere.example/")])
        self.assertEqual(self.run_fake(fake)["metadata_status"],"http_non_success");self.assertEqual(fake.reads,0)
        fake=Response(self.url,body=b"{}",headers=[("Content-Type","application/json"),("Content-Type","text/html")])
        self.assertEqual(self.run_fake(fake)["metadata_status"],"response_headers_or_budget_unknown")
    def test_budget_truncation_and_encoding(self):
        a=Response(self.url,body=b"{}",headers=[("Content-Type","application/json"),("Content-Length","3")])
        self.assertEqual(self.run_fake(a)["metadata_status"],"truncated_response")
        a=Response(self.url,body=b"x"*(public_api.MAX_BYTES+1),headers=[("Content-Type","application/json")])
        self.assertEqual(self.run_fake(a)["metadata_status"],"response_byte_budget")
        a=Response(self.url,body=b"x",headers=[("Content-Type","application/json"),("Content-Encoding","gzip")])
        self.assertEqual(self.run_fake(a)["metadata_status"],"response_headers_or_budget_unknown")
    def test_no_auth_proxy_no_call(self):
        with patch.object(public_api.urllib.request,"getproxies",return_value={"https":"http://user:pass@proxy.example:3128"}),patch.object(public_api.urllib.request,"build_opener") as f:
            r=public_api.fetch_public_metadata(self.scope,confirm_public_get=True)
        f.assert_not_called();self.assertFalse(r["request_attempted"]);self.assertEqual(r["metadata_status"],"configured_proxy_unsupported")
        self.assertNotIn("pass",json.dumps(r))
    def test_explicit_confirmation_and_wrong_scope(self):
        with self.assertRaises(public_api.PublicAPIError):public_api.fetch_public_metadata(self.scope,confirm_public_get=False)
        with self.assertRaises(public_api.PublicAPIError):public_api.fetch_public_metadata({**self.scope,"target_number":2},confirm_public_get=True)
    def test_transport_exception_no_retry(self):
        opener=Mock();opener.open.side_effect=urllib.error.URLError("private error")
        with patch.object(public_api.urllib.request,"getproxies",return_value={}),patch.object(public_api.urllib.request,"build_opener",return_value=opener):
            r=public_api.fetch_public_metadata(self.scope,confirm_public_get=True)
        opener.open.assert_called_once();self.assertEqual(r["metadata_status"],"transport_unavailable");self.assertNotIn("private",json.dumps(r))
    def test_no_redirect_handler(self):
        self.assertIsNone(public_api._NoRedirect().redirect_request(None,None,302,"found",{}, "https://elsewhere.example/"))
