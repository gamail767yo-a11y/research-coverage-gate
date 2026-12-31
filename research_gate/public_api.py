"""Opt-in one-request official GitHub public metadata observation.

This is intentionally separate from fixture coverage: a real HTTP response
is never relabeled simulated, and one issue metadata GET cannot establish
comment pagination/coverage or authorize claims. No account, auth header,
cookie, redirect, crawling, retry, browser fallback, or write operation.
"""
from __future__ import annotations

import base64
from hashlib import sha256
import ssl
import http.client
import time
import urllib.error
import urllib.parse
import urllib.request

from . import github_adapter as adapter
from . import evidence
from .scenario import FixtureError

MAX_BYTES=256*1024
MAX_SECONDS=8
SOCKET_TIMEOUT=3
SCHEMA="research-gate.public-metadata-observation.v2"
_HEADERS=("content-type","link","retry-after","x-ratelimit-remaining")

class PublicAPIError(FixtureError):pass
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None

def make_scope(repository,kind,number):
    try:return evidence.make_scope(repository,kind,number,"issue-comments")
    except (ValueError,TypeError):raise PublicAPIError("invalid_selected_public_scope") from None

def _report(*,attempted=False,reason="unavailable",status=None,body=None,metadata=None):
    return {"schema":SCHEMA,"mode":"public_api_observation","simulated":False,
        "request_attempted":attempted,"requests_max":1,"http_status":status,
        "metadata_status":reason,"exact_body_bytes":len(body) if body is not None else None,
        "exact_body_sha256":sha256(body).hexdigest() if body is not None else None,
        "declared_comment_count":metadata["count"] if metadata is not None else None,
        "comments_observed":None,"coverage_status":"UNKNOWN","complete_scope_count":None,
        "source_authenticated":False,"snapshot_stability_proven":False,
        "semantic_truth_verified":False,"global_coverage":False,"authorized":False,
        "live_ready":False,"automatic_retry":False}

def _proxy_ok(proxies):
    # Honor the existing runtime proxy route; never strip/bypass or attach
    # a credential-bearing proxy. Configuration values are not reported.
    if type(proxies) is not dict:return False
    for key,val in proxies.items():
        if key not in ("http","https","all"):continue
        if type(val) is not str or not 1<=len(val)<=1024:return False
        try:
            p=urllib.parse.urlsplit(val if "://" in val else "http://"+val)
            if (p.scheme not in ("http","https") or not p.hostname or p.username is not None
                or p.password is not None or p.query or p.fragment or p.path not in ("","/")):
                return False
            if p.port is not None and not 1<=p.port<=65535:return False
        except ValueError:return False
    return True

def _headers(message):
    out={}
    for k in (*_HEADERS,"content-length","content-encoding"):
        rows=message.get_all(k,[])
        if len(rows)>1:return None
        if rows:
            val=rows[0]
            if type(val) is not str or len(val)>4096 or any(ord(c)<32 or ord(c)>126 for c in val):return None
            out[k]=val
    if out.get("content-encoding","identity").strip().lower()!="identity":return None
    length=out.get("content-length")
    if length is not None:
        if not length.isascii() or not length.isdecimal() or len(length)>10 or int(length)>MAX_BYTES:return None
    return out

def _capture(response,scope,started):
    status=response.getcode()
    if type(status) is not int or not 100<=status<=599 or response.geturl()!=adapter.metadata_url(scope):
        return _report(attempted=True,reason="response_scope_unknown")
    hs=_headers(response.headers)
    if hs is None:return _report(attempted=True,status=status,reason="response_headers_or_budget_unknown")
    # Stop on denial/rate limit/redirect; no error body needed and no retry.
    if status!=200:
        reason=("rate_limited" if status==429 or status==403 and (
            hs.get("x-ratelimit-remaining")=="0" or "retry-after" in hs) else
            "blocked" if status in (401,403) else "not_found" if status==404 else "http_non_success")
        return _report(attempted=True,status=status,reason=reason)
    if "link" in hs:return _report(attempted=True,status=status,reason="unexpected_metadata_continuation")
    chunks=[];size=0
    while True:
        if time.monotonic()-started>MAX_SECONDS:return _report(attempted=True,status=status,reason="deadline_exceeded")
        part=response.read1(min(16*1024,MAX_BYTES+1-size))
        if type(part) is not bytes:return _report(attempted=True,status=status,reason="invalid_response_body")
        if not part:break
        size+=len(part)
        if size>MAX_BYTES:return _report(attempted=True,status=status,reason="response_byte_budget")
        chunks.append(part)
    if time.monotonic()-started>MAX_SECONDS:return _report(attempted=True,status=status,reason="deadline_exceeded")
    if "content-length" in hs and size!=int(hs["content-length"]):
        return _report(attempted=True,status=status,reason="truncated_response")
    body=b"".join(chunks)
    row={"method":"GET","request_url":adapter.metadata_url(scope),"http_status":status,
         "headers":{k:hs[k] for k in _HEADERS if k in hs},"headers_complete":True,
         "body_complete":True,"body_b64":base64.b64encode(body).decode("ascii"),"observed_at":int(time.time()*1000)}
    try:
        cap=adapter._data(row,budget=[0])
        if cap["outcome"]!="ok":return _report(attempted=True,status=status,body=body,reason="metadata_unrecognized")
        meta=adapter._metadata(scope,cap["parsed"],row["observed_at"])
    except (adapter.AdapterError,ValueError,TypeError,RecursionError):
        return _report(attempted=True,status=status,body=body,reason="metadata_scope_or_shape_unknown")
    return _report(attempted=True,status=status,body=body,metadata=meta,reason="metadata_observed")

def fetch_public_metadata(scope,*,confirm_public_get):
    """Explicit exact public GET only; a denial is a terminal observation."""
    try:chosen=make_scope(scope["repository"],scope["target_kind"],scope["target_number"])
    except (TypeError,ValueError,KeyError):raise PublicAPIError("invalid_selected_public_scope") from None
    if scope!=chosen or confirm_public_get is not True:raise PublicAPIError("explicit_public_get_required")
    proxies=urllib.request.getproxies()
    if not _proxy_ok(proxies):
        return _report(reason="configured_proxy_unsupported")
    # Standard OS TLS trust, normal existing proxy configuration, no custom
    # authentication, no redirect handlers that send another request.
    try:
        opener=urllib.request.build_opener(urllib.request.ProxyHandler(proxies),_NoRedirect(),
             urllib.request.HTTPSHandler(context=ssl.create_default_context()))
        request=urllib.request.Request(adapter.metadata_url(chosen),method="GET",headers={
            "Accept":"application/vnd.github+json","Accept-Encoding":"identity",
            "User-Agent":"Research-Coverage-Gate/0.2-public-metadata",
            "X-GitHub-Api-Version":"2022-11-28",
        })
    except (ValueError,OSError,ssl.SSLError):return _report(reason="transport_initialization_unavailable")
    started=time.monotonic()
    try:
        # HTTPError is the actual first status (including redirect); never
        # trigger another URL or use a connector/account fallback.
        try:response=opener.open(request,timeout=SOCKET_TIMEOUT)
        except urllib.error.HTTPError as response:
            with response:return _capture(response,chosen,started)
        with response:return _capture(response,chosen,started)
    except (OSError,ValueError,TypeError,AttributeError,urllib.error.URLError,TimeoutError,ssl.SSLError,http.client.HTTPException):
        return _report(attempted=True,reason="transport_unavailable")
