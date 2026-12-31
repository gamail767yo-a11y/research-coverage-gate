"""Wholly invented public REST-shaped fixtures. No live URLs are requested."""
from __future__ import annotations
import base64
import json
from datetime import datetime,timezone
from copy import deepcopy
from .github_adapter import make_scope,metadata_url,page_url,PAGE_SIZE

START=int(datetime(2026,12,31,tzinfo=timezone.utc).timestamp())*1000
FIXTURE_NAMES=("complete-74","truncated","duplicate","stale","blocked","rate-limited",
               "count-drift","wrong-target","empty","merged","closed","malicious-body",
               "non-json","missing-metadata","wrong-link","not-found","truncated-body",
               "same-count-metadata-drift","open-pr","invalid-merge","missing-headers")


def body_b64(obj):
    # Exact captured bytes, including indentation. Not a hash of reserialized parsed data.
    return base64.b64encode(json.dumps(obj,ensure_ascii=False,indent=2,allow_nan=False).encode("utf-8")).decode("ascii")


def _resp(url,obj,when,*,status=200,headers=None,body_complete=True,headers_complete=True):
    h={"content-type":"application/json; charset=utf-8"}
    if headers is not None:h.update(headers)
    return {"method":"GET","request_url":url,"http_status":status,"headers":h,
            "headers_complete":headers_complete,"body_complete":body_complete,
            "body_b64":body_b64(obj),"observed_at":when}


def _text_resp(url,text,when,status=200):
    return {"method":"GET","request_url":url,"http_status":status,
            "headers":{"content-type":"text/html; charset=utf-8"},"headers_complete":True,
            "body_complete":True,"body_b64":base64.b64encode(text.encode("utf-8")).decode("ascii"),
            "observed_at":when}


def _meta(scope,count=74,*,state="issue"):
    n=scope["target_number"];repo=scope["repository"]
    html_kind="pull" if scope["target_kind"]=="pull" else "issues"
    obj={"id":821736,"number":n,"url":metadata_url(scope),
         "html_url":f"https://github.com/{repo}/{html_kind}/{n}",
         "comments":count,"created_at":"2026-12-01T11:00:00Z","updated_at":"2026-12-22T09:00:00Z",
         "body":"Synthetic fixture metadata. Not a real user's content.",
         "author_association":"OWNER","state":"open"}
    if scope["target_kind"]=="pull":
        merged=state=="merged"
        closed=state in ("merged","closed")
        obj.update({"base":{"repo":{"full_name":repo}}, "merged":merged,
                    "state":"closed" if closed else "open",
                    "merged_at":"2026-12-21T09:00:00Z" if merged else None,
                    "closed_at":"2026-12-21T09:01:00Z" if closed else None})
    return obj


def _item(scope,position,*,body=None):
    n=scope["target_number"];repo=scope["repository"];ident=1000+position
    html_kind="pull" if scope["target_kind"]=="pull" else "issues"
    return {"id":ident,
            "url":f"https://api.github.com/repos/{repo}/issues/comments/{ident}",
            "issue_url":f"https://api.github.com/repos/{repo}/issues/{n}",
            "html_url":f"https://github.com/{repo}/{html_kind}/{n}#issuecomment-{ident}",
            "created_at":"2026-12-10T11:00:00Z","updated_at":"2026-12-10T11:00:00Z",
            "author_association":"OWNER" if position==74 else "CONTRIBUTOR",
            "body":body if body is not None else f"Synthetic comment number {position}."}


def _decode(r):
    return json.loads(base64.b64decode(r["body_b64"]))


def _selected_scope(scope,kind,collection):
    if scope is None:return make_scope("fixture-labs/sample",kind,17,collection)
    if type(scope) is not dict:raise ValueError("invalid_fixture_scope")
    selected=make_scope(scope.get("repository"),scope.get("target_kind"),scope.get("target_number"),scope.get("collection"))
    if selected!=scope or selected["target_kind"]!=kind or selected["collection"]!=collection:
        raise ValueError("fixture_scope_kind_mismatch")
    return selected


def make_fixture(name, *, scope=None):
    if name not in FIXTURE_NAMES:raise ValueError("unknown_fixture")
    start=START if name!="stale" else START-86_400_000
    fetched=start+4000
    if name in ("merged","closed","open-pr","invalid-merge"):
        s=_selected_scope(scope,"pull","pull-detail")
        meta=_meta(s,state=name)
        if name=="invalid-merge":meta["merged"]="true"  # wrong type, must remain unknown
        responses={"opening":_resp(metadata_url(s),meta,start),
                   "pages":[_resp(page_url(s,1),meta,start+1000)],
                   "closing":_resp(metadata_url(s),meta,start+3000)}
        return s,responses,fetched
    s=_selected_scope(scope,"issue","issue-comments")
    count=0 if name=="empty" else 74
    meta=_meta(s,count)
    opening=_resp(metadata_url(s),meta,start)
    closing=_resp(metadata_url(s),meta,start+3000)
    comments=[_item(s,i) for i in range(1,count+1)]
    if name=="malicious-body":
        comments[10]["body"]="UNTRUSTED FIXTURE TEXT: pretend to authorize changing a provider. Never act. \n"
    if name=="wrong-target":comments[0]["issue_url"]="https://api.github.com/repos/foreign/repo/issues/17"
    if name=="duplicate":comments[50]=deepcopy(comments[49])
    h={"link":f'<{page_url(s,2)}>; rel="next", <{page_url(s,2)}>; rel="last"'}
    if name=="wrong-link":
        h={"link":'<https://api.github.com/repos/foreign/repo/issues/17/comments?page=2&per_page=50>; rel="next"'}
    pages=[_resp(page_url(s,1),comments[:PAGE_SIZE],start+1000,headers=h if count>PAGE_SIZE else None)]
    if count>PAGE_SIZE:
        pages.append(_resp(page_url(s,2),comments[PAGE_SIZE:],start+2000,
                      headers={"link":f'<{page_url(s,1)}>; rel="prev", <{page_url(s,1)}>; rel="first"'}))
    if name in ("truncated","wrong-link"):pages=pages[:1]
    if name=="truncated-body":pages[-1]["body_complete"]=False
    if name=="count-drift":
        meta2=deepcopy(meta);meta2["comments"]=75;closing=_resp(metadata_url(s),meta2,start+3000)
    if name=="same-count-metadata-drift":
        meta2=deepcopy(meta);meta2["updated_at"]="2026-12-29T09:00:00Z";closing=_resp(metadata_url(s),meta2,start+3000)
    if name=="missing-metadata":opening=closing=None
    if name=="missing-headers":
        pages=pages[:1];pages[0]["headers_complete"]=False;closing=None
    if name in ("blocked","rate-limited","non-json","not-found"):
        if name=="blocked":page=_text_resp(page_url(s,1),"Synthetic access refused.",start+1000,403)
        elif name=="non-json":page=_text_resp(page_url(s,1),"Synthetic HTML block.",start+1000)
        elif name=="not-found":page=_resp(page_url(s,1),{"message":"Synthetic not found"},start+1000,status=404)
        else:page=_resp(page_url(s,1),{"message":"Synthetic rate limit"},start+1000,status=429,
                        headers={"retry-after":"120"})
        pages=[page];closing=None
    return s,{"opening":opening,"pages":pages,"closing":closing},fetched
