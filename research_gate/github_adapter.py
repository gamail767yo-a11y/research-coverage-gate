"""Fixed-scope public GitHub REST *fixture* normalizer.

No HTTP client, credentials, cookie, proxy, shell, filesystem, content execution
or live-source authorization. The caller supplies bounded captured responses.
"""
from __future__ import annotations

import argparse
import base64
import binascii
from datetime import datetime, timezone
import hashlib
import json
import math
import re
from urllib.parse import parse_qsl, urlsplit
from typing import Any

SCHEMA = "research-coverage.github.v1"
PAGE_SIZE = 50
MAX_PAGES = 20
MAX_SAFE = 2**53 - 1
MAX_COUNT = 1_000_000
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_BATCH_BYTES = 8 * 1024 * 1024
MAX_COMMENT_BYTES = 65_536
OWNER = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?\Z", re.ASCII)
REPO = re.compile(r"[A-Za-z0-9._-]{1,100}\Z", re.ASCII)
HEX = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
MIME = re.compile(r"[a-z0-9!#$&^_.+-]{1,48}/[a-z0-9!#$&^_.+-]{1,48}\Z", re.ASCII)
TS = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\Z", re.ASCII)
LINK = re.compile(r'\s*<([^<>\s]{1,512})>\s*;\s*rel="(next|prev|first|last)"\s*\Z', re.ASCII)
ASSOCIATIONS = frozenset(("COLLABORATOR","CONTRIBUTOR","FIRST_TIMER","FIRST_TIME_CONTRIBUTOR",
                          "MEMBER","NONE","OWNER","MANNEQUIN"))
JSON_MIMES = frozenset(("application/json","application/vnd.github+json"))
REPORTED_MIMES = JSON_MIMES | frozenset(("text/html","text/plain","application/problem+json","application/octet-stream"))
# Relevant response headers only. No request authorization or cookie headers.
HDRS = frozenset(("content-type","link","retry-after","x-ratelimit-remaining"))
RESP = frozenset(("method","request_url","http_status","headers","headers_complete",
                  "body_complete","body_b64","observed_at"))


class AdapterError(ValueError):
    """Fixed reason code; never reflect source text, URL, token or raw headers."""


def _err(code):
    raise AdapterError(code)


def _int(v,lo=0,hi=MAX_SAFE):
    return type(v) is int and lo <= v <= hi


def _canon(v):
    return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")


def _sha_bytes(v):
    return hashlib.sha256(v).hexdigest()


def _sha(v):
    return _sha_bytes(_canon(v))


def _seal(fields,hash_field):
    return {**fields,hash_field:_sha(fields)}


def _repo(value):
    if type(value) is not str or len(value)>140 or value.count("/")!=1:
        _err("invalid_repository")
    owner,repo=value.split("/")
    if not OWNER.fullmatch(owner) or not REPO.fullmatch(repo) or repo in (".",".."):
        _err("invalid_repository")
    return owner.lower()+"/"+repo.lower()


def make_scope(repository:str,target_kind:str,target_number:int,collection:str="issue-comments")->dict:
    if type(target_kind) is not str or target_kind not in ("issue","pull") or not _int(target_number,1):
        _err("invalid_target")
    if type(collection) is not str or collection not in ("issue-comments","pull-detail") or (collection=="pull-detail" and target_kind!="pull"):
        _err("invalid_collection")
    body={"provider":"github","repository":_repo(repository),"target_kind":target_kind,
          "target_number":target_number,"collection":collection}
    return _seal(body,"scope_key")


def _scope(scope):
    if type(scope) is not dict or set(scope)!={"provider","repository","target_kind","target_number","collection","scope_key"}:
        _err("invalid_scope")
    s=make_scope(scope["repository"],scope["target_kind"],scope["target_number"],scope["collection"])
    if scope!=s or _canon(scope)!=_canon(s):
        _err("scope_key_or_canonical_identity_mismatch")
    return s


def _parts(url,host):
    if type(url) is not str or not 1<=len(url)<=512 or any(ord(c)<=32 or ord(c)>=127 for c in url):
        _err("invalid_url")
    try:p=urlsplit(url)
    except ValueError:_err("invalid_url")
    if p.scheme!="https" or p.netloc!=host or p.path=="" or "\\" in p.path or "%" in p.path:
        _err("invalid_url_origin")
    return p


def _same_path(p,expected):
    # GitHub owner/repo case is case-insensitive, paths are normalized by us
    # only to compare the bounded official route, not to follow redirects.
    path=p.path.split("/");want=expected.split("/")
    if len(path)!=len(want):return False
    variable=(2,3) if expected.startswith("/repos/") else (1,2)
    return all(a.lower()==b if i in variable else a==b for i,(a,b) in enumerate(zip(path,want)))


def metadata_url(scope):
    s=_scope(scope)
    action="pulls" if s["target_kind"]=="pull" else "issues"
    return f'https://api.github.com/repos/{s["repository"]}/{action}/{s["target_number"]}'


def page_url(scope,page:int):
    s=_scope(scope)
    if not _int(page,1,MAX_PAGES):
        _err("invalid_page")
    if s["collection"]=="pull-detail":
        if page!=1:_err("invalid_detail_page")
        return metadata_url(s)
    return f'https://api.github.com/repos/{s["repository"]}/issues/{s["target_number"]}/comments?page={page}&per_page={PAGE_SIZE}'


def _metadata_url_ok(scope,url,*,host="api.github.com"):
    p=_parts(url,host)
    if host=="api.github.com":
        action="pulls" if scope["target_kind"]=="pull" else "issues"
        expected=f'/repos/{scope["repository"]}/{action}/{scope["target_number"]}'
    else:
        action="pull" if scope["target_kind"]=="pull" else "issues"
        expected=f'/{scope["repository"]}/{action}/{scope["target_number"]}'
    if not _same_path(p,expected) or p.query or p.fragment:
        _err("metadata_target_mismatch")


def _comment_page_number(scope,url):
    p=_parts(url,"api.github.com")
    expected=f'/repos/{scope["repository"]}/issues/{scope["target_number"]}/comments'
    if not _same_path(p,expected) or p.fragment:
        _err("comment_page_scope_mismatch")
    try:q=parse_qsl(p.query,keep_blank_values=True,strict_parsing=True,max_num_fields=2)
    except ValueError:_err("invalid_page_query")
    if len(q)!=2 or set(k for k,_ in q)!={"page","per_page"} or "%" in p.query or "+" in p.query:
        _err("invalid_page_query")
    d=dict(q)
    if d["per_page"]!=str(PAGE_SIZE) or not re.fullmatch(r"[1-9][0-9]{0,5}",d["page"],re.ASCII):
        _err("invalid_page_query")
    value=int(d["page"])
    if not _int(value,1,MAX_COUNT+1):
        _err("invalid_page_number")
    return value


def _comment_identity(scope,obj,ident):
    issue_path=f'/repos/{scope["repository"]}/issues/{scope["target_number"]}'
    item_path=f'/repos/{scope["repository"]}/issues/comments/{ident}'
    for name,expected in (("issue_url",issue_path),("url",item_path)):
        p=_parts(obj.get(name),"api.github.com")
        if not _same_path(p,expected) or p.query or p.fragment:
            _err("comment_target_mismatch")
    p=_parts(obj.get("html_url"),"github.com")
    paths={f'/{scope["repository"]}/issues/{scope["target_number"]}'}
    if scope["target_kind"]=="pull":paths.add(f'/{scope["repository"]}/pull/{scope["target_number"]}')
    if not any(_same_path(p,expected) for expected in paths) or p.query or p.fragment!="issuecomment-"+str(ident):
        _err("comment_link_mismatch")


def _header_link(scope,headers,headers_complete,current):
    if not headers_complete:
        return False,None
    if "link" not in headers:
        return True,None
    link=headers["link"]
    if not link or len(link)>4096:
        return False,None
    by={}
    try:
        for part in link.split(","):
            m=LINK.fullmatch(part)
            if not m or m[2] in by:
                return False,None
            by[m[2]]=_comment_page_number(scope,m[1])
    except AdapterError:
        # A foreign or unbound Link is not a permitted continuation;
        # no follow-up action is taken, even when the captured page is valid.
        return False,None
    nxt=by.get("next")
    if (nxt is not None and nxt!=current+1) or ("prev" in by and by["prev"]!=current-1) or (
            "first" in by and by["first"]!=1) or ("last" in by and by["last"]<(nxt or current)) or (
            nxt is None and by.get("last",current)!=current):
        return False,None
    # No next means genuine terminal only when complete headers and relations
    # agree; no URL from this parser is ever requested.
    return True,nxt


def _mime(headers):
    value=headers.get("content-type")
    if value is None:return None
    parts=value.split(";")
    mime=parts[0].strip().lower()
    if not MIME.fullmatch(mime) or mime not in REPORTED_MIMES:return None
    if any(x.strip().lower() not in ("charset=utf-8",'charset="utf-8"') for x in parts[1:]):
        return None
    if len(parts)>2:return None
    return mime


def _data(response, *,budget):
    if type(response) is not dict or set(response)!=RESP:
        _err("invalid_response_shape")
    if response["method"]!="GET" or type(response["method"]) is not str:
        _err("read_only_get_required")
    if not _int(response["http_status"],100,599) or not _int(response["observed_at"],1):
        _err("invalid_status_or_observation_time")
    if type(response["headers_complete"]) is not bool or type(response["body_complete"]) is not bool:
        _err("invalid_capture_completeness")
    headers=response["headers"]
    if type(headers) is not dict or set(headers)-HDRS or any(type(v) is not str or len(v)>4096 or
            any(ord(c)<32 or ord(c)>126 for c in v) for v in headers.values()):
        _err("invalid_response_headers")
    raw=None
    data=response["body_b64"]
    if data is not None:
        if type(data) is not str or len(data)>4*((MAX_RESPONSE_BYTES+2)//3):
            _err("response_byte_budget")
        try:raw=base64.b64decode(data,validate=True)
        except (binascii.Error,ValueError):_err("invalid_body_encoding")
        if base64.b64encode(raw).decode("ascii")!=data:
            _err("noncanonical_body_encoding")
        if len(raw)>MAX_RESPONSE_BYTES:_err("response_byte_budget")
        budget[0]+=len(raw)
        if budget[0]>MAX_BATCH_BYTES:_err("batch_byte_budget")
    # A truncated capture is not a full response hash.
    body_hash=_sha_bytes(raw) if raw is not None and response["body_complete"] else None
    status=response["http_status"]
    ctype=_mime(headers)
    if status==429 or status==403 and (re.fullmatch(r"[0-9]{1,9}",headers.get("retry-after",""),re.ASCII) is not None or headers.get("x-ratelimit-remaining")=="0"):
        outcome="rate_limited"
    elif status in (401,403):outcome="blocked"
    elif status==404:outcome="not_found"
    elif status!=200:outcome="unknown"
    elif ctype not in JSON_MIMES or body_hash is None or not response["headers_complete"]:
        outcome="unknown"
    else:
        outcome="ok"
    parsed=None
    if outcome=="ok":
        def pairs(items):
            result={}
            for k,v in items:
                if k in result:_err("duplicate_json_key")
                result[k]=v
            return result
        def nonfinite(_):_err("nonfinite_json")
        def finite_float(token):
            value=float(token)
            if not math.isfinite(value):_err("nonfinite_json")
            return value
        try:
            parsed=json.loads(raw.decode("utf-8","strict"),object_pairs_hook=pairs,parse_constant=nonfinite,parse_float=finite_float)
        except (UnicodeError,ValueError,RecursionError):
            outcome="unknown"
    return {"outcome":outcome,"body_sha256":body_hash,"content_type":ctype,
            "parsed":parsed,"headers":headers}


def _timestamp(v,observed):
    if type(v) is not str or not TS.fullmatch(v):
        _err("invalid_source_timestamp")
    try:t=datetime.strptime(v,"%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:_err("invalid_source_timestamp")
    ms=int(t.timestamp())*1000
    if not _int(ms,1,observed):
        _err("source_timestamp_future_or_invalid")
    return ms


def _record(obj,observed,*,detail=False):
    if type(obj) is not dict or not _int(obj.get("id"),1) or type(obj.get("author_association")) is not str or obj["author_association"] not in ASSOCIATIONS:
        _err("invalid_record_identity")
    created=_timestamp(obj.get("created_at"),observed)
    updated=_timestamp(obj.get("updated_at"),observed)
    if updated<created:_err("unordered_source_timestamps")
    if "body" not in obj:_err("record_body_unavailable")
    body=obj["body"]
    if body is None and detail:
        # PR descriptions may be null. Hash a typed null sentinel distinctly
        # from an actual text body, never expose the description.
        h=_sha({"kind":"pr-body","value":None})
    elif type(body) is str:
        try:
            if len(body)>MAX_COMMENT_BYTES:_err("record_body_budget")
            b=body.encode("utf-8","strict")
        except UnicodeError:_err("invalid_record_body")
        if len(b)>MAX_COMMENT_BYTES:_err("record_body_budget")
        h=_sha({"kind":"pr-body","value":body}) if detail else _sha_bytes(b)
    else:_err("invalid_record_body")
    return {"item_id":obj["id"],"created_at":created,"updated_at":updated,
            "author_association":obj["author_association"],"body_sha256":h}


def _pr_state(obj,observed):
    if type(obj.get("merged")) is not bool or obj.get("state") not in ("open","closed") or "merged_at" not in obj or "closed_at" not in obj:
        _err("explicit_pr_state_missing")
    created=_timestamp(obj.get("created_at"),observed)
    updated=_timestamp(obj.get("updated_at"),observed)
    if updated<created:_err("impossible_pr_timeline")
    merged=obj["merged"]
    # Distinguish exact typed False vs nonempty/falsy string/int.
    if merged:
        if obj["state"]!="closed":_err("impossible_pr_state")
        m=_timestamp(obj["merged_at"],observed);c=_timestamp(obj["closed_at"],observed)
        if not created<=m<=c<=updated:_err("impossible_pr_timeline")
        return "merged",True
    if obj["merged_at"] is not None:_err("impossible_pr_state")
    if obj["state"]=="open":
        if obj["closed_at"] is not None:_err("impossible_pr_state")
        return "open",False
    c=_timestamp(obj["closed_at"],observed)
    if not created<=c<=updated:_err("impossible_pr_timeline")
    return "closed_unmerged",False


def _metadata(scope,obj,observed):
    if type(obj) is not dict or not _int(obj.get("id"),1) or type(obj.get("number")) is not int:
        _err("invalid_metadata")
    if obj["number"]!=scope["target_number"]:
        _err("metadata_number_mismatch")
    _metadata_url_ok(scope,obj.get("url"))
    _metadata_url_ok(scope,obj.get("html_url"),host="github.com")
    if scope["target_kind"]=="issue" and obj.get("pull_request") is not None:
        _err("issue_pull_kind_mismatch")
    state="unknown";merged=None
    if scope["target_kind"]=="pull":
        b=obj.get("base")
        if type(b) is not dict or type(b.get("repo")) is not dict or _repo(b["repo"].get("full_name"))!=scope["repository"]:
            _err("pull_base_repository_mismatch")
        state,merged=_pr_state(obj,observed)
    count=obj.get("comments")
    if not _int(count,0,MAX_COUNT):_err("metadata_count_unknown")
    updated=_timestamp(obj.get("updated_at"),observed)
    created=_timestamp(obj.get("created_at"),observed)
    if updated<created:_err("unordered_source_timestamps")
    record=_record(obj,observed,detail=True) if scope["collection"]=="pull-detail" else None
    return {"id":obj["id"],"count":1 if scope["collection"]=="pull-detail" else count,
            "updated":updated,"state":state,"merged":merged,"record":record}


# Identity mismatch means the response is rejected entirely, not silently
# accepted as content from another repo/target. Other malformed/incomplete
# payloads are explicit unknown results without records.
_SCOPE_ERRORS=frozenset(("invalid_url_origin","invalid_url","metadata_target_mismatch","metadata_number_mismatch",
                          "comment_target_mismatch","comment_link_mismatch","issue_pull_kind_mismatch",
                          "pull_base_repository_mismatch","invalid_repository"))


def _read_meta(scope,response,budget):
    if response is None:return None
    cap=_data(response,budget=budget)
    _metadata_url_ok(scope,response["request_url"])
    obs=response["observed_at"]
    m=None
    if cap["outcome"]=="ok":
        try:m=_metadata(scope,cap["parsed"],obs)
        except AdapterError as e:
            if str(e) in _SCOPE_ERRORS:raise
            cap["outcome"]="unknown"
    return {"data":m,"outcome":cap["outcome"],"sha":cap["body_sha256"],"observed_at":obs}


def normalize_pages(scope:dict,responses:dict,fetched_at:int)->dict:
    """Return exact, bounded, redacted fixture correlation; never authenticate a reporter.

    responses contains opening, pages (ordered), closing; every response is a
    JSON-compatible dictionary with b64 of exact observed response bytes.
    Missing metadata is None, not invented count. Rejected shape/scope raises
    AdapterError; failed/truncated payload emits unknown/partial status.
    """
    s=_scope(scope)
    if not _int(fetched_at,1) or type(responses) is not dict or set(responses)!={"opening","pages","closing"}:
        _err("invalid_batch")
    raw_pages=responses["pages"]
    if type(raw_pages) is not list or len(raw_pages)>MAX_PAGES or s["collection"]=="pull-detail" and len(raw_pages)>1:
        _err("page_budget")
    budget=[0];pages=[]
    opening=_read_meta(s,responses["opening"],budget)
    if opening and opening["outcome"] in ("blocked","rate_limited","not_found") and (raw_pages or responses["closing"] is not None):
        _err("unexpected_read_after_access_failure")
    previous=opening["observed_at"] if opening is not None else 0
    ids=[];detail_fact=None
    for index,r in enumerate(raw_pages,1):
        cap=_data(r,budget=budget)
        if s["collection"]=="pull-detail":
            _metadata_url_ok(s,r["request_url"])
        elif _comment_page_number(s,r["request_url"])!=index:
            _err("page_sequence_or_scope_mismatch")
        if r["observed_at"]<previous or r["observed_at"]>fetched_at:
            _err("unordered_capture_time")
        previous=r["observed_at"]
        if pages and (pages[-1]["outcome"]!="ok" or not pages[-1]["continuation_known"] or pages[-1]["next_page"]!=index):
            _err("unexpected_page_after_terminal")
        outcome=cap["outcome"];known=False;nxt=None;records=[]
        if outcome=="ok":
            if s["collection"]=="pull-detail":
                if "link" in cap["headers"]:
                    outcome="unknown"
                else:
                    try:
                        detail_fact=_metadata(s,cap["parsed"],r["observed_at"])
                        records=[detail_fact["record"]];known=True
                    except AdapterError as e:
                        if str(e) in _SCOPE_ERRORS:raise
                        outcome="unknown"
            else:
                items=cap["parsed"]
                if type(items) is not list or len(items)>PAGE_SIZE:
                    outcome="unknown"
                else:
                    try:
                        for item in items:
                            record=_record(item,r["observed_at"])
                            _comment_identity(s,item,record["item_id"])
                            records.append(record)
                    except AdapterError as e:
                        if str(e) in _SCOPE_ERRORS:raise
                        outcome="unknown";records=[]
                    if outcome=="ok":
                        known,nxt=_header_link(s,cap["headers"],r["headers_complete"],index)
                        if nxt is not None and len(records)!=PAGE_SIZE:
                            known=False;nxt=None
        row_ids=[r["item_id"] for r in records]
        if row_ids!=sorted(set(row_ids)) or (ids and row_ids and row_ids[0]<=ids[-1]):
            _err("duplicate_or_reordered_item_ids")
        ids.extend(row_ids)
        if outcome!="ok":
            row_ids=[];records=[];known=False;nxt=None;detail_fact=None
        p={"seq":index,"request_page":index,"next_page":nxt,"continuation_known":known,
           "scope_key":s["scope_key"],"observed_at":r["observed_at"],"http_status":r["http_status"],
           "content_type":cap["content_type"],"body_sha256":cap["body_sha256"],
           "item_ids":row_ids,"records":records,"outcome":outcome}
        pages.append(_seal(p,"page_sha256"))
    if pages and pages[-1]["outcome"] in ("blocked","rate_limited","not_found") and responses["closing"] is not None:
        _err("unexpected_read_after_access_failure")
    closing=_read_meta(s,responses["closing"],budget)
    if closing is not None and (closing["observed_at"]<previous or closing["observed_at"]>fetched_at):
        _err("unordered_capture_time")
    if opening is not None and opening["observed_at"]>fetched_at:
        _err("unordered_capture_time")
    a=opening["data"] if opening else None;b=closing["data"] if closing else None
    if a and b and a["id"]!=b["id"]:
        _err("metadata_identity_changed")
    stable=bool(a and b and a["count"]==b["count"] and a["updated"]==b["updated"] and
                a["state"]==b["state"] and opening["sha"]==closing["sha"])
    pr_state=a["state"] if stable else "unknown";pr_merged=None
    complete=bool(pages and stable and all(p["outcome"]=="ok" for p in pages) and
          pages[-1]["continuation_known"] and pages[-1]["next_page"] is None and len(ids)==a["count"])
    if s["collection"]=="pull-detail":
        complete=bool(complete and detail_fact and detail_fact["id"]==a["id"]==b["id"] and
            detail_fact["state"]==a["state"]==b["state"] and detail_fact["merged"]==a["merged"]==b["merged"] and
            detail_fact["updated"]==a["updated"]==b["updated"] and pages[0]["body_sha256"]==opening["sha"]==closing["sha"])
        pr_state=detail_fact["state"] if complete else "unknown"
        pr_merged=detail_fact["merged"] if complete else None
    if complete:terminal="complete" if ids else "empty"
    elif ids:terminal="partial"
    else:
        end=pages[-1]["outcome"] if pages else (opening["outcome"] if opening and opening["outcome"]!="ok" else
            (closing["outcome"] if closing else "unknown"))
        terminal=end if end in ("blocked","rate_limited","not_found") else "unknown"
    body={"schema":SCHEMA,"simulated":True,"scope":s,"fetched_at":fetched_at,
          "expected_count_start":a["count"] if a else None,
          "expected_count_end":b["count"] if b else None,
          "opening_observed_at":opening["observed_at"] if opening else None,
          "closing_observed_at":closing["observed_at"] if closing else None,
          "opening_sha256":opening["sha"] if opening else None,"closing_sha256":closing["sha"] if closing else None,
          "pages":pages,"pr_state":pr_state,"pr_merged":pr_merged,"terminal":terminal}
    return _seal(body,"envelope_sha256")


def main(argv=None):
    from .github_fixtures import make_fixture,FIXTURE_NAMES
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture",choices=FIXTURE_NAMES,required=True)
    args=parser.parse_args(argv)
    try:result=normalize_pages(*make_fixture(args.fixture))
    except AdapterError as e:
        print(json.dumps({"simulated":True,"rejected":True,"reason":str(e)},sort_keys=True));return 2
    print(json.dumps(result,sort_keys=True,indent=2));return 0


if __name__=="__main__":raise SystemExit(main())
