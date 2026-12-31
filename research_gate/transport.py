"""Offline request-budget and replay guardian for exact public API fixtures.

No HTTP client, DNS, sockets, browser fallback, credentials, proxy, account
switching or retries. A permit is a synthetic bounded plan, not authorization
or proof that bytes were actually received from an official service. The
trusted serialized caller owns and retains returned state. Reports contain
counts/reasons only, never endpoint URLs, scope IDs, headers, or post content.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from hashlib import sha256
import json
import math
import re

MAX_INT=(1<<53)-1
MAX_PAGES=128
MAX_TOTAL_BYTES=16*1024*1024
MAX_RESPONSE_BYTES=1024*1024
MAX_FRONTIER=512
MAX_CHILDREN=256
MAX_COMMENT_IDS=MAX_PAGES*100
_OWNER=re.compile(r"[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?\Z",re.ASCII)
_REPO=re.compile(r"[a-z0-9_.-]{1,100}\Z",re.ASCII)
_HEX=re.compile(r"[0-9a-f]{64}\Z",re.ASCII)
_GITHUB_PREFIX="https://api.github.com"
_HN_PREFIX="https://hacker-news.firebaseio.com"
_GITHUB_HEADERS=(("Accept","application/vnd.github+json"),("User-Agent","ResearchCoverageGate-fixture"))
_HN_HEADERS=(("Accept","application/json"),("User-Agent","ResearchCoverageGate-fixture"))
_HN_JSON_TYPES=frozenset(("application/json","application/json; charset=utf-8"))
_GH_JSON_TYPES=_HN_JSON_TYPES|{"application/vnd.github+json","application/vnd.github+json; charset=utf-8"}


def _int(x,low=0,high=MAX_INT):return type(x) is int and low<=x<=high

def _hex(x):return type(x) is str and len(x)==64 and _HEX.fullmatch(x) is not None

def _hash(v):return sha256(json.dumps(v,ensure_ascii=True,separators=(",",":"),sort_keys=True,allow_nan=False).encode("ascii")).hexdigest()


@dataclass(frozen=True,slots=True)
class GitHubScope:
    repository:str  # selected lowercase owner/repo, exact route only
    target_kind:str  # issue | pull
    target_number:int
    collection:str="issue-comments"  # issue-comments | pull-detail
    per_page:int=50


@dataclass(frozen=True,slots=True)
class HNThreadScope:
    root_item_id:int  # selected official Firebase item, descendants only


def _scope(s):
    if type(s) is GitHubScope:
        if (type(s.repository) is not str or len(s.repository)>140 or s.repository.count("/")!=1
                or type(s.target_kind) is not str or s.target_kind not in ("issue","pull")
                or not _int(s.target_number,1) or not _int(s.per_page,1,100)
                or type(s.collection) is not str or s.collection not in ("issue-comments","pull-detail")
                or s.collection=="pull-detail" and s.target_kind!="pull"):return False
        owner,repo=s.repository.split("/")
        return _OWNER.fullmatch(owner) is not None and _REPO.fullmatch(repo) is not None and repo not in (".","..")
    return type(s) is HNThreadScope and _int(s.root_item_id,1)


def _scope_key(s):
    return ["github",s.repository,s.target_kind,s.target_number,s.collection,s.per_page] if type(s) is GitHubScope else ["hn",s.root_item_id]


def _provider(s):return "github" if type(s) is GitHubScope else "hn"


@dataclass(frozen=True,slots=True)
class Budget:
    max_pages:int=32  # includes opening/closing metadata requests
    max_total_bytes:int=8*1024*1024
    max_response_bytes:int=256*1024
    max_elapsed_ms:int=60_000


def _budget(b):
    return (type(b) is Budget and _int(b.max_pages,1,MAX_PAGES)
            and _int(b.max_total_bytes,1,MAX_TOTAL_BYTES)
            and _int(b.max_response_bytes,1,min(MAX_RESPONSE_BYTES,b.max_total_bytes))
            and _int(b.max_elapsed_ms,1,3_600_000))


@dataclass(frozen=True,slots=True)
class Continuation:
    stage:str  # gh_open | gh_comments | gh_detail | gh_close | hn_item
    ordinal:int  # page for gh_comments, item ID for hn_item, 0 for meta
    parent_id:int|None  # exact HN parent; root has None
    parent_request_sha256:str|None
    token:str


@dataclass(frozen=True,slots=True)
class RequestEnvelope:
    continuation_token:str
    method:str
    url:str
    headers:tuple[tuple[str,str],...]
    follow_redirects:bool=False
    proxy_url:str|None=None
    credential:str|None=None
    account_id:str|None=None
    account_switch:bool=False
    browser_fallback:bool=False
    source_kind:str="synthetic_fixture"


@dataclass(frozen=True,slots=True)
class Permit:
    request_sha256:str
    sequence:int
    continuation:Continuation
    envelope:RequestEnvelope
    issued_ms:int
    deadline_ms:int
    byte_limit:int
    authorized:bool=field(default=False,init=False)
    mode:str=field(default="offline_fixture",init=False)


@dataclass(frozen=True,slots=True)
class ResponseEnvelope:
    request_sha256:str
    final_url:str
    status_code:int|None
    content_type:str|None
    body:bytes|None
    observed_ms:int
    continuation_status:str="not_applicable"  # next | end | not_applicable | unknown
    next_url:str|None=None  # adapter's selected Link next only; exact canonical, never followed blindly
    declared_length:int|None=None
    redirected:bool=False
    location:str|None=None
    login_required:bool=False
    blocked:bool=False
    source_kind:str="synthetic_fixture"


@dataclass(frozen=True,slots=True)
class GuardState:
    scope:GitHubScope|HNThreadScope
    budget:Budget
    started_ms:int
    clock_floor_ms:int
    frontier:tuple[Continuation,...]
    pending:Permit|None=None
    requests_reserved:int=0
    responses_observed:int=0
    pages_accepted:int=0
    observed_bytes:int=0
    seen_hn_items:frozenset[int]=field(default_factory=frozenset)
    seen_comment_ids:frozenset[int]=field(default_factory=frozenset)
    accepted_body_digests:frozenset[str]=field(default_factory=frozenset)
    stop_reason:str|None=None


@dataclass(frozen=True,slots=True)
class TransportReport:
    provider:str
    requests_reserved:int
    responses_observed:int
    pages_accepted:int
    supplied_body_bytes:int
    remaining_pages:int
    remaining_bytes:int
    elapsed_ms:int
    stop_reason:str|None
    planned_scope_exhausted:bool
    mode:str=field(default="offline_fixture",init=False)
    live_network:bool=field(default=False,init=False)
    authorized:bool=field(default=False,init=False)


@dataclass(frozen=True,slots=True)
class GuardResult:
    state:GuardState
    accepted:bool
    reason:str
    report:TransportReport|None
    request:RequestEnvelope|None=None
    permit:Permit|None=None


_STOP=frozenset(("scope_exhausted","page_budget","byte_budget","time_budget","invalid_request_envelope",
                 "response_target_mismatch","response_metadata_unknown","http_forbidden","http_rate_limited",
                 "http_auth_required","http_redirect","http_status_unavailable","login_or_block_observed",
                 "non_json_response","oversized_response","response_length_mismatch","invalid_json_response",
                 "response_shape_or_scope_mismatch","response_replay_detected","invalid_continuation",
                 "continuation_capacity","response_transport_unavailable"))


def _token(s,stage,ordinal,parent,parent_request):
    return _hash(["research-gate-continuation-v1",_scope_key(s),stage,ordinal,parent,parent_request])


def _step(s,stage,ordinal=0,parent=None,parent_request=None):
    return Continuation(stage,ordinal,parent,parent_request,_token(s,stage,ordinal,parent,parent_request))


def _step_valid(s,c):
    if (type(c) is not Continuation or type(c.stage) is not str or not _int(c.ordinal)
            or (c.parent_id is not None and not _int(c.parent_id,1))
            or (c.parent_request_sha256 is not None and not _hex(c.parent_request_sha256)) or not _hex(c.token)):
        return False
    if type(s) is GitHubScope:
        allowed=("gh_open","gh_comments","gh_close") if s.collection=="issue-comments" else ("gh_open","gh_detail","gh_close")
        if c.stage not in allowed or c.parent_id is not None:return False
        if c.stage=="gh_comments" and not 1<=c.ordinal<=MAX_PAGES:return False
        if c.stage!="gh_comments" and c.ordinal!=0:return False
        if (c.stage=="gh_open")!=(c.parent_request_sha256 is None):return False
    else:
        if c.stage!="hn_item" or c.ordinal<1:return False
        if c.parent_id is None and (c.ordinal!=s.root_item_id or c.parent_request_sha256 is not None):return False
        if c.parent_id is not None and (c.parent_request_sha256 is None or c.parent_id==c.ordinal):return False
    return c.token==_token(s,c.stage,c.ordinal,c.parent_id,c.parent_request_sha256)


def _url(s,c):
    if type(s) is HNThreadScope:return f"{_HN_PREFIX}/v0/item/{c.ordinal}.json"
    prefix=f"{_GITHUB_PREFIX}/repos/{s.repository}"
    if c.stage=="gh_comments":return f"{prefix}/issues/{s.target_number}/comments?page={c.ordinal}&per_page={s.per_page}"
    kind="issues" if s.target_kind=="issue" else "pulls"
    return f"{prefix}/{kind}/{s.target_number}"


def _envelope(s,c):
    return RequestEnvelope(c.token,"GET",_url(s,c),_GITHUB_HEADERS if type(s) is GitHubScope else _HN_HEADERS)


def _envelope_valid(s,c,e):
    # No arbitrary URL parsing/normalization: exact canonical string generated
    # from bounded scope + token. Userinfo, alternate origin, fragments, percent
    # escapes, duplicate params, redirects, proxy/auth and fallback all differ.
    return (type(e) is RequestEnvelope and _hex(e.continuation_token)
            and type(e.method) is str and e.method=="GET" and type(e.url) is str and len(e.url)<=512
            and type(e.headers) is tuple and len(e.headers)==2
            and all(type(x) is tuple and len(x)==2 and all(type(y) is str and len(y)<=100 for y in x) for x in e.headers)
            and e.follow_redirects is False and e.proxy_url is None and e.credential is None and e.account_id is None
            and e.account_switch is False and e.browser_fallback is False and type(e.source_kind) is str
            and e.source_kind=="synthetic_fixture" and e==_envelope(s,c))


def _request_id(scope,step,sequence,issued,byte_limit):
    return _hash(["research-gate-request-v1",_scope_key(scope),step.token,sequence,issued,byte_limit])


def _state(s):
    if (type(s) is not GuardState or not _scope(s.scope) or not _budget(s.budget)
            or not _int(s.started_ms) or not _int(s.clock_floor_ms,s.started_ms)
            or not _int(s.requests_reserved,0,s.budget.max_pages)
            or not _int(s.responses_observed,0,s.requests_reserved)
            or not _int(s.pages_accepted,0,s.responses_observed)
            or not _int(s.observed_bytes)
            or type(s.frontier) is not tuple or len(s.frontier)>MAX_FRONTIER
            or any(not _step_valid(s.scope,c) for c in s.frontier)
            or len({c.token for c in s.frontier})!=len(s.frontier)
            or type(s.seen_hn_items) is not frozenset or len(s.seen_hn_items)>MAX_FRONTIER+MAX_PAGES
            or not all(_int(i,1) for i in s.seen_hn_items)
            or type(s.seen_comment_ids) is not frozenset or len(s.seen_comment_ids)>MAX_COMMENT_IDS
            or not all(_int(i,1) for i in s.seen_comment_ids)
            or type(s.accepted_body_digests) is not frozenset or len(s.accepted_body_digests)>MAX_PAGES
            or not all(_hex(x) for x in s.accepted_body_digests)
            or (s.stop_reason is not None and (type(s.stop_reason) is not str or s.stop_reason not in _STOP))
            or (s.stop_reason is not None and s.pending is not None)):
        return False
    if type(s.scope) is GitHubScope:
        if s.seen_hn_items or len(s.frontier)>1:return False
    else:
        if s.seen_comment_ids or s.scope.root_item_id not in s.seen_hn_items or any(c.ordinal not in s.seen_hn_items for c in s.frontier):return False
    if s.stop_reason=="scope_exhausted" and (s.frontier or s.pending is not None
            or not (s.requests_reserved==s.responses_observed==s.pages_accepted)
            or s.pages_accepted<(3 if type(s.scope) is GitHubScope else 1)
            or s.observed_bytes==0):return False
    if s.stop_reason is None and (s.observed_bytes>s.budget.max_total_bytes
            or (s.pending is None and not s.frontier)):return False
    if s.pending is not None:
        p=s.pending
        if (type(p) is not Permit or not _step_valid(s.scope,p.continuation)
                or not _envelope_valid(s.scope,p.continuation,p.envelope)
                or not _int(p.sequence,1,s.requests_reserved) or p.sequence!=s.requests_reserved
                or not _int(p.issued_ms,s.started_ms,s.clock_floor_ms)
                or not _int(p.deadline_ms,p.issued_ms) or p.deadline_ms!=min(MAX_INT,s.started_ms+s.budget.max_elapsed_ms)
                or not _int(p.byte_limit,1,min(s.budget.max_response_bytes,s.budget.max_total_bytes-s.observed_bytes))
                or not _hex(p.request_sha256) or p.request_sha256!=_request_id(s.scope,p.continuation,p.sequence,p.issued_ms,p.byte_limit)
                or p.authorized is not False or p.mode!="offline_fixture" or p.continuation.token in {c.token for c in s.frontier}):return False
        if s.requests_reserved!=s.responses_observed+1:return False
    elif s.stop_reason is None and s.requests_reserved!=s.responses_observed:return False
    return True


class GuardInputError(ValueError):pass


def create_guard(scope,*,now_ms:int,budget:Budget=Budget())->GuardState:
    if not _scope(scope) or not _budget(budget) or not _int(now_ms):raise GuardInputError("invalid_selected_fixture_scope_or_budget")
    if type(scope) is GitHubScope:
        first=_step(scope,"gh_open");seen=frozenset()
    else:
        first=_step(scope,"hn_item",scope.root_item_id);seen=frozenset((scope.root_item_id,))
    return GuardState(scope,budget,now_ms,now_ms,(first,),seen_hn_items=seen)


def _report(s):
    return TransportReport(_provider(s.scope),s.requests_reserved,s.responses_observed,s.pages_accepted,s.observed_bytes,
                           max(0,s.budget.max_pages-s.requests_reserved),max(0,s.budget.max_total_bytes-s.observed_bytes),
                           s.clock_floor_ms-s.started_ms,s.stop_reason,s.stop_reason=="scope_exhausted")


def _result(s,ok,reason,request=None,permit=None):return GuardResult(s,ok,reason,_report(s),request,permit)


def _stop(s,reason):return replace(s,stop_reason=reason,pending=None)


def _advance(s,now):
    if not _state(s):return None,GuardResult(s,False,"invalid_guard_state",None)
    if not _int(now) or now<s.clock_floor_ms:return None,GuardResult(s,False,"clock_rollback_or_invalid",None)
    s=replace(s,clock_floor_ms=now)
    if s.stop_reason is None and now>=min(MAX_INT,s.started_ms+s.budget.max_elapsed_ms):s=_stop(s,"time_budget")
    return s,None


def inspect(state:GuardState,*,now_ms:int)->GuardResult:
    s,err=_advance(state,now_ms)
    return err if err else _result(s,True,"fixture_budget_report")


def _available(s):
    if s.stop_reason:return s,s.stop_reason
    if s.pending:return s,"request_already_pending"
    if not s.frontier:return _stop(s,"scope_exhausted"),"scope_exhausted"
    if s.requests_reserved>=s.budget.max_pages:return _stop(s,"page_budget"),"page_budget"
    if s.observed_bytes>=s.budget.max_total_bytes:return _stop(s,"byte_budget"),"byte_budget"
    return s,None


def preview_next(state:GuardState,*,now_ms:int)->GuardResult:
    """Return exactly one canonical next envelope, no reservation or network."""
    s,err=_advance(state,now_ms)
    if err:return err
    s,why=_available(s)
    return _result(s,False,why) if why else _result(s,True,"fixture_next_request",request=_envelope(s.scope,s.frontier[0]))


def reserve_request(state:GuardState,request:RequestEnvelope,*,now_ms:int)->GuardResult:
    """Reserve a single request before transport; no retry or alternate path."""
    s,err=_advance(state,now_ms)
    if err:return err
    s,why=_available(s)
    if why:return _result(s,False,why)
    step=s.frontier[0]
    if not _envelope_valid(s.scope,step,request):return _result(_stop(s,"invalid_request_envelope"),False,"invalid_request_envelope")
    limit=min(s.budget.max_response_bytes,s.budget.max_total_bytes-s.observed_bytes)
    seq=s.requests_reserved+1
    p=Permit(_request_id(s.scope,step,seq,now_ms,limit),seq,step,request,now_ms,
             min(MAX_INT,s.started_ms+s.budget.max_elapsed_ms),limit)
    s=replace(s,pending=p,frontier=s.frontier[1:],requests_reserved=seq)
    return _result(s,True,"fixture_request_reserved",permit=p)


def _json_payload(data):
    def pairs(rows):
        result={}
        for k,v in rows:
            if k in result:raise ValueError("duplicate")
            result[k]=v
        return result
    def invalid(_):raise ValueError("nonfinite")
    def finite(v):
        n=float(v)
        if not math.isfinite(n):raise ValueError("nonfinite")
        return n
    # Body already bounded by exact permit. Parse strict UTF-8 only; no raw data retained.
    return json.loads(data.decode("utf-8",errors="strict"),object_pairs_hook=pairs,parse_constant=invalid,parse_float=finite)


def _exact_response_type(r):
    return (type(r) is ResponseEnvelope and _hex(r.request_sha256) and type(r.source_kind) is str
            and r.source_kind=="synthetic_fixture" and type(r.final_url) is str and len(r.final_url)<=512
            and (r.status_code is None or _int(r.status_code,100,599))
            and (r.content_type is None or (type(r.content_type) is str and len(r.content_type)<=100))
            and (r.body is None or type(r.body) is bytes) and _int(r.observed_ms)
            and type(r.continuation_status) is str and r.continuation_status in ("next","end","not_applicable","unknown")
            and (r.next_url is None or (type(r.next_url) is str and len(r.next_url)<=512))
            and (r.declared_length is None or _int(r.declared_length))
            and type(r.redirected) is bool and (r.location is None or (type(r.location) is str and len(r.location)<=512))
            and type(r.login_required) is bool and type(r.blocked) is bool)


def _payload_steps(s,p,r,data):
    step=p.continuation;scope=s.scope
    if type(scope) is GitHubScope:
        if step.stage in ("gh_open","gh_detail","gh_close"):
            if (type(data) is not dict or not _int(data.get("number"),1) or data["number"]!=scope.target_number
                    or not _int(data.get("comments"),0) or type(data.get("url")) is not str
                    or data["url"]!=_url(scope,step)):
                return "response_shape_or_scope_mismatch",(),s.seen_hn_items,s.seen_comment_ids
            if r.continuation_status!="not_applicable" or r.next_url is not None:return "invalid_continuation",(),s.seen_hn_items,s.seen_comment_ids
            if step.stage=="gh_open":
                steps=(_step(scope,"gh_comments",1,parent_request=p.request_sha256),) if scope.collection=="issue-comments" else (_step(scope,"gh_detail",parent_request=p.request_sha256),)
            elif step.stage=="gh_detail":steps=(_step(scope,"gh_close",parent_request=p.request_sha256),)
            else:steps=()
            return None,steps,s.seen_hn_items,s.seen_comment_ids
        issue_url=f"{_GITHUB_PREFIX}/repos/{scope.repository}/issues/{scope.target_number}"
        if (type(data) is not list or len(data)>scope.per_page or any(type(x) is not dict or not _int(x.get("id"),1)
                or type(x.get("issue_url")) is not str or x["issue_url"]!=issue_url
                or type(x.get("url")) is not str or x["url"]!=f"{_GITHUB_PREFIX}/repos/{scope.repository}/issues/comments/{x['id']}" for x in data)):
            return "response_shape_or_scope_mismatch",(),s.seen_hn_items,s.seen_comment_ids
        ordered=[x["id"] for x in data];ids=set(ordered)
        if (ordered!=sorted(ids) or ids&s.seen_comment_ids or
                (ordered and s.seen_comment_ids and ordered[0]<=max(s.seen_comment_ids))):
            return "response_replay_detected",(),s.seen_hn_items,s.seen_comment_ids
        if r.continuation_status=="next":
            next_step=_step(scope,"gh_comments",step.ordinal+1,parent_request=p.request_sha256)
            if len(data)!=scope.per_page or not _step_valid(scope,next_step) or r.next_url!=_url(scope,next_step):return "invalid_continuation",(),s.seen_hn_items,s.seen_comment_ids
            steps=(next_step,)
        elif r.continuation_status=="end" and r.next_url is None:
            steps=(_step(scope,"gh_close",parent_request=p.request_sha256),)
        else:return "invalid_continuation",(),s.seen_hn_items,s.seen_comment_ids
        if len(s.seen_comment_ids)+len(ids)>MAX_COMMENT_IDS:return "continuation_capacity",(),s.seen_hn_items,s.seen_comment_ids
        return None,steps,s.seen_hn_items,s.seen_comment_ids|ids
    if r.continuation_status!="not_applicable" or r.next_url is not None:
        return "invalid_continuation",(),s.seen_hn_items,s.seen_comment_ids
    if (type(data) is not dict or not _int(data.get("id"),1) or data["id"]!=step.ordinal
            or (step.parent_id is not None and (not _int(data.get("parent"),1) or data["parent"]!=step.parent_id))
            or (step.parent_id is not None and data.get("type")!="comment")
            or (step.parent_id is None and data.get("type") not in ("story","comment","job","poll"))):
        return "response_shape_or_scope_mismatch",(),s.seen_hn_items,s.seen_comment_ids
    kids=data.get("kids",[])
    if type(kids) is not list or len(kids)>MAX_CHILDREN or any(not _int(x,1) for x in kids):return "invalid_continuation",(),s.seen_hn_items,s.seen_comment_ids
    ids=set(kids)
    if len(ids)!=len(kids) or ids&s.seen_hn_items:return "invalid_continuation",(),s.seen_hn_items,s.seen_comment_ids
    if len(s.frontier)+len(kids)>MAX_FRONTIER or len(s.seen_hn_items)+len(kids)>MAX_FRONTIER+MAX_PAGES:return "continuation_capacity",(),s.seen_hn_items,s.seen_comment_ids
    steps=tuple(_step(scope,"hn_item",kid,parent=step.ordinal,parent_request=p.request_sha256) for kid in kids)
    return None,steps,s.seen_hn_items|ids,s.seen_comment_ids


def observe_response(state:GuardState,response:ResponseEnvelope,*,now_ms:int)->GuardResult:
    """Consume exact matching selected synthetic response; no retries/fallback."""
    # If the exact in-flight response is supplied at/after the deadline before
    # an inspect has already closed the request, count its delivered local bytes
    # and stop without parsing. Never silently report zero supplied bytes for
    # this observed late matched response. Unmatched/closed replies not counted.
    if (type(state) is GuardState and _int(now_ms) and _int(state.started_ms)
            and type(state.budget) is Budget and _int(state.budget.max_elapsed_ms,1,3_600_000)
            and now_ms>=min(MAX_INT,state.started_ms+state.budget.max_elapsed_ms)
            and _state(state) and state.stop_reason is None and state.pending is not None
            and now_ms>=state.clock_floor_ms and type(response) is ResponseEnvelope
            and _hex(response.request_sha256) and response.request_sha256==state.pending.request_sha256):
        n=len(response.body) if type(response.body) is bytes else 0
        s=replace(state,clock_floor_ms=now_ms,responses_observed=state.responses_observed+1,
                  observed_bytes=min(MAX_INT,state.observed_bytes+n))
        return _result(_stop(s,"time_budget"),False,"time_budget")
    s,err=_advance(state,now_ms)
    if err:return err
    if s.stop_reason:return _result(s,False,s.stop_reason)
    p=s.pending
    # Unmatched stale response cannot consume current request, budget, or token.
    if p is None or type(response) is not ResponseEnvelope or not _hex(response.request_sha256) or response.request_sha256!=p.request_sha256:
        return _result(s,False,"unmatched_or_replayed_response")
    r=response
    # Account supplied body even for a rejected matching response. This records
    # only bytes handed to this local function; the adapter must enforce permit
    # byte cap BEFORE reading network data (not implemented here).
    observed=len(r.body) if type(r.body) is bytes else 0
    s=replace(s,pending=None,responses_observed=s.responses_observed+1,observed_bytes=min(MAX_INT,s.observed_bytes+observed))
    def reject(reason):return _result(_stop(s,reason),False,reason)
    if not _exact_response_type(r) or not p.issued_ms<=r.observed_ms<=now_ms or r.observed_ms>=p.deadline_ms:return reject("response_metadata_unknown")
    if r.login_required or r.blocked:return reject("login_or_block_observed")
    if r.status_code==403:return reject("http_forbidden")
    if r.status_code==429:return reject("http_rate_limited")
    if r.status_code==401 or r.status_code==407:return reject("http_auth_required")
    if r.redirected or r.location is not None or (r.status_code is not None and 300<=r.status_code<400):return reject("http_redirect")
    if r.final_url!=p.envelope.url:return reject("response_target_mismatch")
    if r.status_code is None:return reject("response_transport_unavailable")
    if r.status_code!=200:return reject("http_status_unavailable")
    if r.body is None:return reject("response_metadata_unknown")
    if observed>p.byte_limit or s.observed_bytes>s.budget.max_total_bytes:return reject("oversized_response")
    if r.declared_length is not None and r.declared_length!=observed:return reject("response_length_mismatch")
    if r.content_type not in (_GH_JSON_TYPES if type(s.scope) is GitHubScope else _HN_JSON_TYPES):return reject("non_json_response")
    try:data=_json_payload(r.body)
    except (ValueError,UnicodeError,RecursionError,OverflowError):return reject("invalid_json_response")
    body_digest=sha256(r.body).hexdigest()
    # Exact opening/closing/pull-detail metadata may legitimately be identical. Other
    # repeated page bodies are not new coverage. Comment IDs also checked.
    if p.continuation.stage not in ("gh_open","gh_detail","gh_close") and body_digest in s.accepted_body_digests:
        return reject("response_replay_detected")
    why,steps,seen_hn,seen_comments=_payload_steps(s,p,r,data)
    if why:return reject(why)
    # HN uses FIFO children from only the exact accepted parent item. GitHub
    # continues the fixed page sequence or exact closing metadata request.
    frontier=s.frontier+steps
    s=replace(s,frontier=frontier,pages_accepted=s.pages_accepted+1,
              seen_hn_items=seen_hn,seen_comment_ids=seen_comments,accepted_body_digests=s.accepted_body_digests|{body_digest})
    s,why=_available(s)
    return _result(s,True,"fixture_response_classified" if why is None else "fixture_response_classified_and_stopped")


def stop_unavailable(state:GuardState,request_sha256:str,*,now_ms:int)->GuardResult:
    """Explicit timeout/transport unavailable for exact pending fixture; terminal."""
    s,err=_advance(state,now_ms)
    if err:return err
    if s.stop_reason:return _result(s,False,s.stop_reason)
    if s.pending is None or not _hex(request_sha256) or request_sha256!=s.pending.request_sha256:
        return _result(s,False,"unmatched_or_replayed_response")
    return _result(_stop(s,"response_transport_unavailable"),True,"fixture_transport_stopped")
