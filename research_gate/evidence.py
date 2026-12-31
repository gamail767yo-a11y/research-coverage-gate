"""Clean-room coverage evidence validation for exact user-selected fixtures.

No network or GitHub API/authentication. Only the agreed normalized JSON
envelope is inspected. COMPLETE/EMPTY mean all observed page/count/order/time
metadata is consistent for this specific selected endpoint during its declared
fixture collection window. Equal opening/closing counts do NOT prove an
immutable source snapshot, no unseen comments, no complaints, or all sources.
Hashes seal local declarations, not authenticated source content. No posting,
request, merge or authorization. Raw repo/item IDs, body hashes and private
receipt digests are never projected by public_summary().
"""
from __future__ import annotations
from dataclasses import dataclass, replace
from enum import Enum
from hashlib import sha256
import hmac
import json
import re
import secrets
from threading import RLock

SCHEMA="research-coverage.github.v1"
MAX_CLOCK=(1<<53)-1
MAX_PAGES=20
MAX_ITEMS=1000
MAX_PAGE_ITEMS=50
MAX_AGE_MS=7*24*60*60*1000
MAX_SCOPES=128
MAX_COUNT=1_000_000
DEFAULT_AGE_MS=300_000
_REPO=re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9._-]{1,100}\Z",re.ASCII)
_SHA=re.compile(r"[0-9a-f]{64}\Z",re.ASCII)
_MIME=re.compile(r"[a-z0-9!#$&^_.+-]{1,48}/[a-z0-9!#$&^_.+-]{1,48}\Z",re.ASCII)
_JSON_MIME=frozenset(("application/json","application/vnd.github+json"))
_SCOPE=frozenset(("provider","repository","target_kind","target_number","collection","scope_key"))
_TOP=frozenset(("schema","simulated","scope","fetched_at","expected_count_start","expected_count_end",
                "opening_observed_at","closing_observed_at","opening_sha256","closing_sha256",
                "pages","pr_state","pr_merged","terminal","envelope_sha256"))
_PAGE=frozenset(("seq","request_page","next_page","continuation_known","scope_key","observed_at",
                 "http_status","content_type","body_sha256","item_ids","records","outcome","page_sha256"))
_RECORD=frozenset(("item_id","created_at","updated_at","author_association","body_sha256"))
_ASSOC=frozenset(("COLLABORATOR","CONTRIBUTOR","FIRST_TIMER","FIRST_TIME_CONTRIBUTOR",
                  "MEMBER","NONE","OWNER","MANNEQUIN"))
_OUTCOME=frozenset(("ok","blocked","rate_limited","not_found","unknown"))
_TERMINAL=frozenset(("complete","partial","empty","blocked","rate_limited","not_found","unknown"))
_PR=frozenset(("open","closed_unmerged","merged","unknown"))


class CoverageState(str,Enum):
    COMPLETE="COMPLETE"
    EMPTY="EMPTY"
    PARTIAL="PARTIAL"
    BLOCKED="BLOCKED"
    RATE_LIMITED="RATE_LIMITED"
    STALE="STALE"
    UNKNOWN="UNKNOWN"


class EvidenceError(ValueError):
    def __init__(self,code):
        self.code=code
        super().__init__(code)


def _fail(code):
    raise EvidenceError(code) from None


def _exact(value,fields):
    return type(value) is dict and value.keys()==fields


def _integer(value,low=0,high=MAX_CLOCK):
    return type(value) is int and low<=value<=high


def _optional_int(value,low=0,high=MAX_CLOCK):
    return value is None or _integer(value,low,high)


def _hash_id(value):
    return type(value) is str and bool(_SHA.fullmatch(value))


def _optional_sha(value):
    return value is None or _hash_id(value)


def _choice(value,choices):
    return type(value) is str and value in choices


def canonical_sha256(value):
    """Exact canonical JSON declaration digest, not source authentication."""
    try:
        raw=json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,
                       allow_nan=False).encode("ascii")
    except (ValueError,TypeError,UnicodeError,RecursionError):
        _fail("invalid_json")
    return sha256(raw).hexdigest()


def _seal(value,field):
    return canonical_sha256({k:v for k,v in value.items() if k!=field})


def _scope(value):
    if not _exact(value,_SCOPE):
        _fail("invalid_scope")
    value=dict(value)
    if not _exact(value,_SCOPE):
        _fail("invalid_scope")
    repo=value["repository"]
    if (value["provider"]!="github" or type(value["provider"]) is not str or
            type(repo) is not str or not _REPO.fullmatch(repo) or repo!=repo.lower() or repo.split("/",1)[1] in (".","..") or
            not _choice(value["target_kind"],("issue","pull")) or not _integer(value["target_number"],1) or
            not _choice(value["collection"],("issue-comments","pull-detail")) or
            value["collection"]=="pull-detail" and value["target_kind"]!="pull" or
            not _hash_id(value["scope_key"])):
        _fail("invalid_scope")
    if value["scope_key"]!=_seal(value,"scope_key"):
        _fail("scope_digest_mismatch")
    return value


def make_scope(repository,target_kind,target_number,collection="issue-comments"):
    """Explicit declared endpoint identity. Never discovers repositories."""
    value={"provider":"github","repository":repository,"target_kind":target_kind,
           "target_number":target_number,"collection":collection}
    # Prevent arbitrary attacker object serialization before syntactic validation.
    if (type(repository) is not str or len(repository)>140 or
            not _choice(target_kind,("issue","pull")) or not _integer(target_number,1) or
            not _choice(collection,("issue-comments","pull-detail"))):
        _fail("invalid_scope")
    value["repository"]=repository.lower()
    value["scope_key"]=canonical_sha256(value)
    return _scope(value)


@dataclass(frozen=True,slots=True)
class CoverageResult:
    state: CoverageState
    reason: str
    scope_key: str | None = None
    envelope_sha256: str | None = None
    fetched_at_ms: int | None = None
    evaluated_at_ms: int | None = None
    expected_count: int | None = None
    observed_unique_count: int | None = None
    known_opening_count: int | None = None
    known_closing_count: int | None = None
    pages_observed: int | None = None
    verified_item_ids: tuple[int,...] | None = None  # private trusted scope only
    terminal: str | None = None  # declared adapter hint, never authority
    pr_state: str = "unknown"    # reported explicit metadata; not inferred closure
    pr_merged: bool | None = None
    duplicate: bool = False
    simulated: bool = True
    source_authenticated: bool = False
    snapshot_stability_proven: bool = False
    global_no_complaints: bool = False
    action_authorized: bool = False
    executed: bool = False


def _unknown(reason,now=None):
    return CoverageResult(CoverageState.UNKNOWN,reason,evaluated_at_ms=now if _integer(now) else None)


def _record(value, observed_at):
    if not _exact(value,_RECORD):
        _fail("invalid_record")
    value=dict(value)
    if (not _exact(value,_RECORD) or not _integer(value["item_id"],1)
            or not _optional_int(value["created_at"],1) or not _optional_int(value["updated_at"],1)
            or value["author_association"] is not None and not _choice(value["author_association"],_ASSOC)
            or not _optional_sha(value["body_sha256"])):
        _fail("invalid_record")
    c,u=value["created_at"],value["updated_at"]
    if (c is not None and u is not None and u<c or
            observed_at is not None and any(t is not None and t>observed_at for t in (c,u))):
        _fail("record_time_inconsistent")
    return value


def _http_outcome(status,outcome):
    if status in (401,403):
        return outcome=="blocked" or status==403 and outcome=="rate_limited"
    if status==429:return outcome=="rate_limited"
    if status==404:return outcome=="not_found"
    if status==200:return outcome in ("ok","unknown")
    return outcome=="unknown"


def _page(value,scope,position):
    if not _exact(value,_PAGE):_fail("invalid_page_shape")
    value=dict(value)
    if (not _exact(value,_PAGE) or not _integer(value["seq"],1,MAX_PAGES)
            or not _integer(value["request_page"],1,MAX_PAGES)
            or value["seq"]!=position or value["request_page"]!=position
            or not _optional_int(value["next_page"],1,MAX_PAGES+1)
            or type(value["continuation_known"]) is not bool or value["scope_key"]!=scope["scope_key"]
            or not _hash_id(value["scope_key"]) or not _optional_int(value["observed_at"],1)
            or not _integer(value["http_status"],100,599) or not _optional_sha(value["body_sha256"])
            or not _choice(value["outcome"],_OUTCOME) or not _hash_id(value["page_sha256"])):
        _fail("invalid_page_identity_or_metadata")
    mime=value["content_type"]
    if mime is not None and (type(mime) is not str or not _MIME.fullmatch(mime)):
        _fail("invalid_content_type")
    if not _http_outcome(value["http_status"],value["outcome"]):
        _fail("inconsistent_http_outcome")
    nxt=value["next_page"]
    if (nxt is not None and (not value["continuation_known"] or nxt!=position+1)
            or value["outcome"]!="ok" and (nxt is not None or value["continuation_known"])):
        _fail("invalid_page_continuation")
    ids,records=value["item_ids"],value["records"]
    if (type(ids) is not list or type(records) is not list or len(ids)>MAX_PAGE_ITEMS
            or len(records)>MAX_PAGE_ITEMS):
        _fail("page_item_capacity")
    ids=list(ids); supplied=tuple(records)
    if (len(ids)>MAX_PAGE_ITEMS or len(supplied)>MAX_PAGE_ITEMS or len(ids)!=len(supplied)
            or any(not _integer(x,1) for x in ids) or ids!=sorted(set(ids))):
        _fail("invalid_page_items")
    normalized=[_record(row,value["observed_at"]) for row in supplied]
    if [r["item_id"] for r in normalized]!=ids:
        _fail("page_record_identity_mismatch")
    if value["outcome"]=="ok":
        if (mime not in _JSON_MIME or value["body_sha256"] is None or
                any(any(r[k] is None for k in ("created_at","updated_at","author_association","body_sha256"))
                    for r in normalized)):
            _fail("missing_ok_page_record_evidence")
        if nxt is not None and not ids:
            _fail("empty_continuation_page")
    elif ids or normalized:
        # Failed/inaccessible/non-JSON page cannot contribute item evidence.
        _fail("items_on_unverified_page")
    value["item_ids"],value["records"]=ids,normalized
    if value["page_sha256"]!=_seal(value,"page_sha256"):
        _fail("page_digest_mismatch")
    return value


def _validate(value, expected_scope):
    if not _exact(value,_TOP):_fail("invalid_envelope_shape")
    value=dict(value)
    if (not _exact(value,_TOP) or type(value["schema"]) is not str or value["schema"]!=SCHEMA
            or value["simulated"] is not True or not _integer(value["fetched_at"],1)
            or not _optional_int(value["expected_count_start"],0,MAX_COUNT) or not _optional_int(value["expected_count_end"],0,MAX_COUNT)
            or not _optional_int(value["opening_observed_at"],1) or not _optional_int(value["closing_observed_at"],1)
            or not _optional_sha(value["opening_sha256"]) or not _optional_sha(value["closing_sha256"])
            or not _choice(value["pr_state"],_PR)
            or value["pr_merged"] is not None and type(value["pr_merged"]) is not bool
            or not _choice(value["terminal"],_TERMINAL) or not _hash_id(value["envelope_sha256"])
            or type(value["pages"]) is not list or len(value["pages"])>MAX_PAGES):
        _fail("invalid_envelope_metadata")
    scope=_scope(value["scope"])
    if scope!=_scope(expected_scope):
        _fail("scope_mismatch")
    pr=value["pr_state"];merged=value["pr_merged"]
    if (scope["target_kind"]=="issue" and pr!="unknown" or
            scope["collection"]!="pull-detail" and merged is not None or
            merged is True and pr!="merged" or
            merged is False and pr not in ("open","closed_unmerged")):
        _fail("inconsistent_pr_metadata")
    pages=[]; seen=set(); ids=[]; prev=None
    supplied=tuple(value["pages"])
    if len(supplied)>MAX_PAGES:_fail("page_capacity")
    for position, raw in enumerate(supplied,1):
        page=_page(raw,scope,position)
        if prev is not None and (prev["outcome"]!="ok" or prev["continuation_known"] is not True
                                  or prev["next_page"]!=page["request_page"]):
            _fail("page_chain_gap_or_reorder")
        if prev is not None and prev["observed_at"] is not None and page["observed_at"] is not None and (
                page["observed_at"]<prev["observed_at"]):
            _fail("page_time_reorder")
        for item in page["item_ids"]:
            if item in seen:_fail("duplicate_item_identity")
            if ids and item<=ids[-1]:_fail("reordered_item_identity")
            if len(ids)>=MAX_ITEMS:_fail("item_capacity")
            seen.add(item);ids.append(item)
        pages.append(page);prev=page
    if scope["collection"]=="pull-detail" and (len(pages)>1 or len(ids)>1 or
            pages and pages[0]["next_page"] is not None):
        _fail("invalid_pull_detail_pagination")
    value["scope"],value["pages"]=scope,pages
    if value["envelope_sha256"]!=_seal(value,"envelope_sha256"):
        _fail("envelope_digest_mismatch")
    fetched=value["fetched_at"];opening=value["opening_observed_at"];closing=value["closing_observed_at"]
    times=[t for t in [opening,*[p["observed_at"] for p in pages],closing] if t is not None]
    if any(t>fetched for t in times) or times!=sorted(times):
        _fail("collection_time_inconsistent")
    return value, tuple(ids), times


def validate_envelope(envelope,*,expected_scope,now_ms,max_age_ms=DEFAULT_AGE_MS):
    """Revalidate exact scope, declaration hashes, page chain and freshness.

    Pure/stateless; caller supplies trusted monotonic fixture time. For local
    cross-observation rollback protection use CoverageLedger. Malformed or
    future evidence returns UNKNOWN without trusted counts/digests. No raw body
    content is available, and no source authentication is established.
    """
    if not _integer(now_ms) or not _integer(max_age_ms,1,MAX_AGE_MS):
        return _unknown("invalid_query_clock_or_freshness",now_ms)
    try:
        env,ids,times=_validate(envelope,expected_scope)
    except EvidenceError as e:
        return _unknown(e.code,now_ms)
    except (ValueError,TypeError,KeyError,AttributeError,RecursionError,OverflowError):
        return _unknown("invalid_fixture_evidence",now_ms)
    fetched=env["fetched_at"]
    if fetched>now_ms or any(t>now_ms for t in times):
        return _unknown("future_evidence",now_ms)
    scope=env["scope"];pages=env["pages"]
    opening_present=env["opening_observed_at"] is not None and env["opening_sha256"] is not None
    closing_present=env["closing_observed_at"] is not None and env["closing_sha256"] is not None
    start=env["expected_count_start"] if opening_present else None
    end=env["expected_count_end"] if closing_present else None
    metadata_present=opening_present and closing_present
    equal_metadata=metadata_present and env["opening_sha256"]==env["closing_sha256"]
    stable=start if equal_metadata and start is not None and start==end else None
    missing_page_time=any(p["observed_at"] is None for p in pages)
    valid_ids=None if missing_page_time or not any(p["outcome"]=="ok" for p in pages) else ids
    base=dict(scope_key=scope["scope_key"],envelope_sha256=env["envelope_sha256"],fetched_at_ms=fetched,
              evaluated_at_ms=now_ms,expected_count=stable,
              observed_unique_count=None if valid_ids is None else len(valid_ids),
              known_opening_count=start,known_closing_count=end,pages_observed=len(pages),
              verified_item_ids=valid_ids,terminal=env["terminal"],
              pr_state=env["pr_state"] if stable is not None else "unknown")
    def result(state,reason,*,pr_merged=None):
        return CoverageResult(state,reason,**base,pr_merged=pr_merged)
    if now_ms-fetched>max_age_ms or any(now_ms-t>max_age_ms for t in times):
        return result(CoverageState.STALE,"stale_evidence")
    if missing_page_time:
        return result(CoverageState.UNKNOWN,"missing_page_observation_time")
    if not pages:
        # No endpoint page is observed even if counts claim zero.
        return result(CoverageState.UNKNOWN,"no_page_evidence")
    last=pages[-1]
    if last["outcome"]=="blocked":
        return result(CoverageState.BLOCKED,"http_blocked")
    if last["outcome"]=="rate_limited":
        return result(CoverageState.RATE_LIMITED,"http_rate_limited")
    if last["outcome"]=="not_found":
        return result(CoverageState.UNKNOWN,"http_not_found_or_inaccessible")
    if last["outcome"]=="unknown":
        return result(CoverageState.PARTIAL if ids else CoverageState.UNKNOWN,"page_outcome_unknown")
    if start is not None and end is not None and start!=end:
        return result(CoverageState.PARTIAL,"count_changed_during_collection")
    if metadata_present and not equal_metadata:
        return result(CoverageState.PARTIAL,"opening_closing_metadata_changed")
    if stable is None:
        return result(CoverageState.PARTIAL,"missing_stable_count_evidence")
    if scope["collection"]=="issue-comments" and any(
            p["next_page"] is not None and len(p["item_ids"])<MAX_PAGE_ITEMS for p in pages):
        return result(CoverageState.PARTIAL,"short_continuation_page")
    if last["continuation_known"] is not True:
        return result(CoverageState.PARTIAL,"unknown_continuation")
    if last["next_page"] is not None:
        return result(CoverageState.PARTIAL,"unfetched_continuation")
    if len(ids)!=stable:
        return result(CoverageState.PARTIAL,"unique_count_mismatch")
    if len(pages)>1 and not last["item_ids"]:
        return result(CoverageState.PARTIAL,"empty_tail_after_continuation")
    if scope["collection"]=="pull-detail":
        if (stable!=1 or len(pages)!=1 or type(env["pr_merged"]) is not bool or
                pages[0]["body_sha256"]!=env["opening_sha256"]):
            return result(CoverageState.UNKNOWN,"missing_exact_pull_detail_metadata")
    # Adapter terminal is a warning, not an authority. Never upgrade a
    # declared partial/error terminal even when arithmetic happens to agree.
    expected_terminal="empty" if stable==0 else "complete"
    if env["terminal"]!=expected_terminal:
        return result(CoverageState.PARTIAL,"adapter_terminal_disagrees")
    if stable==0:
        return result(CoverageState.EMPTY,"selected_empty_fixture_endpoint")
    return result(CoverageState.COMPLETE,"selected_coverage_consistent",
                  pr_merged=env["pr_merged"] if scope["collection"]=="pull-detail" else None)


class CoverageLedger:
    """Optional bounded in-memory anti-replay for consecutive observations.

    Exact duplicate query is not a new fetch. A newer partial/blocked/etc
    valid observation fences older COMPLETE; same-time conflict blocks until a
    strictly newer valid observation. No durable source authentication.
    """
    def __init__(self,*,max_scopes=MAX_SCOPES):
        if not _integer(max_scopes,1,MAX_SCOPES):_fail("invalid_scope_capacity")
        self._max_scopes=max_scopes
        self._floor=0
        self._latest={}
        self._lock=RLock()

    def observe(self,envelope,*,expected_scope,now_ms,max_age_ms=DEFAULT_AGE_MS):
        with self._lock:
            if not _integer(now_ms) or now_ms<self._floor:
                return _unknown("fixture_clock_rollback",now_ms)
            self._floor=now_ms
            result=validate_envelope(envelope,expected_scope=expected_scope,now_ms=now_ms,max_age_ms=max_age_ms)
            if result.scope_key is None or result.envelope_sha256 is None or result.fetched_at_ms is None:
                return result
            prior=self._latest.get(result.scope_key)
            if prior is not None:
                t,digest,conflict=prior
                if result.fetched_at_ms<t:
                    return replace(result,state=CoverageState.STALE,reason="older_observation_replay",pr_merged=None)
                if result.fetched_at_ms==t:
                    if conflict or digest!=result.envelope_sha256:
                        self._latest[result.scope_key]=(t,digest,True)
                        return _unknown("conflicting_observation",now_ms)
                    return replace(result,duplicate=True)
            elif len(self._latest)>=self._max_scopes:
                return _unknown("scope_capacity",now_ms)
            self._latest[result.scope_key]=(result.fetched_at_ms,result.envelope_sha256,False)
            return result


_REASONS=frozenset((
    "invalid_json","invalid_scope","scope_digest_mismatch","invalid_record","record_time_inconsistent",
    "invalid_page_shape","invalid_page_identity_or_metadata","invalid_content_type","inconsistent_http_outcome",
    "invalid_page_continuation","page_item_capacity","invalid_page_items","page_record_identity_mismatch",
    "missing_ok_page_record_evidence","empty_continuation_page","items_on_unverified_page","page_digest_mismatch",
    "invalid_envelope_shape","invalid_envelope_metadata","scope_mismatch","inconsistent_pr_metadata",
    "page_capacity","page_chain_gap_or_reorder","page_time_reorder","duplicate_item_identity","reordered_item_identity","item_capacity",
    "invalid_pull_detail_pagination","envelope_digest_mismatch","collection_time_inconsistent",
    "invalid_query_clock_or_freshness","invalid_fixture_evidence","future_evidence","stale_evidence",
    "missing_page_observation_time","no_page_evidence","http_blocked","http_rate_limited",
    "http_not_found_or_inaccessible","page_outcome_unknown","count_changed_during_collection",
    "missing_stable_count_evidence","opening_closing_metadata_changed","short_continuation_page",
    "unknown_continuation","unfetched_continuation","unique_count_mismatch",
    "empty_tail_after_continuation","missing_exact_pull_detail_metadata","adapter_terminal_disagrees",
    "selected_empty_fixture_endpoint","selected_coverage_consistent","fixture_clock_rollback",
    "older_observation_replay","conflicting_observation","scope_capacity"))


def public_summary(result,*,alias_key=None):
    """Alias-only typed reporting. No IDs, raw hashes, repo or source posts."""
    if alias_key is None:alias_key=secrets.token_bytes(32)
    if type(alias_key) is not bytes or not 32<=len(alias_key)<=64:
        _fail("invalid_alias_key")
    if (type(result) is not CoverageResult or type(result.state) is not CoverageState
            or not _choice(result.reason,_REASONS) or not _optional_sha(result.scope_key)
            or not _optional_sha(result.envelope_sha256)
            or not all(_optional_int(t) for t in (result.fetched_at_ms,result.evaluated_at_ms))
            or not all(_optional_int(t,0,MAX_COUNT) for t in (result.expected_count,result.known_opening_count,
                                                             result.known_closing_count))
            or not _optional_int(result.observed_unique_count,0,MAX_ITEMS)
            or not _optional_int(result.pages_observed,0,MAX_PAGES)
            or result.terminal is not None and not _choice(result.terminal,_TERMINAL)
            or not _choice(result.pr_state,_PR)
            or result.pr_merged is not None and type(result.pr_merged) is not bool
            or result.pr_merged is not None and result.state!=CoverageState.COMPLETE
            or type(result.duplicate) is not bool or result.simulated is not True
            or any(v is not False for v in (result.source_authenticated,result.snapshot_stability_proven,
                    result.global_no_complaints,result.action_authorized,result.executed))):
        _fail("invalid_private_result")
    if ((result.state==CoverageState.COMPLETE and result.reason!="selected_coverage_consistent") or
            (result.state==CoverageState.EMPTY and result.reason!="selected_empty_fixture_endpoint") or
            (result.state==CoverageState.BLOCKED and result.reason!="http_blocked") or
            (result.state==CoverageState.RATE_LIMITED and result.reason!="http_rate_limited") or
            (result.state==CoverageState.STALE and result.reason not in ("stale_evidence","older_observation_replay")) or
            (result.state not in (CoverageState.COMPLETE,CoverageState.EMPTY,CoverageState.BLOCKED,
                                  CoverageState.RATE_LIMITED,CoverageState.STALE)
             and result.reason in ("selected_coverage_consistent","selected_empty_fixture_endpoint",
                                   "http_blocked","http_rate_limited","stale_evidence","older_observation_replay")) or
            (result.pr_merged is True and result.pr_state!="merged") or
            (result.pr_merged is False and result.pr_state not in ("open","closed_unmerged"))):
        _fail("invalid_private_result")
    ids=result.verified_item_ids
    if ids is None:
        if result.observed_unique_count is not None:_fail("invalid_private_result")
    elif (type(ids) is not tuple or len(ids)>MAX_ITEMS or any(not _integer(i,1) for i in ids)
          or len(set(ids))!=len(ids) or result.observed_unique_count!=len(ids)):
        _fail("invalid_private_result")
    if result.state in (CoverageState.COMPLETE,CoverageState.EMPTY):
        if (not _hash_id(result.scope_key) or not _hash_id(result.envelope_sha256)
                or result.expected_count is None or result.expected_count!=result.observed_unique_count
                or result.known_opening_count!=result.expected_count or result.known_closing_count!=result.expected_count
                or result.state==CoverageState.EMPTY and result.expected_count!=0
                or result.state==CoverageState.COMPLETE and result.expected_count==0):
            _fail("invalid_private_result")
    def alias(domain,value):
        return None if value is None else domain+":"+hmac.new(alias_key,
            json.dumps(("research-coverage-public-v1",domain,value),ensure_ascii=True,separators=(",",":")).encode("ascii"),
            sha256).hexdigest()[:32]
    return {"schema":"research-coverage.public.v1","state":result.state.value,"reason":result.reason,
            "scope_alias":alias("scope",result.scope_key),
            "receipt_alias":alias("receipt",(result.scope_key,result.envelope_sha256)) if result.envelope_sha256 else None,
            "fetched_at_ms":result.fetched_at_ms,"evaluated_at_ms":result.evaluated_at_ms,
            "expected_count":result.expected_count,"observed_unique_count":result.observed_unique_count,
            "known_opening_count":result.known_opening_count,"known_closing_count":result.known_closing_count,
            "pages_observed":result.pages_observed,"reported_pr_state":result.pr_state,
            "pr_merged":result.pr_merged,"duplicate":result.duplicate,"simulated":True,
            "source_authenticated":False,"snapshot_stability_proven":False,
            "global_no_complaints":False,"action_authorized":False,"executed":False}
