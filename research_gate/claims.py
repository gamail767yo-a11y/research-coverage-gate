"""Fixture-only, deterministic Research Coverage Gate claim support.

Revalidate an explicit selected scope with the independent evidence module on
each call, optionally using the exact independent in-process CoverageLedger
to fence known older observations. A permitted claim means a narrowly typed fixture observation is
supported by that current coverage, not semantic truth, real retrieval,
source authentication, review of text, or authority to execute anything.

No network, credentials, raw comments, instruction interpretation, wildcard
scope, external writes or action authority. Public report is alias-only.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import re

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,95}\Z",re.ASCII)
_REPO = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?/[a-z0-9._-]{1,100}\Z",re.ASCII)
_SHA = re.compile(r"[a-f0-9]{64}\Z",re.ASCII)
_MAX_INT=2**53-1
_MAX_IDS=1000
_MAX_PAGES=20
_MAX_CLAIMS=256
_MAX_AGE=7*24*60*60*1000
_SCOPE_FIELDS=frozenset(("provider","repository","target_kind","target_number","collection","scope_key"))
_CLAIM_FIELDS=frozenset(("claim_id","kind","scope","value"))
_STATES=frozenset(("COMPLETE","EMPTY","PARTIAL","BLOCKED","RATE_LIMITED","STALE","UNKNOWN"))
_OBSERVED=frozenset(("COMPLETE","EMPTY","PARTIAL"))
_COMPLETE=frozenset(("COMPLETE","EMPTY"))
_KINDS=frozenset(("observed_count","observed_item_ids","complete_scope_count",
                  "scope_empty","all_scope_items_observed","pr_merged"))
_SEMANTIC=frozenset(("global","no_complaints","all_comments_reviewed","semantic_truth",
                    "reviewed_comment_count","all_forums_reviewed"))
_COVERAGE_REASONS={
    "COMPLETE":"coverage_complete","EMPTY":"scoped_empty_observed",
    "PARTIAL":"coverage_partial","BLOCKED":"coverage_blocked",
    "RATE_LIMITED":"coverage_rate_limited","STALE":"coverage_stale","UNKNOWN":"coverage_unknown",
}


_DETAILS={
    "COMPLETE":frozenset(("selected_coverage_consistent",)),
    "EMPTY":frozenset(("selected_empty_fixture_endpoint",)),
    "PARTIAL":frozenset(("page_outcome_unknown","count_changed_during_collection",
        "opening_closing_metadata_changed","missing_stable_count_evidence","short_continuation_page",
        "unknown_continuation","unfetched_continuation","unique_count_mismatch",
        "empty_tail_after_continuation","adapter_terminal_disagrees")),
    "BLOCKED":frozenset(("http_blocked",)),
    "RATE_LIMITED":frozenset(("http_rate_limited",)),
    "STALE":frozenset(("stale_evidence","older_observation_replay")),
    "UNKNOWN":frozenset(("http_not_found_or_inaccessible","page_outcome_unknown",
        "missing_page_observation_time","no_page_evidence","missing_exact_pull_detail_metadata",
        "future_evidence","scope_mismatch","scope_digest_mismatch","invalid_envelope_shape",
        "invalid_envelope_metadata","envelope_digest_mismatch","page_digest_mismatch",
        "invalid_fixture_evidence","fixture_clock_rollback","conflicting_observation",
        "scope_capacity","duplicate_item_identity","page_chain_gap_or_reorder","collection_time_inconsistent")),
}


class ClaimInputError(ValueError):
    """Generic fixed code; never echo raw source, claim text or IDs."""


def _id(value):
    return type(value) is str and _ID.fullmatch(value) is not None


def _sha(value):
    return type(value) is str and _SHA.fullmatch(value) is not None


def _int(value,*,low=0,high=_MAX_INT):
    return type(value) is int and low<=value<=high


def _choice(value,choices):
    return type(value) is str and value in choices


def _json(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def _digest(value):
    return hashlib.sha256(_json(value)).hexdigest()


def _scope(value):
    if type(value) is not dict or value.keys()!=_SCOPE_FIELDS:
        return None
    s=dict(value)
    if s.keys()!=_SCOPE_FIELDS:
        return None
    if (type(s["provider"]) is not str or s["provider"]!="github" or
            type(s["repository"]) is not str or not _REPO.fullmatch(s["repository"]) or
            s["repository"].split("/")[1] in (".","..") or
            not _choice(s["target_kind"],("issue","pull")) or
            not _int(s["target_number"],low=1) or
            not _choice(s["collection"],("issue-comments","pull-detail")) or
            s["collection"]=="pull-detail" and s["target_kind"]!="pull" or
            not _sha(s["scope_key"])):
        return None
    body={k:v for k,v in s.items() if k!="scope_key"}
    if not hmac.compare_digest(_digest(body),s["scope_key"]):
        return None
    return {k:s[k] for k in sorted(s)}


def _time(now_ms,max_age_ms):
    if not _int(now_ms) or not _int(max_age_ms,low=1,high=_MAX_AGE):
        raise ClaimInputError("invalid_fixture_query_time")


def _alias_key(key):
    if type(key) is not bytes or not 32<=len(key)<=64:
        raise ClaimInputError("trusted_alias_key_required")


def _alias(key,kind,value):
    return kind+":"+hmac.new(key,_json(("research-coverage-claims-ui-v1",kind,value)),
                            hashlib.sha256).hexdigest()[:32]


@dataclass(frozen=True)
class _Coverage:
    status:str
    reason:str
    scope_key:str|None=None
    envelope_sha256:str|None=None
    fetched_at_ms:int|None=None
    expected_count:int|None=None
    observed_count:int|None=None
    verified_item_ids:tuple[int,...]|None=None
    pages_observed:int|None=None
    pr_merged:bool|None=None
    reason_detail:str|None=None


def _detail(state,reason):
    return reason if _choice(reason,_DETAILS[state]) else None


def _unknown(reason="coverage_unknown",*,detail=None):
    return _Coverage("UNKNOWN",reason,reason_detail=_detail("UNKNOWN",detail))


def _validator():
    # Production modules use exact independently implemented result type.
    # Unit tests replace this *private* loader with fixtures when that separate
    # candidate is not available. There is no public caller-supplied status or
    # validator field. Missing module is fail closed.
    from .evidence import CoverageResult,CoverageState,validate_envelope
    return CoverageResult,CoverageState,validate_envelope


def _coverage(envelope,scope,*,now_ms,max_age_ms,ledger):
    if scope is None:
        return _unknown("invalid_expected_scope")
    if type(envelope) is not dict or not _sha(envelope.get("envelope_sha256")):
        return _unknown("invalid_evidence_envelope")
    claimed_digest=envelope["envelope_sha256"]
    try:
        expected_type,state_type,validate=_validator()
    except ImportError:
        return _unknown("evidence_unavailable")
    try:
        if ledger is None:
            # One-shot fixture only. Never infer history or use an old receipt
            # as a current one; chronology requires the shared trusted ledger.
            result=validate(envelope,expected_scope=dict(scope),now_ms=now_ms,max_age_ms=max_age_ms)
        else:
            from .evidence import CoverageLedger
            # Reject duck-typed or substituted policy objects. Route through
            # the independent ledger class, not a caller's status callback.
            if type(ledger) is not CoverageLedger:
                return _unknown("coverage_binding_mismatch")
            result=CoverageLedger.observe(ledger,envelope,expected_scope=dict(scope),
                                          now_ms=now_ms,max_age_ms=max_age_ms)
        if (type(result) is not expected_type or type(result.state) is not state_type or
                not _choice(result.state.value,_STATES) or result.simulated is not True or
                result.source_authenticated is not False or result.global_no_complaints is not False or
                result.action_authorized is not False or result.snapshot_stability_proven is not False
                or result.executed is not False or not _int(result.evaluated_at_ms) or
                result.evaluated_at_ms!=now_ms):
            return _unknown("coverage_binding_mismatch")
        state=result.state.value
        detail=_detail(state,result.reason)
        if state in _OBSERVED and detail is None:
            return _unknown("coverage_binding_mismatch")
        # A malformed/foreign UNKNOWN may intentionally have no trusted
        # digests or counts. Never project the raw validator reason text.
        if state=="UNKNOWN":
            return _unknown(detail=detail)
        if (type(result.scope_key) is not str or result.scope_key!=scope["scope_key"] or
                not _sha(result.envelope_sha256) or
                not hmac.compare_digest(result.envelope_sha256,claimed_digest) or
                not _int(result.fetched_at_ms) or result.fetched_at_ms>now_ms):
            return _unknown("coverage_binding_mismatch")
        fetched=result.fetched_at_ms
        if now_ms-fetched>max_age_ms:
            return _Coverage("STALE","coverage_stale",scope["scope_key"],claimed_digest,fetched,reason_detail="stale_evidence")
        # Stale/walled/rate-limited states do not authorize even a count. The
        # report does not turn historical data or missing fields into zero.
        if state not in _OBSERVED:
            pages=result.pages_observed if _int(result.pages_observed,high=_MAX_PAGES) else None
            return _Coverage(state,_COVERAGE_REASONS[state],scope["scope_key"],claimed_digest,
                             fetched,pages_observed=pages,reason_detail=detail)
        ids=result.verified_item_ids
        expected=result.expected_count
        opening=result.known_opening_count
        closing=result.known_closing_count
        count=result.observed_unique_count
        pages=result.pages_observed
        if (not _int(pages,low=1,high=_MAX_PAGES)
                or expected is not None and not _int(expected)
                or opening is not None and not _int(opening)
                or closing is not None and not _int(closing)
                or expected is not None and (opening!=expected or closing!=expected)
                or expected is not None and (not _int(opening) or not _int(closing))):
            return _unknown("coverage_binding_mismatch")
        if ids is None and count is None and state=="PARTIAL":
            return _Coverage(state,_COVERAGE_REASONS[state],scope["scope_key"],claimed_digest,
                             fetched,expected_count=expected,pages_observed=pages,reason_detail=detail)
        if (type(ids) is not tuple or len(ids)>_MAX_IDS or any(not _int(i,low=1) for i in ids)
                or len(set(ids))!=len(ids) or not _int(count,high=_MAX_IDS) or count!=len(ids)):
            return _unknown("coverage_binding_mismatch")
        if state in _COMPLETE and (expected is None or expected!=count
                                  or (state=="EMPTY")!=(count==0)):
            return _unknown("coverage_binding_mismatch")
        merged=result.pr_merged
        pr_state=result.pr_state
        if merged is not None:
            if (type(merged) is not bool or scope["target_kind"]!="pull" or
                    scope["collection"]!="pull-detail" or state!="COMPLETE" or count!=1 or expected!=1 or
                    not _choice(pr_state,("open","closed_unmerged","merged")) or
                    merged!=(pr_state=="merged")):
                return _unknown("coverage_binding_mismatch")
        # No merged inference from pr_state or issue-comments scope.
        return _Coverage(state,_COVERAGE_REASONS[state],scope["scope_key"],claimed_digest,
                         fetched,expected,count,tuple(sorted(ids)),pages,merged,detail)
    except Exception:
        # Trusted validator failure or malformed result never becomes an
        # affirmative claim. Do not expose unknown exception strings.
        return _unknown("evidence_unavailable")


def _claim_input(raw):
    """Copy only exact schema members; never recurse into raw semantic text."""
    if type(raw) is not dict or raw.keys()!=_CLAIM_FIELDS:
        return None,"unknown",None,None,"invalid_claim_shape"
    row=dict(raw)
    if row.keys()!=_CLAIM_FIELDS:
        return None,"unknown",None,None,"invalid_claim_shape"
    claim_id=row["claim_id"] if _id(row["claim_id"]) else None
    kind=row["kind"] if _choice(row["kind"],_KINDS|_SEMANTIC) else "unknown"
    scope=_scope(row["scope"])
    if claim_id is None:
        return None,kind,scope,None,"invalid_claim_id"
    if scope is None:
        return claim_id,kind,None,None,"invalid_claim_scope"
    if kind in _SEMANTIC:
        # Do not inspect, digest, normalize or even iterate semantic/raw text.
        return claim_id,kind,scope,None,"unsupported_semantic_or_global_claim"
    if kind=="unknown":
        return claim_id,kind,scope,None,"unsupported_claim_kind"
    value=row["value"]
    if kind in ("observed_count","complete_scope_count"):
        if not _int(value):
            return claim_id,kind,scope,None,"invalid_claim_value_type"
    elif kind=="observed_item_ids":
        if type(value) is not list or len(value)>_MAX_IDS:
            return claim_id,kind,scope,None,"invalid_claim_value_type"
        values=tuple(value)
        if len(values)>_MAX_IDS or any(not _int(i,low=1) for i in values) or len(set(values))!=len(values):
            return claim_id,kind,scope,None,"invalid_claim_value_type"
        value=tuple(sorted(values))
    else:
        if type(value) is not bool:
            return claim_id,kind,scope,None,"invalid_claim_value_type"
    return claim_id,kind,scope,value,None


def _support(kind,value,scope,coverage):
    state=coverage.status
    if state not in _OBSERVED:
        return False,"current_verified_coverage_required"
    if coverage.verified_item_ids is None or coverage.observed_count is None:
        return False,"current_verified_coverage_required"
    if kind=="observed_count":
        return ((True,"scoped_observed_count") if value==coverage.observed_count else
                (False,"claim_value_mismatch"))
    if kind=="observed_item_ids":
        return ((True,"scoped_observed_item_ids") if value==coverage.verified_item_ids else
                (False,"claim_value_mismatch"))
    if kind=="pr_merged":
        if scope["target_kind"]!="pull" or scope["collection"]!="pull-detail":
            return False,"exact_pull_detail_required"
        if state!="COMPLETE":
            return False,"complete_pull_detail_required"
        if type(coverage.pr_merged) is not bool:
            return False,"typed_merge_flag_unobserved"
        return ((True,"exact_pull_detail_merged_flag") if value is coverage.pr_merged else
                (False,"claim_value_mismatch"))
    if state not in _COMPLETE:
        return False,"complete_scope_required"
    if kind=="complete_scope_count":
        return ((True,"scoped_complete_count") if value==coverage.expected_count else
                (False,"claim_value_mismatch"))
    if kind=="scope_empty":
        if state!="EMPTY":
            return False,"scoped_empty_not_observed"
        return ((True,"scoped_empty_observed") if value is True else (False,"claim_value_mismatch"))
    if kind=="all_scope_items_observed":
        return ((True,"scoped_all_items_observed") if value is True else (False,"claim_value_mismatch"))
    return False,"unsupported_claim_kind"


def _flags():
    # "allowed" on an individual row only describes scoped fixture factual
    # support, not truth, source authentication, action or actual review.
    return {"mode":"offline_fixture","simulated":True,"live_ready":False,
            "authorized":False,"action_authorized":False,"source_authenticated":False,
            "semantic_truth_verified":False,"global_no_complaints":False,
            "instructions_executed":False}


def _evaluation(envelope,expected_scope,claims,now_ms,max_age_ms,ledger):
    _time(now_ms,max_age_ms)
    scope=_scope(expected_scope)
    if type(claims) is not list or len(claims)>_MAX_CLAIMS:
        raise ClaimInputError("invalid_claim_inventory")
    supplied=tuple(claims)
    if len(supplied)>_MAX_CLAIMS:
        raise ClaimInputError("invalid_claim_inventory")
    parsed=tuple(_claim_input(row) for row in supplied)
    frequencies={}
    for cid,_,_,_,_ in parsed:
        if cid is not None:frequencies[cid]=frequencies.get(cid,0)+1
    coverage=_coverage(envelope,scope,now_ms=now_ms,max_age_ms=max_age_ms,ledger=ledger)
    result=[]
    for cid,kind,claim_scope,value,problem in parsed:
        binding=None
        if cid is not None and frequencies[cid]>1:
            support,reason=False,"duplicate_claim_id"
        elif problem is not None:
            support,reason=False,problem
        elif scope is None or claim_scope!=scope:
            support,reason=False,"claim_scope_mismatch"
        else:
            binding=_digest(("scoped-fixture-claim-v1",cid,kind,claim_scope,value))
            support,reason=_support(kind,value,scope,coverage)
        result.append({"claim_id":cid,"kind":kind,"claim_sha256":binding,
                       "status":"allowed" if support else "withheld","allowed":support,"reason":reason})
    return scope,coverage,tuple(result)


def evaluate_claims(envelope,*,expected_scope,claims,now_ms,max_age_ms=600_000,ledger=None):
    """Private local exact claim decision receipt. No raw comments or actions.

    claim_id and evidence/claim/scope SHA are private bindings, not UI fields
    or signatures. Read fresh on every use; no cached claim authorization.
    ledger=None is a one-shot fixture without historical guarantees. Reuse
    the same trusted exact CoverageLedger for a sequence of observations.
    The result reflects the ledger's serialized observation, not persistent
    authority or future currentness after another observation arrives.
    """
    scope,coverage,rows=_evaluation(envelope,expected_scope,claims,now_ms,max_age_ms,ledger)
    return {**_flags(),"schema":"research-coverage.claims.fixture.v1",
            "scope_key":None if scope is None else scope["scope_key"],
            "coverage_status":coverage.status,"envelope_sha256":coverage.envelope_sha256,
            "evaluated_at_ms":now_ms,"fetched_at_ms":coverage.fetched_at_ms,
            "claims":list(rows)}


def public_report(envelope,*,expected_scope,claims,now_ms,max_age_ms=600_000,alias_key=None,ledger=None):
    """Alias-only UI envelope. No item IDs, claim values, raw repo or hashes.

    Same chronology contract as evaluate_claims: shared exact trusted ledger
    for successive observations; None explicitly selects a one-shot fixture.
    """
    _alias_key(alias_key)
    scope,coverage,rows=_evaluation(envelope,expected_scope,claims,now_ms,max_age_ms,ledger)
    scope_key=None if scope is None else scope["scope_key"]
    alias=None if scope_key is None else _alias(alias_key,"scope",scope_key)
    sources=[]
    if scope is not None:
        expected=coverage.expected_count
        observed=coverage.observed_count
        missing=expected-observed if expected is not None and observed is not None and expected>=observed else None
        digest=coverage.envelope_sha256
        sources.append({"source_alias":_alias(alias_key,"source",(scope_key,digest)),
                        "scope_alias":alias,"collection":scope["collection"],"target_kind":scope["target_kind"],
                        "status":coverage.status,"expected_count":expected,"observed_count":observed,
                        "missing_count":missing,"observed_pages":coverage.pages_observed,
                        "expected_pages":None,"missing_pages":None,
                        "receipt_alias":None if digest is None else _alias(alias_key,"receipt",(scope_key,digest,now_ms)),
                        "reason":coverage.reason,"reason_detail":coverage.reason_detail})
    claims_view=[{"claim_alias":_alias(alias_key,"claim",(scope_key,i,row["claim_id"],row["claim_sha256"],row["kind"])),
                   "kind":row["kind"],"status":row["status"],"reason":row["reason"]}
                  for i,row in enumerate(rows)]
    if len({r["claim_alias"] for r in claims_view})!=len(claims_view):
        raise ClaimInputError("opaque_alias_collision")
    return {"schema":"research-coverage.public-report.v1","mode":"offline_fixture",
            "live_ready":False,"authorized":False,"coverage_status":coverage.status,
            "requested_scope":alias,"sources":sources,"claims":claims_view}
