"""Render strictly redacted, offline Research Coverage Gate reports.

This is a read-only renderer. It never fetches, accepts source records,
recovers source text, verifies truth, signs requests, or authorizes actions.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets
import sys

SCHEMA="research-coverage.public-report.v1"
STATIC=Path(__file__).with_name("static")
MAX_BYTES=262_144
MAX_COUNT=1_000_000
MAX_OBSERVED=1_000
MAX_PAGES=20
FIXTURE_PAGE_SIZE=50
MAX_CLAIMS=256
STATES=frozenset({"COMPLETE","EMPTY","PARTIAL","BLOCKED","RATE_LIMITED","STALE","UNKNOWN"})
ROOT_KEYS=frozenset({"schema","mode","live_ready","authorized","coverage_status","requested_scope","sources","claims"})
SOURCE_KEYS=frozenset({"source_alias","scope_alias","receipt_alias","collection","target_kind","status","expected_count","observed_count","missing_count","expected_pages","observed_pages","missing_pages","reason","reason_detail"})
CLAIM_KEYS=frozenset({"claim_alias","kind","status","reason"})
COUNTS=("expected_count","observed_count","missing_count","expected_pages","observed_pages","missing_pages")
COLLECTIONS={"issue-comments":frozenset({"issue","pull"}),"pull-detail":frozenset({"pull"})}
REASONS={
    "coverage_complete":("COMPLETE","Exact selected-scope enumeration recorded as complete."),
    "scoped_empty_observed":("EMPTY","Selected, successfully observed fixture scope was empty."),
    "coverage_partial":("PARTIAL","The recorded enumeration is incomplete."),
    "coverage_blocked":("BLOCKED","Required source access or retrieval was blocked."),
    "coverage_rate_limited":("RATE_LIMITED","The source rate limit prevented full retrieval."),
    "coverage_stale":("STALE","Evidence did not meet the recorded freshness bound."),
    "coverage_unknown":("UNKNOWN","There is not enough trusted scope evidence."),
    "coverage_binding_mismatch":("UNKNOWN","The requested and recorded scope bindings do not agree."),
    "invalid_evidence_envelope":("UNKNOWN","The evidence envelope is invalid or unavailable."),
    "evidence_unavailable":("UNKNOWN","The required evidence record is unavailable."),
}
# Exact reviewed state-specific evidence details, not raw validator errors.
DETAIL_REASONS={
    "COMPLETE": {"selected_coverage_consistent":"The selected endpoint's checked enumeration is consistent within the fixture window."},
    "EMPTY": {"selected_empty_fixture_endpoint":"A successfully observed selected fixture endpoint had zero items."},
    "PARTIAL": {
        "page_outcome_unknown":"A required page outcome is unknown.",
        "count_changed_during_collection":"The recorded count changed between opening and closing observations.",
        "opening_closing_metadata_changed":"Opening and closing metadata do not match.",
        "missing_stable_count_evidence":"Stable opening/closing count evidence is missing.",
        "short_continuation_page":"A short page reported a continuation; the full chain is not established.",
        "unknown_continuation":"Whether additional pages exist is unknown.",
        "unfetched_continuation":"A recorded continuation was not fetched; remaining page count is not established.",
        "unique_count_mismatch":"The observed unique-item count disagrees with the recorded expected count.",
        "empty_tail_after_continuation":"An empty tail followed a continuation; consistent enumeration is not established.",
        "adapter_terminal_disagrees":"Adapter terminal status disagrees with recorded evidence.",
    },
    "BLOCKED":{"http_blocked":"The recorded request was blocked by the source."},
    "RATE_LIMITED":{"http_rate_limited":"The recorded request reached a source rate limit."},
    "STALE":{"stale_evidence":"The evidence is older than the recorded freshness limit.",
             "older_observation_replay":"An older observation was replayed; it cannot establish current scope coverage."},
    "UNKNOWN":{
        "http_not_found_or_inaccessible":"The selected endpoint was not found or was inaccessible; this is not a confirmed empty result.",
        "page_outcome_unknown":"The recorded page outcome is unknown.",
        "missing_page_observation_time":"A page observation timestamp is missing.",
        "no_page_evidence":"No matching page evidence was established.",
        "missing_exact_pull_detail_metadata":"The exact pull-detail metadata is missing.",
        "future_evidence":"The recorded time is inconsistent with the evaluation window.",
        "scope_mismatch":"The recorded evidence does not match the requested scope.",
        "scope_digest_mismatch":"The selected scope binding does not match.",
        "invalid_envelope_shape":"The evidence envelope shape is invalid.",
        "invalid_envelope_metadata":"The evidence envelope metadata is invalid.",
        "envelope_digest_mismatch":"The evidence envelope integrity binding does not match.",
        "page_digest_mismatch":"A recorded page integrity binding does not match.",
        "invalid_fixture_evidence":"The fixture evidence was rejected as invalid.",
        "fixture_clock_rollback":"The recorded fixture clock moved backward.",
        "conflicting_observation":"Conflicting observations prevent a valid coverage result.",
        "scope_capacity":"The declared scope capacity was exceeded.",
        "duplicate_item_identity":"Repeated item identities make the recorded evidence inconsistent.",
        "page_chain_gap_or_reorder":"The page chain is missing a link or out of order.",
        "collection_time_inconsistent":"Collection timing is inconsistent.",
    },
}
CLAIM_LABELS={
    "observed_count":"Recorded unique item count",
    "observed_item_ids":"Recorded item identities (not shown)",
    "complete_scope_count":"Exact selected-scope item total",
    "scope_empty":"Selected scope was empty",
    "all_scope_items_observed":"All selected-scope items observed",
    "pr_merged":"Explicit recorded merge field",
    "no_complaints":"No complaints anywhere",
    "all_comments_reviewed":"All comments reviewed without a scope bound",
    "global":"Unbounded global claim",
    "semantic_truth":"Truth of source statements",
    "reviewed_comment_count":"Count of semantically reviewed comments",
    "all_forums_reviewed":"All forums reviewed",
    "unknown":"Unrecognized claim",
}
# Closed reason codes, populated by the checked public policy contract.
CLAIM_REASONS={
    "invalid_claim_shape":("withheld","The claim record has an invalid shape."),
    "invalid_claim_id":("withheld","The claim identity is invalid."),
    "invalid_claim_scope":("withheld","The claim scope is invalid."),
    "unsupported_semantic_or_global_claim":("withheld","Coverage alone cannot support a semantic, global, or unbounded assertion."),
    "unsupported_claim_kind":("withheld","The requested claim is outside the supported coverage vocabulary."),
    "invalid_claim_value_type":("withheld","The supplied claim value type is invalid."),
    "duplicate_claim_id":("withheld","The claim identity is repeated and cannot be used as a distinct assertion."),
    "claim_scope_mismatch":("withheld","The claim does not match the recorded scope."),
    "current_verified_coverage_required":("withheld","Current, sufficient recorded coverage is required."),
    "scoped_observed_count":("allowed","The recorded unique item count may be stated within the selected fixture scope."),
    "scoped_observed_item_ids":("allowed","Recorded identities may be stated within the selected fixture scope. Their values are not included in this view."),
    "claim_value_mismatch":("withheld","The claimed value disagrees with the recorded evidence."),
    "exact_pull_detail_required":("withheld","The exact selected pull-detail collection is required."),
    "complete_pull_detail_required":("withheld","A complete selected pull-detail record is required."),
    "typed_merge_flag_unobserved":("withheld","The typed merge field has not been observed."),
    "exact_pull_detail_merged_flag":("allowed","An explicit merge field is recorded for the selected pull detail. Its value is not displayed."),
    "complete_scope_required":("withheld","The required selected scope has not been fully enumerated."),
    "scoped_complete_count":("allowed","The exact item total within the selected scope is recorded."),
    "scoped_empty_not_observed":("withheld","A selected-scope empty result has not been observed."),
    "scoped_empty_observed":("allowed","The selected scope's empty result is recorded."),
    "scoped_all_items_observed":("allowed","The recorded selected scope supports an all-items-observed claim, not semantic review."),
}

ALLOWED_REASON={
    "observed_count":"scoped_observed_count",
    "observed_item_ids":"scoped_observed_item_ids",
    "complete_scope_count":"scoped_complete_count",
    "scope_empty":"scoped_empty_observed",
    "all_scope_items_observed":"scoped_all_items_observed",
    "pr_merged":"exact_pull_detail_merged_flag",
}
class ReportError(ValueError):
    """Generic errors only: never include private input values."""

def _require(ok,code):
    if not ok: raise ReportError(code)

def _keys(obj,expected):
    _require(type(obj) is dict and set(obj)==expected,"invalid_object_keys")

def _is_alias(value,prefix,*,nullable=False):
    return (value is None and nullable) or (type(value) is str and re.fullmatch(re.escape(prefix)+r":[0-9a-f]{32}",value) is not None)

def _count(value):
    return value is None or type(value) is int and 0<=value<=MAX_COUNT

def _known_gap(expected,observed,missing):
    return missing is None or (expected is not None and observed is not None and observed<=expected and missing==expected-observed)

def _key(key):
    if key is None: return secrets.token_bytes(32)
    _require(type(key) is bytes and 32<=len(key)<=64,"invalid_view_alias_key")
    return key

def _alias(key,domain,value,seen):
    if value is None:return None
    digest=hmac.new(key,("research-coverage-view-v1\0"+domain+"\0"+value).encode(),hashlib.sha256).hexdigest()[:20]
    result=domain.upper()+"-"+digest
    _require(result not in seen or seen[result]==(domain,value),"opaque_alias_collision")
    seen[result]=(domain,value)
    return result

def normalize_public_report(report,*,alias_key=None):
    """Validate exact policy projection, redact aliases again for presentation.

    Unknown counts remain null; no count or page total is derived here.
    """
    _keys(report,ROOT_KEYS)
    _require(report["schema"]==SCHEMA and report["mode"]=="offline_fixture"
             and report["live_ready"] is False and report["authorized"] is False,"invalid_report_mode")
    state=report["coverage_status"]
    _require(type(state) is str and state in STATES,"invalid_coverage_status")
    requested=report["requested_scope"]
    _require(_is_alias(requested,"scope",nullable=True),"invalid_requested_scope")
    sources=report["sources"];claims=report["claims"]
    # Policy projects one explicit selected source, not an aggregate.
    _require(type(sources) is list and len(sources)<=1,"invalid_source_count")
    _require(type(claims) is list and len(claims)<=MAX_CLAIMS,"invalid_claim_count")
    _require((requested is None and not sources and state=="UNKNOWN") or (requested is not None and len(sources)==1),"absent_source_evidence")
    key=_key(alias_key);seen={};out_sources=[]
    for s in sources:
        _keys(s,SOURCE_KEYS)
        _require(_is_alias(s["source_alias"],"source") and _is_alias(s["scope_alias"],"scope")
                 and _is_alias(s["receipt_alias"],"receipt",nullable=True),"invalid_source_alias")
        collection=s["collection"];kind=s["target_kind"]
        _require(type(collection) is str and collection in COLLECTIONS and type(kind) is str and kind in COLLECTIONS[collection],"invalid_collection")
        _require(s["status"]==state and s["scope_alias"]==requested,"coverage_status_mismatch")
        reason=s["reason"]
        _require(type(reason) is str and reason in REASONS and REASONS[reason][0]==state,"invalid_source_reason")
        detail=s["reason_detail"]
        _require(detail is None or (type(detail) is str and detail in DETAIL_REASONS[state]),"invalid_reason_detail")
        _require(all(_count(s[c]) for c in COUNTS),"invalid_counts")
        _require(s["observed_count"] is None or s["observed_count"]<=MAX_OBSERVED,"invalid_observed_count")
        _require(s["observed_pages"] is None or s["observed_pages"]<=MAX_PAGES,"invalid_observed_page_count")
        exp,obs,missing=(s[k] for k in COUNTS[:3])
        pages=s["observed_pages"]
        if collection=="issue-comments" and obs is not None and pages is not None:
            # This checks the fixed-size synthetic adapter evidence contract.
            # It never supplies a page total or estimates missing pages.
            _require(obs<=pages*FIXTURE_PAGE_SIZE,"impossible_observed_page_capacity")
            if state in ("COMPLETE","EMPTY"):
                _require(exp is not None and pages==max(1,(exp+FIXTURE_PAGE_SIZE-1)//FIXTURE_PAGE_SIZE),
                         "impossible_complete_page_count")
        if collection=="pull-detail":
            _require(state!="EMPTY" and (obs is None or obs<=1)
                     and (s["observed_pages"] is None or s["observed_pages"]<=1),"invalid_pull_detail_coverage")
            if state=="COMPLETE":
                _require(exp==1 and obs==1 and s["observed_pages"]==1,"invalid_complete_pull_detail")
        _require(_known_gap(exp,obs,missing) and missing==(exp-obs if exp is not None and obs is not None and obs<=exp else None),"invalid_item_gap")
        if state not in ("COMPLETE","EMPTY","PARTIAL"):
            _require(exp is None and obs is None and missing is None,"unavailable_item_counts")
        else:
            _require(obs is not None and s["observed_pages"] is not None and s["observed_pages"]>0 and s["receipt_alias"] is not None,"unbound_observed_scope")
        # The current public evidence envelope has no independent page total.
        _require(s["expected_pages"] is None and s["missing_pages"] is None,"unsupported_page_total")
        if state in ("COMPLETE","EMPTY"):
            _require(requested is not None and s["scope_alias"]==requested and s["receipt_alias"] is not None,"unbound_complete_scope")
            _require(exp is not None and obs==exp and missing==0 and (exp>0 if state=="COMPLETE" else exp==0),"invalid_complete_counts")
        out_sources.append({
            **{k:s[k] for k in ("collection","target_kind","status",*COUNTS)},
            "source_alias":_alias(key,"src",s["source_alias"],seen),
            "scope_alias":_alias(key,"scp",s["scope_alias"],seen),
            "receipt_alias":_alias(key,"rec",s["receipt_alias"],seen),
            "reason_label":REASONS[reason][1],
            "reason_detail_label":None if detail is None else DETAIL_REASONS[state][detail]})
    out_claims=[];claim_ids=set()
    for c in claims:
        _keys(c,CLAIM_KEYS)
        _require(_is_alias(c["claim_alias"],"claim") and c["claim_alias"] not in claim_ids,"invalid_claim_alias")
        claim_ids.add(c["claim_alias"])
        kind=c["kind"];status=c["status"];reason=c["reason"]
        _require(type(kind) is str and kind in CLAIM_LABELS and status in ("allowed","withheld"),"invalid_claim_kind")
        _require(type(reason) is str and reason in CLAIM_REASONS and CLAIM_REASONS[reason][0]==status,"invalid_claim_reason")
        if status=="allowed":
            _require(bool(sources) and ALLOWED_REASON.get(kind)==reason,"unsupported_claim_approval")
            s=sources[0]
            if kind in ("observed_count","observed_item_ids"):
                _require(state in ("COMPLETE","EMPTY","PARTIAL") and s["observed_count"] is not None and s["receipt_alias"] is not None,"unbound_observation_claim")
            elif kind in ("complete_scope_count","all_scope_items_observed"):
                _require(state in ("COMPLETE","EMPTY"),"incomplete_scope_claim")
            elif kind=="scope_empty":
                _require(state=="EMPTY","false_empty_claim")
            elif kind=="pr_merged":
                _require(state=="COMPLETE" and s["collection"]=="pull-detail","unbound_pull_claim")
        out_claims.append({"claim_alias":_alias(key,"clm",c["claim_alias"],seen),
                           "kind_label":CLAIM_LABELS[kind],"status":status,"reason_label":CLAIM_REASONS[reason][1]})
    return {"schema":SCHEMA,"mode":"offline_fixture","live_ready":False,"authorized":False,
            "coverage_status":state,"requested_scope":_alias(key,"scp",requested,seen),
            "sources":out_sources,"claims":out_claims,"identity_mode":"opaque_per_view"}

def _model_json(x):
    return json.dumps(x,ensure_ascii=True,separators=(",",":")).replace("<","\\u003c").replace(">","\\u003e").replace("&","\\u0026")

def render_coverage_report(report,*,alias_key=None):
    model=normalize_public_report(report,alias_key=alias_key)
    html=(STATIC/"coverage.html").read_text(encoding="utf-8")
    css=(STATIC/"coverage.css").read_text(encoding="utf-8")
    script=(STATIC/"coverage.js").read_text(encoding="utf-8")
    digest=base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    # Replace only fixed markers in the trusted local template.
    return html.replace("{{CSS}}",css).replace("{{HASH}}",digest).replace("{{MODEL}}",_model_json(model)).replace("{{SCRIPT}}",script)

def _unique_object(pairs):
    result={}
    for k,v in pairs:
        _require(k not in result,"duplicate_json_key")
        result[k]=v
    return result

def _invalid_constant(_):
    raise ReportError("invalid_json_constant")

def main(argv=None):
    p=argparse.ArgumentParser(description="Render one redacted offline coverage fixture")
    p.add_argument("--report",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    args=p.parse_args(argv)
    try:
        with args.report.open("rb") as f:raw=f.read(MAX_BYTES+1)
        _require(len(raw)<=MAX_BYTES,"report_too_large")
        report=json.loads(raw,object_pairs_hook=_unique_object,parse_constant=_invalid_constant)
        result=render_coverage_report(report)
        with args.output.open("x",encoding="utf-8") as w:w.write(result)
    except (OSError,ValueError,TypeError,OverflowError,RecursionError):
        print("COVERAGE_REPORT_UNAVAILABLE",file=sys.stderr);return 2
    print("OFFLINE_COVERAGE_REPORT_CREATED");return 0

if __name__=="__main__":raise SystemExit(main())
