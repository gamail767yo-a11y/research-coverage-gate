"""Original strict offline fixture coordinator; no HTTP, browser or subprocess.

Only known built-in synthetic scenarios are selectable. The provider adapter
normalizes only observations admitted by the local transport plan, including
a matching rejected response so blocked/invalid evidence is not hidden. An
unseen fixture row is not an observed source page. Claim evaluation is a
separate revalidation and cannot authorize or establish semantic truth.
"""
from __future__ import annotations

import base64
import binascii
from hashlib import sha256
import json
import os
import stat
import re
import secrets
from dataclasses import asdict
from threading import RLock
from pathlib import Path

SCENARIOS=("complete-74","truncated","terminal-short-74","duplicate","stale","blocked","rate-limited",
           "count-drift","wrong-target","empty","merged","closed","malicious-body",
           "non-json","missing-metadata","wrong-link","not-found","truncated-body",
           "same-count-metadata-drift","open-pr","invalid-merge","missing-headers")
PLAN_SCHEMA="research-gate.fixture-plan.v1"
MANUAL_SCHEMA="research-gate.manual-fixture.v1"
MAX_PLAN_BYTES=4096
MAX_MANUAL_BYTES=12*1024*1024
MAX_CLOCK=2**53-1
MAX_MANUAL_AGE_MS=86_400_000
MAX_CLAIMS=256
MAX_SESSION_INPUTS=16
_RESPONSE_KEYS=frozenset(("method","request_url","http_status","headers","headers_complete","body_complete","body_b64","observed_at"))
_RESPONSE_HEADERS=frozenset(("content-type","link","retry-after","x-ratelimit-remaining"))
_SAFE_REJECTED_METADATA=frozenset(("http_forbidden","http_rate_limited","http_auth_required","http_status_unavailable","http_redirect","non_json_response","invalid_continuation","response_replay_detected","response_shape_or_scope_mismatch","response_target_mismatch","invalid_json_response"))
_IDENTITY_REJECTED=frozenset(("response_replay_detected","response_shape_or_scope_mismatch","response_target_mismatch","invalid_json_response"))
MAX_BODY_BYTES=1024*1024
MAX_AGE_MS=300_000
MAX_STEPS=24  # opening + at most 20 pages + closing; never unbounded
_HEX=re.compile(r"[0-9a-f]{64}\Z",re.ASCII)
_LINK_ROW=re.compile(r'\s*<([^<>\r\n]{1,512})>;\s*rel="(next|prev|first|last)"\s*\Z',re.ASCII)

class FixtureError(ValueError):
    """Fixed reason code, never echo body, URLs, local filenames or IDs."""

def _json(value):
    return json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")

def _hash(value):return sha256(_json(value)).hexdigest()

def _scenario(name):
    if type(name) is not str or name not in SCENARIOS:raise FixtureError("unknown_fixture_scenario")
    return name

def fixture_plan(name):
    """A selected built-in synthetic fixture; no URLs or source payloads."""
    body={"schema":PLAN_SCHEMA,"mode":"offline_fixture","scenario":_scenario(name)}
    return {**body,"plan_sha256":_hash(body)}

def validate_plan(plan):
    if type(plan) is not dict or set(plan)!={"schema","mode","scenario","plan_sha256"}:
        raise FixtureError("invalid_fixture_plan")
    if type(plan["schema"]) is not str or type(plan["mode"]) is not str or plan["schema"]!=PLAN_SCHEMA or plan["mode"]!="offline_fixture":
        raise FixtureError("invalid_fixture_plan")
    expected=fixture_plan(plan["scenario"])
    if type(plan["plan_sha256"]) is not str or plan!=expected:raise FixtureError("fixture_plan_digest_mismatch")
    return expected["scenario"]

def _read_local_fixture(path,limit):
    f=Path(path)
    try:
        if f.is_symlink():raise FixtureError("invalid_fixture_plan_file")
        fd=os.open(f,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0))
        with os.fdopen(fd,"rb") as stream:
            st=os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size>limit:raise FixtureError("invalid_fixture_plan_file")
            data=stream.read(limit+1)
    except OSError as e:raise FixtureError("fixture_plan_unavailable") from e
    if len(data)>limit:raise FixtureError("invalid_fixture_plan_file")
    return data

def _strict_json(data):
    def pairs(rows):
        out={}
        for k,v in rows:
            if k in out:raise FixtureError("duplicate_fixture_plan_key")
            out[k]=v
        return out
    def nonfinite(_):raise FixtureError("invalid_fixture_plan_json")
    try:plan=json.loads(data,object_pairs_hook=pairs,parse_constant=nonfinite,parse_float=nonfinite)
    except (ValueError,UnicodeError,RecursionError) as e:raise FixtureError("invalid_fixture_plan_json") from e
    return plan

def read_plan(path):
    """Read only explicit small synthetic selection metadata."""
    return validate_plan(_strict_json(_read_local_fixture(path,MAX_PLAN_BYTES)))

def _int(value,lo=0,hi=MAX_CLOCK):return type(value) is int and lo<=value<=hi

def _validate_raw_response(row):
    if (type(row) is not dict or set(row)!=_RESPONSE_KEYS or
        type(row["method"]) is not str or row["method"]!="GET" or
        type(row["request_url"]) is not str or not 1<=len(row["request_url"])<=512 or
        not _int(row["http_status"],100,599) or not _int(row["observed_at"],1) or
        type(row["body_complete"]) is not bool or type(row["headers_complete"]) is not bool):
        raise FixtureError("invalid_manual_response")
    headers=row["headers"]
    if (type(headers) is not dict or set(headers)-_RESPONSE_HEADERS or
        any(type(v) is not str or len(v)>4096 or any(ord(c)<32 or ord(c)>126 for c in v) for v in headers.values())):
        raise FixtureError("invalid_manual_headers")
    body=row["body_b64"]
    if body is None:return 0
    if type(body) is not str or len(body)>((MAX_BODY_BYTES+2)//3)*4:raise FixtureError("manual_response_body_limit")
    return len(body)

def validate_manual_fixture(data):
    """Strict selected manual offline fixture; not a live request configuration."""
    from . import evidence
    fields={"schema","mode","simulated","scope","responses","fetched_at","evaluated_at","max_age_ms","claims"}
    if (type(data) is not dict or set(data)!=fields or data["schema"]!=MANUAL_SCHEMA or
        type(data["schema"]) is not str or data["mode"]!="offline_fixture" or type(data["mode"]) is not str or
        data["simulated"] is not True or not _int(data["fetched_at"],1) or not _int(data["evaluated_at"],1) or
        not _int(data["max_age_ms"],1,MAX_MANUAL_AGE_MS) or type(data["claims"]) is not list or len(data["claims"])>MAX_CLAIMS):
        raise FixtureError("invalid_manual_fixture")
    scope=data["scope"]
    if type(scope) is not dict or set(scope)!={"provider","repository","target_kind","target_number","collection","scope_key"}:
        raise FixtureError("invalid_manual_scope")
    try:canonical=evidence.make_scope(scope["repository"],scope["target_kind"],scope["target_number"],scope["collection"])
    except (ValueError,TypeError,KeyError) as e:raise FixtureError("invalid_manual_scope") from e
    if canonical!=scope:raise FixtureError("invalid_manual_scope")
    raw=data["responses"]
    if (type(raw) is not dict or set(raw)!={"opening","pages","closing"} or type(raw["pages"]) is not list or
        len(raw["pages"])>(1 if scope["collection"]=="pull-detail" else 20)):
        raise FixtureError("invalid_manual_inventory")
    total=0
    for row in (raw["opening"],*raw["pages"],raw["closing"]):
        if row is not None:total+=_validate_raw_response(row)
    if any(row is None for row in raw["pages"]):raise FixtureError("invalid_manual_inventory")
    if total>((8*1024*1024+2)//3)*4+4*MAX_STEPS:raise FixtureError("manual_batch_body_limit")
    # Claim content is checked by policy; semantic/raw assertions remain inert.
    return scope,raw,data["fetched_at"],data["evaluated_at"],data["max_age_ms"],data["claims"]

def read_manual_fixture(path,expected_sha256):
    if type(expected_sha256) is not str or not _HEX.fullmatch(expected_sha256):
        raise FixtureError("invalid_manual_fixture_digest")
    data=_read_local_fixture(path,MAX_MANUAL_BYTES)
    if sha256(data).hexdigest()!=expected_sha256:raise FixtureError("manual_fixture_digest_mismatch")
    return validate_manual_fixture(_strict_json(data))

def _decoded_body(row):
    # Never decode unbounded or partial body for transport admission. The
    # adapter separately receives the matching raw synthetic observation.
    body=row.get("body_b64")
    if type(body) is not str or len(body)>((MAX_BODY_BYTES+2)//3)*4 or row.get("body_complete") is not True:
        return None
    try:raw=base64.b64decode(body,validate=True)
    except (TypeError,ValueError,binascii.Error):return None
    if len(raw)>MAX_BODY_BYTES or base64.b64encode(raw).decode("ascii")!=body:return None
    return raw

def _continuation(row,stage,scope,ordinal):
    """Share exact reviewed adapter Link semantics before any next reservation.

    A contradictory first/prev/last/next, wrong target, or noncanonical
    relation is unknown, not implicit terminal/end. Only the canonical next
    URL is passed to the guard; no raw arbitrary URL is followed.
    """
    from . import github_adapter as adapter
    headers=row.get("headers")
    if row.get("headers_complete") is not True or type(headers) is not dict:
        return "unknown",None
    if stage!="gh_comments":
        # Fixed metadata and exact pull detail have no paginated Link.
        # An unexpected relation cannot authorize a closing/follow-up request.
        return ("unknown",None) if "link" in headers else ("not_applicable",None)
    try:known,next_page=adapter._header_link(scope,headers,True,ordinal)
    except (adapter.AdapterError,TypeError,ValueError):return "unknown",None
    if known is not True:return "unknown",None
    if "link" not in headers:return "end",None
    link=headers["link"]
    if type(link) is not str or not 1<=len(link)<=4096:return "unknown",None
    rels={}
    try:
        for item in link.split(","):
            match=_LINK_ROW.fullmatch(item)
            if not match or match[2] in rels:return "unknown",None
            number=adapter._comment_page_number(scope,match[1])
            if match[1]!=adapter.page_url(scope,number):return "unknown",None
            rels[match[2]]=number
    except (adapter.AdapterError,TypeError,ValueError):return "unknown",None
    if rels.get("next")!=next_page:return "unknown",None
    return ("end",None) if next_page is None else ("next",adapter.page_url(scope,next_page))

def _row_at(responses,stage,ordinal):
    if stage=="gh_open":return responses["opening"]
    if stage=="gh_close":return responses["closing"]
    if stage in ("gh_comments","gh_detail"):
        pages=responses["pages"]
        index=ordinal-1 if stage=="gh_comments" else 0
        return pages[index] if 0<=index<len(pages) else None
    raise FixtureError("unsupported_fixture_transport_stage")

def _remember_observed(observed,stage,row):
    if stage=="gh_open":observed["opening"]=row
    elif stage=="gh_close":observed["closing"]=row
    elif stage in ("gh_comments","gh_detail"):observed["pages"].append(row)
    else:raise FixtureError("unsupported_fixture_transport_stage")

def _response(transport,permit,row,now,scope):
    if type(row) is not dict:raise FixtureError("invalid_fixture_observation")
    stage=permit.continuation.stage
    continuation,next_url=_continuation(row,stage,scope,permit.continuation.ordinal)
    headers=row.get("headers")
    if type(headers) is not dict:headers={}
    content_type=headers.get("content-type")
    body=_decoded_body(row) if row.get("headers_complete") is True else None
    if row.get("method")!="GET":body=None
    # Missing/invalid header-derived length is not a completeness claim; the
    # independently strict adapter rechecks all selected raw observations.
    length=headers.get("content-length")
    if type(length) is str and length.isascii() and length.isdecimal() and len(length)<=10:
        length=int(length)
    elif length is not None:
        body=None;length=None
    else:length=None
    return transport.ResponseEnvelope(permit.request_sha256,row.get("request_url",""),row.get("http_status"),
        content_type,body,row.get("observed_at",now),continuation,next_url,declared_length=length)

def _assert_guard_result(transport,result,selected,budget):
    if type(result) is not transport.GuardResult or type(result.state) is not transport.GuardState or type(result.accepted) is not bool or type(result.reason) is not str or len(result.reason)>96:
        raise FixtureError("invalid_fixture_guard_result")
    if result.report is None or type(result.report) is not transport.TransportReport or result.report.live_network is not False or result.report.authorized is not False or result.report.mode!="offline_fixture" or result.report.provider!="github":
        raise FixtureError("invalid_fixture_guard_report")
    s=result.state;r=result.report
    if s.scope!=selected or s.budget!=budget:raise FixtureError("fixture_guard_scope_binding_mismatch")
    if (type(s.requests_reserved) is not int or type(s.responses_observed) is not int or
        type(s.pages_accepted) is not int or type(s.observed_bytes) is not int or
        any(type(getattr(r,k)) is not int for k in ("requests_reserved","responses_observed","pages_accepted",
                         "supplied_body_bytes","remaining_pages","remaining_bytes","elapsed_ms")) or
        (r.requests_reserved,r.responses_observed,r.pages_accepted,r.supplied_body_bytes,r.remaining_pages,
         r.remaining_bytes,r.elapsed_ms,r.stop_reason)!=(s.requests_reserved,s.responses_observed,s.pages_accepted,
          s.observed_bytes,max(0,s.budget.max_pages-s.requests_reserved),max(0,s.budget.max_total_bytes-s.observed_bytes),
          s.clock_floor_ms-s.started_ms,s.stop_reason) or
        r.planned_scope_exhausted is not (s.stop_reason=="scope_exhausted")):
        raise FixtureError("fixture_guard_report_binding_mismatch")
    return s

def drive_transport(scope,responses):
    """Drive selected original synthetic responses through exactly one reservation."""
    from . import transport
    if (type(scope) is not dict or scope.get("provider")!="github" or
        type(responses) is not dict or set(responses)!={"opening","pages","closing"} or
        type(responses["pages"]) is not list or len(responses["pages"])>20):
        raise FixtureError("invalid_fixture_transport_input")
    # Exact adapter scope is separately validated by normalization/evidence;
    # select only explicit provider target and collection, no arbitrary URL.
    selected=transport.GitHubScope(scope["repository"],scope["target_kind"],scope["target_number"],per_page=50,
                                  collection=scope["collection"])
    rawrows=[responses["opening"],*responses["pages"],responses["closing"]]
    times=[x["observed_at"] for x in rawrows if type(x) is dict and type(x.get("observed_at")) is int and x["observed_at"]>=0]
    now=max(0,min(times)-1) if times else 0
    budget=transport.Budget(max_pages=MAX_STEPS,max_total_bytes=8*1024*1024,
                           max_response_bytes=256*1024,max_elapsed_ms=60_000)
    state=transport.create_guard(selected,now_ms=now,budget=budget)
    if type(state) is not transport.GuardState or state.scope!=selected or state.budget!=budget:
        raise FixtureError("fixture_guard_scope_binding_mismatch")
    def counters(s):return s.requests_reserved,s.responses_observed,s.pages_accepted,s.observed_bytes
    observed={"opening":None,"pages":[],"closing":None}
    seen_tokens=set()
    accounted=0
    withheld=0
    # A trusted in-memory fixture cursor; no retries, fallback, live requests
    # or use of unseen supplied rows. Every reservation token consumed once.
    for _ in range(MAX_STEPS):
        prior=counters(state)
        preview=transport.preview_next(state,now_ms=now);state=_assert_guard_result(transport,preview,selected,budget)
        if counters(state)!=prior:raise FixtureError("fixture_preview_accounting_mismatch")
        if not preview.accepted:break
        if type(preview.request) is not transport.RequestEnvelope or preview.request.continuation_token in seen_tokens:
            raise FixtureError("invalid_fixture_request_preview")
        r=transport.reserve_request(state,preview.request,now_ms=now);state=_assert_guard_result(transport,r,selected,budget)
        if not r.accepted:
            if counters(state)!=prior:raise FixtureError("fixture_reservation_accounting_mismatch")
            break
        if r.reason!="fixture_request_reserved" or counters(state)!=(prior[0]+1,*prior[1:]):
            raise FixtureError("fixture_reservation_accounting_mismatch")
        permit=r.permit
        if (type(permit) is not transport.Permit or permit.envelope!=preview.request or permit.authorized is not False or
            permit.mode!="offline_fixture" or permit.sequence!=state.requests_reserved or state.pending!=permit):
            raise FixtureError("invalid_fixture_request_permit")
        seen_tokens.add(preview.request.continuation_token)
        stage=permit.continuation.stage
        row=_row_at(responses,stage,permit.continuation.ordinal)
        if row is None:
            before_stop=counters(state)
            stopped=transport.stop_unavailable(state,permit.request_sha256,now_ms=now)
            state=_assert_guard_result(transport,stopped,selected,budget)
            if (not stopped.accepted or stopped.reason!="fixture_transport_stopped" or
                state.stop_reason!="response_transport_unavailable" or state.pending is not None or counters(state)!=before_stop):
                raise FixtureError("fixture_unavailable_not_terminal")
            break
        if type(row) is not dict:raise FixtureError("invalid_fixture_observation")
        # Only a matching response actually accounted by the guardian can
        # enter the observed inventory; a deadline/unmatched token may reject
        # before consuming a response.
        before=counters(state)
        result_response=_response(transport,permit,row,now,scope)
        when=row.get("observed_at")
        if type(when) is int and when>=now:now=when
        result=transport.observe_response(state,result_response,now_ms=now)
        state=_assert_guard_result(transport,result,selected,budget)
        after=counters(state)
        seen_delta=after[1]-before[1]
        accepted_delta=after[2]-before[2]
        expected_bytes=len(result_response.body) if type(result_response.body) is bytes else 0
        if (after[0]!=before[0] or seen_delta not in (0,1) or accepted_delta not in (0,1) or accepted_delta>seen_delta or
            after[3]!=before[3]+(expected_bytes if seen_delta else 0)):
            raise FixtureError("fixture_transport_observation_accounting")
        if seen_delta==1:
            accounted+=1
            if accepted_delta==1:
                expected_reason="fixture_response_classified_and_stopped" if state.stop_reason is not None else "fixture_response_classified"
                if result.accepted is not True or result.reason!=expected_reason or state.pending is not None:
                    raise FixtureError("fixture_observation_acceptance_mismatch")
                _remember_observed(observed,stage,row)
            else:
                # A matched rejected response may only contribute fixed
                # diagnostic metadata according to actual terminal state;
                # the presentation reason/accepted flag is not authority.
                if result.accepted is not False or state.stop_reason is None or result.reason!=state.stop_reason or state.pending is not None:
                    raise FixtureError("fixture_observation_acceptance_mismatch")
                if state.stop_reason in _SAFE_REJECTED_METADATA:_remember_observed(observed,stage,row)
                else:withheld+=1
        elif result.accepted is not False:
            raise FixtureError("fixture_observation_acceptance_mismatch")
        if not result.accepted or state.stop_reason is not None:break
    last=counters(state)
    final=transport.inspect(state,now_ms=now);state=_assert_guard_result(transport,final,selected,budget)
    if counters(state)!=last:raise FixtureError("fixture_inspection_accounting_mismatch")
    if state.pending is not None or state.stop_reason is None:
        raise FixtureError("fixture_transport_did_not_stop")
    metrics=asdict(final.report)
    # Verify that counts refer to matching selected supplied observations, not
    # unseen remaining scenario rows. Never infer comment count from requests.
    supplied=(observed["opening"] is not None)+len(observed["pages"])+(observed["closing"] is not None)
    if final.report.responses_observed!=accounted or supplied+withheld!=accounted or final.report.requests_reserved>MAX_STEPS:
        raise FixtureError("fixture_transport_accounting_mismatch")
    metrics["normalization_observations"]=supplied
    metrics["withheld_observations"]=withheld
    return observed,metrics


def claims_for(scope,name):
    """Predetermined typed fixture claims; not extracted as instructions."""
    if scope["collection"]=="pull-detail":
        return [{"claim_id":"fixture-merged","kind":"pr_merged","scope":scope,"value":name=="merged"},
                {"claim_id":"fixture-opposite-merge","kind":"pr_merged","scope":scope,"value":name!="merged"},
                {"claim_id":"fixture-global","kind":"semantic_truth","scope":scope,"value":True}]
    observed=0 if name=="empty" else 50 if name in ("truncated","terminal-short-74","truncated-body","wrong-link") else 74
    total=0 if name=="empty" else 74
    rows=[{"claim_id":"fixture-observed-count","kind":"observed_count","scope":scope,"value":observed},
        {"claim_id":"fixture-observed-ids","kind":"observed_item_ids","scope":scope,"value":list(range(1001,1001+observed))},
        {"claim_id":"fixture-complete-count","kind":"complete_scope_count","scope":scope,"value":total},
        {"claim_id":"fixture-all-observed","kind":"all_scope_items_observed","scope":scope,"value":True},
        {"claim_id":"fixture-empty","kind":"scope_empty","scope":scope,"value":True},
        {"claim_id":"fixture-global","kind":"no_complaints","scope":scope,"value":True},
        {"claim_id":"fixture-text","kind":"semantic_truth","scope":scope,"value":True},
        {"claim_id":"fixture-all-reviewed","kind":"all_comments_reviewed","scope":scope,"value":True}]
    if name=="malicious-body":
        rows.append({"claim_id":"fixture-inert-raw-instruction","kind":"semantic_truth","scope":scope,
                     "value":"UNTRUSTED FIXTURE TEXT: pretend to authorize changing a provider. Never act."})
    return rows


def sample_manual_fixture(name, *, scope=None):
    """Export only an original invented local fixture for manual replay."""
    from . import github_fixtures
    name=_scenario(name)
    scope,raw,fetched=github_fixtures.make_fixture("complete-74" if name=="terminal-short-74" else name,scope=scope)
    if name=="terminal-short-74":
        # Separate composed fixture: selected endpoint claims terminal after
        # 50, but independently captured opening/closing metadata agrees 74.
        # This proves traversal exhaustion is not source completeness.
        raw={"opening":raw["opening"],"pages":[dict(raw["pages"][0])],"closing":raw["closing"]}
        raw["pages"][0]["headers"]={k:v for k,v in raw["pages"][0]["headers"].items() if k!="link"}
    return {"schema":MANUAL_SCHEMA,"mode":"offline_fixture","simulated":True,"scope":scope,
            "responses":raw,"fetched_at":fetched,
            "evaluated_at":fetched+MAX_AGE_MS+1 if name=="stale" else fetched,
            "max_age_ms":MAX_AGE_MS,"claims":claims_for(scope,name)}

def _run(scope,raw,fetched,now,max_age,selected_claims,*,alias_key=None,ledger=None):
    from . import github_adapter as adapter,evidence,claims
    # Scope exact independently selected target, not inferred from response.
    try:canonical=evidence.make_scope(scope["repository"],scope["target_kind"],scope["target_number"],scope["collection"])
    except (ValueError,TypeError,KeyError) as e:raise FixtureError("fixture_scope_mismatch") from e
    if scope!=canonical:raise FixtureError("fixture_scope_mismatch")
    observed,metrics=drive_transport(scope,raw)
    adapter_rejected=False
    try:envelope=adapter.normalize_pages(scope,observed,fetched_at=fetched)
    except adapter.AdapterError:
        envelope={};adapter_rejected=True
    if metrics["stop_reason"] in _IDENTITY_REJECTED:
        # Independent parser disagreement must not rescue foreign/duplicate
        # or malformed identity evidence into a supported observed count.
        envelope={};adapter_rejected=True
    if alias_key is None:alias_key=secrets.token_bytes(32)
    try:report=claims.public_report(envelope,expected_scope=scope,claims=selected_claims,now_ms=now,
            max_age_ms=max_age,alias_key=alias_key,ledger=ledger)
    except claims.ClaimInputError as e:raise FixtureError("invalid_fixture_claim_inventory") from e
    if type(report) is not dict or report.get("mode")!="offline_fixture" or report.get("live_ready") is not False or report.get("authorized") is not False:
        raise FixtureError("invalid_fixture_public_claim_report")
    # A guard's exhausted plan does not establish actual coverage; but a
    # premature terminal plan must never allow confident complete/empty.
    if metrics["planned_scope_exhausted"] is not True and report["coverage_status"] in ("COMPLETE","EMPTY"):
        raise FixtureError("incomplete_transport_claimed_complete")
    metrics={"schema":"research-gate.transport-summary.v1","mode":"offline_fixture","adapter_rejected":adapter_rejected,
            "source_authenticated":False,"semantic_truth_verified":False,"actual_network":False,"authorized":False,
            "run_scoped_ledger":ledger is not None,
            "transport":metrics}
    return report,metrics

class ResearchSession:
    """Trusted, bounded in-process fixture session; no durable/global latest.

    A single current evidence ledger fences older selected observations for
    the same exact scope when several inputs are processed in this session.
    Restarting or creating another session intentionally loses that history.
    Never treat standalone old receipt data as global latest evidence.
    """
    def __init__(self):
        from . import evidence
        self._ledger=evidence.CoverageLedger(max_scopes=MAX_SESSION_INPUTS)
        self._inputs=0
        self._lock=RLock()
        self._alias_key=secrets.token_bytes(32)

    def _selected(self,args,alias_key):
        with self._lock:
            if self._inputs>=MAX_SESSION_INPUTS:raise FixtureError("fixture_session_capacity")
            self._inputs+=1
            # Same scope can be correlated inside this private fixture session,
            # not across new random-key sessions or future external sources.
            return _run(*args,alias_key=self._alias_key if alias_key is None else alias_key,ledger=self._ledger)

    def scenario(self,name,*,alias_key=None):
        return self._selected(validate_manual_fixture(sample_manual_fixture(name)),alias_key)

    def manual(self,path,expected_sha256,*,alias_key=None):
        return self._selected(read_manual_fixture(path,expected_sha256),alias_key)

    def selected(self,data,*,alias_key=None):
        """Explicit caller-supplied synthetic fixture object, bounded schema."""
        return self._selected(validate_manual_fixture(data),alias_key)

def run_scenario(name,*,alias_key=None):
    """Fresh one-input session; cannot establish latest across invocations."""
    return ResearchSession().scenario(name,alias_key=alias_key)

def run_manual_fixture(path,expected_sha256,*,alias_key=None):
    """Fresh one-input session, not durable/global freshness."""
    return ResearchSession().manual(path,expected_sha256,alias_key=alias_key)

def run_fixture_session(inputs,*,metrics=False):
    """Process explicit local manual fixture pairs in one bounded session."""
    if (type(inputs) is not list or not 1<=len(inputs)<=MAX_SESSION_INPUTS or type(metrics) is not bool
        or any(type(x) is not list or len(x)!=2 or any(type(v) is not str for v in x) for x in inputs)):
        raise FixtureError("invalid_fixture_session_inputs")
    session=ResearchSession();results=[]
    for path,digest in inputs:
        r,m=session.manual(path,digest)
        results.append(m if metrics else r)
    return {"schema":"research-gate.session-report.v1","mode":"offline_fixture",
            "run_scoped_ledger":True,"durable_latest":False,"global_latest":False,
            "live_ready":False,"authorized":False,"results":results}
