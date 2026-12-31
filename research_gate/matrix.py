"""Deterministic multi-scope synthetic research plan/coverage matrix.

Each declared scope has its own replay ledger; no global completeness, text
meaning or actual network authorization. Public reports use ordinal slots.
"""
from __future__ import annotations

from hashlib import sha256
from html import escape
from pathlib import Path
import json
import re

from . import evidence
from .scenario import (
    SCENARIOS, FixtureError, ResearchSession, sample_manual_fixture,
    validate_manual_fixture, _read_local_fixture, _strict_json,
    MAX_MANUAL_BYTES, MAX_CLOCK, MAX_AGE_MS,
)

PLAN_SCHEMA="research-gate.matrix-plan.v2"
REPORT_SCHEMA="research-gate.matrix-report.v2"
MAX_PLAN_BYTES=64*1024
MAX_SOURCES=8
MAX_OBSERVATIONS=16
MAX_PER_SOURCE=8
MAX_TOTAL_INPUT_BYTES=32*1024*1024
_SHA=re.compile(r"[0-9a-f]{64}\Z",re.ASCII)
_FILE=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,115}\.json\Z",re.ASCII)
_COMPLETE=frozenset(("COMPLETE","EMPTY"))
_STATES=frozenset(("COMPLETE","EMPTY","PARTIAL","BLOCKED","RATE_LIMITED","STALE","UNKNOWN","MISSING"))
_PULL_SCENARIOS=frozenset(("merged","closed","open-pr","invalid-merge"))
_ACTION={
    "COMPLETE":"none","EMPTY":"none","PARTIAL":"inspect_missing_pages",
    "BLOCKED":"review_access_without_bypass","RATE_LIMITED":"wait_for_rate_limit",
    "STALE":"refresh_selected_scope","UNKNOWN":"review_evidence","MISSING":"provide_selected_observation",
}
_REASONS=frozenset(("selected_coverage","missing_observation","invalid_selected_input",
                    "selected_scope_mismatch","observation_clock_mismatch","input_budget",
                    "fixture_evaluation_failed","missing_selected_input","unresolved_newer_observation"))
_ROW_KEYS=frozenset(("source_slot","target_kind","collection","status","reason",
    "expected_count","observed_count","missing_count","observed_pages",
    "observations_selected","observations_processed","next_step"))
_REPORT_KEYS=frozenset(("schema","mode","simulated","plan_file_sha256_verified",
    "evaluation_ms","max_age_ms","selected_source_count","covered_source_count","incomplete_source_count",
    "overall_status","global_coverage","semantic_truth_verified","authorized","live_ready",
    "run_scoped_chronology","durable_latest","sources","missing_sources"))

class MatrixError(FixtureError):
    """Fixed error code; never echo a raw path, body, scope or URL."""

def _fail(code):raise MatrixError(code)
def _int(x,lo=0,hi=MAX_CLOCK):return type(x) is int and lo<=x<=hi
def _hex(x):return type(x) is str and bool(_SHA.fullmatch(x))
def _canon(x):
    return json.dumps(x,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")
def _seal(x):return sha256(_canon({k:v for k,v in x.items() if k!="plan_sha256"})).hexdigest()
def _scope(x):
    if type(x) is not dict:_fail("invalid_matrix_scope")
    try:chosen=evidence.make_scope(x.get("repository"),x.get("target_kind"),x.get("target_number"),x.get("collection"))
    except (ValueError,TypeError,KeyError):_fail("invalid_matrix_scope")
    if x!=chosen:_fail("invalid_matrix_scope")
    return chosen

def _obs(x,scope):
    if type(x) is not dict:_fail("invalid_matrix_observation")
    if x.get("kind")=="builtin":
        if set(x)!={"kind","scenario"} or type(x["scenario"]) is not str or x["scenario"] not in SCENARIOS:
            _fail("invalid_matrix_builtin")
        if not scope["repository"].split("/",1)[0].startswith("fixture-"):
            _fail("builtin_requires_fixture_namespace")
        want_pull=x["scenario"] in _PULL_SCENARIOS
        if (scope["target_kind"],scope["collection"])!=(
            ("pull","pull-detail") if want_pull else ("issue","issue-comments")):
            _fail("builtin_scope_kind_mismatch")
    elif x.get("kind")=="manual":
        if (set(x)!={"kind","filename","sha256"} or type(x["filename"]) is not str
            or not _FILE.fullmatch(x["filename"]) or ".." in x["filename"] or not _hex(x["sha256"])):
            _fail("invalid_matrix_pinned_filename")
    else:_fail("invalid_matrix_observation")
    return dict(x)

def validate_plan(plan):
    keys={"schema","mode","evaluation_ms","max_age_ms","sources","plan_sha256"}
    if (type(plan) is not dict or set(plan)!=keys or plan["schema"]!=PLAN_SCHEMA
        or plan["mode"]!="offline_fixture" or not _int(plan["evaluation_ms"],1)
        or not _int(plan["max_age_ms"],1,MAX_AGE_MS)
        or type(plan["sources"]) is not list or not 1<=len(plan["sources"])<=MAX_SOURCES
        or not _hex(plan["plan_sha256"])):
        _fail("invalid_matrix_plan")
    found=set();sources=[];n=0
    for row in plan["sources"]:
        if (type(row) is not dict or set(row)!={"scope","observations"}
            or type(row["observations"]) is not list or len(row["observations"])>MAX_PER_SOURCE):
            _fail("invalid_matrix_source")
        scope=_scope(row["scope"])
        if scope["scope_key"] in found:_fail("duplicate_matrix_scope")
        found.add(scope["scope_key"]);n+=len(row["observations"])
        if n>MAX_OBSERVATIONS:_fail("matrix_observation_budget")
        sources.append({"scope":scope,"observations":[_obs(o,scope) for o in row["observations"]]})
    rebuilt={"schema":PLAN_SCHEMA,"mode":"offline_fixture","evaluation_ms":plan["evaluation_ms"],
             "max_age_ms":plan["max_age_ms"],"sources":sources,"plan_sha256":plan["plan_sha256"]}
    if _seal(rebuilt)!=plan["plan_sha256"]:_fail("matrix_plan_digest_mismatch")
    return rebuilt

def make_plan(sources,*,evaluation_ms,max_age_ms=MAX_AGE_MS):
    # Validate bounded skeleton before serializing a user-supplied object.
    if type(sources) is not list or not 1<=len(sources)<=MAX_SOURCES:_fail("invalid_matrix_plan")
    clean=[];n=0
    for row in sources:
        if type(row) is not dict or set(row)!={"scope","observations"} or type(row["observations"]) is not list or len(row["observations"])>MAX_PER_SOURCE:
            _fail("invalid_matrix_source")
        sc=_scope(row["scope"]);n+=len(row["observations"])
        if n>MAX_OBSERVATIONS:_fail("matrix_observation_budget")
        clean.append({"scope":sc,"observations":[_obs(o,sc) for o in row["observations"]]})
    if not _int(evaluation_ms,1) or not _int(max_age_ms,1,MAX_AGE_MS):_fail("invalid_matrix_time")
    p={"schema":PLAN_SCHEMA,"mode":"offline_fixture","evaluation_ms":evaluation_ms,"max_age_ms":max_age_ms,"sources":clean}
    p["plan_sha256"]=_seal(p)
    return validate_plan(p)

def demo_plan():
    from .github_fixtures import START
    specifications=(("fixture-alpha/demo",17,"complete-74"),("fixture-beta/demo",9,"terminal-short-74"),
                    ("fixture-gamma/demo",12,"blocked"),("fixture-delta/demo",6,None),
                    ("fixture-epsilon/demo",21,"empty"))
    return make_plan([{"scope":evidence.make_scope(repo,"issue",n),
        "observations":[] if case is None else [{"kind":"builtin","scenario":case}]}
        for repo,n,case in specifications],evaluation_ms=START+4000)

def read_plan(path,expected_sha256):
    if not _hex(expected_sha256):_fail("invalid_matrix_file_digest")
    data=_read_local_fixture(path,MAX_PLAN_BYTES)
    if sha256(data).hexdigest()!=expected_sha256:_fail("matrix_file_digest_mismatch")
    return validate_plan(_strict_json(data))

def _row(slot,scope,selected,processed,status,reason,counts=None):
    if counts is None:counts=(None,None,None,None)
    return {"source_slot":slot,"target_kind":scope["target_kind"],"collection":scope["collection"],
        "status":status,"reason":reason,"expected_count":counts[0],"observed_count":counts[1],
        "missing_count":counts[2],"observed_pages":counts[3],"observations_selected":selected,
        "observations_processed":processed,"next_step":_ACTION[status]}

def _manual_obs(root,obs,budget):
    # Filename is pinned, basename-only; never discover or execute local files.
    remaining=MAX_TOTAL_INPUT_BYTES-budget[0]
    if remaining<=0:_fail("input_budget")
    try:data=_read_local_fixture(root/obs["filename"],min(MAX_MANUAL_BYTES,remaining))
    except FixtureError as e:
        if str(e)=="fixture_plan_unavailable":_fail("missing_selected_input")
        if remaining<MAX_MANUAL_BYTES:_fail("input_budget")
        _fail("invalid_selected_input")
    budget[0]+=len(data)
    if budget[0]>MAX_TOTAL_INPUT_BYTES:_fail("input_budget")
    if sha256(data).hexdigest()!=obs["sha256"]:_fail("invalid_selected_input")
    try:return _strict_json(data)
    except FixtureError:_fail("invalid_selected_input")

def _scope_result(scope,observations,asof,age,root,budget,slot):
    if not observations:return _row(slot,scope,0,0,"MISSING","missing_observation")
    session=ResearchSession();processed=0;last=None;last_eval=0;uncertain_floor=0
    for obs in observations:
        try:
            if obs["kind"]=="builtin":
                packet=sample_manual_fixture(obs["scenario"],scope=scope)
            else:packet=_manual_obs(root,obs,budget)
            declared,_,fetched,evaluated,original_age,_=validate_manual_fixture(packet)
            if declared!=scope:_fail("selected_scope_mismatch")
            if not last_eval<=evaluated<=asof or fetched>evaluated:_fail("observation_clock_mismatch")
            last_eval=evaluated
            # All source observations are re-evaluated at one selected plan
            # time; ordered fetched receipts are fenced by this scope ledger.
            # No claim semantics or raw source contents projected.
            selected={**packet,"evaluated_at":asof,"max_age_ms":min(age,original_age),"claims":[]}
            report,_=session.selected(selected);processed+=1
            rows=report["sources"]
            if len(rows)!=1 or rows[0]["status"]!=report["coverage_status"] or report["coverage_status"] not in _STATES-{"MISSING"}:
                _fail("fixture_evaluation_failed")
            r=rows[0]
            if r["status"] in ("UNKNOWN","STALE"):
                uncertain_floor=max(uncertain_floor,fetched)
            if r["status"] in _COMPLETE and fetched<=uncertain_floor:
                # An unrecognized newer/equal selected observation cannot be
                # erased by an older/equal completion, even when its malformed
                # envelope could not enter the v0.1 evidence ledger.
                last=("UNKNOWN",(None,None,None,None),"unresolved_newer_observation")
            else:
                last=(r["status"],(r["expected_count"],r["observed_count"],r["missing_count"],r["observed_pages"]),"selected_coverage")
        except MatrixError as e:
            code=str(e) if str(e) in _REASONS else "invalid_selected_input"
            return _row(slot,scope,len(observations),processed,"MISSING" if code=="missing_selected_input" else "UNKNOWN",code)
        except (FixtureError,KeyError,TypeError,ValueError,RecursionError):
            return _row(slot,scope,len(observations),processed,"UNKNOWN","fixture_evaluation_failed")
    return _row(slot,scope,len(observations),processed,last[0],last[2],last[1])

def _summary(rows,pin,asof,age):
    missing=[{"source_slot":r["source_slot"],"status":r["status"],"next_step":r["next_step"]} for r in rows if r["status"] not in _COMPLETE]
    return {"schema":REPORT_SCHEMA,"mode":"offline_fixture","simulated":True,
        "plan_file_sha256_verified":pin,"evaluation_ms":asof,"max_age_ms":age,
        "selected_source_count":len(rows),"covered_source_count":len(rows)-len(missing),
        "incomplete_source_count":len(missing),"overall_status":"COMPLETE" if not missing else "INCOMPLETE",
        "global_coverage":False,"semantic_truth_verified":False,"authorized":False,"live_ready":False,
        "run_scoped_chronology":True,"durable_latest":False,"sources":rows,"missing_sources":missing}

def _run(plan,root,*,pin):
    p=validate_plan(plan);rows=[];budget=[0]
    for i,source in enumerate(p["sources"],1):
        rows.append(_scope_result(source["scope"],source["observations"],p["evaluation_ms"],p["max_age_ms"],
                                  root,budget,f"S{i:02d}"))
    return validate_report(_summary(rows,pin,p["evaluation_ms"],p["max_age_ms"]))

def run_plan(path,expected_sha256):
    """The only file execution entry; exact raw SHA plus canonical seal checked."""
    plan=read_plan(path,expected_sha256)
    return _run(plan,Path(path).parent,pin=True)

def validate_report(r):
    if (type(r) is not dict or set(r)!=_REPORT_KEYS or r["schema"]!=REPORT_SCHEMA or r["mode"]!="offline_fixture"
        or r["simulated"] is not True or r["run_scoped_chronology"] is not True or type(r["plan_file_sha256_verified"]) is not bool
        or any(r[k] is not False for k in ("global_coverage","semantic_truth_verified","authorized","live_ready","durable_latest"))
        or not _int(r["evaluation_ms"],1) or not _int(r["max_age_ms"],1,MAX_AGE_MS)
        or type(r["sources"]) is not list or not 1<=len(r["sources"])<=MAX_SOURCES):
        _fail("invalid_matrix_report")
    total=0
    for i,x in enumerate(r["sources"],1):
        if (type(x) is not dict or set(x)!=_ROW_KEYS or x["source_slot"]!=f"S{i:02d}"
            or type(x["status"]) is not str or x["status"] not in _STATES
            or type(x["reason"]) is not str or x["reason"] not in _REASONS
            or (x["target_kind"],x["collection"]) not in (("issue","issue-comments"),("pull","issue-comments"),("pull","pull-detail"))
            or x["next_step"]!=_ACTION[x["status"]]
            or not _int(x["observations_selected"],0,MAX_PER_SOURCE)
            or not _int(x["observations_processed"],0,x["observations_selected"])):
            _fail("invalid_matrix_row")
        total+=x["observations_selected"]
        if total>MAX_OBSERVATIONS:_fail("invalid_matrix_row")
        expected,observed,missing,pages=(x[k] for k in ("expected_count","observed_count","missing_count","observed_pages"))
        if any(v is not None and not _int(v,0,limit) for v,limit in zip((expected,observed,missing,pages),(1_000_000,1_000,1_000_000,20))):
            _fail("invalid_matrix_counts")
        if missing != (expected-observed if expected is not None and observed is not None and expected>=observed else None):
            _fail("invalid_matrix_gap")
        # Match the reviewed v0.1 bounded page capacity and per-collection
        # rules; a forged external presentation object cannot turn an
        # impossible count/state into a convincing coverage dashboard.
        status=x["status"];collection=x["collection"]
        if status not in ("COMPLETE","EMPTY","PARTIAL") and any(v is not None for v in (expected,observed,missing)):
            _fail("unavailable_matrix_item_counts")
        if observed is not None and (pages is None or pages<1):
            _fail("unbound_matrix_observed_count")
        if collection=="issue-comments":
            if observed is not None and observed>pages*50:_fail("impossible_matrix_page_capacity")
            if status in _COMPLETE and (expected is None or pages!=max(1,(expected+49)//50)):
                _fail("impossible_matrix_complete_page_count")
        elif collection=="pull-detail":
            if status=="EMPTY" or (observed is not None and observed>1) or (pages is not None and pages>1):
                _fail("invalid_matrix_pull_detail")
            if status=="COMPLETE" and (expected,observed,pages)!=(1,1,1):
                _fail("invalid_matrix_complete_pull_detail")
        if x["status"] in _COMPLETE and (expected is None or expected!=observed or missing!=0 or pages is None or pages<1
            or x["observations_selected"]<1 or x["observations_processed"]!=x["observations_selected"]
            or x["reason"]!="selected_coverage" or (x["status"]=="EMPTY")!=(expected==0)):
            _fail("invalid_matrix_complete")
        if (x["status"]=="MISSING")!=(x["reason"] in ("missing_observation","missing_selected_input")):
            _fail("invalid_matrix_missing")
        if x["reason"]=="missing_observation" and x["observations_selected"]!=0:
            _fail("invalid_matrix_missing")
        if x["reason"]=="selected_coverage" and x["observations_processed"]<1:
            _fail("invalid_matrix_processed")
        if x["reason"]!="selected_coverage" and any(v is not None for v in (expected,observed,missing,pages)):
            _fail("invalid_matrix_unknown_counts")
    expected=_summary(r["sources"],r["plan_file_sha256_verified"],r["evaluation_ms"],r["max_age_ms"])
    if r!=expected or any(not _int(r[k],0,MAX_SOURCES) for k in ("selected_source_count","covered_source_count","incomplete_source_count")):
        _fail("invalid_matrix_aggregate")
    return expected

def render_matrix(report):
    r=validate_report(report)
    def cell(value):return "—" if value is None else escape(str(value))
    rows="".join("<tr>"+"".join("<td>"+cell(x[k])+"</td>" for k in
      ("source_slot","collection","status","expected_count","observed_count","missing_count","observations_processed","next_step"))+"</tr>" for x in r["sources"])
    missing="".join("<li>"+cell(x["source_slot"])+": "+cell(x["status"])+" · "+cell(x["next_step"])+"</li>" for x in r["missing_sources"]) or "<li>None for selected fixture scopes.</li>"
    return """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Research Coverage Matrix</title><style>
body{background:#0c1220;color:#e8efff;font:15px system-ui;margin:0;padding:clamp(16px,4vw,48px)}
main{max-width:1100px;margin:auto}h1{font-size:clamp(24px,5vw,40px)}.card{background:#152136;border:1px solid #314567;border-radius:14px;padding:20px;margin:18px 0}
table{border-collapse:collapse;width:100%;white-space:nowrap}td,th{padding:12px;text-align:left;border-bottom:1px solid #314567}
th{color:#95b6e5}p,li{line-height:1.6}.scroll{overflow-x:auto}.badge{display:inline-block;padding:9px 14px;border-radius:10px;background:#263f66;font-weight:bold}
</style><main><p>OFFLINE FIXTURE · SELECTED SCOPES ONLY</p><h1>Research Coverage Matrix</h1><div class="card">
<p class="badge">"""+cell(r["overall_status"])+"""</p><h2>"""+cell(r["covered_source_count"])+""" / """+cell(r["selected_source_count"])+""" selected sources covered</h2>
<p>Not global completeness, source authentication, or proof of semantic truth.</p></div><div class="card scroll"><table>
<thead><tr><th>Source</th><th>Collection</th><th>Status</th><th>Expected</th><th>Observed</th><th>Gap</th><th>Receipts</th><th>Next step</th></tr></thead><tbody>"""+rows+"""</tbody></table></div><div class="card"><h2>Missing or incomplete sources</h2><ul>"""+missing+"""</ul></div>
<p>No network actions or automatic retries. Separate in-process chronology per selected scope; no durable latest-source guarantee.</p></main></html>"""
