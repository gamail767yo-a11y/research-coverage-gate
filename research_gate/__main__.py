"""Audit selected research coverage locally; fixtures, exported data and metadata preview."""
import argparse
import json
from . import matrix,public_api,evidence,export_audit
from .scenario import SCENARIOS,FixtureError,fixture_plan,read_plan,run_scenario,sample_manual_fixture,run_manual_fixture,run_fixture_session

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="command",required=True)
    plan=sub.add_parser("plan",help="emit bounded exact synthetic fixture selection")
    plan.add_argument("--scenario",required=True,choices=SCENARIOS)
    demo=sub.add_parser("demo",help="run built-in selected synthetic fixture")
    demo.add_argument("--scenario",default="complete-74",choices=SCENARIOS)
    demo.add_argument("--metrics",action="store_true",help="redacted transport counts, not source coverage")
    run=sub.add_parser("run",help="run an explicit validated synthetic plan file")
    run.add_argument("--plan",required=True)
    run.add_argument("--metrics",action="store_true")
    sample=sub.add_parser("sample",help="export explicit invented manual fixture input")
    sample.add_argument("--scenario",required=True,choices=SCENARIOS)
    manual=sub.add_parser("manual",help="run an explicitly selected, SHA-pinned local offline fixture")
    manual.add_argument("--fixture",required=True)
    manual.add_argument("--expected-sha256",required=True)
    manual.add_argument("--metrics",action="store_true")
    session=sub.add_parser("session",help="process selected fixture inputs with one in-process replay ledger")
    session.add_argument("--input",nargs=2,action="append",required=True,metavar=("PATH","SHA256"))
    session.add_argument("--metrics",action="store_true")
    matrix_demo=sub.add_parser("matrix-demo-plan",help="emit a deterministic five-scope synthetic plan")
    matrix_select=sub.add_parser("matrix-plan",help="declare exact source scopes and selected observations")
    matrix_select.add_argument("--scope",nargs=4,action="append",required=True,metavar=("REPO","KIND","NUMBER","COLLECTION"))
    matrix_select.add_argument("--observation",nargs=4,action="append",default=[],metavar=("SLOT","KIND","SCENARIO_OR_FILE","SHA_OR_DASH"))
    matrix_select.add_argument("--evaluation-ms",type=int,required=True)
    matrix_run=sub.add_parser("matrix-run",help="run an exact SHA-pinned multi-source plan, redacted output")
    matrix_run.add_argument("--plan",required=True)
    matrix_run.add_argument("--expected-sha256",required=True)
    matrix_run.add_argument("--html",action="store_true")
    exported=sub.add_parser("audit-export",help="reconcile explicitly selected GitHub REST JSON pages; never live coverage")
    exported.add_argument("--repository",required=True)
    exported.add_argument("--target-kind",choices=("issue","pull"),default="issue")
    exported.add_argument("--number",required=True,type=int)
    exported.add_argument("--pages",required=True,nargs=2,metavar=("FILE","SHA256"))
    exported.add_argument("--before",nargs=2,metavar=("FILE","SHA256"))
    exported.add_argument("--after",nargs=2,metavar=("FILE","SHA256"))
    exported.add_argument("--page-size",type=int,default=100)
    exported.add_argument("--html",action="store_true")
    exported.add_argument("--require-reconciled",action="store_true",help="exit 3 if selected export does not reconcile; not a live verdict")
    public=sub.add_parser("public-check",help="one explicit official public metadata GET, never full coverage")
    public.add_argument("--repository",required=True)
    public.add_argument("--target-kind",choices=("issue","pull"),default="issue")
    public.add_argument("--number",type=int,required=True)
    public.add_argument("--confirm-public-get",action="store_true",required=True)
    args=p.parse_args(argv)
    if args.command=="audit-export":
        try:
            result=export_audit.audit(args.repository,args.target_kind,args.number,args.pages,
                                      before=args.before,after=args.after,page_size=args.page_size)
            exit_code=3 if args.require_reconciled and result["export_status"]!="RECONCILED_EXPORT" else 0
        except export_audit.ExportError as error:
            result=export_audit.error_report(error)
            exit_code=2
        print(export_audit.render(result) if args.html else json.dumps(result,sort_keys=True,indent=2))
        return exit_code
    try:
        if args.command=="matrix-demo-plan":result=matrix.demo_plan()
        elif args.command=="matrix-plan":
            try:
                selected=[{"scope":evidence.make_scope(repo,kind,int(num),coll),"observations":[]} for repo,kind,num,coll in args.scope]
                for slot,kind,value,digest in args.observation:
                    idx=int(slot)-1
                    if not 0<=idx<len(selected):raise ValueError("slot")
                    if kind=="builtin" and digest=="-":obs={"kind":"builtin","scenario":value}
                    elif kind=="manual":obs={"kind":"manual","filename":value,"sha256":digest}
                    else:raise ValueError("kind")
                    selected[idx]["observations"].append(obs)
                result=matrix.make_plan(selected,evaluation_ms=args.evaluation_ms)
            except (ValueError,TypeError):raise matrix.MatrixError("invalid_matrix_selection") from None
        elif args.command=="matrix-run":
            result=matrix.run_plan(args.plan,args.expected_sha256)
            if args.html:
                print(matrix.render_matrix(result));return 0
        elif args.command=="public-check":
            result=public_api.fetch_public_metadata(public_api.make_scope(args.repository,args.target_kind,args.number),confirm_public_get=args.confirm_public_get)
        elif args.command=="plan":result=fixture_plan(args.scenario)
        elif args.command=="sample":result=sample_manual_fixture(args.scenario)
        elif args.command=="session":result=run_fixture_session(args.input,metrics=args.metrics)
        else:
            if args.command=="manual":r,m=run_manual_fixture(args.fixture,args.expected_sha256)
            else:r,m=run_scenario(args.scenario if args.command=="demo" else read_plan(args.plan))
            result=m if args.metrics else r
    except FixtureError as e:
        print(json.dumps({"mode":"public_api_observation" if args.command=="public-check" else "offline_fixture","coverage_status":"UNKNOWN","authorized":False,"live_ready":False,"reason":str(e)},sort_keys=True))
        return 2
    print(json.dumps(result,sort_keys=True,indent=2));return 0

if __name__=="__main__":raise SystemExit(main())
