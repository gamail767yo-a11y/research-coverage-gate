"use strict";
(()=>{
 const m=JSON.parse(document.getElementById("coverage-model").textContent);
 const $=id=>document.getElementById(id);
 const el=(tag,cls,txt)=>{const n=document.createElement(tag);if(cls)n.className=cls;if(txt!==undefined)n.textContent=String(txt);return n};
 const makeButton=(txt,cls)=>{const n=el("button",cls,txt);n.type="button";return n};
 const statusClass=s=>s.toLowerCase();
 const labelCount=n=>n===null?"Unknown":String(n);
 const gaps=new Set(["PARTIAL","BLOCKED","RATE_LIMITED","STALE","UNKNOWN"]);
 const descriptions={
   COMPLETE:"The selected endpoint's enumeration is recorded as complete within the declared fixture scope. No broader conclusion is established.",
   EMPTY:"The selected, successfully enumerated fixture scope contains no recorded items. This is a scoped empty result, not evidence of no complaints.",
   PARTIAL:"Some required scope evidence is missing or incomplete. Recorded observations are not a complete enumeration.",
   BLOCKED:"The required source access or request is blocked. Absence of retrieved items is not an empty result.",
   RATE_LIMITED:"The source's rate limit prevented complete retrieval. Unfetched evidence is not a negative finding.",
   STALE:"The recorded evidence no longer meets the freshness bound. It cannot establish a current complete result.",
   UNKNOWN:"There is insufficient trusted evidence to establish scope coverage. Unknown is not empty."
 };
 const badge=s=>el("span","badge "+statusClass(s),s);
 const rows=(where,values)=>{for(const [k,v] of values){const d=el("div","data-line");d.append(el("span","",k),el("strong","",v));where.append(d)}};
 const sourceLabel=s=>s.collection==="issue-comments"?(s.target_kind==="pull"?"Pull request’s issue comments":"Issue comments"):"Pull request detail";
 const sumKnown=(k)=>m.sources.length===1?labelCount(m.sources[0][k]):"Unknown";
 const detailNotes={
  COMPLETE:"All selected-scope items are accounted for by the recorded evidence. This is not verification of their statements.",
  EMPTY:"Zero observed and expected items in the selected fixture scope. This does not imply no complaints elsewhere.",
  PARTIAL:"Missing evidence prevents a completeness claim.",
  BLOCKED:"The requested evidence is inaccessible in this record. No retry or sign-in action is available.",
  RATE_LIMITED:"The recorded source rate limit prevented full evidence retrieval. No additional fetch is connected.",
  STALE:"Evidence freshness failed the recorded bound. Counts may be historical, not current.",
  UNKNOWN:"Coverage cannot be established from the recorded evidence."
 };
 $("verdict").className="verdict "+statusClass(m.coverage_status);
 $("status").textContent=m.coverage_status;
 $("status-detail").textContent=descriptions[m.coverage_status];
 rows($("request-detail"),[
  ["Bounded question",m.sources.length===1?(m.sources[0].collection==="issue-comments"?(m.sources[0].target_kind==="pull"?"Enumerate this selected pull’s issue comments":"Enumerate this selected issue’s comments"):"Inspect this selected pull detail"):"Unknown"],
  ["Declared collection",m.sources.length===1?sourceLabel(m.sources[0]):"Unknown"],
  ["Scope alias",m.requested_scope===null?"Unknown":m.requested_scope],
  ["Expected items (if known)",sumKnown("expected_count")],
  ["Expected pages (if known)",sumKnown("expected_pages")]
 ]);
 rows($("observed-detail"),[
  ["Source records",String(m.sources.length)],
  ["Observed unique items",sumKnown("observed_count")],
  ["Known missing items",sumKnown("missing_count")],
  ["Observed pages (if known)",sumKnown("observed_pages")],
  ["Known missing pages",sumKnown("missing_pages")]
 ]);
 $("scope-note").textContent=m.requested_scope===null?
  "The requested scope is not bound to verified fixture evidence.":
  "The request is bound to an opaque selected scope. Expected counts are shown only if the recorded scope supports them.";
 $("source-total").textContent=m.sources.length+" source record"+(m.sources.length===1?"":"s");
 let selected=m.sources[0]||null,filter="all",rowMap=new Map();
 const filters=[...document.querySelectorAll("[data-filter]")];
 function matches(s){return filter==="all"||filter==="gap"&&gaps.has(s.status)||filter==="empty"&&s.status==="EMPTY"}
 function choose(s){selected=s;drawRows();drawDetail();if(window.matchMedia("(max-width:980px)").matches){$("source-detail").focus({preventScroll:true});$("source-detail").scrollIntoView({block:"start",behavior:"auto"})}else{const b=rowMap.get(s.source_alias);if(b)b.focus({preventScroll:true})}}
 function back(){const b=selected&&rowMap.get(selected.source_alias)||filters.find(x=>x.dataset.filter===filter)||filters[0];if(b){b.focus({preventScroll:true});b.scrollIntoView({block:"nearest",behavior:"auto"})}}
 function drawRows(){
  rowMap=new Map();$("source-list").replaceChildren();
  const visible=m.sources.filter(matches);
  $("filtered-count").textContent=visible.length+" / "+m.sources.length+" shown";
  $("selection-note").textContent=selected&&!matches(selected)?"Selected source is outside this filter; detail remains pinned.":"";
  for(const s of visible){
   const b=makeButton("","source-row"),copy=el("div","");
   b.setAttribute("aria-pressed",String(s===selected));b.setAttribute("aria-controls","source-detail");
   copy.append(el("strong","",sourceLabel(s)),el("small","alias",s.source_alias),
     el("small","",labelCount(s.observed_count)+" observed · "+labelCount(s.expected_count)+" expected"));
   b.append(copy,badge(s.status));b.addEventListener("click",()=>choose(s));rowMap.set(s.source_alias,b);$("source-list").append(b)
  }
  if(!visible.length)$("source-list").append(el("p","empty-note","No source records match this view."))
 }
 function cell(k,v){const d=el("div","count-cell");d.append(el("span","",k),el("strong","",labelCount(v)));return d}
 function drawDetail(){
  const d=$("source-detail");d.replaceChildren();
  if(!selected){d.append(el("p","empty-note","No source record established."));return}
  const s=selected,b=makeButton("← Back to source ledger","back");b.addEventListener("click",back);d.append(b);
  const title=el("div","detail-title"),heading=el("div","");
  heading.append(el("p","small alias",s.source_alias),el("h3","",sourceLabel(s)));title.append(heading,badge(s.status));d.append(title);
  d.append(el("p","detail-callout "+statusClass(s.status),detailNotes[s.status]));
  const numbers=el("div","count-grid");numbers.append(cell("Expected items",s.expected_count),cell("Observed unique items",s.observed_count),cell("Known missing items",s.missing_count));d.append(numbers);
  const pageNumbers=el("div","count-grid");pageNumbers.append(cell("Expected pages",s.expected_pages),cell("Observed pages",s.observed_pages),cell("Known missing pages",s.missing_pages));d.append(pageNumbers);
  const list=el("div","detail-list");
  rows(list,[["Scope alias",s.scope_alias===null?"Unknown":s.scope_alias],["Target kind",s.target_kind]]);
  if(s.receipt_alias!==null)rows(list,[["Evidence receipt alias",s.receipt_alias]]);
  list.append(el("h4","","Recorded reason"),el("p","reason-row",s.reason_label));
  if(s.reason_detail_label!==null)list.append(el("p","reason-row",s.reason_detail_label));
  if(s.expected_pages===null||s.missing_pages===null)list.append(el("p","reason-row","Page coverage is not established independently; item counts are not a page estimate."));
  d.append(list,el("p","small","Coverage refers only to selected fixture records. Source text, global conclusions and live authority are absent."));
 }
 for(const f of filters)f.addEventListener("click",()=>{filter=f.dataset.filter;for(const other of filters)other.setAttribute("aria-pressed",String(other===f));drawRows()});
 for(const c of m.claims){
  const target=$(c.status==="allowed"?"allowed-claims":"withheld-claims"),row=el("div","claim-row");
  row.append(el("strong","",c.kind_label),el("p","",c.reason_label));target.append(row)
 }
 if(!m.claims.some(c=>c.status==="allowed"))$("allowed-claims").append(el("p","empty-note","No scope claim is established by this record."));
 if(!m.claims.some(c=>c.status==="withheld"))$("withheld-claims").append(el("p","empty-note","No additional claim was supplied. Coverage does not establish truth."));
 drawRows();drawDetail();
})();
