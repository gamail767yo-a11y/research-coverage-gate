/* Offline deterministic DOM contract harness; not a browser rendering claim. */
"use strict";
const fs=require("node:fs"),vm=require("node:vm"),assert=require("node:assert/strict");
const model=JSON.parse(fs.readFileSync(process.argv[2],"utf8")),js=fs.readFileSync(process.argv[3],"utf8");
class Node {
 constructor(tag){this.tag=tag;this.children=[];this._text="";this.attrs={};this.callbacks={};this.className="";this.dataset={};}
 set textContent(v){this._text=String(v);this.children=[];}
 get textContent(){return this._text+this.children.map(n=>n.textContent).join(" ");}
 append(...n){this.children.push(...n);}
 replaceChildren(...n){this._text="";this.children=n;}
 setAttribute(k,v){this.attrs[k]=String(v);}
 addEventListener(k,fn){this.callbacks[k]=fn;}
 click(){if(this.callbacks.click)this.callbacks.click();}
 focus(){active=this;}
 scrollIntoView(){}
}
let active=null;
const ids={};for(const id of ["coverage-model","verdict","status","status-detail","request-detail","observed-detail","scope-note","source-total","source-list","filtered-count","selection-note","source-detail","allowed-claims","withheld-claims"])ids[id]=new Node("div");
ids["coverage-model"].textContent=JSON.stringify(model);
const filters=["all","gap","empty"].map(f=>{const n=new Node("button");n.dataset.filter=f;return n});
const document={getElementById:id=>ids[id],createElement:tag=>new Node(tag),querySelectorAll:s=>{assert.equal(s,"[data-filter]");return filters}};
vm.runInNewContext(js,{document,window:{matchMedia:()=>({matches:true})}});
assert.equal(ids.status.textContent,model.coverage_status);
assert.match(ids["status-detail"].textContent,/selected|scope|evidence|source/i);
assert.equal(ids["source-total"].textContent,model.sources.length+" source record"+(model.sources.length===1?"":"s"));
assert.equal(ids["filtered-count"].textContent,model.sources.length+" / "+model.sources.length+" shown");
if(model.sources.length){
 const source=model.sources[0];
 assert(ids["source-list"].textContent.includes(source.source_alias));
 if(source.collection==="issue-comments"&&source.target_kind==="pull"){assert.match(ids["source-list"].textContent,/Pull request’s issue comments/);assert.match(ids["request-detail"].textContent,/selected pull’s issue comments/);}
 if(source.collection==="pull-detail")assert.match(ids["source-list"].textContent,/Pull request detail/);
 assert(ids["source-detail"].textContent.includes(source.status));
 assert.match(ids["source-detail"].textContent,/Expected pages Unknown/);
 assert.match(ids["source-detail"].textContent,/Known missing pages Unknown/);
 assert.match(ids["source-detail"].textContent,/item counts are not a page estimate/);
 if(source.observed_count===null)assert.match(ids["source-detail"].textContent,/Observed unique items Unknown/);
 if(source.status==="EMPTY")assert.match(ids["source-detail"].textContent,/Zero observed and expected items/);
 if(source.status==="UNKNOWN")assert.match(ids["source-detail"].textContent,/cannot be established/);
 filters[1].click();const gap=!["COMPLETE","EMPTY"].includes(source.status);
 assert.equal(ids["filtered-count"].textContent,(gap?1:0)+" / 1 shown");
 filters[2].click();assert.equal(ids["filtered-count"].textContent,(source.status==="EMPTY"?1:0)+" / 1 shown");
 filters[0].click();ids["source-list"].children[0].click();assert.equal(active,ids["source-detail"]);
 ids["source-detail"].children[0].click();assert.equal(active,ids["source-list"].children[0]);
}
else assert.match(ids["source-detail"].textContent,/No source record established/);
for(const c of model.claims){
 const box=ids[c.status==="allowed"?"allowed-claims":"withheld-claims"];assert(box.textContent.includes(c.kind_label));
}
assert.equal(ids["coverage-model"].textContent,JSON.stringify(model));
console.log("DOM_FIXTURE_OK",model.coverage_status);
