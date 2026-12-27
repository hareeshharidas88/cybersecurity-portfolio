(() => {
"use strict";
const E=window.SigmaForge,D=window.SIGMAFORGE_DATA, items=D.rules;
const $=s=>document.querySelector(s), esc=v=>String(v??"").replace(/[&<>"']/g,x=>({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[x]));
const get=()=>items.find(x=>x.slug===state.slug);
const state={view:"overview",slug:items[0].slug,draft:E.dump(items[0].rule)+"\n",platform:"Splunk",filter:"",level:"all",product:"all",tactic:"All",method:"prompt",intel:"",caseDraft:null};
const ATTACK=["Reconnaissance","Resource Development","Initial Access","Execution","Persistence","Privilege Escalation","Defense Evasion","Credential Access","Discovery","Lateral Movement","Collection","Command & Control","Exfiltration","Impact"];
const slugTitle=x=>x.rule.logsource.product+" · "+(x.rule.logsource.category||x.rule.logsource.service);
const severity=r=>'<span class="tag sev-'+esc(r.level)+'">'+esc(r.level.toUpperCase())+'</span>';
const tag=(v,c="")=>'<span class="tag '+c+'">'+esc(v)+'</span>';
const button=(label,action,cls="")=>'<button class="btn '+cls+'" '+action+'>'+esc(label)+'</button>';
const dropdown=(id,options,val)=>'<select id="'+id+'" aria-label="'+esc(id)+'">'+options.map(([v,n])=>'<option value="'+esc(v)+'"'+(v===val?' selected':'')+'>'+esc(n)+'</option>').join("")+'</select>';
const ruleOptions=()=>items.map(x=>[x.slug,x.rule.title]);
const heading=(name,desc,action="")=>'<header class="heading"><div><span class="kicker">SIGMAFORGE / '+esc(state.view.toUpperCase())+'</span><h1>'+esc(name)+'<span class="green">.</span></h1><p>'+esc(desc)+'</p></div>'+action+'</header>';
const panel=(title,body,action="")=>'<section class="panel"><div class="panel-head"><h2>'+esc(title)+'</h2>'+action+'</div><div class="panel-body">'+body+'</div></section>';
const toast=msg=>{const el=$("#toast");el.textContent=msg;el.classList.add("show");clearTimeout(toast.timer);toast.timer=setTimeout(()=>el.classList.remove("show"),2800);};
const go=(view)=>{if(!views[view])view="overview";state.view=view;history.replaceState(null,"","#"+view);render();window.scrollTo({top:0,behavior:"instant"});$("#view").focus({preventScroll:true});};
function selectRule(slug,view="studio"){const item=items.find(x=>x.slug===slug);if(!item)return;state.slug=slug;state.draft=E.dump(item.rule)+"\n";state.caseDraft=null;go(view);}
function tableRows(list){return list.map(x=>'<tr><td><button class="rule-name" data-rule="'+esc(x.slug)+'">'+esc(x.rule.title)+'</button><span class="rule-meta">'+esc(slugTitle(x))+'</span></td><td>'+severity(x.rule)+'</td><td><span class="mono green">'+esc(x.technique)+'</span><span class="rule-meta">'+esc(x.tactic)+'</span></td><td><span class="status-text">✓ '+x.cases.length+'/'+x.cases.length+'</span><span class="rule-meta">synthetic</span></td><td>'+button("Open →",'data-rule="'+esc(x.slug)+'"',"sm")+'</td></tr>').join("");}
function table(list,id=""){return '<div class="table-wrap"><table><thead><tr><th>Detection rule</th><th>Severity</th><th>MITRE ATT&amp;CK</th><th>Fixtures</th><th>Action</th></tr></thead><tbody '+(id?'id="'+id+'"':'')+'>'+tableRows(list)+'</tbody></table></div>';}
const metric=(label,num,caption)=>'<div class="metric"><span>'+esc(label)+'</span><b>'+esc(num)+'</b><small>'+esc(caption)+'</small></div>';
const byProduct=()=>Object.entries(items.reduce((a,x)=>(a[x.rule.logsource.product]=(a[x.rule.logsource.product]||0)+1,a),{})).sort((a,b)=>b[1]-a[1]);
function overview(){
 const unique=new Set(items.map(x=>x.technique)).size;
 return '<section class="hero"><div><span class="kicker">HAREESH HARIDAS / DETECTION ENGINEERING</span><h1>Build. Validate.<br><span class="green">Detect as Code.</span></h1><p>Explore a version-controlled Sigma rule corpus, generate platform-specific query candidates and validate detection logic against synthetic telemetry.</p><div class="action-row">'+button("Explore detections →",'data-view="library"',"primary")+button("Open rule studio",'data-view="studio"')+'</div></div><div class="flow" aria-label="Engineering workflow">'+[["01 / Author","Sigma YAML"],["02 / Validate","Restricted schema"],["03 / Test","Positive & negative"],["04 / Convert","Mapped query drafts"],["05 / Release","Git review"]].map(([a,b])=>'<div class="flow-item"><b>'+esc(a)+'</b><small>'+esc(b)+'</small></div>').join("")+'</div></section><div class="metrics">'+metric("Detection rules",items.length,"Versioned YAML")+metric("Synthetic tests",D.tests+"/"+D.tests,"Local assertions passed")+metric("MITRE techniques",unique,"Curated mappings")+metric("Target platforms",E.platforms.length,"Draft query backends")+'</div><div class="two"><section class="panel"><div class="panel-head"><h2>Featured detections</h2>'+button("All rules →",'data-view="library"',"sm ghost")+'</div>'+table(items.slice(0,5))+'</section><div class="stack">'+panel("Telemetry coverage",byProduct().map(([p,n])=>'<div class="mini-row"><div style="flex:1"><strong>'+esc(p)+'</strong><div class="bar"><i style="width:'+Math.round(n/items.length*100)+'%"></i></div></div><b class="mono">'+n+'</b></div>').join(""))+panel("Validation summary",'<div class="mini-row"><div><strong>YAML schema & logic</strong><small>Supported subset; local build</small></div>'+tag("PASS","green")+'</div><div class="mini-row"><div><strong>Candidate conversions</strong><small>Not SIEM/EDR execution-verified</small></div><b class="mono green">'+D.conversions+'</b></div><div class="mini-row"><div><strong>Production maturity</strong><small>All rules experimental</small></div>'+tag("LAB")+'</div>'+button("View pipeline",'data-view="pipeline"',"sm") )+'</div></div><div class="callout section-space">All detections and fixtures are personal-lab examples. Rule matches are investigation signals, not confirmed incidents. No company logs or proprietary rules are included.</div>';
}
function library(){
 const products=[["all","All sources"],...byProduct().map(([p])=>[p,p])], levels=[["all","All severities"],...["low","medium","high","critical","informational"].map(x=>[x,x.toUpperCase()])];
 return heading("Detection library","Search the authored rule corpus by detection, telemetry source, MITRE technique or severity.")+'<section class="panel"><div class="toolbar"><input id="search" type="search" placeholder="Search detection, technique, source..." value="'+esc(state.filter)+'" aria-label="Search detections">'+dropdown("Severity",levels,state.level)+dropdown("Source",products,state.product)+button("Reset",'data-action="reset"',"ghost sm")+'</div>'+table([],"ruleRows")+'<div class="table-caption" id="tableCount"></div></section><div class="callout section-space">All rules are experimental. Tests verify only the supplied synthetic events. Open a rule to review false positives, scope, description and conversion caveats.</div>';
}
function filterLibrary(){
 const q=state.filter.toLowerCase().trim();
 const list=items.filter(x=>(state.level==="all"||x.rule.level===state.level)&&(state.product==="all"||x.rule.logsource.product===state.product)&&(!q||[x.rule.title,x.rule.description,x.technique,x.tactic,x.rule.logsource.product,...x.keywords].join(" ").toLowerCase().includes(q)));
 $("#ruleRows").innerHTML=list.length?tableRows(list):'<tr><td colspan="5" class="empty">No matching detections. Try a different search or reset filters.</td></tr>';
 $("#tableCount").textContent=list.length+" of "+items.length+" authored rules";
}
function studio(){
 const item=get();return heading("Rule studio","Edit a Sigma rule, validate its supported syntax, then generate a query candidate.",button("Test current rule →",'data-view="testing"',"primary"))+'<div class="two"><section class="panel"><div class="panel-head"><h2>Sigma YAML</h2>'+button("Download YAML",'data-action="download"',"sm ghost")+'</div><div class="panel-body"><label class="label" for="ruleSelect">Starter detection</label>'+dropdown("ruleSelect",ruleOptions(),state.slug)+'<div class="section-space"><label class="label" for="yaml">Editable rule</label><textarea id="yaml" spellcheck="false" class="editor">'+esc(state.draft)+'</textarea></div><div class="editor-foot"><div class="action-row">'+button("Validate",'data-action="validate"',"primary")+button("Reset to starter",'data-action="restore"',"ghost")+'</div><span id="validation" class="status-text"></span></div></div></section><div class="stack"><section class="panel"><div class="panel-head"><h2>Platform conversion</h2>'+button("Copy query",'data-action="copy-query"',"sm ghost")+'</div><div class="panel-body"><div class="field"><label class="label" for="targetPlatform">Output backend</label>'+dropdown("targetPlatform",E.platforms.map(x=>[x,x]),state.platform)+'</div><div class="action-row" style="margin-bottom:13px">'+button("Generate query",'data-action="convert"',"primary")+'</div><div id="queryOut"></div><div class="callout warn section-space">Query candidates are not executed against vendor tenants. Check field mappings, null handling, indexes, product syntax and case sensitivity before deployment.</div></div></section>'+panel("Starter rule context",'<div class="tags">'+severity(item.rule)+tag(item.technique,"green")+tag("Experimental")+'</div><h3 class="section-space">'+esc(item.rule.title)+'</h3><p class="muted" style="margin:6px 0 16px">'+esc(item.rule.description)+'</p><span class="label">False-positive considerations</span><p>'+esc(item.rule.falsepositives.join(" · "))+'</p><span class="label section-space">Analyst validation</span><p>'+esc(item.triage)+'</p>')+'</div></div>';
}
function renderQuery(){
 const el=$("#queryOut");if(!el)return;
 try{const r=E.parse(state.draft), x=E.convert(r,state.platform);el.innerHTML='<pre class="code" id="queryText">'+esc(x.query)+'</pre><p class="muted" style="margin-top:10px;font-size:12px">'+esc(x.notes)+'</p>';$("#validation").textContent="✓ Supported rule syntax";$("#validation").classList.remove("failure");}
 catch(e){el.innerHTML='<div class="callout error">'+esc(e.message)+'</div>';try{E.parse(state.draft);$("#validation").textContent="✓ Supported rule syntax";$("#validation").classList.remove("failure");}catch(err){$("#validation").textContent=err.message;$("#validation").classList.add("failure");}}
}
function validateDraft(){try{E.parse(state.draft);$("#validation").textContent="✓ Supported rule syntax";$("#validation").classList.remove("failure");toast("Rule passes supported syntax checks");}catch(e){$("#validation").textContent=e.message;$("#validation").classList.add("failure");toast("Rule validation failed");}}
function testing(){
 const item=get();if(state.caseDraft===null)state.caseDraft=JSON.stringify(item.cases,null,2);
 return heading("Testing lab","Evaluate the current rule against JSON fixtures in a local, deterministic interpreter.",button("← Edit rule",'data-view="studio"',"ghost"))+'<div class="two"><section class="panel"><div class="panel-head"><h2>Synthetic telemetry</h2>'+button("Restore fixtures",'data-action="restore-cases"',"sm ghost")+'</div><div class="panel-body"><div class="field"><label class="label" for="testRule">Starter detection</label>'+dropdown("testRule",ruleOptions(),state.slug)+'</div><p class="muted" style="margin-bottom:10px">Each item contains a label, boolean expected value, and normalized event object. Edit or paste your own fixtures.</p><textarea id="caseText" class="editor" spellcheck="false" aria-label="JSON test cases">'+esc(state.caseDraft)+'</textarea><div class="editor-foot">'+button("Run assertions",'data-action="run-tests"',"primary")+'<span class="muted">Uses current editor draft</span></div></div></section><section class="panel"><div class="panel-head"><h2>Test results</h2><span class="status-text" id="testSummary">Ready</span></div><div class="panel-body" id="testOut"><p class="muted">Run assertions to compare expected and observed matching behavior.</p></div></section></div><div class="callout section-space">This is a normalized single-event evaluator, not an actual SIEM or EDR runtime. Correlation, thresholds, event sequences and wildcard rules are outside v0.1.</div>';
}
function runTests(){
 const el=$("#testOut"),summary=$("#testSummary");
 try{
 const r=E.parse(state.draft), raw=JSON.parse(state.caseDraft);
 if(!Array.isArray(raw)||!raw.length||raw.length>500)throw Error("Provide 1–500 JSON fixture objects.");
 if(raw.some(c=>!c||typeof c.label!=="string"||typeof c.expected!=="boolean"||!c.event||Array.isArray(c.event)||typeof c.event!=="object"))throw Error("Every fixture requires label, expected (boolean), and event object.");
 const results=E.runCases(r,raw), passed=results.filter(x=>x.pass).length;
 summary.textContent=passed+"/"+results.length+" passed";summary.classList.toggle("failure",passed!==results.length);
 el.innerHTML='<div class="results">'+results.map(x=>'<div class="test-result"><div class="info-line"><h3>'+esc(x.label)+'</h3>'+tag(x.pass?"PASS":"FAIL",x.pass?"green":"sev-high")+'</div><p class="muted">Expected: '+(x.expected?"match":"no match")+' · Observed: '+(x.actual?"match":"no match")+'</p><details><summary>Event evidence</summary><pre class="code">'+esc(JSON.stringify(x.event,null,2))+'</pre></details></div>').join("")+'</div>';
 }catch(e){summary.textContent="Invalid input";summary.classList.add("failure");el.innerHTML='<div class="callout error">'+esc(e.message)+'</div>';}
}
function coverage(){
 const unique=new Set(items.map(x=>x.technique)).size;
 return heading("ATT&CK coverage","Browse the curated Enterprise ATT&CK tactics and technique IDs represented by this lab. This is not a complete framework coverage assessment.")+'<div class="metrics">'+metric("Mapped techniques",unique,"Distinct technique IDs")+metric("Mapped tactics",new Set(items.map(x=>x.tactic)).size,"Curated tactic categories")+metric("Authored rules",items.length,"Experimental")+metric("Data products",byProduct().length,"Lab telemetry schemas")+'</div><div class="two"><section class="panel"><div class="panel-head"><h2>Tactic matrix</h2>'+button("Show all",'data-action="coverage-all"',"sm ghost")+'</div><div class="panel-body"><div class="matrix">'+ATTACK.map(t=>{const list=items.filter(x=>x.tactic===t),tech=[...new Set(list.map(x=>x.technique))];return '<div class="tactic '+(state.tactic===t?"selected":"")+'"><button data-tactic="'+esc(t)+'">'+esc(t)+'</button><div>'+ (list.length?tech.map(id=>'<button class="tech-button" data-tech="'+esc(id)+'">'+esc(id)+' · '+list.filter(x=>x.technique===id).length+' rule(s)</button>').join(""):'<span class="none">No authored rules</span>')+'</div></div>';}).join("")+'</div></div></section><section class="panel"><div class="panel-head"><h2 id="coverageTitle">'+esc(state.tactic==="All"?"Covered techniques":state.tactic)+'</h2></div><div class="panel-body" id="coverageList"></div></section></div><div class="callout section-space">Technique tags are curated hypotheses; a technique may require several detection strategies and telemetry sources. No percentages imply comprehensive ATT&amp;CK coverage.</div>';
}
function renderCoverage(tech=null){
 const list=tech?items.filter(x=>x.technique===tech):state.tactic==="All"?items:items.filter(x=>x.tactic===state.tactic);
 $("#coverageTitle").textContent=tech|| (state.tactic==="All"?"Covered techniques":state.tactic);
 $("#coverageList").innerHTML=list.length?list.map(x=>'<div class="mini-row"><div><button class="rule-name" data-rule="'+esc(x.slug)+'">'+esc(x.rule.title)+'</button><small><a href="https://attack.mitre.org/techniques/'+esc(x.technique.replace(".","/"))+'/" target="_blank" rel="noopener noreferrer">'+esc(x.technique)+' ↗</a> · '+esc(x.tactic)+'</small></div>'+severity(x.rule)+'</div>').join(""):'<div class="empty">No authored detections for this tactic yet.</div>';
}
function intelligence(){
 const methods=[["prompt","Describe behavior"],["report","Paste intelligence"],["mitre","MITRE technique ID"]];
 return heading("Intelligence to rule","Find a suitable rule template from a behavior description, sanitized threat report, or technique ID.")+'<div class="two"><section class="panel"><div class="panel-head"><h2>Detection hypothesis</h2></div><div class="panel-body"><div class="tabs">'+methods.map(([k,v])=>'<button class="'+(state.method===k?"active":"")+'" data-method="'+k+'">'+esc(v)+'</button>').join("")+'</div><label class="label" for="intel">Input</label><textarea id="intel" class="editor short" placeholder="'+esc(state.method==="mitre"?"T1059.001":state.method==="report"?"Paste a sanitized technical report…":"Example: PowerShell with an encoded command")+'">'+esc(state.intel)+'</textarea><div class="editor-foot">'+button("Find rule templates",'data-action="match-intel"',"primary")+button("Load example",'data-action="example"',"ghost")+'</div><div class="callout section-space">Local deterministic template matching, not an AI model. A new or unsupported behavior requires manual rule development in the studio.</div></div></section><section class="panel"><div class="panel-head"><h2>Recommended detection templates</h2></div><div class="panel-body" id="intelOut"><p class="muted">Enter a hypothesis to find related rule templates.</p></div></section></div><section class="panel section-space"><div class="panel-head"><h2>Predefined intelligence examples</h2></div><div class="panel-body">'+items.filter(x=>["encoded-powershell","web-request-uri","aws-secret-read","remote-tunnel"].includes(x.slug)).map(x=>'<div class="mini-row"><div><strong>'+esc(x.rule.title)+'</strong><small>'+esc(x.intel)+'</small></div>'+button("Use example",'data-example="'+esc(x.slug)+'"',"sm")+'</div>').join("")+'</div></section>';
}
function matchIntel(){
 const q=state.intel.toLowerCase().trim(),el=$("#intelOut");
 if(!q){el.innerHTML='<div class="empty">Enter a behavior or technique ID first.</div>';return;}
 const matches=items.map(x=>({x,score:state.method==="mitre"?(q===x.technique.toLowerCase()?20:0):(x.keywords.reduce((n,k)=>n+(q.includes(k.toLowerCase())?k.length:0),0)+(q.includes(x.technique.toLowerCase())?20:0)+(q.includes(x.rule.title.toLowerCase())?30:0))})).filter(a=>a.score>0).sort((a,b)=>b.score-a.score);
 el.innerHTML=matches.length?matches.slice(0,6).map(({x})=>'<div class="test-result" style="margin-bottom:10px"><div class="info-line"><h3>'+esc(x.rule.title)+'</h3>'+tag(x.technique,"green")+'</div><p class="muted" style="margin:8px 0">'+esc(x.rule.description)+'</p><p style="margin-bottom:10px">'+esc(x.triage)+'</p>'+button("Edit this template",'data-rule="'+esc(x.slug)+'"',"sm primary")+'</div>').join(""):'<div class="callout warn">No exact template match. Open the studio and adapt a rule manually; do not invent a detection without telemetry context.</div>'+button("Open studio",'data-view="studio"',"sm");
}
function pipeline(){
 return heading("CI/CD pipeline","Trace the checked-in rules through deterministic validation and static portfolio publishing.")+'<div class="two"><div class="pipeline">'+[["Author","Sigma YAML source and synthetic fixture metadata are stored in Git.","SOURCE"],["Validate","Required fields, UUID uniqueness, selected MITRE tags, supported conditions and YAML round-trip checks.","PASS"],["Regression test",D.tests+" synthetic assertions passed during the local build.","PASS"],["Convert",D.conversions+" draft query candidates generated; unsupported mappings rejected.","PASS"],["Build","Generated browser data checked against source rules. No third-party network calls.","PASS"],["Review & publish","GitHub Actions validates the corpus. Portfolio deployment follows the existing Pages workflow on main.","PENDING REVIEW"]].map(([t,d,s],i)=>'<div class="stage"><span class="stage-dot">'+(i+1)+'</span><div><h3>'+esc(t)+'</h3><p>'+esc(d)+'</p></div>'+tag(s,s==="PASS"?"green":"")+'</div>').join("")+'</div><div class="stack">'+panel("Repository structure",'<pre class="code">sigmaforge/\n  rules/*.yml\n  tests/fixtures.json\ndist/sigmaforge/\n  index.html\n  engine.js\n  data.js\n  app.js\n  style.css\nscripts/\n  build-sigmaforge.mjs\n  test-sigmaforge.mjs\n.github/workflows/\n  sigmaforge.yml</pre>')+panel("Run the validation locally",'<pre class="code">node scripts/build-sigmaforge.mjs\nnode scripts/test-sigmaforge.mjs\nnode scripts/build-sigmaforge.mjs --check</pre><p class="muted section-space">GitHub Actions is configured in source, but this page displays local build results, not live workflow status.</p>')+'</div></div>';
}
const views={overview,library,studio,testing,coverage,intelligence,pipeline};
function render(){
 $("#view").innerHTML=views[state.view]();
 document.querySelectorAll(".nav").forEach(el=>{const active=el.dataset.view===state.view;el.classList.toggle("active",active);if(active)el.setAttribute("aria-current","page");else el.removeAttribute("aria-current");});
 if(state.view==="library")filterLibrary();if(state.view==="studio")renderQuery();if(state.view==="coverage")renderCoverage();if(state.view==="testing")runTests();
}
async function copyText(t){try{await navigator.clipboard.writeText(t);toast("Copied to clipboard");}catch{const a=document.createElement("textarea");a.value=t;a.style.position="fixed";a.style.opacity="0";document.body.append(a);a.select();let ok=false;try{ok=document.execCommand("copy");}catch{}a.remove();toast(ok?"Copied to clipboard":"Clipboard unavailable. Select text and copy manually.");}}
document.addEventListener("click",e=>{
 const b=e.target.closest("[data-view],[data-action],[data-rule],[data-tactic],[data-tech],[data-method],[data-example]");
 if(!b)return;
 const d=b.dataset;
 if(d.view){e.preventDefault();go(d.view);return;}
 if(d.rule){selectRule(d.rule);return;}
 if(d.tactic){state.tactic=d.tactic;render();return;}
 if(d.tech){renderCoverage(d.tech);return;}
 if(d.method){state.method=d.method;render();return;}
 if(d.example){state.method="report";state.intel=items.find(x=>x.slug===d.example).intel;render();matchIntel();return;}
 switch(d.action){
 case "reset":state.filter="";state.level="all";state.product="all";render();break;
 case "validate":validateDraft();break;
 case "restore":selectRule(state.slug);break;
 case "convert":renderQuery();break;
 case "copy-query":try{copyText(E.convert(E.parse(state.draft),state.platform).query);}catch(e){toast(e.message);}break;
 case "download":try{const r=E.parse(state.draft);const a=document.createElement("a");a.href=URL.createObjectURL(new Blob([E.dump(r)+"\n"],{type:"text/yaml"}));a.download="sigmaforge-"+state.slug+".yml";a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);}catch(e){toast(e.message);}break;
 case "restore-cases":state.caseDraft=null;render();break;
 case "run-tests":runTests();break;
 case "coverage-all":state.tactic="All";render();break;
 case "match-intel":matchIntel();break;
 case "example":state.intel=state.method==="mitre"?"T1059.001":state.method==="report"?items[0].intel:"Detect PowerShell execution with an encoded command";render();matchIntel();break;
 }
});
document.addEventListener("input",e=>{
 const {id,value}=e.target;
 if(id==="search"){state.filter=value;filterLibrary();}
 if(id==="yaml"){state.draft=value;$("#validation").textContent="Edited · validate or generate";$("#validation").classList.remove("failure");$("#queryOut").innerHTML='<div class="callout">Rule changed. Generate a fresh query.</div>';}
 if(id==="caseText"){state.caseDraft=value;$("#testSummary").textContent="Edited · rerun";$("#testOut").innerHTML='<p class="muted">Run assertions to refresh results.</p>';}
 if(id==="intel")state.intel=value;
});
document.addEventListener("change",e=>{
 const {id,value}=e.target;
 if(id==="Severity"){state.level=value;filterLibrary();}
 if(id==="Source"){state.product=value;filterLibrary();}
 if(id==="ruleSelect"||id==="testRule")selectRule(value,id==="testRule"?"testing":"studio");
 if(id==="targetPlatform"){state.platform=value;renderQuery();}
});
$("#navCount").textContent=items.length;
state.view=views[location.hash.slice(1)]?location.hash.slice(1):"overview";render();
})();
