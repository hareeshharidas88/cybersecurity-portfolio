/* SigmaForge v0.1 — dependency-free, restricted Sigma rule interpreter. */
(() => {
  "use strict";
  const fail = m => { throw new Error(m); };
  const own = (o,k) => Object.prototype.hasOwnProperty.call(o,k);
  const object = x => x !== null && typeof x === "object" && !Array.isArray(x);
  const scalar = v => {
    v = v.trim();
    if (v.startsWith('"')) { try { return JSON.parse(v); } catch { fail("Invalid double-quoted value"); } }
    if (v.startsWith("'")) { if (!v.endsWith("'")) fail("Unclosed single quote"); return v.slice(1,-1).replace(/''/g,"'"); }
    if (/^[\[\{&*!>|%]/.test(v) || v.includes(" #")) fail("Unsupported YAML syntax: "+v);
    if (/^-?\d+$/.test(v)) return Number(v);
    if (v === "true" || v === "false") return v === "true";
    if (v === "null" || v === "~") return null;
    return v;
  };
  function parse(text) {
    if (typeof text !== "string" || text.length > 100000) fail("Rule must be text, at most 100 KB");
    if (text.trimStart().startsWith("{")) { const r=JSON.parse(text); validate(r); return r; }
    const lines = text.replace(/^\uFEFF/,"").split(/\r?\n/).map((raw,i)=>({raw:raw.trimEnd(),n:i+1})).filter(x=>x.raw.trim() && !x.raw.trimStart().startsWith("#"));
    if (!lines.length) fail("Empty rule");
    for(const l of lines){ if (/^ *\t/.test(l.raw)) fail("Tabs not supported on line "+l.n); l.indent=l.raw.match(/^ */)[0].length; l.body=l.raw.trimStart(); }
    let pos=0;
    function block(indent) {
      const arr=lines[pos]?.body.startsWith("- "), out=arr?[]:Object.create(null);
      while(pos<lines.length && lines[pos].indent===indent) {
        const l=lines[pos++], body=l.body;
        if(arr){
          if(!body.startsWith("- ")) fail("Mixed sequence and map on line "+l.n);
          out.push(scalar(body.slice(2)));
        } else {
          const m=body.match(/^([A-Za-z0-9_.| -]+):(?:\s+(.*)|$)/);
          if(!m) fail("Unsupported YAML at line "+l.n);
          const key=m[1].trim();
          if(own(out,key) || ["__proto__","constructor","prototype"].includes(key)) fail("Duplicate or invalid key: "+key);
          if(m[2]!==undefined && m[2]!=="") out[key]=scalar(m[2]);
          else if(lines[pos] && lines[pos].indent>indent) out[key]=block(lines[pos].indent);
          else fail("Empty value for "+key);
        }
      }
      return out;
    }
    if(lines[0].indent!==0) fail("Expected top-level mapping");
    const rule=block(0);
    if(pos!==lines.length) fail("Inconsistent indentation near line "+lines[pos].n);
    validate(rule);
    return rule;
  }
  function dump(o, indent=0) {
    let pad=" ".repeat(indent), lines=[];
    for(const [k,v] of Object.entries(o)){
      if(Array.isArray(v)){lines.push(pad+k+":",...v.map(x=>pad+"  - "+JSON.stringify(x)));}
      else if(object(v)){lines.push(pad+k+":",dump(v,indent+2));}
      else lines.push(pad+k+": "+JSON.stringify(v));
    }
    return lines.join("\n");
  }
  const allowedLevels=["informational","low","medium","high","critical"];
  function condition(s, names) {
    if(typeof s!=="string") fail("Condition must be text");
    const tokens=s.match(/[A-Za-z_][A-Za-z0-9_]*|[()]|\S/g)||[];
    let p=0;
    const take=()=>tokens[p++], look=()=>tokens[p];
    function atom(){const t=take(); if(!t)fail("Missing condition operand");if(t==="("){const x=or(); if(take()!==")")fail("Missing closing parenthesis");return x;}if(t==="not")return {op:"not",x:atom()};if(!names.includes(t))fail("Unknown or unsupported condition token: "+t);return {op:"selection",name:t};}
    function and(){let x=atom();while(look()==="and"){take();x={op:"and",a:x,b:atom()};}return x;}
    function or(){let x=and();while(look()==="or"){take();x={op:"or",a:x,b:and()};}return x;}
    const ast=or();if(p!==tokens.length) fail("Unsupported condition expression near "+look());return ast;
  }
  function validate(r){
    if(!object(r))fail("Expected rule mapping");
    for(const k of ["title","id","description","status","level"])if(typeof r[k]!=="string"||!r[k].trim())fail("Missing "+k);
    if(!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(r.id))fail("Invalid UUID");
    if(!allowedLevels.includes(r.level))fail("Unknown severity");
    if(!["experimental","test","stable","deprecated","unsupported"].includes(r.status))fail("Invalid Sigma status");
    if(!object(r.logsource)|| !Object.keys(r.logsource).length || !Object.entries(r.logsource).every(([k,v])=>["category","product","service"].includes(k)&&typeof v==="string"&&v.trim()))fail("Invalid logsource");
    if(!object(r.detection))fail("Missing detection mapping");
    const names=Object.keys(r.detection).filter(k=>k!=="condition");
    if(!names.length)fail("At least one selection required");
    for(const name of names){
      if(!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)||["and","or","not"].includes(name))fail("Invalid selection name: "+name);
      const sel=r.detection[name];if(!object(sel)||!Object.keys(sel).length)fail("Only nonempty field maps supported: "+name);
      for(const [key,value] of Object.entries(sel)){
        let [field,mod,...rest]=key.split("|"); if(!/^[A-Za-z_][A-Za-z0-9_.]*$/.test(field)||rest.length|| (mod&&!["contains","startswith","endswith"].includes(mod)))fail("Unsupported field/modifier: "+key);
        let vals=Array.isArray(value)?value:[value]; if(!vals.length)fail("Empty list: "+key);
        for(const v of vals)if(!["string","number"].includes(typeof v)|| (typeof v==="string" && (!v.length || /[*?\r\n]/.test(v))))fail("Only nonempty literal string/number values supported; wildcard syntax is not supported: "+key);
      }
    }
    if(r.tags!==undefined&&(!Array.isArray(r.tags)||!r.tags.every(x=>typeof x==="string")))fail("Tags must be a string list");
    if(r.falsepositives!==undefined&&(!Array.isArray(r.falsepositives)||!r.falsepositives.every(x=>typeof x==="string")))fail("False positives must be a string list");
    return condition(r.detection.condition,names);
  }
  function selection(sel,event){
    return Object.entries(sel).every(([key,val])=>{
      const [field,mod]=key.split("|"), value=event[field];
      if(value==null)return false;
      const input=String(value).toLowerCase();
      return (Array.isArray(val)?val:[val]).some(v=>{let t=String(v).toLowerCase();return mod==="contains"?input.includes(t):mod==="startswith"?input.startsWith(t):mod==="endswith"?input.endsWith(t):input===t;});
    });
  }
  function evaluate(rule,event){
    const ast=validate(rule);
    if(!object(event))fail("Event must be a JSON object");
    function visit(n){return n.op==="selection"?selection(rule.detection[n.name],event):n.op==="not"?!visit(n.x):n.op==="and"?visit(n.a)&&visit(n.b):visit(n.a)||visit(n.b);}
    return visit(ast);
  }
  const platforms=["Splunk","Microsoft Sentinel","Microsoft Defender","SentinelOne","CrowdStrike"];
  const processFields={
    "Microsoft Sentinel":{Image:"NewProcessName",CommandLine:"CommandLine",ParentImage:"ParentProcessName"},
    "Microsoft Defender":{Image:"ProcessImage",CommandLine:"ProcessCommandLine",ParentImage:"ParentImage"},
    SentinelOne:{Image:"tgt.process.image.path",CommandLine:"tgt.process.cmdline",ParentImage:"src.process.image.path"},
    CrowdStrike:{Image:"ImageFileName",CommandLine:"CommandLine",ParentImage:"ParentBaseFileName"}
  };
  const rx=s=>String(s).replace(/[.*+?^${}()|[\]\\]/g,"\\$&");
  const q=s=>JSON.stringify(String(s));
  const patt=(v,mod)=> (mod==="contains"||mod==="endswith"?"":"^")+rx(v)+(mod==="contains"||mod==="startswith"?"":"$");
  function convert(rule,platform){
    const ast=validate(rule);
    if(!platforms.includes(platform))fail("Unknown platform");
    const ls=rule.logsource;
    const win=ls.category==="process_creation"&&ls.product==="windows";
    if(platform!=="Splunk"&&!win)fail("This release only maps Windows process creation for "+platform+". Use Splunk with normalized field names, or add a verified mapping.");
    if(platform==="CrowdStrike" && Object.values(rule.detection).some(x=>object(x)&&Object.keys(x).some(k=>k.split("|")[0]==="ParentImage")))fail("CrowdStrike ParentImage full-path mapping is not implemented; ParentBaseFileName is not equivalent.");
    function term(key,v){
      const [field,mod]=key.split("|"), mapped=platform==="Splunk"?field:processFields[platform][field];
      if(!mapped)fail("Unmapped field "+field+" for "+platform);
      if(platform==="Splunk")return "match(coalesce(tostring('"+mapped+"'), "+q("")+"), "+q("(?i)"+patt(v,mod))+")";
      if(platform==="Microsoft Sentinel"||platform==="Microsoft Defender"){
        const op=mod==="contains"?"contains":mod==="startswith"?"startswith":mod==="endswith"?"endswith":"=~";
        return "coalesce(tostring("+mapped+"), "+q("")+") "+op+" "+q(v);
      }
      if(platform==="CrowdStrike")return mapped+"=/"+patt(v,mod).replace(/\//g,"\\/")+"/i";
      // Legacy Deep Visibility-style candidate; verify field names/operators in tenant.
      return mapped+" "+(mod==="contains"?"contains":mod==="startswith"?"startsWith":mod==="endswith"?"endsWith":"=")+" "+q(v);
    }
    const join=(arr,op)=>arr.length===1?arr[0]:"("+arr.join(" "+op+" ")+")";
    const AND=platform.startsWith("Microsoft")?"and":"AND", OR=platform.startsWith("Microsoft")?"or":"OR", NOT=platform.startsWith("Microsoft")?"not":"NOT";
    const walk=n=>{
      if(n.op==="selection")return join(Object.entries(rule.detection[n.name]).map(([k,v])=>join((Array.isArray(v)?v:[v]).map(x=>term(k,x)),OR)),AND);
      if(n.op==="not")return platform.startsWith("Microsoft")?"not("+walk(n.x)+")":NOT+" ("+walk(n.x)+")";
      return "("+walk(n.a)+" "+(n.op==="and"?AND:OR)+" "+walk(n.b)+")";
    };
    const e=walk(ast);
    if(platform==="Splunk")return {query:"index=YOUR_INDEX\n| where "+e,notes:"Replace YOUR_INDEX and map normalized fields to your source. Case-insensitive literal regex matching; run against validated field extractions."};
    if(platform==="Microsoft Sentinel")return {query:"SecurityEvent\n| where EventID == 4688\n| where "+e,notes:"Requires Windows Security 4688 process auditing with command-line collection. Confirm field mappings and parent path availability."};
    if(platform==="Microsoft Defender")return {query:"DeviceProcessEvents\n| extend ProcessImage = iff(FolderPath endswith FileName, FolderPath, strcat(FolderPath, '\\\\', FileName)), ParentImage = iff(InitiatingProcessFolderPath endswith InitiatingProcessFileName, InitiatingProcessFolderPath, strcat(InitiatingProcessFolderPath, '\\\\', InitiatingProcessFileName))\n| where "+e,notes:"Check full-path field normalization in Defender XDR before deploying."};
    if(platform==="CrowdStrike")return {query:"#event_simpleName=ProcessRollup2 event_platform=Win\n| "+e,notes:"Draft LogScale/CQL expression. Verify field names, syntax, case behavior and null handling in your Falcon tenant."};
    return {query:"event.type = "+q("Process Creation")+" AND ("+e+")",notes:"Draft Deep Visibility-style filter, not STAR or PowerQuery deployment syntax. Verify supported operators, field names, case and null behavior."};
  }
  function runCases(rule,cases){return cases.map(c=>{const actual=evaluate(rule,c.event);return {...c,actual,pass:typeof c.expected==="boolean"&&actual===c.expected};});}
  globalThis.SigmaForge={parse,dump,validate,evaluate,convert,runCases,platforms};
})();
