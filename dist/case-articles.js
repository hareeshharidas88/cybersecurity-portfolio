"use strict";
const toast=document.getElementById("case-toast");
let timer;
function say(message){toast.textContent=message;clearTimeout(timer);timer=setTimeout(()=>{toast.textContent=""},2500);}
async function copyQuery(text){
 try {await navigator.clipboard.writeText(text);return true;}
 catch{const t=document.createElement("textarea");t.value=text;t.setAttribute("readonly","");t.style.position="fixed";t.style.left="-9999px";document.body.append(t);t.select();try{return document.execCommand("copy");}catch{return false;}finally{t.remove();}}
}
document.addEventListener("click",async e=>{
 const b=e.target.closest("button[data-copy]");if(!b)return;const code=document.getElementById(b.dataset.copy);if(!code)return;
 const ok=await copyQuery(code.textContent);say(ok?"Query copied to clipboard.":"Copy unavailable. Select the query text manually.");
});
function openHash(){const id=location.hash.slice(1);if(!id)return;const target=document.getElementById(id);if(target?.tagName==="DETAILS")target.open=true;}
window.addEventListener("hashchange",openHash);
openHash();
