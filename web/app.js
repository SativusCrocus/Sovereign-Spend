"use strict";
const $ = id => document.getElementById(id);
const all = selector => [...document.querySelectorAll(selector)];
const icons = {
  grid:"M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
  sliders:"M3 7h3m5 0h10M3 17h10m5 0h3M6 7a2.5 2.5 0 1 0 5 0 2.5 2.5 0 1 0-5 0M13 17a2.5 2.5 0 1 0 5 0 2.5 2.5 0 1 0-5 0",
  flask:"M9 3h6m-5 0v7L4 19q-1 2 2 2h12q3 0 2-2l-6-9V3M8 14h8",
  network:"M9 2h6v6H9zM2 16h6v6H2zM16 16h6v6h-6zM12 8v4M5 16v-4h14v4",
  github:"M9 22v-4c-4 1-4-2-6-3m12 7v-4q0-1-1-2c5-.7 7-3 7-7q0-2-2-4l-.1-3-4 2q-3-1-6 0L5 2v3Q3 7 3 9c0 4 2 6.3 7 7q-1 1-1 2",
  play:"M6 4q0-1 1-.5L20 12 7 20.5Q6 21 6 20Z",
  wallet:"M20 8H5a2 2 0 0 1 0-4h13v4M3 6v13q0 1 2 1h15V8M21 12h-5a2 2 0 0 0 0 4h5z",
  check:"M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M8 12l3 3 5-6",
  block:"M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M5 5l14 14",
  shield:"M12 2 3 6v5q0 7 9 11 9-4 9-11V6zM8 12l3 3 5-6",
  reset:"M3 4v6h6M4 9a9 9 0 1 1 1 9",
  list:"M8 5h13M8 12h13M8 19h13M3 5h.5M3 12h.5M3 19h.5",
  download:"M12 3v12m-5-5 5 5 5-5M3 15v5h18v-5",
  arrow:"M3 12h18m-7-7 7 7-7 7", right:"M9 5l7 7-7 7",
  copy:"M9 9h12v12H9zM15 6V3H3v12h3",file:"M5 2h9l5 5v15H5zM14 2v6h5M9 12h6M9 16h6",
  lock:"M4 10h16v11H4zM7 10V7a5 5 0 1 1 10 0v3M12 14v3",x:"M5 5l14 14M5 19 19 5",
  layers:"M2 7l10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5",
  bot:"M4 9q0-2 2-2h12q2 0 2 2v9q0 2-2 2H6q-2 0-2-2zM9 12v2M15 12v2M12 7V3H9M2 12v3m20-3v3"
};
function icon(name) {
  return '<svg aria-hidden="true" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.8" fill="'+(name==="play"?"currentColor":"none")+'" stroke-linecap="round" stroke-linejoin="round"><path d="'+icons[name]+'"/></svg>';
}
all("[data-i]").forEach(el=>el.innerHTML=icon(el.dataset.i));
const ico = name=>'<i>'+icon(name)+'</i>';
const usd = cents=>"$"+(cents/100).toFixed(2);
const pad = n=>String(n).padStart(2,"0");
const reduced=matchMedia("(prefers-reduced-motion: reduce)");
function download(name,type,data){
  const link=document.createElement("a");
  link.href=URL.createObjectURL(new Blob([data],{type}));
  link.download=name;
  link.click();
  setTimeout(()=>URL.revokeObjectURL(link.href),1000);
}
function modal(title,film=false){
  $("modal").classList.toggle("film",film);
  $("modal-title").textContent=title;
  $("body").replaceChildren();
  $("modal").showModal();
}
$("close").onclick=()=>$("modal").close();
$("modal").onclose=()=>$("body").replaceChildren();
all("[data-video]").forEach(button=>button.onclick=()=>{
  const film=button.dataset.video;
  modal(film==="launch"?"Sovereign Spend · Launch film":"Simulator walkthrough",true);
  const video=document.createElement("video");
  video.src="media/"+film+".mp4";
  video.controls=true;
  video.playsInline=true;
  $("body").append(video);
  video.play().catch(()=>{});
});

// The browser model uses integer cents. No runtime telemetry is read.
const inputs=[
  ["agents","Number of agents",1,25,1,10],
  ["price","Cost per request",25,500,25,200],
  ["cap","Daily budget",100,2500,50,1000]
];
for(const [id,label,min,max,step,value] of inputs){
  $("sliders").insertAdjacentHTML("beforeend",'<div><div class="line"><label for="'+id+'">'+label+'</label><output id="'+id+'Value" for="'+id+'"></output></div><input type="range" id="'+id+'" min="'+min+'" max="'+max+'" step="'+step+'" value="'+value+'"></div>');
  $(id).oninput=()=>simulate(false);
}
let rows=[],filter="All",timer;
const visible=()=>rows.filter(row=>filter==="All"||row.decision===filter);
const pill=d=>'<span class="pill '+(d==="Blocked"?"denied":"")+'">'+ico(d==="Reserved"?"check":"block")+d+'</span>';
function renderLog(){
  const list=visible();
  $("rowcount").textContent=rows.length;
  $("empty").hidden=!!list.length;
  $("csv").disabled=!list.length;
  $("rows").innerHTML=list.map(({id,agent,cost,used,decision,n})=>
    '<tr class="tint'+((n-1)%5)+'" data-row="'+n+'"><td>'+id+'</td><td><button class="who" aria-label="Inspect '+agent+'">'+ico("bot")+agent+'</button></td><td>'+usd(cost)+'</td><td>'+usd(used)+'</td><td>'+pill(decision)+'</td><td>'+ico("right")+'</td></tr>').join("");
  $("info").textContent=list.length+" of "+rows.length+" requests shown";
  all("[data-filter]").forEach(b=>b.setAttribute("aria-pressed",b.dataset.filter===filter));
}
function simulate(animate){
  clearInterval(timer);
  filter="All";
  for(const [id,,min,max] of inputs){
    const el=$(id),v=+el.value,display=id==="agents"?v:usd(v);
    el.style.setProperty("--pct",100*(v-min)/(max-min)+"%");
    el.setAttribute("aria-valuetext",display);
    $(id+"Value").textContent=display;
  }
  const [count,cost,cap]=inputs.map(([id])=>+$(id).value);
  rows=[];
  let used=0,yes=0;
  function next(){
    const n=rows.length+1,before=used,ok=used+cost<=cap;
    if(ok){yes++;used+=cost;}
    rows.push({id:"REQ-"+String(n).padStart(3,"0"),agent:"Agent "+pad(n),cost,used,decision:ok?"Reserved":"Blocked",n,before,cap});
  }
  function draw(){
    $("yes").textContent=yes;
    $("no").textContent=rows.length-yes;
    $("over").textContent=usd(Math.max(0,used-cap));
    $("used").textContent=usd(used);
    $("limit").textContent="/ "+usd(cap);
    const pct=Math.floor(used*1000/cap)/10;
    $("percent").textContent=pct+"% of daily budget reserved";
    $("fill").style.width=pct+"%";
    $("fill").parentElement.setAttribute("aria-valuenow",pct);
    renderLog();
    const done=rows.length===count;
    $("run").disabled=!done;
    $("run").innerHTML=ico("play")+(done?"Run simulation":"Running…");
    if(done)clearInterval(timer);
  }
  if(!animate||reduced.matches){while(rows.length<count)next();draw();}
  else{timer=setInterval(()=>{next();draw();},Math.min(300,3900/count));next();draw();}
}
$("reset").onclick=()=>{inputs.forEach(([id,,,,,value])=>$(id).value=value);simulate(false);};
$("run").onclick=()=>simulate(true);
all("[data-filter]").forEach(btn=>btn.onclick=()=>{filter=btn.dataset.filter;renderLog();});
$("rows").onclick=e=>{
  const tr=e.target.closest("tr");
  if(!tr)return;
  const row=rows[+tr.dataset.row-1];
  modal(row.id+" · "+row.agent);
  const left=row.cap-row.before;
  $("body").innerHTML=pill(row.decision)+"<p>"+usd(left)+" remained before this "+usd(row.cost)+" request. "+(left<row.cost?"It exceeded the available budget by "+usd(row.cost-left)+". No funds were reserved.":"The full amount fit within the daily limit.")+"</p><pre>Daily cap       "+usd(row.cap)+"\nReserved total  "+usd(row.used)+"\nRemaining       "+usd(row.cap-row.used)+"</pre><p>Simulated decision · USD</p>";
};
$("csv").onclick=()=>download("simulation.csv","text/csv",["Request,Agent,Cost USD,Reserved total USD,Decision,Daily cap USD",...visible().map(r=>[r.id,r.agent,(r.cost/100).toFixed(2),(r.used/100).toFixed(2),r.decision,(r.cap/100).toFixed(2)].join(","))].join("\r\n"));
simulate(false);

// Only validated, explicitly encoded values enter TOML.
const val=id=>$(id).value.trim();
const amount=id=>(+val(id)).toFixed(2);
function url(text,webhook=false){
  let u;
  try {u=new URL(text);} catch {throw Error("Enter a complete URL.");}
  if(u.username||u.password||u.search||u.hash||(!webhook&&u.pathname!=="/")||
    !(u.protocol==="https:"||(!webhook&&u.origin==="http://127.0.0.1:9337")))
    throw Error("Use HTTPS origins without paths or credentials. Only the local mesh can use HTTP. Webhook paths are permitted.");
  return webhook?u.href:u.origin;
}
function build(){
  try{
    if(!$("builder").checkValidity())throw Error("Check numeric ranges, decimal places and required fields.");
    if(+val("call")>+val("day")||+val("day")>+val("month"))throw Error("Per-call limit must fit the daily cap and daily cap must fit the monthly cap.");
    const agent=val("agent");
    if(agent&&!/^[a-zA-Z0-9_.:-]{1,64}$/.test(agent))throw Error("Use letters, numbers, dots, colons, underscores or hyphens for the agent ID.");
    if(agent&&(!+val("quota")||+val("quota")>+val("day")))throw Error("Set an agent quota within the daily cap.");
    const origins=[...new Set(val("origins").split(/\s+/).map(v=>url(v)))];
    if(val("action")==="fallback_local_mesh"&&!origins.includes("http://127.0.0.1:9337"))throw Error("Allow the local mesh origin or choose Block.");
    const lines=['version = "1.0"',"max_call_usd = "+amount("call"),"daily_cap_usd = "+amount("day"),"monthly_cap_usd = "+amount("month"),"human_approval_threshold_usd = "+amount("approval"),"max_requests_per_min = "+Number(val("rpm")),"reservation_ttl_secs = "+Number(val("ttl")),"egress_dlp_mode = "+JSON.stringify(val("dlp")),"allowed_upstreams = "+JSON.stringify(origins)];
    if(val("hook"))lines.push("alert_webhook_url = "+JSON.stringify(url(val("hook"),true)));
    lines.push("","[loop_breaker]","max_identical_calls_per_min = "+Number(val("repeat")),"max_tokens_per_task = "+Number(val("tokens")),"action_on_trip = "+JSON.stringify(val("action")),"","[mcp_pinning]","enforce_manifest_hash = "+$("pin").checked,"strip_untrusted_memos = "+$("strip").checked,"","[mcp_pinning.pinned_tools]","# Add verified tool hashes before use");
    if(agent)lines.push("","[agents."+JSON.stringify(agent)+"]","daily_cap_usd = "+amount("quota"),"max_call_usd = "+Math.min(+val("call"),+val("quota")).toFixed(2));
    $("toml").textContent=lines.join("\n")+"\n";
    $("save").disabled=$("copy").disabled=false;
    $("valid").className="";
    $("valid").textContent="Inputs checked · Unsigned draft";
    return $("toml").textContent;
  }catch(error){
    $("toml").textContent="";
    $("save").disabled=$("copy").disabled=true;
    $("valid").className="bad";
    $("valid").textContent=error.message;
  }
}
$("apply").onclick=()=>{
  $("day").value=+val("cap")/100;
  $("call").value=Math.min(+val("price"),+val("cap"))/100;
  $("month").value=Math.max(+val("month"),+val("day"));
  build();
  location.hash="policy";
};
$("builder").oninput=build;
$("builder").onsubmit=e=>e.preventDefault();
$("save").onclick=()=>{const data=build();if(data)download("policy.toml","application/toml",data);};
$("copy").onclick=async()=>{
  const data=build();if(!data)return;
  try{await navigator.clipboard.writeText(data);$("valid").textContent="Copied to clipboard";}
  catch{$("valid").textContent="Select and copy the preview manually.";}
};
build();
$("compare").onclick=async()=>{
  const digest=async value=>{
    const bytes=new TextEncoder().encode('usage-mcpget_usage{"properties":{},"type":"object"}'+value);
    return [...new Uint8Array(await crypto.subtle.digest("SHA-256",bytes))].map(x=>x.toString(16).padStart(2,"0")).join("");
  };
  try{
    const [a,b]=await Promise.all(["original","candidate"].map(id=>digest($(id).value)));
    $("hash").textContent=(a===b?"Match · Same manifest":"Blocked · Description changed")+"\n\nPinned SHA-256\n"+a+"\n\nIncoming SHA-256\n"+b;
  }catch{$("hash").textContent="Hash comparison needs a secure browser context.";}
};
$("scan").onclick=()=>{
  const {sanitized,findings}=runMultiPassSanitizer(val("memo"));
  $("result").textContent=!val("memo")?"Enter a memo first.":(findings.join("\n")||"No sample signatures matched.")+"\n\nPreview\n"+sanitized;
};
$("candidate").oninput=()=>$("hash").textContent="";
$("memo").oninput=()=>$("result").textContent="";

const routes={
  http:[
    ["bot","Agent","The agent sends a chat or messages request to port 8787. A trusted gateway must supply agent identity."],
    ["shield","Policy","The proxy checks freeze state, request rate, outbound content, model rules and repetition. Denied requests stop here."],
    ["wallet","Reserve","SQLite serialises budget reservations. A request over a per-call, agent, daily or monthly limit stops before forwarding."],
    ["network","Provider","The proxy forwards an admitted request to an allowed provider and reads usage from JSON or streaming responses."],
    ["layers","Settle","The ledger records reported usage or falls back to the reservation. Actual cost can exceed the estimate. Above-threshold settlements await review."]
  ],
  mcp:[
    ["bot","Client","A local JSON-RPC client communicates with the wrapper over standard input and output."],
    ["lock","Tool pins","The wrapper compares the tool list with reviewed SHA-256 pins. A mismatch stops the list from being accepted."],
    ["wallet","Reserve","A tool call reserves its estimated cost. The wrapper queues calls above the approval threshold before execution."],
    ["network","Child tool","Eligible calls pass to the child process. A tool error releases the reservation."],
    ["layers","Ledger","A successful response settles the estimated amount. The private admin API can inspect the shared ledger."]
  ]
};
let route="http",stage=0,playing=!reduced.matches;
function flow(){
  const steps=routes[route];
  $("architecture").classList.toggle("paused",!playing);
  $("pause").textContent=playing?"Pause":"Play";
  all("[data-route]").forEach(b=>b.setAttribute("aria-pressed",b.dataset.route===route));
  all("#steps button").forEach((b,n)=>{
    b.innerHTML=ico(steps[n][0])+steps[n][1];
    b.setAttribute("aria-pressed",stage===n);
  });
  $("story").innerHTML="<h2>"+pad(stage+1)+" / 05 · "+steps[stage][1]+"</h2><p>"+steps[stage][2]+"</p>";
}
routes.http.forEach((_,index)=>{
  const button=document.createElement("button");
  button.onclick=()=>{stage=index;playing=false;flow();};
  $("steps").append(button);
});
all("[data-route]").forEach(b=>b.onclick=()=>{stage=0;route=b.dataset.route;flow();});
$("pause").onclick=()=>{playing=!playing;flow();};
setInterval(()=>{if(playing&&!$("architecture").hidden&&!document.hidden&&!$("modal").open){stage=(stage+1)%5;flow();}},4200);
$("copy-review").onclick=async()=>{
  const links=all(".review-links a").map(a=>a.textContent.replace(" ↗","")+" — "+a.href);
  const summary=["Sovereign Spend · Grant and security audit summary",
    ...all("#review-text p").map(p=>p.textContent),links.join("\n")].join("\n\n");
  const fallback=$("review-fallback");
  try{
    await navigator.clipboard.writeText(summary);
    fallback.hidden=true;
    $("review-status").textContent="Summary and source links copied.";
  }catch{
    fallback.hidden=false;
    fallback.value=summary;
    fallback.focus();
    fallback.select();
    $("review-status").textContent="Clipboard access is unavailable. Copy the selected text below.";
  }
};
function navigate(){
  if(location.hash==="#review"){
    $("review").scrollIntoView({block:"start"});
    return;
  }
  const page=all("main section").find(s=>"#"+s.id===location.hash)||$("simulator");
  all("main section").forEach(s=>s.hidden=s!==page);
  all("nav a").forEach(a=>{if(a.hash==="#"+page.id)a.setAttribute("aria-current","page");else a.removeAttribute("aria-current");});
  document.title=page.querySelector("h1").textContent+" · Sovereign Spend";
  if(page.id==="architecture"){stage=0;flow();}
  window.scrollTo(0,0);
}
window.onhashchange=navigate;
navigate();
