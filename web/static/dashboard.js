/* Dashboard: services table, hosts drill-down, findings PoC, cross-linked filters. */
const WS = new URLSearchParams(location.search).get("ws") || "";
let DATA = null;
let sortKey = "severity", sortDir = -1;

function findingById(id){ return DATA.findings.find(f=>f.id===id); }
function svcFindingSeverity(s){
  let best="Info", bi=99;
  for(const id of s.finding_ids){const f=findingById(id);const i=SEV_ORDER.indexOf(f.severity);if(i<bi){bi=i;best=f.severity;}}
  return s.finding_ids.length?best:null;
}

/* ---------- load ---------- */
async function load(){
  q("#wsTitle").textContent = WS;
  q("#reportLink").href = "/report?ws="+encodeURIComponent(WS);
  q("#dlMd").href = `/api/workspaces/${encodeURIComponent(WS)}/report.md`;
  q("#dlJson").href = `/api/workspaces/${encodeURIComponent(WS)}/findings.json`;
  try{ DATA = await jget(`/api/workspaces/${encodeURIComponent(WS)}/data`); }
  catch(e){ q("#tiles").innerHTML="<div class='empty'>Workspace not found.</div>"; return; }
  renderOverview(); populateFilters(); renderAll();
  pollStatus();
}

function renderOverview(){
  const s=DATA.summary, sev=s.severity, p=posture(sev);
  const legend=SEV_ORDER.map(k=>
    `<div class="row" data-sev="${k}"><span class="sw" style="background:var(${SEV_VAR[k]})"></span>`+
    `${k}<b>${sev[k]||0}</b></div>`).join("");
  q("#overview").innerHTML=`
    <div class="donut-card">
      <div class="donut">${donutSVG(sev,s.findings_total)}
        <div class="center"><span class="big">${s.findings_total}</span><span class="lbl">findings</span></div>
      </div>
      <div class="legend">${legend}</div>
      <div class="posture"><span class="p-label">Risk posture</span>
        <span class="p-val" style="color:var(${p.v})">${esc(p.word)}</span></div>
    </div>
    <div class="tiles-col">
      <div class="tile accent"><div class="n">${s.hosts}</div><div class="l">hosts</div></div>
      <div class="tile accent"><div class="n">${s.services}</div><div class="l">services open</div></div>
      <div class="tile accent"><div class="n">${s.findings_total}</div><div class="l">findings</div></div>
    </div>`;
  q("#fCount").textContent=s.findings_total;
  // click a donut segment or legend row -> toggle that severity filter
  qa("#overview .seg, #overview .legend .row").forEach(elm=>elm.addEventListener("click",()=>{
    const sv=elm.getAttribute("data-sev");
    q("#fSeverity").value = (q("#fSeverity").value===sv ? "" : sv);
    renderAll(); switchTab("findings");
  }));
  syncOverview();
}

// dim donut/legend to reflect the active severity filter
function syncOverview(){
  const sv=q("#fSeverity").value;
  qa("#overview .legend .row").forEach(r=>r.classList.toggle("off", !!sv && r.dataset.sev!==sv));
  qa("#overview .seg").forEach(seg=>seg.style.opacity=(sv && seg.dataset.sev!==sv)?".2":"");
}

function populateFilters(){
  const ips=[...new Set(DATA.services.map(s=>s.ip))].sort();
  const svcs=[...new Set(DATA.services.map(s=>s.name).filter(Boolean))].sort();
  const ports=[...new Set(DATA.services.map(s=>s.port))].sort((a,b)=>a-b);
  fill("#fIp",ips); fill("#fService",svcs); fill("#fPort",ports.map(String));
}
function fill(sel,vals){
  const s=q(sel), keep=s.value;
  s.innerHTML = s.options[0].outerHTML + vals.map(v=>`<option>${esc(v)}</option>`).join("");
  s.value=keep;
}

/* ---------- filters ---------- */
function filters(){
  return {search:q("#fSearch").value.trim().toLowerCase(), ip:q("#fIp").value,
          service:q("#fService").value, port:q("#fPort").value, sev:q("#fSeverity").value};
}
["#fSearch","#fIp","#fService","#fPort","#fSeverity"].forEach(id=>{
  q(id).addEventListener("input",renderAll);
});
q("#clearFilters").onclick=(e)=>{e.preventDefault();
  ["#fSearch","#fIp","#fService","#fPort","#fSeverity"].forEach(id=>q(id).value="");renderAll();};

function svcMatches(s,f){
  if(f.ip && s.ip!==f.ip) return false;
  if(f.service && s.name!==f.service) return false;
  if(f.port && String(s.port)!==f.port) return false;
  if(f.sev){ const sv=svcFindingSeverity(s); if(sv!==f.sev) return false; }
  if(f.search){
    const hay=`${s.name} ${s.ip} ${s.hostname} ${s.banner} ${s.port}`.toLowerCase();
    if(!hay.includes(f.search)) return false;
  }
  return true;
}
function findingMatches(fd,f){
  if(f.ip && !fd.affected_ips.includes(f.ip)) return false;
  if(f.sev && fd.severity!==f.sev) return false;
  if(f.service && fd.module!==f.service){
    // also allow match if the finding hits a service of that name
    const svcIps=DATA.services.filter(s=>s.name===f.service).map(s=>s.ip+":"+s.port);
    if(!fd.affected.some(a=>svcIps.includes(a))) return false;
  }
  if(f.port && !fd.affected.some(a=>a.endsWith(":"+f.port))) return false;
  if(f.search){
    const hay=`${fd.title} ${fd.module} ${fd.cwe} ${fd.affected.join(" ")} ${fd.description}`.toLowerCase();
    if(!hay.includes(f.search)) return false;
  }
  return true;
}

/* ---------- render ---------- */
function renderAll(){ renderServices(); renderHosts(); renderFindings(); renderCoverage();
  if(q("#overview .legend")) syncOverview(); }

function renderServices(){
  const f=filters();
  let rows=DATA.services.filter(s=>svcMatches(s,f));
  rows.sort(cmpSvc);
  const tb=q("#svcTable tbody"); tb.innerHTML="";
  for(const s of rows){
    const sv=svcFindingSeverity(s);
    const tr=el("tr",{class:"click"});
    tr.innerHTML=`
      <td><b>${esc(s.name||"?")}</b></td>
      <td class="mono">${esc(s.ip)}${s.hostname?` <span class="muted">(${esc(s.hostname)})</span>`:""}</td>
      <td class="mono">${s.port}</td><td>${esc(s.proto)}</td>
      <td class="muted">${esc(s.banner||"")}</td>
      <td class="num">${s.finding_ids.length?`${sevChip(sv)} <span class="pill">${s.finding_ids.length}</span>`:'<span class="muted">0</span>'}</td>`;
    tr.onclick=()=>{ q("#fIp").value=s.ip; renderAll(); switchTab("findings"); };
    tb.appendChild(tr);
  }
  q("#svcCount").textContent=`${rows.length} of ${DATA.services.length} services`;
  updateSortIndicators();
}
function updateSortIndicators(){
  qa("#svcTable th").forEach(th=>{
    const active=th.dataset.sort===sortKey;
    th.classList.toggle("sorted",active);
    let a=th.querySelector(".arrow");
    if(!a){a=el("span",{class:"arrow"});th.appendChild(a);}
    a.textContent=active?(sortDir>0?" ▲":" ▼"):" ▲";
  });
}
function cmpSvc(a,b){
  let av,bv;
  if(sortKey==="findings"){av=a.finding_ids.length;bv=b.finding_ids.length;}
  else if(sortKey==="port"){av=a.port;bv=b.port;}
  else{av=(a[sortKey]||"").toString().toLowerCase();bv=(b[sortKey]||"").toString().toLowerCase();}
  return (av<bv?-1:av>bv?1:0)*sortDir;
}
qa("#svcTable th").forEach(th=>th.onclick=()=>{
  const k=th.dataset.sort; sortDir=(sortKey===k?-sortDir:1); sortKey=k; renderServices();
});

function renderHosts(){
  const f=filters();
  const wrap=q("#hostMap"); wrap.innerHTML="";
  let hosts=DATA.hosts;
  if(f.ip) hosts=hosts.filter(h=>h.ip===f.ip);
  hosts=hosts.filter(h=>{
    if(f.sev && !h.counts[f.sev]) return false;
    if(f.service && !h.services.some(s=>s.name===f.service)) return false;
    if(f.port && !h.services.some(s=>String(s.port)===f.port)) return false;
    if(f.search){const hay=(h.ip+" "+h.hostname+" "+h.services.map(s=>s.name+s.banner).join(" ")).toLowerCase();
      if(!hay.includes(f.search))return false;}
    return true;
  });
  if(!hosts.length){wrap.innerHTML="<div class='empty'>No hosts match.</div>";return;}
  for(const h of hosts){
    const total=h.finding_ids.length;
    const bar=SEV_ORDER.map(s=>{const c=h.counts[s]||0;
      return c?`<span style="flex:${c};background:var(${SEV_VAR[s]})"></span>`:"";}).join("")
      || '<span style="flex:1;background:var(--panel2)"></span>';
    const node=el("div",{class:"hnode b-"+h.severity_max});
    node.innerHTML=`
      <div class="ip">${esc(h.ip)}</div>
      <div class="hn">${esc(h.hostname||"—")}</div>
      <div class="meta"><span>${h.services.length} svc</span>
        <span>${total} finding${total!==1?"s":""}</span></div>
      <div class="minibar">${bar}</div>`;
    node.onclick=()=>{q("#fIp").value=h.ip;renderAll();switchTab("findings");};
    wrap.appendChild(node);
  }
}

function renderFindings(){
  const f=filters();
  const fs=DATA.findings.filter(fd=>findingMatches(fd,f));
  q("#fToolbar").innerHTML=
    `<button class="btn btn-sm" id="expandAll">⊕ Expand all</button>`+
    `<button class="btn btn-sm" id="collapseAll">⊖ Collapse all</button>`+
    `<span class="count">${fs.length} of ${DATA.findings.length} findings</span>`;
  const list=q("#findingList"); list.innerHTML="";
  if(!fs.length){list.innerHTML="<div class='empty'>No findings match the current filters.</div>";}
  else for(const fd of fs) list.appendChild(findingCard(fd));
  q("#expandAll").onclick=()=>qa("#findingList .finding").forEach(c=>c.classList.add("open"));
  q("#collapseAll").onclick=()=>qa("#findingList .finding").forEach(c=>c.classList.remove("open"));
}

function findingCard(fd){
  const c=el("div",{class:"finding s-"+fd.severity});
  const head=el("div",{class:"finding-head"});
  head.innerHTML=`
    <span class="chev">▶</span>
    ${sevChip(fd.severity)}
    <span class="title">${esc(fd.title)}</span>
    <span class="cvss">CVSS ${(+fd.cvss_score).toFixed(1)}</span>
    <span class="pill">${fd.affected.length} asset${fd.affected.length!==1?"s":""}</span>`;
  const body=el("div",{class:"finding-body"});
  body.innerHTML=findingBodyHtml(fd);
  head.onclick=()=>c.classList.toggle("open");
  c.appendChild(head); c.appendChild(body);
  wireCopy(body);
  return c;
}

function findingBodyHtml(fd){
  const steps=(fd.steps_to_reproduce||[]).map(s=>`<li>${fmt(s)}</li>`).join("");
  const refs=(fd.references||[]).map(r=>`<li><a href="${esc(safeUrl(r))}" target="_blank" rel="noopener">${esc(r)}</a></li>`).join("");
  const assets=fd.affected.map(a=>`<code class="inline">${esc(a)}</code>`).join(" ");
  return `
    <table class="kv">
      <tr><td class="k">Severity</td><td>${sevChip(fd.severity)} &nbsp; <b>${(+fd.cvss_score).toFixed(1)}</b></td></tr>
      <tr><td class="k">CVSS 3.1</td><td class="mono">${esc(fd.cvss_vector)}</td></tr>
      <tr><td class="k">Status</td><td>${esc(fd.status||"Confirmed")}</td></tr>
      <tr><td class="k">CWE</td><td>${esc(fd.cwe)}</td></tr>
      <tr><td class="k">Module</td><td>${esc(fd.module)}</td></tr>
      <tr><td class="k">Affected assets</td><td>${assets}</td></tr>
    </table>
    <div class="sec-h">Description</div><div>${fmt(fd.description)}</div>
    <div class="sec-h">Steps to Reproduce</div><ol class="steps">${steps}</ol>
    <div class="sec-h">Impact</div><div>${fmt(fd.impact)}</div>
    ${fd.evidence?`<div class="sec-h">Evidence</div>${codeBlock(fd.evidence)}`:""}
    <div class="sec-h">Remediation</div><div>${fmt(fd.remediation)}</div>
    ${refs?`<div class="sec-h">References</div><ul class="refs">${refs}</ul>`:""}`;
}
function codeBlock(text){
  return `<div class="code" data-copy="${esc(text)}"><button class="btn btn-sm copy-btn">copy</button>${esc(text)}</div>`;
}
function wireCopy(root){
  qa(".copy-btn",root).forEach(b=>b.onclick=(e)=>{e.stopPropagation();copyText(b,b.parentElement.dataset.copy||"");});
}

function renderCoverage(){
  const tb=q("#covTable tbody"); tb.innerHTML="";
  const notes=DATA.notes||[];
  if(!notes.length){tb.innerHTML="<tr><td colspan=2 class='muted'>No coverage gaps recorded.</td></tr>";return;}
  for(const n of notes)
    tb.appendChild(el("tr",null,`<td class="mono">${esc(n.target)}</td><td>${esc(n.reason)}</td>`));
}

/* ---------- tabs ---------- */
function switchTab(name){
  qa(".tab").forEach(t=>t.classList.toggle("active",t.dataset.tab===name));
  qa(".panel").forEach(p=>p.classList.toggle("active",p.id==="panel-"+name));
  // filters are irrelevant on the AI tab
  const flt=q("#filters"); if(flt) flt.style.display = (name==="ai") ? "none" : "";
}
qa(".tab").forEach(t=>t.onclick=()=>switchTab(t.dataset.tab));

/* ---------- AI advisor ---------- */
const AI_DEFMODEL={ "claude":"claude-opus-4-8", "openai":"gpt-4o", "openai-compatible":"model name (e.g. llama3.1:8b)" };
function aiSyncProvider(){
  const p=q("#aiProvider").value;
  q("#aiModel").placeholder="default: "+AI_DEFMODEL[p];
  q("#aiBaseWrap").classList.toggle("hidden", p!=="openai-compatible");
  // key is optional for a local endpoint
  q("#aiKey").placeholder = p==="openai-compatible"
    ? "optional for local models" : "ANTHROPIC_API_KEY / OPENAI_API_KEY — not stored";
  // remember non-secret prefs (never the key)
  localStorage.setItem("np-ai-prov",p);
}
function aiOpts(dry){
  return { provider:q("#aiProvider").value, model:q("#aiModel").value.trim(),
           key:q("#aiKey").value, base_url:q("#aiBase").value.trim(), dry_run:!!dry };
}
async function aiPost(dry){
  const btn = dry ? q("#aiPreview") : q("#aiRun");
  const old = btn.textContent; btn.disabled=true; btn.textContent = dry?"…":"analyzing…";
  q("#aiHint").textContent = dry ? "" : "contacting provider — this can take up to a minute…";
  try{
    const r = await fetch(`/api/workspaces/${encodeURIComponent(WS)}/ai`,{
      method:"POST", headers:{"content-type":"application/json"},
      body: JSON.stringify(aiOpts(dry)) });
    const res = await r.json();
    renderAI(res);
    if(!dry && res.ok && res.data!==undefined){
      const dl=q("#aiDl"); dl.classList.remove("hidden");
      dl.href=`/api/workspaces/${encodeURIComponent(WS)}/ai.md`;
      toast("AI analysis ready","ok");
    }
  }catch(e){ renderAI({ok:false,error:String(e)}); }
  finally{ btn.disabled=false; btn.textContent=old; q("#aiHint").textContent=""; }
}
function aiKV(label,val){ return `<tr><td class="k">${esc(label)}</td><td>${esc(val)}</td></tr>`; }
function renderAI(res){
  const box=q("#aiResult");
  if(!res || res.ok===false){
    box.innerHTML=`<div class="banner warn">AI advisor: ${esc((res&&res.error)||"unknown error")}</div>`;
    return;
  }
  if(res.dry_run){
    const s=res.sent||{};
    box.innerHTML=`<div class="ai-card"><div class="sec-h">Preview — data that WOULD be sent</div>`+
      `<p class="muted">Provider ${esc(res.provider)} / ${esc(res.model)} · `+
      `${esc(s.services_sent||0)} services, ${esc(s.findings_sent||0)} findings, ${esc(s.hosts||0)} hosts. No request was made.</p>`+
      `<div class="code" data-copy="${esc(res.prompt||"")}"><button class="btn btn-sm copy-btn">copy</button>${esc(res.prompt||"")}</div></div>`;
    wireCopy(box); return;
  }
  const d=res.data;
  const s=res.sent||{};
  let h=`<div class="ai-card"><div class="ai-meta">`+
    `<span class="pill">${esc(res.provider)} / ${esc(res.model)}</span>`+
    `<span class="muted">${esc(res.generated||"")} · sent ${esc(s.services_sent||0)} services / ${esc(s.findings_sent||0)} findings</span></div>`;
  h+=`<div class="ai-note">AI-generated guidance for an authorized engagement — validate every suggestion before acting; never run intrusive checks outside scope.</div>`;
  if(!d){
    h+=`<div class="sec-h">Advisor output</div><div class="code">${esc(res.raw||"(no output)")}</div></div>`;
    box.innerHTML=h; return;
  }
  if(d.executive_summary) h+=`<div class="sec-h">Executive summary</div><div>${fmt(d.executive_summary)}</div>`;
  if(Array.isArray(d.prioritized_targets)&&d.prioritized_targets.length){
    h+=`<div class="sec-h">Prioritized targets</div><table class="kv">`;
    for(const t of d.prioritized_targets)
      h+=`<tr><td>${sevChip(({High:"High",Medium:"Medium",Low:"Low"})[t.priority]||"Info")}</td>`+
         `<td class="mono">${esc(t.host||"")}</td><td>${fmt(t.reason||"")}</td></tr>`;
    h+=`</table>`;
  }
  if(Array.isArray(d.service_test_cases)&&d.service_test_cases.length){
    h+=`<div class="sec-h">Per-service test cases</div>`;
    for(const g of d.service_test_cases){
      h+=`<div class="ai-svc"><b>${esc(g.service||"service")}</b> `+
         `<span class="mono muted">:${esc(g.port||"?")}</span> `+
         `<span class="muted">${(g.hosts||[]).map(x=>esc(x)).join(", ")}</span><ul class="ai-tests">`;
      for(const t of (g.tests||[])){
        h+=`<li><span class="ai-riskflag ${t.risk==="caution"?"caution":"safe"}">${esc(t.risk||"safe")}</span> `+
           `<b>${esc(t.title||"")}</b>`;
        if(t.why) h+=`<div class="muted">${fmt(t.why)}</div>`;
        if(t.how) h+=`<div class="code sm" data-copy="${esc(t.how)}"><button class="btn btn-sm copy-btn">copy</button>${esc(t.how)}</div>`;
        if(t.tools&&t.tools.length) h+=`<div class="muted sm">tools: ${(t.tools).map(x=>esc(x)).join(", ")}</div>`;
        h+=`</li>`;
      }
      h+=`</ul></div>`;
    }
  }
  if(Array.isArray(d.attack_paths)&&d.attack_paths.length){
    h+=`<div class="sec-h">Candidate attack paths</div>`;
    for(const p of d.attack_paths){
      h+=`<div class="ai-path"><b>${esc(p.name||"path")}</b>`;
      if(p.prerequisites) h+=`<div class="muted sm">prerequisites: ${fmt(p.prerequisites)}</div>`;
      h+=`<ol class="steps">${(p.steps||[]).map(x=>`<li>${fmt(x)}</li>`).join("")}</ol>`;
      if(p.impact) h+=`<div class="muted sm">impact: ${fmt(p.impact)}</div>`;
      h+=`</div>`;
    }
  }
  if(Array.isArray(d.cve_leads)&&d.cve_leads.length){
    h+=`<div class="sec-h">CVE / version leads (confirm before relying on)</div><table class="kv">`+
       `<tr><td class="k">Asset</td><td class="k">Product/Version</td><td class="k">Reference</td><td class="k">Verify</td></tr>`;
    for(const c of d.cve_leads)
      h+=`<tr><td class="mono">${esc(c.asset||"")}</td><td>${esc((c.product||"")+" "+(c.version||""))}</td>`+
         `<td>${esc(c.reference||"")}</td><td>${fmt(c.verify||"")}</td></tr>`;
    h+=`</table>`;
  }
  if(Array.isArray(d.quick_wins)&&d.quick_wins.length)
    h+=`<div class="sec-h">Quick wins</div><ul class="steps">${d.quick_wins.map(x=>`<li>${fmt(x)}</li>`).join("")}</ul>`;
  if(d.notes) h+=`<div class="sec-h">Notes</div><div class="muted">${fmt(d.notes)}</div>`;
  h+=`</div>`;
  box.innerHTML=h; wireCopy(box);
}
function initAI(){
  const savedP=localStorage.getItem("np-ai-prov"); if(savedP) q("#aiProvider").value=savedP;
  aiSyncProvider();
  q("#aiProvider").onchange=aiSyncProvider;
  q("#aiRun").onclick=()=>aiPost(false);
  q("#aiPreview").onclick=()=>aiPost(true);
  // load a previously computed analysis, if any
  jget(`/api/workspaces/${encodeURIComponent(WS)}/ai`).then(res=>{
    if(res && res.ok!==false && (res.data!==undefined || res.raw)){
      renderAI(res);
      const dl=q("#aiDl"); dl.classList.remove("hidden");
      dl.href=`/api/workspaces/${encodeURIComponent(WS)}/ai.md`;
    }
  }).catch(()=>{});
}

/* press "/" to focus the search box */
document.addEventListener("keydown",e=>{
  const tag=(document.activeElement.tagName||"").toUpperCase();
  if(e.key==="/" && tag!=="INPUT" && tag!=="SELECT" && tag!=="TEXTAREA"){
    e.preventDefault(); q("#fSearch").focus();
  }
});

/* ---------- live status ---------- */
async function pollStatus(){
  let s;try{s=await jget(`/api/workspaces/${encodeURIComponent(WS)}/status`);}catch(e){return;}
  const pill=q("#statusPill"), banner=q("#runBanner");
  const cls=(["queued","nmap","scanning"].includes(s.state))?"running":(s.state==="done"?"done":(s.state==="error"?"error":""));
  pill.innerHTML=`<span class="status-pill ${cls}"><span class="d"></span>${esc(s.phase||s.state)}</span>`;
  if(["queued","nmap","scanning"].includes(s.state)){
    const t=s.progress&&s.progress.total?s.progress.total:0, d=s.progress?s.progress.done:0;
    banner.classList.remove("hidden");
    banner.innerHTML=`Scan running — ${esc(s.phase||s.state)} ${t?`(${d}/${t})`:""}. This view refreshes automatically.`;
    setTimeout(async()=>{ DATA=await jget(`/api/workspaces/${encodeURIComponent(WS)}/data`);
      renderOverview();populateFilters();renderAll();pollStatus(); },2500);
  }else{
    banner.classList.add("hidden");
    if(s.state==="error") banner.classList.remove("hidden"), banner.innerHTML="Scan error: "+esc(s.error||"see run.log");
  }
}

load();
initAI();
