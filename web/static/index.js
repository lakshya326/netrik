/* Workspace manager: list, create, delete, launch scans, poll status. */
let SCAN_WS = null;
const pollers = {};

async function loadWorkspaces(){
  let data;
  try{ data = await jget("/api/workspaces"); }catch(e){ return; }
  renderHero(data.workspaces);
  const list = q("#wsList"), empty = q("#empty");
  list.innerHTML = "";
  if(!data.workspaces.length){ empty.classList.remove("hidden"); return; }
  empty.classList.add("hidden");
  for(const w of data.workspaces){
    list.appendChild(wsCard(w));
    if(["queued","nmap","scanning"].includes(w.state)) startPoll(w.name);
  }
}

function renderHero(list){
  const agg={Critical:0,High:0,Medium:0,Low:0,Info:0};
  let findings=0, hosts=0;
  for(const w of list){
    findings+=w.findings_total||0; hosts+=w.hosts||0;
    for(const k in agg) agg[k]+=(w.severity&&w.severity[k])||0;
  }
  q("#heroStats").innerHTML=
    `<div class="hero-stat"><span class="n">${list.length}</span><span class="l">workspaces</span></div>`+
    `<div class="hero-stat"><span class="n">${hosts}</span><span class="l">hosts</span></div>`+
    `<div class="hero-stat"><span class="n">${findings}</span><span class="l">findings</span></div>`+
    `<div class="sevbar" style="margin-left:4px">${sevBar(agg)}</div>`;
}

function stateLabel(state){
  const map={empty:"empty",queued:"queued",nmap:"nmap running",scanning:"scanning",
             done:"done",error:"error"};
  const cls=(state==="scanning"||state==="nmap"||state==="queued")?"running":
            (state==="done"?"done":(state==="error"?"error":""));
  return `<span class="status-pill ${cls}"><span class="d"></span>${esc(map[state]||state)}</span>`;
}

function wsCard(w){
  const c = el("div",{class:"card"});
  c.innerHTML = `
    <div class="linkrow" style="justify-content:space-between">
      <h3 style="margin:0"><a href="/dashboard?ws=${encodeURIComponent(w.name)}">${esc(w.name)}</a></h3>
      ${stateLabel(w.state)}
    </div>
    <div class="muted" style="font-size:12px;margin:4px 0 10px">created ${fdate(w.created)}${w.nmap_ran?" · nmap ran":""}</div>
    <div class="tiles" style="margin:0 0 10px">
      <div class="tile"><div class="n">${w.hosts}</div><div class="l">hosts</div></div>
      <div class="tile"><div class="n">${w.services}</div><div class="l">services</div></div>
      <div class="tile"><div class="n">${w.findings_total}</div><div class="l">findings</div></div>
    </div>
    <div class="sevbar" style="margin-bottom:10px">${sevBar(w.severity)}</div>
    <div class="progress" id="prog-${esc(w.name)}" style="display:none"><div class="bar"></div></div>
    <div class="linkrow" style="margin-top:12px">
      <a class="btn btn-primary btn-sm" href="/dashboard?ws=${encodeURIComponent(w.name)}">Open dashboard</a>
      <button class="btn btn-sm scanBtn">Run scan</button>
      <a class="btn btn-ghost btn-sm" href="/report?ws=${encodeURIComponent(w.name)}">Report</a>
      <div class="spacer" style="flex:1"></div>
      <button class="btn btn-danger btn-sm delBtn">Delete</button>
    </div>`;
  c.querySelector(".scanBtn").onclick = ()=>openScan(w.name);
  c.querySelector(".delBtn").onclick = ()=>delWs(w.name);
  return c;
}

async function delWs(name){
  if(!confirm(`Delete workspace "${name}" and all its results?`))return;
  const r = await fetch("/api/workspaces/"+encodeURIComponent(name),{method:"DELETE"});
  const j = await r.json();
  if(j.ok) toast(`Workspace "${name}" deleted`,"ok");
  else toast(j.error||"delete failed","err");
  loadWorkspaces();
}

/* ---- create workspace ---- */
q("#newWsBtn").onclick=()=>{q("#wsErr").textContent="";q("#wsName").value="";openModal("newWsModal");q("#wsName").focus();};
q("#createWsBtn").onclick=async()=>{
  const name=q("#wsName").value.trim();
  const fd=new FormData();fd.append("name",name);
  const r=await fetch("/api/workspaces",{method:"POST",body:fd});
  const j=await r.json();
  if(!j.ok){q("#wsErr").textContent=j.error||"failed";return;}
  closeModal("newWsModal");toast(`Workspace "${name}" created`,"ok");loadWorkspaces();
};

/* ---- scan launcher ---- */
function openScan(name){
  SCAN_WS=name;
  q("#scanWsName").textContent=name;
  q("#scanErr").textContent="";q("#scanFile").value="";
  openModal("scanModal");syncMode();
}
function syncMode(){
  const mode=q("input[name=mode]:checked").value;
  q("#fileLabel").textContent = mode==="hosts" ? "Hosts file (one IP/host per line)" : "Nmap results file";
  q("#portsField").classList.toggle("hidden", mode!=="hosts");
}
qa("input[name=mode]").forEach(r=>r.onchange=syncMode);
q("#optNet").onchange=e=>q("#netField").classList.toggle("hidden",!e.target.checked);

q("#startScanBtn").onclick=async()=>{
  const f=q("#scanFile").files[0];
  if(!f){q("#scanErr").textContent="choose a file";return;}
  const mode=q("input[name=mode]:checked").value;
  const fd=new FormData();
  fd.append("file",f);fd.append("mode",mode);
  fd.append("ports",q("#ports").value.trim());
  fd.append("nuclei",q("#optNuclei").checked?"on":"off");
  fd.append("fuzz",q("#optFuzz").checked?"on":"off");
  fd.append("creds",q("#optCreds").checked?"on":"off");
  fd.append("net",q("#optNet").checked?"on":"off");
  fd.append("interface",q("#iface").value.trim());
  fd.append("subnet",q("#subnet").value.trim());
  q("#startScanBtn").disabled=true;
  try{
    const r=await fetch(`/api/workspaces/${encodeURIComponent(SCAN_WS)}/scan`,{method:"POST",body:fd});
    const j=await r.json();
    if(!j.ok){q("#scanErr").textContent=j.error||"failed";return;}
    closeModal("scanModal");toast(`Scan started in "${SCAN_WS}"`,"ok");startPoll(SCAN_WS);loadWorkspaces();
  }finally{ q("#startScanBtn").disabled=false; }
};

/* ---- status polling ---- */
function startPoll(name){
  if(pollers[name])return;
  pollers[name]=setInterval(async()=>{
    let s;try{s=await jget(`/api/workspaces/${encodeURIComponent(name)}/status`);}catch(e){return;}
    const prog=q("#prog-"+CSS.escape(name));
    if(prog){
      const t=s.progress&&s.progress.total?s.progress.total:0;
      const d=s.progress?s.progress.done:0;
      if(["queued","nmap","scanning"].includes(s.state)){
        prog.style.display="block";
        prog.querySelector(".bar").style.width=(t?Math.round(d/t*100):8)+"%";
      }
    }
    if(["done","error","empty"].includes(s.state)){
      clearInterval(pollers[name]);delete pollers[name];loadWorkspaces();
    }
  },1500);
}

loadWorkspaces();
