/* Full client report — 7-section structure per the pentest report-writing skill.
   Renders an on-screen report and can copy the same report as Markdown. */
const WS = new URLSearchParams(location.search).get("ws") || "";
let DATA = null;

async function load(){
  q("#wsTitle").textContent = WS;
  q("#backLink").href = "/dashboard?ws=" + encodeURIComponent(WS);
  q("#dlMd").href = `/api/workspaces/${encodeURIComponent(WS)}/report.md`;
  try { DATA = await jget(`/api/workspaces/${encodeURIComponent(WS)}/data`); }
  catch(e){ q("#report").innerHTML = "<div class='empty'>Report not available.</div>"; return; }
  q("#report").innerHTML = render(DATA);
  qa(".copy-btn").forEach(b => b.onclick = () => copyText(b, b.parentElement.dataset.copy || ""));
  q("#copyMd").onclick = copyMarkdown;
}

function copyMarkdown(){
  if(!DATA) return;
  const md = reportMarkdown(DATA);
  const btn = q("#copyMd");
  const done = () => {
    toast("Report copied as Markdown ✓", "ok");
    const o = btn.innerHTML; btn.innerHTML = "✓ Copied"; setTimeout(() => btn.innerHTML = o, 1400);
  };
  // execCommand fallback for contexts where the async clipboard API is blocked
  // (non-secure origins, sandboxed frames). Works on localhost dashboards.
  const fallback = () => {
    try {
      const ta = document.createElement("textarea");
      ta.value = md; ta.setAttribute("readonly", "");
      ta.style.cssText = "position:fixed;top:0;left:0;opacity:0";
      document.body.appendChild(ta); ta.select();
      const ok = document.execCommand("copy"); ta.remove();
      ok ? done() : toast("Copy failed — use the .md file button instead", "err");
    } catch(e){ toast("Copy failed — use the .md file button instead", "err"); }
  };
  if(navigator.clipboard && navigator.clipboard.writeText){
    navigator.clipboard.writeText(md).then(done).catch(fallback);
  } else { fallback(); }
}

/* ---------- on-screen render ---------- */
function render(d){
  return cover(d) + navBar() +
    `<div class="rp-body">` +
      execSummary(d) + scope(d) + findingsSec(d.findings) +
      narrative(d.findings) + roadmap(d.findings) + appendix(d) +
    `</div>`;
}

function secH(n, title, id){
  return `<h2 id="${id}"><span class="rp-num">${n}</span>${esc(title)}</h2>`;
}

function navBar(){
  const items = [["s1","Summary"],["s2","Scope"],["s3","Findings"],
                 ["s4","Narrative"],["s5","Roadmap"],["s6","Appendix"]];
  return `<nav class="rp-nav noprint">` +
    items.map(([id,t],i) => `<a href="#${id}">${i+1} · ${t}</a>`).join("") + `</nav>`;
}

function cover(d){
  const s = d.summary, now = new Date().toLocaleString(), p = posture(s.severity);
  const pills = SEV_ORDER.map(k => `<span class="sevpill c-${k}" style="cursor:default">${s.severity[k]||0} ${k}</span>`).join(" ");
  return `<div class="rp-cover">
    <img src="/static/logo.png" alt="Netrik">
    <div class="rp-wordmark">NETRIK</div>
    <span class="rp-cls">CONFIDENTIAL</span>
    <h1 class="rp-title">Internal Network Penetration Test</h1>
    <p class="rp-eng">Engagement <b class="mono">${esc(d.workspace)}</b> · Findings report</p>
    <div class="rp-overview">
      <div class="rp-ov-card">
        <div class="donut">${donutSVG(s.severity, s.findings_total)}
          <div class="center"><span class="big">${s.findings_total}</span><span class="lbl">findings</span></div>
        </div>
        <div class="rp-posture">
          <span class="lbl">Risk posture</span>
          <span class="val" style="color:var(${p.v})">${esc(p.word)}</span>
          <div class="sevbar" style="margin-top:8px">${pills}</div>
        </div>
      </div>
      <div class="rp-metatable"><table class="kv">
        <tr><td class="k">Engagement</td><td>${esc(d.workspace)}</td></tr>
        <tr><td class="k">Hosts</td><td>${s.hosts}</td></tr>
        <tr><td class="k">Services</td><td>${s.services}</td></tr>
        <tr><td class="k">Findings</td><td>${s.findings_total}</td></tr>
        <tr><td class="k">Scan input</td><td class="mono">${esc((d.meta&&d.meta.scan_file)||"n/a")}${d.meta&&d.meta.nmap_ran?" <span class='muted'>(nmap run)</span>":""}</td></tr>
        <tr><td class="k">Generated</td><td>${esc(now)}</td></tr>
      </table></div>
    </div>
  </div>`;
}

function execSummary(d){
  const s = d.summary, fs = d.findings;
  const top = fs.filter(f => ["Critical","High"].includes(f.severity)).slice(0,5);
  const posw = s.severity.Critical ? "critical" : (s.severity.High ? "high" : (s.severity.Medium ? "elevated" : "moderate"));
  const topHtml = top.length
    ? `<ol class="rp-toplist">${top.map(f => `<li>${sevChip(f.severity)} <b>${esc(f.title)}</b> <span class="muted">— ${esc(f.affected.join(", "))}</span></li>`).join("")}</ol>`
    : `<p class="muted">No critical or high-severity issues were identified.</p>`;
  return secH(1, "Executive Summary", "s1") +
    `<p>This report presents the results of an authorized internal network penetration test of the
       <b>${esc(WS)}</b> environment. ${s.services} open services across ${s.hosts} hosts were assessed
       for exposure, misconfiguration, weak authentication, and known vulnerabilities.</p>
     <div class="rp-callout ${posw}"><b>Overall risk posture: ${posw}.</b>
       ${s.severity.Critical||0} critical and ${s.severity.High||0} high-severity issues were identified
       that warrant prompt remediation.</div>
     <h3>Top priorities</h3>${topHtml}`;
}

function scope(d){
  const mods = [...new Set(d.findings.map(f => f.module))].sort();
  const file = esc((d.meta && d.meta.scan_file) || "scan");
  return secH(2, "Scope & Methodology", "s2") +
    `<h3>Scope</h3>
     <p>In-scope assets were derived from the supplied Nmap results
        (<span class="mono">${file}</span>): ${d.summary.services} open services on
        ${d.summary.hosts} hosts. Testing was performed from an authorized position on the internal network.</p>
     <h3>Approach</h3>
     <p>Each open service was routed to a dedicated, service-specific test module. Checks are
        detection/validation-oriented: safe Nmap NSE scripts, read-only protocol queries, a curated
        nuclei pass over web services, and bounded content discovery. No exploitation, denial-of-service,
        destructive database operations, or printer print jobs were performed. Network-level
        LLMNR/NBT-NS/mDNS and IPv6 exposure was validated passively (observe-only). Credential checks,
        where run, were throttled and lockout-aware.</p>
     <h3>Standards</h3>
     <p>Aligned to PTES, NIST SP 800-115, MITRE ATT&amp;CK, and CWE. Each finding is scored with CVSS 3.1
        and mapped to a CWE.</p>
     <h3>Modules exercised</h3>
     <p class="mono" style="font-size:12px;color:var(--muted)">${esc(mods.join(", ") || "—")}</p>
     <h3>Limitations</h3>
     <p>Automated detection surfaces candidate issues; each should be manually confirmed before
        exploitation claims. Items the tool could not test are listed in the Appendix (Coverage).
        Findings marked <i>Suspected</i> require further verification.</p>`;
}

function findingsSec(fs){
  if(!fs.length) return secH(3, "Findings", "s3") + `<p>No findings were identified.</p>`;
  let html = secH(3, "Findings", "s3") + `<p class="muted">Ordered by severity — ${fs.length} finding${fs.length!==1?"s":""}.</p>`;
  fs.forEach((f,i) => html += findingBlock(f, i+1));
  return html;
}

function findingBlock(f, n){
  const steps = (f.steps_to_reproduce||[]).map(s => `<li>${fmt(s)}</li>`).join("");
  const refs = (f.references||[]).map(r => `<li><a href="${esc(safeUrl(r))}" target="_blank" rel="noopener">${esc(r)}</a></li>`).join("");
  const assets = f.affected.map(a => `<code class="inline">${esc(a)}</code>`).join(" ");
  return `<div class="rp-finding s-${esc(f.severity)}" id="f${n}">
    <div class="rp-fhead">
      <span class="fn">${n}.</span>
      <span class="ft">${esc(f.title)}</span>
      ${sevChip(f.severity)}
      <span class="rp-cvss s-${esc(f.severity)}">CVSS ${(+f.cvss_score).toFixed(1)}</span>
    </div>
    <div class="rp-meta">
      <span class="m"><b>CWE</b>${esc(f.cwe)}</span>
      <span class="m"><b>Status</b>${esc(f.status||"Confirmed")}</span>
      <span class="m"><b>Vector</b><span class="mono">${esc(f.cvss_vector)}</span></span>
    </div>
    <div class="rp-meta"><span class="m" style="flex:1 1 100%"><b>Affected</b>${assets}</span></div>
    <div class="sec-h">Description</div><div class="rp-text">${fmt(f.description)}</div>
    <div class="sec-h">Steps to Reproduce</div><ol class="steps">${steps}</ol>
    <div class="sec-h">Impact</div><div class="rp-text">${fmt(f.impact)}</div>
    ${f.evidence?`<div class="sec-h">Evidence</div><div class="code" data-copy="${esc(f.evidence)}"><button class="btn btn-sm copy-btn noprint">copy</button>${esc(f.evidence)}</div>`:""}
    <div class="sec-h">Remediation</div><div class="rp-text">${fmt(f.remediation)}</div>
    ${refs?`<div class="sec-h">References</div><ul class="refs">${refs}</ul>`:""}
  </div>`;
}

function narrative(fs){
  const crit = fs.filter(f => ["Critical","High"].includes(f.severity));
  if(!crit.length) return secH(4, "Attack Narrative", "s4") +
    `<p>No critical or high-severity chain was identified during testing.</p>`;
  const items = crit.slice(0,8).map(f =>
    `<li><b>${esc(f.affected[0]||"")}</b> — ${esc(f.title)} <span class="muted">(${esc(f.severity)})</span>. ${esc(firstSentence(f.impact))}</li>`).join("");
  return secH(4, "Attack Narrative", "s4") +
    `<p>An attacker on the internal segment could chain the highest-severity exposures below into
        meaningful compromise — from unauthenticated access and information disclosure toward code
        execution and credential capture:</p>
     <ol class="rp-toplist">${items}</ol>
     <p class="muted">Reference the numbered findings in section 3 for full reproduction detail.</p>`;
}
function firstSentence(t){ const m = String(t||"").split(/\.\s/); return m[0] ? m[0]+"." : ""; }

function roadmap(fs){
  const imm = fs.filter(f => ["Critical","High"].includes(f.severity));
  const shortt = fs.filter(f => f.severity==="Medium");
  const strat = fs.filter(f => ["Low","Info"].includes(f.severity));
  const group = (arr) => arr.length
    ? "<ul>" + [...new Set(arr.map(f => f.title))].slice(0,20).map(t => `<li>${esc(t)}</li>`).join("") + "</ul>"
    : "<p class='muted'>None.</p>";
  return secH(5, "Remediation Roadmap", "s5") +
    `<h3>Immediate (Critical / High)</h3>${group(imm)}
     <h3>Short-term (Medium)</h3>${group(shortt)}
     <h3>Strategic / systemic</h3>
     <ul>
       <li>Enforce SMB signing and disable LLMNR/NBT-NS/mDNS and unused IPv6 to prevent relay/poisoning.</li>
       <li>Replace cleartext protocols (Telnet/FTP/HTTP/SNMP v1-2c) with encrypted equivalents.</li>
       <li>Remove default/anonymous access on services and datastores; centralize secrets management.</li>
       <li>Segment management, OT/ICS, and container control-plane interfaces away from user networks.</li>
       ${strat.length?`<li>Address the ${strat.length} low/informational hardening items over time.</li>`:""}
     </ul>`;
}

function appendix(d){
  const svc = d.services.slice().sort((a,b) => a.ip<b.ip?-1:a.ip>b.ip?1:a.port-b.port);
  const rows = svc.map(s => `<tr><td class="mono">${esc(s.ip)}</td><td class="mono">${s.port}/${esc(s.proto)}</td><td>${esc(s.name)}</td><td class="muted">${esc(s.banner)}</td></tr>`).join("");
  const notes = (d.notes||[]).map(n => `<tr><td class="mono">${esc(n.target)}</td><td>${esc(n.reason)}</td></tr>`).join("");
  return secH(6, "Appendix", "s6") +
    `<h3>A. Service inventory</h3>
     <div class="tablewrap"><table class="table"><thead><tr><th>IP</th><th>Port</th><th>Service</th><th>Product / Version</th></tr></thead>
       <tbody>${rows||"<tr><td colspan=4 class='muted'>none</td></tr>"}</tbody></table></div>
     <h3>B. Coverage / Not tested</h3>
     <div class="tablewrap"><table class="table"><thead><tr><th>Target</th><th>Reason</th></tr></thead>
       <tbody>${notes||"<tr><td colspan=2 class='muted'>No gaps recorded.</td></tr>"}</tbody></table></div>`;
}

/* ---------- Markdown export (mirrors the on-screen report) ---------- */
function mdCell(t){ return String(t==null?"":t).replace(/\|/g,"\\|").replace(/\s*\n\s*/g," ").trim(); }

function reportMarkdown(d){
  const s = d.summary, fs = d.findings, now = new Date().toLocaleString();
  const L = [];
  const push = (...xs) => L.push(...xs);

  push(`# Netrik — Internal Network Penetration Test`, ``, `**CONFIDENTIAL**`, ``);
  push(`- **Engagement:** ${d.workspace}`);
  push(`- **Generated:** ${now}`);
  push(`- **Hosts:** ${s.hosts}  ·  **Services:** ${s.services}  ·  **Findings:** ${s.findings_total}`);
  push(`- **Scan input:** ${(d.meta&&d.meta.scan_file)||"n/a"}${d.meta&&d.meta.nmap_ran?" (nmap run by tool)":""}`, ``);

  // 1. Executive Summary
  const posw = s.severity.Critical ? "critical" : (s.severity.High ? "high" : (s.severity.Medium ? "elevated" : "moderate"));
  push(`## 1. Executive Summary`, ``);
  push(`This report presents the results of an authorized internal network penetration test of the **${d.workspace}** environment. ${s.services} open services across ${s.hosts} hosts were assessed for exposure, misconfiguration, weak authentication, and known vulnerabilities. The overall risk posture is **${posw}**: ${s.severity.Critical||0} critical and ${s.severity.High||0} high-severity issues were identified that warrant prompt remediation.`, ``);
  push(`| Severity | Count |`, `|----------|-------|`);
  SEV_ORDER.forEach(k => push(`| ${k} | ${s.severity[k]||0} |`));
  push(``, `**Top priorities**`, ``);
  const top = fs.filter(f => ["Critical","High"].includes(f.severity)).slice(0,5);
  if(top.length) top.forEach((f,i) => push(`${i+1}. **[${f.severity}] ${f.title}** — ${f.affected.join(", ")}`));
  else push(`1. No critical or high-severity issues were identified.`);
  push(``);

  // 2. Scope & Methodology
  const mods = [...new Set(fs.map(f => f.module))].sort();
  push(`## 2. Scope & Methodology`, ``);
  push(`**Scope** — In-scope assets were derived from the supplied Nmap results (\`${(d.meta&&d.meta.scan_file)||"scan"}\`): ${s.services} open services on ${s.hosts} hosts. Testing was performed from an authorized position on the internal network.`, ``);
  push(`**Approach** — Each open service was routed to a dedicated, service-specific test module. Checks are detection/validation-oriented: safe Nmap NSE scripts, read-only protocol queries, a curated nuclei pass over web services, and bounded content discovery. No exploitation, denial-of-service, destructive database operations, or printer print jobs were performed. Network-level LLMNR/NBT-NS/mDNS and IPv6 exposure was validated passively. Credential checks, where run, were throttled and lockout-aware.`, ``);
  push(`**Standards** — Aligned to PTES, NIST SP 800-115, MITRE ATT&CK, and CWE. Each finding is scored with CVSS 3.1 and mapped to a CWE.`, ``);
  push(`**Modules exercised** — ${mods.join(", ") || "—"}`, ``);
  push(`**Limitations** — Automated detection surfaces candidate issues; each should be manually confirmed before exploitation claims. Items the tool could not test are listed in the Appendix. Findings marked *Suspected* require further verification.`, ``);

  // 3. Findings
  push(`## 3. Findings`, ``);
  if(!fs.length) push(`No findings were identified.`, ``);
  else fs.forEach((f,i) => {
    push(`### 3.${i+1} [${f.severity}] ${f.title}`, ``);
    push(`- **CVSS 3.1:** ${(+f.cvss_score).toFixed(1)} \`${f.cvss_vector}\``);
    push(`- **CWE:** ${f.cwe}`);
    push(`- **Status:** ${f.status||"Confirmed"}`);
    push(`- **Affected:** ${f.affected.join(", ")}`, ``);
    push(`**Description**`, ``, (f.description||"").trim(), ``);
    push(`**Steps to Reproduce**`, ``);
    (f.steps_to_reproduce||[]).forEach((st,j) => push(`${j+1}. ${st}`));
    push(``, `**Impact**`, ``, (f.impact||"").trim(), ``);
    if(f.evidence){ push(`**Evidence**`, ``, "```", (f.evidence||"").trim(), "```", ``); }
    push(`**Remediation**`, ``, (f.remediation||"").trim(), ``);
    if((f.references||[]).length){ push(`**References**`, ``); f.references.forEach(r => push(`- ${r}`)); push(``); }
    push(`---`, ``);
  });

  // 4. Attack Narrative
  const crit = fs.filter(f => ["Critical","High"].includes(f.severity));
  push(`## 4. Attack Narrative`, ``);
  if(!crit.length) push(`No critical or high-severity chain was identified during testing.`, ``);
  else {
    push(`An attacker on the internal segment could chain the highest-severity exposures below into meaningful compromise — from unauthenticated access and information disclosure toward code execution and credential capture:`, ``);
    crit.slice(0,8).forEach((f,i) => push(`${i+1}. **${f.affected[0]||""}** — ${f.title} (${f.severity}). ${firstSentence(f.impact)}`));
    push(``, `Reference the numbered findings in section 3 for full reproduction detail.`, ``);
  }

  // 5. Remediation Roadmap
  push(`## 5. Remediation Roadmap`, ``);
  const imm = fs.filter(f => ["Critical","High"].includes(f.severity));
  const shortt = fs.filter(f => f.severity==="Medium");
  const strat = fs.filter(f => ["Low","Info"].includes(f.severity));
  const gm = (title, arr) => {
    push(`**${title}**`, ``);
    if(arr.length) [...new Set(arr.map(f => f.title))].slice(0,20).forEach(t => push(`- ${t}`));
    else push(`- None.`);
    push(``);
  };
  gm("Immediate (Critical / High)", imm);
  gm("Short-term (Medium)", shortt);
  push(`**Strategic / systemic**`, ``);
  push(`- Enforce SMB signing and disable LLMNR/NBT-NS/mDNS and unused IPv6 to prevent relay/poisoning.`);
  push(`- Replace cleartext protocols (Telnet/FTP/HTTP/SNMP v1-2c) with encrypted equivalents.`);
  push(`- Remove default/anonymous access on services and datastores; centralize secrets management.`);
  push(`- Segment management, OT/ICS, and container control-plane interfaces away from user networks.`);
  if(strat.length) push(`- Address the ${strat.length} low/informational hardening items over time.`);
  push(``);

  // 6. Appendix
  push(`## 6. Appendix`, ``, `### A. Service inventory`, ``);
  push(`| IP | Port | Service | Product / Version |`, `|----|------|---------|-------------------|`);
  const svc = d.services.slice().sort((a,b) => a.ip<b.ip?-1:a.ip>b.ip?1:a.port-b.port);
  if(svc.length) svc.forEach(x => push(`| ${x.ip} | ${x.port}/${x.proto} | ${mdCell(x.name)} | ${mdCell(x.banner)} |`));
  else push(`| — | — | — | — |`);
  push(``, `### B. Coverage / Not tested`, ``);
  push(`| Target | Reason |`, `|--------|--------|`);
  const notes = d.notes || [];
  if(notes.length) notes.forEach(n => push(`| ${mdCell(n.target)} | ${mdCell(n.reason)} |`));
  else push(`| — | No gaps recorded. |`);
  push(``, `---`, `*Generated by Netrik — See Beyond the Network.*`, ``);

  return L.join("\n");
}

load();
