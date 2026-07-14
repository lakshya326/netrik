/* Shared helpers for all netpentest dashboard pages. */
const SEV_ORDER = ["Critical", "High", "Medium", "Low", "Info"];

function esc(s){
  return String(s == null ? "" : s)
    .replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;")
    .replace(/"/g,"&quot;").replace(/'/g,"&#39;");
}
// Escape then re-enable `backtick code` spans as <code>.
function fmt(s){
  return esc(s).replace(/`([^`]+)`/g, '<code class="inline">$1</code>');
}
function q(sel,root){return (root||document).querySelector(sel);}
function qa(sel,root){return Array.from((root||document).querySelectorAll(sel));}
function el(tag,attrs,html){
  const e=document.createElement(tag);
  if(attrs)for(const k in attrs){if(k==="class")e.className=attrs[k];else e.setAttribute(k,attrs[k]);}
  if(html!=null)e.innerHTML=html;
  return e;
}
function sevChip(sev){return `<span class="sev sev-${esc(sev)}">${esc(sev)}</span>`;}
function sevBar(counts){
  return SEV_ORDER.filter(s=>counts&&counts[s]).map(s=>
    `<span class="sevpill c-${s}">${counts[s]} ${s}</span>`).join(" ") ||
    '<span class="muted">no findings</span>';
}
function fdate(ts){
  if(!ts)return "—";
  try{return new Date(ts*1000).toLocaleString();}catch(e){return "—";}
}
async function jget(url){const r=await fetch(url);if(!r.ok)throw new Error(r.status);return r.json();}
function openModal(id){q("#"+id).classList.add("open");}
function closeModal(id){q("#"+id).classList.remove("open");}

/* theme toggle (persisted) */
(function(){
  const saved=localStorage.getItem("np-theme");
  if(saved)document.documentElement.setAttribute("data-theme",saved);
  window.addEventListener("DOMContentLoaded",()=>{
    const b=q("#themeBtn");
    if(b)b.onclick=()=>{
      const cur=document.documentElement.getAttribute("data-theme");
      const next=cur==="dark"?"light":(cur==="light"?"dark":
        (matchMedia("(prefers-color-scheme:dark)").matches?"light":"dark"));
      document.documentElement.setAttribute("data-theme",next);
      localStorage.setItem("np-theme",next);
    };
  });
})();

// Only allow http/https hrefs (block javascript:, data:, etc.).
function safeUrl(u){
  const s=String(u||"").trim();
  return /^https?:\/\//i.test(s) ? s : "#";
}

function copyText(btn,text){
  navigator.clipboard.writeText(text).then(()=>{
    const o=btn.textContent;btn.textContent="copied";setTimeout(()=>btn.textContent=o,1200);
  }).catch(()=>{});
}

/* Esc closes any open modal */
document.addEventListener("keydown",e=>{
  if(e.key==="Escape") qa(".modal-bg.open").forEach(m=>m.classList.remove("open"));
});

/* severity -> CSS var */
const SEV_VAR={Critical:"--crit",High:"--high",Medium:"--med",Low:"--low",Info:"--info"};

/* toast notifications (fallback to alert if no container) */
function toast(msg,type){
  const box=q("#toasts");
  if(!box){alert(msg);return;}
  const t=el("div",{class:"toast "+(type||"")}); t.textContent=msg;
  box.appendChild(t);
  setTimeout(()=>{t.style.transition="opacity .3s";t.style.opacity="0";setTimeout(()=>t.remove(),300);},3200);
}

/* overall risk posture from severity counts */
function posture(sev){
  if(sev.Critical) return {word:"Critical",v:"--crit"};
  if(sev.High) return {word:"High",v:"--high"};
  if(sev.Medium) return {word:"Elevated",v:"--med"};
  if(sev.Low) return {word:"Low",v:"--low"};
  return {word:"Clean",v:"--ok"};
}

/* donut chart (SVG, themeable, segments carry data-sev for click-to-filter) */
function donutSVG(counts,total){
  const R=54,C=2*Math.PI*R,sw=14;
  let off=0,segs="";
  for(const s of SEV_ORDER){
    const v=counts[s]||0; if(!v) continue;
    const len=total? v/total*C : 0;
    segs+=`<circle class="seg" data-sev="${s}" r="${R}" cx="66" cy="66" fill="none" `+
      `stroke="var(${SEV_VAR[s]})" stroke-width="${sw}" stroke-linecap="butt" `+
      `stroke-dasharray="${len.toFixed(2)} ${(C-len).toFixed(2)}" `+
      `stroke-dashoffset="${(-off).toFixed(2)}"><title>${s}: ${v}</title></circle>`;
    off+=len;
  }
  if(!total) segs=`<circle r="${R}" cx="66" cy="66" fill="none" stroke="var(--border)" stroke-width="${sw}"/>`;
  return `<svg width="132" height="132" viewBox="0 0 132 132">${segs}</svg>`;
}
