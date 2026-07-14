"""AI advisor — turn parsed scan results + findings into a prioritized,
detection-oriented test plan using a *user-supplied* LLM API key.

Provider-agnostic by design. The operator brings their own key for one of:

  * ``anthropic`` / ``claude``   — Claude (default model ``claude-opus-4-8``)
  * ``openai`` / ``gpt`` / ``codex`` — OpenAI GPT models
  * ``openai-compatible`` / ``local`` — any OpenAI-style endpoint
    (Ollama, LM Studio, vLLM, OpenRouter, a private gateway, …) via --ai-base-url

No SDK dependency: it speaks the providers' REST APIs directly over stdlib
``urllib`` — zero extra packages, and it works fully offline against a local
model, which is the recommended way to keep engagement data on-premises.

SAFETY / PRIVACY (these are deliberate, do not weaken):
  * OPT-IN ONLY. Nothing here runs unless the operator explicitly asks for it
    (``--ai`` / ``--ai-only`` on the CLI, or the dashboard "AI Advisor" with a
    key). It is off by default.
  * DATA EGRESS. Enabling a *hosted* provider sends scan data (IPs, ports,
    service/version banners, and existing finding titles/descriptions) to that
    third party. Callers must surface this. Point the provider at a local
    ``openai-compatible`` endpoint to keep everything on the wire you control.
  * KEY HANDLING. The API key is taken from the CLI / environment / request
    only. It is never logged, never written into any report or workspace file,
    and is redacted from error text. It lives in memory for the duration of one
    call.
  * DETECTION-ORIENTED. The model is instructed to propose enumeration,
    version/CVE confirmation, and misconfiguration checks — consistent with the
    rest of Netrik — not weaponized exploits, DoS, or destructive actions.
"""
from __future__ import annotations

import json
import os
import re
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, List, Optional

# --------------------------------------------------------------------------- #
# Provider resolution
# --------------------------------------------------------------------------- #
ANTHROPIC = "anthropic"
OPENAI = "openai"
OPENAI_COMPAT = "openai-compatible"

_PROVIDER_ALIASES = {
    "anthropic": ANTHROPIC, "claude": ANTHROPIC, "claude-api": ANTHROPIC,
    "openai": OPENAI, "gpt": OPENAI, "chatgpt": OPENAI, "codex": OPENAI,
    "openai-compatible": OPENAI_COMPAT, "compatible": OPENAI_COMPAT,
    "local": OPENAI_COMPAT, "ollama": OPENAI_COMPAT, "lmstudio": OPENAI_COMPAT,
    "vllm": OPENAI_COMPAT, "openrouter": OPENAI_COMPAT, "custom": OPENAI_COMPAT,
}

_DEFAULT_MODELS = {ANTHROPIC: "claude-opus-4-8", OPENAI: "gpt-4o"}
_DEFAULT_BASE = {
    ANTHROPIC: "https://api.anthropic.com",
    OPENAI: "https://api.openai.com",
}
_KEY_ENVS = {
    ANTHROPIC: ("ANTHROPIC_API_KEY",),
    OPENAI: ("OPENAI_API_KEY",),
    OPENAI_COMPAT: ("OPENAI_API_KEY", "AI_API_KEY"),
}
ANTHROPIC_VERSION = "2023-06-01"


class AIError(Exception):
    """Any problem reaching or parsing the AI provider (key never included)."""


@dataclass
class AIConfig:
    provider: str
    model: str
    api_key: str = ""
    base_url: str = ""
    max_tokens: int = 12000
    timeout: int = 240
    max_services: int = 400
    max_findings: int = 120

    def redact(self, text: str) -> str:
        """Scrub the key from any text before it is shown/logged."""
        if self.api_key and text:
            text = text.replace(self.api_key, "***REDACTED***")
        return text


def normalize_provider(name: Optional[str]) -> str:
    p = (name or ANTHROPIC).strip().lower()
    return _PROVIDER_ALIASES.get(p, p)


def resolve_config(provider: Optional[str] = None, model: Optional[str] = None,
                   api_key: Optional[str] = None, base_url: Optional[str] = None,
                   cfg: Optional[dict] = None, require_creds: bool = True) -> AIConfig:
    """Build an AIConfig from explicit args, then env, then settings defaults.

    ``require_creds=False`` (used for dry-runs) skips the key/base-url checks so
    the prompt can be assembled without any credentials present.
    """
    cfg = cfg or {}
    prov = normalize_provider(provider or cfg.get("ai_provider") or ANTHROPIC)
    if prov not in (ANTHROPIC, OPENAI, OPENAI_COMPAT):
        raise AIError(f"Unknown AI provider '{provider}'. Use: claude | openai | "
                      "openai-compatible")

    key = (api_key or "").strip()
    if not key:
        for env in _KEY_ENVS.get(prov, ()):
            if os.environ.get(env):
                key = os.environ[env].strip()
                break
    if not key:
        key = (os.environ.get("NETRIK_AI_KEY") or "").strip()

    mdl = (model or cfg.get("ai_model") or "").strip() or _DEFAULT_MODELS.get(prov, "")
    base = (base_url or cfg.get("ai_base_url")
            or os.environ.get("NETRIK_AI_BASE_URL") or "").strip()
    if not base:
        base = _DEFAULT_BASE.get(prov, "")

    if require_creds:
        if prov in (ANTHROPIC, OPENAI) and not key:
            envs = " / ".join(_KEY_ENVS.get(prov, ()))
            raise AIError(f"No API key for provider '{prov}'. Pass --ai-key or set {envs}.")
        if prov == OPENAI_COMPAT:
            if not base:
                raise AIError("openai-compatible provider needs --ai-base-url "
                              "(e.g. http://localhost:11434/v1).")
            if not mdl:
                raise AIError("openai-compatible provider needs --ai-model "
                              "(the local model name, e.g. llama3.1:8b).")
    if not mdl:
        mdl = "<model>"

    return AIConfig(
        provider=prov, model=mdl, api_key=key, base_url=base.rstrip("/"),
        max_tokens=int(cfg.get("ai_max_tokens", 12000) or 12000),
        timeout=int(cfg.get("ai_timeout", 240) or 240),
        max_services=int(cfg.get("ai_max_services", 400) or 400),
        max_findings=int(cfg.get("ai_max_findings", 120) or 120),
    )


# --------------------------------------------------------------------------- #
# HTTP (stdlib only)
# --------------------------------------------------------------------------- #
def _post_json(url: str, headers: dict, payload: dict, timeout: int) -> dict:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        detail = ""
        try:
            detail = e.read().decode("utf-8", "replace")[:600]
        except Exception:
            pass
        # Surface the provider's error message but never a raw key.
        raise AIError(f"HTTP {e.code} from provider: {detail or e.reason}")
    except (urllib.error.URLError, socket.timeout, TimeoutError) as e:
        raise AIError(f"Could not reach AI endpoint ({url}): {e}")
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        raise AIError(f"Non-JSON response from provider: {raw[:300]}")


# --------------------------------------------------------------------------- #
# Provider-specific chat
# --------------------------------------------------------------------------- #
def _chat_anthropic(cfg: AIConfig, system: str, user: str) -> str:
    url = f"{cfg.base_url}/v1/messages"
    headers = {
        "content-type": "application/json",
        "x-api-key": cfg.api_key,
        "anthropic-version": ANTHROPIC_VERSION,
    }
    payload = {
        "model": cfg.model,
        "max_tokens": cfg.max_tokens,
        # Adaptive thinking improves the attack-path reasoning; the raw CoT is
        # not returned, only the final text block(s).
        "thinking": {"type": "adaptive"},
        "system": system,
        "messages": [{"role": "user", "content": user}],
    }
    data = _post_json(url, headers, payload, cfg.timeout)
    if data.get("stop_reason") == "refusal":
        raise AIError("The model declined this request (safety refusal). "
                      "Try a local/openai-compatible provider or reduce the data sent.")
    parts = [b.get("text", "") for b in data.get("content", [])
             if isinstance(b, dict) and b.get("type") == "text"]
    text = "".join(parts).strip()
    if not text:
        raise AIError(f"Empty response from Claude (stop_reason="
                      f"{data.get('stop_reason')}).")
    return text


def _chat_openai(cfg: AIConfig, system: str, user: str, want_json: bool) -> str:
    url = f"{cfg.base_url}/v1/chat/completions"
    headers = {"content-type": "application/json"}
    if cfg.api_key:
        headers["authorization"] = f"Bearer {cfg.api_key}"
    payload = {
        "model": cfg.model,
        "max_tokens": cfg.max_tokens,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
    }
    # response_format json_object is an OpenAI feature; local/compat servers may
    # reject it, so only send it to OpenAI proper. Parsing is defensive anyway.
    if want_json and cfg.provider == OPENAI:
        payload["response_format"] = {"type": "json_object"}
    data = _post_json(url, headers, payload, cfg.timeout)
    try:
        text = (data["choices"][0]["message"]["content"] or "").strip()
    except (KeyError, IndexError, TypeError):
        raise AIError(f"Unexpected response shape from provider: {str(data)[:300]}")
    if not text:
        raise AIError("Empty response from the AI provider.")
    return text


def chat(cfg: AIConfig, system: str, user: str, want_json: bool = True) -> str:
    if cfg.provider == ANTHROPIC:
        return _chat_anthropic(cfg, system, user)
    return _chat_openai(cfg, system, user, want_json)


# --------------------------------------------------------------------------- #
# Prompt construction
# --------------------------------------------------------------------------- #
SYSTEM_PROMPT = (
    "You are a senior internal-network penetration tester helping a colleague on "
    "an AUTHORIZED, scoped engagement. You are given the parsed results of an "
    "Nmap scan (open services with product/version banners) plus any findings an "
    "automated scanner already produced. Turn this into a prioritized, practical, "
    "SAFE test plan.\n\n"
    "Rules:\n"
    "- Focus on DETECTION and VALIDATION: enumeration, version/CVE confirmation, "
    "misconfiguration checks, safe authenticated checks, and default-credential "
    "checks with small lists.\n"
    "- Do NOT provide denial-of-service actions, destructive or data-deleting "
    "commands, ransomware, or fully weaponized exploit code. If a check is "
    "intrusive, say so and give its safe/validation form.\n"
    "- Ground every suggestion in the ACTUAL services and versions provided. Name "
    "likely CVEs by product+version, but tell the tester to confirm — never assume "
    "exploitability.\n"
    "- Prefer widely available tooling (nmap NSE, netcat, curl, smbclient, "
    "enum4linux-ng, ldapsearch, snmpwalk, nuclei, hydra with small lists, "
    "metasploit auxiliary/scanner modules for verification, etc.). Give the actual "
    "command where you can.\n"
    "- Be concrete and concise. Prioritise by realistic impact and ease of "
    "validation for an internal assessment."
)

_SCHEMA = (
    "Respond with ONLY one JSON object — no markdown, no code fences, no prose "
    "outside the JSON. Use exactly these keys:\n"
    "{\n"
    '  "executive_summary": "2-4 sentence overview of the network\'s risk shape",\n'
    '  "prioritized_targets": [ {"host":"ip", "reason":"why it is a priority", '
    '"priority":"High|Medium|Low"} ],\n'
    '  "service_test_cases": [ {"service":"name", "port":0, "hosts":["ip", "..."], '
    '"tests":[ {"title":"short name", "why":"what it checks / why it matters", '
    '"how":"concrete command or steps (validation-oriented)", '
    '"risk":"safe|caution", "tools":["tool", "..."]} ] } ],\n'
    '  "attack_paths": [ {"name":"chain name", "steps":["step 1", "step 2"], '
    '"prerequisites":"what must be true", "impact":"what it yields"} ],\n'
    '  "cve_leads": [ {"asset":"ip:port", "product":"", "version":"", '
    '"reference":"CVE id / advisory", "verify":"how to confirm safely"} ],\n'
    '  "quick_wins": ["one-line high-value low-effort checks"],\n'
    '  "notes": "caveats, data gaps, or scope reminders"\n'
    "}"
)


def _attr(obj: Any, name: str, default=""):
    """Read a field from a Service dataclass or a plain dict."""
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def build_context(services: List[Any], findings: Optional[List[dict]],
                  max_services: int, max_findings: int) -> tuple:
    """Compact, token-efficient description of the scan. Returns (text, meta)."""
    findings = findings or []
    svc_total = len(services)
    services = services[:max_services]
    fnd_total = len(findings)
    findings = findings[:max_findings]

    # group by service name
    by_svc: dict = {}
    hosts: dict = {}
    for s in services:
        ip = _attr(s, "ip")
        port = _attr(s, "port")
        proto = _attr(s, "proto", "tcp")
        name = _attr(s, "name") or "unknown"
        banner = _attr(s, "banner")
        if not banner:
            banner = " ".join(x for x in (_attr(s, "product"), _attr(s, "version"),
                                          _attr(s, "extrainfo")) if x).strip()
        key = f"{name}/{port}/{proto}"
        entry = f"{ip}" + (f" [{banner}]" if banner else "")
        by_svc.setdefault(key, []).append(entry)
        hosts.setdefault(ip, []).append(f"{port}/{proto} {name}")

    lines: List[str] = []
    lines.append("## Open services (grouped by service/port)")
    for key in sorted(by_svc):
        entries = by_svc[key]
        shown = ", ".join(entries[:40])
        more = f" (+{len(entries) - 40} more)" if len(entries) > 40 else ""
        lines.append(f"- {key}: {shown}{more}")
    lines.append("")
    lines.append(f"## Hosts ({len(hosts)})")
    for ip in sorted(hosts):
        lines.append(f"- {ip}: " + ", ".join(hosts[ip][:60]))
    if findings:
        lines.append("")
        lines.append("## Existing automated findings")
        for f in findings:
            sev = f.get("severity", "Info")
            title = f.get("title", "")
            cwe = f.get("cwe", "")
            aff = f.get("affected", [])
            desc = (f.get("description", "") or "").strip().replace("\n", " ")
            if len(desc) > 240:
                desc = desc[:240] + "…"
            lines.append(f"- [{sev}] {title} ({cwe}) — {len(aff)} asset(s): "
                         f"{', '.join(aff[:8])}")
            if desc:
                lines.append(f"    {desc}")
    if svc_total > max_services or fnd_total > max_findings:
        lines.append("")
        lines.append(f"(NOTE: truncated to {len(services)}/{svc_total} services and "
                     f"{len(findings)}/{fnd_total} findings to bound the request.)")

    meta = {
        "services_sent": len(services), "services_total": svc_total,
        "findings_sent": len(findings), "findings_total": fnd_total,
        "hosts": len(hosts),
    }
    return "\n".join(lines), meta


def build_user_prompt(context: str) -> str:
    return (
        "Here is the scan data for the authorized engagement:\n\n"
        f"{context}\n\n"
        "Produce the prioritized test plan now.\n\n"
        f"{_SCHEMA}"
    )


# --------------------------------------------------------------------------- #
# JSON extraction (defensive — models sometimes wrap JSON in prose/fences)
# --------------------------------------------------------------------------- #
def extract_json(text: str) -> Optional[dict]:
    if not text:
        return None
    t = text.strip()
    # strip ```json ... ``` fences if present
    m = re.search(r"```(?:json)?\s*(.+?)```", t, re.S)
    if m:
        t = m.group(1).strip()
    try:
        obj = json.loads(t)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        pass
    # fall back to the first {...} span
    start = t.find("{")
    end = t.rfind("}")
    if start != -1 and end > start:
        try:
            obj = json.loads(t[start:end + 1])
            return obj if isinstance(obj, dict) else None
        except json.JSONDecodeError:
            return None
    return None


# --------------------------------------------------------------------------- #
# Analysis + rendering
# --------------------------------------------------------------------------- #
def analyze(cfg: AIConfig, services: List[Any], findings: Optional[List[dict]],
            dry_run: bool = False) -> dict:
    context, meta = build_context(services, findings, cfg.max_services, cfg.max_findings)
    user = build_user_prompt(context)
    result = {
        "ok": False, "provider": cfg.provider, "model": cfg.model,
        "generated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "sent": meta, "data": None, "raw": "", "error": "",
    }
    if dry_run:
        result["ok"] = True
        result["dry_run"] = True
        result["prompt"] = user
        return result
    try:
        text = chat(cfg, SYSTEM_PROMPT, user, want_json=True)
    except AIError as e:
        result["error"] = cfg.redact(str(e))
        return result
    result["raw"] = text
    parsed = extract_json(text)
    if parsed is not None:
        result["data"] = parsed
    result["ok"] = True
    return result


def _md_list(items, bullet="-"):
    out = []
    for it in items or []:
        out.append(f"{bullet} {it}")
    return out


def render_markdown(result: dict, scan_file: str = "") -> str:
    d = result.get("data")
    L: List[str] = []
    L.append("# Netrik — AI Advisor Analysis")
    L.append("")
    L.append("*See Beyond the Network.*")
    L.append("")
    L.append(f"- **Generated:** {result.get('generated', '')}")
    L.append(f"- **Provider / model:** {result.get('provider')} / {result.get('model')}")
    if scan_file:
        L.append(f"- **Source scan:** `{scan_file}`")
    sent = result.get("sent", {})
    if sent:
        L.append(f"- **Data sent:** {sent.get('services_sent')} services, "
                 f"{sent.get('findings_sent')} findings, {sent.get('hosts')} hosts")
    L.append("")
    L.append("> AI-generated guidance for an authorized engagement. Treat every "
             "suggestion as a hypothesis to validate — confirm before acting, and "
             "never run intrusive checks outside the agreed scope.")
    L.append("")

    if not d:
        # Could not parse structured JSON — include the raw model text.
        L.append("## Raw advisor output")
        L.append("")
        L.append((result.get("raw") or "").strip() or "_(no output)_")
        L.append("")
        return "\n".join(L)

    if d.get("executive_summary"):
        L.append("## Executive Summary")
        L.append("")
        L.append(str(d["executive_summary"]).strip())
        L.append("")

    if d.get("prioritized_targets"):
        L.append("## Prioritized Targets")
        L.append("")
        L.append("| Priority | Host | Reason |")
        L.append("|----------|------|--------|")
        for t in d["prioritized_targets"]:
            L.append(f"| {t.get('priority', '')} | `{t.get('host', '')}` | "
                     f"{str(t.get('reason', '')).replace(chr(10), ' ')} |")
        L.append("")

    if d.get("service_test_cases"):
        L.append("## Per-Service Test Cases")
        L.append("")
        for grp in d["service_test_cases"]:
            hosts = ", ".join(f"`{h}`" for h in grp.get("hosts", []))
            L.append(f"### {grp.get('service', 'service')} "
                     f"(port {grp.get('port', '?')})")
            if hosts:
                L.append("")
                L.append(f"**Hosts:** {hosts}")
            L.append("")
            for t in grp.get("tests", []):
                risk = t.get("risk", "safe")
                tools = ", ".join(t.get("tools", []))
                L.append(f"- **{t.get('title', 'test')}** _({risk})_")
                if t.get("why"):
                    L.append(f"  - Why: {t['why']}")
                if t.get("how"):
                    L.append(f"  - How: `{t['how']}`")
                if tools:
                    L.append(f"  - Tools: {tools}")
            L.append("")

    if d.get("attack_paths"):
        L.append("## Candidate Attack Paths")
        L.append("")
        for p in d["attack_paths"]:
            L.append(f"### {p.get('name', 'path')}")
            L.append("")
            if p.get("prerequisites"):
                L.append(f"**Prerequisites:** {p['prerequisites']}")
                L.append("")
            for i, step in enumerate(p.get("steps", []), 1):
                L.append(f"{i}. {step}")
            if p.get("impact"):
                L.append("")
                L.append(f"**Impact:** {p['impact']}")
            L.append("")

    if d.get("cve_leads"):
        L.append("## CVE / Version Leads (confirm before relying on)")
        L.append("")
        L.append("| Asset | Product | Version | Reference | How to verify |")
        L.append("|-------|---------|---------|-----------|---------------|")
        for c in d["cve_leads"]:
            L.append(f"| `{c.get('asset', '')}` | {c.get('product', '')} | "
                     f"{c.get('version', '')} | {c.get('reference', '')} | "
                     f"{str(c.get('verify', '')).replace(chr(10), ' ')} |")
        L.append("")

    if d.get("quick_wins"):
        L.append("## Quick Wins")
        L.append("")
        L.extend(_md_list(d["quick_wins"]))
        L.append("")

    if d.get("notes"):
        L.append("## Notes")
        L.append("")
        L.append(str(d["notes"]).strip())
        L.append("")

    return "\n".join(L)


def write_outputs(result: dict, out_dir: str, scan_file: str = "") -> dict:
    os.makedirs(out_dir, exist_ok=True)
    json_path = os.path.join(out_dir, "ai-analysis.json")
    md_path = os.path.join(out_dir, "ai-analysis.md")
    # Persist the analysis but NEVER the key/config secrets.
    with open(json_path, "w") as fh:
        json.dump({k: v for k, v in result.items() if k not in ("prompt",)},
                  fh, indent=2)
    with open(md_path, "w") as fh:
        fh.write(render_markdown(result, scan_file))
    return {"json": json_path, "md": md_path}


def run_advisor(services: List[Any], findings: Optional[List[dict]], out_dir: str, *,
                provider: Optional[str] = None, model: Optional[str] = None,
                api_key: Optional[str] = None, base_url: Optional[str] = None,
                cfg: Optional[dict] = None, dry_run: bool = False,
                scan_file: str = "",
                log: Callable[[str], None] = print) -> dict:
    """High-level entry used by both the CLI and the web runner.

    Returns a dict with ok/error and (on success) written file paths + parsed
    data. Never raises for provider/network errors — reports them in the dict.
    """
    try:
        ai_cfg = resolve_config(provider, model, api_key, base_url, cfg,
                                require_creds=not dry_run)
    except AIError as e:
        log(f"[!] AI advisor: {e}")
        return {"ok": False, "error": str(e)}

    result = analyze(ai_cfg, services, findings, dry_run=dry_run)

    if dry_run:
        log("[i] AI advisor dry-run — the following prompt WOULD be sent to "
            f"{ai_cfg.provider}/{ai_cfg.model} (no request made, key not shown):")
        log(result.get("prompt", ""))
        return {"ok": True, "dry_run": True, "sent": result.get("sent"),
                "provider": ai_cfg.provider, "model": ai_cfg.model,
                "prompt": result.get("prompt", "")}

    if not result.get("ok"):
        log(f"[!] AI advisor failed: {result.get('error')}")
        return {"ok": False, "error": result.get("error", "unknown error")}

    paths = write_outputs(result, out_dir, scan_file)
    if result.get("data") is None:
        log("[!] AI advisor: provider returned non-JSON; kept raw text in the report.")
    log(f"[+] AI advisor analysis -> {paths['md']}")
    return {
        "ok": True, "provider": ai_cfg.provider, "model": ai_cfg.model,
        "sent": result.get("sent"), "data": result.get("data"),
        "raw": result.get("raw", ""), "generated": result.get("generated"),
        "json": paths["json"], "md": paths["md"],
    }
