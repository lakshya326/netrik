#!/usr/bin/env python3
"""
netpentest web — dashboard + web-driven scan runner.

Serves a workspace manager, a filterable services/findings dashboard, and a
client-style PoC report, and lets you launch scans from the browser (upload a
hosts file to run nmap + modules, or an nmap file to skip nmap and just parse +
test). Binds to localhost by default — this endpoint launches scans, so do not
expose it to untrusted networks.

    ./run.sh serve                 # http://127.0.0.1:8650
    ./run.sh serve --host 0.0.0.0 --port 9000
"""
from __future__ import annotations

import argparse
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

try:
    from flask import (Flask, abort, jsonify, request, send_file,
                       send_from_directory)
    from werkzeug.utils import secure_filename
except ImportError:
    print("[!] Flask is not installed. Run ./install.sh (or: pip install flask), then retry.",
          file=sys.stderr)
    sys.exit(1)

from web import runner  # noqa: E402

TEMPLATES = os.path.join(HERE, "templates")
STATIC = os.path.join(HERE, "static")

app = Flask(__name__, static_folder=STATIC, static_url_path="/static")
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024 * 1024  # 64 MB upload cap


# --------------------------------------------------------------------------- #
# pages
# --------------------------------------------------------------------------- #
@app.route("/")
def index():
    return send_from_directory(TEMPLATES, "index.html")


@app.route("/dashboard")
def dashboard():
    return send_from_directory(TEMPLATES, "dashboard.html")


@app.route("/report")
def report_page():
    return send_from_directory(TEMPLATES, "report.html")


# --------------------------------------------------------------------------- #
# workspace API
# --------------------------------------------------------------------------- #
@app.route("/api/workspaces", methods=["GET"])
def api_list_ws():
    return jsonify({"workspaces": runner.list_workspaces()})


@app.route("/api/workspaces", methods=["POST"])
def api_create_ws():
    name = (request.form.get("name") or (request.json or {}).get("name")
            if request.is_json else request.form.get("name"))
    res = runner.create_workspace(name or "")
    return jsonify(res), (200 if res.get("ok") else 400)


@app.route("/api/workspaces/<ws>", methods=["DELETE"])
def api_delete_ws(ws):
    res = runner.delete_workspace(ws)
    return jsonify(res), (200 if res.get("ok") else 400)


@app.route("/api/workspaces/<ws>/scan", methods=["POST"])
def api_scan(ws):
    if runner.safe_name(ws) is None or not os.path.isdir(runner.ws_dir(ws)):
        abort(404)
    up = request.files.get("file")
    if not up or not up.filename:
        return jsonify({"ok": False, "error": "no file uploaded"}), 400
    mode = request.form.get("mode", "nmap")
    fname = secure_filename(up.filename) or ("hosts.txt" if mode == "hosts" else "scan.gnmap")
    dest = os.path.join(runner.ws_dir(ws), "input", fname)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    up.save(dest)

    def flag(k):
        return request.form.get(k) in ("on", "true", "1", "yes")

    opts = {
        "creds": flag("creds"),
        "nuclei": request.form.get("nuclei", "on") in ("on", "true", "1", "yes"),
        "fuzz": request.form.get("fuzz", "on") in ("on", "true", "1", "yes"),
        "net": flag("net"),
        "interface": (request.form.get("interface") or "").strip(),
        "subnet": (request.form.get("subnet") or "").strip(),
        "ports": (request.form.get("ports") or "").strip(),
    }
    res = runner.start_scan(ws, dest, mode, opts)
    return jsonify(res), (200 if res.get("ok") else 400)


@app.route("/api/workspaces/<ws>/status", methods=["GET"])
def api_status(ws):
    if runner.safe_name(ws) is None or not os.path.isdir(runner.ws_dir(ws)):
        abort(404)
    m = runner.read_meta(ws)
    return jsonify({
        "state": m.get("state", "empty"),
        "phase": m.get("phase", ""),
        "progress": m.get("progress", {"done": 0, "total": 0}),
        "log_tail": m.get("log_tail", ""),
        "nmap_ran": m.get("nmap_ran", False),
        "error": m.get("error", ""),
        "updated": m.get("updated", 0),
    })


@app.route("/api/workspaces/<ws>/data", methods=["GET"])
def api_data(ws):
    if runner.safe_name(ws) is None or not os.path.isdir(runner.ws_dir(ws)):
        abort(404)
    return jsonify(runner.build_data(ws))


@app.route("/api/workspaces/<ws>/report.md", methods=["GET"])
def api_report_md(ws):
    if runner.safe_name(ws) is None:
        abort(404)
    md, _ = runner.report_paths(ws)
    if not md:
        abort(404)
    return send_file(md, mimetype="text/markdown", as_attachment=True,
                     download_name=f"{ws}-report.md")


@app.route("/api/workspaces/<ws>/findings.json", methods=["GET"])
def api_findings_json(ws):
    if runner.safe_name(ws) is None:
        abort(404)
    _, js = runner.report_paths(ws)
    if not js:
        abort(404)
    return send_file(js, mimetype="application/json", as_attachment=True,
                     download_name=f"{ws}-findings.json")


# --------------------------------------------------------------------------- #
# AI advisor (opt-in; bring-your-own API key — sent per-request, never stored)
# --------------------------------------------------------------------------- #
@app.route("/api/workspaces/<ws>/ai", methods=["POST"])
def api_ai(ws):
    if runner.safe_name(ws) is None or not os.path.isdir(runner.ws_dir(ws)):
        abort(404)
    body = request.get_json(silent=True) or {}
    opts = {
        "provider": (body.get("provider") or "").strip() or None,
        "model": (body.get("model") or "").strip() or None,
        "key": (body.get("key") or "").strip() or None,
        "base_url": (body.get("base_url") or "").strip() or None,
        "dry_run": bool(body.get("dry_run")),
    }
    res = runner.run_ai(ws, opts)
    return jsonify(res), (200 if res.get("ok") else 400)


@app.route("/api/workspaces/<ws>/ai", methods=["GET"])
def api_ai_get(ws):
    if runner.safe_name(ws) is None or not os.path.isdir(runner.ws_dir(ws)):
        abort(404)
    return jsonify(runner.load_ai(ws) or {"ok": False, "error": "no analysis yet"})


@app.route("/api/workspaces/<ws>/ai.md", methods=["GET"])
def api_ai_md(ws):
    if runner.safe_name(ws) is None:
        abort(404)
    p = runner.ai_md_path(ws)
    if not p:
        abort(404)
    return send_file(p, mimetype="text/markdown", as_attachment=True,
                     download_name=f"{ws}-ai-analysis.md")


def main():
    ap = argparse.ArgumentParser(description="netpentest web dashboard")
    ap.add_argument("--host", default="127.0.0.1",
                    help="bind address (default 127.0.0.1 — do not expose publicly)")
    ap.add_argument("--port", type=int, default=8650)
    ap.add_argument("--workspaces", help="workspaces directory (default <proj>/workspaces)")
    ap.add_argument("--debug", action="store_true")
    args = ap.parse_args()
    if args.workspaces:
        os.environ["NETPENTEST_WORKSPACES"] = os.path.abspath(args.workspaces)
    os.environ.setdefault("NETPENTEST_HOME", ROOT)
    os.environ.setdefault("NETPENTEST_TMP", os.path.join(ROOT, ".tmp"))
    os.makedirs(runner.workspaces_root(), exist_ok=True)
    banner = ("=" * 62 + f"\n NETRIK — see beyond the network\n"
              f"   URL         : http://{args.host}:{args.port}\n"
              f"   Workspaces  : {runner.workspaces_root()}\n"
              f"   Bind        : {args.host} "
              + ("(LOCALHOST ONLY — safe default)" if args.host == "127.0.0.1"
                 else "(!) exposed beyond localhost — ensure the network is trusted")
              + "\n" + "=" * 62)
    print(banner, flush=True)
    app.run(host=args.host, port=args.port, debug=args.debug, threaded=True)


if __name__ == "__main__":
    main()
