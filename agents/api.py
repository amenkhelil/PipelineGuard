"""REST API interface for the PipelineGuard Multi-Agent system."""

import argparse
import hmac
import json
import logging
import os
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from typing import Optional
from agents.context import load_dotenv
from agents.orchestrator import TriageOrchestrator
from agents.schema import TriageRequest

logger = logging.getLogger("agents.api")
MAX_BODY_BYTES = 1024 * 1024
orchestrator: Optional[TriageOrchestrator] = None


def get_orchestrator() -> TriageOrchestrator:
    global orchestrator
    if orchestrator is None:
        orchestrator = TriageOrchestrator()
    return orchestrator


class AgentRequestHandler(BaseHTTPRequestHandler):
    """Handles HTTP requests for agent triage services."""

    REVIEW_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PipelineGuard</title>
<style>
:root{--bg:#f4f7fb;--card:#fff;--text:#172033;--muted:#667085;--line:#dfe5ee;--blue:#2563eb;--green:#16834b;--red:#c93645}
*{box-sizing:border-box}body{margin:0;color:var(--text);background:var(--bg);font:15px/1.5 system-ui,sans-serif}
main{max-width:1100px;margin:auto;padding:32px 20px}header{display:flex;justify-content:space-between;align-items:start;gap:16px;margin-bottom:26px}
h1{margin:0;font-size:30px}h2{font-size:18px;margin:0 0 12px}.muted{color:var(--muted)}
button,input{font:inherit}button{cursor:pointer}.toolbar{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
button,input{padding:9px 12px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--text)}
.status{display:flex;gap:8px;align-items:center;color:var(--muted)}.status i{width:9px;height:9px;border-radius:50%;background:#e2a72e}.status i.ok{background:#23a566}
.stats,.modules{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:28px}
.card{padding:16px;border:1px solid var(--line);border-radius:10px;background:var(--card)}
.stat-label{color:var(--muted);font-size:12px}.stat-value{margin-top:5px;font-size:24px;font-weight:700}
.module strong{display:block;margin-bottom:4px}.module span{color:var(--muted);font-size:13px}
.review{overflow:hidden;padding:0}.review-head{display:flex;justify-content:space-between;gap:12px;align-items:center;padding:16px;border-bottom:1px solid var(--line)}
#items{padding:0 16px}.item{display:grid;grid-template-columns:1fr auto;gap:16px;padding:17px 0;border-bottom:1px solid var(--line)}
.item:last-child{border-bottom:0}.item h3{margin:0 0 5px;font-size:15px}.item p{margin:0 0 8px;color:var(--muted)}
.badge{display:inline-block;margin-left:8px;padding:2px 7px;border-radius:10px;color:#fff;background:var(--blue);font-size:10px;text-transform:uppercase}
.meta{color:var(--muted);font-size:12px}.actions{display:flex;align-items:center;gap:7px}.approve{color:#fff;background:var(--green)}.reject{color:var(--red)}
.details{display:none;grid-column:1/-1;padding:12px;color:var(--muted);background:#f7f9fc;border-radius:7px;font-size:13px}.details.open{display:block}
.empty,.error{padding:28px;text-align:center;color:var(--muted)}.error{color:var(--red)}
@media(max-width:700px){header{display:block}.toolbar{margin-top:14px}.stats,.modules{grid-template-columns:repeat(2,1fr)}.item{display:block}.actions{margin-top:12px}.review-head{display:block}.review-head input{width:100%;margin-top:10px}}
</style>
</head>
<body><main>
<header><div><h1>PipelineGuard</h1><div class="muted">Secure delivery control center</div></div>
<div class="toolbar"><div class="status"><i id="health-dot"></i><span id="health-label">Checking service...</span></div><button id="refresh" type="button">Refresh</button></div></header>
<section class="stats">
<div class="card"><div class="stat-label">Pending review</div><div class="stat-value" id="pending-count">—</div></div>
<div class="card"><div class="stat-label">Agent service</div><div class="stat-value" id="ready-value">—</div><div class="muted" id="storage-value"></div></div>
<div class="card"><div class="stat-label">Security gates</div><div class="stat-value">4</div><div class="muted">Secrets, SAST, SCA, IaC</div></div>
<div class="card"><div class="stat-label">Deployment</div><div class="stat-value">K8s</div><div class="muted">Docker and Helm</div></div>
</section>
<h2>Framework capabilities</h2><section class="modules">
<div class="card module"><strong>CI</strong><span>Tests, linting and quality gates.</span></div>
<div class="card module"><strong>Security</strong><span>Normalized findings from scanners.</span></div>
<div class="card module"><strong>Deployment</strong><span>Container and Kubernetes delivery.</span></div>
<div class="card module"><strong>AI triage</strong><span>Diagnosis with human approval.</span></div>
</section>
<h2>Human review</h2><section class="card review">
<div class="review-head"><div><strong>Pending diagnoses</strong><div class="muted">Recommendations stay unpublished until approved.</div></div>
<input id="search" type="search" placeholder="Search..." aria-label="Search diagnoses"></div><div id="items"><div class="empty">Enter the API token to load the queue.</div></div>
</section>
</main>
<script>
const $=id=>document.getElementById(id), state={token:sessionStorage.getItem("pipelineguard-token")||"",items:[]};
const text=value=>String(value||"");
function message(value){const node=document.createElement("div");node.className="error";node.textContent=value;$("items").replaceChildren(node);}
async function json(path,options={}){const response=await fetch(path,options);if(!response.ok)throw Error(response.status===401?"Invalid API token.":"Service request failed.");return response.json();}
function render(){const root=$("items"),query=$("search").value.toLowerCase();root.replaceChildren();
 const items=state.items.filter(x=>(text(x.summary)+" "+text(x.root_cause)+" "+text(x.category)).toLowerCase().includes(query));
 if(!items.length){root.innerHTML='<div class="empty">No pending diagnosis.</div>';return;}
 items.forEach(item=>{const row=document.createElement("article");row.className="item";const body=document.createElement("div");
 const title=document.createElement("h3");title.textContent=text(item.summary);const badge=document.createElement("span");badge.className="badge";badge.textContent=text(item.category);title.append(badge);
 const cause=document.createElement("p");cause.textContent=text(item.root_cause);const meta=document.createElement("div");meta.className="meta";meta.textContent="Heuristic score "+Math.round(Number(item.confidence||0)*100)+"%" +(item.provider_used?" · "+text(item.provider_used):"")+" · "+text(item.id);
 const details=document.createElement("div");details.className="details";const fixLine=document.createElement("div");fixLine.textContent="Fix: "+text(item.suggested_fix)+" | Files: "+(item.files_to_inspect||[]).join(", ");details.appendChild(fixLine);if(item.proposed_patch){const patchPre=document.createElement("pre");patchPre.style.cssText="margin:8px 0 0;padding:8px;background:#f4f6f8;border-radius:4px;overflow-x:auto;font-size:12px;";patchPre.textContent=text(item.proposed_patch);details.appendChild(patchPre);}
 body.append(title,cause,meta,details);const actions=document.createElement("div");actions.className="actions";
 const more=document.createElement("button");more.textContent="Details";more.onclick=()=>details.classList.toggle("open");
 ["approve","reject"].forEach(action=>{const button=document.createElement("button");button.className=action;button.textContent=action[0].toUpperCase()+action.slice(1);button.onclick=()=>decide(item.id,action,actions);actions.append(button);});
 actions.prepend(more);row.append(body,actions);root.append(row);});}
async function load(){if(!state.token){state.token=prompt("PipelineGuard API token")||"";if(!state.token)return;sessionStorage.setItem("pipelineguard-token",state.token);}
 try{const health=await fetch("/api/v1/health"),ready=await fetch("/api/v1/ready"),readyData=await ready.json();
 $("health-dot").classList.toggle("ok",health.ok&&ready.ok);$("health-label").textContent=ready.ok?"Service ready":"Service unavailable";
 $("ready-value").textContent=ready.ok?"Ready":"Down";$("storage-value").textContent=text(readyData.storage);const data=await json("/api/v1/triage/pending",{headers:{Authorization:"Bearer "+state.token}});
 state.items=data.pending||[];$("pending-count").textContent=data.count;render();}catch(error){if(error.message.includes("token")){sessionStorage.removeItem("pipelineguard-token");state.token="";}message(error.message);}}
async function decide(id,action,actions){actions.querySelectorAll("button").forEach(button=>button.disabled=true);
 try{await json("/api/v1/triage/"+encodeURIComponent(id)+"/"+action,{method:"POST",headers:{Authorization:"Bearer "+state.token}});await load();}
 catch(error){message(error.message);}}
$("refresh").onclick=load;$("search").oninput=render;load();
</script></body></html>"""

    def _authorized(self) -> bool:
        expected = os.getenv("AGENT_API_TOKEN", "")
        provided = self.headers.get("Authorization", "")
        return bool(expected) and hmac.compare_digest(
            provided, f"Bearer {expected}"
        )

    def _require_auth(self) -> bool:
        if self._authorized():
            return True
        self._send_json(401, {"error": "Authentication required"})
        return False

    def _get_orchestrator_or_respond(self) -> Optional[TriageOrchestrator]:
        try:
            return get_orchestrator()
        except Exception:
            logger.exception("Unable to initialize triage storage for API request")
            self._send_json(503, {"error": "Triage storage unavailable"})
            return None

    def _send_json(self, status: int, data: dict):
        body = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> Optional[dict]:
        raw_length = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_length)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header") from exc
        if length < 0:
            raise ValueError("Invalid negative Content-Length header")
        if length > MAX_BODY_BYTES:
            raise ValueError("Request body exceeds maximum size")
        if length == 0:
            return None
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError("Invalid JSON payload") from exc
        if not isinstance(payload, dict):
            raise ValueError("Request body must be a JSON object")
        return payload

    def do_GET(self):
        path = self.path.split("?")[0].rstrip("/")

        if path == "/api/v1/health" or path == "/health":
            self._send_json(200, {
                "status": "healthy",
                "service": "pipelineguard-agents",
            })
        elif path == "/review":
            body = self.REVIEW_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/v1/ready" or path == "/ready":
            try:
                orch = get_orchestrator()
                ready = orch.store.health()
                storage = orch.store.backend
            except Exception:
                logger.exception("Unable to initialize triage storage for readiness check")
                ready = False
                storage = (
                    "postgresql"
                    if os.getenv("TRIAGE_DATABASE_URL", "").startswith(("postgresql://", "postgres://"))
                    else "sqlite"
                )
            self._send_json(200 if ready else 503, {
                "status": "ready" if ready else "not_ready",
                "service": "pipelineguard-agents",
                "storage": storage,
            })
        elif path == "/api/v1/triage/pending":
            if not self._require_auth():
                return
            orch = self._get_orchestrator_or_respond()
            if orch is None:
                return
            pending = [r.to_dict() for r in orch.list_pending()]
            self._send_json(200, {"pending": pending, "count": len(pending)})
        elif path.startswith("/api/v1/triage/"):
            if not self._require_auth():
                return
            triage_id = path.replace("/api/v1/triage/", "", 1)
            if not triage_id or "/" in triage_id:
                self._send_json(404, {"error": "Endpoint not found"})
                return
            orch = self._get_orchestrator_or_respond()
            if orch is None:
                return
            item = orch.get(triage_id)
            if item:
                self._send_json(200, item.to_dict())
            else:
                self._send_json(404, {"error": f"Triage record '{triage_id}' not found"})
        else:
            self._send_json(404, {"error": "Endpoint not found"})

    def do_POST(self):
        path = self.path.split("?")[0].rstrip("/")

        if path == "/api/v1/triage":
            if not self._require_auth():
                return
            try:
                payload = self._read_json()
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            if not payload or "category" not in payload:
                self._send_json(400, {"error": "Missing required field 'category'"})
                return

            raw_context = payload.get("context", {})
            if not isinstance(raw_context, dict):
                self._send_json(400, {"error": "Field 'context' must be a JSON object"})
                return

            orch = self._get_orchestrator_or_respond()
            if orch is None:
                return
            try:
                req = TriageRequest(
                    category=payload["category"],
                    context=raw_context,
                    run_id=str(payload.get("run_id", "")),
                )
                result = orch.triage(req)
                self._send_json(201, result.to_dict())
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})

        elif path.startswith("/api/v1/triage/") and path.endswith("/approve"):
            if not self._require_auth():
                return
            parts = path.split("/")
            triage_id = parts[4] if len(parts) == 6 else ""
            if not triage_id:
                self._send_json(404, {"error": "Endpoint not found"})
                return
            orch = self._get_orchestrator_or_respond()
            if orch is None:
                return
            res = orch.approve(triage_id, actor="api-user")
            if res:
                self._send_json(200, res.to_dict())
            elif orch.get(triage_id):
                self._send_json(409, {"error": "Triage record was already decided"})
            else:
                self._send_json(404, {"error": f"Triage record '{triage_id}' not found"})

        elif path.startswith("/api/v1/triage/") and path.endswith("/reject"):
            if not self._require_auth():
                return
            parts = path.split("/")
            triage_id = parts[4] if len(parts) == 6 else ""
            if not triage_id:
                self._send_json(404, {"error": "Endpoint not found"})
                return
            orch = self._get_orchestrator_or_respond()
            if orch is None:
                return
            res = orch.reject(triage_id, actor="api-user")
            if res:
                self._send_json(200, res.to_dict())
            elif orch.get(triage_id):
                self._send_json(409, {"error": "Triage record was already decided"})
            else:
                self._send_json(404, {"error": f"Triage record '{triage_id}' not found"})

        else:
            self._send_json(404, {"error": "Endpoint not found"})

    def log_message(self, format, *args):
        # Clean logging via Python logger instead of standard stderr
        logger.debug("%s - %s", self.address_string(), format % args)


def run_server(port: int = 8080, host: str = "127.0.0.1"):
    if not os.getenv("AGENT_API_TOKEN"):
        raise RuntimeError("Set AGENT_API_TOKEN before starting the review API")
    server_address = (host, port)
    httpd = ThreadingHTTPServer(server_address, AgentRequestHandler)
    print(f"PipelineGuard Agent Service listening on http://{host}:{port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


def main():
    load_dotenv()
    parser = argparse.ArgumentParser(description="PipelineGuard Agent Service")
    parser.add_argument("--port", type=int, default=8080, help="Server port (default: 8080)")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    args = parser.parse_args()

    run_server(port=args.port, host=args.host)


if __name__ == "__main__":
    main()
