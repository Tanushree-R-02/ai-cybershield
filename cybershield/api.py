"""Local-only API. Every /api request needs the random token of this session."""
import html
import secrets
import time
from pathlib import Path

import psutil
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import system


class Folder(BaseModel):
    path: str = Field(min_length=1, max_length=1000)


class Proc(BaseModel):
    pid: int = Field(gt=0)
    created: float


class Url(BaseModel):
    url: str = Field(min_length=1, max_length=2000)


class Paths(BaseModel):
    paths: list[str] | None = None


HEADERS = {
    "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                               "object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
}


def report_html(incident, folder):
    e = html.escape
    when = lambda t: time.strftime("%d %b %Y %H:%M:%S", time.localtime(t))
    items = lambda xs: "".join(f"<li>{e(x)}</li>" for x in xs) or "<li>None</li>"
    rows = "".join(f"<tr><td>{when(t['ts'])}</td><td>{e(t['kind'])}</td><td>{e(t['text'])}</td></tr>"
                   for t in incident["timeline"])
    return (f"<!doctype html><meta charset=utf-8><title>Incident {e(incident['id'])}</title>"
            "<style>body{font:14px sans-serif;margin:40px}td{border:1px solid #ccc;padding:4px 10px}"
            "table{border-collapse:collapse}</style>"
            f"<h1>AI CyberShield incident {e(incident['id'])}</h1><p>Folder: {e(folder)}<br>"
            f"Started: {when(incident['started'])}<br>Risk score: {incident['score']}/100 "
            "(a prediction, not proof of an attack)</p>"
            f"<h2>Why it was flagged</h2><ul>{items(incident['reasons'].values())}</ul>"
            f"<h2>Affected files</h2><ul>{items(incident['affected'])}</ul>"
            f"<h2>New files</h2><ul>{items(incident['new'])}</ul><h2>Timeline</h2><table>{rows}</table>")


def create_app(shield, token, port, web_dir):
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    @app.middleware("http")
    async def guard(request: Request, call_next):
        # Host check blocks DNS rebinding; the token blocks other web pages and programs without it.
        if request.headers.get("host") not in hosts:
            return JSONResponse({"detail": "Bad host"}, 400)
        if request.url.path.startswith("/api/"):
            given = request.headers.get("x-shield-token", "")
            if not secrets.compare_digest(given.encode(), token.encode()):
                return JSONResponse({"detail": "Unauthorized"}, 401)
        response = await call_next(request)
        response.headers.update(HEADERS)
        return response

    def run(fn, *args):
        try:
            return fn(*args)
        except (ValueError, OSError, psutil.Error) as error:
            raise HTTPException(400, str(error))

    @app.get("/api/status")
    def status():
        incident = shield.incident
        checks = [
            {"name": "File monitoring", "ok": bool(shield.observer and shield.observer.is_alive())},
            {"name": "Anomaly model", "ok": shield.model is not None},
            {"name": "Encrypted backups", "ok": bool(shield.folder and shield.manifest)},
            {"name": "Decoy file in place", "ok": bool(shield.folder and (shield.folder / "!passwords_backup.txt").is_file())},
            {"name": "No open incident", "ok": not incident},
        ]
        return {"folder": str(shield.folder) if shield.folder else None, "incident": incident,
                "files": len(shield.manifest) if shield.folder else 0, "checks": checks,
                "health": round(100 * sum(c["ok"] for c in checks) / len(checks)),
                "learned": len(shield.store.get("samples", [])),
                "events": [{"ts": t, "kind": k, "text": r} for t, k, r in reversed(shield.recent[-50:])]}

    @app.post("/api/protect")
    def protect(body: Folder):
        run(shield.protect, body.path)
        return {"ok": True}

    @app.post("/api/demo")
    def demo():
        run(shield.make_demo)
        return {"ok": True}

    @app.post("/api/simulate")
    def simulate():
        run(shield.simulate)
        return {"ok": True}

    @app.post("/api/quarantine")
    def quarantine():
        return {"moved": run(shield.quarantine)}

    @app.get("/api/quarantine")
    def quarantine_list():
        return shield.store.get("quarantine", [])

    @app.post("/api/quarantine/{item_id}/release")
    def release(item_id: str):
        run(shield.release, item_id)
        return {"ok": True}

    @app.post("/api/recover")
    def recover(body: Paths):
        restored, failed = run(shield.recover, body.paths)
        return {"restored": restored, "failed": failed}

    @app.post("/api/resolve")
    def resolve():
        run(shield.resolve)
        return {"ok": True}

    @app.get("/api/history")
    def history():
        return {"incidents": list(reversed(shield.store.get("history", []))), "audit": shield.store.audit()}

    @app.get("/api/report", response_class=HTMLResponse)
    def report():
        if not shield.incident:
            raise HTTPException(404, "No open incident")
        return report_html(shield.incident, str(shield.folder))

    @app.get("/api/processes")
    def processes():
        return system.processes()

    @app.post("/api/processes/stop")
    def stop(body: Proc):
        name = run(system.stop_process, body.pid, body.created)
        shield.store.log("Process stopped by user", f"{name} ({body.pid})")
        return {"ok": True}

    @app.post("/api/trust")
    def trust(body: Proc):
        return run(lambda: system.trust(psutil.Process(body.pid).exe()))

    @app.get("/api/network")
    def network():
        return system.connections()

    @app.get("/api/privacy")
    def privacy():
        return system.privacy()

    @app.get("/api/logins")
    def logins():
        return system.failed_logins()

    @app.post("/api/url")
    def url(body: Url):
        return run(system.check_url, body.url)

    if Path(web_dir).is_dir():
        app.mount("/", StaticFiles(directory=web_dir, html=True), name="web")
    return app
