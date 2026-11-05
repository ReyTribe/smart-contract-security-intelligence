"""
HTTP API for the frontend.

    uvicorn scsi.web.api:app --reload --port 8000

Knowledge bank (read-only), targets (fetch from GitHub / chain / zip),
recon, and audit runs. Audits are executed by headless Claude Code
(`claude -p "/scsi-audit <path>"`) with a restricted tool allow-list;
everything else is local Python.

The routes live in scsi.web.routes (one module per area); this module
assembles the app: middleware, exception handlers and the routers.
"""

import os
import re
import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from scsi.web import jobs
from scsi.web.routes import evaluations, kb, monitor, programs, results, system, targets
from scsi.web.routes import jobs as job_routes
# Re-exported: tests and older callers import these from scsi.web.api.
from scsi.web.routes.common import accepted, _target_busy  # noqa: F401
from scsi.web.routes.results import run_events  # noqa: F401
from scsi.web.routes.targets import (  # noqa: F401
    AUDIT_DENY, AUDIT_TOOLS, LIMIT_RE, AuditRequest, _previous_scope, _refresh_report, _require_report,
    _scope_note, _warn_if_unverified, audit_permissions, dependency_sources, knowledge_mirror, run_audit,
)


def _resume_loop(stop: threading.Event) -> None:
    """Every minute: restart audits paused by the usage limit whose reset time has passed."""
    from scsi.web.routes.targets import resume_paused

    while not stop.wait(60):
        try:
            resume_paused()
        except Exception:  # never let a bad job file stop the loop
            pass


@asynccontextmanager
async def _lifespan(_: FastAPI):
    jobs.mark_interrupted()  # threads from a previous server process are gone
    stop = threading.Event()
    threading.Thread(target=_resume_loop, args=(stop,), daemon=True, name="auto-resume").start()
    yield
    stop.set()
    jobs.stop_all()  # an audit must not keep writing after the server that owns its job is gone


app = FastAPI(title="SCSI", version="0.2.0", lifespan=_lifespan)


@app.exception_handler(jobs.JobConflict)
def _job_conflict(_: Request, exc: jobs.JobConflict) -> JSONResponse:
    return JSONResponse({"detail": str(exc)}, status_code=409)
# Browser origins allowed to call the API: any local origin (localhost, 127.0.0.1,
# any port) plus the comma-separated SCSI_CORS_ORIGINS for a deployed frontend.
CORS_ORIGINS = [o.strip() for o in os.environ.get("SCSI_CORS_ORIGINS", "").split(",") if o.strip()]
LOCAL_ORIGIN_RE = r"^https?://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$"
app.add_middleware(CORSMiddleware, allow_origins=CORS_ORIGINS, allow_origin_regex=LOCAL_ORIGIN_RE,
                   allow_methods=["*"], allow_headers=["*"])
# CORS only hides responses; it does not stop a page on another site from POSTing a form here (CSRF),
# and a rebound DNS name would talk to us as if it were same-origin. So: answer only to local Host
# names, and refuse state-changing requests whose Origin is not a local (or configured) UI.
ALLOWED_HOSTS = ["localhost", "127.0.0.1", "::1",
                 *[h.strip() for h in os.environ.get("SCSI_ALLOWED_HOSTS", "").split(",") if h.strip()]]
app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _trusted_origin(origin: str) -> bool:
    return origin in CORS_ORIGINS or re.match(LOCAL_ORIGIN_RE, origin) is not None


@app.middleware("http")
async def _refuse_cross_site_writes(request: Request, call_next):
    if request.method not in SAFE_METHODS:
        origin = request.headers.get("origin")
        cross_site = request.headers.get("sec-fetch-site") == "cross-site"
        if (origin is not None and not _trusted_origin(origin)) or (origin is None and cross_site):
            return JSONResponse({"detail": "cross-site request refused"}, status_code=403)
    return await call_next(request)


for module in (system, kb, evaluations, targets, results, job_routes, programs, monitor):
    app.include_router(module.router)
