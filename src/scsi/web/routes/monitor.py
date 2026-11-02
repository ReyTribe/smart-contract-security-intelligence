"""Live monitoring of deployed contracts."""

from dataclasses import asdict

from fastapi import APIRouter, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from scsi import monitor
from scsi.web import jobs
from scsi.web.routes.common import accepted

router = APIRouter()


# Live monitoring of deployed contracts -------------------------------------

class WatchRequest(BaseModel):
    address: str
    chain: str = "mainnet"
    label: str = ""


def _monitor_view() -> dict:
    mon = monitor.Monitor()
    state = mon.state()
    return {"chains": sorted(monitor.PUBLIC_RPC),
            "watchlist": [asdict(w) | {"key": w.key, "state": asdict(state[w.key]) if w.key in state else None}
                          for w in mon.watchlist()],
            "alerts": mon.alerts(100)}


@router.get("/api/monitor")
def get_monitor() -> dict:
    return _monitor_view()


@router.post("/api/monitor")
def add_watch(request: WatchRequest) -> dict:
    try:
        watch = monitor.Monitor().add(request.chain, request.address.strip(), request.label)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    return asdict(watch) | {"key": watch.key}


@router.delete("/api/monitor/{key}")
def remove_watch(key: str) -> dict:
    if not monitor.Monitor().remove(key):
        raise HTTPException(404, "not on the watchlist")
    return {"removed": key}


@router.post("/api/monitor/check")
def check_monitor() -> JSONResponse:
    """Check every watched contract now (a background job: RPC calls can be slow)."""
    def work(job: jobs.Job) -> dict:
        alerts = monitor.Monitor().check(stop=lambda: jobs.cancelled(job.id))
        for item in alerts:
            job.log(f"{item.severity} {item.watch}: {item.message}")
        return {"alerts": len(alerts)}
    return accepted(jobs.start("monitor", {}, work, cancellable=True))
