"""Background jobs: status and cancellation."""

from dataclasses import asdict

from fastapi import APIRouter, HTTPException

from scsi.web import jobs

router = APIRouter()


@router.post("/api/jobs/{job_id}/cancel")
def cancel_job(job_id: str) -> dict:
    if jobs.load(job_id) is None:
        raise HTTPException(404, "job not found")
    if not jobs.cancel(job_id):
        raise HTTPException(409, "job is not running a cancellable process")
    return {"cancelled": True}


@router.get("/api/jobs/{job_id}")
def get_job(job_id: str) -> dict:
    job = jobs.load(job_id)
    if job is None:
        raise HTTPException(404, "job not found")
    return asdict(job) | {"log": job.tail()}
