import io
import time
import zipfile

import pytest
from fastapi.testclient import TestClient

from scsi.targets import ingest
from scsi.web import api, jobs


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "TARGETS_ROOT", tmp_path / "targets")
    monkeypatch.setattr(jobs, "JOBS_ROOT", tmp_path / "jobs")
    return TestClient(api.app)


def _wait(client, job_id, timeout=300):
    deadline = time.time() + timeout
    while time.time() < deadline:
        job = client.get(f"/api/jobs/{job_id}").json()
        if job["status"] not in {"queued", "running"}:
            return job
        time.sleep(0.2)
    raise AssertionError("job did not finish")


def test_health_and_knowledge_endpoints(client):
    assert client.get("/api/health").json()["ok"] is True
    assert client.get("/api/kb/stats").json()["findings"] == 0      # isolated empty bank
    families = client.get("/api/kb/families").json()
    assert {"id": "oracle", "has_cards": True} .items() <= next(f for f in families if f["id"] == "oracle").items()
    assert client.get("/api/kb/heuristics/oracle").json()["family"] == "oracle"
    assert client.get("/api/kb/heuristics/hygiene").status_code == 404
    assert client.get("/api/kb/search", params={"q": "oracle"}).json() == []


def test_create_target_validates_input(client):
    job = _wait(client, client.post("/api/targets", json={"source": "https://evil.example/x"}).json()["job_id"])
    assert job["status"] == "failed" and "github.com" in job["error"]
    assert client.post("/api/targets/upload", files={"file": ("x.txt", b"hi")}).status_code == 400


@pytest.mark.forge
def test_upload_then_recon(client):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("proj/foundry.toml", '[profile.default]\nsrc = "src"\n')
        archive.writestr("proj/src/Vault.sol", "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n"
                         "contract Vault { mapping(address => uint256) public shares;\n"
                         "  function deposit() external payable { shares[msg.sender] += msg.value; } }\n")
    upload = client.post("/api/targets/upload", files={"file": ("vault.zip", buffer.getvalue())}).json()
    job = _wait(client, upload["job_id"])
    assert job["status"] == "done" and job["result"]["build_ok"], job
    target_id = job["result"]["target_id"]

    assert [t["id"] for t in client.get("/api/targets").json()] == [target_id]
    recon_job = _wait(client, client.post(f"/api/targets/{target_id}/recon").json()["job_id"])
    assert recon_job["status"] == "done" and "native-eth" in recon_job["result"]["specialists"]
    target = client.get(f"/api/targets/{target_id}").json()
    assert target["audit"]["recon"] and target["audit_map"]["contracts"][0]["name"] == "Vault"
    assert client.get(f"/api/targets/{target_id}/results").json()["hypotheses"] == []


def test_evaluations_list_and_detail(client):
    items = client.get("/api/evaluations").json()
    assert items and {"slug", "found_any", "official_total"} <= set(items[0])
    detail = client.get(f"/api/evaluations/{items[0]['slug']}").json()
    assert detail["notes_markdown"].startswith("## ") and detail["report_markdown"]
    assert client.get("/api/evaluations/nope").status_code == 404
