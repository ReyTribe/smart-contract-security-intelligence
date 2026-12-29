import json
import io
import threading
import time
import zipfile

import pytest
from fastapi.testclient import TestClient

from scsi.targets import ingest
from scsi.web import api, jobs
from scsi.web.routes import results as result_routes, targets as target_routes


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "TARGETS_ROOT", tmp_path / "targets")
    monkeypatch.setattr(ingest, "LEGACY_TARGETS_ROOT", tmp_path / "legacy-targets")
    monkeypatch.setattr(jobs, "JOBS_ROOT", tmp_path / "jobs")
    return TestClient(api.app, base_url="http://127.0.0.1")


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


def _eval_run(tmp_path, monkeypatch):
    from scsi.web import runs

    monkeypatch.setattr(runs, "EVAL_ROOT", tmp_path / "eval")
    root = tmp_path / "eval" / "2099-01-demo" / "repo"
    audit = root / ".scsi-audit"
    (root / "src").mkdir(parents=True)
    (root / "src" / "Vault.sol").write_text("contract Vault {}")
    (audit / "hypotheses").mkdir(parents=True)
    (audit / "map").mkdir()
    (audit / "verdicts").mkdir()
    (audit / "pocs").mkdir()
    (audit / "audit-map.json").write_text('{"compiled": true, "contracts": []}')
    (audit / "map" / "vault.json").write_text("[]")
    (audit / "context.md").write_text("# context")
    (audit / "invariants.json").write_text("[]")
    hypothesis = {"id": "VLT-H1", "family": "vault-share-accounting", "variant": "VLT-01", "title": "Inflation",
                  "severity": "high", "confidence": "high", "locations": ["src/Vault.sol:1"], "description": "d",
                  "attack_path": ["a"], "preconditions": [], "impact": "loss", "poc_plan": "p",
                  "related_findings": [], "recommendation": "Seed the vault."}
    import json
    (audit / "hypotheses" / "vault-share-accounting.json").write_text(json.dumps([hypothesis]))
    (audit / "verdicts" / "batch-1.json").write_text(json.dumps([{"id": "VLT-H1", "verdict": "valid",
                                                                  "severity": "high", "reason": "r"}]))
    (audit / "pocs" / "VLT-H1.json").write_text(json.dumps({"id": "VLT-H1", "status": "confirmed",
                                                            "test": "test/scsi/VLT-H1.t.sol"}))
    return "eval-2099-01-demo"


def test_runs_pipeline_and_findings_are_derived_from_artifacts(client, tmp_path, monkeypatch):
    run_id = _eval_run(tmp_path, monkeypatch)
    listed = {r["id"]: r for r in client.get("/api/runs").json()}
    assert listed[run_id]["kind"] == "evaluation"
    assert listed[run_id]["ecosystem"] == "EVM / Solidity"
    assert listed[run_id]["verification"] == ["foundry-poc", "invariant-fuzz"]

    run = client.get(f"/api/runs/{run_id}").json()
    status = {stage["key"]: stage["status"] for stage in run["pipeline"]}
    assert status == {"ingest": "done", "recon": "done", "context": "done", "investigate": "done",
                      "fuzz": "skipped", "converge": "skipped", "falsify": "done", "prove": "done",
                      "report": "pending"}
    assert run["current_stage"] == "report" and run["tiers"] == {"confirmed": 1}
    assert run["report_ready"] is False and run["unexplained_entry_points"] == []
    assert run["audit_map"]["compiled"] is True

    rows = client.get("/api/findings").json()
    assert rows[0]["verification"] == "poc-confirmed" and rows[0]["discovery_stage"] == "investigate"
    assert rows[0]["recommendation"] == "Seed the vault." and rows[0]["run_id"] == run_id
    assert "**Recommendation:** Seed the vault." in client.get(f"/api/runs/{run_id}/report.md").text
    assert client.get(f"/api/runs/{run_id}/report.json").json()["findings"][0]["id"] == "VLT-H1"
    assert client.get("/api/runs/nope").status_code == 404


def test_cancel_and_exploit_and_system_endpoints(client):
    assert client.post("/api/jobs/nope/cancel").status_code == 404
    assert client.get("/api/kb/exploits/defihacklabs:1:none").status_code == 404
    system = client.get("/api/system").json()
    assert set(system) >= {"tools", "knowledge_bank", "cards", "jobs", "privacy"}
    from scsi.knowledge import heuristics
    assert system["cards"]["families"] == len(heuristics.available()) and system["cards"]["with_errors"] == []


def test_cancel_terminates_a_running_process(tmp_path, monkeypatch):
    import subprocess

    monkeypatch.setattr(jobs, "JOBS_ROOT", tmp_path / "jobs")

    def work(job):
        process = subprocess.Popen(["sleep", "30"])
        jobs.register_process(job.id, process)
        if process.wait() != 0:
            raise RuntimeError("exited")
        return {}

    job = jobs.start("audit", {}, work)
    deadline = time.time() + 5
    while not jobs.cancel(job.id) and time.time() < deadline:
        time.sleep(0.05)
    while jobs.load(job.id).status in {"queued", "running"} and time.time() < deadline + 5:
        time.sleep(0.05)
    assert jobs.load(job.id).status == "cancelled"


def test_cancel_stops_the_whole_process_group(tmp_path, monkeypatch):
    """Subagents and sandboxed tools are children of claude: cancelling must not orphan them."""
    import os
    import subprocess

    monkeypatch.setattr(jobs, "JOBS_ROOT", tmp_path / "jobs")
    child_pid = tmp_path / "child.pid"

    def work(job):
        process = subprocess.Popen(["sh", "-c", f"sleep 30 & echo $! > '{child_pid}'; wait"], start_new_session=True)
        jobs.register_process(job.id, process)
        if process.wait() != 0:
            raise RuntimeError("exited")
        return {}

    job = jobs.start("audit", {}, work)
    deadline = time.time() + 5
    while not child_pid.exists() and time.time() < deadline:
        time.sleep(0.05)
    assert jobs.cancel(job.id)
    while jobs.load(job.id).status in {"queued", "running"} and time.time() < deadline + 10:
        time.sleep(0.05)
    assert jobs.load(job.id).status == "cancelled"
    pid = int(child_pid.read_text())
    time.sleep(0.2)
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)  # the grandchild is gone too


def test_triage_status_is_recorded_with_history(client, tmp_path, monkeypatch):
    run_id = _eval_run(tmp_path, monkeypatch)
    url = f"/api/runs/{run_id}/findings/VLT-H1/triage"
    assert client.get(f"/api/runs/{run_id}/findings").json()[0]["triage"]["status"] == "open"
    assert client.post(url, json={"status": "acknowledged", "note": "fix in v2"}).status_code == 200
    entry = client.post(url, json={"status": "fixed", "note": "PR 12"}).json()
    assert entry["status"] == "fixed" and [h["status"] for h in entry["history"]] == ["acknowledged", "fixed"]
    assert client.get(f"/api/runs/{run_id}/findings").json()[0]["triage"]["note"] == "PR 12"
    assert client.post(url, json={"status": "maybe"}).status_code == 400
    assert client.post(f"/api/runs/{run_id}/findings/NOPE/triage", json={"status": "fixed"}).status_code == 404


def test_findings_carry_a_review_lane_and_a_recheck_can_be_requested(client, tmp_path, monkeypatch):
    run_id = _eval_run(tmp_path, monkeypatch)
    row = client.get(f"/api/runs/{run_id}/findings").json()[0]
    assert row["lane"] in {"submit", "recheck", "lead", "rejected"} and isinstance(row["recheck_reasons"], list)
    entry = client.post(f"/api/runs/{run_id}/findings/VLT-H1/recheck", json={"note": "check the router path"}).json()
    assert entry["note"] == "check the router path" and entry["done_at"] is None
    row = client.get(f"/api/runs/{run_id}/findings").json()[0]
    assert row["lane"] == "recheck" and row["recheck_reasons"][0].startswith("requested by a reviewer")
    assert client.post(f"/api/runs/{run_id}/findings/NOPE/recheck", json={}).status_code == 404


def test_cors_allows_any_local_origin(client):
    for origin in ("http://localhost:3000", "http://127.0.0.1:3100", "http://localhost:5173"):
        response = client.get("/api/health", headers={"Origin": origin})
        assert response.headers.get("access-control-allow-origin") == origin
    assert "access-control-allow-origin" not in client.get("/api/health", headers={"Origin": "https://evil.example"}).headers


def test_run_events_stream_a_state_event_on_every_artifact_change(client, tmp_path, monkeypatch):
    import asyncio
    import json

    run_id = _eval_run(tmp_path, monkeypatch)
    monkeypatch.setattr(result_routes, "EVENT_POLL_SECONDS", 0.01)  # read by the runs router

    async def two_events():
        stream = (await api.run_events(run_id)).body_iterator
        first = await anext(stream)
        audit = tmp_path / "eval" / "2099-01-demo" / "repo" / ".scsi-audit"
        (audit / "report.md").write_text("# report")
        second = await anext(stream)
        await stream.aclose()
        return first, second

    first, second = asyncio.run(two_events())
    state = [json.loads(e.split("data: ", 1)[1]) for e in (first, second)]
    assert first.startswith("event: state") and state[0]["fingerprint"] != state[1]["fingerprint"]
    assert {s["key"]: s["status"] for s in state[1]["stages"]}["report"] == "done"


def test_monitor_endpoints(client, tmp_path, monkeypatch):
    from scsi import monitor

    monkeypatch.setattr(monitor, "MONITOR_ROOT", tmp_path / "monitor")
    monkeypatch.setattr(monitor.Monitor.__init__, "__defaults__", (tmp_path / "monitor",))
    assert client.post("/api/monitor", json={"address": "0x123"}).status_code == 400
    added = client.post("/api/monitor", json={"address": "0x" + "4" * 40, "chain": "base", "label": "Pool"}).json()
    view = client.get("/api/monitor").json()
    assert view["watchlist"][0]["key"] == added["key"] and view["watchlist"][0]["state"] is None
    assert "mainnet" in view["chains"] and view["alerts"] == []
    assert client.delete(f"/api/monitor/{added['key']}").status_code == 200
    assert client.delete(f"/api/monitor/{added['key']}").status_code == 404


def test_assurance_links_fuzz_and_formal_results_to_invariants(client, tmp_path, monkeypatch):
    import json

    run_id = _eval_run(tmp_path, monkeypatch)
    audit = tmp_path / "eval" / "2099-01-demo" / "repo" / ".scsi-audit"
    (audit / "invariants.json").write_text(json.dumps([{"id": "INV-01", "statement": "solvent", "kind": "solvency"}]))
    (audit / "fuzz").mkdir()
    (audit / "fuzz" / "results.json").write_text(json.dumps([{"invariant": "INV-01", "status": "holds", "runs": 256}]))
    (audit / "formal").mkdir()
    (audit / "formal" / "results.json").write_text(json.dumps([
        {"tool": "halmos", "property": "check_INV_01", "status": "proved", "invariant": "INV-01"},
        {"tool": "echidna", "property": "echidna_x", "status": "passed", "invariant": None}]))
    (audit / "usage.json").write_text(json.dumps([{"stage": "investigate", "agent": "oracle", "tokens": 10,
                                                   "duration_ms": 5, "status": "completed"}]))
    data = client.get(f"/api/runs/{run_id}/assurance").json()
    [inv] = data["invariants"]
    assert inv["fuzz"]["status"] == "holds" and [f["tool"] for f in inv["formal"]] == ["halmos"]
    assert [r["property"] for r in data["unlinked_results"]] == ["echidna_x"]
    assert data["usage"]["summary"]["tokens"] == 10 and data["impact"] is None and data["workspace"] is False
    assert data["coverage"]["entry_points"] == 0


def test_verify_impact_and_reaudit_validate_their_inputs(client, tmp_path, monkeypatch):
    run_id = _eval_run(tmp_path, monkeypatch)
    assert client.post(f"/api/runs/{run_id}/verify", json={"tools": ["slither"]}).status_code == 400
    assert "workspace" in client.post(f"/api/runs/{run_id}/verify", json={}).json()["detail"]
    assert client.post(f"/api/runs/{run_id}/impact", json={"addresses": ["nope"]}).status_code == 400
    assert client.post(f"/api/runs/{run_id}/impact", json={"chain": "celo", "addresses": ["0x" + "1" * 40]}).status_code == 400
    assert client.post("/api/targets/missing/reaudit", json={}).status_code == 404


def test_kb_refresh_status_reports_the_queue(client, tmp_path, monkeypatch):
    import json

    from scsi.knowledge import refresh

    queue = tmp_path / "queue.json"
    queue.write_text(json.dumps({"updated_at": "2026-10-21", "pending": 0, "exploits": [{"uid": "a"}, {"uid": "b"}]}))
    monkeypatch.setattr(refresh, "QUEUE_PATH", queue)
    status = client.get("/api/kb/refresh").json()
    assert status == {"last_job": None, "queue": 2, "queue_updated_at": "2026-10-21"}


def test_move_checkout_follows_the_remote(tmp_path):
    import subprocess

    def git(cwd, *args):
        subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=cwd, check=True,
                       capture_output=True)

    origin = tmp_path / "origin"
    origin.mkdir()
    git(origin, "init", "-q", "-b", "main")
    (origin / "a.txt").write_text("1")
    git(origin, "add", ".")
    git(origin, "commit", "-qm", "one")
    git(tmp_path, "clone", "-q", str(origin), "clone")
    clone = tmp_path / "clone"
    first = ingest.git_head(clone)
    (origin / "a.txt").write_text("2")
    git(origin, "commit", "-qam", "two")
    head = ingest.move_checkout(clone)
    assert head != first and head == ingest.git_head(origin)
    assert ingest.move_checkout(clone, first) == first
    assert ingest.move_checkout(clone, "main") == head


def test_estimate_reports_what_past_audits_cost(client, tmp_path, monkeypatch):
    import json

    _eval_run(tmp_path, monkeypatch)
    assert client.get("/api/estimate").json() == {"runs": 0}
    audit = tmp_path / "eval" / "2099-01-demo" / "repo" / ".scsi-audit"
    (audit / "audit-map.json").write_text(json.dumps({"compiled": True, "contracts": [], "lines_of_code": 1000}))
    (audit / "usage.json").write_text(json.dumps([{"stage": "investigate", "agent": "a", "tokens": 2_000_000,
                                                   "duration_ms": 3_600_000, "status": "completed"}]))
    assert client.get("/api/estimate").json() == {"runs": 1, "tokens": 2_000_000, "tokens_range": [2_000_000, 2_000_000],
                                                 "agent_hours": 1.0, "lines_of_code_range": [1000, 1000]}


def test_source_endpoint_serves_project_files_only(client, tmp_path, monkeypatch):
    run_id = _eval_run(tmp_path, monkeypatch)
    root = tmp_path / "eval" / "2099-01-demo" / "repo"
    (root / ".env").write_text("SECRET=1")
    (tmp_path / "outside.sol").write_text("contract X {}")
    ok = client.get(f"/api/runs/{run_id}/source", params={"path": "src/Vault.sol"}).json()
    assert ok == {"path": "src/Vault.sol", "text": "contract Vault {}", "lines": 1}
    for bad in ["../../outside.sol", ".env", "src/missing.sol", "/etc/passwd", "src"]:
        assert client.get(f"/api/runs/{run_id}/source", params={"path": bad}).status_code == 404, bad


def test_settings_validate_persist_and_limit_audits(client, tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "SCSI_HOME", tmp_path / "home")
    data = client.get("/api/settings").json()
    assert data["settings"]["max_concurrent_audits"] == 1 and data["settings"]["default_chain"] == "mainnet"
    assert all(set(v) == {"set", "use"} for v in data["integrations"].values())    # presence only, never values
    assert {"name": "mainnet", "rpc_override": False, "funds_at_risk": True} in data["chains"]
    assert client.put("/api/settings", json={"default_chain": "atlantis"}).status_code == 400
    assert client.put("/api/settings", json={"max_concurrent_audits": 9}).status_code == 400
    assert client.put("/api/settings", json={"max_concurrent_audits": True}).status_code == 400
    assert client.put("/api/settings", json={"nope": 1}).status_code == 400
    saved = client.put("/api/settings", json={"default_chain": "base", "auto_price_funds": False}).json()["settings"]
    assert saved["default_chain"] == "base" and saved["auto_price_funds"] is False
    assert client.get("/api/settings").json()["settings"]["default_chain"] == "base"

    jobs.JOBS_ROOT.mkdir(parents=True, exist_ok=True)
    busy = jobs.Job(id="audit-busy", kind="audit", status="running", created_at="2026-01-01T00:00:00", params={},
                    target_id="x")
    (jobs.JOBS_ROOT / "audit-busy.json").write_text(json.dumps(busy.__dict__))
    active = [busy]
    assert "limit is 1" in api._target_busy("other", audit=True)(active)       # capacity reached
    assert "still running on this target" in api._target_busy("x")(active)     # same target, any writer
    assert api._target_busy("other")(active) is None                           # recon elsewhere is fine
    with pytest.raises(jobs.JobConflict):
        jobs.start("recon", {}, lambda job: {}, target_id="x", conflict=api._target_busy("x"))
    (jobs.JOBS_ROOT / "broken.json").write_text("{not json")                   # one bad file never breaks lists
    assert [j.id for j in jobs.list_jobs()] == ["audit-busy"]


def test_bounty_program_scope_submission_lifecycle(client, tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "SCSI_HOME", tmp_path / "home")
    run_id = _eval_run(tmp_path, monkeypatch)
    base = {"name": "Demo bounty", "platform": "immunefi", "url": "https://immunefi.com/bounty/demo",
            "authorization_note": "public bounty, rules read", "out_of_scope": ["front-running"],
            "assets": [{"kind": "address", "value": "0x" + "a" * 40, "chain": "mainnet"}]}
    assert "authorized" in client.post("/api/programs", json=base).json()["detail"]
    assert client.post("/api/programs", json=base | {"authorized": True, "platform": "myspace"}).status_code == 400
    assert client.post("/api/programs", json=base | {"authorized": True, "assets": [{"kind": "address", "value": "0x12"}]}).status_code == 400
    program = client.post("/api/programs", json=base | {"authorized": True}).json()
    pid, asset = program["id"], program["assets"][0]
    assert client.post(f"/api/programs/{pid}/assets", json={"kind": "address", "value": "0x" + "A" * 40, "chain": "mainnet"}).status_code == 400
    gh = client.post(f"/api/programs/{pid}/assets", json={"kind": "github", "value": "https://github.com/o/r"}).json()
    assert client.delete(f"/api/programs/{pid}/assets/{gh['id']}").json() == {"removed": gh["id"]}

    draft = {"run_id": run_id, "finding_id": "VLT-H1"}
    assert "not linked" in client.post(f"/api/programs/{pid}/submissions", json=draft).json()["detail"]
    client.post(f"/api/programs/{pid}/assets/{asset['id']}/runs", json={"run_id": run_id})
    detail = client.get(f"/api/programs/{pid}").json()
    assert detail["assets"][0]["run_details"][0]["id"] == run_id
    sub = client.post(f"/api/programs/{pid}/submissions", json=draft).json()
    assert sub["status"] == "draft" and sub["severity"] == "high" and sub["snapshot"]["poc"]["status"] == "confirmed"
    assert "already has submission" in client.post(f"/api/programs/{pid}/submissions", json=draft).json()["detail"]

    url = f"/api/programs/{pid}/submissions/{sub['id']}"
    assert client.patch(url, json={"status": "paid"}).status_code == 400            # draft -> paid is not a move
    assert client.patch(url, json={"severity": "critical"}).json()["severity"] == "critical"
    assert client.patch(url, json={"impact": "Hacked the planet"}).status_code == 400  # not a v2.3 impact
    theft = "Direct theft of any user funds, whether at-rest or in-motion, other than unclaimed yield"
    assert client.patch(url, json={"impact": theft}).json()["impact"] == theft
    check = client.get(f"{url}/check").json()
    assert check["blockers"] == [] and check["platform"] == "Immunefi" and theft in check["impacts"]["critical"]
    assert any("fork" in rule for rule in check["rules"])
    assert client.patch(url, json={"severity": "high"}).status_code == 200            # theft is Critical on v2.3
    assert any("is critical on the v2.3 scale" in b for b in client.get(f"{url}/check").json()["blockers"])
    client.patch(url, json={"severity": "critical"})
    assert client.patch(url, json={"status": "submitted", "platform_ref": "IMM-123", "note": "sent"}).json()["status"] == "submitted"
    assert client.patch(url, json={"severity": "low"}).status_code == 400          # frozen after submission
    final = client.patch(url, json={"status": "accepted", "note": "triaged"}).json()
    assert [h["status"] for h in final["history"]] == ["draft", "submitted", "accepted"]
    text = client.get(f"{url}/report.md").text
    assert text.startswith("# Inflation") and "**Severity:** Critical" in text and "test/scsi/VLT-H1.t.sol" in text
    assert f"**Impact:** {theft}" in text and "## Brief/Intro" in text and "## Proof of Concept" in text
    found = client.get("/api/submissions", params={"run_id": run_id, "finding_id": "VLT-H1"}).json()
    assert [(f["program_name"], f["status"]) for f in found] == [("Demo bounty", "accepted")]
    assert client.patch(f"/api/programs/{pid}", json={"status": "closed"}).json()["status"] == "closed"
    assert client.get("/api/programs/prg-zzzz").status_code == 404
    assert client.delete(f"/api/programs/{pid}").json() == {"deleted": pid}
    assert client.get(f"/api/programs/{pid}").status_code == 404 and client.delete(f"/api/programs/{pid}").status_code == 404


def test_report_is_refreshed_when_pocs_finish_after_it(tmp_path, monkeypatch):
    import os
    from scsi.web import api as web_api

    root = tmp_path / "proj"
    audit = root / ".scsi-audit"
    (audit / "pocs").mkdir(parents=True)
    (audit / "report.md").write_text("stale")
    os.utime(audit / "report.md", (1, 1))
    (audit / "pocs" / "X-H1.json").write_text("{}")
    target = ingest.Target(id="t", kind="upload", origin="x.zip", root=str(root), created_at="")
    monkeypatch.setattr("scsi.audit.report.full_report", lambda d, name: ("fresh", [], [1, 2], {}))
    logged = []
    job = type("J", (), {"log": lambda self, m: logged.append(m)})()

    web_api._refresh_report(job, target)
    assert (audit / "report.md").read_text() == "fresh" and "2 findings" in logged[0]

    logged.clear()
    (audit / "report.md").write_text("newest")  # now newer than every result: left alone
    web_api._refresh_report(job, target)
    assert (audit / "report.md").read_text() == "newest" and logged == []


def test_unverified_run_on_a_building_project_is_flagged(tmp_path):
    from scsi.web import api as web_api

    root = tmp_path / "proj"
    (root / ".scsi-audit").mkdir(parents=True)
    target = ingest.Target(id="t", kind="upload", origin="x.zip", root=str(root), created_at="", build_ok=True)
    logged = []
    job = type("J", (), {"log": lambda self, m: logged.append(m)})()
    web_api._warn_if_unverified(job, target, 0)
    assert logged and "TEXT-ONLY" in logged[0]
    logged.clear()
    (root / ".scsi-audit" / "pocs").mkdir()
    (root / ".scsi-audit" / "pocs" / "X-H1.json").write_text("{}")
    web_api._warn_if_unverified(job, target, 0)
    assert logged == []
    web_api._warn_if_unverified(job, target, time.time() + 60)   # an earlier run's PoCs do not count
    assert logged and "TEXT-ONLY" in logged[0]
    logged.clear()
    (root / ".scsi-audit" / "merged.json").write_text("[]")     # unless this run resumed one that hunted
    web_api._warn_if_unverified(job, target, time.time() + 60)
    assert logged == []
    with pytest.raises(RuntimeError):                            # nor does an earlier run's report
        (root / ".scsi-audit" / "report.md").write_text("old")
        web_api._require_report(target, time.time() + 60)


def test_other_sites_cannot_drive_the_local_api(client):
    """CSRF from any web page and DNS rebinding: only local hosts and the local UI may change state."""
    url = "/api/jobs/nope/cancel"
    assert client.post(url, headers={"Origin": "https://evil.example"}).status_code == 403
    assert client.post(url, headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403   # form post, no Origin
    assert client.post(url, headers={"Origin": "http://localhost:3000"}).status_code == 404  # the UI passes
    assert client.post(url).status_code == 404                                             # curl / CLI pass
    assert client.get("/api/health", headers={"Host": "rebound.evil.example"}).status_code == 400
    assert client.get("/api/health", headers={"Host": "127.0.0.1:8000"}).status_code == 200


def test_submission_layout_follows_the_platform():
    from scsi import bounty, platforms

    finding = {"description": "First paragraph.\n\nMore detail.", "impact": "Attacker drains the vault",
               "attack_path": ["deposit 1 wei", "donate"], "preconditions": ["empty vault"],
               "locations": ["src/Vault.sol:10"], "poc": {"status": "confirmed", "test": "test/scsi/X.t.sol"}}
    submission = bounty.Submission(id="s", run_id="r", finding_id="X", title="T", severity="high", status="draft",
                                   created_at="", snapshot=finding)
    for platform, heading in [("sherlock", "## Root Cause"), ("cantina", "## Likelihood Explanation"),
                              ("hackenproof", "### Steps to reproduce"), ("hats", "## Attack path")]:
        program = bounty.Program(id="p", name="P", platform=platform, url="", status="active", authorized=True,
                                 authorization_note="", created_at="")
        text = bounty.render_submission(program, submission, poc_source="contract X {}")
        assert heading in text and "contract X {}" in text and "forge test --match-path test/scsi/X.t.sol" in text
    assert platforms.readiness("code4rena", "medium", "confirmed")[0].startswith("Code4rena bounty pays high")
    assert "requires a runnable PoC" in platforms.readiness("immunefi", "low", None, "x")[0]
    assert platforms.suggest_impact("high", "funds frozen until admin acts") == "Temporary freezing of funds"


def test_auditors_read_knowledge_from_a_mirror_without_spaces(tmp_path, monkeypatch):
    """Claude Code refuses reads under a path with a space before "/", which the repo path has."""
    monkeypatch.setattr(ingest, "SCSI_HOME", tmp_path / "home")
    mirror = api.knowledge_mirror()
    assert (mirror / "knowledge" / "heuristics" / "fees.yaml").is_file() and " /" not in str(mirror)
    flags = api.audit_permissions(tmp_path / "target", mirror)
    assert f"Read(/{mirror.resolve()}/**)" in flags and f"Edit(/{mirror.resolve()}/**)" in flags
    assert flags.index(f"Edit(/{mirror.resolve()}/**)") > flags.index("--disallowedTools")  # read-only
    assert "Bash(scsi:*)" in flags and "Read" not in flags and "Edit" not in flags      # never unscoped


def test_web_tools_only_when_research_is_allowed(tmp_path):
    closed = api.audit_permissions(tmp_path / "target")
    deny = closed.index("--disallowedTools")
    assert {"WebSearch", "WebFetch"} <= set(closed[deny:])                  # held-out runs: denied outright
    opened = api.audit_permissions(tmp_path / "target", web=True)
    deny = opened.index("--disallowedTools")
    assert {"WebSearch", "WebFetch"} <= set(opened[:deny]) and "WebFetch(domain:audits.sherlock.xyz)" in opened[deny:]


def test_parallel_fuzz_stage_is_in_progress_not_skipped(tmp_path):
    from scsi.web import runs

    audit = tmp_path / "proj" / ".scsi-audit"
    (audit / "verdicts").mkdir(parents=True)
    (audit / "verdicts" / "batch-1.json").write_text("[]")
    run = runs.Run(id="r", kind="target", label="r", origin="x.zip", root=str(tmp_path / "proj"), created_at="",
                   ecosystem="evm", build_ok=True, verification=[])
    fuzz = lambda status: next(s for s in runs.pipeline(run, status) if s["key"] == "fuzz")["status"]  # noqa: E731
    assert fuzz("running") == "in_progress" and fuzz("done") == "skipped"


def test_audit_scope_is_validated_and_passed_to_the_orchestrator():
    from fastapi import HTTPException

    assert api._scope_note(None) == "" and api._scope_note(api.AuditRequest()) == ""
    note = api._scope_note(api.AuditRequest(scope=["kvm/vmhost", "kvm/executor"], focus="gas metering"))
    assert "kvm/vmhost, kvm/executor" in note and "Focus: gas metering" in note
    for bad in (["../etc"], ["kvm; rm -rf /"], ["/abs/path"]):
        with pytest.raises(HTTPException):
            api._scope_note(api.AuditRequest(scope=bad))


def test_toolchains_and_dependency_sources_are_available_to_auditors(tmp_path):
    deps = tmp_path / "gomod"
    deps.mkdir()
    flags = api.audit_permissions(tmp_path / "target", None, [deps])
    assert "Bash(go:*)" in flags and "Bash(cargo:*)" in flags
    assert f"Read(/{deps.resolve()}/**)" in flags and f"Edit(/{deps.resolve()}/**)" in flags[flags.index("--disallowedTools"):]


def test_rerun_without_body_keeps_the_previous_scope(client):
    jobs.JOBS_ROOT.mkdir(parents=True, exist_ok=True)
    old = jobs.Job(id="audit-old", kind="audit", status="failed", created_at="2026-01-01T00:00:00",
                   params={"scope": ["kvm/vmhost"], "focus": "gas"}, target_id="t1")
    old.save()
    again = api._previous_scope("t1")
    assert again.scope == ["kvm/vmhost"] and again.focus == "gas" and api._previous_scope("other") is None
    # routers are included lazily, so app.routes lists the routers; the route is on the targets router
    assert any(getattr(r, "original_router", None) is target_routes.router for r in api.app.routes)
    route = next(r for r in target_routes.router.routes if r.path == "/api/targets/{target_id}/audit")
    assert route.endpoint is api.run_audit


def test_cancel_stops_a_job_that_runs_sandboxed_tools_one_after_another(tmp_path, monkeypatch):
    """Verify runs Halmos then Echidna and survives a failing tool: a cancel must stop the current tool,
    stop the next one as it starts, and end the job as cancelled."""
    from scsi import sandbox

    monkeypatch.setattr(jobs, "JOBS_ROOT", tmp_path / "jobs")
    monkeypatch.setenv("SCSI_SANDBOX", "off")
    started = []

    def work(job):
        for _ in range(2):
            started.append(time.time())
            sandbox.run(["sleep", "30"], cwd=tmp_path)  # a killed tool returns a signal code, like a failed run
        return {}

    job = jobs.start("verify", {}, work, cancellable=True)
    deadline = time.time() + 5
    while not started and time.time() < deadline:
        time.sleep(0.05)
    time.sleep(0.2)
    assert jobs.cancel(job.id)
    while jobs.load(job.id).status in {"queued", "running"} and time.time() < deadline + 10:
        time.sleep(0.05)
    assert jobs.load(job.id).status == "cancelled"
    assert len(started) == 2 and time.time() - started[0] < 15


def test_a_job_without_a_process_is_only_cancellable_when_it_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr(jobs, "JOBS_ROOT", tmp_path / "jobs")
    release = threading.Event()

    def work(job):
        while not release.is_set() and not jobs.cancelled(job.id):
            time.sleep(0.02)
        return {}

    plain = jobs.start("impact", {}, work)
    polite = jobs.start("monitor", {}, work, cancellable=True)
    time.sleep(0.1)
    assert not jobs.cancel(plain.id)
    assert jobs.cancel(polite.id)
    release.set()
    deadline = time.time() + 5
    while {jobs.load(plain.id).status, jobs.load(polite.id).status} & {"queued", "running"} and time.time() < deadline:
        time.sleep(0.05)
    assert (jobs.load(plain.id).status, jobs.load(polite.id).status) == ("done", "cancelled")


def test_job_starts_answer_202_with_where_to_poll(client, tmp_path, monkeypatch):
    from scsi import monitor

    monkeypatch.setattr(monitor.Monitor, "check", lambda self, call=None, stop=None: [])  # no RPC in tests
    response = client.post("/api/monitor/check")
    assert response.status_code == 202
    job_id = response.json()["job_id"]
    assert response.headers["location"] == f"/api/jobs/{job_id}"
    assert _wait(client, job_id)["status"] == "done"


def test_usage_limit_pauses_and_resumes_after_the_reset(client, tmp_path, monkeypatch):
    from datetime import datetime, timezone

    from scsi.web.routes import targets as routes

    now = datetime(2026, 11, 5, 6, 0, tzinfo=timezone.utc)                  # 07:00 in Lagos
    assert routes.reset_time("You've hit your 5-hour limit · resets 8:50pm (Africa/Lagos)", now) \
        == "2026-11-05T19:50:00+00:00"
    assert routes.reset_time("resets 7am (Africa/Lagos)", now) == "2026-11-06T06:00:00+00:00"  # already passed today
    assert routes.reset_time("limit reached", now) is None
    # the weekly limit names a date; a year left out means the next such date
    assert routes.reset_time("You've hit your weekly limit · resets Jan 3, 2027 at 6pm (Africa/Lagos)", now) \
        == "2027-01-03T17:00:00+00:00"
    assert routes.reset_time("resets Jan 3 at 6pm (Africa/Lagos)", now) == "2027-01-03T17:00:00+00:00"
    assert routes.reset_time("resets Nov 5 at 6am (Africa/Lagos)", now) == "2027-11-05T05:00:00+00:00"

    def work(job):
        raise jobs.Paused("Claude usage limit reached (resets 8:50pm (Africa/Lagos))", "2026-11-05T19:50:00+00:00")

    job = jobs.start("audit", {}, work, target_id="t1")
    _wait(client, job.id)
    stored = jobs.load(job.id)
    assert stored.status == "paused" and stored.result == {"resume_at": "2026-11-05T19:50:00+00:00"}

    resumed = []
    monkeypatch.setattr(routes, "run_audit", lambda target_id: resumed.append(target_id)
                        or api.JSONResponse({"job_id": "audit-new"}))
    assert routes.resume_paused(datetime(2026, 11, 5, 19, 51, tzinfo=timezone.utc)) == []      # within the grace
    assert routes.resume_paused(datetime(2026, 11, 5, 19, 55, tzinfo=timezone.utc)) == ["audit-new"]
    assert resumed == ["t1"]


def test_a_paused_recheck_round_resumes_as_a_recheck_round(client, monkeypatch):
    from datetime import datetime, timezone

    from scsi.web.routes import targets as routes

    def work(job):
        raise jobs.Paused("Claude usage limit reached", "2026-11-05T19:50:00+00:00")

    for target_id in ("t-settled", "t-recheck"):
        _wait(client, jobs.start("audit", {"recheck": ["H-1"]}, work, target_id=target_id).id)

    def recheck(target_id):
        if target_id == "t-settled":
            raise routes.HTTPException(400, "the recheck queue is empty: every finding's signals agree")
        return api.JSONResponse({"job_id": "audit-recheck"})

    monkeypatch.setattr(routes, "run_audit", lambda target_id: pytest.fail("a recheck must not resume as a full audit"))
    monkeypatch.setattr(routes, "recheck_findings", recheck)
    # the settled target (older, so tried first) is skipped instead of blocking the other one
    assert routes.resume_paused(datetime(2026, 11, 5, 19, 55, tzinfo=timezone.utc)) == ["audit-recheck"]


def test_dropped_connections_are_recognised_as_temporary():
    from scsi.web.routes import targets as routes

    line = '{"type":"result","result":"API Error: Connection refused — a firewall or proxy may be blocking it (ECONNREFUSED)"}'
    assert routes.NETWORK_RE.search(line) and not routes.LIMIT_RE.search(line)
    assert routes.NETWORK_RE.search("API Error: Can't reach the API server — check your internet or DNS (ENOTFOUND)")
