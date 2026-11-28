"""
Recheck lane: nothing is dropped, doubtful findings get a second look.

Every merged hypothesis gets a lane on top of its report tier:

  submit    a PoC passed against unmodified code and nothing argues against it
  recheck   the signals disagree, or a reportable finding is not proven yet: the
            skill's recheck mode gives each one a fresh skeptic and a PoC attempt
  lead      low or informational: kept, listed for a human to look at
  rejected  refuted by a skeptic or a failed PoC, with the reason kept

Signals: the tier logic (skeptic verdicts, PoC results, consensus), the advisory
rankers when they exist (`triage-model.json` from `scsi learn score`, and
`validity-model.json` from the judged-validity noise filter), and human requests
(`recheck.json`, written by the web app or `scsi audit recheck --request`).
A recheck round is recorded in `recheck.json` so the same reason does not loop:
a finding that was rechecked and still has a reason is reported as "unresolved".
Nothing here changes a tier or a severity: only verdicts and PoCs do that.
"""

import json
from datetime import datetime, timezone
from pathlib import Path

from scsi.audit.hypotheses import SEVERITIES, Hypothesis

LANES = ("submit", "recheck", "lead", "rejected")
REPORTABLE = {"critical", "high", "medium"}
# The noise filter's probability that a judge would call the finding valid.
LIKELY_VALID = 0.6
UNLIKELY_VALID = 0.3


def _read(path: Path):
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return None


def _probabilities(data) -> dict[str, float]:
    """{id: probability} from either ranker's file: a list of items or an {id: p} map."""
    if not isinstance(data, dict):
        return {}
    items = data.get("hypotheses") or data.get("scores") or data.get("items")
    if isinstance(items, list):
        return {str(it["id"]): float(it["probability"]) for it in items
                if isinstance(it, dict) and "id" in it and isinstance(it.get("probability"), (int, float))}
    if isinstance(items, dict):
        return {str(k): float(v) for k, v in items.items() if isinstance(v, (int, float))}
    return {}


def load_state(audit_dir: Path) -> dict:
    state = _read(audit_dir / "recheck.json")
    state = state if isinstance(state, dict) else {}
    state.setdefault("requests", {})
    state.setdefault("rounds", [])
    return state


def save_state(audit_dir: Path, state: dict) -> None:
    path = audit_dir / "recheck.json"
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(state, indent=1) + "\n")
    tmp.replace(path)


def signals(audit_dir: Path) -> dict:
    triage = _read(audit_dir / "triage-model.json")
    return {
        "validity": _probabilities(_read(audit_dir / "validity-model.json")),
        "second_look": set((triage or {}).get("second_look") or []) if isinstance(triage, dict) else set(),
        "state": load_state(audit_dir),
    }


def _poc(h: Hypothesis) -> str:
    return (h.poc or {}).get("status", "not-attempted")


def _single_review(h: Hypothesis) -> bool:
    return bool(h.verdict) and "[second review:" not in str(h.verdict.get("reason", ""))


def reasons(h: Hypothesis, sig: dict) -> list[str]:
    """Why this finding needs another look; [] when the signals agree."""
    out = []
    p = sig["validity"].get(h.id)
    requested = sig["state"]["requests"].get(h.id)
    if requested and not requested.get("done_at"):
        out.append("requested by a reviewer" + (f": {requested['note']}" if requested.get("note") else ""))
    poc = _poc(h)
    if poc == "failed" and not requested:
        return out  # the attack was run and did not work: execution settles it
    if h.contested and poc != "confirmed":
        out.append(f"contested: a skeptic rejected it but {1 + len(h.also_found_by)} hunters agree")
    if h.severity_disputed:
        out.append(f"severity disputed: hunter said {h.severity}, skeptic graded {h.reviewed_severity}")
    if h.tier == "rejected" and poc != "failed" and SEVERITIES.index(h.severity) <= SEVERITIES.index("medium"):
        if p is not None and p >= LIKELY_VALID:
            out.append(f"rejected on review only, but the noise filter rates it likely valid ({p:.2f})")
        if h.id in sig["second_look"]:
            out.append("rejected on review only, but the triage ranker puts it on its second-look list")
    if h.tier == "informational" and h.id in sig["second_look"]:
        out.append("graded below Medium, but the triage ranker rates it likely real")
    if h.tier in {"likely", "confirmed"} and h.final_severity in REPORTABLE:
        if poc != "confirmed":
            out.append("not proven yet" + (": the PoC errored" if poc == "error" else ": no passing PoC"))
        if h.final_severity in {"critical", "high"} and _single_review(h):
            out.append(f"{h.final_severity} with a single skeptic review")
        if p is not None and p < UNLIKELY_VALID:
            out.append(f"the noise filter rates it unlikely valid ({p:.2f}): look for the reason a judge would reject it")
    return out


def lane(h: Hypothesis, why: list[str]) -> str:
    if why:
        return "recheck"
    if h.tier == "confirmed":
        return "submit"
    if h.tier == "rejected":
        return "rejected"
    return "lead"


def classify(audit_dir: Path, hypotheses: list[Hypothesis]) -> list[dict]:
    sig = signals(audit_dir)
    done = {hid for rnd in sig["state"]["rounds"] for hid in rnd.get("ids", [])}
    rows = []
    for h in hypotheses:
        why = reasons(h, sig)
        rows.append({"id": h.id, "title": h.title, "tier": h.tier, "severity": h.final_severity,
                     "lane": lane(h, why), "reasons": why, "rechecked": h.id in done,
                     "validity": sig["validity"].get(h.id)})
    return rows


def queue(rows: list[dict]) -> list[dict]:
    """Findings still waiting for a recheck round (rechecked ones keep their lane but are not re-queued,
    unless a reviewer asked again)."""
    return [r for r in rows if r["lane"] == "recheck"
            and (not r["rechecked"] or any(x.startswith("requested by a reviewer") for x in r["reasons"]))]


def request(audit_dir: Path, hid: str, note: str = "") -> dict:
    state = load_state(audit_dir)
    entry = {"note": note[:2000], "requested_at": datetime.now(timezone.utc).isoformat(), "done_at": None}
    state["requests"][hid] = entry
    save_state(audit_dir, state)
    return entry


def finish_round(audit_dir: Path, ids: list[str]) -> dict:
    """Record that a recheck round covered these ids (fresh skeptic + PoC attempt written)."""
    state = load_state(audit_dir)
    now = datetime.now(timezone.utc).isoformat()
    for hid in ids:
        if hid in state["requests"] and not state["requests"][hid].get("done_at"):
            state["requests"][hid]["done_at"] = now
    state["rounds"].append({"at": now, "ids": sorted(set(ids))})
    save_state(audit_dir, state)
    return state


def render(rows: list[dict]) -> str:
    """The recheck section of the report: lane counts, then each finding to recheck with its reasons."""
    counts = {name: sum(r["lane"] == name for r in rows) for name in LANES}
    lines = ["## Review lanes", "",
             "Nothing is dropped. Submit: proven. Recheck: signals disagree or not proven yet (a fresh skeptic and "
             "a PoC attempt). Lead: low or informational, kept for a human. Rejected: refuted, reason kept.", "",
             "| Lane | Count |", "|---|---|"]
    lines += [f"| {name.title()} | {counts[name]} |" for name in LANES]
    pending = [r for r in rows if r["lane"] == "recheck"]
    if pending:
        lines += ["", "**Recheck queue**", ""]
        for r in pending:
            state = "rechecked, still unresolved" if r["rechecked"] else "waiting"
            lines.append(f"- `{r['id']}` {r['title']} ({r['severity']}, {r['tier']}; {state}): " + "; ".join(r["reasons"]))
    return "\n".join(lines) + "\n"
