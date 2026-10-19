# Research dashboard: inspection and plan (2026-10-19)

## What exists

| Area | Current implementation |
|---|---|
| Frontend | Next.js 16 App Router, React 19, Tailwind 4, no component library; theme via CSS variables + `data-theme`; react-markdown for reports |
| Routes | Public: `/`, `/how-it-works`, `/evaluations`, `/evaluations/[slug]`, `/knowledge`, `/knowledge/[family]`. App: `/audit/new`, `/audits`, `/audits/[id]`. Redirects from `/new`, `/targets/*` |
| Backend | FastAPI `src/scsi/web/api.py`; background jobs are threads persisted to `data/jobs/<id>.json/.log` |
| Progress | Polling `GET /api/jobs/{id}` (status + log tail). No SSE/WebSocket. The audit job runs headless `claude -p "/scsi-audit"` and logs one line per stream event |
| Audit state | Files in `<target>/.scsi-audit/`: `audit-map.json` (recon), `map/*.json` + `system-map.md` (system map), `context.md` + `invariants.json`, `hypotheses/*.json`, `coverage/*.json`, `fuzz/results.json`, `merged.json`, `verdicts/*.json`, `pocs/*.json`, `report.md`. Tiers are computed by `scsi.audit.hypotheses.build_report` |
| Findings model | Hypothesis: id, family, variant, title, severity, confidence, locations, description, attack_path, preconditions, impact, poc_plan, related_findings, also_found_by + verdict + poc + derived tier / final severity / disputed / contested. No remediation field. |
| Knowledge API | stats, search (findings/exploits/checklist), finding detail, families, heuristic cards. Exploit detail is not exposed (404). |
| Evaluations | `docs/evaluations/index.json` (curated metrics) + README sections + report markdown |
| Tests | pytest (60) incl. API tests; frontend `npm run lint` + `next build` |

## Assessment of the requested redesign

The brief is sound: SCSI needs an operational workbench (sidebar app shell, live run workspace, cross-run findings explorer) next to the public site, and every number must come from real state. Adjustments:

- Keep the public site (landing, how it works, public evaluations) on its own top-nav layout and put the app under a sidebar shell; both share one token set so colors match.
- Palette: dark-first charcoal/navy surfaces, neutral text and borders, one blue for primary actions and active navigation, and semantic colors only for meaning (red critical, orange high, amber medium/warning, sky low, green verified). The current indigo accent becomes blue everywhere.
- Live updates: polling (already implemented) at 2-3 s while a job runs is sufficient; SSE is a later optimisation, not a prerequisite.
- Progress must be truthful: stage status is derived from which artifacts exist (and their timestamps), never from a percentage.
- Privacy statement must be corrected: audits run through Claude Code, so the source the agents read is processed by Anthropic's API under the user's account. The knowledge bank, builds, fuzzing and PoCs run locally.

## Backend gaps and what is added

| Gap | Change |
|---|---|
| No per-stage pipeline state | `GET /api/runs/{id}/pipeline`: 9 stages, each `pending / done / failed / running` from artifacts + job state, with artifact timestamps, counts (functions mapped, invariants, hypotheses, verdicts, PoCs) and unexplained entry points |
| No cross-run findings | `GET /api/findings`: all hypotheses of every run (targets and held-out evaluation runs) with tier, verification state, discovery stage, PoC status, run |
| No run abstraction covering evaluations | `GET /api/runs`: targets in `data/targets` + evaluation audit dirs in `data/eval`, each with kind, label, ecosystem, capabilities |
| No cancellation | `POST /api/jobs/{id}/cancel` terminates the audit subprocess; job status `cancelled` |
| No exploit detail | `GET /api/kb/exploits/{uid}` |
| No system health | `GET /api/system`: forge/claude availability and versions, knowledge-bank counts, card validation summary, running jobs |
| Ecosystem / verification capability | Targets report `ecosystem` (EVM/Solidity today) and `verification` methods actually available (`foundry-poc`, `invariant-fuzz` only when the forge build passes) |
| No remediation field | Optional `recommendation` on hypotheses (skill asks hunters for it; report renders it) |
| Report export | `GET /api/runs/{id}/report.md` and `report.json` |

Not added: PDF export (no reliable renderer yet), non-EVM workflows (no recon/PoC support yet; shown as unsupported rather than enabled).

## Page structure

Sidebar: Overview, Audits, New audit, Findings, Knowledge bank, Evaluations, Reports, System. The live workspace is the audit detail page (`/audits/[id]`), reached from Audits/Overview. Breadcrumbs on nested pages.

## Status (2026-10-19)

Implemented: app shell with sidebar (Overview `/app`, Audits, New audit, Findings,
Knowledge bank, Evaluations, Reports, System), live audit workspace with the
artifact-derived pipeline (stages without output while later stages have output
are shown as "skipped"), findings explorer and detail with audit trail, knowledge
search and item pages (findings and exploits), evaluation metric definitions,
report export, system health, corrected privacy copy. CORS origins are set with
`SCSI_CORS_ORIGINS` (default `http://localhost:3000`).

Also: PDF export via local headless Chrome (`scsi audit report --pdf`, `/api/runs/{id}/report.pdf`).

Open: live push (SSE) instead of polling; non-EVM verification
workflows; relative links inside exploit write-ups; `recommendation` is only
filled by audits run after 2026-10-19.
