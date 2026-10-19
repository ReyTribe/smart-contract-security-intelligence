# SCSI frontend

Web UI for SCSI (Smart Contract Security Intelligence): the product site, the audit workflow
(targets, recon, audit, findings, reports), the knowledge bank browser and published evaluations.

Next.js 16 (App Router), React 19, Tailwind CSS 4.

## Run

Start the API from the repository root first:

```bash
uvicorn scsi.web.api:app --port 8000
```

Then the frontend:

```bash
npm install
npm run dev        # http://localhost:3000
```

The UI calls the API at `NEXT_PUBLIC_API_BASE`, default `http://localhost:8000`:

```bash
NEXT_PUBLIC_API_BASE=http://127.0.0.1:9000 npm run dev
```

Other scripts: `npm run build`, `npm start`, `npm run lint`.

## Routes

Two route groups share one design-token set (`src/app/globals.css`, dark first):
`src/app/(site)` is the public site with the top nav, `src/app/(app)` is the
research workbench with the sidebar shell.

| Route | Page |
| --- | --- |
| `/` | Landing page with knowledge-bank counts and latest evaluations |
| `/how-it-works` | The audit pipeline, stage by stage |
| `/app` | Workbench overview: runs, findings, reports, evaluations, system health |
| `/audits` | All runs (fetched targets and held-out evaluation runs) |
| `/audits/[id]` | Run workspace: artifact-derived pipeline, job log + cancel, findings, system map, report (`?tab=`) |
| `/audit/new` | Bring in a target (GitHub, on-chain address, zip) |
| `/findings` | Findings explorer across runs; filters and sort live in the URL |
| `/findings/[run]/[id]` | Finding detail with audit trail |
| `/knowledge`, `/knowledge/[family]` | Knowledge-bank search (`?q=`) and heuristic cards per family |
| `/knowledge/item/[...uid]` | A past audit finding or a real exploit (with PoC code) |
| `/evaluations`, `/evaluations/[slug]` | Held-out evaluations with metric definitions |
| `/reports` | Runs with a report; .md / .json downloads |
| `/system` | Tool versions, card validation, knowledge-bank and job counts, privacy statement |

`/new` and `/targets/[id]` redirect to the new routes (see `next.config.ts`).

Theme tokens live in `src/app/globals.css`; the light/dark/system choice is stored in
`localStorage` under `scsi-theme`. The API only allows CORS from `http://localhost:3000`,
so run the UI on that port (or add your origin in `src/scsi/web/api.py`).
