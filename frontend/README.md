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

| Route | Page |
| --- | --- |
| `/` | Landing page with live knowledge-bank stats and latest evaluations |
| `/how-it-works` | The audit pipeline, stage by stage |
| `/audit/new` | Bring in a target (GitHub, on-chain address, zip) |
| `/audits`, `/audits/[id]` | Targets; build/recon/audit actions, findings, system map, report |
| `/knowledge`, `/knowledge/[family]` | Knowledge-bank search and heuristic cards per family |
| `/evaluations`, `/evaluations/[slug]` | Blind contest runs with notes and full report |

`/new` and `/targets/[id]` redirect to the new routes (see `next.config.ts`).

Theme tokens live in `src/app/globals.css`; the light/dark/system choice is stored in
`localStorage` under `scsi-theme`.
