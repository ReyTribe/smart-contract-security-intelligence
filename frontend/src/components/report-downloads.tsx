"use client";

import { useState } from "react";
import { Button } from "@/components/button";
import { IconDownload } from "@/components/icons";
import { API_BASE } from "@/lib/api";
import { downloadFile } from "@/lib/format";

export function ReportDownloads({ runId }: { runId: string }) {
  const [error, setError] = useState<string | null>(null);
  const base = `${API_BASE}/api/runs/${encodeURIComponent(runId)}`;
  const get = (ext: "md" | "json" | "pdf") => downloadFile(`${base}/report.${ext}`, `${runId}-report.${ext}`).catch((e: Error) => setError(e.message));
  return (
    <span className="inline-flex flex-wrap items-center gap-2">
      <Button variant="secondary" size="sm" onClick={() => get("md")}>
        <IconDownload size={13} /> .md
      </Button>
      <Button variant="secondary" size="sm" onClick={() => get("json")}>
        <IconDownload size={13} /> .json
      </Button>
      <Button variant="secondary" size="sm" onClick={() => get("pdf")} title="Printed by a local headless Chrome">
        <IconDownload size={13} /> .pdf
      </Button>
      {error && <span className="text-xs text-critical-fg">{error}</span>}
    </span>
  );
}

