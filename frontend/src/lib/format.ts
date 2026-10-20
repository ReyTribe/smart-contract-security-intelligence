/** Formatting helpers shared by the workbench. All times are shown in the viewer's locale. */

export function formatDateTime(iso: string | null | undefined) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString("en-GB", { year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" });
}

export function formatRelative(iso: string | null | undefined, now = Date.now()) {
  if (!iso) return "—";
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return iso;
  const s = Math.round((now - t) / 1000);
  if (s < 45) return "just now";
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 36) return `${h} h ago`;
  const d = Math.round(h / 24);
  if (d < 30) return `${d} d ago`;
  return formatDateTime(iso);
}

export function titleCase(value: string) {
  return value
    .replace(/[-_]/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

export function plural(n: number, word: string, many = `${word}s`) {
  return `${n.toLocaleString("en-US")} ${n === 1 ? word : many}`;
}

export const STAGE_TITLE: Record<string, string> = {
  ingest: "Ingest",
  recon: "Recon & system map",
  context: "Context & invariants",
  investigate: "Investigate",
  fuzz: "Fuzz invariants",
  converge: "Converge",
  falsify: "Falsify",
  prove: "Prove",
  report: "Report",
};

export const VERIFICATION_LABEL: Record<string, string> = {
  "foundry-poc": "Foundry PoC",
  "invariant-fuzz": "Invariant fuzzing",
  "native-test-poc": "Native test PoC (cargo, go, move, scarb)",
};

/** Save a fetched file with a proper filename (cross-origin `download` attributes are ignored). */
export async function downloadFile(url: string, filename: string) {
  const response = await fetch(url, { cache: "no-store" });
  if (!response.ok) throw new Error(`${response.status}: ${(await response.text()).slice(0, 200)}`);
  const blob = await response.blob();
  const href = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = href;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(href);
}
