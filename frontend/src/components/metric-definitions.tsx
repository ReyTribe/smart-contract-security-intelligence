/** Definitions of the evaluation metrics, shown wherever they are reported. */
export function MetricDefinitions() {
  const rows = [
    ["Discovery recall", "found_any / official_total", "Official issues raised by any hunter during the run, whatever tier they ended in."],
    ["Reported recall", "found_reported / official_total", "Official issues that ended in a reported tier (Confirmed or Likely)."],
    [
      "Reported precision vs official list",
      "found_reported / reported",
      "Share of reported findings that match an official issue. Valid issues that the judges did not list count against it, so this is a lower bound.",
    ],
    [
      "PoC-confirmed",
      "count",
      "Findings with a passing Foundry test. It shows those impacts are real; it is not a measure of accuracy or coverage.",
    ],
  ];
  return (
    <div className="rounded-lg border border-line bg-surface p-4">
      <h2 className="text-sm font-semibold">How these numbers are defined</h2>
      <p className="mt-1 text-xs text-faint">
        Held-out evaluations: each contest is excluded from the knowledge bank before the run. Numbers are curated by hand after comparing the report
        with the official findings.
      </p>
      <dl className="mt-3 grid gap-3 sm:grid-cols-2">
        {rows.map(([name, formula, text]) => (
          <div key={name} className="min-w-0">
            <dt className="text-sm font-medium">
              {name} <span className="ml-1 font-mono text-xs font-normal text-faint">{formula}</span>
            </dt>
            <dd className="mt-0.5 text-xs leading-relaxed text-muted">{text}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

export function pct(n: number, d: number) {
  return d ? `${Math.round((n / d) * 100)}%` : "—";
}
