/** Horizontal bars with direct labels: one row per category, value right-aligned. */
export function Distribution({
  rows,
  total,
}: {
  rows: { key: string; label: string; value: number; bar: string; href?: string }[];
  total?: number;
}) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  const sum = total ?? rows.reduce((s, r) => s + r.value, 0);
  return (
    <ul className="space-y-2">
      {rows.map((r) => (
        <li key={r.key} className="grid grid-cols-[7.5rem_minmax(0,1fr)_3.5rem] items-center gap-3 text-sm">
          <span className="truncate text-muted">{r.label}</span>
          <span className="h-2 overflow-hidden rounded-sm bg-raised" aria-hidden="true">
            <span className={`block h-full rounded-sm ${r.bar}`} style={{ width: `${(r.value / max) * 100}%` }} />
          </span>
          <span className="num text-right font-mono text-xs">
            {r.value}
            <span className="text-faint"> {sum ? `${Math.round((r.value / sum) * 100)}%` : ""}</span>
          </span>
        </li>
      ))}
    </ul>
  );
}
