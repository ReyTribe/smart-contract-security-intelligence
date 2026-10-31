"use client";

import { useRouter } from "next/navigation";
import { useEffect, useMemo, useRef, useState } from "react";
import { IconSearch } from "@/components/icons";
import { api, type FamilySummary, type FindingRow, type Run } from "@/lib/api";
import { useFocusTrap } from "@/lib/use-focus-trap";

type Item = { group: string; label: string; hint?: string; href: string; keywords: string };

const PAGES: Item[] = [
  ["Overview", "/app"],
  ["Audits", "/audits"],
  ["New audit", "/audit/new"],
  ["Findings", "/findings"],
  ["Reports", "/reports"],
  ["Programs", "/programs"],
  ["Monitor", "/monitor"],
  ["Knowledge bank", "/knowledge"],
  ["Evaluations", "/evaluations"],
  ["System", "/system"],
  ["Settings", "/settings"],
].map(([label, href]) => ({ group: "Go to", label, href, keywords: label.toLowerCase() }));

type Loaded = { runs: Run[]; findings: FindingRow[]; families: FamilySummary[] };

/** Every word of the query must appear somewhere in the item; earlier label matches rank first. */
function rank(items: Item[], query: string) {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return items;
  return items
    .filter((i) => words.every((w) => i.keywords.includes(w)))
    .map((i) => ({ i, score: i.label.toLowerCase().indexOf(words[0]) }))
    .sort((a, b) => (a.score < 0 ? 999 : a.score) - (b.score < 0 ? 999 : b.score))
    .map((x) => x.i);
}

export function CommandPalette() {
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const dialog = useRef<HTMLDivElement>(null);
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const [data, setData] = useState<Loaded | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLUListElement>(null);

  useEffect(() => {
    const show = () => {
      setQuery("");
      setActive(0);
      setOpen(true);
    };
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        if (open) setOpen(false);
        else show();
      } else if (e.key === "/" && !open && !(e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement || e.target instanceof HTMLSelectElement)) {
        e.preventDefault();
        show();
      }
    };
    const onOpen = show;
    window.addEventListener("keydown", onKey);
    window.addEventListener("scsi:palette", onOpen);
    return () => {
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("scsi:palette", onOpen);
    };
  }, [open]);

  // Load searchable data each time the palette opens, so new runs and findings show up.
  useEffect(() => {
    if (!open) return;
    setTimeout(() => input.current?.focus(), 0);
    Promise.all([
      api<Run[]>("/api/runs").catch(() => []),
      api<FindingRow[]>("/api/findings").catch(() => []),
      api<FamilySummary[]>("/api/kb/families").catch(() => []),
    ]).then(([runs, findings, families]) => setData({ runs, findings, families }));
  }, [open]);

  const items = useMemo(() => {
    const all: Item[] = [...PAGES];
    for (const r of data?.runs ?? [])
      all.push({ group: "Audits", label: r.label, hint: r.kind === "evaluation" ? "evaluation" : r.status, href: `/audits/${encodeURIComponent(r.id)}`, keywords: `${r.label} ${r.id} ${r.origin}`.toLowerCase() });
    for (const f of data?.findings ?? [])
      if (f.tier !== "rejected")
        all.push({
          group: "Findings",
          label: `${f.id} ${f.title}`,
          hint: `${f.final_severity} · ${f.run_label}`,
          href: `/findings/${encodeURIComponent(f.run_id)}/${encodeURIComponent(f.id)}`,
          keywords: `${f.id} ${f.title} ${f.family} ${f.final_severity} ${f.run_label}`.toLowerCase(),
        });
    for (const fam of data?.families ?? [])
      all.push({ group: "Knowledge", label: fam.name, hint: `${fam.variants} variants`, href: `/knowledge/${fam.id}`, keywords: `${fam.name} ${fam.id} ${fam.scope}`.toLowerCase() });
    return all;
  }, [data]);

  const q = query.trim();
  const results = useMemo(() => {
    const ranked = rank(items, q);
    // Without a query show pages and recent audits only; with one, cap each group.
    const perGroup: Record<string, number> = {};
    return ranked.filter((i) => {
      if (!q && i.group !== "Go to" && i.group !== "Audits") return false;
      perGroup[i.group] = (perGroup[i.group] ?? 0) + 1;
      return perGroup[i.group] <= (q ? 8 : 6);
    });
  }, [items, q]);
  const searchKb: Item | null = q.length > 1 ? { group: "Knowledge", label: `Search the knowledge bank for “${q}”`, href: `/knowledge?q=${encodeURIComponent(q)}`, keywords: "" } : null;
  const shown = searchKb ? [...results, searchKb] : results;

  useEffect(() => {
    list.current?.querySelector(`[data-index="${active}"]`)?.scrollIntoView({ block: "nearest" });
  }, [active]);

  useFocusTrap(dialog, open);

  if (!open) return null;

  function go(item: Item | undefined) {
    if (!item) return;
    setOpen(false);
    router.push(item.href);
  }

  return (
    <div ref={dialog} className="fixed inset-0 z-[60] flex items-start justify-center px-4 pt-[12vh]" role="dialog" aria-modal="true" aria-label="Command palette">
      <button type="button" aria-label="Close" className="absolute inset-0 bg-black/50" onClick={() => setOpen(false)} />
      <div className="relative w-full max-w-xl overflow-hidden rounded-xl border border-line bg-surface shadow-2xl">
        <input
          ref={input}
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            setActive(0);
          }}
          onKeyDown={(e) => {
            if (e.key === "Escape") setOpen(false);
            else if (e.key === "ArrowDown") {
              e.preventDefault();
              setActive((a) => Math.min(a + 1, shown.length - 1));
            } else if (e.key === "ArrowUp") {
              e.preventDefault();
              setActive((a) => Math.max(a - 1, 0));
            } else if (e.key === "Enter") go(shown[active]);
          }}
          placeholder="Search audits, findings, vulnerability families, pages…"
          className="h-12 w-full border-b border-line bg-transparent px-4 text-sm placeholder:text-faint focus:outline-none"
          role="combobox"
          aria-expanded="true"
          aria-controls="palette-list"
          aria-activedescendant={shown.length > 0 ? `palette-${active}` : undefined}
        />
        <ul ref={list} id="palette-list" role="listbox" className="max-h-[50vh] overflow-y-auto py-1">
          {!data && <li className="px-4 py-3 text-sm text-faint">Loading…</li>}
          {data && shown.length === 0 && <li className="px-4 py-3 text-sm text-muted">No matches.</li>}
          {shown.map((item, i) => {
            const header = item.group !== shown[i - 1]?.group ? item.group : null;
            return (
              <li key={`${item.href}-${i}`} role="presentation">
                {header && <p className="px-4 pt-2 pb-1 text-[0.6875rem] font-medium tracking-wide text-faint uppercase">{header}</p>}
                <button
                  type="button"
                  id={`palette-${i}`}
                  data-index={i}
                  role="option"
                  aria-selected={i === active}
                  onMouseMove={() => setActive(i)}
                  onClick={() => go(item)}
                  className={`flex w-full items-center gap-3 px-4 py-2 text-left text-sm ${i === active ? "bg-accent-soft" : ""}`}
                >
                  <span className="min-w-0 flex-1 truncate">{item.label}</span>
                  {item.hint && <span className="shrink-0 text-xs text-faint">{item.hint}</span>}
                </button>
              </li>
            );
          })}
        </ul>
        <p className="flex gap-3 border-t border-line px-4 py-2 text-[0.6875rem] text-faint">
          <span><kbd className="font-mono">↑↓</kbd> move</span>
          <span><kbd className="font-mono">↵</kbd> open</span>
          <span><kbd className="font-mono">esc</kbd> close</span>
          <span className="ml-auto"><kbd className="font-mono">⌘K</kbd> or <kbd className="font-mono">/</kbd> anywhere</span>
        </p>
      </div>
    </div>
  );
}

/** Header button that opens the palette. */
export function PaletteButton() {
  const open = () => window.dispatchEvent(new Event("scsi:palette"));
  return (
    <>
      {/* Phones have no ⌘K or "/" key: an icon button opens the same search. */}
      <button
        type="button"
        onClick={open}
        className="inline-flex h-8 w-8 items-center justify-center rounded-md text-muted hover:bg-raised hover:text-fg md:hidden"
        aria-label="Search"
      >
        <IconSearch size={16} />
      </button>
      <button
        type="button"
        onClick={open}
        className="hidden h-8 items-center gap-2 rounded-md border border-line bg-surface px-2.5 text-xs text-faint transition-colors hover:border-line-strong hover:text-fg md:inline-flex"
        aria-label="Search (Command K)"
      >
        Search…
        <kbd className="rounded border border-line px-1 font-mono text-[0.625rem]">⌘K</kbd>
      </button>
    </>
  );
}
