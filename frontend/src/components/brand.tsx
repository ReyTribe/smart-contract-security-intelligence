import Link from "next/link";

/** Onchain Guard AI mark: a lime block with a cut corner and a guard bar, readable at 16px. */
export function BrandMark({ size = 20 }: { size?: number }) {
  return (
    <svg viewBox="0 0 20 20" width={size} height={size} aria-hidden="true">
      <path d="M2 2h12l4 4v12H2Z" fill="var(--accent)" />
      <path d="M6 7.5h8M6 12.5h5" stroke="var(--accent-fg)" strokeWidth="1.8" strokeLinecap="square" />
    </svg>
  );
}

/** Logo link used by the site header and the workbench sidebar. */
export function BrandLink({ tag }: { tag?: string }) {
  return (
    <Link href="/" className="inline-flex items-center gap-2 rounded-md" aria-label="Onchain Guard AI home">
      <BrandMark />
      <span className="text-[0.9375rem] font-semibold tracking-tight whitespace-nowrap">
        Onchain Guard <span className="text-faint">AI</span>
      </span>
      {tag && <span className="rounded border border-line px-1 font-mono text-[0.625rem] tracking-wide text-faint uppercase">{tag}</span>}
    </Link>
  );
}
