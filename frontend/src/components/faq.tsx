import type { ReactNode } from "react";

export type FaqItem = { question: string; answer: ReactNode };

export function Faq({ items }: { items: FaqItem[] }) {
  return (
    <div className="divide-y divide-line border-y border-line">
      {items.map((item) => (
        <details key={item.question} className="group">
          <summary className="flex cursor-pointer items-center justify-between gap-4 py-5 text-left font-medium">
            {item.question}
            <svg
              viewBox="0 0 16 16"
              width="16"
              height="16"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
              aria-hidden="true"
              className="shrink-0 text-faint transition-transform group-open:rotate-45"
            >
              <path d="M8 3v10M3 8h10" strokeLinecap="round" />
            </svg>
          </summary>
          <div className="max-w-3xl pb-5 text-sm leading-relaxed text-muted">{item.answer}</div>
        </details>
      ))}
    </div>
  );
}
