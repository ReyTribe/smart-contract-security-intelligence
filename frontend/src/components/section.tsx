import type { ReactNode } from "react";

export function Container({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <div className={`mx-auto w-full max-w-6xl px-4 sm:px-6 ${className}`}>{children}</div>;
}

export function Eyebrow({ children }: { children: ReactNode }) {
  return <p className="font-mono text-xs tracking-wide text-accent-text uppercase">{children}</p>;
}

/** A landing/marketing section with an optional eyebrow, heading and intro. */
export function Section({
  id,
  eyebrow,
  title,
  description,
  actions,
  children,
  className = "",
  bordered = true,
}: {
  id?: string;
  eyebrow?: string;
  title?: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  children?: ReactNode;
  className?: string;
  bordered?: boolean;
}) {
  return (
    <section id={id} className={`${bordered ? "border-t border-line" : ""} py-16 sm:py-20 ${className}`}>
      <Container>
        {(eyebrow || title || description) && (
          <div className="mb-10 flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
            <div className="max-w-2xl">
              {eyebrow && <Eyebrow>{eyebrow}</Eyebrow>}
              {title && <h2 className="mt-2 text-2xl font-semibold tracking-tight sm:text-3xl">{title}</h2>}
              {description && <p className="mt-3 text-base leading-relaxed text-muted">{description}</p>}
            </div>
            {actions && <div className="shrink-0">{actions}</div>}
          </div>
        )}
        {children}
      </Container>
    </section>
  );
}

/** Header block for app pages (audits, knowledge, evaluations). */
export function PageHeader({
  eyebrow,
  title,
  description,
  actions,
  children,
}: {
  eyebrow?: ReactNode;
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div className="border-b border-line">
      <Container className="py-10 sm:py-12">
        <div className="flex flex-col gap-5 sm:flex-row sm:items-end sm:justify-between">
          <div className="min-w-0 max-w-3xl">
            {eyebrow && <div className="mb-2 text-sm text-muted">{eyebrow}</div>}
            <h1 className="text-2xl font-semibold tracking-tight break-words sm:text-3xl">{title}</h1>
            {description && <div className="mt-3 text-base leading-relaxed text-muted">{description}</div>}
          </div>
          {actions && <div className="flex shrink-0 flex-wrap gap-2">{actions}</div>}
        </div>
        {children}
      </Container>
    </div>
  );
}

export function PageBody({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <Container className={`py-8 sm:py-10 ${className}`}>{children}</Container>;
}
