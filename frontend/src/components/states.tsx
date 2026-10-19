import type { ReactNode } from "react";
import { IconAlert, IconRefresh } from "@/components/icons";

export function Skeleton({ className = "" }: { className?: string }) {
  return <div aria-hidden="true" className={`animate-pulse rounded-md bg-raised ${className}`} />;
}

/** Placeholder rows for a loading table or list. */
export function SkeletonRows({ rows = 5, label = "Loading" }: { rows?: number; label?: string }) {
  return (
    <div role="status" aria-label={label} aria-busy="true" className="space-y-2">
      {Array.from({ length: rows }, (_, i) => (
        <Skeleton key={i} className="h-9 w-full" />
      ))}
    </div>
  );
}

export function SkeletonTiles({ count = 4 }: { count?: number }) {
  return (
    <div role="status" aria-label="Loading" aria-busy="true" className="grid grid-cols-2 gap-3 lg:grid-cols-4">
      {Array.from({ length: count }, (_, i) => (
        <Skeleton key={i} className="h-20" />
      ))}
    </div>
  );
}

export function EmptyState({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="rounded-lg border border-dashed border-line-strong px-6 py-10 text-center">
      <p className="text-sm font-medium">{title}</p>
      {children && <div className="mx-auto mt-1.5 max-w-md text-sm text-muted">{children}</div>}
      {action && <div className="mt-4 flex justify-center">{action}</div>}
    </div>
  );
}

export function ErrorState({ title = "Could not load this data", error, onRetry }: { title?: string; error: string; onRetry?: () => void }) {
  const offline = /fetch|network|load failed/i.test(error);
  return (
    <div role="alert" className="tone-critical flex flex-col gap-3 rounded-lg border px-4 py-3 sm:flex-row sm:items-start">
      <IconAlert size={16} className="mt-0.5 shrink-0" />
      <div className="min-w-0 flex-1 text-sm">
        <p className="font-medium">{title}</p>
        <p className="mt-0.5 font-mono text-xs break-all opacity-90">{error}</p>
        {offline && (
          <p className="mt-1 text-xs opacity-90">
            Is the SCSI API running? <code className="font-mono">uvicorn scsi.web.api:app --port 8000</code>
          </p>
        )}
      </div>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="inline-flex h-7 shrink-0 items-center gap-1.5 self-start rounded-md border border-current px-2.5 text-xs font-medium hover:bg-black/10"
        >
          <IconRefresh size={13} /> Retry
        </button>
      )}
    </div>
  );
}

/** Standard three-way render for a useApi result. */
export function Loadable<T>({
  state,
  skeleton,
  errorTitle,
  children,
}: {
  state: { data?: T; error?: string; reload: () => void };
  skeleton?: ReactNode;
  errorTitle?: string;
  children: (data: T) => ReactNode;
}) {
  if (state.data !== undefined) return <>{children(state.data)}</>;
  if (state.error) return <ErrorState title={errorTitle} error={state.error} onRetry={state.reload} />;
  return <>{skeleton ?? <SkeletonRows />}</>;
}
