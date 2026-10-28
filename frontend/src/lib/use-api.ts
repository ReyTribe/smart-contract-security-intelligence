"use client";

import { useCallback, useEffect, useState } from "react";
import { api } from "@/lib/api";

type Slot<T> = { key: string; data?: T; error?: string };

/** The resource a path names, without its query: `?v=`/`?e=` cache-busters change on every server
 * event, and treating those as a new resource blanked live pages back to their loading state. */
const resource = (path: string | null) => (path === null ? null : path.split("?")[0]);

/**
 * Fetch an API path on the client. Keeps the last data while reloading,
 * exposes `reload` for Retry buttons, and optionally polls every `intervalMs`.
 * Pass `null` to skip fetching.
 */
export function useApi<T>(path: string | null, intervalMs?: number) {
  const [nonce, setNonce] = useState(0);
  const [slot, setSlot] = useState<Slot<T> & { path: string | null }>({ key: "", path: null });
  const key = `${path}#${nonce}`;

  useEffect(() => {
    if (!path) return;
    let cancelled = false;
    api<T>(path)
      .then((data) => {
        if (!cancelled) setSlot({ key, path, data });
      })
      .catch((e: Error) => {
        if (!cancelled)
          setSlot((prev) => ({ key, path, error: e.message, data: resource(prev.path) === resource(path) ? prev.data : undefined }));
      });
    return () => {
      cancelled = true;
    };
  }, [path, key]);

  useEffect(() => {
    if (!path || !intervalMs) return;
    const timer = setInterval(() => setNonce((n) => n + 1), intervalMs);
    return () => clearInterval(timer);
  }, [path, intervalMs]);

  const reload = useCallback(() => setNonce((n) => n + 1), []);
  const samePath = resource(slot.path) === resource(path);
  return {
    data: samePath ? slot.data : undefined,
    error: samePath && slot.key === key ? slot.error : samePath && !slot.data ? slot.error : undefined,
    loading: !!path && slot.key !== key,
    reload,
  };
}
