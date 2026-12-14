import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, get } from "./api";

type Q = Record<string, string | number | boolean | null | undefined>;

/** Load JSON from the API and expose loading, error and a reload function. */
export function useApi<T>(path: string | null, query?: Q, refreshMs?: number) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState<boolean>(!!path);
  const key = path ? `${path}?${JSON.stringify(query ?? {})}` : "";
  const seq = useRef(0);

  const load = useCallback(async (background = false) => {
    if (!path) return;
    const mine = ++seq.current;
    setLoading(true);
    try {
      const d = await get<T>(path, query, background);
      if (mine === seq.current) { setData(d); setError(null); }
    } catch (e) {
      if (mine === seq.current) setError(e instanceof ApiError ? e : new ApiError(0, "unknown", String(e)));
    } finally {
      if (mine === seq.current) setLoading(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);

  useEffect(() => { void load(); }, [load]);
  // Optional automatic refresh while the page is visible, e.g. to show a browser that has just connected.
  useEffect(() => {
    if (!refreshMs) return;
    const t = setInterval(() => { if (!document.hidden) void load(true); }, refreshMs);
    return () => clearInterval(t);
  }, [load, refreshMs]);
  return { data, error, loading, reload: useCallback(() => load(), [load]), setData };
}
