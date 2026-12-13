import { vi } from "vitest";
import { render } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import type { ReactNode } from "react";
import { AuthProvider } from "../src/lib/auth";

export type Route = { method?: string; path: string | RegExp; status?: number; body: unknown };
export interface Call { method: string; url: string; headers: Record<string, string>; body: unknown }

/** Replace fetch with a tiny router of canned API responses. Every call is recorded. */
export function mockApi(routes: Route[]) {
  const calls: Call[] = [];
  const fn = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = String(input);
    const method = (init.method ?? "GET").toUpperCase();
    calls.push({ method, url, headers: (init.headers ?? {}) as Record<string, string>, body: init.body ? JSON.parse(String(init.body)) : undefined });
    const path = url.split("?")[0]!;
    const r = routes.find((x) => (x.method ?? "GET") === method && (typeof x.path === "string" ? x.path === path : x.path.test(path)));
    if (!r) return new Response(JSON.stringify({ error: { code: "not_found", message: `No mock for ${method} ${path}` } }), { status: 404 });
    return new Response(JSON.stringify(r.body), { status: r.status ?? 200, headers: { "content-type": "application/json" } });
  });
  vi.stubGlobal("fetch", fn);
  return calls;
}

export const ADMIN = { id: "u1", email: "admin@example.test", display_name: "Ada Admin", role: "admin", active: true, last_login_at: null };
export const VIEWER = { ...ADMIN, id: "u2", role: "viewer", display_name: "Vic Viewer" };

export function renderAt(ui: ReactNode, path = "/") {
  return render(<AuthProvider><MemoryRouter initialEntries={[path]}>{ui}</MemoryRouter></AuthProvider>);
}
