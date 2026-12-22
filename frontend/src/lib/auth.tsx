import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { ApiError, get, post, setUnauthorisedHandler } from "./api";

export type Role = "admin" | "analyst" | "viewer";
export interface User { id: string | null; email: string; display_name: string; role: Role; active: boolean; last_login_at: string | null }

interface AuthState {
  user: User | null;
  localAccess: boolean;
  status: "loading" | "signed_out" | "setup" | "local" | "signed_in" | "offline";
  signIn(email: string, password: string): Promise<void>;
  setUp(token: string, email: string, name: string, password: string): Promise<void>;
  createAdministrator(email: string, password: string): Promise<void>;
  signOut(): Promise<void>;
  refresh(): Promise<void>;
  can(role: Role): boolean;
}

const RANK: Record<Role, number> = { viewer: 1, analyst: 2, admin: 3 };
const Ctx = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [localAccess, setLocalAccess] = useState(false);
  const [status, setStatus] = useState<AuthState["status"]>("loading");
  const opening = useRef<Promise<unknown> | null>(null);

  const refresh = useCallback(async () => {
    try {
      if (window.location.pathname === "/local") {
        const token = new URLSearchParams(window.location.hash.slice(1)).get("token");
        if (token) {
          opening.current = post("/api/v1/auth/local-access", { setup_token: token });
          window.history.replaceState(null, "", "/");
        }
      }
      if (opening.current) {
        try { await opening.current; } finally { opening.current = null; }
      }
      const me = await get<{ user: User; local_access?: boolean }>("/api/v1/auth/me");
      setUser(me.user);
      setLocalAccess(me.local_access === true);
      setStatus("signed_in");
    } catch (e) {
      setUser(null);
      setLocalAccess(false);
      if (e instanceof ApiError && e.status === 0) { setStatus("offline"); return; }
      try {
        const s = await get<{ setup_required: boolean; local_console?: boolean }>("/api/v1/auth/setup-status");
        setStatus(!s.setup_required ? "signed_out" : s.local_console ? "local" : "setup");
      } catch {
        setStatus("offline");
      }
    }
  }, []);

  useEffect(() => {
    void refresh();
    // Asks the server again: without an administrator there is no account to sign in to.
    setUnauthorisedHandler(() => { setStatus("loading"); void refresh(); });
    return () => setUnauthorisedHandler(null);
  }, [refresh]);

  const signIn = async (email: string, password: string) => {
    const r = await post<{ user: User }>("/api/v1/auth/login", { email, password });
    setUser(r.user);
    setStatus("signed_in");
  };
  const setUp = async (setup_token: string, email: string, display_name: string, password: string) => {
    const r = await post<{ user: User }>("/api/v1/auth/setup", { setup_token, email, display_name, password });
    setUser(r.user);
    setStatus("signed_in");
  };

  const createAdministrator = async (email: string, password: string) => {
    const r = await post<{ user: User }>("/api/v1/auth/local-access/administrator", { email, password });
    setUser(r.user);
    setLocalAccess(false);
  };
  const signOut = async () => {
    setStatus("loading");
    try { await post("/api/v1/auth/logout"); } catch { /* session may already be gone */ }
    await refresh();
  };
  const can = (role: Role) => !!user && RANK[user.role] >= RANK[role];

  return <Ctx.Provider value={{ user, localAccess, status, signIn, setUp, createAdministrator, signOut, refresh, can }}>{children}</Ctx.Provider>;
}

export function useAuth(): AuthState {
  const v = useContext(Ctx);
  if (!v) throw new Error("useAuth outside AuthProvider");
  return v;
}
