import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { ApiError, get, post, setUnauthorisedHandler } from "./api";

export type Role = "admin" | "analyst" | "viewer";
export interface User { id: string; email: string; display_name: string; role: Role; active: boolean; last_login_at: string | null }

interface AuthState {
  user: User | null;
  status: "loading" | "signed_out" | "setup" | "signed_in" | "offline";
  signIn(email: string, password: string): Promise<void>;
  setUp(token: string, email: string, name: string, password: string): Promise<void>;
  signOut(): Promise<void>;
  refresh(): Promise<void>;
  can(role: Role): boolean;
}

const RANK: Record<Role, number> = { viewer: 1, analyst: 2, admin: 3 };
const Ctx = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [status, setStatus] = useState<AuthState["status"]>("loading");

  const refresh = useCallback(async () => {
    try {
      const me = await get<{ user: User }>("/api/v1/auth/me");
      setUser(me.user);
      setStatus("signed_in");
    } catch (e) {
      setUser(null);
      if (e instanceof ApiError && e.status === 0) { setStatus("offline"); return; }
      try {
        const s = await get<{ setup_required: boolean }>("/api/v1/auth/setup-status");
        setStatus(s.setup_required ? "setup" : "signed_out");
      } catch {
        setStatus("offline");
      }
    }
  }, []);

  useEffect(() => {
    void refresh();
    setUnauthorisedHandler(() => { setUser(null); setStatus("signed_out"); });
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
  const signOut = async () => {
    try { await post("/api/v1/auth/logout"); } catch { /* session may already be gone */ }
    setUser(null);
    setStatus("signed_out");
  };
  const can = (role: Role) => !!user && RANK[user.role] >= RANK[role];

  return <Ctx.Provider value={{ user, status, signIn, setUp, signOut, refresh, can }}>{children}</Ctx.Provider>;
}

export function useAuth(): AuthState {
  const v = useContext(Ctx);
  if (!v) throw new Error("useAuth outside AuthProvider");
  return v;
}
