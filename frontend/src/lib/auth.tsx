import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { api, setCsrfToken, UNAUTHORIZED_EVENT, type User } from "./api";

interface SessionResponse {
  user: User;
  csrf_token: string;
}

interface AuthState {
  user: User | null;
  ready: boolean;
  isAdmin: boolean;
  login: (username: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [ready, setReady] = useState(false);

  const apply = useCallback((s: SessionResponse | null) => {
    setCsrfToken(s?.csrf_token ?? null);
    setUser(s?.user ?? null);
  }, []);

  useEffect(() => {
    api<SessionResponse>("/auth/me")
      .then(apply)
      .catch(() => apply(null))
      .finally(() => setReady(true));
    const onUnauthorized = () => apply(null);
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
    return () => window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
  }, [apply]);

  const login = useCallback(
    async (username: string, password: string) => {
      apply(await api<SessionResponse>("/auth/login", { method: "POST", body: { username, password } }));
    },
    [apply],
  );

  const logout = useCallback(async () => {
    try {
      await api("/auth/logout", { method: "POST" });
    } finally {
      apply(null);
    }
  }, [apply]);

  return (
    <AuthContext.Provider value={{ user, ready, isAdmin: user?.role === "admin", login, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
