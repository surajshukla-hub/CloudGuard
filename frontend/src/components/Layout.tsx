import { NavLink, Outlet } from "react-router-dom";
import { useAuth } from "../lib/auth";

const NAV = [
  { to: "/", label: "Overview", end: true },
  { to: "/servers", label: "Servers", end: false },
  { to: "/security", label: "Security", end: false },
  { to: "/events", label: "Events", end: false },
  { to: "/alerts", label: "Alerts", end: false },
];

export function Layout() {
  const { user, logout } = useAuth();
  return (
    <div className="flex min-h-screen flex-col md:flex-row">
      <aside className="flex shrink-0 flex-col bg-slate-900 text-slate-300 md:w-56">
        <div className="flex items-center gap-2 px-5 py-4">
          <img src="/favicon.svg" alt="" className="h-6 w-6" />
          <span className="text-base font-semibold text-white">CloudGuard</span>
        </div>
        <nav className="flex gap-1 overflow-x-auto px-3 pb-3 md:flex-col md:pb-0">
          {NAV.map((n) => (
            <NavLink
              key={n.to}
              to={n.to}
              end={n.end}
              className={({ isActive }) =>
                `rounded-md px-3 py-2 text-sm ${isActive ? "bg-slate-800 font-medium text-white" : "hover:bg-slate-800/60 hover:text-white"}`
              }
            >
              {n.label}
            </NavLink>
          ))}
        </nav>
        <div className="mt-auto hidden border-t border-slate-800 px-5 py-4 text-sm md:block">
          <div className="text-white">{user?.username}</div>
          <div className="text-xs capitalize text-slate-400">{user?.role}</div>
          <button onClick={() => void logout()} className="mt-3 text-xs text-slate-400 hover:text-white">
            Sign out
          </button>
        </div>
      </aside>
      <main className="min-w-0 flex-1 p-4 md:p-8">
        <div className="mb-4 flex justify-end md:hidden">
          <button onClick={() => void logout()} className="text-xs text-slate-500">
            Sign out ({user?.username})
          </button>
        </div>
        <Outlet />
      </main>
    </div>
  );
}
