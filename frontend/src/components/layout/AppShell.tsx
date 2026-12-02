import { useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import { Menu, X, LogOut, Radio } from "lucide-react";
import { cn } from "@/lib/cn";
import { useAuth } from "@/lib/auth";
import { NAV_ITEMS } from "@/components/layout/nav";
import { StatusDot } from "@/components/ui/StatusDot";
import { Button } from "@/components/ui/Button";

function NavSection({ section }: { section: "Monitor" | "Manage" }) {
  return (
    <div className="space-y-1">
      <p className="np-label px-3 pb-1 pt-4">{section}</p>
      {NAV_ITEMS.filter((i) => i.section === section).map((item) => (
        <NavLink
          key={item.to}
          to={item.to}
          className={({ isActive }) =>
            cn(
              "flex items-center gap-2.5 rounded-control px-3 py-2 text-sm transition",
              isActive
                ? "bg-accent/12 text-accent shadow-[inset_2px_0_0_rgb(var(--np-accent))]"
                : "text-muted hover:bg-raised/60 hover:text-text",
            )
          }
        >
          <item.icon className="h-4 w-4" strokeWidth={1.8} />
          {item.label}
        </NavLink>
      ))}
    </div>
  );
}

/** Application frame: sidebar navigation, top bar, and routed content outlet. */
export function AppShell() {
  const [open, setOpen] = useState(false);
  const { user, logout } = useAuth();
  const location = useLocation();
  const active = NAV_ITEMS.find((i) => location.pathname.startsWith(i.to));

  return (
    <div className="flex min-h-[100dvh]">
      {/* Sidebar */}
      <aside
        className={cn(
          "fixed inset-y-0 left-0 z-40 w-64 transform border-r border-line bg-surface/95 backdrop-blur transition-transform lg:static lg:translate-x-0",
          open ? "translate-x-0" : "-translate-x-full",
        )}
      >
        <div className="flex h-14 items-center justify-between border-b border-line px-4">
          <div className="flex items-center gap-2">
            <Radio className="h-5 w-5 text-accent" />
            <span className="font-semibold tracking-tight">NetPulse</span>
          </div>
          <button
            className="text-muted lg:hidden"
            onClick={() => setOpen(false)}
            aria-label="Close navigation"
          >
            <X className="h-5 w-5" />
          </button>
        </div>
        <nav className="np-scroll h-[calc(100dvh-3.5rem)] overflow-y-auto px-2 pb-6">
          <NavSection section="Monitor" />
          <NavSection section="Manage" />
        </nav>
      </aside>

      {open && (
        <button
          type="button"
          className="fixed inset-0 z-30 bg-bg/70 lg:hidden"
          onClick={() => setOpen(false)}
          aria-label="Close navigation overlay"
        />
      )}

      {/* Main column */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-14 items-center justify-between gap-3 border-b border-line bg-bg/85 px-4 backdrop-blur">
          <div className="flex items-center gap-2">
            <button
              className="text-muted lg:hidden"
              onClick={() => setOpen(true)}
              aria-label="Open navigation"
            >
              <Menu className="h-5 w-5" />
            </button>
            <h1 className="truncate text-base font-semibold">{active?.label ?? "NetPulse"}</h1>
          </div>
          <div className="flex items-center gap-3">
            <span className="hidden items-center gap-1.5 text-xs text-muted sm:flex">
              <StatusDot tone="ok" pulse label="Live" />
              Live
            </span>
            <div className="hidden text-right sm:block">
              <p className="text-xs font-medium leading-tight">{user?.email ?? "operator"}</p>
            </div>
            <Button variant="ghost" size="sm" onClick={logout} aria-label="Sign out">
              <LogOut className="h-4 w-4" />
            </Button>
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1400px] flex-1 space-y-5 p-4 sm:p-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
}