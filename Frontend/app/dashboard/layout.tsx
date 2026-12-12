"use client";
import React from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useAuth } from "@/lib/auth-context";
import { UserButton } from "@clerk/nextjs";
import {
  Shield, LayoutDashboard, AlertTriangle, BookOpen, BarChart3,
  Webhook, Settings, LogOut, ChevronRight, User, Zap, ScanSearch, Menu, KeyRound,
} from "lucide-react";
import { Sheet, SheetContent, SheetTitle, SheetDescription, SheetTrigger } from "@/components/ui/sheet";

const NAV = [
  { href: "/dashboard",            label: "Live Sentinel",    icon: Zap,             roles: ["admin","analyst","user","readonly"] },
  { href: "/dashboard/incidents",  label: "Incidents",        icon: AlertTriangle,   roles: ["admin","analyst","user"] },
  { href: "/dashboard/scanner",    label: "EML Scanner",      icon: ScanSearch,      roles: ["admin","analyst","user","readonly"] },
  { href: "/dashboard/awareness",  label: "Security Training",icon: BookOpen,        roles: ["admin","analyst","user","readonly"] },
  { href: "/dashboard/analytics",  label: "Analytics",        icon: BarChart3,       roles: ["admin","analyst"] },
  { href: "/dashboard/webhooks",   label: "Webhooks",         icon: Webhook,         roles: ["admin","analyst","user"] },
  { href: "/dashboard/settings/ai",label: "AI Providers",     icon: KeyRound,        roles: ["admin","analyst","user","readonly"] },
  { href: "/dashboard/admin",      label: "Admin",            icon: Settings,        roles: ["admin"] },
];

type NavItem = (typeof NAV)[number];

function SidebarNav({ items, pathname, onNavigate }: { items: NavItem[]; pathname: string; onNavigate?: () => void }) {
  return (
    <nav aria-label="Primary" className="flex-1 p-3 space-y-0.5 overflow-y-auto">
      {items.map(({ href, label, icon: Icon }) => {
        const active = pathname === href || (href !== "/dashboard" && pathname.startsWith(href));
        return (
          <Link
            key={href}
            href={href}
            onClick={onNavigate}
            aria-current={active ? "page" : undefined}
            className={`flex items-center gap-3 px-3 py-2.5 rounded-xl text-sm font-medium transition-all group focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${
              active
                ? "bg-cyan-500/15 text-cyan-400 border border-cyan-500/20"
                : "text-zinc-400 hover:text-zinc-200 hover:bg-zinc-800/60"
            }`}
          >
            <Icon aria-hidden="true" className={`w-4 h-4 flex-shrink-0 ${active ? "text-cyan-400" : "text-zinc-500 group-hover:text-zinc-300"}`} />
            {label}
            {active && <ChevronRight aria-hidden="true" className="w-3.5 h-3.5 ml-auto text-cyan-500" />}
          </Link>
        );
      })}
    </nav>
  );
}

function SidebarBrand() {
  return (
    <div className="p-5 border-b border-zinc-800">
      <div className="flex items-center gap-3">
        <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-cyan-500 to-violet-600 flex items-center justify-center shadow-lg shadow-cyan-500/20">
          <Shield aria-hidden="true" className="w-5 h-5 text-white" />
        </div>
        <div>
          <div className="text-sm font-bold text-white tracking-tight">ZeroPhish</div>
          <div className="text-[10px] text-zinc-500">Combat Centre</div>
        </div>
      </div>
    </div>
  );
}

export default function DashboardLayout({ children }: { children: React.ReactNode }) {
  const { user, role, logout, loading } = useAuth();
  const pathname = usePathname();
  const router = useRouter();
  const [mobileNavOpen, setMobileNavOpen] = React.useState(false);

  React.useEffect(() => {
    if (!loading && !user) {
      router.replace("/login");
    }
  }, [loading, user, router]);

  if (loading) {
    return (
      <div className="flex h-screen items-center justify-center bg-[#050505]">
        <div className="w-8 h-8 border-2 border-cyan-400 border-t-transparent rounded-full animate-spin" />
      </div>
    );
  }

  if (!user) {
    return null;
  }

  const visibleNav = NAV.filter(n => !role || n.roles.includes(role));

  const userFooter = (
    <div className="p-3 border-t border-zinc-800">
      <div className="flex items-center gap-3 px-3 py-2 rounded-xl bg-zinc-800/40">
        <UserButton
          appearance={{
            elements: {
              userButtonAvatarBox: "w-8 h-8",
            },
          }}
        />
        <div className="flex-1 min-w-0">
          <div className="text-xs font-medium text-zinc-200 truncate">{user?.full_name || "User"}</div>
          <div className="text-[10px] text-zinc-500 capitalize">{role}</div>
        </div>
        <button
          type="button"
          onClick={logout}
          aria-label="Sign out"
          className="text-zinc-500 hover:text-red-400 transition-colors rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
        >
          <LogOut aria-hidden="true" className="w-4 h-4" />
        </button>
      </div>
    </div>
  );

  return (
    <div className="flex h-screen bg-[#050505] text-white overflow-hidden">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:absolute focus:z-50 focus:m-2 focus:rounded focus:bg-cyan-500 focus:px-3 focus:py-2 focus:text-black"
      >
        Skip to main content
      </a>

      {/* Desktop sidebar */}
      <aside className="hidden md:flex w-60 flex-shrink-0 bg-zinc-900/60 border-r border-zinc-800 flex-col">
        <SidebarBrand />
        <SidebarNav items={visibleNav} pathname={pathname} />
        {userFooter}
      </aside>

      <div className="flex-1 flex flex-col min-w-0">
        {/* Mobile top bar with drawer navigation */}
        <header className="md:hidden flex items-center gap-3 px-4 py-3 border-b border-zinc-800 bg-zinc-900/60">
          <Sheet open={mobileNavOpen} onOpenChange={setMobileNavOpen}>
            <SheetTrigger asChild>
              <button
                type="button"
                aria-label="Open navigation menu"
                className="rounded p-2 text-zinc-300 hover:bg-zinc-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
              >
                <Menu aria-hidden="true" className="w-5 h-5" />
              </button>
            </SheetTrigger>
            <SheetContent side="left" className="w-64 p-0 bg-zinc-900 border-zinc-800 text-white flex flex-col">
              <SheetTitle className="sr-only">Navigation</SheetTitle>
              <SheetDescription className="sr-only">Main dashboard navigation</SheetDescription>
              <SidebarBrand />
              <SidebarNav items={visibleNav} pathname={pathname} onNavigate={() => setMobileNavOpen(false)} />
              {userFooter}
            </SheetContent>
          </Sheet>
          <span className="text-sm font-bold tracking-tight">ZeroPhish</span>
        </header>

        {/* Main content */}
        <main id="main-content" tabIndex={-1} className="flex-1 overflow-y-auto focus:outline-none">
          {children}
        </main>
      </div>
    </div>
  );
}
