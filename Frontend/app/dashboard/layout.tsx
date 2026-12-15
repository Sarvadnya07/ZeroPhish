"use client";
import React from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useAuth } from "@/lib/auth-context";
import { UserButton } from "@clerk/nextjs";
import {
  AlertTriangle, BookOpen, BarChart3,
  Webhook, Settings, LogOut, ChevronRight, Zap, ScanSearch, Menu, KeyRound,
} from "lucide-react";
import { Sheet, SheetContent, SheetTitle, SheetDescription, SheetTrigger } from "@/components/ui/sheet";
import { BrandMark } from "@/components/shared/status-primitives";
import { BRAND_TOKENS } from "@/lib/design-tokens";

const NAV = [
  { href: "/dashboard",             label: "Live Sentinel",     icon: Zap,           roles: ["admin","analyst","user","readonly"] },
  { href: "/dashboard/incidents",   label: "Incidents",         icon: AlertTriangle, roles: ["admin","analyst","user"] },
  { href: "/dashboard/scanner",     label: "EML Scanner",       icon: ScanSearch,    roles: ["admin","analyst","user","readonly"] },
  { href: "/dashboard/awareness",   label: "Security Training", icon: BookOpen,      roles: ["admin","analyst","user","readonly"] },
  { href: "/dashboard/analytics",   label: "Analytics",         icon: BarChart3,     roles: ["admin","analyst"] },
  { href: "/dashboard/webhooks",    label: "Webhooks",          icon: Webhook,       roles: ["admin","analyst","user"] },
  { href: "/dashboard/settings/ai", label: "AI Providers",      icon: KeyRound,      roles: ["admin","analyst","user","readonly"] },
  { href: "/dashboard/admin",       label: "Admin",             icon: Settings,      roles: ["admin"] },
];

type NavItem = (typeof NAV)[number];

function SidebarNav({ items, pathname, onNavigate }: { items: NavItem[]; pathname: string; onNavigate?: () => void }) {
  return (
    <nav aria-label="Primary" className="flex-1 p-3 space-y-1 overflow-y-auto">
      {items.map(({ href, label, icon: Icon }) => {
        const active = pathname === href || (href !== "/dashboard" && pathname.startsWith(href));
        return (
          <Link
            key={href}
            href={href}
            onClick={onNavigate}
            aria-current={active ? "page" : undefined}
            className={`flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors group focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-zp-cyan ${
              active
                ? "bg-zp-cyan/15 text-zp-cyan border border-zp-cyan/30"
                : "text-zp-textSecondary hover:text-zp-textPrimary hover:bg-zp-container/70 border border-transparent"
            }`}
          >
            <Icon
              aria-hidden="true"
              className={`w-4 h-4 flex-shrink-0 ${active ? "text-zp-cyan" : "text-zp-textSecondary group-hover:text-zp-textPrimary"}`}
            />
            {label}
            {active && <ChevronRight aria-hidden="true" className="w-3.5 h-3.5 ml-auto text-zp-cyan" />}
          </Link>
        );
      })}
    </nav>
  );
}

function SidebarBrand() {
  return (
    <div className="p-5 border-b border-zp-outlineVariant">
      <BrandMark subtitle={BRAND_TOKENS.subtitle} />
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
      <div className="flex h-screen items-center justify-center bg-zp-bg">
        <div className="w-8 h-8 border-2 border-zp-cyan border-t-transparent rounded-full animate-spin" />
      </div>
    );
  }

  if (!user) {
    return null;
  }

  const visibleNav = NAV.filter(n => !role || n.roles.includes(role));

  const userFooter = (
    <div className="p-3 border-t border-zp-outlineVariant">
      <div className="flex items-center gap-3 px-3 py-2 rounded-lg border border-zp-outlineVariant bg-zp-container/60">
        <UserButton
          appearance={{
            elements: {
              userButtonAvatarBox: "w-8 h-8",
            },
          }}
        />
        <div className="flex-1 min-w-0">
          <div className="text-xs font-medium text-zp-textPrimary truncate">{user?.full_name || "User"}</div>
          <div className="text-[11px] text-zp-textSecondary capitalize">{role}</div>
        </div>
        <button
          type="button"
          onClick={logout}
          aria-label="Sign out"
          className="text-zp-textSecondary hover:text-zp-critical transition-colors rounded p-1 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-zp-cyan"
        >
          <LogOut aria-hidden="true" className="w-4 h-4" />
        </button>
      </div>
    </div>
  );

  return (
    <div className="flex h-screen bg-zp-bg text-zp-textPrimary overflow-hidden">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:absolute focus:z-50 focus:m-2 focus:rounded-lg focus:bg-zp-cyan focus:px-3 focus:py-2 focus:font-semibold focus:text-zp-bg"
      >
        Skip to main content
      </a>

      {/* Desktop sidebar */}
      <aside className="hidden md:flex w-64 flex-shrink-0 bg-zp-surface border-r border-zp-outlineVariant flex-col">
        <SidebarBrand />
        <SidebarNav items={visibleNav} pathname={pathname} />
        {userFooter}
      </aside>

      <div className="flex-1 flex flex-col min-w-0">
        {/* Mobile top bar with drawer navigation */}
        <header className="md:hidden flex items-center gap-3 px-4 py-3 border-b border-zp-outlineVariant bg-zp-surface">
          <Sheet open={mobileNavOpen} onOpenChange={setMobileNavOpen}>
            <SheetTrigger asChild>
              <button
                type="button"
                aria-label="Open navigation menu"
                className="rounded-lg p-2 text-zp-textPrimary hover:bg-zp-container focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-zp-cyan"
              >
                <Menu aria-hidden="true" className="w-5 h-5" />
              </button>
            </SheetTrigger>
            <SheetContent side="left" className="w-64 p-0 bg-zp-surface border-zp-outlineVariant text-zp-textPrimary flex flex-col">
              <SheetTitle className="sr-only">Navigation</SheetTitle>
              <SheetDescription className="sr-only">Main dashboard navigation</SheetDescription>
              <SidebarBrand />
              <SidebarNav items={visibleNav} pathname={pathname} onNavigate={() => setMobileNavOpen(false)} />
              {userFooter}
            </SheetContent>
          </Sheet>
          <BrandMark subtitle="" compact />
        </header>

        {/* Main content */}
        <main id="main-content" tabIndex={-1} className="flex-1 overflow-y-auto focus:outline-none">
          {children}
        </main>
      </div>
    </div>
  );
}
