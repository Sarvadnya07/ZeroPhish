import Link from "next/link";

export default function NotFound() {
  return (
    <main className="flex min-h-screen items-center justify-center bg-zp-bg p-6 text-zp-textPrimary">
      <div className="max-w-md space-y-4 text-center">
        <p className="font-mono text-sm text-zp-cyan">404</p>
        <h1 className="text-xl font-semibold">Page not found</h1>
        <p className="text-sm text-zp-textSecondary">The page you requested does not exist or has moved.</p>
        <Link
          href="/dashboard"
          className="inline-block rounded-lg bg-zp-cyan px-4 py-2 text-sm font-semibold text-zp-bg hover:bg-zp-cyan/90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-zp-cyan"
        >
          Back to dashboard
        </Link>
      </div>
    </main>
  );
}
