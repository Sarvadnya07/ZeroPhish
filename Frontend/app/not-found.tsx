import Link from "next/link";

export default function NotFound() {
  return (
    <main className="flex min-h-screen items-center justify-center bg-[#050505] p-6 text-white">
      <div className="max-w-md space-y-4 text-center">
        <p className="font-mono text-sm text-cyan-400">404</p>
        <h1 className="text-xl font-semibold">Page not found</h1>
        <p className="text-sm text-zinc-400">The page you requested does not exist or has moved.</p>
        <Link
          href="/dashboard"
          className="inline-block rounded-md bg-cyan-500 px-4 py-2 text-sm font-medium text-black hover:bg-cyan-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300"
        >
          Back to dashboard
        </Link>
      </div>
    </main>
  );
}
