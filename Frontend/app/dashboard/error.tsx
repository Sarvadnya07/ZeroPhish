"use client";

import { useEffect } from "react";

// Keeps the sidebar/shell alive when a single dashboard page crashes.
export default function DashboardError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    console.error("Dashboard page error", { digest: error.digest });
  }, [error]);

  return (
    <div role="alert" className="mx-auto max-w-lg space-y-4 p-8 text-center text-white">
      <h2 className="text-lg font-semibold">This page failed to load</h2>
      <p className="text-sm text-zinc-400">
        Something went wrong while rendering this view. The rest of the dashboard is unaffected.
      </p>
      {error.digest && <p className="font-mono text-xs text-zinc-500">Reference: {error.digest}</p>}
      <button
        type="button"
        onClick={reset}
        className="rounded-md bg-cyan-500 px-4 py-2 text-sm font-medium text-black hover:bg-cyan-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300"
      >
        Retry
      </button>
    </div>
  );
}
