"use client";

import { useEffect } from "react";

// Route-segment error boundary. Never render error.message / stack to the user:
// server errors can contain internal details. Only the opaque digest is shown so
// support can correlate it with server logs.
export default function RootError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    console.error("Unhandled UI error", { digest: error.digest });
  }, [error]);

  return (
    <div role="alert" className="flex min-h-screen items-center justify-center bg-[#050505] p-6 text-white">
      <div className="max-w-md space-y-4 text-center">
        <h1 className="text-xl font-semibold">Something went wrong</h1>
        <p className="text-sm text-zinc-400">
          An unexpected error occurred. Your data has not been changed. You can try again.
        </p>
        {error.digest && <p className="font-mono text-xs text-zinc-500">Reference: {error.digest}</p>}
        <button
          type="button"
          onClick={reset}
          className="rounded-md bg-cyan-500 px-4 py-2 text-sm font-medium text-black hover:bg-cyan-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300"
        >
          Try again
        </button>
      </div>
    </div>
  );
}
