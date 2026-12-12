"use client";

// Last-resort boundary: replaces the root layout, so it must render <html>/<body>.
export default function GlobalError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <html lang="en">
      <body style={{ background: "#050505", color: "#fff", fontFamily: "system-ui, sans-serif" }}>
        <div
          role="alert"
          style={{ display: "flex", minHeight: "100vh", alignItems: "center", justifyContent: "center", padding: 24 }}
        >
          <div style={{ maxWidth: 420, textAlign: "center" }}>
            <h1 style={{ fontSize: 20, marginBottom: 8 }}>ZeroPhish hit a critical error</h1>
            <p style={{ fontSize: 14, color: "#a1a1aa", marginBottom: 16 }}>
              Please reload the page. If the problem continues, contact your administrator.
            </p>
            {error.digest && (
              <p style={{ fontFamily: "monospace", fontSize: 12, color: "#71717a", marginBottom: 16 }}>
                Reference: {error.digest}
              </p>
            )}
            <button
              type="button"
              onClick={reset}
              style={{ background: "#06b6d4", color: "#000", border: 0, borderRadius: 6, padding: "8px 16px", fontSize: 14 }}
            >
              Reload
            </button>
          </div>
        </div>
      </body>
    </html>
  );
}
