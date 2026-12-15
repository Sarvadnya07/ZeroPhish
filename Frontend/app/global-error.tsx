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
      <body style={{ background: "#0B1120", color: "#F8FAFC", fontFamily: "Inter, system-ui, sans-serif" }}>
        <div
          role="alert"
          style={{ display: "flex", minHeight: "100vh", alignItems: "center", justifyContent: "center", padding: 24 }}
        >
          <div style={{ maxWidth: 420, textAlign: "center" }}>
            <h1 style={{ fontSize: 20, marginBottom: 8 }}>ZeroPhish hit a critical error</h1>
            <p style={{ fontSize: 14, color: "#94A3B8", marginBottom: 16 }}>
              Please reload the page. If the problem continues, contact your administrator.
            </p>
            {error.digest && (
              <p style={{ fontFamily: "monospace", fontSize: 12, color: "#94A3B8", marginBottom: 16 }}>
                Reference: {error.digest}
              </p>
            )}
            <button
              type="button"
              onClick={reset}
              style={{ background: "#22D3EE", color: "#0B1120", fontWeight: 600, border: 0, borderRadius: 8, padding: "8px 16px", fontSize: 14 }}
            >
              Reload
            </button>
          </div>
        </div>
      </body>
    </html>
  );
}
