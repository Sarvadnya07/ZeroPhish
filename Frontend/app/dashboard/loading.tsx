export default function DashboardLoading() {
  return (
    <div role="status" aria-live="polite" className="flex h-full items-center justify-center p-8">
      <div aria-hidden="true" className="h-8 w-8 animate-spin rounded-full border-2 border-zp-cyan border-t-transparent" />
      <span className="sr-only">Loading…</span>
    </div>
  );
}
