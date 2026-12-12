# ZeroPhish Frontend Audit

Scope: `Frontend/` at commit `0c4bdc8` (main). Every finding below was verified by reading the code or running a command; items not yet examined are listed at the end.

## 1. Architecture (as found)

| Area | Finding |
|---|---|
| Framework | Next.js 16.5.0 (App Router, Turbopack), React 19.2.3 |
| Styling | Tailwind 4 + `tailwind.config.ts`, shadcn/Radix UI primitives in `components/ui`, framer-motion, recharts 2.15 |
| Auth | Clerk (`@clerk/nextjs` 7.x); `proxy.ts` runs `clerkMiddleware()`; `lib/auth-context.tsx` wraps it |
| API | Single client in `lib/api.ts` (15s timeout, `credentials: "include"`, Bearer token passthrough) |
| Tests | Vitest 4: 5 files / 48 tests at baseline (api, utils, extension pipeline, live-tier1, dashboard page helpers) |

## 2. Route inventory

| Route | Purpose | Notes |
|---|---|---|
| `/` | Landing redirect | 22 lines |
| `/login`, `/sign-in/[[...]]`, `/sign-up/[[...]]` | Auth | Clerk-backed |
| `/dashboard` | "Live Sentinel": email/URL scan with live Tier 1 + gateway | `components/sentinel/*`, SSE-style stream via its own `fetch` |
| `/dashboard/incidents` | Incident list/create/comment | Uses `api.incidents` |
| `/dashboard/scanner` | `.eml` upload scan | Uses `api.email.scanEml` |
| `/dashboard/awareness` | Training lessons/quizzes | |
| `/dashboard/analytics` | Admin analytics, false-positive review | Roles: admin, analyst |
| `/dashboard/webhooks` | Webhook subscriptions | |
| `/dashboard/admin` | User management | Role: admin |

No standalone URL-scanner, scan-history, reports, or settings routes exist. These were not added: the backend capability for each has not been confirmed.

## 3. Baselines (before changes)

| Check | Result |
|---|---|
| `tsc --noEmit` | exit 0 |
| `eslint .` | exit 0 |
| `vitest run` | 48 passed |
| `next build` | **Failed in my sandbox**: `next/font/google` cannot fetch Inter/JetBrains Mono (no network to fonts.googleapis.com). Not verified in a networked environment. |

## 4. Findings

### P1
1. **No error, loading, or not-found boundaries anywhere in `app/`.** An exception in any page would show the framework default or a blank screen. *Fixed.*
2. **Admin page converted failed requests into an empty user list** (`.catch(() => [])`) and had no error handling on role/status/delete mutations (unhandled rejections, no feedback). *Fixed.*
3. **Fabricated progress.** `StatusTicker` cycled hardcoded lines ("Querying WHOIS database...", "Running Gemini Semantic Analysis...") every 1.8s regardless of backend activity. *Fixed: now reports only the real phase.*
4. **Dashboard shell unusable on small screens.** Fixed-width `w-60` sidebar with no mobile navigation. *Fixed.*

### P2
5. **No light theme.** `ThemeProvider` exists in `components/theme-provider.tsx` but is never mounted; `:root` in `globals.css` holds dark values only; the layout hardcodes `bg-[#050505]`/`text-white`. 72 hardcoded hex/rgb colors in `app/` and `components/sentinel`. *Open.*
6. **Accessibility gaps.** Before changes, `app/` + `components/sentinel` contained 1 `aria-` attribute, 1 `role=`, 0 `alt=`, 0 `sr-only`, and 1 `htmlFor` against 9 `<label>`. Sign-out was an icon button with only a `title`; no skip link; nav had no landmark label or `aria-current`. *Partially fixed (shell only). Page contents not yet audited.*
7. **API client is untyped.** `lib/api.ts` returns `any` for nearly every endpoint and does no runtime validation of responses. *Open.*
8. **Errors carried no status.** Callers could not distinguish 401/403 from 500. *Fixed: `ApiError` with `status`/`isAuthError`.* Callers do not yet use it to handle expired sessions. *Open.*
9. **Other silent failures.** `incidents` stats `.catch(() => null)`, webhook deliveries `.catch(() => [])`, analytics `.catch(() => {})`. *Open.*
10. **Build depends on Google Fonts at build time**, so offline/air-gapped CI builds fail. *Open; fix is `next/font/local` with vendored font files.*
11. **`TechLogs` shows a hardcoded `zerophish_version: "3.2.1"` and `new Date()` at render time as `scan_timestamp`**, not the scan's own timestamp. *Open.*
12. **`SentinelPanel` calls `fetch(.../tier1/stream)` directly**, bypassing `lib/api.ts` timeout/error handling. *Open; SSE lifecycle/cleanup not yet reviewed.*

### P3
13. Admin deletion uses native `confirm()` instead of the existing `AlertDialog`. *Open.*
14. Unused hardcoded demo scan states (`SAFE_STATE`, `THREAT_STATE`, `SCANNING_STATE`) in `lib/sentinel-data.ts`. *Removed.*
15. Logo uses a cyan-to-violet gradient; inconsistent with a restrained security-product direction. *Open.*

### Security review (partial)
- No `localStorage`/`sessionStorage` use in `app/`, `lib/`, `components/`.
- Only one `dangerouslySetInnerHTML`: `components/ui/chart.tsx` (shadcn chart theming, developer-defined colors, not user input).
- Role-gated nav is UX only; authorization must remain enforced by the backend.
- Not yet reviewed: CSP/headers in `next.config.mjs`, file-upload validation in the scanner page, URL handling of scanned links.

## 5. Not yet audited in depth
`incidents`, `analytics`, `webhooks`, `awareness`, `scanner` page internals; `sentinel-panel` stream handling; chart accessibility; dependency audit; bundle size; responsive behavior at each breakpoint (not browser-verified).
