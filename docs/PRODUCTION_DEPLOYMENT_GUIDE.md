# ZeroPhish Production Deployment Guide

---

## 1. Mandatory Production Environment Configuration

Backend validates configuration on startup (`validate_production_config()` inside `Backend/gateway.py` lifespan) using [env.py](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Backend/security/env.py) (`ZEROPHISH_ENV` -> `ENV` -> default). Startup fails closed if mandatory security settings are missing.

### Backend Required Variables
- `ZEROPHISH_ENV=production`
- `CLERK_ISSUER` and asymmetric verification key / JWKS configuration (`CLERK_JWKS_URL` or `CLERK_JWT_KEY`; RS256/ES256 only — `HS256`/`none` rejected)
- `CLERK_AUDIENCE` (when audience enforcement is active)
- `API_KEY` (strong random secret for trusted service/gateway clients)
- `DATABASE_URL` (PostgreSQL DSN, e.g. `postgresql+psycopg2://...`; `AUTO_MIGRATE=false` in production)
- `REDIS_URL` (required in production for rate limiting, distributed circuit breaker, and SSE broadcast)
- `CORS_ALLOWED_ORIGINS` (explicit comma-separated HTTPS frontend/extension origins; localhost fallback is disabled in production)
- `GEMINI_API_KEY` (freshly rotated production key, if Tier 3 Gemini is enabled)

### Frontend Required Variables
- `NEXT_PUBLIC_GATEWAY_URL` (HTTPS URL of Backend gateway)
- Clerk publishable/secret keys as configured in deployment environment (never store `Backend/.env` in Git or client bundles)

---

## 2. Database Migration & Container Startup Sequence

1. **Pre-Start Migrations:** [Backend/start.py](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Backend/start.py) runs `alembic upgrade head` cleanly before spawning multi-worker Uvicorn processes ([Backend/Dockerfile](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Backend/Dockerfile)).
2. **Compose Topology ([docker-compose.yml](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/docker-compose.yml)):**
   - Orchestrates PostgreSQL, Redis, Backend (`uvicorn` via `start.py`), and Next.js standalone Frontend ([Frontend/Dockerfile](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Frontend/Dockerfile)).
   - **Verification Note:** Docker build/runtime execution was NOT run locally because the Docker Desktop daemon pipe was inactive. Run `docker compose config` and `docker compose build` on the target build host before rollout.

---

## 3. Pre-Production Checklist (Staging / CI Verification)

Before promoting a release to live production:
1. Run `alembic upgrade head && alembic check` against the target **PostgreSQL** instance.
2. Execute real **Redis** integration tests with `TEST_REAL_REDIS_URL` set so the 2 skipped Redis tests run and pass against live Redis.
3. Build and smoke-test containers (`docker compose build` and healthchecks on `/health` and `/ready`).
4. Complete the 3 manual GitHub / credential steps:
   - Rotate historical Google AI Studio Gemini API keys.
   - Enable GitHub branch protection and required status checks on `main`.
   - Enable GitHub Secret Scanning and Push Protection.
