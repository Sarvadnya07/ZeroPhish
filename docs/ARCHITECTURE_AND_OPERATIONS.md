# ZeroPhish Architecture & Operations

---

## 1. System Topology

```mermaid
flowchart LR
    EXT["Chrome MV3 Extension"] -->|HTTPS + Bearer| GW["FastAPI Gateway"]
    UI["Next.js 16.5 Dashboard"] -->|HTTPS + Bearer / SSE| GW
    GW --> T1["Tier 1 Heuristic & URL Signals"]
    GW --> T2["Tier 2 DistilBERT + WHOIS"]
    GW --> T3["Tier 3 AI Router (Gemini 3.8 Flash / Ollama / OpenAI)"]
    GW --> FUS["Fusion Scoring Engine"]
    GW <--> DB[("PostgreSQL / SQLite via SQLAlchemy + Alembic")]
    GW <--> REDIS[("Redis: Rate Limit, Cache, Circuit Breaker, SSE Pub/Sub")]
```

---

## 2. Core Architectural Contracts

- **Async Persistence Boundary ([sql_repositories.py](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Backend/repositories/sql_repositories.py))**: All SQL repository methods expose `async def` interfaces backed by a bounded `ThreadPoolExecutor(max_workers=16)` (`@_async_db` / `_run_db`) and per-engine `StaticPool` `RLock` synchronization. Service layers never call blocking SQLAlchemy directly on the asyncio event loop.
- **Database Initialization & Migrations ([database.py](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Backend/infrastructure/database.py), [start.py](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Backend/start.py))**: Production sets `AUTO_MIGRATE=false` inside `init_db()` so Uvicorn workers do not race schema DDL. Container startup runs [start.py](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Backend/start.py) (`alembic upgrade head`) once before launching multi-worker `uvicorn`.
- **Cross-Worker Coordination**:
  - Scan lifecycles and audit events persist atomically across workers; `AuditPersistenceError` triggers `scan_repo.delete(scan_id)` compensation.
  - Circuit-breaker transitions (`state`, `opened_at`, `failure_count`, `last_failure_time`) sync through Redis JSON keys ([circuit_breaker.py](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Backend/circuit_breaker.py)), while unconfigured AI providers bypass failure counting ([gateway_circuit_wrapper.py](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Backend/gateway_circuit_wrapper.py)).
  - Redis prefix invalidation uses chunked `scan_iter(match=..., count=200)` rather than blocking `KEYS` ([factory.py](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Backend/repositories/factory.py)).
- **AI Inference Pipeline ([gemini_provider.py](file:///c:/Users/ASUS/Desktop/01_STUDY_AND_DEVELOPMENT/STUDY/DEVELOPMENT/PROJECTS/ZeroPhish/Backend/tier_3/providers/gemini_provider.py))**: Uses `google-genai==3.7.0` (`gemini-3.8-flash`) asynchronously for text and multimodal/vision inspection with strict schema validation.

---

## 3. Operational Runbook Highlights

- **Health & Readiness**: Monitor `GET /health` and `GET /ready` (public, non-sensitive metadata only; `worker_id` is suppressed when `is_production_env()` is true).
- **Operational Telemetry**: `GET /metrics`, `GET /cache/stats`, and `GET /gateway/circuit/status` require `verify_operational_caller`.
- **Administrative Actions**: `POST /cache/clear` and `POST /gateway/circuit/reset` require `verify_admin_caller`. Never expose unauthenticated `GET` reset routes.
- **Database Schema Verification**:
  ```powershell
  Push-Location Backend
  $env:DATABASE_URL="postgresql://..."
  ..\.venv\Scripts\python.exe -m alembic upgrade head
  ..\.venv\Scripts\python.exe -m alembic check
  Pop-Location
  ```
- **Security Gate Execution**:
  ```powershell
  $env:CI = "true"
  powershell -ExecutionPolicy Bypass -File scripts/security-gate.ps1
  ```
