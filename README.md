# ZeroPhish

Browser-focused phishing analysis for Gmail using a Chrome extension, a FastAPI backend, deterministic detection, optional machine-learning inference, and configurable AI analysis.

Repository: https://github.com/Sarvadnya07/ZeroPhish

## Project status

ZeroPhish is an engineering prototype under active development. It is not currently presented as a production-ready security product.

The repository contains a working codebase for Gmail email-context extraction, a browser side panel, a backend scan API, server-side heuristic analysis, Tier 2 email analysis, optional Tier 3 provider-based AI analysis, a Next.js dashboard, and supporting security and persistence components.

Important status distinctions:

- The primary email-scanning path is implemented in the Chrome extension and FastAPI gateway.
- The backend runs its own Tier 1 analysis. Browser-supplied scores are advisory and cannot lower the server's score.
- Tier 2 email analysis combines deterministic indicators and optional DistilBERT inference. Model inference depends on the model and its dependencies being available.
- Tier 3 analysis is optional and depends on external provider configuration and availability.
- Vision analysis and static attachment triage are separate capabilities; they are not equivalent to a full dynamic malware sandbox.
- The URLBERT/ONNX cascade and its dataset/benchmark infrastructure exist in a separate ML path. They are not established as the normal production gateway scan path and can default to mock predictors when real predictors are not injected.
- Docker deployment is not currently verified. The latest observed frontend container build fails, and the Compose frontend build context does not match the monorepo paths expected by its Dockerfile.

Detection results are risk signals for investigation. They are not proof that a message is malicious or safe, and they are not calibrated probabilities of maliciousness.

## What ZeroPhish does

ZeroPhish is designed to help a user inspect suspicious messages in Gmail without treating one heuristic, model, or external AI provider as the sole decision-maker.

The browser extension extracts the visible email context and presents analysis through a Chrome Manifest V3 side panel. The FastAPI gateway validates the request, performs server-authoritative analysis, coordinates optional analysis layers, and exposes scan status and results. A Next.js dashboard provides the web interface.

## Architecture and scan flow

The primary email-scanning flow is:

1. Gmail content is read by the extension's content script when the user requests an analysis.
2. The extension side panel collects the sender, subject, body text, and links, then performs browser-side heuristic analysis.
3. The extension submits the scan request to the canonical FastAPI gateway.
4. The gateway authenticates the caller and validates the input.
5. The server runs its own Tier 1 heuristic analysis. A client-provided score is advisory; the server uses it only in a way that can corroborate or increase risk, never reduce the server finding.
6. Tier 2 analyzes email language, sender information, links, domain intelligence, and optional email-model output.
7. The fusion engine calculates the authoritative partial result and preserves deterministic risk floors when advisory analysis fails or returns a lower score.
8. Tier 3 can perform contextual AI analysis in background work when a configured provider is available. Its output is validated and remains advisory to the deterministic security controls.
9. Scan state and results are made available through the gateway APIs and, where configured, persistence, Redis-backed coordination, and Server-Sent Events.
10. The Next.js dashboard displays scan results and operational views.

Vision analysis is exposed through a separate backend route. The extension can capture a tab screenshot for a visual check, subject to browser permissions and URL checks. This is a separate workflow, not a claim that every email scan automatically performs screenshot analysis.

## Detection components

### Tier 1: deterministic heuristics

The extension and backend contain heuristic engines for indicators such as urgency language, suspicious URL structure, IP-address URLs, sender/domain mismatches, and other phishing-related patterns.

The backend Tier 1 result is authoritative for the gateway scan. Client-provided Tier 1 data is untrusted input and cannot suppress server-detected risk.

Relevant code:

- Backend/tier_1/engine.py
- Backend/gateway.py
- extension/tier1.js

### Tier 2: email, sender, link, and domain analysis

The main email scan path uses Backend/tier_2/analyzer.py. It analyzes linguistic patterns, links, sender-domain signals, and domain-age/intelligence information. The email ML enhancement is optional and is enabled through backend configuration.

The email classifier integration is implemented in Backend/tier_2/ml_model.py using Hugging Face Transformers and PyTorch. The model loader checks the local cache first and can attempt a remote model download when the model is not cached. A model load failure is represented as an unknown/degraded prediction rather than being treated as verified safe evidence.

Model availability, download success, inference latency, and prediction quality depend on the runtime environment and the selected model.

### Tier 3: provider-based AI analysis

Backend/tier_3 contains a provider abstraction and routing logic for Gemini, an OpenAI-compatible provider, and Ollama. The default primary provider is Gemini; fallback providers must be configured and available.

Tier 3 can add contextual analysis of social engineering, impersonation, urgency, and suspicious intent. The code constructs prompts that identify email content as untrusted data and validates provider output before it enters the result pipeline.

Tier 3 requires external credentials or a configured local provider. External providers may receive message content for processing. Do not submit private Gmail messages or sensitive personal information unless you have explicit authorization and have reviewed the provider's data-handling terms.

### Vision analysis

Backend/vision implements image validation and visual analysis support. The extension can capture the current tab for a visual check. The feature depends on the configured vision-capable provider and browser permissions.

### Attachment analysis

The EML scanner parses uploaded .eml files and performs static attachment triage. The attachment analyzer uses file signatures, entropy, filename indicators, and macro-like pattern checks.

This is static analysis. It does not execute attachments in an isolated virtual machine and must not be described as a full dynamic malware sandbox.

### Separate URL ML and research pipeline

Backend/ml contains URL preprocessing, URLBERT and ONNX predictor implementations, a staged URL detection cascade, dataset ingestion, deduplication, domain-disjoint splitting, snapshot metadata, benchmark tools, and shadow-evaluation components.

This code is separate from the main gateway email scan path. URLDetectionCascade uses MockURLPredictor instances when predictors are not supplied to its constructor. Real model inference therefore must not be inferred from the existence of the cascade class or benchmark reports alone.

Before presenting URL-model performance as a product result, run the cascade with explicitly configured real predictors and a frozen, documented evaluation dataset.

## Scoring and interpretation

The fusion implementation is in Backend/fusion/engine.py.

The gateway distinguishes between SAFE, SUSPICIOUS, CRITICAL, and UNKNOWN outcomes. The configured score boundaries are:

- Below 30: SAFE only when deterministic evaluation completed cleanly.
- From 30 to below 70: SUSPICIOUS.
- 70 and above: CRITICAL.
- UNKNOWN: authoritative evaluation did not produce sufficient usable evidence.

The score is an application risk score, not a calibrated probability. A SAFE result does not guarantee that an email is legitimate. UNKNOWN must not be interpreted as SAFE.

The fusion engine handles missing and degraded tiers and preserves deterministic risk floors. The exact fused weights depend on which layers participated in a scan; the partial Tier 1 plus Tier 2 score uses the configured 0.40 and 0.60 weighting.

## Technology stack

Backend:
- Python 3.13
- FastAPI and Uvicorn
- Pydantic
- SQLAlchemy and Alembic
- PostgreSQL support
- Redis support
- PyTorch and Hugging Face Transformers
- ONNX Runtime in the separate URL ML path
- Google GenAI SDK and configurable AI provider adapters

Frontend:
- Next.js 16
- React 19
- TypeScript
- pnpm workspace

Browser extension:
- Chrome Extension Manifest V3
- JavaScript
- Chrome Side Panel, content scripts, service worker, and browser APIs

Quality and operations:
- pytest and pytest-cov
- Vitest
- Node.js test runner
- ESLint and TypeScript checks
- GitHub Actions
- Gitleaks, pip-audit, pnpm audit, and CodeQL workflows
- Dockerfiles and Docker Compose configuration

## Repository layout

~~~text
ZeroPhish/
  Backend/
    auth/
    analytics/
    email_scanner/
    fusion/
    infrastructure/
    incidents/
    ml/
    repositories/
    security/
    tier_1/
    tier_2/
    tier_3/
    vision/
    webhooks/
    gateway.py
    requirements.txt
    tests/
  Frontend/
    app/
    components/
    lib/
    package.json
  extension/
    background.js
    content.js
    manifest.json
    sidepanel.html
    sidepanel.js
    tier1.js
    lib.test.mjs
  docs/
  scripts/
  docker-compose.yml
  pnpm-lock.yaml
  pnpm-workspace.yaml
  README.md
~~~

The documentation index is [docs/INDEX.md](docs/INDEX.md). It links to architecture, operations, testing, security, deployment, and historical milestone documents. Some documents are engineering-history records; the current source code and current CI evidence take precedence when they conflict with older reports.

## Requirements

For the repository's current CI configuration:

- Python 3.13
- Node.js 24
- pnpm 11.20.0
- Google Chrome for extension testing
- PostgreSQL and Redis for the production-style multi-process configuration
- Clerk credentials for the configured authentication flow
- Gemini credentials when Gemini Tier 3 analysis is required

The backend can use local development configuration, but production startup requires configured database and Redis services. AI model downloads may require network access and additional disk, memory, and CPU resources.

## Local development setup

The steps below describe the development workflow. They are not a claim that a public production deployment or an end-to-end Gmail demonstration has been independently validated.

### 1. Clone the repository

~~~bash
git clone https://github.com/Sarvadnya07/ZeroPhish.git
cd ZeroPhish
~~~

### 2. Set up the backend

Linux or macOS:

~~~bash
python3.13 -m venv .venv
source .venv/bin/activate
cp Backend/.env.example Backend/.env
python -m pip install --upgrade pip
python -m pip install -r Backend/requirements.txt
~~~

Windows PowerShell:

~~~powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
Copy-Item Backend\.env.example Backend\.env
python -m pip install --upgrade pip
python -m pip install -r Backend\requirements.txt
~~~

Review Backend/.env before starting the service. Replace example values with credentials for services you have configured. Do not commit Backend/.env or real credentials.

The development environment file is a template, not a secure production configuration. Configure Clerk verification keys, allowed origins, database settings, Redis, and provider credentials as required by your environment.

### 3. Start the canonical gateway

From the repository root:

~~~bash
cd Backend
python gateway.py
~~~

The canonical gateway listens on port 8001 by default.

Check the health endpoint:

~~~bash
curl http://127.0.0.1:8001/gateway/health
~~~

The readiness endpoint is:

~~~text
http://127.0.0.1:8001/gateway/ready
~~~

Backend/main.py is a legacy compatibility shim. Use Backend/gateway.py for new development and integrations.

### 4. Set up the frontend

In a second terminal, from the repository root:

~~~bash
cd Frontend
~~~

Create Frontend/.env.local using Frontend/.env.example as a starting point. Configure the gateway URL and Clerk publishable/secret keys for your Clerk development application.

Install and start the frontend:

~~~bash
pnpm install --frozen-lockfile
pnpm dev
~~~

The development frontend normally runs on port 3000.

### 5. Load the Chrome extension

1. Open chrome://extensions/ in Chrome.
2. Enable Developer mode.
3. Select Load unpacked.
4. Choose the repository's extension directory.
5. Open Gmail and use the ZeroPhish extension side panel.
6. Reload the extension after changing extension source files.

The extension manifest includes Gmail content-script access and optional website host permission for supported visual-check behavior. Review the permissions shown by Chrome before granting optional access.

## Backend API

The canonical API is implemented in Backend/gateway.py and runs on port 8001.

Core gateway endpoints include:

- POST /gateway/scan: submit an email for analysis.
- GET /gateway/status/{scan_id}: retrieve scan progress.
- GET /gateway/result/{scan_id}: retrieve a completed scan result.
- GET /gateway/audit/{scan_id}: retrieve the scan audit trail.
- GET /gateway/health: inspect gateway health information.
- GET /gateway/ready: inspect dependency readiness.
- GET /tier1/stream: receive authenticated Server-Sent Events.
- GET /metrics: expose Prometheus-compatible metrics.

The application also mounts authentication, incidents, webhooks, email scanning, analytics, awareness, and vision routers. Their exact paths and request schemas should be treated as defined by the current backend route and Pydantic model implementations.

The scan API requires a caller identity accepted by the gateway authentication dependency. A browser-side score or evidence list is advisory and must not be treated as server verification.

## Configuration

Start with:

- Backend/.env.example
- Frontend/.env.example

Important backend configuration areas include:

- ENV and ZEROPHISH_ENV for runtime mode.
- GATEWAY_PORT for the gateway listener.
- CLERK_SECRET_KEY, CLERK_JWT_KEY, CLERK_AUTHORIZED_PARTIES, and ALLOWED_ORIGINS for identity and request security.
- DATABASE_URL for SQL persistence.
- REDIS_URL for Redis-backed cache, rate limiting, and supported shared-state functions.
- GEMINI_API_KEY and TIER3 provider settings for AI analysis.
- WHOIS provider configuration for domain intelligence.
- ML_ENABLED, HF_MODEL_NAME, HF_MODEL_CACHE_DIR, ML_INFERENCE_TIMEOUT, and ML_DEVICE for the email model path.

Do not use example secrets. Do not place credentials in frontend source code, screenshots, issues, or commits.

## Data, models, and evaluation status

The repository includes a URL threat-feed ingestion and benchmark pipeline. Its adapters include Tranco, OpenPhish, and PhishTank sources, together with sample fallback data. The pipeline includes source-governance metadata, deduplication, dataset hashing, and a four-way domain-disjoint split for training, calibration, validation, and final test partitions.

These are useful building blocks, but the presence of ingestion and splitting code is not, by itself, a reproducible model evaluation.

Before using dataset or model performance as an external claim, publish a versioned evaluation report that records:

- The exact dataset snapshot and its SHA-256 hash.
- Source URLs, access dates, applicable licenses or terms, and any sample fallback records.
- Label definitions, filtering rules, preprocessing, and deduplication behavior.
- Train, calibration, validation, and final-test split manifests.
- Domain and time leakage checks.
- Model identifiers, immutable revisions, artifact hashes, tokenizer versions, and inference configuration.
- Precision, recall, F1, PR AUC, confusion matrix, and class distribution.
- Threshold analysis, false-positive and false-negative tradeoffs, and error analysis.
- Baseline comparison and an ablation that isolates the contribution of Tier 3 AI.

Backend/ml/metadata/models.json contains model identifiers, revisions, declared licenses, hashes, and evaluation fields. Treat those values as registry metadata, not independently verified model results. The email-model entry currently contains the SHA-256 digest of empty input, and the email-model loader does not enforce the registry's revision and digest when calling from_pretrained. The implementation can resolve a model by identifier and fetch it remotely if it is not cached. The registry and loading process therefore need an artifact-provenance verification step before those values can be presented as verified supply-chain evidence.

The repository contains evaluation and benchmark tooling, but this README does not claim that the reported registry metrics are independently reproduced or that a complete, versioned model comparison is currently part of CI.

## Security and privacy

The codebase includes several security-oriented controls:

- Server-authoritative Tier 1 analysis and advisory-only client scores.
- Clerk JWT verification and application-level role checks.
- Scan ownership checks for result and audit access.
- Input validation and bounded request/file handling.
- SSRF destination validation, redirect checks, and a pinned HTTP transport intended to reduce DNS-rebinding risk.
- Production startup checks for required database and Redis configuration.
- Rate limiting and cache controls.
- Bounded SSE queues and background-task lifecycle handling.
- AI prompt construction that treats email content as untrusted input, together with output validation.
- Static attachment triage and image input validation.
- CI workflows for dependency review, secret detection, and CodeQL analysis.

These controls have not been independently penetration-tested as part of this README update. A configured workflow is not proof that every possible attack has been prevented.

Privacy considerations:

- The extension reads email context from Gmail when the user initiates analysis.
- Email content is sent to the configured backend for analysis.
- If an external AI provider is enabled, relevant content may be sent to that provider.
- Uploaded EML files and attachments must be sample data or explicitly authorized material.
- Do not use private Gmail messages, personal data, or organizational mail for testing without consent and authorization.
- Define and document retention, deletion, access, and provider data-handling requirements before collecting real user feedback.

## Testing and current CI evidence

The repository has a GitHub Actions workflow at .github/workflows/ci.yml for backend tests, frontend checks, extension validation, dependency auditing, secret scanning, and container build verification. A separate CodeQL workflow is configured for Python and JavaScript analysis on pushes, pull requests, and a weekly schedule.

The following results were observed for the main-branch commit 304959b0f18503e24af097ce851ae7a9ea7ee37d on 5 December 2026:

- Backend pytest suite: 704 passed, 1 skipped, with 42 warnings.
- Backend statement coverage: 80% across 14,310 measured statements. The CI minimum is 65%.
- Separate multi-process restart durability check: 1 passed.
- SQLite and PostgreSQL migration upgrade/schema checks: passed.
- Frontend Vitest: 48 passed across 5 test files.
- Frontend TypeScript check: passed.
- Frontend ESLint: passed.
- Frontend standalone Next.js production build: passed.
- Chrome extension Node tests: 7 passed.
- Extension manifest validation and packaging: passed.
- Backend pip-audit: no known vulnerabilities reported for the audited requirements at that run.
- Frontend pnpm audit: 5 moderate advisories were reported. The workflow is configured to fail at high severity, so the audit step did not fail on those moderate findings.
- Gitleaks reported zero commits scanned in that run. That result is not sufficient evidence of a successful full-history secret audit.
- Backend Docker image build: passed.
- Frontend Docker image build: failed during TypeScript checking because Frontend/lib/extension-pipeline.test.ts imports ../../extension/tier1.js, but the frontend image build does not copy the extension directory.
- The current Compose frontend build context is also inconsistent with the monorepo-root package and lockfile paths expected by Frontend/Dockerfile.

The recorded workflow run is available at:

https://github.com/Sarvadnya07/ZeroPhish/actions/runs/47532771109

These results describe that CI run and commit only. They are not a statement about future commits or a live deployment.

### Run checks locally

Backend tests:

~~~bash
cd Backend
python -m pytest tests/ -v --timeout=60 --timeout-method=thread --cov=. --cov-report=term-missing
python -m pytest ../test_blackbox_durability.py -v --no-cov
~~~

Frontend checks:

~~~bash
cd Frontend
pnpm install --frozen-lockfile
pnpm test
pnpm exec tsc --noEmit
pnpm lint
pnpm build
~~~

Extension tests, from the repository root:

~~~bash
node --test extension/lib.test.mjs
~~~

Backend dependency audit:

~~~bash
cd Backend
python -m pip install pip-audit
python -m pip_audit -r requirements.txt
~~~

Frontend dependency audit:

~~~bash
cd Frontend
pnpm audit
~~~

Run the relevant test and security checks again after changing code or dependencies. Do not copy old CI results into a new release without checking the commit and workflow run they refer to.

## Deployment status

The repository contains backend and frontend Dockerfiles and a Docker Compose configuration for PostgreSQL, Redis, the backend, and the frontend.

The latest observed CI run built the backend container but failed to build the frontend container. The frontend Dockerfile currently builds from monorepo-root files and the repository's CI uses the repository root as the Docker build context. The Compose file currently sets the frontend build context to ./Frontend, which does not provide those root-level workspace files.

Docker Compose is therefore not a verified deployment route on the audited commit. Do not describe the container deployment as working until the build context and missing extension import are corrected and the complete Compose stack is tested.

The local development setup above is not a substitute for a deployment validation. No public live instance, working public demo, or recorded end-to-end Gmail demonstration is claimed here.

## Known limitations and current work

The following work remains before ZeroPhish should be promoted as a validated security case study:

1. Fix the frontend container build and align the Docker Compose build context with the monorepo workspace.
2. Correct the model registry and enforce immutable model revisions and artifact hash verification.
3. Publish dataset provenance, source terms, frozen snapshots, preprocessing, and split manifests.
4. Run and publish reproducible email and URL model evaluations, including baseline comparisons and threshold analysis.
5. Demonstrate whether URLBERT and ONNX are used with real model artifacts in a defined product path; keep mock and shadow results clearly separated.
6. Add a controlled, independently reviewable Gemini ablation to measure the contribution of Tier 3.
7. Document API request/response contracts, authentication, error behavior, and a repeatable API test report.
8. Validate extension behavior against controlled Gmail test messages and record screenshots or a demonstration.
9. Publish a threat model, security validation report, privacy/retention policy, and an independent security review.
10. Measure scan latency, model loading time, memory consumption, and behavior under concurrent requests.
11. Resolve the five moderate frontend dependency advisories and make the secret-scan run cover a meaningful commit range and repository history.
12. Add a valid top-level license only after the project owner chooses and verifies the license and any third-party compatibility requirements.

## Documentation

Start with [docs/INDEX.md](docs/INDEX.md).

Useful documents include:

- [Architecture and operations](docs/ARCHITECTURE_AND_OPERATIONS.md)
- [Testing and deployment](docs/TESTING_AND_DEPLOYMENT.md)
- [Security assessment](docs/SECURITY_ASSESSMENT.md)
- [Production deployment guide](docs/PRODUCTION_DEPLOYMENT_GUIDE.md)
- [Tier 1 detection architecture](docs/TIER_1_DETECTION_ARCHITECTURE.md)
- [Security adversarial validation](docs/SECURITY_ADVERSARIAL_VALIDATION.md)
- [P1 operations runbook](docs/ZERO_PHISH_P1_OPERATIONS_RUNBOOK.md)

Historical reports and acceptance documents should be read with their status and scope in mind. They are not a substitute for current source, reproducible test commands, and current CI evidence.

## Contributing

Contributions should improve ZeroPhish directly and preserve its security boundaries.

Before opening a pull request:

1. Explain the user or security problem being addressed.
2. Keep browser-supplied data untrusted.
3. Add or update tests for changed behavior.
4. Run the relevant backend, frontend, extension, and security checks.
5. Document configuration changes, limitations, and any external data or model dependencies.
6. Do not include credentials, private emails, private datasets, or other sensitive data.

## License

No top-level LICENSE file was present in the repository at the time of this README update. The README therefore does not claim that the ZeroPhish repository is MIT-licensed or otherwise open-source licensed.

Model weights, datasets, feed sources, and third-party dependencies can have separate licenses and terms. Verify those terms independently before redistributing data, model artifacts, or a packaged application.

## Contact and project links

- Repository: https://github.com/Sarvadnya07/ZeroPhish
- Issues: https://github.com/Sarvadnya07/ZeroPhish/issues
- Pull requests: https://github.com/Sarvadnya07/ZeroPhish/pulls
- GitHub Actions: https://github.com/Sarvadnya07/ZeroPhish/actions

ZeroPhish is a work in progress. Claims about detection quality, model performance, deployment readiness, and security should be updated only when supported by reproducible evidence.
