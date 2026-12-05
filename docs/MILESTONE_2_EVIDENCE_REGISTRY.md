# ZeroPhish Milestone 2 — Evidence Registry and Baseline

**Snapshot date:** 2026-12-05  
**Repository:** `Sarvadnya07/ZeroPhish`  
**Default branch:** `main`  
**Baseline commit:** `a8c36485c54f71f6d6a4fbc838c08812c1a4b6de`  
**Baseline branch:** `milestone2/phase0-evidence-baseline` (created from the exact baseline commit)  
**Status:** Phase 0 baseline captured; Phases 1–4 not yet accepted.

This document is an evidence registry, not a declaration of production readiness. It separates source inspection, GitHub-hosted CI evidence, repository-authored reports, and unverified runtime claims. A green static/unit-test workflow is not equivalent to live infrastructure or production validation.

## 1. Repository snapshot

| Attribute | Observed value |
|---|---:|
| Public repository | Yes |
| Default branch | `main` |
| Baseline commit | `a8c36485c54f71f6d6a4fbc838c08812c1a4b6de` |
| Repository size reported by GitHub | 3,007 KB |
| Tree entries | 713 |
| Files / directories | 619 / 94 |
| Backend files | 399 |
| Frontend files | 107 |
| Extension-related files | 17 |
| Documentation files under `docs/` | 51 |
| Backend test files | 86 |
| Files under `Backend/ml/benchmarks/` | 158 |
| Stars / forks | 2 / 0 |
| Open issues | 0 |
| Pull requests | 59 total: 56 merged, 3 closed unmerged, 0 open |
| Releases | 0 |
| GitHub license detection | None |
| GitHub topics / homepage | None / unset |

Counts are from the GitHub API tree and repository metadata at the snapshot commit. “Extension-related files” is the count under the repository's `extension/` path, not a count of all extension references elsewhere.

## 2. Evidence classification

Status meanings:

- **Verified:** directly observed in repository source, GitHub metadata, or a completed CI run.
- **Documented:** described by a repository document or report, but not independently demonstrated by the evidence reviewed here.
- **Partial:** implementation or evidence exists, but a material validation gap remains.
- **Unverified:** cannot be established from the available GitHub evidence.
- **Failed:** a current acceptance signal is failing.

| Capability / claim | Status | Evidence and caveat |
|---|---|---|
| Modular FastAPI backend and gateway | Verified | Source tree contains gateway, tier, security, repository, infrastructure and service modules. |
| Next.js frontend | Verified | Frontend source and successful latest CI frontend job. |
| Chrome Manifest V3 extension | Verified / Partial | Manifest, extension code and packaging exist; latest CI's seven Node tests pass. Real Chrome/Gmail E2E remains unverified. |
| SQL-backed scan persistence | Documented / Partial | Repository and migration implementation exist; latest CI does not establish live PostgreSQL runtime behaviour. |
| Redis cross-worker coordination and rate limiting | Documented / Partial | Implementation and phase evidence documents exist; latest two live-Redis tests are skipped without `TEST_REAL_REDIS_URL`. |
| Cross-worker SSE | Documented / Partial | Implementation and PR #57 are merged; live multi-process Redis integration remains environment-dependent. |
| Gateway scan audit trail | Verified / Partial | Audit repository, migration, gateway call sites and tests exist on main. The old feature branch remains divergent; do not cherry-pick it wholesale. |
| SSRF controls | Verified / Partial | Source inspection found destination validation, IP-range checks, DNS resolution and pinned transport. Independent live network/TLS/redirect adversarial testing remains required. |
| Authentication / scan ownership | Verified / Partial | Auth and ownership checks are present in gateway source; external identity-provider integration and browser-session flows need runtime validation. |
| Backend unit/regression suite | Failed | Latest main CI run collected 702 outcomes: 698 passed, 2 failed, 2 skipped. |
| Backend coverage | Partial | Job reports 80%; the separate coverage enforcement step was skipped because pytest failed. |
| Frontend tests / typecheck / lint / build | Verified for CI environment | Latest workflow frontend job passed: 48 Vitest tests, TypeScript, ESLint, production build and dependency audit. |
| Extension unit tests / package | Verified for CI environment | Seven Node tests and package/manifest checks passed; not a browser acceptance test. |
| CodeQL | Verified for baseline commit | Latest CodeQL push workflow completed successfully. |
| Gitleaks | Documented / Partial | Prior CI/report evidence says it passed; inspect allowlist/fixture context before treating as a complete secret-history assurance. |
| Python dependency audit | Verified for latest CI job | Backend dependency audit passed in latest workflow. |
| Frontend dependency audit | Verified for latest CI job | Frontend dependency audit passed in latest workflow. |
| Docker image build | Unverified | Container build job was skipped because the backend job failed. |
| PostgreSQL production runtime | Unverified | SQLite migration checks are not PostgreSQL runtime evidence. |
| Production deployment | Unverified | No deployment evidence was inspected; no GitHub release exists. |
| ML model performance | Partial / Not established | Benchmark artifacts exist, but the cascade evaluator uses mock predictors. Existing metrics must not be represented as real URLBERT/ONNX model performance. |
| Dataset provenance / reproducibility | Partial | Dataset manifests and audit artifacts exist; sample size, source licensing, split reproducibility and canonical artifact generation need a focused audit. |
| Public license | Failed | README advertises MIT and links to `LICENSE`; the file is absent and GitHub reports no license. |
| Main-branch protection | Failed | GitHub reports `main` as unprotected. The repository ruleset `zerophish_ruleset` has enforcement disabled and only deletion/non-fast-forward rules. |
| Public documentation accuracy | Partial | Extensive documentation exists, but there are stale Gemini references, local machine file links and conflicting benchmark generations. |

## 3. Current CI baseline

Latest workflow run for baseline commit:

- [ZeroPhish CI — run 47525585645](https://github.com/Sarvadnya07/ZeroPhish/actions/runs/47525585645)
- [CodeQL — run 47525585647](https://github.com/Sarvadnya07/ZeroPhish/actions/runs/47525585647)
- [Backend job logs](https://github.com/Sarvadnya07/ZeroPhish/actions/runs/47525585645/job/145691299502)

Observed results:

| Job / gate | Result |
|---|---|
| Backend pytest | **698 passed, 2 failed, 2 skipped** |
| Backend reported coverage | 80%; enforcement step skipped |
| Frontend | Passed |
| Extension | Passed |
| Backend dependency audit | Passed |
| Frontend dependency audit | Passed |
| Gitleaks | Passed |
| Container build | Skipped after backend failure |
| CodeQL | Passed |

The two backend failures are `test_multi_worker_2_processes` and `test_multi_worker_4_processes` in `Backend/tests/test_p1_01a_lifecycle.py`. Both fail while waiting for the writer process's initial queue signal. The current failure does not by itself identify whether the cause is child-process startup, IPC, fixture setup, or an unreported child exception. Phase 1 must preserve the failing reproduction, capture child exit codes/stderr and establish root cause; simply increasing the timeout is not an acceptable fix.

Two live-Redis tests were skipped because `TEST_REAL_REDIS_URL` was not configured.

## 4. Git and branch reconciliation

Remote branches at snapshot:

- `main`: baseline commit above.
- `phase1.11/p1-03-gateway-scan-audit-trail`: diverged from main, **2 commits ahead and 6 behind**.
- `fix/frontend-audit-ci`: 7 commits behind main, no unique commits.
- `phase1.11/p1-01a-shared-scan-lifecycle`: 20 commits behind main, no unique commits.
- `phase1.11/p1-01b-cross-worker-sse`: 14 commits behind main, no unique commits.
- `phase1.11/p1-02-distributed-rate-limiting`: 10 commits behind main, no unique commits.

PR #57 (cross-worker SSE) and PR #58 (distributed rate limiting) are merged. PR #59 (frontend dependency remediation) is merged. PR #60 (preliminary verdict semantics) is merged at the baseline commit.

The P1-03 branch's two unique commits touch gateway, repositories, models, migration, audit logger, tests and evidence documentation. Main already contains an audit trail implementation. Treat this as a targeted diff-review task, not a merge request: compare each unique change against current main and retain only a demonstrated missing fix.

All 11 observed branches report `protected: false`. The repository ruleset `zerophish_ruleset` is `disabled`. No settings were changed.

## 5. ML evidence register

The ML path contains separate email, URL and cascade components. They must not be collapsed into one performance claim.

| Evidence | Current interpretation |
|---|---|
| `Backend/ml/url_predictor.py` | Real predictor implementations and mock predictor path coexist. |
| `Backend/ml/cascade.py` | Cascade can default to mock predictors when real predictors are not injected. |
| `Backend/ml/benchmark/cascade_evaluator.py` | Benchmark evaluator constructs mock URL predictors for ONNX, URLBERT and hybrid paths. |
| `Backend/ml/benchmarks/url_benchmark_v5/` | Contains evaluation, manifests and split artifacts; these are not sufficient to establish real model performance. |
| `Backend/ml/benchmarks/url_benchmark_v5_audit/` | Audit acknowledges mock/heuristic baseline limitations. |
| `Backend/ml/benchmarks/url_benchmark_v5_cascade_candidate/stage_trace.json` | Reviewed trace has 13 samples, no ONNX/URLBERT calls and all-negative cascade predictions. This is not a valid real-model performance demonstration. |
| `Backend/ml/benchmark/external_dataset.py` | External dataset ingestion code exists; provenance, license, deduplication and exact reproducibility still require validation. |

**Important restriction:** Do not use existing v5 ROC-AUC, PR-AUC, calibration, latency or cascade-savings values in public marketing as verified real-model results until Phase 2 reruns evaluation through the actual production inference implementations and independently checks the artifacts.

Phase 2 must establish:
1. Immutable dataset/version manifests and source/license provenance.
2. Deterministic train/calibration/validation/test split generation with domain/entity leakage checks.
3. Actual model loading and inference (no mock fallback in evaluation mode).
4. Explicit model/config/checkpoint hashes and environment versions.
5. Ground-truth confusion matrices, PR-AUC, ROC-AUC, precision, recall, F1, FPR/FNR, calibration and confidence intervals.
6. Hard-negative, adversarial, temporal and unseen-domain evaluation.
7. Latency distributions measured on specified hardware, separated from mock/theoretical estimates.
8. A fail-closed benchmark gate that rejects mock predictors and empty model-call traces.

## 6. Existing work to preserve

The following areas already have substantial implementation or evidence and should not be rebuilt without a confirmed defect:

- FastAPI gateway and layered Tier 1/2/3 architecture.
- SQL repository abstraction and scan lifecycle.
- Redis-backed coordination, distributed rate limiting and cross-worker SSE.
- Gateway scan audit trail.
- Authentication, ownership and operational/admin authorization controls.
- SSRF/DNS validation and pinned transport.
- Next.js dashboard and current CI frontend quality gates.
- Chrome Manifest V3 extension and package workflow.
- Dependency auditing, CodeQL and secret scanning workflows.
- Existing architecture, security, operations and phase evidence documents.
- Existing ML data/benchmark tooling, subject to Phase 2 validity corrections.

## 7. Prioritized Milestone 2 backlog

| Priority | Item | Acceptance evidence | Phase |
|---|---|---|---|
| P0 | Root-cause and fix two multiprocessing CI failures | Reproducible regression test; child error propagation; full backend suite green | 1 |
| P0 | Replace mock-based URL cascade evaluation | Actual model invocation traces; mock use explicitly rejected in evaluation mode | 2 |
| P0 | Rebuild and independently verify canonical holdout metrics | Reproducible command, immutable manifests, correct metrics and documented limitations | 2 |
| P1 | Run live Redis integration tests | CI or controlled environment records successful live Redis tests | 1 |
| P1 | Validate PostgreSQL runtime and migrations | PostgreSQL service-backed integration evidence | 1 |
| P1 | Validate Docker build and startup path | Successful build and container health/readiness evidence | 1 |
| P1 | Chrome/Gmail extension E2E | Browser-driven test with controlled fixture/consented test account | 1/3 |
| P1 | Review P1-03 unique branch commits | Per-commit/file disposition; no blind cherry-pick | 1 |
| P1 | Resolve README MIT claim versus absent LICENSE | Correct license decision and consistent repository metadata | 3 |
| P1 | Reconcile Gemini provider documentation | Current provider/model/SDK details match code and official provider support | 3 |
| P1 | Remove machine-specific local file links from public docs | Repository-relative links; link check passes | 3 |
| P1 | Enable appropriate main-branch protection/rules | Explicit owner approval; required checks tested | 1 |
| P2 | Consolidate benchmark generations and identify canonical artifacts | One documented source of truth with provenance | 2/3 |
| P2 | Publish reproducible demo and case study | Demo script, sanitized fixtures, screenshots/video and limitations | 3/4 |
| P2 | Obtain independent external review | Reviewer scope, findings, disposition and consent recorded | 4 |

## 8. Phase exit conditions

### Phase 0 — Consolidate existing work

**Exit:** Repository baseline, branch state, existing implementation inventory, evidence registry and prioritized backlog are recorded. Major claims have explicit evidence classifications.

**Status:** Baseline recorded in this document. Further targeted source review may update individual entries.

### Phase 1 — Verify release readiness

**Exit:** No unresolved critical engineering defects; backend/frontend/extension required CI gates pass; PostgreSQL, Redis and Docker integration evidence is available; security-sensitive paths have targeted regression coverage; release limitations are explicit.

**Status:** Not started. Current CI is failing.

### Phase 2 — Establish detection credibility

**Exit:** Real-model evaluation is reproducible from documented commands and immutable manifests; no mocks enter the acceptance path; performance, calibration and limitations are independently checked.

**Status:** Not started. Existing cascade benchmark is not acceptable as real-model evidence.

### Phase 3 — Professionalize documentation and demo

**Exit:** Documentation matches implementation; license is resolved; a clean developer can reproduce setup and demo; all public claims link to evidence.

**Status:** Not started.

### Phase 4 — External validation and presentation

**Exit:** Independent review or consent-based feedback is recorded with issue disposition; public case study distinguishes implementation, measured results and limitations.

**Status:** Not started.

## 9. Scope and safety controls

- This programme is limited to ZeroPhish.
- Preserve existing branches, commits, tags, stashes and user changes.
- Do not force-push, rewrite history, hard-reset, delete user work or merge into `main`.
- Use isolated, reviewable branches and pull requests.
- Do not deploy, publish an extension, rotate credentials, change repository settings, or spend money without explicit authorization.
- Do not claim live PostgreSQL, Redis, Docker, Chrome or production verification unless the relevant environment was actually exercised.
- Keep synthetic/mock results separate from real-model results.
- Record exact commit SHA, command, environment, exit code and artifact path for every acceptance result.

---

**Phase 0 baseline source links**

- [Repository](https://github.com/Sarvadnya07/ZeroPhish)
- [Baseline commit](https://github.com/Sarvadnya07/ZeroPhish/commit/a8c36485c54f71f6d6a4fbc838c08812c1a4b6de)
- [Latest CI](https://github.com/Sarvadnya07/ZeroPhish/actions/runs/47525585645)
- [Latest CodeQL](https://github.com/Sarvadnya07/ZeroPhish/actions/runs/47525585647)
- [PR #60](https://github.com/Sarvadnya07/ZeroPhish/pull/60)
- [P1-03 divergent branch comparison](https://github.com/Sarvadnya07/ZeroPhish/compare/main...phase1.11/p1-03-gateway-scan-audit-trail)
- [ML cascade evaluator](https://github.com/Sarvadnya07/ZeroPhish/blob/main/Backend/ml/benchmark/cascade_evaluator.py)
- [ML cascade implementation](https://github.com/Sarvadnya07/ZeroPhish/blob/main/Backend/ml/cascade.py)
- [ML v5 audit](https://github.com/Sarvadnya07/ZeroPhish/blob/main/Backend/ml/benchmarks/url_benchmark_v5_audit/final_audit_report.md)
