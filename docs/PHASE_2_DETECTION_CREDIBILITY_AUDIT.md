# Phase 2 — Detection Credibility Audit

**Audit date:** 2026-12-05  
**Repository:** `Sarvadnya07/ZeroPhish`  
**Source snapshot:** `main` at `b1db8ed` (source review); Phase 2 implementation is isolated on `phase2/detection-credibility`.

## Executive finding

ZeroPhish has detection code and benchmark infrastructure, but the current repository does **not** yet provide defensible, reproducible evidence of production detection performance. Several displayed metrics are hard-coded, the URL benchmark uses mock predictors, and the v5 benchmark's source labels overstate its provenance.

Until these issues are corrected, accuracy, precision, recall, F1, false-positive rate, false-negative rate, ROC-AUC, PR-AUC, and latency values from the existing v5 artifacts must not be presented as measured ZeroPhish performance.

## Confirmed findings

### 1. Analytics exposes fabricated model-performance values

Both `InMemoryAnalyticsRepository` and `SQLAnalyticsRepository` initialize `ModelMetrics` with fixed values:

| Metric | Hard-coded value |
|---|---:|
| Accuracy | 97.2% |
| Precision | 96.8% |
| Recall | 97.5% |
| F1 | 97.1% |
| False-positive rate | 3.2% |
| False-negative rate | 2.5% |
| Average latency | 320 ms |

These values are not calculated from a versioned evaluation run. The repository also increments `total_inferences` for every scan event, even when the model may not run. Reviewing a false-positive report changes the reported false-positive rate using `fp_delta / total_inferences`, without a complete labeled confusion matrix.

This is not a valid evaluation methodology. Phase 2 replaces these values with an explicit `NOT_EVALUATED` state until a reproducible evaluation artifact is attached.

### 2. Tier 2 model output semantics need explicit verification

The live email-analysis path calls `PhishingMLModel` from `Backend/tier_2/analyzer.py`. Its default model is:

`cybersectony/phishing-email-detection-distilbert_v2.1`

The model emits four classes, while its configuration exposes generic `LABEL_0`...`LABEL_3` labels. ZeroPhish falls back to class index 1 as the phishing probability.

The model card's sample label map and the newer v2.0 training-dataset label map are inconsistent:

- The v2.1 model card's example maps index 1 to `phishing_url` and index 3 to `phishing_url_alt`.
- The v2.0 dataset card maps index 1 to `phishing_email` and index 3 to `phishing_url`.

Therefore class-index semantics must be verified against the exact immutable checkpoint and training-label schema. Do not assume a generic class-1 probability is a valid phishing-email probability. Pin model revision, tokenizer revision, and explicit class mapping before reporting results.

References:
- Model: https://huggingface.co/cybersectony/phishing-email-detection-distilbert_v2.1
- Dataset: https://huggingface.co/datasets/cybersectony/PhishingEmailDetectionv2.0

### 3. URLBERT/ONNX cascade benchmark is mock-based and not the live gateway path

- `Backend/ml/benchmark/cascade_evaluator.py` instantiates `MockURLPredictor` for ONNX-only, URLBERT-only, and hybrid comparisons.
- `URLDetectionCascade` defaults to `MockURLPredictor` when real predictors are not supplied.
- The cascade is called by shadow/benchmark components; it is not wired into the current gateway scan request path.
- Existing cascade results therefore do not demonstrate URLBERT or ONNX production performance.

Treat the URLBERT/ONNX cascade as experimental until real predictors are explicitly loaded, version-pinned, evaluated, and integrated into a documented live path.

### 4. v5 URL benchmark source provenance is overstated

`Backend/ml/benchmark/benchmark_v5.py` constructs 30 benign and 30 phishing records from hard-coded seed lists. It does not fetch Tranco or OpenPhish data. Nevertheless, it assigns source labels such as `tranco_bulk_and_cdn` and `openphish_live_and_adversarial`, creates source-record IDs from URL hashes, and uses hard-coded dates for `observed_at`, `first_seen`, and `last_seen`.

The v5 source manifest reports live source access. That claim is not supported by the builder implementation. The `allow_sample` parameter is also unused.

The 60-record corpus and 13-domain final holdout are useful as a deterministic smoke fixture, not as a representative real-world performance benchmark.

### 5. Source governance defaults are not defensible

- The OpenPhish adapter currently claims commercial use is allowed and marks the Community Feed approved. OpenPhish's Community Feed terms restrict use to qualifying research and prohibit product development/operational use and redistribution without applicable written permission. The adapter must fail closed until permission or an approved academic-use arrangement is documented.
- The Tranco adapter claims an MIT license and unrestricted commercial/redistribution rights. Tranco aggregates upstream sources with differing terms; a blanket MIT assertion is unsupported. Preserve list IDs and attribution, and keep the source disabled until its exact use and redistribution rights are reviewed.
- PhishTank feed transport has been changed to HTTPS in the Phase 1 release-readiness work. Its API-key path must remain redacted from logs and reports.

References:
- OpenPhish terms: https://openphish.com/terms.html
- Tranco methodology and sources: https://tranco-list.eu/

### 6. Candidate evaluation corpora

Potentially useful, attribution-compatible external corpora identified for evaluation:

- **MeAJOR:** 108,685 preprocessed phishing/legitimate email records; CC BY 4.0. Use only after verifying the downloaded file checksum, schema, source distribution, deduplication and overlap with model training data. DOI: https://doi.org/10.5281/zenodo.18471483
- **Phishing validation emails v3:** 2,000 labeled messages under CC BY 4.0; 1,900 are generated_v3 and 100 are original_v1. The data dictionary explicitly says the original_v1 provenance is unverified, so do not describe those 100 as verified real-world messages. The CSV contains only email text and label; metadata provides source_category, template_id and has_url. Treat generated_v3 and original_v1 as separate cohorts, and do not describe the full set as a representative production distribution. DOI: https://doi.org/10.5281/zenodo.23954793

Do not evaluate a model on its own training corpus and call that independent validation. The validation v3 corpus is a candidate external holdout; its template metadata should be used for group-aware analysis.

## Required evaluation design

1. **Immutable model registry:** model ID, full revision SHA, tokenizer revision, model-file hashes, framework versions, explicit class mapping, input contract, device and inference settings.
2. **Dataset provenance:** DOI/source URL, license, attribution, retrieval timestamp, source snapshot/list ID, file SHA-256, row count, label mapping, deduplication procedure and known overlap risks.
3. **Leakage control:** deduplicate normalized message bodies; split by source and template where possible; keep the external validation corpus out of training and threshold selection.
4. **Separate tasks:** evaluate email-body classification, URL heuristics, and experimental URLBERT/ONNX models separately. Do not merge their metrics into a single score.
5. **Metrics:** confusion matrix, accuracy, precision, recall, F1, specificity, FPR, FNR, balanced accuracy, ROC-AUC, PR-AUC, calibration (ECE/Brier), bootstrap 95% confidence intervals, cohort breakdowns and measured latency.
6. **Threshold discipline:** select thresholds on a validation cohort only; freeze them before final holdout evaluation. Report the operating point and class prevalence.
7. **Reproducibility:** one documented CLI and a manual CI workflow that downloads versioned datasets, verifies checksums, runs inference, and uploads immutable reports. No URLs from datasets may be visited during evaluation.
8. **Honest product telemetry:** dashboard metrics remain `NOT_EVALUATED` until an evaluation run with dataset/version/run ID and complete metrics is attached. Operational scan counts and user feedback must never mutate offline accuracy or error rates.

## Phase 2 exit condition

A reproducible evaluation run must identify the exact model and dataset revisions, pass provenance and leakage checks, report all required metrics by cohort, and be independently rerunnable. Until then, the URL cascade and any unvalidated model remain explicitly experimental/unmeasured.
