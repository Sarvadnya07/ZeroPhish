# Deprecated URL Benchmark v5 Artifacts

> **INVALID AS MODEL-PERFORMANCE EVIDENCE — SAMPLE FIXTURES + MOCK PREDICTOR**

The historical v5 artifacts were generated from a 60-record hard-coded fixture corpus. The builder did not fetch Tranco or OpenPhish, despite the old source labels and manifests. The evaluator used `MockURLPredictor`; it did not execute real ONNX or URLBERT models.

Consequently:
- Accuracy, precision, recall, F1, ROC-AUC, PR-AUC, ECE and Brier values are smoke-test outputs only.
- Historical latency and RSS values are not measured model latency.
- The old source provenance and observation timestamps are not verified.
- The benchmark does not establish production detection quality or generalization.

The Phase 2 implementation marks the corpus `CURATED_FIXTURE`, changes the default builder to fail closed unless `allow_sample=True` is explicitly supplied, and emits `SAMPLE_FIXTURE_ONLY` metadata. The historical artifacts below are retained for audit history, not as performance claims.

Use the reproducible email evaluation workflow and its immutable dataset/model manifests for Phase 2 detection evidence. URLBERT/ONNX performance remains unmeasured until a source-backed, licensed URL evaluation corpus and real predictor integration are available.
