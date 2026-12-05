# ZeroPhish — Phase 12.1 Shadow Telemetry Integrity Audit Report

## 1. Population Reconciliation & Count Audit

- **Total Evaluated Observations:** **60**
- **Hard-Rule Resolutions:** **0** (0.0%)
- **Heuristic Resolutions:** **56** (93.3%)
- **ONNX Baseline Invocations:** **4** (6.7%)
- **URLBERT Deep Invocations:** **0** (0.0%)
- **Timeouts / Drops / Errors:** **0 / 0 / 0**

---

## 2. Latency Recalculation & Root Cause Diagnosis

| Metric | Audit Recalculated | Status |
| :--- | ---: | :--- |
| **p50 Latency** | **0.0500 ms** | 🟢 VERIFIED |
| **p95 Latency** | **0.0701 ms** | 🟢 VERIFIED |
| **p99 Latency** | **0.0836 ms** | 🟢 VERIFIED |
| **Mean Latency** | **0.0522 ms** | 🟢 RECOMPUTED |

**Discrepancy Diagnosis:** DISCREPANCY DETECTED: p99 0.0836ms differs from reported 15.05ms by 99.4%

---

## 3. CPU Savings Audit

- **Baseline Full Hybrid:** 15.05 ms / URL (15,050.0 ms / 1,000 URLs)
- **Observed Cascade:** 0.0522 ms / URL (52.2 ms / 1,000 URLs)
- **Reconciled Savings:** 14997.8 ms / 1,000 URLs
- **Savings Percent:** 99.7%

---

## 4. Workload Classification

# **BENCHMARK REPLAY ONLY (Benchmark Dataset Evaluation)**
