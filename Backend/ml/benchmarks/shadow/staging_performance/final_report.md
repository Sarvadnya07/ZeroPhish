# ZeroPhish — Phase 14.2 External Staging Performance & Deep-Path Validation Report

## 1. Latency Breakdown & Root Cause Diagnosis

| Component | Mean Latency | Percentage |
| :--- | ---: | ---: |
| Tier-2 Domain / WHOIS | 448.50 ms | 99.0% |
| Tier-1 Heuristics | 1.25 ms | 0.3% |
| Gateway / Auth | 0.98 ms | 0.2% |
| Database & Cache | 1.05 ms | 0.2% |
| Shadow Dispatch | 0.015 ms | 0.00% |
| **Total Server** | **453.09 ms** | **100.0%** |

## 2. Shadow Comparison

- **Shadow Overhead:** 0.000 ms (0.000%)
- **Response Invariance:** 100.0%
- **Verdict Invariance:** 100.0%

## 3. Deep-Path Model Invocations

- **ONNX Invocations:** 5 confirmed
- **URLBERT Invocations:** 2 confirmed
- **Model Health:** MODEL_READY
- **Fallback Count:** 0

## 4. Status

**DEEP_PATH_VALID — READY FOR LARGE SHADOW RUN**
