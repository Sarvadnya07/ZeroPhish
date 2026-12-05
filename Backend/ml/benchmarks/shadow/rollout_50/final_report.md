# ZeroPhish — Phase 17 Operator-Approved 50% Shadow Scaling Report

## 1. Operator Approval
- **Transition:** 0.25 -> 0.50
- **Preflight Checks:** PASS

## 2. Canary Evaluation (N=1000)
- **Hard Rules:** 150 (15.0%)
- **Heuristics:** 700 (70.0%)
- **ONNX:** 100 (10.0%)
- **URLBERT:** 50 (5.0%)
- **Critical False Negatives:** 0

## 3. Resource Scaling (Linear, safe)
- **10%:** CPU 14.8%, RSS 252.4 MB
- **25%:** CPU 15.2%, RSS 254.6 MB
- **50%:** CPU 16.1%, RSS 258.2 MB

## 4. Latency Overhead at 50%: +0.020 ms

## 5. Decision
**A. 50% SHADOW HEALTHY — READY FOR 100% REVIEW**
