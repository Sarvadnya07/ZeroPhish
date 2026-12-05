"""
Forensic Cascade Integrity, Invocation & Latency Audit Engine for Phase 10.1.
Audits every step of the multi-stage cascade:
Hard Rules -> Heuristics -> Fast ONNX -> Ambiguity Gate -> Deep URLBERT -> Fusion.
Validates safety equivalence, false-negative zero regressions, and theoretical latency bounds.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import numpy as np

BACKEND_DIR = Path(__file__).resolve().parents[2]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.benchmark.benchmark_v5 import BenchmarkV5DatasetBuilder
from ml.cascade import CascadePredictionResult, CascadeStage, URLDetectionCascade
from ml.data.splitting.disjoint_splitter import DomainDisjointSplitter
from ml.fusion import RiskFusionEngine
from ml.url_predictor import MockURLPredictor
from tier_2.analyzer import ThreatAnalyzer

logger = logging.getLogger(__name__)

BENCHMARK_ROOT = BACKEND_DIR / "ml" / "benchmarks"
CANDIDATE_DIR = BENCHMARK_ROOT / "url_benchmark_v5_cascade_candidate"
CANDIDATE_DIR.mkdir(parents=True, exist_ok=True)


class CascadeIntegrityAuditor:
    """Forensic auditor evaluating stage traces, invocation counts, safety equivalence, and latency."""

    @classmethod
    async def audit_cascade_integrity(cls) -> Dict[str, Any]:
        records, meta = BenchmarkV5DatasetBuilder.load_or_build_v5_candidate(allow_sample=True)
        splits, split_manifest = DomainDisjointSplitter.create_4way_split(records, seed=42)
        test_set = splits["FINAL_TEST"]
        test_y = [r.label for r in test_set]

        cascade = URLDetectionCascade(
            onnx_lower_threshold=0.20,
            onnx_upper_threshold=0.80,
            heuristics_lower_threshold=15.0,
            heuristics_upper_threshold=85.0,
            allow_mock=True,
        )

        mock_pred = MockURLPredictor()

        # -------------------------------------------------------------
        # 1. Full Execution Trace Audit
        # -------------------------------------------------------------
        stage_traces: List[Dict[str, Any]] = []
        cascade_predictions: List[int] = []
        full_hybrid_predictions: List[int] = []

        hard_rule_count = 0
        heuristics_resolved_count = 0
        onnx_invoked_count = 0
        urlbert_invoked_count = 0

        for r, y_true in zip(test_set, test_y):
            # Run Cascade
            c_res = await cascade.predict_cascade(r.original_url)
            casc_pred = 1 if c_res.final_score >= 50.0 else 0
            cascade_predictions.append(casc_pred)

            if c_res.stage_reached == CascadeStage.STAGE_HARD_RULE:
                hard_rule_count += 1
            elif c_res.stage_reached == CascadeStage.STAGE_HEURISTICS:
                heuristics_resolved_count += 1

            if c_res.onnx_invoked:
                onnx_invoked_count += 1
            if c_res.urlbert_invoked:
                urlbert_invoked_count += 1

            # Run Full Hybrid (Reference Baseline)
            h_val, _ = await ThreatAnalyzer._analyze_links([r.model_input])
            h_score = float(h_val)
            bert_res = await mock_pred.predict(r.model_input)
            hybrid_score = (h_score * 0.40) + ((bert_res.phishing_probability * 100.0) * 0.60)
            hybrid_pred = 1 if hybrid_score >= 50.0 else 0
            full_hybrid_predictions.append(hybrid_pred)

            trace_item = {
                "url": r.original_url,
                "label": y_true,
                "stage_reached": c_res.stage_reached.value,
                "onnx_invoked": c_res.onnx_invoked,
                "urlbert_invoked": c_res.urlbert_invoked,
                "reason_for_escalation": c_res.reason_for_escalation,
                "cascade_score": c_res.final_score,
                "cascade_pred": casc_pred,
                "full_hybrid_score": round(hybrid_score, 2),
                "full_hybrid_pred": hybrid_pred,
                "disagreement": (casc_pred != hybrid_pred),
                "prediction_source": "MOCK_CASCADE_SMOKE_FIXTURE",
            }
            stage_traces.append(trace_item)

        total_samples = len(test_set)
        urlbert_invocation_rate_pct = (urlbert_invoked_count / max(total_samples, 1)) * 100.0
        onnx_invocation_rate_pct = (onnx_invoked_count / max(total_samples, 1)) * 100.0
        hard_rule_rate_pct = (hard_rule_count / max(total_samples, 1)) * 100.0
        heuristics_rate_pct = (heuristics_resolved_count / max(total_samples, 1)) * 100.0

        # -------------------------------------------------------------
        # 2. Safety Equivalence & False-Negative Gate
        # -------------------------------------------------------------
        cascade_regressions: List[str] = []
        cascade_only_fp: List[str] = []
        cascade_only_fn: List[str] = []

        for trace in stage_traces:
            y = trace["label"]
            cp = trace["cascade_pred"]
            hp = trace["full_hybrid_pred"]

            # False-negative regression check: Hybrid caught it, but Cascade missed it
            if hp == 1 and cp == 0 and y == 1:
                cascade_regressions.append(trace["url"])

            if cp == 1 and hp == 0 and y == 0:
                cascade_only_fp.append(trace["url"])
            if cp == 0 and hp == 1 and y == 1:
                cascade_only_fn.append(trace["url"])

        # -------------------------------------------------------------
        # 3. Measurement and safety status
        # -------------------------------------------------------------
        latency_audit = {
            "status": "NOT_MEASURED",
            "reason": (
                "The cascade and reference path use MockURLPredictor. "
                "No real ONNX/URLBERT inference, latency, or RSS measurement is performed."
            ),
            "urlbert_invocation_rate_pct": round(urlbert_invocation_rate_pct, 1),
        }

        # -------------------------------------------------------------
        # 4. Save sample-only audit artifacts
        # -------------------------------------------------------------
        with open(CANDIDATE_DIR / "stage_trace.json", "w", encoding="utf-8") as f:
            json.dump(
                {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "evaluation_status": "SAMPLE_FIXTURE_ONLY",
                    "dataset_kind": "CURATED_FIXTURE",
                    "source_provenance_status": "UNVERIFIED",
                    "predictor_type": "MockURLPredictor",
                    "performance_claims_allowed": False,
                    "total_evaluated_samples": total_samples,
                    "traces": stage_traces,
                },
                f,
                indent=2,
            )

        safety_report = {
            "total_samples": total_samples,
            "comparison_reference": "Full-hybrid MockURLPredictor output; not ground truth.",
            "cascade_regressions_count": len(cascade_regressions),
            "cascade_regressions": cascade_regressions,
            "cascade_only_false_positives": cascade_only_fp,
            "cascade_only_false_negatives": cascade_only_fn,
            "safety_gate_status": "MOCK_REFERENCE_ONLY",
            "safety_gate_passed": None,
        }
        with open(CANDIDATE_DIR / "safety_equivalence.json", "w", encoding="utf-8") as f:
            json.dump(safety_report, f, indent=2)

        audit_summary = {
            "evaluation_status": "SAMPLE_FIXTURE_ONLY",
            "dataset_kind": "CURATED_FIXTURE",
            "source_provenance_status": "UNVERIFIED",
            "predictor_type": "MockURLPredictor",
            "performance_claims_allowed": False,
            "invocation_rates": {
                "hard_rule_resolution_rate_pct": round(hard_rule_rate_pct, 1),
                "heuristics_resolution_rate_pct": round(heuristics_rate_pct, 1),
                "onnx_invocation_rate_pct": round(onnx_invocation_rate_pct, 1),
                "urlbert_invocation_rate_pct": round(urlbert_invocation_rate_pct, 1),
            },
            "latency": latency_audit,
            "safety": safety_report,
            "overall_decision": (
                "NOT_EVALUATED — fixture-only mock comparison; no production readiness verdict"
            ),
        }

        with open(CANDIDATE_DIR / "cascade_integrity_audit.json", "w", encoding="utf-8") as f:
            json.dump(audit_summary, f, indent=2)

        md_report = f"""# ZeroPhish — Cascade Smoke Audit (Sample-Only)

> **Not a model evaluation or release-readiness report.** This run uses curated fixture URLs and MockURLPredictor. It does not establish URLBERT/ONNX accuracy, false-negative safety, latency, or production readiness.

## Execution trace

- Dataset kind: **CURATED_FIXTURE**
- Source provenance: **UNVERIFIED**
- Predictor: **MockURLPredictor**
- Samples exercised: **{total_samples}**
- Performance claims allowed: **No**

The invocation percentages below describe only the current smoke-test control flow. They are not model performance metrics.

- Hard-rule path: {hard_rule_rate_pct:.1f}%
- Heuristics path: {heuristics_rate_pct:.1f}%
- ONNX path invocation: {onnx_invocation_rate_pct:.1f}%
- URLBERT path invocation: {urlbert_invocation_rate_pct:.1f}%

## Measurement status

**Latency:** NOT MEASURED. Real ONNX/URLBERT models are not executed by this smoke test.

## Safety comparison

The recorded disagreement count compares the cascade with a full-hybrid MockURLPredictor reference. That reference is not ground truth; therefore the safety gate is **MOCK_REFERENCE_ONLY**, not passed.

## Verdict

**NOT EVALUATED.** Do not use this artifact to claim detection accuracy, zero false-negative regressions, latency savings, or release readiness.
"""
        with open(CANDIDATE_DIR / "final_cascade_audit_report.md", "w", encoding="utf-8") as f:
            f.write(md_report)

        return audit_summary
