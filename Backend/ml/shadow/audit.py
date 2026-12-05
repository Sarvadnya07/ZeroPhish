"""
Forensic Shadow Telemetry & Statistical Consistency Auditor for Phase 12.1.

Audits the raw observation population, diagnoses placeholder artifacts,
recomputes latency quantiles and CPU savings from raw arrays, and verifies
population consistency.

This auditor performs an independent forensic analysis of shadow telemetry
data to validate reported metrics and identify any discrepancies.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

from ml.benchmark.benchmark_v5 import BenchmarkV5DatasetBuilder
from ml.shadow.config import RolloutStage, ShadowConfig, ShadowMode
from ml.shadow.metrics import ShadowMetricsAggregator
from ml.shadow.models import DisagreementTaxonomy, ExtendedShadowObservation, ShadowStatus
from ml.shadow.service import ExtendedShadowService
from tier_2.analyzer import ThreatAnalyzer

logger = logging.getLogger(__name__)

# Constants
SHADOW_DIR = Path(__file__).resolve().parents[2] / "ml" / "benchmarks" / "shadow"
AUDIT_DIR = Path(__file__).resolve().parents[2] / "ml" / "benchmarks" / "shadow_audit"
AUDIT_DIR.mkdir(parents=True, exist_ok=True)

# Default thresholds for audit warnings
P99_DISCREPANCY_THRESHOLD_PCT = 10.0
MIN_OBSERVATIONS_FOR_LATENCY = 10
SAVINGS_DISCREPANCY_THRESHOLD_PCT = 20.0


@dataclass
class AuditResult:
    """Container for audit results."""
    total_observations: int
    hard_rules: int
    heuristics: int
    onnx_calls: int
    urlbert_calls: int
    timeouts: int
    dropped: int
    errors: int
    p50_ms: float
    p95_ms: float
    p99_ms: float
    mean_ms: float
    discrepancy_diagnosis: Dict[str, Any]
    workload_classification: str
    evaluation_status: str = "SAMPLE_FIXTURE_ONLY"
    dataset_kind: str = "CURATED_FIXTURE"
    performance_claims_allowed: bool = False


class ShadowTelemetryAuditor:
    """
    Forensic engine auditing raw shadow observation populations and statistical consistency.

    This auditor:
    1. Loads the benchmark dataset and executes shadow observations.
    2. Computes independent counts and distributions.
    3. Recalculates latency quantiles from raw observation arrays.
    4. Diagnoses discrepancies with reported metrics.
    5. Generates audit reports (JSON and Markdown).
    """

    @classmethod
    async def run_forensic_audit(
        cls,
        sample_count: Optional[int] = None,
        shadow_config: Optional[ShadowConfig] = None,
    ) -> Dict[str, Any]:
        """
        Run a complete forensic audit of shadow telemetry.

        Args:
            sample_count: Number of samples to audit. If None, use full dataset.
            shadow_config: Shadow configuration. Defaults to 100% staging mode.

        Returns:
            Audit results dictionary.
        """
        logger.info("Starting forensic shadow telemetry audit...")

        # 1. Load dataset
        records, meta = BenchmarkV5DatasetBuilder.load_or_build_v5_candidate(allow_sample=True)
        if sample_count:
            records = records[:sample_count]
            logger.info("Using %d samples for audit", len(records))
        else:
            logger.info("Using full dataset (%d records)", len(records))

        # 2. Prepare test samples with heuristic scores
        test_samples: List[Tuple[str, str, float]] = []
        for r in records:
            try:
                h_val, _ = await ThreatAnalyzer._analyze_links([r.model_input])
                p_score = float(h_val)
                p_verdict = (
                    "CRITICAL" if p_score >= 65.0 else
                    "SUSPICIOUS" if p_score >= 35.0 else
                    "SAFE"
                )
                test_samples.append((r.original_url, p_verdict, p_score))
            except Exception as e:
                logger.warning("Failed to analyze %s: %s", r.model_input[:50], e)

        if not test_samples:
            raise ValueError("No valid test samples available for audit")

        # 3. Execute 100% Shadow Evaluation
        config = shadow_config or ShadowConfig(
            mode=ShadowMode.STAGING,
            sample_rate=1.00,
            timeout_ms=2000,
            max_concurrency=10,
        )
        service = ExtendedShadowService(config=config)

        raw_observations: List[ExtendedShadowObservation] = []
        for url, p_verdict, p_score in test_samples:
            try:
                obs = await service.execute_observation(url, p_verdict, p_score)
                raw_observations.append(obs)
            except Exception as e:
                logger.error("Observation failed for %s: %s", url[:50], e)

        logger.info("Recorded %d observations", len(raw_observations))

        # 4. Independent Counts & Distribution
        total_obs = len(raw_observations)
        hard_rules = sum(1 for o in raw_observations if o.hard_rule_triggered)
        heuristics = sum(1 for o in raw_observations if o.heuristics_resolved)
        onnx_calls = sum(1 for o in raw_observations if o.onnx_invoked)
        urlbert_calls = sum(1 for o in raw_observations if o.urlbert_invoked)
        timeouts = sum(1 for o in raw_observations if o.status == ShadowStatus.TIMEOUT)
        dropped = sum(1 for o in raw_observations if o.status == ShadowStatus.DROPPED_CAPACITY)
        errors = sum(1 for o in raw_observations if o.status == ShadowStatus.ERROR)

        # 5. Latency Quantiles from Raw Observations
        latencies = [
            o.total_latency_ms for o in raw_observations
            if o.status == ShadowStatus.SUCCESS and o.total_latency_ms > 0
        ]

        if len(latencies) >= MIN_OBSERVATIONS_FOR_LATENCY:
            p50 = float(np.percentile(latencies, 50))
            p95 = float(np.percentile(latencies, 95))
            p99 = float(np.percentile(latencies, 99))
            mean_lat = float(np.mean(latencies))
        else:
            logger.warning("Insufficient latency observations (%d)", len(latencies))
            p50 = p95 = p99 = mean_lat = 0.0

        # 6. Discrepancy Diagnosis
        # Historical baseline values were hard-coded and are not valid comparison data.
        discrepancy_diagnosis = {
            "status": "NOT_COMPARABLE",
            "reason": (
                "Prior p99 and CPU-savings reference values were hard-coded. "
                "This run measures only local heuristic processing over curated fixtures."
            ),
            "measurement_scope": "LOCAL_CURATED_FIXTURE_SMOKE",
            "production_performance_claims_allowed": False,
        }

        # 7. Workload Classification
        workload_classification = "CURATED_FIXTURE_SMOKE_ONLY (not production shadow telemetry)"
        discrepancy_diagnosis["workload_classification"] = workload_classification

        # 8. Save Audit Reports
        audit_result = AuditResult(
            total_observations=total_obs,
            hard_rules=hard_rules,
            heuristics=heuristics,
            onnx_calls=onnx_calls,
            urlbert_calls=urlbert_calls,
            timeouts=timeouts,
            dropped=dropped,
            errors=errors,
            p50_ms=p50,
            p95_ms=p95,
            p99_ms=p99,
            mean_ms=mean_lat,
            discrepancy_diagnosis=discrepancy_diagnosis,
            workload_classification=workload_classification,
        )

        cls._save_audit_artifacts(audit_result, raw_observations)

        logger.info("Audit complete: %s", workload_classification)
        return {
            "evaluation_status": "SAMPLE_FIXTURE_ONLY",
            "dataset_kind": "CURATED_FIXTURE",
            "performance_claims_allowed": False,
            "total_observations": total_obs,
            "counts": {
                "hard_rules": hard_rules,
                "heuristics": heuristics,
                "onnx": onnx_calls,
                "urlbert": urlbert_calls,
                "timeouts": timeouts,
                "dropped": dropped,
                "errors": errors,
            },
            "latency": {
                "p50": round(p50, 4),
                "p95": round(p95, 4),
                "p99": round(p99, 4),
                "mean": round(mean_lat, 4),
            },
            "discrepancy_diagnosis": discrepancy_diagnosis,
            "workload_classification": workload_classification,
        }

    @classmethod
    def _save_audit_artifacts(
        cls,
        result: AuditResult,
        observations: List[ExtendedShadowObservation],
    ) -> None:
        """Save all audit artifacts to disk."""
        common_meta = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "audit_version": "1.1.0",
            "evaluation_status": "SAMPLE_FIXTURE_ONLY",
            "dataset_kind": "CURATED_FIXTURE",
            "performance_claims_allowed": False,
        }

        # 1. Raw observations
        with open(AUDIT_DIR / "raw_observations_audit.json", "w", encoding="utf-8") as f:
            json.dump({
                **common_meta,
                "total_observations": result.total_observations,
                "hard_rule_count": result.hard_rules,
                "heuristics_count": result.heuristics,
                "onnx_invocations": result.onnx_calls,
                "urlbert_invocations": result.urlbert_calls,
                "timeouts": result.timeouts,
                "dropped": result.dropped,
                "errors": result.errors,
                "observations": [o.model_dump() for o in observations[:1000]],  # Cap for size
            }, f, indent=2)

        # 2. Latency recalculation
        with open(AUDIT_DIR / "latency_recalculation.json", "w", encoding="utf-8") as f:
            json.dump({
                "empirical_mean_ms": round(result.mean_ms, 4),
                "empirical_p50_ms": round(result.p50_ms, 4),
                "empirical_p95_ms": round(result.p95_ms, 4),
                "empirical_p99_ms": round(result.p99_ms, 4),
                "discrepancy_diagnosis": result.discrepancy_diagnosis,
                "measurement_scope": "LOCAL_CURATED_FIXTURE_SMOKE",
                "production_performance_claims_allowed": False,
            }, f, indent=2)

        # 3. CPU savings are not measurable without a real-model baseline.
        with open(AUDIT_DIR / "cpu_savings_recalculation.json", "w", encoding="utf-8") as f:
            json.dump({
                "status": "NOT_MEASURED",
                "reason": "No real full-hybrid model baseline is executed by this fixture smoke auditor.",
            }, f, indent=2)

        # 4. Final Markdown Report
        md_report = cls._generate_markdown_report(result)
        with open(AUDIT_DIR / "final_shadow_audit_report.md", "w", encoding="utf-8") as f:
            f.write(md_report)

        logger.info("Audit artifacts saved to %s", AUDIT_DIR)

    @classmethod
    def _generate_markdown_report(cls, result: AuditResult) -> str:
        """Generate a Markdown audit report."""
        total = result.total_observations or 1
        return f"""# ZeroPhish — Shadow Fixture Telemetry Smoke Audit

> **Sample-only.** This audit replays curated fixture URLs through local heuristic/shadow code. It is not production shadow telemetry, a model evaluation, or a rollout gate.

## Fixture execution
- Dataset kind: **CURATED_FIXTURE**
- Dataset provenance: **UNVERIFIED**
- Observations: **{result.total_observations}**
- Hard-rule / heuristic path counts: {result.hard_rules} / {result.heuristics}
- Mock ONNX / URLBERT invocation counts: {result.onnx_calls} / {result.urlbert_calls}

## Local smoke latency

These values are measured only for this local fixture execution. They must not be compared with production latency or described as real model inference latency.

- p50: {result.p50_ms:.4f} ms
- p95: {result.p95_ms:.4f} ms
- p99: {result.p99_ms:.4f} ms
- Mean: {result.mean_ms:.4f} ms

## Comparison status

**NOT COMPARABLE.** Historical baseline and CPU-savings values were hard-coded. No real-model baseline is available.

## Verdict

**SAMPLE_FIXTURE_ONLY — performance claims and rollout decisions are not permitted.**
"""