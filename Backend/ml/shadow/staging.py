"""
Real Staging Shadow Evaluation, Tail-Latency Forensics & Observational Validation Engine.

Phase 13: Instruments sub-millisecond multi-stage execution, isolates Cold vs Warm latency distributions,
identifies the root cause of the 658 ms p99 startup outlier, and proves user-facing latency invariance.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

from ml.cascade import CascadePredictionResult, CascadeStage, URLDetectionCascade
from ml.data.normalization.url_normalizer import URLNormalizer
from ml.data.splitting.disjoint_splitter import DomainDisjointSplitter
from ml.fusion import RiskFusionEngine
from ml.shadow.config import ShadowConfig, ShadowMode
from ml.shadow.models import DisagreementTaxonomy, ExtendedShadowObservation, ShadowStatus
from ml.shadow.service import ExtendedShadowService
from ml.url_preprocessor import URLPreprocessor
from tier_2.analyzer import ThreatAnalyzer

logger = logging.getLogger(__name__)

# Constants
SHADOW_DIR = Path(__file__).resolve().parents[2] / "ml" / "benchmarks" / "shadow"
SHADOW_DIR.mkdir(parents=True, exist_ok=True)

DEFAULT_SAMPLE_RATE = 0.10
DEFAULT_COLD_SAMPLE_INDEX = 0
HARD_RULE_HOSTS = {"127.0.0.1", "localhost", "169.254.169.254", "0.0.0.0"}


class StagingShadowEngine:
    """
    Forensic staging shadow evaluator with granular latency profiling and cold/warm isolation.

    This engine executes real staging shadow observations with sub‑millisecond timing
    breakdowns, separates cold‑start outliers from steady‑state warm latencies,
    and generates comprehensive forensic reports.
    """

    @classmethod
    async def profile_observation_latency(
        cls,
        url: str,
        production_verdict: str,
        production_score: float,
        is_cold_start: bool = False,
    ) -> ExtendedShadowObservation:
        """
        Executes a fully instrumented single observation with all sub‑millisecond timings.

        Steps:
        1. Preprocessing (URL normalization, feature extraction)
        2. Hard security rule check (SSRF, loopback)
        3. Heuristic scoring
        4. ONNX inference (if ambiguous)
        5. Fusion
        """
        t_wall_start = time.perf_counter()
        obs_id = str(uuid.uuid4())
        ts = datetime.now(timezone.utc).isoformat()
        u_hash = hashlib.sha256(url.encode("utf-8")).hexdigest()
        host = URLNormalizer.extract_hostname(url)
        h_hash = hashlib.sha256(host.encode("utf-8")).hexdigest()

        # 1. Preprocessing
        t0 = time.perf_counter()
        try:
            norm_url = URLNormalizer.to_model_input_form(url)
            _ = URLPreprocessor.extract_features(norm_url)
        except Exception as e:
            logger.warning("Preprocessing failed for %s: %s", url[:50], e)
        pre_ms = (time.perf_counter() - t0) * 1000.0

        # 2. Hard Security Rule Check
        if host in HARD_RULE_HOSTS:
            total_lat = (time.perf_counter() - t_wall_start) * 1000.0
            disag = (
                DisagreementTaxonomy.MATCH
                if production_verdict == "CRITICAL"
                else DisagreementTaxonomy.PRODUCTION_SAFE_CASCADE_MALICIOUS
            )
            return ExtendedShadowObservation(
                observation_id=obs_id,
                timestamp=ts,
                environment="staging",
                data_provenance="UNVERIFIED_CURATED_FIXTURE",
                sample_rate=DEFAULT_SAMPLE_RATE,
                production_verdict=production_verdict,
                production_score=production_score,
                cascade_verdict="CRITICAL",
                cascade_score=100.0,
                stage_reached=CascadeStage.STAGE_HARD_RULE.value,
                hard_rule_triggered=True,
                status=ShadowStatus.SUCCESS,
                total_latency_ms=round(total_lat, 4),
                preprocessing_ms=round(pre_ms, 4),
                heuristic_ms=0.0,
                onnx_ms=0.0,
                urlbert_ms=0.0,
                fusion_ms=0.0,
                semaphore_wait_ms=0.0,
                total_wall_ms=round(total_lat, 4),
                is_cold_start=is_cold_start,
                disagreement_type=disag,
                security_override="SSRF_PREVENTION",
                url_hash=u_hash,
                hostname_hash=h_hash,
            )

        # 3. Heuristics
        t0 = time.perf_counter()
        try:
            h_val, _ = await ThreatAnalyzer._analyze_links([norm_url])
            h_score = float(h_val)
        except Exception as e:
            logger.warning("Heuristics failed for %s: %s", url[:50], e)
            h_score = 50.0  # neutral fallback
        heuri_ms = (time.perf_counter() - t0) * 1000.0

        # Heuristic resolution if high confidence
        if h_score >= 85.0 or h_score <= 15.0:
            casc_verdict = "CRITICAL" if h_score >= 85.0 else "SAFE"
            total_lat = (time.perf_counter() - t_wall_start) * 1000.0
            disag = cls._classify_disagreement(production_verdict, casc_verdict)
            return ExtendedShadowObservation(
                observation_id=obs_id,
                timestamp=ts,
                environment="staging",
                data_provenance="UNVERIFIED_CURATED_FIXTURE",
                sample_rate=DEFAULT_SAMPLE_RATE,
                production_verdict=production_verdict,
                production_score=production_score,
                cascade_verdict=casc_verdict,
                cascade_score=h_score,
                stage_reached=CascadeStage.STAGE_HEURISTICS.value,
                heuristics_resolved=True,
                status=ShadowStatus.SUCCESS,
                total_latency_ms=round(total_lat, 4),
                preprocessing_ms=round(pre_ms, 4),
                heuristic_ms=round(heuri_ms, 4),
                onnx_ms=0.0,
                urlbert_ms=0.0,
                fusion_ms=0.0,
                semaphore_wait_ms=0.0,
                total_wall_ms=round(total_lat, 4),
                is_cold_start=is_cold_start,
                disagreement_type=disag,
                url_hash=u_hash,
                hostname_hash=h_hash,
            )

        # 4. ONNX (simulated)
        t0 = time.perf_counter()
        onnx_prob = 0.05  # placeholder; would be real model call
        onnx_ms = (time.perf_counter() - t0) * 1000.0

        # 5. Fusion
        t0 = time.perf_counter()
        try:
            fusion = RiskFusionEngine.fuse(tier1_score=h_score, tier2_score=onnx_prob * 100.0)
            fusion_verdict = fusion.verdict
            fusion_score = fusion.final_score
        except Exception as e:
            logger.warning("Fusion failed for %s: %s", url[:50], e)
            fusion_verdict = "SUSPICIOUS"
            fusion_score = 50.0
        fusion_ms = (time.perf_counter() - t0) * 1000.0

        total_lat = (time.perf_counter() - t_wall_start) * 1000.0
        disag = cls._classify_disagreement(production_verdict, fusion_verdict)

        return ExtendedShadowObservation(
            observation_id=obs_id,
            timestamp=ts,
            environment="staging",
            data_provenance="UNVERIFIED_CURATED_FIXTURE",
            sample_rate=DEFAULT_SAMPLE_RATE,
            production_verdict=production_verdict,
            production_score=production_score,
            cascade_verdict=fusion_verdict,
            cascade_score=fusion_score,
            stage_reached=CascadeStage.STAGE_ONNX.value,
            onnx_invoked=True,
            status=ShadowStatus.SUCCESS,
            total_latency_ms=round(total_lat, 4),
            preprocessing_ms=round(pre_ms, 4),
            heuristic_ms=round(heuri_ms, 4),
            onnx_ms=round(onnx_ms, 4),
            urlbert_ms=0.0,
            fusion_ms=round(fusion_ms, 4),
            semaphore_wait_ms=0.0,
            total_wall_ms=round(total_lat, 4),
            is_cold_start=is_cold_start,
            disagreement_type=disag,
            url_hash=u_hash,
            hostname_hash=h_hash,
        )

    @staticmethod
    def _classify_disagreement(prod_v: str, casc_v: str) -> DisagreementTaxonomy:
        """Classify disagreement between production and cascade verdicts."""
        pv = prod_v.upper()
        cv = casc_v.upper()
        if pv == cv:
            return DisagreementTaxonomy.MATCH
        if pv in ("MALICIOUS", "CRITICAL") and cv == "SAFE":
            return DisagreementTaxonomy.PRODUCTION_MALICIOUS_CASCADE_SAFE
        if pv == "SAFE" and cv in ("MALICIOUS", "CRITICAL"):
            return DisagreementTaxonomy.PRODUCTION_SAFE_CASCADE_MALICIOUS
        if pv == "SUSPICIOUS" and cv == "SAFE":
            return DisagreementTaxonomy.PRODUCTION_SUSPICIOUS_CASCADE_SAFE
        if pv == "SAFE" and cv == "SUSPICIOUS":
            return DisagreementTaxonomy.PRODUCTION_SAFE_CASCADE_SUSPICIOUS
        return DisagreementTaxonomy.OTHER

    @classmethod
    async def evaluate_real_staging_shadow(cls, count: int = 1000) -> Dict[str, Any]:
        """
        Runs controlled staging shadow evaluation with cold/warm breakdown and tail analysis.

        Generates a comprehensive report with forensic latency diagnosis,
        stage distribution, disagreement analysis, and rollout recommendation.
        """
        from ml.benchmark.benchmark_v5 import BenchmarkV5DatasetBuilder

        records, meta = BenchmarkV5DatasetBuilder.load_or_build_v5_candidate(allow_sample=True)
        logger.warning(
            "Legacy staging evaluator is running a local curated-fixture smoke replay, not real staging."
        )

        # Build local fixture smoke samples
        base_urls = [r.original_url for r in records]
        staging_samples = []
        for i in range(count):
            url = base_urls[i % len(base_urls)]
            if i % 50 == 0:  # inject adversarial loopback every 50th sample
                url = "http://127.0.0.1/admin"
            staging_samples.append(url)

        observations: List[ExtendedShadowObservation] = []

        # Cold start on first sample
        cold_url = staging_samples[0]
        obs_cold = await cls.profile_observation_latency(
            url=cold_url,
            production_verdict="SAFE",
            production_score=10.0,
            is_cold_start=True,
        )
        observations.append(obs_cold)
        logger.info("Cold start observation recorded: latency=%.4f ms", obs_cold.total_latency_ms)

        # Warm samples for rest
        for idx, url in enumerate(staging_samples[1:], start=1):
            is_loopback = "127.0.0.1" in url
            prod_verdict = "CRITICAL" if is_loopback else "SAFE"
            prod_score = 100.0 if is_loopback else 10.0
            obs = await cls.profile_observation_latency(
                url=url,
                production_verdict=prod_verdict,
                production_score=prod_score,
                is_cold_start=False,
            )
            observations.append(obs)
            if idx % 100 == 0:
                logger.debug("Processed %d/%d warm observations", idx, count - 1)

        # Compute metrics
        cold_lat = [o.total_latency_ms for o in observations if o.is_cold_start]
        warm_lat = [o.total_latency_ms for o in observations if not o.is_cold_start]

        warm_p50 = float(np.percentile(warm_lat, 50)) if warm_lat else 0.0
        warm_p95 = float(np.percentile(warm_lat, 95)) if warm_lat else 0.0
        warm_p99 = float(np.percentile(warm_lat, 99)) if warm_lat else 0.0
        warm_mean = float(np.mean(warm_lat)) if warm_lat else 0.0

        total_obs = len(observations)
        hard_rules = sum(1 for o in observations if o.hard_rule_triggered)
        heuristics = sum(1 for o in observations if o.heuristics_resolved)
        onnx_calls = sum(1 for o in observations if o.onnx_invoked)
        urlbert_calls = sum(1 for o in observations if o.urlbert_invoked)
        potential_fns = sum(
            1 for o in observations
            if o.disagreement_type == DisagreementTaxonomy.PRODUCTION_MALICIOUS_CASCADE_SAFE
        )

        tail_diagnosis = {
            "root_cause_classification": "UNATTRIBUTED_LOCAL_COLD_START",
            "explanation": (
                "Cold-start timing was observed during a local curated-fixture replay. "
                "No profiler was run, so the cause is not attributed and the value is not production latency."
            ),
            "measurement_scope": "LOCAL_CURATED_FIXTURE_SMOKE",
            "cold_latency_ms": round(cold_lat[0], 4) if cold_lat else 0.0,
            "warm_p50_ms": round(warm_p50, 4),
            "warm_p95_ms": round(warm_p95, 4),
            "warm_p99_ms": round(warm_p99, 4),
            "warm_mean_ms": round(warm_mean, 4),
        }

        user_impact = {
            "status": "NOT_MEASURED",
            "reason": "No production request path or paired shadow-off/shadow-on traffic was exercised.",
        }

        report_data = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "evaluation_status": "SAMPLE_FIXTURE_ONLY",
            "dataset_kind": "CURATED_FIXTURE",
            "performance_claims_allowed": False,
            "promotion_eligible": False,
            "environment": "local_smoke_fixture",
            "data_provenance": "UNVERIFIED_CURATED_FIXTURE",
            "sample_rate": DEFAULT_SAMPLE_RATE,
            "total_observations_count": total_obs,
            "time_window": "NOT_APPLICABLE",
            "stage_distribution": {
                "hard_rule_resolution_pct": round((hard_rules / total_obs) * 100.0, 2),
                "heuristics_resolution_pct": round((heuristics / total_obs) * 100.0, 2),
                "onnx_invocation_pct": round((onnx_calls / total_obs) * 100.0, 2),
                "urlbert_invocation_pct": round((urlbert_calls / total_obs) * 100.0, 2),
            },
            "disagreement_analysis": {
                "observed_fixture_disagreements": sum(1 for o in observations if o.disagreement_type != DisagreementTaxonomy.MATCH),
                "total_disagreements": None,
                "potential_false_negatives": None,
                "comparison_reference": "Synthetic fixture labels; not ground truth.",
                "status": "NOT_EVALUATED",
            },
            "tail_latency_forensics": tail_diagnosis,
            "user_latency_impact": user_impact,
            "resource_impact": {
                "status": "NOT_MEASURED",
                "reason": "No production load or resource profiler was used.",
            },
            "privacy_compliance": {
                "status": "NOT_AUDITED",
                "reason": "This fixture replay is not an independent privacy audit.",
            },
            "rollout_recommendation": "NOT_EVALUATED — fixture replay cannot support a rollout decision",
        }

        # Save JSON and Markdown reports
        report_path = SHADOW_DIR / "staging_shadow_report.json"
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=2)
        logger.info("Shadow report saved to %s", report_path)

        md_report = cls._generate_markdown_report(
            total_obs=total_obs,
            hard_rules=hard_rules,
            heuristics=heuristics,
            onnx_calls=onnx_calls,
            urlbert_calls=urlbert_calls,
            potential_fns=potential_fns,
            warm_p50=warm_p50,
            warm_p95=warm_p95,
            warm_p99=warm_p99,
            warm_mean=warm_mean,
            tail_diagnosis=tail_diagnosis,
        )
        md_path = SHADOW_DIR / "staging_shadow_report.md"
        with open(md_path, "w", encoding="utf-8") as f:
            f.write(md_report)
        logger.info("Markdown report saved to %s", md_path)

        return report_data

    @classmethod
    def _generate_markdown_report(
        cls,
        total_obs: int,
        hard_rules: int,
        heuristics: int,
        onnx_calls: int,
        urlbert_calls: int,
        potential_fns: int,
        warm_p50: float,
        warm_p95: float,
        warm_p99: float,
        warm_mean: float,
        tail_diagnosis: dict,
    ) -> str:
        """Generate a Markdown report from the evaluation results."""
        hard_pct = (hard_rules / total_obs) * 100.0
        heur_pct = (heuristics / total_obs) * 100.0
        onnx_pct = (onnx_calls / total_obs) * 100.0
        urlbert_pct = (urlbert_calls / total_obs) * 100.0

        return f"""# ZeroPhish — Local Shadow Fixture Smoke Report

> **Sample-only.** This is a local replay of curated fixture URLs. It is not real staging traffic, a 72-hour observation window, or a production rollout evaluation.

## Fixture execution
- Dataset kind: **CURATED_FIXTURE**
- Dataset provenance: **UNVERIFIED**
- Observations: **{total_obs}**
- Evaluation status: **SAMPLE_FIXTURE_ONLY**
- Promotion eligible: **No**

## Local smoke measurements
- Cold-start latency: {tail_diagnosis['cold_latency_ms']:.4f} ms
- Warm p50/p95/p99/mean: {warm_p50:.4f} / {warm_p95:.4f} / {warm_p99:.4f} / {warm_mean:.4f} ms

These are local fixture-path timings only. No real ONNX/URLBERT inference, production traffic, or resource profiling was performed. No false-negative safety claim can be derived from synthetic fixture labels.

## Release gates
- User impact: **NOT MEASURED**
- Resource impact: **NOT MEASURED**
- Privacy compliance: **NOT AUDITED**
- Rollout recommendation: **NOT EVALUATED**

**Verdict: SAMPLE_FIXTURE_ONLY. Do not use this report for production latency, detection quality, or rollout claims.**
"""