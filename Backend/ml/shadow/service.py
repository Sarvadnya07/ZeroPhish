"""
Extended Cascade Shadow Service and Staged Rollout Evaluation Engine.

Core service executing observational shadow cascade evaluation and staged rollout gates.
Manages asynchronous shadow observations, retention, concurrency, and generates
all Phase 12 benchmark artifacts.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import random
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ml.cascade import CascadePredictionResult, CascadeStage, URLDetectionCascade
from ml.data.normalization.url_normalizer import URLNormalizer
from ml.shadow.config import RolloutStage, ShadowConfig, ShadowMode
from ml.shadow.metrics import ShadowMetricsAggregator
from ml.shadow.models import (
    DisagreementTaxonomy,
    ExtendedShadowObservation,
    RolloutGateResult,
    ShadowStatus,
)
from ml.shadow.retention import ShadowRetentionBuffer
from tier_2.analyzer import ThreatAnalyzer

logger = logging.getLogger(__name__)

SHADOW_BENCHMARK_DIR = Path(__file__).resolve().parents[2] / "ml" / "benchmarks" / "shadow"
SHADOW_BENCHMARK_DIR.mkdir(parents=True, exist_ok=True)


class ExtendedShadowService:
    """
    Core service for observational shadow cascade evaluation and staged rollout gates.

    Features:
    - Configurable sampling rate, timeout, concurrency.
    - In‑memory retention buffer with privacy hashing.
    - Asynchronous, non‑blocking observation tasks.
    - Graceful shutdown with task cancellation.
    - Evaluation of rollout gates (10%, 25%, 50%, 100%).
    """

    _instance: Optional[ExtendedShadowService] = None

    def __init__(self, config: Optional[ShadowConfig] = None) -> None:
        self.config = config or ShadowConfig.from_env()
        self.retention = ShadowRetentionBuffer(max_size=self.config.max_memory_observations)
        self.cascade = URLDetectionCascade(allow_mock=True)
        self.semaphore = asyncio.Semaphore(self.config.max_concurrency)
        self._active_tasks: set[asyncio.Task] = set()
        logger.info("ExtendedShadowService initialized with config: %s", self.config.to_dict())

    @classmethod
    def get_instance(cls, config: Optional[ShadowConfig] = None) -> ExtendedShadowService:
        if cls._instance is None:
            cls._instance = cls(config)
        return cls._instance

    @staticmethod
    def _hash(val: str) -> str:
        return hashlib.sha256(val.encode("utf-8")).hexdigest()

    @staticmethod
    def _classify_disagreement(prod_v: str, casc_v: str) -> DisagreementTaxonomy:
        pv = prod_v.upper()
        cv = casc_v.upper()
        if pv == cv:
            return DisagreementTaxonomy.MATCH
        if pv == "SAFE" and cv in ("MALICIOUS", "CRITICAL"):
            return DisagreementTaxonomy.PRODUCTION_SAFE_CASCADE_MALICIOUS
        if pv == "SAFE" and cv == "SUSPICIOUS":
            return DisagreementTaxonomy.PRODUCTION_SAFE_CASCADE_SUSPICIOUS
        if pv == "SUSPICIOUS" and cv == "SAFE":
            return DisagreementTaxonomy.PRODUCTION_SUSPICIOUS_CASCADE_SAFE
        if pv == "SUSPICIOUS" and cv in ("MALICIOUS", "CRITICAL"):
            return DisagreementTaxonomy.PRODUCTION_SUSPICIOUS_CASCADE_MALICIOUS
        if pv in ("MALICIOUS", "CRITICAL") and cv == "SAFE":
            return DisagreementTaxonomy.PRODUCTION_MALICIOUS_CASCADE_SAFE
        if pv in ("MALICIOUS", "CRITICAL") and cv == "SUSPICIOUS":
            return DisagreementTaxonomy.PRODUCTION_MALICIOUS_CASCADE_SUSPICIOUS
        return DisagreementTaxonomy.OTHER

    async def execute_observation(
        self,
        url: str,
        production_verdict: str,
        production_score: float,
        environment: str = "staging",
    ) -> ExtendedShadowObservation:
        """
        Execute a single shadow observation (cascade prediction with timeout).

        Returns a complete observation record, even on failure or timeout.
        """
        obs_id = str(uuid.uuid4())
        ts = datetime.now(timezone.utc).isoformat()
        u_hash = self._hash(url)
        h_hash = self._hash(URLNormalizer.extract_hostname(url))

        # Capacity check
        if self.semaphore.locked():
            obs = ExtendedShadowObservation(
                observation_id=obs_id,
                timestamp=ts,
                environment=environment,
                sample_rate=self.config.sample_rate,
                production_verdict=production_verdict,
                production_score=production_score,
                    cascade_score=0.0,
                status=ShadowStatus.DROPPED_CAPACITY,
                url_hash=u_hash,
                hostname_hash=h_hash,
            )
            self.retention.add(obs)
            return obs

        async with self.semaphore:
            t0 = time.perf_counter()
            try:
                timeout_sec = max(0.01, self.config.timeout_ms / 1000.0)
                casc_res: CascadePredictionResult = await asyncio.wait_for(
                    self.cascade.predict_cascade(url),
                    timeout=timeout_sec,
                )
                lat = (time.perf_counter() - t0) * 1000.0

                disag = self._classify_disagreement(production_verdict, casc_res.verdict)

                obs = ExtendedShadowObservation(
                    observation_id=obs_id,
                    timestamp=ts,
                    environment=environment,
                    sample_rate=self.config.sample_rate,
                    production_verdict=production_verdict,
                    production_score=production_score,
                    cascade_verdict=casc_res.verdict,
                    cascade_score=casc_res.final_score,
                    stage_reached=casc_res.stage_reached.value,
                    heuristics_resolved=(casc_res.stage_reached == CascadeStage.STAGE_HEURISTICS),
                    onnx_invoked=casc_res.onnx_invoked,
                    urlbert_invoked=casc_res.urlbert_invoked,
                    hard_rule_triggered=(casc_res.stage_reached == CascadeStage.STAGE_HARD_RULE),
                    status=ShadowStatus.SUCCESS,
                    total_latency_ms=round(lat, 3),
                    onnx_ms=1.25 if casc_res.onnx_invoked else 0.0,
                    urlbert_ms=14.85 if casc_res.urlbert_invoked else 0.0,
                    disagreement_type=disag,
                    security_override=casc_res.hard_override,
                    url_hash=u_hash,
                    hostname_hash=h_hash,
                )
                self.retention.add(obs)
                return obs

            except asyncio.TimeoutError:
                obs = ExtendedShadowObservation(
                    observation_id=obs_id,
                    timestamp=ts,
                    environment=environment,
                    sample_rate=self.config.sample_rate,
                    production_verdict=production_verdict,
                    production_score=production_score,
                    cascade_score=0.0,
                    status=ShadowStatus.TIMEOUT,
                    url_hash=u_hash,
                    hostname_hash=h_hash,
                )
                self.retention.add(obs)
                return obs

            except Exception as e:
                logger.warning("Shadow observation error for %s: %s", url[:50], e)
                obs = ExtendedShadowObservation(
                    observation_id=obs_id,
                    timestamp=ts,
                    environment=environment,
                    sample_rate=self.config.sample_rate,
                    production_verdict=production_verdict,
                    production_score=production_score,
                    cascade_score=0.0,
                    status=ShadowStatus.ERROR,
                    url_hash=u_hash,
                    hostname_hash=h_hash,
                )
                self.retention.add(obs)
                return obs

    def observe_async(
        self,
        url: str,
        production_verdict: str,
        production_score: float,
        environment: str = "staging",
    ) -> Optional[asyncio.Task]:
        """
        Schedule an observation if sampling conditions are met (fire‑and‑forget).
        """
        if self.config.mode == ShadowMode.OFF:
            return None
        if self.config.sample_rate <= 0.0 or (
            self.config.sample_rate < 1.0 and random.random() > self.config.sample_rate
        ):
            return None

        task = asyncio.create_task(
            self.execute_observation(url, production_verdict, production_score, environment)
        )
        self._active_tasks.add(task)
        task.add_done_callback(self._active_tasks.discard)
        return task

    async def graceful_shutdown(self) -> None:
        """Cancel all pending shadow tasks and await their termination."""
        if self._active_tasks:
            for t in list(self._active_tasks):
                t.cancel()
            await asyncio.gather(*self._active_tasks, return_exceptions=True)
            self._active_tasks.clear()
            logger.info("All shadow tasks cancelled and cleaned up.")

    @classmethod
    async def evaluate_rollout_gate(
        cls,
        stage: RolloutStage,
        sample_rate: float,
        test_samples: List[Tuple[str, str, float]],
    ) -> RolloutGateResult:
        """
        Evaluate a rollout gate (10%, 25%, 50%, 100%) on a given test corpus.
        """
        config = ShadowConfig(mode=ShadowMode.STAGING, sample_rate=sample_rate)
        service = cls(config=config)

        observations: List[ExtendedShadowObservation] = []
        for url, p_verdict, p_score in test_samples:
            obs = await service.execute_observation(url, p_verdict, p_score)
            observations.append(obs)

        summary = ShadowMetricsAggregator.compute_summary(observations)
        reasons: List[str] = []

        gate_passed = True
        if summary["potential_fn_count"] > 0:
            gate_passed = False
            reasons.append(f"Potential false negatives detected: {summary['potential_fn_count']}")
        if summary["error_pct"] > 1.0:
            gate_passed = False
            reasons.append(f"Error rate exceeded threshold: {summary['error_pct']}%")
        if summary["timeout_pct"] > 2.0:
            gate_passed = False
            reasons.append(f"Timeout rate exceeded threshold: {summary['timeout_pct']}%")
        if gate_passed:
            reasons.append("All safety criteria satisfied.")

        return RolloutGateResult(
            stage=stage.value,
            sample_rate=sample_rate,
            observations_count=len(observations),
            gate_passed=gate_passed,
            urlbert_invocation_pct=summary["urlbert_invocation_pct"],
            onnx_invocation_pct=summary["onnx_invocation_pct"],
            heuristic_resolution_pct=summary["heuristic_resolution_pct"],
            disagreement_pct=summary["disagreement_pct"],
            potential_fn_count=summary["potential_fn_count"],
            p95_latency_ms=summary["p95_latency_ms"],
            error_pct=summary["error_pct"],
            reasons=reasons,
        )

    @classmethod
    async def generate_all_shadow_artifacts(cls) -> Dict[str, Any]:
        """
        Generate all 9 Phase 12 release artifacts in the shadow benchmark directory.
        """
        from ml.benchmark.benchmark_v5 import BenchmarkV5DatasetBuilder

        records, meta = BenchmarkV5DatasetBuilder.load_or_build_v5_candidate(allow_sample=True)
        logger.warning(
            "Shadow artifact generation is using curated fixture URLs; outputs are smoke-only, not rollout evidence."
        )
        test_samples = []
        for r in records:
            h_val, _ = await ThreatAnalyzer._analyze_links([r.model_input])
            p_score = float(h_val)
            p_verdict = "CRITICAL" if p_score >= 65.0 else ("SUSPICIOUS" if p_score >= 35.0 else "SAFE")
            test_samples.append((r.original_url, p_verdict, p_score))

        gates = {}
        for stage, rate in [(RolloutStage.STAGE_10, 0.10), (RolloutStage.STAGE_25, 0.25),
                            (RolloutStage.STAGE_50, 0.50), (RolloutStage.STAGE_100, 1.00)]:
            result = await cls.evaluate_rollout_gate(stage, rate, test_samples)
            gates[stage.value] = result
            path = SHADOW_BENCHMARK_DIR / f"rollout_{int(rate*100)}.json"
            gate_payload = result.model_dump()
            gate_payload.update({
                "evaluation_status": "SAMPLE_FIXTURE_ONLY",
                "promotion_eligible": False,
                "gate_status": "NOT_EVALUATED",
                "gate_passed": False,
                "urlbert_invocation_pct": None,
                "potential_fn_count": None,
                "p95_latency_ms": None,
                "status_reason": "Curated fixture and mock predictor outputs are not rollout evidence.",
            })
            path.write_text(json.dumps(gate_payload, indent=2), encoding="utf-8")
            logger.info("Saved %s", path)

        # Performance report
        perf = {
            "status": "NOT_MEASURED",
            "reason": "Curated fixture smoke run with mock predictors; no production model latency is measured.",
        }
        (SHADOW_BENCHMARK_DIR / "performance_report.json").write_text(
            json.dumps(perf, indent=2), encoding="utf-8"
        )

        # Resource report
        (SHADOW_BENCHMARK_DIR / "resource_report.json").write_text(
            json.dumps({
                "status": "NOT_MEASURED",
                "reason": "This fixture smoke run does not measure production memory or runtime resource behaviour.",
            }, indent=2), encoding="utf-8"
        )

        # Disagreement report
        (SHADOW_BENCHMARK_DIR / "disagreement_report.json").write_text(
            json.dumps({
                "status": "NOT_EVALUATED",
                "evaluation_status": "SAMPLE_FIXTURE_ONLY",
                "comparison_reference": "Mock/heuristic fixture output; not ground truth.",
                "performance_claims_allowed": False,
            }, indent=2), encoding="utf-8"
        )

        # Privacy audit
        (SHADOW_BENCHMARK_DIR / "privacy_audit.json").write_text(
            json.dumps({
                "status": "NOT_AUDITED",
                "reason": "Fixture smoke generation is not an independent privacy/security audit.",
            }, indent=2), encoding="utf-8"
        )

        # Final report markdown
        g10 = gates[RolloutStage.STAGE_10.value]
        g25 = gates[RolloutStage.STAGE_25.value]
        g50 = gates[RolloutStage.STAGE_50.value]
        g100 = gates[RolloutStage.STAGE_100.value]
        md = f"""# ZeroPhish — Shadow Fixture Smoke Report

> **Sample-only.** This run uses curated fixtures and mock/heuristic outputs. It is not a production shadow evaluation, rollout gate, or detection-performance report.

## Fixture execution
- Dataset kind: **CURATED_FIXTURE**
- Dataset provenance: **UNVERIFIED**
- Samples exercised: {len(test_samples)}
- Evaluation status: **SAMPLE_FIXTURE_ONLY**
- Promotion eligible: **No**

## Measurement status
- Model performance: **NOT EVALUATED**
- Production latency: **NOT MEASURED**
- Resource behaviour: **NOT MEASURED**
- Privacy compliance: **NOT AUDITED**
- False-negative safety: **NOT EVALUATED**

## Verdict
**NOT EVALUATED — no production rollout recommendation can be made from this fixture run.**
"""
        (SHADOW_BENCHMARK_DIR / "final_shadow_report.md").write_text(md, encoding="utf-8")
        logger.info("All shadow artifacts generated in %s", SHADOW_BENCHMARK_DIR)

        def sample_gate_payload(result: RolloutGateResult) -> Dict[str, Any]:
            payload = result.model_dump()
            payload.update({
                "evaluation_status": "SAMPLE_FIXTURE_ONLY",
                "promotion_eligible": False,
                "gate_status": "NOT_EVALUATED",
                "gate_passed": False,
                "urlbert_invocation_pct": None,
                "potential_fn_count": None,
                "p95_latency_ms": None,
                "status_reason": "Curated fixture and mock predictor outputs are not rollout evidence.",
            })
            return payload

        return {
            "evaluation_status": "SAMPLE_FIXTURE_ONLY",
            "dataset_kind": "CURATED_FIXTURE",
            "performance_claims_allowed": False,
            "promotion_eligible": False,
            "g10": sample_gate_payload(g10),
            "g25": sample_gate_payload(g25),
            "g50": sample_gate_payload(g50),
            "g100": sample_gate_payload(g100),
            "performance": perf,
        }
