"""
Detection Fusion Engine
=======================
Single authoritative detection-fusion engine for ZeroPhish.
Combines Tier 1, Tier 2, Tier 3, and Vision into deterministic,
monotonic, explainable security verdicts.
"""

from __future__ import annotations

import logging
import math
from typing import Any, Dict, List, Optional, Tuple

from .models import (
    CanonicalEvidence,
    EvidenceSeverity,
    EvidenceSource,
    FusionExplanation,
    FusionResult,
    TierExecutionSummary,
)
from .normalizer import EvidenceNormalizer

logger = logging.getLogger(__name__)

# Canonical Verdict Thresholds
THRESHOLD_SAFE = 30.0
THRESHOLD_SUSPICIOUS = 70.0


def _safe_finite_score(value: Any) -> Optional[float]:
    """Return a clamped finite float in [0.0, 100.0], or None for None/bool/NaN/Inf/invalid."""
    if value is None or isinstance(value, bool):
        return None
    try:
        f = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(f):
        return None
    return max(0.0, min(100.0, f))


def determine_canonical_verdict(
    score: Optional[float],
    is_degraded: bool = False,
    deterministic_evaluated: bool = True,
) -> str:
    """
    Map risk score (0-100) to canonical verdict string.

    SAFE: Score < 30.0 AND deterministic evaluation completed cleanly.
    SUSPICIOUS: 30.0 <= Score < 70.0 (or fail-safe degraded state).
    CRITICAL: Score >= 70.0.
    UNKNOWN: Deterministic evaluation could not run or returned no valid finite score.
    """
    if not deterministic_evaluated:
        return "UNKNOWN"
    clamped = _safe_finite_score(score)
    if clamped is None:
        return "UNKNOWN"

    if clamped >= THRESHOLD_SUSPICIOUS:
        return "CRITICAL"
    elif clamped >= THRESHOLD_SAFE:
        return "SUSPICIOUS"
    else:
        # If degraded due to internal errors, fail safe to SUSPICIOUS, never false SAFE
        if is_degraded:
            return "SUSPICIOUS"
        return "SAFE"



def calculate_partial_score(
    tier1_score: Optional[float],
    tier2_score: Optional[float],
) -> Optional[float]:
    """
    Calculate authoritative server partial score from Tier 1 (40%) and Tier 2 (60%).
    Reflects the 0.20 : 0.30 ratio of Tier 1 to Tier 2 in standard config.
    If one tier is unavailable, the available server-authoritative tier provides 100% of the baseline.
    If neither tier is available, returns None (insufficient evidence; cannot evaluate).
    """
    t1 = _safe_finite_score(tier1_score)
    t2 = _safe_finite_score(tier2_score)
    if t1 is not None and t2 is not None:
        return round((t1 * 0.40) + (t2 * 0.60), 2)
    elif t1 is not None:
        return round(t1, 2)
    elif t2 is not None:
        return round(t2, 2)
    else:
        return None


# Base reference weights across tiers
BASE_WEIGHTS = {
    "tier1": 0.15,
    "tier2": 0.25,
    "tier3": 0.45,
    "vision": 0.15,
}

# Standard established weight profiles for canonical combinations
ESTABLISHED_PROFILES = {
    ("tier1", "tier2", "tier3", "vision"): {"tier1": 0.15, "tier2": 0.25, "tier3": 0.45, "vision": 0.15},
    ("tier1", "tier2", "tier3"): {"tier1": 0.20, "tier2": 0.30, "tier3": 0.50},
    ("tier1", "tier2", "vision"): {"tier1": 0.25, "tier2": 0.50, "vision": 0.25},
    ("tier1", "tier2"): {"tier1": 0.40, "tier2": 0.60},
}


def calculate_fused_score(
    tier1_score: Optional[float] = None,
    tier2_score: Optional[float] = None,
    tier3_score: Optional[float] = None,
    vision_score: Optional[float] = None,
) -> Tuple[Optional[float], Dict[str, float]]:
    """
    Calculate multi-tier fused score dynamically based on which tiers participated.
    Returns (fused_score, dict_of_applied_weights).

    If a tier is failed / unconfigured (score is None), it is excluded from participation.
    Active tiers have their weights renormalized proportionally such that sum(weights) == 1.0.
    If no tiers participated, returns (None, {}).
    """
    scores: Dict[str, float] = {}
    for key, val in (
        ("tier1", tier1_score),
        ("tier2", tier2_score),
        ("tier3", tier3_score),
        ("vision", vision_score),
    ):
        safe = _safe_finite_score(val)
        if safe is not None:
            scores[key] = safe

    if not scores:
        return None, {}

    # 1. Match against established canonical profiles if applicable
    matched_weights = None
    for profile_keys, p_weights in ESTABLISHED_PROFILES.items():
        if set(profile_keys) == set(scores.keys()):
            matched_weights = dict(p_weights)
            break

    if matched_weights is not None:
        weights = matched_weights
    else:
        # 2. General proportional renormalization policy
        total_base = sum(BASE_WEIGHTS[k] for k in scores.keys())
        raw_weights = {k: BASE_WEIGHTS[k] / total_base for k in scores.keys()}
        rounded_weights = {k: round(v, 4) for k, v in raw_weights.items()}
        diff = round(1.0 - sum(rounded_weights.values()), 4)
        max_k = max(rounded_weights.keys(), key=lambda k: rounded_weights[k])
        rounded_weights[max_k] = round(rounded_weights[max_k] + diff, 4)
        weights = rounded_weights

    fused_score = sum(scores[k] * weights[k] for k in scores.keys())
    return round(fused_score, 2), weights


class FusionEngine:
    """
    Core authoritative security decision engine.
    """

    @staticmethod
    def _inspect_tier1(tier1_result: Any) -> Tuple[Optional[float], bool, bool, str, Optional[str]]:
        if tier1_result is None:
            return None, False, False, "failed", "Tier 1 result not provided."
        raw_t1_status = getattr(tier1_result, "status", None)
        st_val = (raw_t1_status.value if hasattr(raw_t1_status, "value") else str(raw_t1_status or "")).lower()
        raw_t1_score = getattr(tier1_result, "score", None)
        if st_val in ("failed", "error"):
            return None, False, False, "failed", "Tier 1 heuristic execution failed."
        if raw_t1_score is None:
            return None, False, False, "failed", "Tier 1 heuristic score missing."
        t1_degraded = getattr(tier1_result, "source", "") == "degraded" or getattr(tier1_result, "degraded", False)
        return float(raw_t1_score), True, t1_degraded, ("degraded" if t1_degraded else "complete"), None

    @staticmethod
    def _inspect_tier2(tier2_result: Any) -> Tuple[Optional[float], bool, bool, str, Optional[str]]:
        if tier2_result is None:
            return None, False, False, "failed", "Tier 2 result not provided."
        raw_t2_status = getattr(tier2_result, "status", None)
        st_val = (raw_t2_status.value if hasattr(raw_t2_status, "value") else str(raw_t2_status or "")).lower()
        raw_t2_score = getattr(tier2_result, "score", None)
        if st_val in ("failed", "error"):
            return None, False, False, "failed", "Tier 2 analysis execution failed."
        if raw_t2_score is None:
            return None, False, False, "failed", "Tier 2 analysis score missing."
        if getattr(tier2_result, "domain_analysis", None):
            d_status = getattr(tier2_result.domain_analysis, "status", None)
            d_val = (d_status.value if hasattr(d_status, "value") else str(d_status or "")).upper()
            if d_val in ("ERROR", "LOOKUP_FAILED"):
                return float(raw_t2_score), True, True, "degraded", "Domain intelligence lookup timed out or failed."
        return float(raw_t2_score), True, False, "complete", None

    @staticmethod
    def _compute_partial_verdict(
        t1_score: Optional[float],
        t2_score: Optional[float],
        t1_participated: bool,
        t2_participated: bool,
        t1_degraded: bool,
        t2_degraded: bool,
        established_partial_score: Optional[float],
        established_verdict: Optional[str],
    ) -> Tuple[Optional[float], str, bool]:
        calculated_partial = calculate_partial_score(t1_score, t2_score)
        deterministic_evaluated = (t1_participated or t2_participated) and not (t1_degraded and t2_degraded)

        if calculated_partial is not None:
            active_scores = [s for s in (t1_score, t2_score) if s is not None]
            deterministic_max = max(active_scores) if active_scores else calculated_partial
            if deterministic_max >= THRESHOLD_SUSPICIOUS:
                partial_verdict = "CRITICAL"
                partial_score: Optional[float] = max(calculated_partial, deterministic_max)
            elif deterministic_max >= THRESHOLD_SAFE:
                partial_verdict = "SUSPICIOUS"
                partial_score = max(calculated_partial, deterministic_max)
            else:
                partial_score = calculated_partial
                partial_verdict = determine_canonical_verdict(
                    partial_score,
                    is_degraded=(t1_degraded or t2_degraded or not t1_participated or not t2_participated),
                    deterministic_evaluated=deterministic_evaluated,
                )
        else:
            partial_score = None
            partial_verdict = "UNKNOWN"

        if established_partial_score is not None:
            partial_score = (
                max(partial_score, float(established_partial_score))
                if partial_score is not None
                else float(established_partial_score)
            )
        if established_verdict is not None:
            est_v = established_verdict.value if hasattr(established_verdict, "value") else str(established_verdict)
            if est_v == "CRITICAL" or partial_verdict == "CRITICAL":
                partial_verdict = "CRITICAL"
            elif est_v == "SUSPICIOUS" and partial_verdict != "CRITICAL":
                partial_verdict = "SUSPICIOUS"

        return partial_score, partial_verdict, deterministic_evaluated

    @staticmethod
    def _inspect_tier3(tier3_result: Optional[Any]) -> Tuple[Optional[float], str, Optional[str]]:
        if not tier3_result:
            return None, "not_requested", None
        raw_t3_status = getattr(tier3_result, "status", None)
        status_val = (raw_t3_status.value if hasattr(raw_t3_status, "value") else str(raw_t3_status)).lower()
        category = str(getattr(tier3_result, "category", "")).upper()
        if status_val in ("complete", "success") and not category.startswith("AI_"):
            return float(getattr(tier3_result, "score", 0)), "complete", None
        if status_val == "timeout" or "TIMEOUT" in category:
            return None, "timeout", "Tier 3 AI inference timed out."
        return None, "failed", f"Tier 3 AI execution failed: {category or status_val}."

    @staticmethod
    def _inspect_vision(
        vision_result: Optional[Any],
        tier3_result: Optional[Any],
    ) -> Tuple[Optional[float], str, Optional[str], bool]:
        if vision_result:
            raw_v_status = getattr(vision_result, "status", None)
            v_status_val = (raw_v_status.value if hasattr(raw_v_status, "value") else str(raw_v_status)).lower()
            v_requires_followup = bool(getattr(vision_result, "requires_followup", False))
            if v_status_val in ("complete", "success", "implemented") and getattr(vision_result, "visual_score", None) is not None:
                return float(vision_result.visual_score), "complete", None, v_requires_followup
            if v_status_val == "timeout":
                return None, "timeout", "Vision screenshot analysis timed out.", v_requires_followup
            if v_status_val == "visual_required":
                return None, "visual_required", "Visual verification required by AI, but screenshot was not provided.", True
            if v_status_val in ("failed", "invalid_image", "invalid_payload", "bomb_detected"):
                return None, "failed", f"Vision validation rejected image ({v_status_val}).", v_requires_followup
            return None, v_status_val, "Vision analysis not available.", v_requires_followup
        if tier3_result and getattr(tier3_result, "requires_visual_check", False):
            return None, "visual_required", "Visual verification required by AI, but screenshot was not provided.", True
        return None, "not_requested", None, False

    @staticmethod
    def _apply_monotonicity_invariants(
        raw_fused: Optional[float],
        partial_score: Optional[float],
        partial_verdict: str,
        t3_score: Optional[float],
        v_score: Optional[float],
        authoritative_degraded: bool,
        deterministic_evaluated: bool,
    ) -> Tuple[Optional[float], str]:
        if partial_verdict == "CRITICAL" or (partial_score is not None and partial_score >= THRESHOLD_SUSPICIOUS):
            base_cand = [c for c in (raw_fused, partial_score, THRESHOLD_SUSPICIOUS) if c is not None]
            final_score: Optional[float] = max(base_cand) if base_cand else THRESHOLD_SUSPICIOUS
        elif partial_verdict == "SUSPICIOUS" or (partial_score is not None and partial_score >= THRESHOLD_SAFE):
            base_cand = [c for c in (raw_fused, partial_score, THRESHOLD_SAFE) if c is not None]
            final_score = max(base_cand) if base_cand else THRESHOLD_SAFE
        elif t3_score is None and v_score is None:
            final_score = partial_score
        else:
            final_score = raw_fused

        if final_score is not None:
            final_score = round(max(0.0, min(100.0, final_score)), 2)

        final_verdict = determine_canonical_verdict(
            final_score,
            is_degraded=authoritative_degraded,
            deterministic_evaluated=deterministic_evaluated,
        )
        if partial_verdict == "CRITICAL":
            final_verdict = "CRITICAL"
        elif partial_verdict == "SUSPICIOUS" and final_verdict == "SAFE":
            final_verdict = "SUSPICIOUS"
        elif partial_verdict == "UNKNOWN" and not deterministic_evaluated:
            if final_score is not None and final_score >= THRESHOLD_SUSPICIOUS:
                final_verdict = "CRITICAL"
            elif final_score is not None and final_score >= THRESHOLD_SAFE:
                final_verdict = "SUSPICIOUS"
            else:
                final_verdict = "UNKNOWN"

        return final_score, final_verdict

    @staticmethod
    def _build_explainability(
        final_verdict: str,
        final_score: Optional[float],
        canonical_ev: List[Any],
        weights: Dict[str, float],
        t1_state: Tuple[Optional[float], bool, bool, str, Optional[str]],
        t2_state: Tuple[Optional[float], bool, bool, str, Optional[str]],
        t3_state: Tuple[Optional[float], str, Optional[str]],
        v_state: Tuple[Optional[float], str, Optional[str], bool],
    ) -> Tuple[FusionExplanation, float]:
        t1_score, t1_part, t1_deg, t1_status, t1_reason = t1_state
        t2_score, t2_part, t2_deg, t2_status, t2_reason = t2_state
        t3_score, t3_status, t3_reason = t3_state
        v_score, v_status, v_reason, v_followup = v_state

        top_reasons: List[str] = []
        if final_verdict == "SAFE":
            top_reasons.append("No material phishing indicators identified across active detection layers.")
        elif final_verdict == "UNKNOWN":
            top_reasons.append("Insufficient evidence: Authoritative detection tiers unavailable to evaluate threat.")
        else:
            for sev in ((EvidenceSeverity.CRITICAL, EvidenceSeverity.HIGH), (EvidenceSeverity.MEDIUM,)):
                limit = 4 if EvidenceSeverity.CRITICAL in sev else 3
                for ev in canonical_ev:
                    if ev.severity in sev:
                        top_reasons.append(ev.description)
                    if len(top_reasons) >= limit:
                        break
                if top_reasons:
                    break
            if not top_reasons:
                top_reasons.append("Risk indicators insufficient for conclusive threat classification.")

        limitations: List[str] = []
        if not t1_part:
            limitations.append(f"Tier 1: {t1_reason or 'Did not participate.'}")
        elif t1_deg:
            limitations.append("Tier 1 heuristics degraded due to internal evaluation exception.")
        if not t2_part:
            limitations.append(f"Tier 2: {t2_reason or 'Did not participate.'}")
        elif t2_deg:
            limitations.append("Tier 2 intelligence lookup failed or was incomplete.")
        if t3_reason:
            limitations.append(f"Tier 3 AI: {t3_reason}")
        if v_reason:
            limitations.append(f"Vision: {v_reason}")

        tier_summaries = {
            "tier1": TierExecutionSummary(
                tier="tier1", status=t1_status, score=t1_score, weight=weights.get("tier1", 0.0),
                authoritative=True, participated=t1_part, reason=t1_reason,
            ),
            "tier2": TierExecutionSummary(
                tier="tier2", status=t2_status, score=t2_score, weight=weights.get("tier2", 0.0),
                authoritative=True, participated=t2_part,
                reason=t2_reason or ("Domain lookup incomplete" if t2_deg else None),
            ),
            "tier3": TierExecutionSummary(
                tier="tier3", status=t3_status, score=t3_score, weight=weights.get("tier3", 0.0),
                authoritative=False, participated=(t3_score is not None), reason=t3_reason,
            ),
            "vision": TierExecutionSummary(
                tier="vision", status=str(v_status).lower(), score=v_score, weight=weights.get("vision", 0.0),
                authoritative=False, participated=(v_score is not None), reason=v_reason,
                requires_followup=v_followup,
            ),
        }
        active_weights_sum = sum(s.weight for s in tier_summaries.values() if s.participated)
        coverage_confidence = round(min(1.0, max(0.0, active_weights_sum)), 2)

        explanation = FusionExplanation(
            verdict=final_verdict,
            final_score=final_score,
            top_reasons=top_reasons,
            contributing_evidence=canonical_ev[:10],
            tier_summaries=tier_summaries,
            limitations=limitations,
        )
        return explanation, coverage_confidence

    @classmethod
    def fuse(
        cls,
        tier1_result: Any,
        tier2_result: Any,
        tier3_result: Optional[Any] = None,
        vision_result: Optional[Any] = None,
        established_partial_score: Optional[float] = None,
        established_verdict: Optional[str] = None,
    ) -> FusionResult:
        """Execute full multi-tier fusion pipeline."""
        t1_state = cls._inspect_tier1(tier1_result)
        t2_state = cls._inspect_tier2(tier2_result)
        t1_score, t1_part, t1_deg, _, _ = t1_state
        t2_score, t2_part, t2_deg, _, _ = t2_state

        partial_score, partial_verdict, deterministic_evaluated = cls._compute_partial_verdict(
            t1_score, t2_score, t1_part, t2_part, t1_deg, t2_deg,
            established_partial_score, established_verdict,
        )

        t3_state = cls._inspect_tier3(tier3_result)
        v_state = cls._inspect_vision(vision_result, tier3_result)
        t3_score, t3_status, _ = t3_state
        v_score, v_status, _, _ = v_state

        raw_fused, weights = calculate_fused_score(
            tier1_score=t1_score, tier2_score=t2_score, tier3_score=t3_score, vision_score=v_score,
        )

        authoritative_degraded = t1_deg or t2_deg or not t1_part or not t2_part
        is_any_degraded = authoritative_degraded or (t3_status in ("failed", "timeout")) or (v_status in ("failed", "timeout"))
        final_score, final_verdict = cls._apply_monotonicity_invariants(
            raw_fused, partial_score, partial_verdict, t3_score, v_score,
            authoritative_degraded, deterministic_evaluated,
        )

        norm_t1 = EvidenceNormalizer.normalize_tier1(
            evidence_list=getattr(tier1_result, "evidence", []) if tier1_result else [],
            source_label=getattr(tier1_result, "source", "server_verified") if tier1_result else "server_verified",
            server_score=getattr(tier1_result, "server_score", None) if tier1_result else None,
        )
        d_analysis = getattr(tier2_result, "domain_analysis", None) if tier2_result else None
        d_status_obj = getattr(d_analysis, "status", None)
        d_status_str = d_status_obj.value if hasattr(d_status_obj, "value") else str(d_status_obj or "UNKNOWN")

        norm_t2 = EvidenceNormalizer.normalize_tier2(
            evidence_list=getattr(tier2_result, "evidence", []) if tier2_result else [],
            domain_age_days=getattr(d_analysis, "score", None),
            domain_status=d_status_str if tier2_result else None,
            category=getattr(getattr(tier2_result, "threat_details", None), "category", None) if tier2_result else None,
            flagged_phrases=getattr(getattr(tier2_result, "threat_details", None), "flagged_phrases", []) if tier2_result else [],
        )
        all_evidence = norm_t1 + norm_t2 + EvidenceNormalizer.normalize_tier3(tier3_result) + EvidenceNormalizer.normalize_vision(vision_result)
        canonical_ev, string_ev = EvidenceNormalizer.deduplicate_and_merge(all_evidence)

        explanation, coverage_confidence = cls._build_explainability(
            final_verdict, final_score, canonical_ev, weights,
            t1_state, t2_state, t3_state, v_state,
        )

        return FusionResult(
            partial_score=partial_score,
            final_score=final_score,
            verdict=final_verdict,
            confidence=coverage_confidence,
            is_degraded=is_any_degraded,
            canonical_evidence=canonical_ev,
            combined_evidence_strings=string_ev,
            explanation=explanation,
        )



def fuse_detection_results(
    tier1_result: Any,
    tier2_result: Any,
    tier3_result: Optional[Any] = None,
    vision_result: Optional[Any] = None,
    established_partial_score: Optional[float] = None,
    established_verdict: Optional[str] = None,
) -> FusionResult:
    """Convenience alias for FusionEngine.fuse"""
    return FusionEngine.fuse(
        tier1_result=tier1_result,
        tier2_result=tier2_result,
        tier3_result=tier3_result,
        vision_result=vision_result,
        established_partial_score=established_partial_score,
        established_verdict=established_verdict,
    )
