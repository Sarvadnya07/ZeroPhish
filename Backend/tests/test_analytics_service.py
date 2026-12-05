"""
Unit tests for Backend/analytics/service.py.
Covers dashboard summary, user scan history, model metrics updates, policy rules, and false positive flows.
"""

import pytest
from pydantic import ValidationError

from analytics.models import (
    ConditionType,
    ModelEvaluationStatus,
    ModelMetrics,
    PolicyAction,
    PolicyRuleCreate,
)
from analytics.service import AnalyticsService
from repositories.factory import reset_repositories


@pytest.fixture(autouse=True)
def clean_repos():
    reset_repositories()
    yield
    reset_repositories()


async def test_analytics_record_and_summary():
    """Test recording scans and calculating dashboard summary."""
    await AnalyticsService.record_scan(
        scan_id="scan-a1",
        sender="attacker@spoofed.com",
        subject="Action required",
        final_score=85.0,
        verdict="CRITICAL",
        category="Credential",
        tier1=30,
        tier2=80,
        tier3=90,
    )

    summary = await AnalyticsService.dashboard_summary()
    assert summary.total_scans_today >= 1
    assert summary.critical_today >= 1
    assert summary.model_accuracy is None

    feed = await AnalyticsService.threat_feed(limit=10)
    assert len(feed) >= 1
    assert feed[0].id == "scan-a1"

    heatmap = await AnalyticsService.threat_heatmap()
    assert len(heatmap) == 168


async def test_analytics_false_positive_workflow():
    """Test reporting and reviewing a false positive."""
    fp = await AnalyticsService.report_false_positive(
        scan_id="scan-a1",
        reporter_id="user-123",
        reason="Partner newsletter",
        original_score=75.0,
        original_verdict="CRITICAL",
    )
    assert fp.id is not None
    assert fp.reviewed is False

    open_fps = await AnalyticsService.list_false_positives(reviewed=False)
    assert any(f.id == fp.id for f in open_fps)

    reviewed_fp = await AnalyticsService.review_false_positive(
        fp_id=fp.id,
        reviewer_id="admin-99",
        resolution="Approved benign sender",
    )
    assert reviewed_fp is not None
    assert reviewed_fp.reviewed is True
    assert reviewed_fp.reviewer_id == "admin-99"

    # Reviewing feedback is not a labeled model-evaluation run.
    metrics = await AnalyticsService.model_metrics()
    assert metrics.evaluation_status == ModelEvaluationStatus.NOT_EVALUATED
    assert metrics.accuracy is None
    assert metrics.false_positive_rate is None


async def test_analytics_policy_rules_crud():
    """Test creating, listing, and deleting policy rules."""
    rule_data = PolicyRuleCreate(
        name="Block .top TLD",
        description="Immediate block for .top domains",
        enabled=True,
        condition_type=ConditionType.TLD,
        condition_value=".top",
        action=PolicyAction.BLOCK,
    )

    rule = await AnalyticsService.create_policy(rule_data, creator_id="admin-1")
    assert rule.id is not None
    assert rule.name == "Block .top TLD"

    rules = await AnalyticsService.list_policies()
    assert any(r.id == rule.id for r in rules)

    assert (await AnalyticsService.delete_policy(rule.id)) is True
    assert not any(r.id == rule.id for r in await AnalyticsService.list_policies())


async def test_analytics_user_history_and_risk_score():
    """Test user risk score calculation."""
    score = await AnalyticsService.user_risk_score("nonexistent-user")
    assert score == 0.0

    history = await AnalyticsService.user_scan_history("user-10")
    assert isinstance(history, list)


async def test_analytics_model_metrics_are_not_fabricated():
    """Operational scans must not be presented as labeled model evaluation."""
    metrics = await AnalyticsService.model_metrics()

    assert metrics.evaluation_status == ModelEvaluationStatus.NOT_EVALUATED
    assert metrics.model_id
    assert metrics.accuracy is None
    assert metrics.precision is None
    assert metrics.recall is None
    assert metrics.f1 is None
    assert metrics.total_inferences is None
    assert metrics.avg_latency_ms is None
    assert metrics.false_positive_rate is None
    assert metrics.false_negative_rate is None
    assert metrics.last_evaluated is None

    await AnalyticsService.record_scan(
        scan_id="operational-scan",
        sender="example.com",
        subject="Test",
        final_score=10.0,
        verdict="SAFE",
        category="General",
        tier1=10,
        tier2=0,
        tier3=0,
    )
    after_scan = await AnalyticsService.model_metrics()
    assert after_scan.total_inferences is None
    assert after_scan.accuracy is None

def test_model_metrics_require_reproducible_evaluation_provenance():
    with pytest.raises(ValidationError):
        ModelMetrics(
            model_id="example/model",
            accuracy=0.97,
        )

    with pytest.raises(ValidationError):
        ModelMetrics(
            model_id="example/model",
            evaluation_status=ModelEvaluationStatus.EVALUATED,
        )
