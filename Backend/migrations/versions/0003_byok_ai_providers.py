"""
Add BYOK AI provider credentials, semantic preferences, and usage logs tables.

Revision ID: 0003_byok_ai_providers
Revises: 0002_scan_audit_trail
Create Date: 2026-12-05 22:45:00.000000
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0003_byok_ai_providers"
down_revision: Union[str, None] = "0002_scan_audit_trail"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "ai_provider_credentials",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("user_id", sa.String(length=128), nullable=False),
        sa.Column("provider", sa.String(length=64), nullable=False),
        sa.Column("label", sa.String(length=128), nullable=False),
        sa.Column("base_url", sa.String(length=512), nullable=True),
        sa.Column("selected_model", sa.String(length=256), nullable=True),
        sa.Column("encrypted_api_key", sa.Text(), nullable=False),
        sa.Column("key_version", sa.String(length=32), nullable=False, server_default="v1"),
        sa.Column("masked_key", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=64), nullable=False, server_default="needs_verification"),
        sa.Column("last_error_code", sa.String(length=64), nullable=True),
        sa.Column("last_error_message", sa.Text(), nullable=True),
        sa.Column("last_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_ai_provider_credentials_id", "ai_provider_credentials", ["id"])
    op.create_index("ix_ai_provider_credentials_user_id", "ai_provider_credentials", ["user_id"])
    op.create_index("ix_ai_provider_credentials_provider", "ai_provider_credentials", ["provider"])
    op.create_index("idx_byok_user_provider", "ai_provider_credentials", ["user_id", "provider"])

    op.create_table(
        "ai_semantic_preferences",
        sa.Column("user_id", sa.String(length=128), primary_key=True),
        sa.Column("external_ai_enabled", sa.Boolean(), nullable=False, server_default="0"),
        sa.Column("redact_pii", sa.Boolean(), nullable=False, server_default="1"),
        sa.Column("mode", sa.String(length=32), nullable=False, server_default="manual"),
        sa.Column("primary_credential_id", sa.String(length=64), nullable=True),
        sa.Column("primary_model", sa.String(length=256), nullable=True),
        sa.Column("fallback_order_json", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("max_input_chars", sa.Integer(), nullable=False, server_default="8000"),
        sa.Column("timeout_sec", sa.Float(), nullable=False, server_default="15.0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_ai_semantic_preferences_user_id", "ai_semantic_preferences", ["user_id"])

    op.create_table(
        "ai_usage_logs",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("user_id", sa.String(length=128), nullable=False),
        sa.Column("credential_id", sa.String(length=64), nullable=True),
        sa.Column("provider", sa.String(length=64), nullable=False),
        sa.Column("model", sa.String(length=256), nullable=False),
        sa.Column("outcome", sa.String(length=64), nullable=False),
        sa.Column("latency_ms", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("input_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("output_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("total_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error_code", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_ai_usage_logs_id", "ai_usage_logs", ["id"])
    op.create_index("ix_ai_usage_logs_user_id", "ai_usage_logs", ["user_id"])
    op.create_index("idx_ai_usage_user_created", "ai_usage_logs", ["user_id", "created_at"])


def downgrade() -> None:
    op.drop_index("idx_ai_usage_user_created", table_name="ai_usage_logs")
    op.drop_index("ix_ai_usage_logs_user_id", table_name="ai_usage_logs")
    op.drop_index("ix_ai_usage_logs_id", table_name="ai_usage_logs")
    op.drop_table("ai_usage_logs")

    op.drop_index("ix_ai_semantic_preferences_user_id", table_name="ai_semantic_preferences")
    op.drop_table("ai_semantic_preferences")

    op.drop_index("idx_byok_user_provider", table_name="ai_provider_credentials")
    op.drop_index("ix_ai_provider_credentials_provider", table_name="ai_provider_credentials")
    op.drop_index("ix_ai_provider_credentials_user_id", table_name="ai_provider_credentials")
    op.drop_index("ix_ai_provider_credentials_id", table_name="ai_provider_credentials")
    op.drop_table("ai_provider_credentials")
