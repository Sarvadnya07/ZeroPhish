"""Merge the two published 0003 Alembic heads into a single head.

Revision ID: 0004_merge_0003_heads
Revises: 0003_byok_ai_providers, 0003_clerk_unique_align
Create Date: 2026-12-23 00:00:00.000000
"""

from typing import Sequence, Union

# revision identifiers, used by Alembic.
revision: str = "0004_merge_0003_heads"
down_revision: Union[str, Sequence[str], None] = (
    "0003_byok_ai_providers",
    "0003_clerk_unique_align",
)
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Merge-only revision; no schema changes required."""
    pass


def downgrade() -> None:
    """Split back to the two parent 0003 heads."""
    pass
