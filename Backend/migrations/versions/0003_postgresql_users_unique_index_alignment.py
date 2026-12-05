"""Align the Clerk user uniqueness schema with ORM metadata.

Revision ID: 0003_postgresql_users_unique_index_alignment
Revises: 0002_scan_audit_trail
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0003_postgresql_users_unique_index_alignment"
down_revision: Union[str, None] = "0002_scan_audit_trail"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _clerk_user_unique_constraints():
    """Return unique constraints that cover only users.clerk_user_id."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    return [
        constraint
        for constraint in inspector.get_unique_constraints("users")
        if constraint.get("column_names") == ["clerk_user_id"]
    ]


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    # The initial migration created both a UNIQUE column constraint and a
    # separate unique index, while ORM metadata represents this field as a
    # unique index. Keep the index and remove the redundant constraint.
    for constraint in _clerk_user_unique_constraints():
        name = constraint.get("name")
        if name:
            op.drop_constraint(name, "users", type_="unique")


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    if not _clerk_user_unique_constraints():
        op.create_unique_constraint(
            "users_clerk_user_id_key",
            "users",
            ["clerk_user_id"],
        )
