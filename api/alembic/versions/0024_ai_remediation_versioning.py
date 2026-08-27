"""add ai remediation versioning columns

Revision ID: 0024_ai_remediation_versioning
Revises: 0023_ai_remediation
Create Date: 2026-05-28 00:00:02.000000
"""

from alembic import op
import sqlalchemy as sa


revision = "0024_ai_remediation_versioning"
down_revision = "0023_ai_remediation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "ai_remediation_recommendations",
        sa.Column("parent_recommendation_id", sa.Integer(), nullable=True),
    )
    op.add_column(
        "ai_remediation_recommendations",
        sa.Column("version_number", sa.Integer(), nullable=False, server_default=sa.text("1")),
    )
    op.create_foreign_key(
        "fk_ai_remediation_parent",
        "ai_remediation_recommendations",
        "ai_remediation_recommendations",
        ["parent_recommendation_id"],
        ["id"],
    )
    op.create_index(
        "ix_ai_remediation_parent_recommendation_id",
        "ai_remediation_recommendations",
        ["parent_recommendation_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_ai_remediation_parent_recommendation_id", table_name="ai_remediation_recommendations")
    op.drop_constraint("fk_ai_remediation_parent", "ai_remediation_recommendations", type_="foreignkey")
    op.drop_column("ai_remediation_recommendations", "version_number")
    op.drop_column("ai_remediation_recommendations", "parent_recommendation_id")
