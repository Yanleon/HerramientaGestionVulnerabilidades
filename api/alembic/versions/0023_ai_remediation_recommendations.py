"""add ai remediation recommendations table

Revision ID: 0023_ai_remediation
Revises: 0022_assets_uri_per_project
Create Date: 2026-05-28 00:00:01.000000
"""

from alembic import op
import sqlalchemy as sa


revision = "0023_ai_remediation"
down_revision = "0022_assets_uri_per_project"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ai_remediation_recommendations",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("finding_id", sa.Integer(), sa.ForeignKey("findings.id"), nullable=False),
        sa.Column("created_by_user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("reviewed_by_user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("immediate_actions", sa.JSON(), nullable=False),
        sa.Column("patch_actions", sa.JSON(), nullable=False),
        sa.Column("temporary_mitigations", sa.JSON(), nullable=False),
        sa.Column("validation_steps", sa.JSON(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=True),
        sa.Column("evidence_sources", sa.JSON(), nullable=False),
        sa.Column("generation_method", sa.String(length=32), nullable=False),
        sa.Column("llm_model", sa.String(length=128), nullable=True),
        sa.Column("prompt_version", sa.String(length=32), nullable=True),
        sa.Column("review_note", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.Column("reviewed_at", sa.DateTime(), nullable=True),
    )
    op.create_index(
        "ix_ai_remediation_recommendations_finding_id",
        "ai_remediation_recommendations",
        ["finding_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_ai_remediation_recommendations_finding_id", table_name="ai_remediation_recommendations")
    op.drop_table("ai_remediation_recommendations")
