"""add project ai remediation integration fields

Revision ID: 0025_ai_project_integration
Revises: 0024_ai_remediation_versioning
Create Date: 2026-05-28 00:00:03.000000
"""

from alembic import op
import sqlalchemy as sa


revision = "0025_ai_project_integration"
down_revision = "0024_ai_remediation_versioning"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "projects",
        sa.Column("ai_remediation_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.add_column(
        "projects",
        sa.Column("ai_remediation_provider", sa.String(length=32), nullable=False, server_default="auto"),
    )
    op.add_column(
        "projects",
        sa.Column("ai_remediation_model", sa.String(length=128), nullable=False, server_default=""),
    )
    op.add_column("projects", sa.Column("ai_remediation_api_key_encrypted", sa.Text(), nullable=True))
    op.add_column("projects", sa.Column("ai_remediation_last_test_status", sa.String(length=32), nullable=True))
    op.add_column("projects", sa.Column("ai_remediation_last_test_message", sa.Text(), nullable=True))
    op.add_column("projects", sa.Column("ai_remediation_last_tested_at", sa.DateTime(), nullable=True))
    op.add_column("projects", sa.Column("ai_remediation_updated_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    op.drop_column("projects", "ai_remediation_updated_at")
    op.drop_column("projects", "ai_remediation_last_tested_at")
    op.drop_column("projects", "ai_remediation_last_test_message")
    op.drop_column("projects", "ai_remediation_last_test_status")
    op.drop_column("projects", "ai_remediation_api_key_encrypted")
    op.drop_column("projects", "ai_remediation_model")
    op.drop_column("projects", "ai_remediation_provider")
    op.drop_column("projects", "ai_remediation_enabled")
