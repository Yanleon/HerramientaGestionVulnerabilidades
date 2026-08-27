"""add timestamps to findings

Revision ID: 0020_finding_timestamps
Revises: 0019_org_report_template
Create Date: 2026-04-22 01:45:00.000000
"""

from alembic import op
import sqlalchemy as sa


revision = "0020_finding_timestamps"
down_revision = "0019_org_report_template"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("findings", sa.Column("created_at", sa.DateTime(), nullable=True))
    op.add_column("findings", sa.Column("updated_at", sa.DateTime(), nullable=True))
    op.execute(
        """
        UPDATE findings AS f
        SET created_at = COALESCE(
            (SELECT s.started_at FROM scans AS s WHERE s.id = f.scan_id),
            (SELECT a.created_at FROM assets AS a WHERE a.id = f.asset_id),
            NOW()
        )
        WHERE created_at IS NULL
        """
    )
    op.execute("UPDATE findings SET updated_at = created_at WHERE updated_at IS NULL")
    op.alter_column("findings", "created_at", nullable=False)
    op.alter_column("findings", "updated_at", nullable=False)


def downgrade() -> None:
    op.drop_column("findings", "updated_at")
    op.drop_column("findings", "created_at")
