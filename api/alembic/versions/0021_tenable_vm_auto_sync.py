"""add tenable vm auto sync fields

Revision ID: 0021_tenable_vm_auto_sync
Revises: 0020_finding_timestamps
Create Date: 2026-04-22 00:00:01.000000
"""

from alembic import op
import sqlalchemy as sa


revision = "0021_tenable_vm_auto_sync"
down_revision = "0020_finding_timestamps"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "projects",
        sa.Column("tenable_vm_sync_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.add_column(
        "projects",
        sa.Column(
            "tenable_vm_sync_interval_minutes",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("60"),
        ),
    )
    op.add_column("projects", sa.Column("tenable_vm_last_sync_status", sa.String(length=32), nullable=True))
    op.add_column("projects", sa.Column("tenable_vm_last_sync_message", sa.Text(), nullable=True))
    op.add_column("projects", sa.Column("tenable_vm_last_synced_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    op.drop_column("projects", "tenable_vm_last_synced_at")
    op.drop_column("projects", "tenable_vm_last_sync_message")
    op.drop_column("projects", "tenable_vm_last_sync_status")
    op.drop_column("projects", "tenable_vm_sync_interval_minutes")
    op.drop_column("projects", "tenable_vm_sync_enabled")
