"""add tenable vm integration fields to projects

Revision ID: 0016_project_tenable_vm
Revises: 0015_api_keys
Create Date: 2026-04-22 00:00:00.000000
"""

from alembic import op
import sqlalchemy as sa


revision = "0016_project_tenable_vm"
down_revision = "0015_api_keys"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "projects",
        sa.Column("tenable_vm_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.add_column(
        "projects",
        sa.Column(
            "tenable_vm_base_url",
            sa.String(length=255),
            nullable=False,
            server_default=sa.text("'https://cloud.tenable.com'"),
        ),
    )
    op.add_column("projects", sa.Column("tenable_vm_access_key_encrypted", sa.Text(), nullable=True))
    op.add_column("projects", sa.Column("tenable_vm_secret_key_encrypted", sa.Text(), nullable=True))
    op.add_column("projects", sa.Column("tenable_vm_last_test_status", sa.String(length=32), nullable=True))
    op.add_column("projects", sa.Column("tenable_vm_last_test_message", sa.Text(), nullable=True))
    op.add_column("projects", sa.Column("tenable_vm_last_tested_at", sa.DateTime(), nullable=True))
    op.add_column("projects", sa.Column("tenable_vm_updated_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    op.drop_column("projects", "tenable_vm_updated_at")
    op.drop_column("projects", "tenable_vm_last_tested_at")
    op.drop_column("projects", "tenable_vm_last_test_message")
    op.drop_column("projects", "tenable_vm_last_test_status")
    op.drop_column("projects", "tenable_vm_secret_key_encrypted")
    op.drop_column("projects", "tenable_vm_access_key_encrypted")
    op.drop_column("projects", "tenable_vm_base_url")
    op.drop_column("projects", "tenable_vm_enabled")
