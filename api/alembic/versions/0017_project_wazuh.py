"""add wazuh integration fields to projects

Revision ID: 0017_project_wazuh
Revises: 0016_project_tenable_vm
Create Date: 2026-04-22 00:15:00.000000
"""

from alembic import op
import sqlalchemy as sa


revision = "0017_project_wazuh"
down_revision = "0016_project_tenable_vm"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "projects",
        sa.Column("wazuh_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.add_column(
        "projects",
        sa.Column("wazuh_mode", sa.String(length=16), nullable=False, server_default=sa.text("'api'")),
    )
    op.add_column(
        "projects",
        sa.Column(
            "wazuh_api_base_url",
            sa.String(length=255),
            nullable=False,
            server_default=sa.text("'https://localhost:55000'"),
        ),
    )
    op.add_column(
        "projects",
        sa.Column("wazuh_api_username", sa.String(length=255), nullable=False, server_default=sa.text("''")),
    )
    op.add_column("projects", sa.Column("wazuh_api_password_encrypted", sa.Text(), nullable=True))
    op.add_column(
        "projects",
        sa.Column("wazuh_api_verify_tls", sa.Boolean(), nullable=False, server_default=sa.true()),
    )
    op.add_column(
        "projects",
        sa.Column(
            "wazuh_agent_manager_address",
            sa.String(length=255),
            nullable=False,
            server_default=sa.text("''"),
        ),
    )
    op.add_column(
        "projects",
        sa.Column("wazuh_agent_name", sa.String(length=255), nullable=False, server_default=sa.text("''")),
    )
    op.add_column(
        "projects",
        sa.Column("wazuh_agent_group", sa.String(length=255), nullable=False, server_default=sa.text("''")),
    )
    op.add_column(
        "projects",
        sa.Column("wazuh_agent_id", sa.String(length=64), nullable=False, server_default=sa.text("''")),
    )
    op.add_column(
        "projects",
        sa.Column("wazuh_agent_registration_password_encrypted", sa.Text(), nullable=True),
    )
    op.add_column("projects", sa.Column("wazuh_last_test_status", sa.String(length=32), nullable=True))
    op.add_column("projects", sa.Column("wazuh_last_test_message", sa.Text(), nullable=True))
    op.add_column("projects", sa.Column("wazuh_last_tested_at", sa.DateTime(), nullable=True))
    op.add_column("projects", sa.Column("wazuh_updated_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    op.drop_column("projects", "wazuh_updated_at")
    op.drop_column("projects", "wazuh_last_tested_at")
    op.drop_column("projects", "wazuh_last_test_message")
    op.drop_column("projects", "wazuh_last_test_status")
    op.drop_column("projects", "wazuh_agent_registration_password_encrypted")
    op.drop_column("projects", "wazuh_agent_id")
    op.drop_column("projects", "wazuh_agent_group")
    op.drop_column("projects", "wazuh_agent_name")
    op.drop_column("projects", "wazuh_agent_manager_address")
    op.drop_column("projects", "wazuh_api_verify_tls")
    op.drop_column("projects", "wazuh_api_password_encrypted")
    op.drop_column("projects", "wazuh_api_username")
    op.drop_column("projects", "wazuh_api_base_url")
    op.drop_column("projects", "wazuh_mode")
    op.drop_column("projects", "wazuh_enabled")
