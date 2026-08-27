"""add asset_software and tenable_agents tables

Revision ID: 0030_software_and_agents
Revises: 0029_platform_settings
Create Date: 2026-08-25 00:00:00.000000
"""

from alembic import op
import sqlalchemy as sa


revision = "0030_software_and_agents"
down_revision = "0029_platform_settings"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "asset_software",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("asset_id", sa.Integer(), sa.ForeignKey("assets.id"), nullable=False),
        sa.Column("product", sa.String(length=255), nullable=False),
        sa.Column("vendor", sa.String(length=255), nullable=True),
        sa.Column("version", sa.String(length=128), nullable=True),
        sa.Column("product_type", sa.String(length=32), nullable=True),
        sa.Column("source", sa.String(length=32), nullable=False, server_default="tenable"),
        sa.Column("first_seen", sa.DateTime(), nullable=False),
        sa.Column("last_seen", sa.DateTime(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )
    op.create_unique_constraint(
        "asset_software_asset_product_version_key",
        "asset_software",
        ["asset_id", "product", "version"],
    )
    op.create_index("ix_asset_software_asset_id", "asset_software", ["asset_id"])

    op.create_table(
        "tenable_agents",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id"), nullable=False),
        sa.Column("tenable_agent_id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("platform", sa.String(length=64), nullable=True),
        sa.Column("ip", sa.String(length=64), nullable=True),
        sa.Column("version", sa.String(length=64), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=True),
        sa.Column("last_connect", sa.DateTime(), nullable=True),
        sa.Column("scanner_name", sa.String(length=255), nullable=True),
        sa.Column("asset_id", sa.Integer(), sa.ForeignKey("assets.id"), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )
    op.create_unique_constraint(
        "tenable_agents_project_agent_key",
        "tenable_agents",
        ["project_id", "tenable_agent_id"],
    )
    op.create_index("ix_tenable_agents_project_id", "tenable_agents", ["project_id"])


def downgrade() -> None:
    op.drop_table("tenable_agents")
    op.drop_table("asset_software")
