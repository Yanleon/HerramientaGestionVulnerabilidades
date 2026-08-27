"""add platform_settings singleton table for login screen branding

Revision ID: 0029_platform_settings
Revises: 0028_asset_tenable_details
Create Date: 2026-08-25 00:00:00.000000
"""

from alembic import op
import sqlalchemy as sa


revision = "0029_platform_settings"
down_revision = "0028_asset_tenable_details"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "platform_settings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("login_brand_name", sa.String(length=255), nullable=True),
        sa.Column("login_logo_data_url", sa.Text(), nullable=True),
        sa.Column("login_side_title", sa.String(length=255), nullable=True),
        sa.Column("login_side_copy", sa.Text(), nullable=True),
        sa.Column("login_footer_primary", sa.String(length=255), nullable=True),
        sa.Column("login_footer_secondary", sa.String(length=255), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=True),
    )


def downgrade() -> None:
    op.drop_table("platform_settings")
