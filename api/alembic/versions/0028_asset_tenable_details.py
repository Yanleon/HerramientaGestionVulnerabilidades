"""add tenable_details json column to assets

Revision ID: 0028_asset_tenable_details
Revises: 0027_report_business_impact
Create Date: 2026-08-24 00:00:00.000000
"""

from alembic import op
import sqlalchemy as sa


revision = "0028_asset_tenable_details"
down_revision = "0027_report_business_impact"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("assets", sa.Column("tenable_details", sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_column("assets", "tenable_details")
