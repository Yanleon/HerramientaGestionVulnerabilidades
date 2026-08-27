"""add organization branding fields

Revision ID: 0018_org_branding
Revises: 0017_project_wazuh
Create Date: 2026-04-22 00:45:00.000000
"""

from alembic import op
import sqlalchemy as sa


revision = "0018_org_branding"
down_revision = "0017_project_wazuh"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("organizations", sa.Column("brand_name", sa.String(length=255), nullable=True))
    op.add_column("organizations", sa.Column("brand_description", sa.Text(), nullable=True))
    op.add_column("organizations", sa.Column("brand_website_url", sa.String(length=255), nullable=True))
    op.add_column("organizations", sa.Column("brand_support_email", sa.String(length=255), nullable=True))
    op.add_column("organizations", sa.Column("brand_accent_color", sa.String(length=16), nullable=True))
    op.add_column("organizations", sa.Column("brand_logo_data_url", sa.Text(), nullable=True))
    op.add_column("organizations", sa.Column("brand_favicon_data_url", sa.Text(), nullable=True))
    op.add_column("organizations", sa.Column("brand_updated_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    op.drop_column("organizations", "brand_updated_at")
    op.drop_column("organizations", "brand_favicon_data_url")
    op.drop_column("organizations", "brand_logo_data_url")
    op.drop_column("organizations", "brand_accent_color")
    op.drop_column("organizations", "brand_support_email")
    op.drop_column("organizations", "brand_website_url")
    op.drop_column("organizations", "brand_description")
    op.drop_column("organizations", "brand_name")
