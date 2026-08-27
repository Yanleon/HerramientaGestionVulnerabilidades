"""add report template layout fields

Revision ID: 0026_report_template_layout
Revises: 0025_ai_project_integration
Create Date: 2026-05-29 12:40:00.000000
"""

from alembic import op
import sqlalchemy as sa


revision = "0026_report_template_layout"
down_revision = "0025_ai_project_integration"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("organizations", sa.Column("report_cover_background_data_url", sa.Text(), nullable=True))
    op.add_column("organizations", sa.Column("report_header_logo_data_url", sa.Text(), nullable=True))
    op.add_column("organizations", sa.Column("report_header_process_name", sa.String(length=255), nullable=True))
    op.add_column("organizations", sa.Column("report_header_report_name", sa.String(length=255), nullable=True))
    op.add_column("organizations", sa.Column("report_header_code", sa.String(length=64), nullable=True))
    op.add_column("organizations", sa.Column("report_header_version", sa.String(length=32), nullable=True))
    op.add_column("organizations", sa.Column("report_header_date", sa.String(length=32), nullable=True))
    op.add_column("organizations", sa.Column("report_footer_contact", sa.String(length=255), nullable=True))
    op.add_column("organizations", sa.Column("report_footer_website", sa.String(length=255), nullable=True))
    op.add_column("organizations", sa.Column("report_footer_logo_data_url", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("organizations", "report_footer_logo_data_url")
    op.drop_column("organizations", "report_footer_website")
    op.drop_column("organizations", "report_footer_contact")
    op.drop_column("organizations", "report_header_date")
    op.drop_column("organizations", "report_header_version")
    op.drop_column("organizations", "report_header_code")
    op.drop_column("organizations", "report_header_report_name")
    op.drop_column("organizations", "report_header_process_name")
    op.drop_column("organizations", "report_header_logo_data_url")
    op.drop_column("organizations", "report_cover_background_data_url")
