"""add org report template fields

Revision ID: 0019_org_report_template
Revises: 0018_org_branding
Create Date: 2026-04-22 01:15:00.000000
"""

from alembic import op
import sqlalchemy as sa


revision = "0019_org_report_template"
down_revision = "0018_org_branding"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("organizations", sa.Column("report_title", sa.String(length=255), nullable=True))
    op.add_column("organizations", sa.Column("report_subtitle", sa.String(length=255), nullable=True))
    op.add_column("organizations", sa.Column("report_prepared_by", sa.String(length=255), nullable=True))
    op.add_column("organizations", sa.Column("report_confidentiality_notice", sa.String(length=255), nullable=True))
    op.add_column("organizations", sa.Column("report_executive_summary", sa.Text(), nullable=True))
    op.add_column("organizations", sa.Column("report_scope", sa.Text(), nullable=True))
    op.add_column("organizations", sa.Column("report_methodology", sa.Text(), nullable=True))
    op.add_column("organizations", sa.Column("report_footer_note", sa.String(length=255), nullable=True))
    op.add_column("organizations", sa.Column("report_updated_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    op.drop_column("organizations", "report_updated_at")
    op.drop_column("organizations", "report_footer_note")
    op.drop_column("organizations", "report_methodology")
    op.drop_column("organizations", "report_scope")
    op.drop_column("organizations", "report_executive_summary")
    op.drop_column("organizations", "report_confidentiality_notice")
    op.drop_column("organizations", "report_prepared_by")
    op.drop_column("organizations", "report_subtitle")
    op.drop_column("organizations", "report_title")
