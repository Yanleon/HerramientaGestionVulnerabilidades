"""add report business impact and strategic recommendations fields

Revision ID: 0027_report_business_impact
Revises: 0026_report_template_layout
Create Date: 2026-08-18 00:00:00.000000
"""

from alembic import op
import sqlalchemy as sa


revision = "0027_report_business_impact"
down_revision = "0026_report_template_layout"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("organizations", sa.Column("report_business_impact", sa.Text(), nullable=True))
    op.add_column("organizations", sa.Column("report_strategic_recommendations", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("organizations", "report_strategic_recommendations")
    op.drop_column("organizations", "report_business_impact")
