"""cascade-delete tenable_agents when their project is deleted (was blocking
project/organization deletion with a foreign key violation).

Revision ID: 0034_tenable_agent_cascade
Revises: 0033_findings_delete_cascades
Create Date: 2026-08-26 00:00:00.000000
"""

from alembic import op


revision = "0034_tenable_agent_cascade"
down_revision = "0033_findings_delete_cascades"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("tenable_agents_project_id_fkey", "tenable_agents", type_="foreignkey")
    op.create_foreign_key(
        "tenable_agents_project_id_fkey",
        "tenable_agents",
        "projects",
        ["project_id"],
        ["id"],
        ondelete="CASCADE",
    )


def downgrade() -> None:
    op.drop_constraint("tenable_agents_project_id_fkey", "tenable_agents", type_="foreignkey")
    op.create_foreign_key(
        "tenable_agents_project_id_fkey",
        "tenable_agents",
        "projects",
        ["project_id"],
        ["id"],
    )
