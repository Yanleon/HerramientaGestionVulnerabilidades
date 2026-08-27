"""fix delete-blocking foreign keys: tenable_agents.asset_id should unlink (not block)
asset deletes/merges, and AI remediation recommendation version history should cascade
when its finding is deleted.

Revision ID: 0032_fix_delete_fk_cascades
Revises: 0031_remote_access_credentials
Create Date: 2026-08-26 00:00:00.000000
"""

from alembic import op


revision = "0032_fix_delete_fk_cascades"
down_revision = "0031_remote_access_credentials"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("tenable_agents_asset_id_fkey", "tenable_agents", type_="foreignkey")
    op.create_foreign_key(
        "tenable_agents_asset_id_fkey",
        "tenable_agents",
        "assets",
        ["asset_id"],
        ["id"],
        ondelete="SET NULL",
    )

    op.drop_constraint(
        "ai_remediation_recommendations_parent_recommendation_id_fkey",
        "ai_remediation_recommendations",
        type_="foreignkey",
    )
    op.create_foreign_key(
        "ai_remediation_recommendations_parent_recommendation_id_fkey",
        "ai_remediation_recommendations",
        "ai_remediation_recommendations",
        ["parent_recommendation_id"],
        ["id"],
        ondelete="CASCADE",
    )


def downgrade() -> None:
    op.drop_constraint(
        "ai_remediation_recommendations_parent_recommendation_id_fkey",
        "ai_remediation_recommendations",
        type_="foreignkey",
    )
    op.create_foreign_key(
        "ai_remediation_recommendations_parent_recommendation_id_fkey",
        "ai_remediation_recommendations",
        "ai_remediation_recommendations",
        ["parent_recommendation_id"],
        ["id"],
    )

    op.drop_constraint("tenable_agents_asset_id_fkey", "tenable_agents", type_="foreignkey")
    op.create_foreign_key(
        "tenable_agents_asset_id_fkey",
        "tenable_agents",
        "assets",
        ["asset_id"],
        ["id"],
    )
