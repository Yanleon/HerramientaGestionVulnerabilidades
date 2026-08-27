"""cascade-delete finding_comments and ai_remediation_recommendations when their
finding is deleted at the DB level too (not just via the ORM's cascade="delete-orphan",
which a bulk/Core-style DELETE bypasses).

Revision ID: 0033_findings_delete_cascades
Revises: 0032_fix_delete_fk_cascades
Create Date: 2026-08-26 00:00:00.000000
"""

from alembic import op


revision = "0033_findings_delete_cascades"
down_revision = "0032_fix_delete_fk_cascades"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("finding_comments_finding_id_fkey", "finding_comments", type_="foreignkey")
    op.create_foreign_key(
        "finding_comments_finding_id_fkey",
        "finding_comments",
        "findings",
        ["finding_id"],
        ["id"],
        ondelete="CASCADE",
    )

    op.drop_constraint(
        "ai_remediation_recommendations_finding_id_fkey",
        "ai_remediation_recommendations",
        type_="foreignkey",
    )
    op.create_foreign_key(
        "ai_remediation_recommendations_finding_id_fkey",
        "ai_remediation_recommendations",
        "findings",
        ["finding_id"],
        ["id"],
        ondelete="CASCADE",
    )

    op.drop_constraint("asset_software_asset_id_fkey", "asset_software", type_="foreignkey")
    op.create_foreign_key(
        "asset_software_asset_id_fkey",
        "asset_software",
        "assets",
        ["asset_id"],
        ["id"],
        ondelete="CASCADE",
    )


def downgrade() -> None:
    op.drop_constraint("asset_software_asset_id_fkey", "asset_software", type_="foreignkey")
    op.create_foreign_key(
        "asset_software_asset_id_fkey",
        "asset_software",
        "assets",
        ["asset_id"],
        ["id"],
    )

    op.drop_constraint(
        "ai_remediation_recommendations_finding_id_fkey",
        "ai_remediation_recommendations",
        type_="foreignkey",
    )
    op.create_foreign_key(
        "ai_remediation_recommendations_finding_id_fkey",
        "ai_remediation_recommendations",
        "findings",
        ["finding_id"],
        ["id"],
    )

    op.drop_constraint("finding_comments_finding_id_fkey", "finding_comments", type_="foreignkey")
    op.create_foreign_key(
        "finding_comments_finding_id_fkey",
        "finding_comments",
        "findings",
        ["finding_id"],
        ["id"],
    )
