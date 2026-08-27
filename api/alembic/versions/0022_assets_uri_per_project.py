"""scope assets uri uniqueness by project

Revision ID: 0022_assets_uri_per_project
Revises: 0021_tenable_vm_auto_sync
Create Date: 2026-04-22 00:00:02.000000
"""

from alembic import op


revision = "0022_assets_uri_per_project"
down_revision = "0021_tenable_vm_auto_sync"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("assets_uri_key", "assets", type_="unique")
    op.create_unique_constraint("assets_project_id_uri_key", "assets", ["project_id", "uri"])


def downgrade() -> None:
    op.drop_constraint("assets_project_id_uri_key", "assets", type_="unique")
    op.create_unique_constraint("assets_uri_key", "assets", ["uri"])
