"""add remote access (ssh/winrm) credentials and agent installer config to projects

Revision ID: 0031_remote_access_credentials
Revises: 0030_software_and_agents
Create Date: 2026-08-26 00:00:00.000000
"""

from alembic import op
import sqlalchemy as sa


revision = "0031_remote_access_credentials"
down_revision = "0030_software_and_agents"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("projects", sa.Column("remote_access_enabled", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("projects", sa.Column("remote_ssh_username_encrypted", sa.Text(), nullable=True))
    op.add_column("projects", sa.Column("remote_ssh_password_encrypted", sa.Text(), nullable=True))
    op.add_column("projects", sa.Column("remote_ssh_private_key_encrypted", sa.Text(), nullable=True))
    op.add_column("projects", sa.Column("remote_winrm_username_encrypted", sa.Text(), nullable=True))
    op.add_column("projects", sa.Column("remote_winrm_password_encrypted", sa.Text(), nullable=True))
    op.add_column("projects", sa.Column("remote_agent_linking_key_encrypted", sa.Text(), nullable=True))
    op.add_column("projects", sa.Column("remote_agent_installer_url_linux", sa.String(length=1024), nullable=True))
    op.add_column("projects", sa.Column("remote_agent_installer_url_windows", sa.String(length=1024), nullable=True))
    op.add_column("projects", sa.Column("remote_access_updated_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    op.drop_column("projects", "remote_access_updated_at")
    op.drop_column("projects", "remote_agent_installer_url_windows")
    op.drop_column("projects", "remote_agent_installer_url_linux")
    op.drop_column("projects", "remote_agent_linking_key_encrypted")
    op.drop_column("projects", "remote_winrm_password_encrypted")
    op.drop_column("projects", "remote_winrm_username_encrypted")
    op.drop_column("projects", "remote_ssh_private_key_encrypted")
    op.drop_column("projects", "remote_ssh_password_encrypted")
    op.drop_column("projects", "remote_ssh_username_encrypted")
    op.drop_column("projects", "remote_access_enabled")
