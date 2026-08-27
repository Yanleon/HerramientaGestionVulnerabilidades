from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def utcnow() -> datetime:
    return datetime.utcnow()


def _parse_embedded_datetime(value: object) -> Optional[datetime]:
    if not value:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        return parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def _as_dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255), default="")
    uri: Mapped[str] = mapped_column(String(1024))
    type: Mapped[str] = mapped_column(String(64), default="api")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    owner_email: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    environment: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    criticality: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    tags: Mapped[Optional[list[str]]] = mapped_column(JSON, default=list, nullable=True)
    tenable_details: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    project_id: Mapped[Optional[int]] = mapped_column(ForeignKey("projects.id"), nullable=True)

    findings: Mapped[list["Finding"]] = relationship(back_populates="asset")
    project: Mapped["Project"] = relationship(back_populates="assets")
    software: Mapped[list["AssetSoftware"]] = relationship(back_populates="asset", cascade="all, delete-orphan")


class AssetSoftware(Base):
    __tablename__ = "asset_software"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"))
    product: Mapped[str] = mapped_column(String(255))
    vendor: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    version: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    product_type: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    source: Mapped[str] = mapped_column(String(32), default="tenable")
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    asset: Mapped["Asset"] = relationship(back_populates="software")


class TenableAgent(Base):
    __tablename__ = "tenable_agents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    tenable_agent_id: Mapped[str] = mapped_column(String(64))
    name: Mapped[str] = mapped_column(String(255), default="")
    platform: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    version: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    status: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    last_connect: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    scanner_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    asset_id: Mapped[Optional[int]] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    project: Mapped["Project"] = relationship()
    asset: Mapped[Optional["Asset"]] = relationship()


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tool: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(32), default="queued")
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    scan_metadata: Mapped[dict] = mapped_column(JSON, default=dict)
    project_id: Mapped[Optional[int]] = mapped_column(ForeignKey("projects.id"), nullable=True)

    findings: Mapped[list["Finding"]] = relationship(back_populates="scan")
    project: Mapped["Project"] = relationship(back_populates="scans")


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    rule_id: Mapped[str] = mapped_column(String(255), default="")
    title: Mapped[str] = mapped_column(String(512))
    severity: Mapped[str] = mapped_column(String(16), default="info")
    status: Mapped[str] = mapped_column(String(32), default="open")
    cwe: Mapped[str] = mapped_column(String(64), default="")
    owasp: Mapped[str] = mapped_column(String(64), default="")
    cvss_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str] = mapped_column(String(128), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    recommendation: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    references: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    raw: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"))
    scan_id: Mapped[Optional[int]] = mapped_column(ForeignKey("scans.id"), nullable=True)
    assignee_user_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)

    asset: Mapped["Asset"] = relationship(back_populates="findings")
    scan: Mapped[Optional["Scan"]] = relationship(back_populates="findings")
    comments: Mapped[list["FindingComment"]] = relationship(back_populates="finding", cascade="all, delete-orphan")
    ai_recommendations: Mapped[list["AIRemediationRecommendation"]] = relationship(
        back_populates="finding",
        cascade="all, delete-orphan",
    )

    @property
    def first_seen_at(self) -> datetime:
        raw_payload = self.raw if isinstance(self.raw, dict) else {}
        finding_payload = raw_payload.get("finding") if isinstance(raw_payload.get("finding"), dict) else {}
        return (
            _parse_embedded_datetime(finding_payload.get("first_found"))
            or _parse_embedded_datetime(finding_payload.get("first_seen"))
            or self.created_at
        )

    @property
    def source_state(self) -> str:
        raw_payload = self.raw if isinstance(self.raw, dict) else {}
        source_payload = raw_payload.get("source") if isinstance(raw_payload.get("source"), dict) else {}
        state = str(source_payload.get("state") or "").strip()
        if state:
            return state.lower()
        return str(self.status or "open").strip().lower()

    @property
    def source_tool(self) -> str:
        raw_payload = self.raw if isinstance(self.raw, dict) else {}
        source_payload = raw_payload.get("source") if isinstance(raw_payload.get("source"), dict) else {}
        return str(source_payload.get("tool") or "").strip().lower()

    @property
    def source_target(self) -> Optional[str]:
        raw_payload = self.raw if isinstance(self.raw, dict) else {}
        asset_payload = raw_payload.get("asset") if isinstance(raw_payload.get("asset"), dict) else {}
        for key in ("ip", "hostname"):
            value = str(asset_payload.get(key) or "").strip()
            if value:
                return value
        return None

    @property
    def last_seen_at(self) -> datetime:
        raw_payload = self.raw if isinstance(self.raw, dict) else {}
        finding_payload = raw_payload.get("finding") if isinstance(raw_payload.get("finding"), dict) else {}
        return (
            _parse_embedded_datetime(finding_payload.get("last_found"))
            or _parse_embedded_datetime(finding_payload.get("last_seen"))
            or _parse_embedded_datetime(finding_payload.get("last_fixed"))
            or self.updated_at
        )

    @property
    def fixed_at(self) -> Optional[datetime]:
        raw_payload = self.raw if isinstance(self.raw, dict) else {}
        finding_payload = raw_payload.get("finding") if isinstance(raw_payload.get("finding"), dict) else {}
        fixed_at = _parse_embedded_datetime(finding_payload.get("last_fixed"))
        if fixed_at:
            return fixed_at
        if (self.status or "").lower() == "fixed":
            return self.updated_at
        return None

    @property
    def attack(self) -> dict[str, Any]:
        raw_payload = _as_dict(self.raw)
        return _as_dict(raw_payload.get("attack"))

    @property
    def attack_primary_technique_id(self) -> Optional[str]:
        attack_payload = self.attack
        primary = _as_dict(attack_payload.get("primary_technique"))
        technique_id = primary.get("id")
        if not technique_id:
            techniques = attack_payload.get("techniques")
            if isinstance(techniques, list) and techniques:
                technique_id = _as_dict(techniques[0]).get("id")
        if not technique_id:
            return None
        return str(technique_id)

    @property
    def attack_primary_technique_name(self) -> Optional[str]:
        attack_payload = self.attack
        primary = _as_dict(attack_payload.get("primary_technique"))
        name = primary.get("name")
        if not name:
            techniques = attack_payload.get("techniques")
            if isinstance(techniques, list) and techniques:
                name = _as_dict(techniques[0]).get("name")
        if not name:
            return None
        return str(name)

    @property
    def attack_tactics(self) -> list[str]:
        attack_payload = self.attack
        tactics: list[str] = []
        primary = _as_dict(attack_payload.get("primary_technique"))
        primary_tactics = primary.get("tactics")
        if isinstance(primary_tactics, list):
            tactics.extend(str(item) for item in primary_tactics if item)
        techniques = attack_payload.get("techniques")
        if isinstance(techniques, list):
            for technique in techniques:
                tech_tactics = _as_dict(technique).get("tactics")
                if isinstance(tech_tactics, list):
                    tactics.extend(str(item) for item in tech_tactics if item)
        unique: list[str] = []
        seen: set[str] = set()
        for item in tactics:
            normalized = item.strip()
            if not normalized or normalized in seen:
                continue
            seen.add(normalized)
            unique.append(normalized)
        return unique

    @property
    def attack_confidence(self) -> Optional[float]:
        value = self.attack.get("confidence")
        try:
            return float(value)
        except (TypeError, ValueError):
            return None

    @property
    def risk_score(self) -> Optional[float]:
        risk_payload = _as_dict(self.attack.get("risk"))
        value = risk_payload.get("score")
        try:
            return float(value)
        except (TypeError, ValueError):
            return None

    @property
    def risk_level(self) -> Optional[str]:
        risk_payload = _as_dict(self.attack.get("risk"))
        value = risk_payload.get("level")
        if not value:
            return None
        return str(value)

    @property
    def risk_factors(self) -> dict[str, float]:
        risk_payload = _as_dict(self.attack.get("risk"))
        factors_payload = _as_dict(risk_payload.get("factors"))
        output: dict[str, float] = {}
        for key, value in factors_payload.items():
            try:
                output[str(key)] = float(value)
            except (TypeError, ValueError):
                continue
        return output

    @property
    def attack_mitigations(self) -> list[str]:
        attack_payload = self.attack
        techniques = attack_payload.get("techniques")
        if not isinstance(techniques, list):
            return []

        items: list[str] = []
        seen: set[str] = set()

        for technique in techniques:
            mitigations = _as_dict(technique).get("mitigations")
            if not isinstance(mitigations, list):
                continue
            for mitigation in mitigations:
                if isinstance(mitigation, dict):
                    mitigation_id = str(mitigation.get("id") or "").strip()
                    mitigation_name = str(mitigation.get("name") or "").strip()
                    if not mitigation_id and not mitigation_name:
                        continue
                    label = mitigation_id
                    if mitigation_name:
                        label = f"{mitigation_id} - {mitigation_name}" if mitigation_id else mitigation_name
                else:
                    mitigation_id = str(mitigation).strip()
                    if not mitigation_id:
                        continue
                    label = mitigation_id
                normalized = label.lower()
                if normalized in seen:
                    continue
                seen.add(normalized)
                items.append(label)

        return items


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(255), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    full_name: Mapped[str] = mapped_column(String(255), default="")
    phone: Mapped[str] = mapped_column(String(32), default="")
    title: Mapped[str] = mapped_column(String(128), default="")
    profile_completed: Mapped[bool] = mapped_column(Boolean, default=False)
    is_superadmin: Mapped[bool] = mapped_column(Boolean, default=False)
    password_updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    memberships: Mapped[list["Membership"]] = relationship(back_populates="user")

    finding_comments: Mapped[list["FindingComment"]] = relationship(back_populates="author")


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255), unique=True)
    brand_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    brand_description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    brand_website_url: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    brand_support_email: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    brand_accent_color: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    brand_logo_data_url: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    brand_favicon_data_url: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    report_title: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    report_subtitle: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    report_prepared_by: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    report_confidentiality_notice: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    report_executive_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    report_scope: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    report_methodology: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    report_business_impact: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    report_strategic_recommendations: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    report_footer_note: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    report_cover_background_data_url: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    report_header_logo_data_url: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    report_header_process_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    report_header_report_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    report_header_code: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    report_header_version: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    report_header_date: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    report_footer_contact: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    report_footer_website: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    report_footer_logo_data_url: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    brand_updated_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    report_updated_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    memberships: Mapped[list["Membership"]] = relationship(back_populates="organization")
    projects: Mapped[list["Project"]] = relationship(back_populates="organization")


class Membership(Base):
    __tablename__ = "memberships"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id"))
    role: Mapped[str] = mapped_column(String(32), default="member")

    user: Mapped["User"] = relationship(back_populates="memberships")
    organization: Mapped["Organization"] = relationship(back_populates="memberships")


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id"))
    name: Mapped[str] = mapped_column(String(255))
    tenable_vm_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    tenable_vm_base_url: Mapped[str] = mapped_column(String(255), default="https://cloud.tenable.com")
    tenable_vm_access_key_encrypted: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    tenable_vm_secret_key_encrypted: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    tenable_vm_last_test_status: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    tenable_vm_last_test_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    tenable_vm_last_tested_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    tenable_vm_sync_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    tenable_vm_sync_interval_minutes: Mapped[int] = mapped_column(Integer, default=60)
    tenable_vm_last_sync_status: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    tenable_vm_last_sync_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    tenable_vm_last_synced_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    tenable_vm_updated_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    wazuh_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    wazuh_mode: Mapped[str] = mapped_column(String(16), default="api")
    wazuh_api_base_url: Mapped[str] = mapped_column(String(255), default="https://localhost:55000")
    wazuh_api_username: Mapped[str] = mapped_column(String(255), default="")
    wazuh_api_password_encrypted: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    wazuh_api_verify_tls: Mapped[bool] = mapped_column(Boolean, default=True)
    wazuh_agent_manager_address: Mapped[str] = mapped_column(String(255), default="")
    wazuh_agent_name: Mapped[str] = mapped_column(String(255), default="")
    wazuh_agent_group: Mapped[str] = mapped_column(String(255), default="")
    wazuh_agent_id: Mapped[str] = mapped_column(String(64), default="")
    wazuh_agent_registration_password_encrypted: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    wazuh_last_test_status: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    wazuh_last_test_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    wazuh_last_tested_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    wazuh_updated_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    ai_remediation_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    ai_remediation_provider: Mapped[str] = mapped_column(String(32), default="auto")
    ai_remediation_model: Mapped[str] = mapped_column(String(128), default="")
    ai_remediation_api_key_encrypted: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    ai_remediation_last_test_status: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    ai_remediation_last_test_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    ai_remediation_last_tested_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    ai_remediation_updated_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    remote_access_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    remote_ssh_username_encrypted: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    remote_ssh_password_encrypted: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    remote_ssh_private_key_encrypted: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    remote_winrm_username_encrypted: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    remote_winrm_password_encrypted: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    remote_agent_linking_key_encrypted: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    remote_agent_installer_url_linux: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    remote_agent_installer_url_windows: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    remote_access_updated_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    organization: Mapped["Organization"] = relationship(back_populates="projects")
    assets: Mapped[list["Asset"]] = relationship(back_populates="project")
    scans: Mapped[list["Scan"]] = relationship(back_populates="project")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    method: Mapped[str] = mapped_column(String(16))
    path: Mapped[str] = mapped_column(String(512))
    status_code: Mapped[int] = mapped_column(Integer)
    ip: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class FindingComment(Base):
    __tablename__ = "finding_comments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"))
    user_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    message: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    finding: Mapped["Finding"] = relationship(back_populates="comments")
    author: Mapped[Optional["User"]] = relationship(back_populates="finding_comments")


class FindingTemplate(Base):
    __tablename__ = "finding_templates"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    organization_id: Mapped[Optional[int]] = mapped_column(ForeignKey("organizations.id"), nullable=True)
    created_by_user_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    title: Mapped[str] = mapped_column(String(255))
    severity: Mapped[str] = mapped_column(String(16))
    cwe: Mapped[str] = mapped_column(String(64), default="")
    owasp: Mapped[str] = mapped_column(String(64), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class AIRemediationRecommendation(Base):
    __tablename__ = "ai_remediation_recommendations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"))
    parent_recommendation_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("ai_remediation_recommendations.id", ondelete="CASCADE"),
        nullable=True,
    )
    version_number: Mapped[int] = mapped_column(Integer, default=1)
    created_by_user_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    reviewed_by_user_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="proposed")
    summary: Mapped[str] = mapped_column(Text, default="")
    immediate_actions: Mapped[list[str]] = mapped_column(JSON, default=list)
    patch_actions: Mapped[list[str]] = mapped_column(JSON, default=list)
    temporary_mitigations: Mapped[list[str]] = mapped_column(JSON, default=list)
    validation_steps: Mapped[list[str]] = mapped_column(JSON, default=list)
    confidence: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    evidence_sources: Mapped[list[str]] = mapped_column(JSON, default=list)
    generation_method: Mapped[str] = mapped_column(String(32), default="heuristic-v1")
    llm_model: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    prompt_version: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    review_note: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    reviewed_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    finding: Mapped["Finding"] = relationship(back_populates="ai_recommendations")


class Invitation(Base):
    __tablename__ = "invitations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id"))
    email: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(32), default="member")
    token: Mapped[str] = mapped_column(String(128), unique=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    accepted_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    disabled: Mapped[int] = mapped_column(Integer, default=0)


class ScanLog(Base):
    __tablename__ = "scan_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"))
    message: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class AuthAttempt(Base):
    __tablename__ = "auth_attempts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(255))
    ip: Mapped[str] = mapped_column(String(64), default="")
    success: Mapped[bool] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class RawReport(Base):
    __tablename__ = "raw_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tool: Mapped[str] = mapped_column(String(64))
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    ingested_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class PasswordReset(Base):
    __tablename__ = "password_resets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    token_hash: Mapped[str] = mapped_column(String(128), unique=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    used_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class UserActivity(Base):
    __tablename__ = "user_activities"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    action: Mapped[str] = mapped_column(String(255))
    ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class NotificationPreference(Base):
    __tablename__ = "notification_preferences"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), unique=True)
    critical_vulns: Mapped[bool] = mapped_column(Boolean, default=True)
    assigned_vulns: Mapped[bool] = mapped_column(Boolean, default=True)
    status_updates: Mapped[bool] = mapped_column(Boolean, default=False)
    reports: Mapped[bool] = mapped_column(Boolean, default=True)
    system_alerts: Mapped[bool] = mapped_column(Boolean, default=True)
    channel: Mapped[str] = mapped_column(String(16), default="email")
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class VulnCatalog(Base):
    __tablename__ = "vuln_catalog"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cve_id: Mapped[Optional[str]] = mapped_column(String(50), unique=True, nullable=True)
    name: Mapped[str] = mapped_column(String(500))
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    severity: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    base_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    cwe_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    cwe_name: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
    cpe: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    references: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    recommendation: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    exploit_available: Mapped[bool] = mapped_column(Boolean, default=False)
    published_date: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    modified_date: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    source: Mapped[str] = mapped_column(String(50), default="manual")
    is_template: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class ApiKey(Base):
    __tablename__ = "api_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(100))
    key_hash: Mapped[str] = mapped_column(String(128), unique=True)
    org_id: Mapped[Optional[int]] = mapped_column(ForeignKey("organizations.id"), nullable=True)
    project_ids: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    roles: Mapped[str] = mapped_column(Text, default='["viewer"]')
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)


class PlatformSettings(Base):
    """Singleton row (id=1) holding platform-wide branding shown on the public login screen."""

    __tablename__ = "platform_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    login_brand_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    login_logo_data_url: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    login_side_title: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    login_side_copy: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    login_footer_primary: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    login_footer_secondary: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    updated_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
