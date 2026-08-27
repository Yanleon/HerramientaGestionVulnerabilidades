from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, Field, field_validator


class AssetOut(BaseModel):
    id: int
    name: str
    uri: str
    type: str
    created_at: datetime
    owner_email: Optional[str] = None
    environment: Optional[str] = None
    criticality: Optional[str] = None
    tags: list[str] = Field(default_factory=list)
    tenable_details: Optional[dict[str, Any]] = None

    model_config = {"from_attributes": True}

    @field_validator("tags", mode="before")
    @classmethod
    def normalize_tags(cls, value: Any) -> list[str]:
        if value is None:
            return []
        return value


class AssetSoftwareOut(BaseModel):
    id: int
    asset_id: int
    asset_name: str = ""
    asset_uri: str = ""
    product: str
    vendor: Optional[str] = None
    version: Optional[str] = None
    product_type: Optional[str] = None
    source: str = "tenable"
    first_seen: datetime
    last_seen: datetime

    model_config = {"from_attributes": True}


class TenableAgentOut(BaseModel):
    id: int
    tenable_agent_id: str
    name: str = ""
    platform: Optional[str] = None
    ip: Optional[str] = None
    version: Optional[str] = None
    status: Optional[str] = None
    last_connect: Optional[datetime] = None
    scanner_name: Optional[str] = None
    asset_id: Optional[int] = None
    asset_name: Optional[str] = None
    asset_uri: Optional[str] = None

    model_config = {"from_attributes": True}


class ConsolePingRequest(BaseModel):
    asset_id: int


class RemoteExecRequest(BaseModel):
    asset_id: int
    protocol: str = "ssh"

    @field_validator("protocol")
    @classmethod
    def validate_protocol(cls, value: str) -> str:
        normalized = (value or "").strip().lower()
        if normalized not in {"ssh", "winrm"}:
            raise ValueError("protocol debe ser 'ssh' o 'winrm'")
        return normalized


class ConsolePingJobOut(BaseModel):
    job_id: str
    target: str
    asset_id: int
    status: str


class ConsolePingResultOut(BaseModel):
    status: str
    success: Optional[bool] = None
    packet_loss: Optional[float] = None
    latency_ms: Optional[float] = None
    output: Optional[str] = None


class BulkDeleteRequest(BaseModel):
    project_id: int
    ids: list[int]


class BulkDeleteFailure(BaseModel):
    id: int
    detail: str


class BulkDeleteResult(BaseModel):
    deleted_ids: list[int]
    failed: list[BulkDeleteFailure] = Field(default_factory=list)


class ScanOut(BaseModel):
    id: int
    tool: str
    status: str
    started_at: datetime
    finished_at: Optional[datetime]
    metadata: dict[str, Any] = Field(alias="scan_metadata")

    model_config = {"populate_by_name": True, "from_attributes": True}


class FindingOut(BaseModel):
    id: int
    rule_id: str
    title: str
    severity: str
    status: str
    cwe: str
    owasp: str
    cvss_score: Optional[float]
    cvss_vector: str
    description: str
    recommendation: Optional[str] = None
    references: Optional[str] = None
    asset_id: int
    scan_id: Optional[int]
    assignee_user_id: Optional[int] = None
    source_tool: str = ""
    source_target: Optional[str] = None
    source_state: Optional[str] = None
    first_seen_at: Optional[datetime] = None
    last_seen_at: Optional[datetime] = None
    fixed_at: Optional[datetime] = None
    attack_primary_technique_id: Optional[str] = None
    attack_primary_technique_name: Optional[str] = None
    attack_tactics: list[str] = Field(default_factory=list)
    attack_confidence: Optional[float] = None
    attack_mitigations: list[str] = Field(default_factory=list)
    risk_score: Optional[float] = None
    risk_level: Optional[str] = None
    risk_factors: dict[str, float] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class FindingUpdate(BaseModel):
    status: Optional[str] = None
    severity: Optional[str] = None
    assignee_user_id: Optional[int] = None


class AIRemediationGenerateRequest(BaseModel):
    notes: Optional[str] = None
    provider: Optional[str] = None
    model: Optional[str] = None


class AIRemediationReviewRequest(BaseModel):
    status: str
    review_note: Optional[str] = None

    @field_validator("status")
    @classmethod
    def validate_status(cls, value: str) -> str:
        normalized = value.strip().lower()
        allowed = {"proposed", "approved", "rejected", "needs_review"}
        if normalized not in allowed:
            raise ValueError(f"Estado no permitido: {value}")
        return normalized


class AIRemediationOut(BaseModel):
    id: int
    finding_id: int
    parent_recommendation_id: Optional[int] = None
    version_number: int = 1
    created_by_user_id: Optional[int] = None
    reviewed_by_user_id: Optional[int] = None
    status: str
    summary: str
    immediate_actions: list[str] = Field(default_factory=list)
    patch_actions: list[str] = Field(default_factory=list)
    temporary_mitigations: list[str] = Field(default_factory=list)
    validation_steps: list[str] = Field(default_factory=list)
    confidence: Optional[float] = None
    evidence_sources: list[str] = Field(default_factory=list)
    generation_method: str
    llm_model: Optional[str] = None
    prompt_version: Optional[str] = None
    review_note: Optional[str] = None
    created_at: datetime
    updated_at: datetime
    reviewed_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class ManualFindingCreate(BaseModel):
    asset_id: int
    title: str
    severity: str
    status: str = "open"
    cwe: Optional[str] = None
    owasp: Optional[str] = None
    description: Optional[str] = None
    recommendation: Optional[str] = None
    references: Optional[str] = None
    rule_id: Optional[str] = None
    assignee_user_id: Optional[int] = None


class FindingTemplateCreate(BaseModel):
    org_id: int
    title: str
    severity: str
    cwe: Optional[str] = None
    owasp: Optional[str] = None
    description: Optional[str] = None


class FindingTemplateOut(BaseModel):
    id: int
    organization_id: Optional[int]
    created_by_user_id: Optional[int]
    title: str
    severity: str
    cwe: str
    owasp: str
    description: str
    created_at: datetime

    model_config = {"from_attributes": True}


class AssetCreate(BaseModel):
    project_id: int
    name: str
    uri: str
    type: str
    owner_email: str
    environment: str
    criticality: str
    tags: list[str] = Field(default_factory=list)


class AssetUpdate(BaseModel):
    name: Optional[str] = None
    uri: Optional[str] = None
    type: Optional[str] = None
    owner_email: Optional[str] = None
    environment: Optional[str] = None
    criticality: Optional[str] = None
    tags: Optional[list[str]] = None


class FindingIn(BaseModel):
    source: dict[str, Any] = Field(default_factory=dict)
    asset: dict[str, Any] = Field(default_factory=dict)
    finding: dict[str, Any] = Field(default_factory=dict)
    evidence: dict[str, Any] = Field(default_factory=dict)
    timestamps: dict[str, Any] = Field(default_factory=dict)


class IngestRequest(BaseModel):
    tool: str
    report: dict[str, Any]
    findings: list[FindingIn]


ALLOWED_SCAN_TOOLS = {"wapiti", "osv", "nuclei", "vulnapi", "sarif", "tenable_vm"}


class ScanRequest(BaseModel):
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)

    @field_validator("tool")
    @classmethod
    def validate_tool(cls, value: str) -> str:
        tool = value.lower().strip()
        if tool not in ALLOWED_SCAN_TOOLS:
            raise ValueError(
                f"Herramienta no permitida: {value}. Permitidas: {', '.join(sorted(ALLOWED_SCAN_TOOLS))}"
            )
        return tool

    @field_validator("args")
    @classmethod
    def validate_args(cls, value: dict[str, Any]) -> dict[str, Any]:
        forbidden_keys = {"command", "cmd", "exec", "shell", "script"}
        found = {key for key in value.keys() if key.lower() in forbidden_keys}
        if found:
            raise ValueError(f"Campos prohibidos en args: {sorted(found)}")
        return value


class ScanUpdate(BaseModel):
    status: Optional[str] = None
    finished_at: Optional[datetime] = None
    metadata: Optional[dict[str, Any]] = None


class UserCreate(BaseModel):
    email: str
    password: str
    organization: str


class LoginRequest(BaseModel):
    email: str
    password: str


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    requires_profile: bool = False


class AuthResponse(BaseModel):
    user: dict[str, Any]
    requires_profile: bool = False


class PaginatedResponse(BaseModel):
    items: list[Any]
    total: int
    limit: int
    offset: int
    has_more: bool


class UserOut(BaseModel):
    id: int
    email: str
    full_name: Optional[str] = None
    title: Optional[str] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class UserProfileOut(BaseModel):
    id: int
    email: str
    full_name: str
    phone: str
    title: str
    profile_completed: bool
    password_updated_at: datetime
    created_at: datetime

    model_config = {"from_attributes": True}


class AdminUserOut(BaseModel):
    id: int
    email: str
    full_name: Optional[str] = None
    title: Optional[str] = None
    profile_completed: bool
    is_superadmin: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class AdminUserUpdate(BaseModel):
    full_name: Optional[str] = None
    title: Optional[str] = None
    profile_completed: Optional[bool] = None
    is_superadmin: Optional[bool] = None


class UserProfileUpdate(BaseModel):
    full_name: Optional[str] = None
    phone: Optional[str] = None
    title: Optional[str] = None
    current_password: Optional[str] = None


class PasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str


class AuthPasswordRotate(BaseModel):
    email: str
    current_password: str
    new_password: str


class ForgotPasswordRequest(BaseModel):
    email: str


class ForgotPasswordResponse(BaseModel):
    message: str
    reset_token: Optional[str] = None
    expires_at: Optional[datetime] = None


class ResetPasswordRequest(BaseModel):
    token: str
    new_password: str


class AdminPasswordReset(BaseModel):
    new_password: str


class ApiKeyCreate(BaseModel):
    name: str
    org_id: int
    project_ids: Optional[list[int]] = None
    roles: list[str] = Field(default_factory=lambda: ["viewer"])
    expires_at: Optional[datetime] = None


class ApiKeyOut(BaseModel):
    id: int
    name: str
    org_id: Optional[int]
    project_ids: Optional[list[int]] = None
    roles: list[str] = Field(default_factory=list)
    is_active: bool
    last_used_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class NotificationPreferencesOut(BaseModel):
    criticalVulns: bool
    assignedVulns: bool
    statusUpdates: bool
    reports: bool
    systemAlerts: bool
    channel: str


class NotificationPreferencesUpdate(BaseModel):
    criticalVulns: Optional[bool] = None
    assignedVulns: Optional[bool] = None
    statusUpdates: Optional[bool] = None
    reports: Optional[bool] = None
    systemAlerts: Optional[bool] = None
    channel: Optional[str] = None


class UserActivityOut(BaseModel):
    id: int
    action: str
    ip: Optional[str]
    created_at: datetime

    model_config = {"from_attributes": True}


class OrganizationOut(BaseModel):
    id: int
    name: str
    created_at: datetime

    model_config = {"from_attributes": True}


class OrganizationCreate(BaseModel):
    name: str


class OrganizationUpdate(BaseModel):
    name: str


class OrganizationBrandingOut(BaseModel):
    org_id: int
    organization_name: str
    brand_name: str = ""
    description: str = ""
    website_url: str = ""
    support_email: str = ""
    accent_color: str = ""
    logo_data_url: Optional[str] = None
    favicon_data_url: Optional[str] = None
    updated_at: Optional[datetime] = None


class OrganizationBrandingUpdate(BaseModel):
    brand_name: Optional[str] = None
    description: Optional[str] = None
    website_url: Optional[str] = None
    support_email: Optional[str] = None
    accent_color: Optional[str] = None
    logo_data_url: Optional[str] = None
    favicon_data_url: Optional[str] = None


class PlatformBrandingOut(BaseModel):
    brand_name: str = ""
    logo_data_url: Optional[str] = None
    side_title: str = ""
    side_copy: str = ""
    footer_primary: str = ""
    footer_secondary: str = ""
    updated_at: Optional[datetime] = None


class PlatformBrandingUpdate(BaseModel):
    brand_name: Optional[str] = None
    logo_data_url: Optional[str] = None
    side_title: Optional[str] = None
    side_copy: Optional[str] = None
    footer_primary: Optional[str] = None
    footer_secondary: Optional[str] = None


class OrganizationReportTemplateOut(BaseModel):
    org_id: int
    organization_name: str
    title: str = ""
    subtitle: str = ""
    prepared_by: str = ""
    confidentiality_notice: str = ""
    executive_summary: str = ""
    scope: str = ""
    methodology: str = ""
    business_impact: str = ""
    strategic_recommendations: str = ""
    footer_note: str = ""
    cover_background_data_url: Optional[str] = None
    header_logo_data_url: Optional[str] = None
    header_process_name: str = ""
    header_report_name: str = ""
    header_code: str = ""
    header_version: str = ""
    header_date: str = ""
    footer_contact: str = ""
    footer_website: str = ""
    footer_logo_data_url: Optional[str] = None
    updated_at: Optional[datetime] = None


class OrganizationReportTemplateUpdate(BaseModel):
    title: Optional[str] = None
    subtitle: Optional[str] = None
    prepared_by: Optional[str] = None
    confidentiality_notice: Optional[str] = None
    executive_summary: Optional[str] = None
    scope: Optional[str] = None
    methodology: Optional[str] = None
    business_impact: Optional[str] = None
    strategic_recommendations: Optional[str] = None
    footer_note: Optional[str] = None
    cover_background_data_url: Optional[str] = None
    header_logo_data_url: Optional[str] = None
    header_process_name: Optional[str] = None
    header_report_name: Optional[str] = None
    header_code: Optional[str] = None
    header_version: Optional[str] = None
    header_date: Optional[str] = None
    footer_contact: Optional[str] = None
    footer_website: Optional[str] = None
    footer_logo_data_url: Optional[str] = None


class ProjectReportSummaryOut(BaseModel):
    project_id: int
    project_name: str
    variant: str
    severity_filter: list[str] = Field(default_factory=list)
    status_filter: list[str] = Field(default_factory=list)
    date_from: Optional[str] = None
    date_to: Optional[str] = None
    assets_total: int
    scans_total: int
    findings_total: int
    open_total: int
    high_risk_total: int
    severity_counts: dict[str, int] = Field(default_factory=dict)
    status_counts: dict[str, int] = Field(default_factory=dict)
    top_assets: list[dict[str, Any]] = Field(default_factory=list)
    assets_registered: int = 0
    coverage_pct: float = 0.0
    scan_tools: list[str] = Field(default_factory=list)
    scan_date_from: Optional[str] = None
    scan_date_to: Optional[str] = None
    priority_matrix: dict[str, Any] = Field(default_factory=dict)
    trend: Optional[dict[str, Any]] = None


class RemediationSummaryKpis(BaseModel):
    total: int
    open: int
    overdue: int
    due_soon: int
    unassigned: int
    high_risk_open: int
    sla_compliance: float


class RemediationSeveritySla(BaseModel):
    severity: str
    total: int
    overdue: int
    due_soon: int
    within_sla: int
    sla_days: int
    compliance: float


class RemediationOwnerSummary(BaseModel):
    owner: str
    total: int
    overdue: int
    due_soon: int
    critical: int
    high: int


class RemediationActionItem(BaseModel):
    finding_id: int
    title: str
    severity: str
    status: str
    asset_name: str
    asset_uri: str
    owner: str
    assignee: Optional[str] = None
    first_seen_at: Optional[datetime] = None
    due_at: Optional[datetime] = None
    days_overdue: int = 0
    days_remaining: int = 0
    action: str


class RemediationControlOut(BaseModel):
    project_id: int
    generated_at: datetime
    kpis: RemediationSummaryKpis
    severity_sla: list[RemediationSeveritySla]
    owners: list[RemediationOwnerSummary]
    next_actions: list[RemediationActionItem]
    executive_brief: list[str]


class ProjectCreate(BaseModel):
    name: str


class ProjectOut(BaseModel):
    id: int
    organization_id: int
    name: str
    created_at: datetime

    model_config = {"from_attributes": True}


class TenableVmIntegrationOut(BaseModel):
    project_id: int
    enabled: bool
    configured: bool
    base_url: str
    sync_enabled: bool = False
    sync_interval_minutes: int = 60
    access_key_masked: Optional[str] = None
    has_secret_key: bool = False
    last_test_status: Optional[str] = None
    last_test_message: Optional[str] = None
    last_tested_at: Optional[datetime] = None
    last_sync_status: Optional[str] = None
    last_sync_message: Optional[str] = None
    last_synced_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


class TenableVmIntegrationUpdate(BaseModel):
    enabled: Optional[bool] = None
    base_url: Optional[str] = None
    sync_enabled: Optional[bool] = None
    sync_interval_minutes: Optional[int] = Field(default=None, ge=5, le=10080)
    access_key: Optional[str] = None
    secret_key: Optional[str] = None


class TenableVmConnectionTestOut(BaseModel):
    message: str
    integration: TenableVmIntegrationOut


class RemoteAccessIntegrationOut(BaseModel):
    project_id: int
    enabled: bool
    ssh_username: str = ""
    has_ssh_password: bool = False
    has_ssh_private_key: bool = False
    winrm_username: str = ""
    has_winrm_password: bool = False
    has_agent_linking_key: bool = False
    installer_url_linux: str = ""
    installer_url_windows: str = ""
    updated_at: Optional[datetime] = None


class RemoteAccessIntegrationUpdate(BaseModel):
    enabled: Optional[bool] = None
    ssh_username: Optional[str] = None
    ssh_password: Optional[str] = None
    ssh_private_key: Optional[str] = None
    winrm_username: Optional[str] = None
    winrm_password: Optional[str] = None
    agent_linking_key: Optional[str] = None
    installer_url_linux: Optional[str] = None
    installer_url_windows: Optional[str] = None


class ConsoleJobOut(BaseModel):
    job_id: str
    target: str
    asset_id: int
    status: str


class ConsoleJobResultOut(BaseModel):
    status: str
    success: Optional[bool] = None
    output: Optional[str] = None


class TenableVmSyncOut(BaseModel):
    message: str
    remote_scan_id: Optional[int] = None
    remote_scan_uuid: Optional[str] = None
    remote_scanner_name: Optional[str] = None
    assets_total: int = 0
    assets_created: int = 0
    assets_updated: int = 0
    findings_total: int = 0
    findings_created: int = 0
    findings_updated: int = 0
    findings_fixed: int = 0
    software_created: int = 0
    software_updated: int = 0
    agents_created: int = 0
    agents_updated: int = 0


class TenableVmRemediationScanRequest(BaseModel):
    finding_ids: list[int] = Field(min_length=1, max_length=100)

    @field_validator("finding_ids")
    @classmethod
    def validate_finding_ids(cls, value: list[int]) -> list[int]:
        unique_ids: list[int] = []
        seen: set[int] = set()
        for finding_id in value:
            if finding_id <= 0:
                raise ValueError("Los IDs de hallazgo deben ser enteros positivos")
            if finding_id not in seen:
                seen.add(finding_id)
                unique_ids.append(finding_id)
        return unique_ids


class TenableVmRemediationScanOut(BaseModel):
    status: str
    remote_scan_id: int
    remote_schedule_uuid: str
    remote_launch_uuid: str
    remote_scan_name: str
    template_uuid: str
    scanner_id: int
    scanner_uuid: str
    scanner_name: str
    finding_ids: list[int]
    asset_ids: list[int]
    targets: list[str]
    plugin_ids: list[str]
    launched_at: datetime


class TenableVmAutoSyncProjectOut(BaseModel):
    project_id: int
    project_name: str
    sync_interval_minutes: int
    last_synced_at: Optional[datetime] = None


class WazuhApiSettingsOut(BaseModel):
    base_url: str
    username: str = ""
    verify_tls: bool = True
    password_masked: Optional[str] = None
    has_password: bool = False


class WazuhAgentSettingsOut(BaseModel):
    manager_address: str = ""
    agent_name: str = ""
    agent_group: str = ""
    agent_id: str = ""
    registration_password_masked: Optional[str] = None
    has_registration_password: bool = False


class WazuhIntegrationOut(BaseModel):
    project_id: int
    enabled: bool
    mode: str
    configured: bool
    api: WazuhApiSettingsOut
    agent: WazuhAgentSettingsOut
    last_test_status: Optional[str] = None
    last_test_message: Optional[str] = None
    last_tested_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


class WazuhIntegrationUpdate(BaseModel):
    enabled: Optional[bool] = None
    mode: Optional[str] = None
    api_base_url: Optional[str] = None
    api_username: Optional[str] = None
    api_password: Optional[str] = None
    api_verify_tls: Optional[bool] = None
    agent_manager_address: Optional[str] = None
    agent_name: Optional[str] = None
    agent_group: Optional[str] = None
    agent_id: Optional[str] = None
    agent_registration_password: Optional[str] = None

    @field_validator("mode")
    @classmethod
    def validate_mode(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        mode = value.lower().strip()
        if mode not in {"api", "agent"}:
            raise ValueError("Modo de Wazuh no permitido. Usa api o agent")
        return mode


class WazuhConnectionTestOut(BaseModel):
    message: str
    integration: WazuhIntegrationOut


class AIRemediationIntegrationOut(BaseModel):
    project_id: int
    enabled: bool
    configured: bool
    provider: str
    model: str = ""
    api_key_masked: Optional[str] = None
    has_api_key: bool = False
    last_test_status: Optional[str] = None
    last_test_message: Optional[str] = None
    last_tested_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


class AIRemediationIntegrationUpdate(BaseModel):
    enabled: Optional[bool] = None
    provider: Optional[str] = None
    model: Optional[str] = None
    api_key: Optional[str] = None

    @field_validator("provider")
    @classmethod
    def validate_provider(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        provider = value.strip().lower()
        allowed = {"auto", "openai", "gemini", "anthropic", "heuristic"}
        if provider not in allowed:
            raise ValueError("Proveedor no permitido. Usa auto, openai, gemini, anthropic o heuristic")
        return provider


class AIRemediationConnectionTestOut(BaseModel):
    message: str
    integration: AIRemediationIntegrationOut


class MemberCreate(BaseModel):
    email: str
    role: str = "member"


class MemberUpdate(BaseModel):
    role: str


class MemberOut(BaseModel):
    id: int
    user_id: int
    organization_id: int
    role: str
    email: str

    model_config = {"from_attributes": True}


class InvitationCreate(BaseModel):
    email: str
    role: str = "member"


class InvitationOut(BaseModel):
    id: int
    organization_id: int
    email: str
    role: str
    token: str
    expires_at: datetime
    accepted_at: Optional[datetime]
    disabled: int

    model_config = {"from_attributes": True}


class InvitationUpdate(BaseModel):
    disabled: bool = False


class InvitationAccept(BaseModel):
    email: str
    password: str


class AuditLogOut(BaseModel):
    id: int
    user_id: Optional[int]
    method: str
    path: str
    status_code: int
    ip: str
    created_at: datetime

    model_config = {"from_attributes": True}


class FindingCommentCreate(BaseModel):
    message: str


class FindingCommentOut(BaseModel):
    id: int
    finding_id: int
    user_id: Optional[int]
    message: str
    created_at: datetime

    model_config = {"from_attributes": True}


class ScanLogCreate(BaseModel):
    message: str


class BulkImportAsset(BaseModel):
    name: str
    uri: str = ""
    type: str = "web_app"
    owner_email: str | None = None
    environment: str | None = None
    criticality: str | None = None


class BulkImportFinding(BaseModel):
    title: str
    severity: str
    status: str = "open"
    description: str | None = None
    cwe: str | None = None
    owasp: str | None = Field(default=None, alias="owasp_category")
    cvss_score: float | None = None
    asset_ref: str
    pentester_email: str | None = None
    occurrences: int = 1
    tags: list[str] = []

    model_config = {"populate_by_name": True}


class BulkImportRequest(BaseModel):
    project_id: int
    assets: list[BulkImportAsset]
    findings: list[BulkImportFinding]


class BulkImportResult(BaseModel):
    assets_created: int
    assets_reused: int
    findings_created: int
    errors: list[str]


class VulnCatalogBase(BaseModel):
    cve_id: Optional[str] = None
    name: str
    description: Optional[str] = None
    severity: Optional[str] = None
    base_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    cwe_id: Optional[int] = None
    cwe_name: Optional[str] = None
    cpe: Optional[str] = None
    references: Optional[str] = None
    recommendation: Optional[str] = None
    exploit_available: bool = False
    published_date: Optional[datetime] = None
    modified_date: Optional[datetime] = None
    source: str = "manual"
    is_template: bool = False


class VulnCatalogCreate(VulnCatalogBase):
    pass


class VulnCatalogOut(VulnCatalogBase):
    id: int
    created_at: datetime

    model_config = {"from_attributes": True}


class VulnCatalogSearchOut(BaseModel):
    id: int
    cve_id: Optional[str] = None
    name: str
    description: Optional[str] = None
    severity: Optional[str] = None
    base_score: Optional[float] = None
    cwe_name: Optional[str] = None
    exploit_available: bool = False


class VulnCatalogStats(BaseModel):
    total: int
    exploit: int
    manual_templates: int
    by_severity: dict[str, int]


class VulnCatalogImportResult(BaseModel):
    imported: int
    updated: int
    skipped: int
    errors: list[str]


class ScanLogOut(BaseModel):
    id: int
    scan_id: int
    message: str
    created_at: datetime

    model_config = {"from_attributes": True}
