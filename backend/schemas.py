from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class ProjectOut(BaseModel):
    id: int
    name: str
    created_at: datetime


class TriageHistoryOut(BaseModel):
    id: int
    old_status: str
    new_status: str
    comment: str | None
    changed_by: str
    changed_at: datetime


class FindingOut(BaseModel):
    id: int
    project_id: int
    project_name: str
    finding_hash: str
    rule_id: str
    cwe_id: str
    severity: str
    title: str
    description: str
    remediation: str
    file_path: str
    line_number: int
    end_line_number: int
    col_offset: int
    end_col_offset: int
    code_snippet: str
    snippet_start_line: int
    status: str
    justification: str | None
    first_seen_at: datetime
    last_seen_at: datetime
    updated_at: datetime


class FindingDetailOut(FindingOut):
    history: list[TriageHistoryOut] = Field(default_factory=list)


class StatusUpdateIn(BaseModel):
    status: str
    comment: str | None = None
    changed_by: str = "developer"


class ReportIngestOut(BaseModel):
    project_id: int
    project_name: str
    scan_id: int
    findings_processed: int
    new_findings: int
    deduplicated_findings: int
    syntax_errors_count: int


class DashboardDynamicsPoint(BaseModel):
    date: str
    open_count: int
    resolved_count: int


class DashboardOut(BaseModel):
    total_scans: int
    total_findings: int
    severity_distribution: dict[str, int]
    status_distribution: dict[str, int]
    remediation_dynamics: list[DashboardDynamicsPoint]