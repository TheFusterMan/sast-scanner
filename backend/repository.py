from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from backend.models import Finding, Project, Scan, TriageHistory
from backend.sarif_parser import ParsedReport
from backend.schemas import DashboardDynamicsPoint, DashboardOut
from backend.validators import TRIAGE_STATUSES


class TriageRepository:
    """Слой доступа к данным (Repository Pattern, DFD P7)."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def get_or_create_project(self, name: str) -> Project:
        project = self.db.scalar(select(Project).where(Project.name == name))
        if project is None:
            project = Project(name=name)
            self.db.add(project)
            self.db.flush()
        return project

    def list_projects(self) -> list[Project]:
        return list(self.db.scalars(select(Project).order_by(Project.name.asc())))

    def save_scan_report(self, parsed: ParsedReport) -> tuple[Project, Scan, int, int]:
        project = self.get_or_create_project(parsed.project_name)
        scan = Scan(
            project_id=project.id,
            total_files=parsed.total_files,
            total_lines=parsed.total_lines,
            duration_seconds=parsed.duration_seconds,
            loc_per_second=parsed.loc_per_second,
            findings_count=len(parsed.findings),
            syntax_errors_count=len(parsed.syntax_errors),
            syntax_errors_json=json.dumps(parsed.syntax_errors, ensure_ascii=False),
            report_format=parsed.report_format,
        )
        self.db.add(scan)
        self.db.flush()

        now = datetime.now(timezone.utc)
        new_count = 0
        dedup_count = 0

        for pf in parsed.findings:
            existing = self.db.scalar(
                select(Finding).where(
                    Finding.project_id == project.id,
                    Finding.finding_hash == pf.finding_hash,
                )
            )
            if existing is not None:
                # RUL_003: сохранение истории триажа при изменении номеров строк
                existing.last_scan_id = scan.id
                existing.line_number = pf.line_number
                existing.end_line_number = pf.end_line_number
                existing.col_offset = pf.col_offset
                existing.end_col_offset = pf.end_col_offset
                existing.code_snippet = pf.code_snippet
                existing.snippet_start_line = pf.snippet_start_line
                existing.last_seen_at = now
                dedup_count += 1
            else:
                finding = Finding(
                    project_id=project.id,
                    last_scan_id=scan.id,
                    finding_hash=pf.finding_hash,
                    rule_id=pf.rule_id,
                    cwe_id=pf.cwe_id,
                    severity=pf.severity,
                    title=pf.title,
                    description=pf.description,
                    remediation=pf.remediation,
                    file_path=pf.file_path,
                    line_number=pf.line_number,
                    end_line_number=pf.end_line_number,
                    col_offset=pf.col_offset,
                    end_col_offset=pf.end_col_offset,
                    code_snippet=pf.code_snippet,
                    snippet_start_line=pf.snippet_start_line,
                    status="New",
                    first_seen_at=now,
                    last_seen_at=now,
                    updated_at=now,
                )
                self.db.add(finding)
                new_count += 1

        self.db.commit()
        self.db.refresh(scan)
        return project, scan, new_count, dedup_count

    def list_findings(
        self,
        project_id: int | None = None,
        status: str | None = None,
        search: str | None = None,
        limit: int = 500,
    ) -> list[Finding]:
        stmt = select(Finding).options(joinedload(Finding.project))
        if project_id is not None:
            stmt = stmt.where(Finding.project_id == project_id)
        if status:
            stmt = stmt.where(Finding.status == status)
        if search:
            stmt = stmt.where(Finding.file_path.ilike(f"%{search}%"))
        stmt = stmt.order_by(Finding.last_seen_at.desc(), Finding.id.desc()).limit(limit)
        return list(self.db.scalars(stmt).unique())

    def get_finding(self, finding_id: int) -> Finding | None:
        stmt = (
            select(Finding)
            .options(joinedload(Finding.project), joinedload(Finding.history))
            .where(Finding.id == finding_id)
        )
        return self.db.scalar(stmt)

    def update_finding_status(
        self,
        finding: Finding,
        new_status: str,
        comment: str | None,
        changed_by: str,
    ) -> Finding:
        old_status = finding.status
        finding.status = new_status
        finding.justification = comment
        finding.updated_at = datetime.now(timezone.utc)

        history_entry = TriageHistory(
            finding_id=finding.id,
            old_status=old_status,
            new_status=new_status,
            comment=comment,
            changed_by=changed_by,
        )
        self.db.add(history_entry)
        self.db.commit()
        self.db.refresh(finding)
        return finding

    def get_dashboard(self, project_id: int | None = None) -> DashboardOut:
        scan_stmt = select(func.count(Scan.id))
        finding_stmt = select(Finding)
        if project_id is not None:
            scan_stmt = scan_stmt.where(Scan.project_id == project_id)
            finding_stmt = finding_stmt.where(Finding.project_id == project_id)

        total_scans = int(self.db.scalar(scan_stmt) or 0)
        findings = list(self.db.scalars(finding_stmt))

        sev_dist: dict[str, int] = {
            "Critical": 0,
            "High": 0,
            "Medium": 0,
            "Low": 0,
            "Info": 0,
        }
        status_dist: dict[str, int] = {s: 0 for s in TRIAGE_STATUSES}
        by_date: dict[str, dict[str, int]] = defaultdict(lambda: {"open": 0, "resolved": 0})

        closed_statuses = {"Resolved", "False Positive", "Accepted Risk"}
        for f in findings:
            if f.severity in sev_dist:
                sev_dist[f.severity] += 1
            if f.status in status_dist:
                status_dist[f.status] += 1
            day_key = (f.updated_at or f.first_seen_at).strftime("%Y-%m-%d")
            if f.status in closed_statuses:
                by_date[day_key]["resolved"] += 1
            else:
                by_date[day_key]["open"] += 1

        dynamics = [
            DashboardDynamicsPoint(
                date=day,
                open_count=vals["open"],
                resolved_count=vals["resolved"],
            )
            for day, vals in sorted(by_date.items())
        ]

        return DashboardOut(
            total_scans=total_scans,
            total_findings=len(findings),
            severity_distribution=sev_dist,
            status_distribution=status_dist,
            remediation_dynamics=dynamics,
        )