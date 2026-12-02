from __future__ import annotations

import os
import secrets
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Body, Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session

from backend.database import Base, engine, get_db
from backend.repository import TriageRepository
from backend.sarif_parser import InvalidReportFormatError, parse_report_payload
from backend.schemas import (
    DashboardOut,
    FindingDetailOut,
    FindingOut,
    ProjectOut,
    ReportIngestOut,
    StatusUpdateIn,
    TriageHistoryOut,
)
from backend.validators import validate_triage_update

FRONTEND_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "frontend"
)


def _get_configured_auth_key() -> str | None:
    return os.environ.get("SAST_API_TOKEN")


def verify_bearer_token(authorization: str | None = Header(default=None)) -> None:
    """Аутентификация запросов по Bearer-токену (UIF_006 -> 'Ошибка авторизации')."""
    expected = _get_configured_auth_key()
    if not expected:
        return
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Ошибка авторизации")
    provided = authorization.removeprefix("Bearer ").strip()
    if not secrets.compare_digest(provided, expected):
        raise HTTPException(status_code=401, detail="Ошибка авторизации")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(
    title="PySAST Triage API",
    version="1.0.0",
    description="Backend API для приёма SARIF/JSON отчётов и триажа уязвимостей",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/v1/health")
def health_check() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/v1/auth/verify", dependencies=[Depends(verify_bearer_token)])
def auth_verify() -> dict[str, bool]:
    return {"authenticated": True}


@app.post(
    "/api/v1/reports",
    response_model=ReportIngestOut,
    dependencies=[Depends(verify_bearer_token)],
)
def ingest_report(
    payload: Any = Body(...),
    db: Session = Depends(get_db),
) -> ReportIngestOut:
    try:
        parsed = parse_report_payload(payload)
    except InvalidReportFormatError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    repo = TriageRepository(db)
    project, scan, new_cnt, dedup_cnt = repo.save_scan_report(parsed)
    return ReportIngestOut(
        project_id=project.id,
        project_name=project.name,
        scan_id=scan.id,
        findings_processed=len(parsed.findings),
        new_findings=new_cnt,
        deduplicated_findings=dedup_cnt,
        syntax_errors_count=len(parsed.syntax_errors),
    )


@app.get(
    "/api/v1/projects",
    response_model=list[ProjectOut],
    dependencies=[Depends(verify_bearer_token)],
)
def get_projects(db: Session = Depends(get_db)) -> list[ProjectOut]:
    repo = TriageRepository(db)
    return [
        ProjectOut(id=p.id, name=p.name, created_at=p.created_at)
        for p in repo.list_projects()
    ]


@app.get(
    "/api/v1/dashboard",
    response_model=DashboardOut,
    dependencies=[Depends(verify_bearer_token)],
)
def get_dashboard(
    project_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
) -> DashboardOut:
    return TriageRepository(db).get_dashboard(project_id=project_id)


@app.get(
    "/api/v1/findings",
    response_model=list[FindingOut],
    dependencies=[Depends(verify_bearer_token)],
)
def get_findings(
    project_id: int | None = Query(default=None),
    status: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=500, ge=1, le=500),
    db: Session = Depends(get_db),
) -> list[FindingOut]:
    items = TriageRepository(db).list_findings(
        project_id=project_id, status=status, search=search, limit=limit
    )
    return [
        FindingOut(
            id=f.id,
            project_id=f.project_id,
            project_name=f.project.name,
            finding_hash=f.finding_hash,
            rule_id=f.rule_id,
            cwe_id=f.cwe_id,
            severity=f.severity,
            title=f.title,
            description=f.description,
            remediation=f.remediation,
            file_path=f.file_path,
            line_number=f.line_number,
            end_line_number=f.end_line_number,
            col_offset=f.col_offset,
            end_col_offset=f.end_col_offset,
            code_snippet=f.code_snippet,
            snippet_start_line=f.snippet_start_line,
            status=f.status,
            justification=f.justification,
            first_seen_at=f.first_seen_at,
            last_seen_at=f.last_seen_at,
            updated_at=f.updated_at,
        )
        for f in items
    ]


@app.get(
    "/api/v1/findings/{finding_id}",
    response_model=FindingDetailOut,
    dependencies=[Depends(verify_bearer_token)],
)
def get_finding_detail(
    finding_id: int, db: Session = Depends(get_db)
) -> FindingDetailOut:
    f = TriageRepository(db).get_finding(finding_id)
    if f is None:
        raise HTTPException(status_code=404, detail="Находка не найдена")
    return FindingDetailOut(
        id=f.id,
        project_id=f.project_id,
        project_name=f.project.name,
        finding_hash=f.finding_hash,
        rule_id=f.rule_id,
        cwe_id=f.cwe_id,
        severity=f.severity,
        title=f.title,
        description=f.description,
        remediation=f.remediation,
        file_path=f.file_path,
        line_number=f.line_number,
        end_line_number=f.end_line_number,
        col_offset=f.col_offset,
        end_col_offset=f.end_col_offset,
        code_snippet=f.code_snippet,
        snippet_start_line=f.snippet_start_line,
        status=f.status,
        justification=f.justification,
        first_seen_at=f.first_seen_at,
        last_seen_at=f.last_seen_at,
        updated_at=f.updated_at,
        history=[
            TriageHistoryOut(
                id=h.id,
                old_status=h.old_status,
                new_status=h.new_status,
                comment=h.comment,
                changed_by=h.changed_by,
                changed_at=h.changed_at,
            )
            for h in f.history
        ],
    )


@app.patch(
    "/api/v1/findings/{finding_id}/status",
    response_model=FindingDetailOut,
    dependencies=[Depends(verify_bearer_token)],
)
def patch_finding_status(
    finding_id: int,
    body: StatusUpdateIn,
    db: Session = Depends(get_db),
) -> FindingDetailOut:
    repo = TriageRepository(db)
    finding = repo.get_finding(finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Находка не найдена")

    ok, normalized_comment, err_msg = validate_triage_update(body.status, body.comment)
    if not ok:
        raise HTTPException(status_code=422, detail=err_msg)

    repo.update_finding_status(
        finding=finding,
        new_status=body.status,
        comment=normalized_comment,
        changed_by=body.changed_by,
    )
    return get_finding_detail(finding_id, db)


if os.path.isdir(FRONTEND_DIR):
    app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")

    @app.get("/", include_in_schema=False)
    def serve_spa() -> FileResponse:
        return FileResponse(os.path.join(FRONTEND_DIR, "index.html"))