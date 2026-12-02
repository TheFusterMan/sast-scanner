from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any


class InvalidReportFormatError(ValueError):
    """Ошибка формата отчёта (UIF_006 -> 'Неверный формат отчёта')."""


@dataclass(slots=True)
class ParsedFinding:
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
    finding_hash: str


@dataclass(slots=True)
class ParsedReport:
    project_name: str
    report_format: str
    total_files: int
    total_lines: int
    duration_seconds: float
    loc_per_second: float
    syntax_errors: list[dict[str, Any]]
    findings: list[ParsedFinding]


def _compute_fallback_hash(rule_id: str, file_path: str, snippet: str) -> str:
    return hashlib.sha256(f"{rule_id}{file_path}{snippet}".encode("utf-8")).hexdigest()


def parse_report_payload(payload: Any) -> ParsedReport:
    """Разбирает отчёты в формате SARIF v2.1.0 или нативном JSON (FU_005)."""
    if not isinstance(payload, dict):
        raise InvalidReportFormatError("Неверный формат отчёта")

    # Вариант 1: SARIF v2.1.0
    if payload.get("version") == "2.1.0" and isinstance(payload.get("runs"), list):
        if not payload["runs"]:
            raise InvalidReportFormatError("Неверный формат отчёта")
        run = payload["runs"][0]
        if not isinstance(run, dict) or "tool" not in run or "results" not in run:
            raise InvalidReportFormatError("Неверный формат отчёта")

        driver = run.get("tool", {}).get("driver", {})
        rules_index: dict[str, dict[str, Any]] = {
            r.get("id", ""): r for r in driver.get("rules", []) if isinstance(r, dict)
        }
        run_props = run.get("properties") or {}
        project_name = str(run_props.get("project_name") or "default-project")
        findings: list[ParsedFinding] = []

        for res in run.get("results", []):
            if not isinstance(res, dict) or "ruleId" not in res:
                raise InvalidReportFormatError("Неверный формат отчёта")
            rule_id = str(res["ruleId"])
            rule_meta = rules_index.get(rule_id, {})
            res_props = res.get("properties") or {}
            rule_props = rule_meta.get("properties") or {}

            cwe_id = str(res_props.get("cwe_id") or rule_props.get("cwe") or "CWE-20")
            severity = str(res_props.get("severity") or rule_props.get("severity") or "Medium")
            title = str(res_props.get("title") or rule_meta.get("name") or rule_id)
            desc = str(res.get("message", {}).get("text") or rule_meta.get("fullDescription", {}).get("text") or "")
            remediation = str(res_props.get("remediation") or rule_meta.get("help", {}).get("text") or "")

            locations = res.get("locations") or []
            if not locations:
                raise InvalidReportFormatError("Неверный формат отчёта")
            phys = locations[0].get("physicalLocation", {})
            file_path = str(phys.get("artifactLocation", {}).get("uri") or "unknown.py")
            region = phys.get("region") or {}
            start_line = int(region.get("startLine") or 1)
            end_line = int(region.get("endLine") or start_line)
            col_offset = max(0, int(region.get("startColumn") or 1) - 1)
            end_col_offset = max(0, int(region.get("endColumn") or 1) - 1)
            snippet = str(region.get("snippet", {}).get("text") or "")
            snippet_start = int(res_props.get("snippet_start_line") or max(1, start_line - 1))

            fingerprints = res.get("partialFingerprints") or {}
            fhash = str(
                res_props.get("finding_hash")
                or fingerprints.get("primaryLocationLineHash")
                or _compute_fallback_hash(rule_id, file_path, snippet)
            )

            findings.append(
                ParsedFinding(
                    rule_id=rule_id,
                    cwe_id=cwe_id,
                    severity=severity,
                    title=title,
                    description=desc,
                    remediation=remediation,
                    file_path=file_path,
                    line_number=start_line,
                    end_line_number=end_line,
                    col_offset=col_offset,
                    end_col_offset=end_col_offset,
                    code_snippet=snippet,
                    snippet_start_line=snippet_start,
                    finding_hash=fhash,
                )
            )

        return ParsedReport(
            project_name=project_name,
            report_format="sarif",
            total_files=int(run_props.get("total_files") or 0),
            total_lines=int(run_props.get("total_lines") or 0),
            duration_seconds=float(run_props.get("duration_seconds") or 0.0),
            loc_per_second=float(run_props.get("loc_per_second") or 0.0),
            syntax_errors=list(run_props.get("syntax_errors") or []),
            findings=findings,
        )

    # Вариант 2: Нативный JSON-отчёт
    if isinstance(payload.get("findings"), list) and "metrics" in payload:
        metrics = payload.get("metrics") or {}
        findings = []
        for item in payload["findings"]:
            if not isinstance(item, dict) or "rule_id" not in item or "file_path" not in item:
                raise InvalidReportFormatError("Неверный формат отчёта")
            rule_id = str(item["rule_id"])
            file_path = str(item["file_path"])
            snippet = str(item.get("code_snippet") or "")
            line_num = int(item.get("line_number") or 1)
            findings.append(
                ParsedFinding(
                    rule_id=rule_id,
                    cwe_id=str(item.get("cwe_id") or "CWE-20"),
                    severity=str(item.get("severity") or "Medium"),
                    title=str(item.get("title") or rule_id),
                    description=str(item.get("description") or ""),
                    remediation=str(item.get("remediation") or ""),
                    file_path=file_path,
                    line_number=line_num,
                    end_line_number=int(item.get("end_line_number") or line_num),
                    col_offset=int(item.get("col_offset") or 0),
                    end_col_offset=int(item.get("end_col_offset") or 0),
                    code_snippet=snippet,
                    snippet_start_line=int(item.get("snippet_start_line") or max(1, line_num - 1)),
                    finding_hash=str(
                        item.get("finding_hash") or _compute_fallback_hash(rule_id, file_path, snippet)
                    ),
                )
            )
        return ParsedReport(
            project_name=str(payload.get("project_name") or "default-project"),
            report_format="json",
            total_files=int(metrics.get("total_files") or 0),
            total_lines=int(metrics.get("total_lines") or 0),
            duration_seconds=float(metrics.get("duration_seconds") or 0.0),
            loc_per_second=float(metrics.get("loc_per_second") or 0.0),
            syntax_errors=list(payload.get("syntax_errors") or []),
            findings=findings,
        )

    raise InvalidReportFormatError("Неверный формат отчёта")