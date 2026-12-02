from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any

from scanner.models import RuleDefinition, ScanResult

SARIF_LEVEL_MAP: dict[str, str] = {
    "Critical": "error",
    "High": "error",
    "Medium": "warning",
    "Low": "note",
    "Info": "note",
}

SARIF_SECURITY_SCORE: dict[str, str] = {
    "Critical": "9.5",
    "High": "7.5",
    "Medium": "5.0",
    "Low": "2.5",
    "Info": "1.0",
}


def build_json_report(result: ScanResult) -> dict[str, Any]:
    """FU_005: формирует машиночитаемый отчёт в формате JSON."""
    loc_per_sec = (
        round(result.total_lines / result.duration_seconds, 2)
        if result.duration_seconds > 0
        else float(result.total_lines)
    )
    return {
        "schema_version": "1.0",
        "project_name": result.project_name,
        "scanned_path": result.scanned_path,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "metrics": {
            "total_files": result.total_files,
            "total_lines": result.total_lines,
            "duration_seconds": round(result.duration_seconds, 4),
            "loc_per_second": loc_per_sec,
            "findings_count": len(result.findings),
            "syntax_errors_count": len(result.syntax_errors),
        },
        "findings": [
            {
                "rule_id": f.rule_id,
                "cwe_id": f.cwe_id,
                "severity": f.severity,
                "title": f.title,
                "description": f.description,
                "remediation": f.remediation,
                "file_path": f.file_path,
                "line_number": f.line_number,
                "end_line_number": f.end_line_number,
                "col_offset": f.col_offset,
                "end_col_offset": f.end_col_offset,
                "code_snippet": f.code_snippet,
                "snippet_start_line": f.snippet_start_line,
                "finding_hash": f.finding_hash,
            }
            for f in result.findings
        ],
        "syntax_errors": [
            {
                "file_path": e.file_path,
                "line_number": e.line_number,
                "offset": e.offset,
                "message": e.message,
            }
            for e in result.syntax_errors
        ],
        "skipped_files": result.skipped_files,
    }


def build_sarif_report(result: ScanResult, rules: list[RuleDefinition]) -> dict[str, Any]:
    """FU_005 и CI_004: формирует отчёт в стандартизированном формате SARIF v2.1.0."""
    rule_descriptors = [
        {
            "id": r.rule_id,
            "name": r.title,
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.description},
            "help": {"text": r.remediation},
            "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(r.severity, "warning")},
            "properties": {
                "tags": ["security", r.cwe_id],
                "cwe": r.cwe_id,
                "severity": r.severity,
                "security-severity": SARIF_SECURITY_SCORE.get(r.severity, "5.0"),
            },
        }
        for r in rules
    ]

    sarif_results = []
    for f in result.findings:
        sarif_results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL_MAP.get(f.severity, "warning"),
                "message": {"text": f"[{f.cwe_id}] {f.title}: {f.description}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": f.file_path,
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": {
                                "startLine": f.line_number,
                                "startColumn": f.col_offset + 1,
                                "endLine": f.end_line_number,
                                "endColumn": max(f.col_offset + 2, f.end_col_offset + 1),
                                "snippet": {"text": f.code_snippet},
                            },
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": f.finding_hash},
                "properties": {
                    "finding_hash": f.finding_hash,
                    "cwe_id": f.cwe_id,
                    "severity": f.severity,
                    "title": f.title,
                    "remediation": f.remediation,
                    "snippet_start_line": f.snippet_start_line,
                },
            }
        )

    notifications = [
        {
            "level": "warning",
            "message": {"text": f"AST_005 SyntaxError in {e.file_path}: {e.message}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": e.file_path},
                        "region": {"startLine": e.line_number, "startColumn": max(1, e.offset)},
                    }
                }
            ],
        }
        for e in result.syntax_errors
    ]

    loc_per_sec = (
        round(result.total_lines / result.duration_seconds, 2)
        if result.duration_seconds > 0
        else float(result.total_lines)
    )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PySAST-Scanner",
                        "version": "1.0.0",
                        "informationUri": "https://owasp.org/www-project-top-ten/",
                        "rules": rule_descriptors,
                    }
                },
                "results": sarif_results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "toolExecutionNotifications": notifications,
                    }
                ],
                "properties": {
                    "project_name": result.project_name,
                    "total_files": result.total_files,
                    "total_lines": result.total_lines,
                    "duration_seconds": round(result.duration_seconds, 4),
                    "loc_per_second": loc_per_sec,
                    "syntax_errors": [
                        {
                            "file_path": e.file_path,
                            "line_number": e.line_number,
                            "offset": e.offset,
                            "message": e.message,
                        }
                        for e in result.syntax_errors
                    ],
                },
            }
        ],
    }


def write_report_file(output_path: str, payload: dict[str, Any]) -> str:
    safe_out = os.path.abspath(output_path)
    parent = os.path.dirname(safe_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(safe_out, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
    return safe_out