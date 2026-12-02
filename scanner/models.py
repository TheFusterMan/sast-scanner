from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITY_LEVELS: tuple[str, ...] = ("Info", "Low", "Medium", "High", "Critical")
SEVERITY_RANK: dict[str, int] = {lvl: idx for idx, lvl in enumerate(SEVERITY_LEVELS)}


@dataclass(slots=True)
class Location:
    lineno: int
    end_lineno: int
    col_offset: int
    end_col_offset: int


@dataclass(slots=True)
class RuleDefinition:
    rule_id: str
    cwe_id: str
    severity: str
    title: str
    description: str
    remediation: str
    matcher_type: str
    pattern: str | None = None
    params: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class VulnerabilityFinding:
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
class SyntaxErrorInfo:
    file_path: str
    line_number: int
    offset: int
    message: str


@dataclass(slots=True)
class ScanResult:
    project_name: str
    scanned_path: str
    total_files: int
    total_lines: int
    duration_seconds: float
    findings: list[VulnerabilityFinding] = field(default_factory=list)
    syntax_errors: list[SyntaxErrorInfo] = field(default_factory=list)
    skipped_files: list[dict[str, str]] = field(default_factory=list)