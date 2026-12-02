from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path

import httpx

from scanner.ast_analyzer import ASTAnalyzer
from scanner.detector import VulnerabilityDetector, load_rules
from scanner.models import SEVERITY_LEVELS, SEVERITY_RANK, ScanResult
from scanner.reporter import build_json_report, build_sarif_report, write_report_file
from scanner.validator import collect_python_files, load_exclude_config

DEFAULT_RULES_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "rules",
    "python_security.yaml",
)


def run_scan(
    target_path: str,
    rules_path: str = DEFAULT_RULES_PATH,
    min_severity: str = "Info",
    config_path: str | None = None,
    project_name: str | None = None,
) -> tuple[ScanResult, list]:
    start_ts = time.perf_counter()
    rules = load_rules(rules_path)
    excluded_dirs, excluded_files = load_exclude_config(config_path)
    files, skipped = collect_python_files(target_path, excluded_dirs, excluded_files)

    ast_analyzer = ASTAnalyzer()
    detector = VulnerabilityDetector(rules, ast_analyzer)

    all_findings = []
    syntax_errors = []
    total_lines = 0

    for vfile in files:
        total_lines += len(vfile.lines)
        tree, syntax_err = ast_analyzer.parse(vfile.content, vfile.rel_path)
        if syntax_err is not None:
            syntax_errors.append(syntax_err)
            continue
        if tree is not None:
            findings = detector.analyze_file(tree, vfile.rel_path, vfile.lines)
            all_findings.extend(findings)

    min_rank = SEVERITY_RANK[min_severity]
    filtered_findings = [f for f in all_findings if SEVERITY_RANK[f.severity] >= min_rank]
    duration = time.perf_counter() - start_ts

    resolved_project = project_name or Path(os.path.abspath(target_path)).name
    result = ScanResult(
        project_name=resolved_project,
        scanned_path=os.path.abspath(target_path),
        total_files=len(files),
        total_lines=total_lines,
        duration_seconds=duration,
        findings=filtered_findings,
        syntax_errors=syntax_errors,
        skipped_files=skipped,
    )
    return result, rules


def send_report_to_server(
    server_url: str,
    report_payload: dict,
    auth_token: str | None = None,
    timeout: float = 15.0,
) -> tuple[bool, str]:
    """FU_006: сетевая передача отчёта в сервис триажа по HTTP/HTTPS."""
    endpoint = server_url.rstrip("/") + "/api/v1/reports"
    headers = {"Content-Type": "application/json"}
    if auth_token:
        headers["Authorization"] = f"Bearer {auth_token}"
    try:
        resp = httpx.post(endpoint, json=report_payload, headers=headers, timeout=timeout)
    except httpx.HTTPError as exc:
        return False, f"Ошибка подключения к серверу API: {exc}"

    if resp.status_code in (401, 403):
        return False, "Ошибка авторизации"
    if resp.status_code == 400:
        return False, "Неверный формат отчёта"
    if resp.status_code >= 400:
        return False, f"Ошибка сервера API ({resp.status_code}): {resp.text}"
    return True, "Отчёт успешно принят сервером"


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pysast-scanner",
        description="SAST-сканер исходного кода Python (CI_001)",
    )
    parser.add_argument("--path", required=True, help="Путь к каталогу или файлу репозитория")
    parser.add_argument(
        "--severity",
        default="Low",
        choices=list(reversed(SEVERITY_LEVELS)),
        help="Минимальный порог критичности уязвимостей для отображения",
    )
    parser.add_argument(
        "--quality-gate",
        default="High",
        choices=list(reversed(SEVERITY_LEVELS)),
        help="Порог критичности для остановки пайплайна (exit code 1)",
    )
    parser.add_argument(
        "--output",
        default="sast-report.sarif",
        help="Путь сохранения отчёта (SARIF или JSON)",
    )
    parser.add_argument(
        "--json-output",
        default=None,
        help="Дополнительный путь для JSON-отчёта (по умолчанию рядом с --output)",
    )
    parser.add_argument(
        "--server-url",
        default=None,
        help="Сетевой адрес сервера триажа (например, http://localhost:8000)",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("SAST_API_TOKEN"),
        help="Токен авторизации для Backend API (или env SAST_API_TOKEN)",
    )
    parser.add_argument("--project", default=None, help="Имя проекта для отчёта")
    parser.add_argument("--rules", default=DEFAULT_RULES_PATH, help="Путь к файлу правил YAML/JSON")
    parser.add_argument("--config", default=None, help="Путь к конфигурации исключений (FU_004)")
    parser.add_argument(
        "--allow-offline",
        action="store_true",
        help="Не возвращать код 2 при недоступности --server-url (отчёт сохранится локально)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        # CI_003: неверные аргументы -> код возврата 2
        return 0 if exc.code == 0 else 2

    try:
        result, rules = run_scan(
            target_path=args.path,
            rules_path=args.rules,
            min_severity=args.severity,
            config_path=args.config,
            project_name=args.project,
        )
    except (FileNotFoundError, PermissionError, ValueError, OSError) as exc:
        print(f"[CRITICAL ERROR] {exc}", file=sys.stderr)
        return 2

    sarif_payload = build_sarif_report(result, rules)
    json_payload = build_json_report(result)

    out_path = args.output
    if out_path.lower().endswith(".json"):
        write_report_file(out_path, json_payload)
        sarif_sibling = str(Path(out_path).with_suffix(".sarif"))
        write_report_file(sarif_sibling, sarif_payload)
    else:
        write_report_file(out_path, sarif_payload)
        json_path = args.json_output or str(Path(out_path).with_suffix(".json"))
        write_report_file(json_path, json_payload)

    print(
        f"[PySAST] Проект: {result.project_name} | Файлов: {result.total_files} | "
        f"Строк: {result.total_lines} | Находок: {len(result.findings)} | "
        f"SyntaxError: {len(result.syntax_errors)} | Время: {result.duration_seconds:.3f}s"
    )
    for finding in result.findings:
        print(
            f"  [{finding.severity}] {finding.rule_id} ({finding.cwe_id}) "
            f"{finding.file_path}:{finding.line_number} — {finding.title}"
        )

    if args.server_url:
        ok, msg = send_report_to_server(args.server_url, sarif_payload, auth_token=args.token)
        if ok:
            print(f"[PySAST] {msg}")
        else:
            print(f"[PySAST ERROR] {msg}", file=sys.stderr)
            if not args.allow_offline:
                return 2

    gate_rank = SEVERITY_RANK[args.quality_gate]
    gate_violated = any(SEVERITY_RANK[f.severity] >= gate_rank for f in result.findings)
    if gate_violated:
        print(
            f"[Quality Gate] Превышен порог критичности ({args.quality_gate}). Exit code 1.",
            file=sys.stderr,
        )
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())