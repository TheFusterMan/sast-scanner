from __future__ import annotations

import ast
import hashlib
import json
import os
import re
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from typing import Any

import yaml

try:
    import regex as re_timeout
except ImportError:  # pragma: no cover
    re_timeout = None

from scanner.ast_analyzer import ASTAnalyzer
from scanner.models import SEVERITY_LEVELS, RuleDefinition, VulnerabilityFinding

# RUL_001: ограничения формата rule_id и CWE_ID
RULE_ID_RE = re.compile(r"^[A-Z]{3,6}-[A-Z0-9]{2,6}-[0-9]{3,4}$")
CWE_ID_RE = re.compile(r"^CWE-[1-9][0-9]{0,4}$")
VALID_CWES: frozenset[str] = frozenset(
    {
        "CWE-20", "CWE-22", "CWE-78", "CWE-79", "CWE-89", "CWE-94", "CWE-200",
        "CWE-259", "CWE-326", "CWE-327", "CWE-328", "CWE-502", "CWE-611",
        "CWE-798", "CWE-918",
    }
)
VALID_SEVERITIES: frozenset[str] = frozenset(SEVERITY_LEVELS)

SQL_EXEC_METHODS = frozenset({"execute", "executemany", "raw"})
OS_CMD_FUNCS = frozenset({"system", "popen"})
SUBPROCESS_FUNCS = frozenset({"Popen", "run", "call", "check_output"})
SENSITIVE_IDENTIFIERS = frozenset(
    {"password", "passwd", "secret", "token", "api_key", "access_key", "private_key"}
)
SENSITIVE_PLACEHOLDERS = frozenset({"", "test", "admin"})
WEAK_HASH_ALGOS = frozenset({"md5", "sha1", "MD5", "SHA1"})
REGEX_TIMEOUT_SECONDS = 0.05  # RUL_004: не более 50 мс


def safe_regex_search(pattern: str, text: str, timeout: float = REGEX_TIMEOUT_SECONDS) -> re.Match[str] | Any | None:
    """RUL_004: выполнение регулярных выражений с таймаутом 50 мс против ReDoS."""
    if re_timeout is not None:
        try:
            return re_timeout.search(pattern, text, timeout=timeout)
        except TimeoutError:
            return None

    compiled = re.compile(pattern)
    with ThreadPoolExecutor(max_workers=1) as pool:
        fut = pool.submit(compiled.search, text)
        try:
            return fut.result(timeout=timeout)
        except FutureTimeoutError:
            return None


def compute_finding_hash(rule_id: str, file_path: str, code_snippet: str) -> str:
    """RUL_003: Finding_Hash = SHA256(rule_id + file_path + code_snippet)."""
    payload = f"{rule_id}{file_path}{code_snippet}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def load_rules(rules_path: str) -> list[RuleDefinition]:
    """Загружает и валидирует декларативные правила (NF_005, RUL_001)."""
    safe_path = os.path.abspath(rules_path)
    if not os.path.isfile(safe_path):
        raise FileNotFoundError(f"Файл правил не найден: {rules_path}")

    with open(safe_path, "r", encoding="utf-8") as fh:
        raw_content = fh.read()

    if safe_path.endswith((".yaml", ".yml")):
        parsed = yaml.safe_load(raw_content) or {}
    else:
        parsed = json.loads(raw_content or "{}")

    raw_rules = parsed.get("rules", [])
    seen_ids: set[str] = set()
    rules: list[RuleDefinition] = []

    for item in raw_rules:
        rule_id = str(item.get("rule_id", ""))
        cwe_id = str(item.get("cwe_id", ""))
        severity = str(item.get("severity", ""))

        if not (7 <= len(rule_id) <= 32) or not RULE_ID_RE.fullmatch(rule_id):
            raise ValueError(f"Некорректный rule_id согласно RUL_001: {rule_id!r}")
        if rule_id in seen_ids:
            raise ValueError(f"Дублирующийся rule_id: {rule_id}")
        seen_ids.add(rule_id)

        if not CWE_ID_RE.fullmatch(cwe_id) or cwe_id not in VALID_CWES:
            raise ValueError(f"Некорректный или неверифицированный CWE_ID согласно RUL_001: {cwe_id!r}")
        if severity not in VALID_SEVERITIES:
            raise ValueError(f"Недопустимый уровень критичности L_crit: {severity!r}")

        rules.append(
            RuleDefinition(
                rule_id=rule_id,
                cwe_id=cwe_id,
                severity=severity,
                title=str(item.get("title", rule_id)),
                description=str(item.get("description", "")).strip(),
                remediation=str(item.get("remediation", "")).strip(),
                matcher_type=str(item.get("matcher_type", "")),
                pattern=item.get("pattern"),
                params=dict(item.get("params") or {}),
            )
        )
    return rules


def _is_string_literal(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _contains_non_literal(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return False
    if isinstance(node, ast.BinOp):
        return _contains_non_literal(node.left) or _contains_non_literal(node.right)
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    return True


def _is_dynamic_string_expr(node: ast.AST) -> bool:
    # 1. Бинарная конкатенация '+'
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _contains_non_literal(node)
    # 2. Форматирование '%'
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        return _is_string_literal(node.left) or _contains_non_literal(node.left)
    # 3. Вызов .format(...)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        return True
    # 4. f-строка с переменными (FormattedValue)
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(val, ast.FormattedValue) for val in node.values)
    return False


def _get_dotted_name(node: ast.AST) -> str | None:
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return None


def _resolve_dotted_name(node: ast.AST, aliases: dict[str, str]) -> str | None:
    raw = _get_dotted_name(node)
    if not raw:
        return None
    segments = raw.split(".")
    head = aliases.get(segments[0], segments[0])
    return ".".join([head, *segments[1:]])


def _get_kwarg(call: ast.Call, name: str) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _collect_import_aliases(tree: ast.Module) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                asname = alias.asname or alias.name.split(".")[0]
                if not alias.asname and "." in alias.name:
                    continue
                aliases[asname] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                asname = alias.asname or alias.name
                aliases[asname] = f"{node.module}.{alias.name}"
    return aliases


def _is_path_normalization_call(node: ast.AST, aliases: dict[str, str]) -> bool:
    if not isinstance(node, ast.Call):
        return False
    resolved = _resolve_dotted_name(node.func, aliases)
    return resolved in {"os.path.abspath", "os.path.commonpath"}


def _is_dynamic_path_join(node: ast.AST, aliases: dict[str, str]) -> bool:
    if isinstance(node, ast.Call):
        resolved = _resolve_dotted_name(node.func, aliases)
        if resolved == "os.path.join":
            return any(_contains_non_literal(arg) for arg in node.args)
    return _is_dynamic_string_expr(node)


def _extract_var_names(node: ast.AST) -> set[str]:
    return {sub.id for sub in ast.walk(node) if isinstance(sub, ast.Name)}


class _ScopeTracker:
    """Анализирует области видимости на уровне модуля и функций для точной проверки IN_005–IN_009."""

    def __init__(
        self,
        rules: list[RuleDefinition],
        aliases: dict[str, str],
        rel_path: str,
        lines: list[str],
        ast_analyzer: ASTAnalyzer,
    ) -> None:
        self.rules_by_type: dict[str, list[RuleDefinition]] = {}
        for r in rules:
            self.rules_by_type.setdefault(r.matcher_type, []).append(r)
        self.aliases = aliases
        self.rel_path = rel_path
        self.lines = lines
        self.ast_analyzer = ast_analyzer
        self.findings: list[VulnerabilityFinding] = []
        self._dedup_node_rule: set[tuple[str, int, int]] = set()

    def _emit(self, rule: RuleDefinition, node: ast.AST) -> None:
        loc = self.ast_analyzer.extract_coordinates(node, self.lines)
        if loc is None:
            return
        dedup_key = (rule.rule_id, loc.lineno, loc.col_offset)
        if dedup_key in self._dedup_node_rule:
            return
        self._dedup_node_rule.add(dedup_key)

        snippet, start_line = self.ast_analyzer.extract_snippet(self.lines, loc.lineno)
        fhash = compute_finding_hash(rule.rule_id, self.rel_path, snippet)
        self.findings.append(
            VulnerabilityFinding(
                rule_id=rule.rule_id,
                cwe_id=rule.cwe_id,
                severity=rule.severity,
                title=rule.title,
                description=rule.description,
                remediation=rule.remediation,
                file_path=self.rel_path,
                line_number=loc.lineno,
                end_line_number=loc.end_lineno,
                col_offset=loc.col_offset,
                end_col_offset=loc.end_col_offset,
                code_snippet=snippet,
                snippet_start_line=start_line,
                finding_hash=fhash,
            )
        )

    def scan_block(
        self,
        stmts: list[ast.stmt],
        dynamic_path_vars: set[str] | None = None,
        normalized_vars: set[str] | None = None,
    ) -> None:
        dyn_vars = set(dynamic_path_vars or set())
        norm_vars = set(normalized_vars or set())

        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                # Новая локальная область видимости функции
                self.scan_block(stmt.body, set(), set())
                continue
            if isinstance(stmt, ast.ClassDef):
                self.scan_block(stmt.body, dyn_vars, norm_vars)
                continue

            # Регистрация вызовов os.path.commonpath / os.path.abspath в выражениях (в т.ч. в if)
            for sub in ast.walk(stmt):
                if isinstance(sub, ast.Call) and _is_path_normalization_call(sub, self.aliases):
                    for arg in sub.args:
                        norm_vars.update(_extract_var_names(arg))
                    for kw in sub.keywords:
                        norm_vars.update(_extract_var_names(kw.value))

            # Обработка присваиваний для IN_007 и отслеживания путей IN_008
            if isinstance(stmt, ast.Assign):
                self._check_assign_in007(stmt.targets, stmt.value, stmt)
                self._track_path_assignment(stmt.targets, stmt.value, dyn_vars, norm_vars)
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                self._check_assign_in007([stmt.target], stmt.value, stmt)
                self._track_path_assignment([stmt.target], stmt.value, dyn_vars, norm_vars)

            # Проверка всех вызовов в операторе (исключая тела вложенных функций/классов, они обработаны выше)
            for sub in self._walk_current_scope(stmt):
                if isinstance(sub, ast.Call):
                    self._check_call(sub, dyn_vars, norm_vars)

            # Рекурсия во вложенные составные операторы (if, for, while, with, try)
            for child_body in self._iter_child_bodies(stmt):
                self.scan_block(child_body, dyn_vars, norm_vars)

    def _walk_current_scope(self, node: ast.AST) -> list[ast.AST]:
        collected: list[ast.AST] = []
        stack: list[ast.AST] = [node]
        while stack:
            cur = stack.pop()
            collected.append(cur)
            for child in ast.iter_child_nodes(cur):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                stack.append(child)
        return collected

    def _iter_child_bodies(self, stmt: ast.stmt) -> list[list[ast.stmt]]:
        bodies: list[list[ast.stmt]] = []
        for field_name in ("body", "orelse", "finalbody"):
            val = getattr(stmt, field_name, None)
            if isinstance(val, list) and val:
                bodies.append(val)
        handlers = getattr(stmt, "handlers", None)
        if isinstance(handlers, list):
            for h in handlers:
                if getattr(h, "body", None):
                    bodies.append(h.body)
        return bodies

    def _track_path_assignment(
        self,
        targets: list[ast.expr],
        value: ast.expr,
        dyn_vars: set[str],
        norm_vars: set[str],
    ) -> None:
        target_names = {t.id for t in targets if isinstance(t, ast.Name)}
        if not target_names:
            return
        if _is_path_normalization_call(value, self.aliases):
            norm_vars.update(target_names)
            dyn_vars.difference_update(target_names)
        elif _is_dynamic_path_join(value, self.aliases):
            dyn_vars.update(target_names)
            norm_vars.difference_update(target_names)
        elif isinstance(value, ast.Name) and value.id in norm_vars:
            norm_vars.update(target_names)
        elif isinstance(value, ast.Name) and value.id in dyn_vars:
            dyn_vars.update(target_names)

    def _check_assign_in007(
        self, targets: list[ast.expr], value: ast.expr, node: ast.AST
    ) -> None:
        if "ast_hardcoded_secret" not in self.rules_by_type:
            return
        if not _is_string_literal(value):
            return
        literal_val = str(value.value)  # type: ignore[attr-defined]
        if len(literal_val) < 8 or literal_val.lower() in SENSITIVE_PLACEHOLDERS:
            return

        for target in targets:
            ident: str | None = None
            if isinstance(target, ast.Name):
                ident = target.id
            elif isinstance(target, ast.Attribute):
                ident = target.attr
            if ident and ident.lower() in SENSITIVE_IDENTIFIERS:
                for rule in self.rules_by_type["ast_hardcoded_secret"]:
                    self._emit(rule, node)

    def _check_call(
        self, call: ast.Call, dyn_vars: set[str], norm_vars: set[str]
    ) -> None:
        resolved = _resolve_dotted_name(call.func, self.aliases)

        # IN_005: SQL Injection
        if (
            "ast_sql_injection" in self.rules_by_type
            and isinstance(call.func, ast.Attribute)
            and call.func.attr in SQL_EXEC_METHODS
        ):
            query_arg = (
                call.args[0]
                if call.args
                else _get_kwarg(call, "sql") or _get_kwarg(call, "query") or _get_kwarg(call, "raw_query")
            )
            if query_arg is not None and _is_dynamic_string_expr(query_arg):
                for rule in self.rules_by_type["ast_sql_injection"]:
                    self._emit(rule, call)

        # IN_006: OS Command Injection
        if "ast_os_command" in self.rules_by_type and resolved:
            if resolved in {f"os.{fn}" for fn in OS_CMD_FUNCS}:
                cmd_arg = (
                    call.args[0]
                    if call.args
                    else _get_kwarg(call, "command") or _get_kwarg(call, "cmd")
                )
                if cmd_arg is not None and (
                    isinstance(cmd_arg, (ast.Name, ast.Attribute, ast.Subscript, ast.Call))
                    or _is_dynamic_string_expr(cmd_arg)
                ):
                    for rule in self.rules_by_type["ast_os_command"]:
                        self._emit(rule, call)
            elif resolved in {f"subprocess.{fn}" for fn in SUBPROCESS_FUNCS}:
                shell_kw = _get_kwarg(call, "shell")
                shell_true = isinstance(shell_kw, ast.Constant) and shell_kw.value is True
                if shell_true:
                    cmd_arg = call.args[0] if call.args else _get_kwarg(call, "args")
                    is_static_str_list = (
                        isinstance(cmd_arg, ast.List)
                        and all(_is_string_literal(el) for el in cmd_arg.elts)
                    )
                    if not is_static_str_list:
                        for rule in self.rules_by_type["ast_os_command"]:
                            self._emit(rule, call)

        # IN_008: Path Traversal
        if "ast_path_traversal" in self.rules_by_type and resolved in {
            "open",
            "builtins.open",
            "os.remove",
            "os.rmdir",
            "os.stat",
        }:
            path_arg = (
                call.args[0]
                if call.args
                else _get_kwarg(call, "file") or _get_kwarg(call, "path")
            )
            if path_arg is not None and not _is_path_normalization_call(path_arg, self.aliases):
                vulnerable = False
                if _is_dynamic_path_join(path_arg, self.aliases):
                    # Если внутри выражения использована только уже нормализованная переменная, считаем безопасным
                    used_vars = _extract_var_names(path_arg)
                    if not used_vars or not used_vars.issubset(norm_vars):
                        vulnerable = True
                elif (
                    isinstance(path_arg, ast.Name)
                    and path_arg.id in dyn_vars
                    and path_arg.id not in norm_vars
                ):
                    vulnerable = True

                if vulnerable:
                    for rule in self.rules_by_type["ast_path_traversal"]:
                        self._emit(rule, call)

        # IN_009: Weak Hash Algorithms
        if "ast_weak_hash" in self.rules_by_type and resolved:
            parts = resolved.split(".")
            matched_weak = False
            if resolved in {f"hashlib.{alg}" for alg in WEAK_HASH_ALGOS}:
                matched_weak = True
            elif resolved in {f"Crypto.Hash.{alg}" for alg in WEAK_HASH_ALGOS}:
                matched_weak = True
            elif (
                len(parts) >= 4
                and ".".join(parts[:2]) == "Crypto.Hash"
                and parts[2] in WEAK_HASH_ALGOS
                and parts[3] == "new"
            ):
                matched_weak = True

            if matched_weak:
                for rule in self.rules_by_type["ast_weak_hash"]:
                    self._emit(rule, call)


class VulnerabilityDetector:
    """Подсистема базы правил и детекции уязвимостей (RUL_001–RUL_005)."""

    def __init__(self, rules: list[RuleDefinition], ast_analyzer: ASTAnalyzer | None = None) -> None:
        self.rules = rules
        self.ast_analyzer = ast_analyzer or ASTAnalyzer()

    def analyze_file(
        self, tree: ast.Module, rel_path: str, lines: list[str]
    ) -> list[VulnerabilityFinding]:
        aliases = _collect_import_aliases(tree)
        tracker = _ScopeTracker(self.rules, aliases, rel_path, lines, self.ast_analyzer)
        tracker.scan_block(tree.body)

        # Поддержка декларативных regex-правил (NF_005 + таймаут 50 мс RUL_004)
        regex_rules = [r for r in self.rules if r.matcher_type == "regex" and r.pattern]
        if regex_rules:
            for idx, line in enumerate(lines, start=1):
                for rule in regex_rules:
                    if rule.pattern and safe_regex_search(rule.pattern, line) is not None:
                        snippet, start_line = self.ast_analyzer.extract_snippet(lines, idx)
                        fhash = compute_finding_hash(rule.rule_id, rel_path, snippet)
                        tracker.findings.append(
                            VulnerabilityFinding(
                                rule_id=rule.rule_id,
                                cwe_id=rule.cwe_id,
                                severity=rule.severity,
                                title=rule.title,
                                description=rule.description,
                                remediation=rule.remediation,
                                file_path=rel_path,
                                line_number=idx,
                                end_line_number=idx,
                                col_offset=0,
                                end_col_offset=len(line),
                                code_snippet=snippet,
                                snippet_start_line=start_line,
                                finding_hash=fhash,
                            )
                        )
        return tracker.findings