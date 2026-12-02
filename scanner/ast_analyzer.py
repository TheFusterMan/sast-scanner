from __future__ import annotations

import ast
from collections.abc import Iterator

from scanner.models import Location, SyntaxErrorInfo


def _byte_to_char_offset(line_text: str, byte_offset: int) -> int:
    raw = line_text.encode("utf-8")
    clamped = max(0, min(byte_offset, len(raw)))
    return len(raw[:clamped].decode("utf-8", errors="ignore"))


class ASTAnalyzer:
    """Подсистема синтаксического анализа и генерации AST (AST_001–AST_005)."""

    def parse(self, source: str, rel_path: str) -> tuple[ast.Module | None, SyntaxErrorInfo | None]:
        """AST_001 и AST_005: построение AST и безопасный перехват SyntaxError."""
        try:
            tree = ast.parse(source, filename=rel_path)
            return tree, None
        except SyntaxError as exc:
            err = SyntaxErrorInfo(
                file_path=rel_path,
                line_number=exc.lineno or 1,
                offset=exc.offset or 0,
                message=exc.msg or "SyntaxError",
            )
            return None, err

    def traverse(self, tree: ast.AST) -> Iterator[ast.AST]:
        """AST_003: программный интерфейс обхода синтаксического дерева."""
        yield from ast.walk(tree)

    def extract_coordinates(self, node: ast.AST, lines: list[str]) -> Location | None:
        """
        AST_002: извлечение и валидация точных координат узла в исходном файле.
        """
        if not hasattr(node, "lineno") or not lines:
            return None

        n_lines = len(lines)
        lineno = max(1, min(int(getattr(node, "lineno", 1)), n_lines))
        raw_end = getattr(node, "end_lineno", None)
        end_lineno = max(lineno, min(int(raw_end) if raw_end is not None else lineno, n_lines))

        start_line_text = lines[lineno - 1]
        end_line_text = lines[end_lineno - 1]

        col_offset = _byte_to_char_offset(start_line_text, int(getattr(node, "col_offset", 0)))
        raw_end_col = getattr(node, "end_col_offset", None)
        if raw_end_col is None:
            end_col_offset = len(end_line_text)
        else:
            end_col_offset = _byte_to_char_offset(end_line_text, int(raw_end_col))

        col_offset = max(0, col_offset)
        end_col_offset = max(0, end_col_offset)

        # Проверка взаимной согласованности границ узла (AST_002 п. 3)
        if lineno == end_lineno:
            line_len = len(start_line_text)
            if line_len > 0:
                col_offset = min(col_offset, line_len - 1)
                end_col_offset = max(col_offset + 1, min(end_col_offset, line_len))
            else:
                col_offset = 0
                end_col_offset = 0
        else:
            if len(start_line_text) > 0:
                col_offset = min(col_offset, len(start_line_text) - 1)
            else:
                col_offset = 0
            end_col_offset = min(end_col_offset, len(end_line_text))

        return Location(
            lineno=lineno,
            end_lineno=end_lineno,
            col_offset=col_offset,
            end_col_offset=end_col_offset,
        )

    def extract_snippet(self, lines: list[str], lineno: int) -> tuple[str, int]:
        """AST_004: извлечение контекста дефекта (строка до, строка дефекта, строка после)."""
        if not lines:
            return "", 1
        start_idx = max(0, lineno - 2)
        end_idx = min(len(lines), lineno + 1)
        snippet = "\n".join(lines[start_idx:end_idx])
        return snippet, start_idx + 1