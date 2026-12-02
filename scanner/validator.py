from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

# FU_004: базовый список исключаемых директорий
DEFAULT_EXCLUDED_DIRS: frozenset[str] = frozenset(
    {".git", "node_modules", "__pycache__", "venv", ".venv", ".env"}
)

# IN_002: допустимый алфавит имени файла
FILENAME_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")
MAX_FILENAME_LEN = 255
# IN_003: до 10 МБ
MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024


@dataclass(slots=True)
class ValidatedFile:
    abs_path: str
    rel_path: str
    content: str
    lines: list[str]


def load_exclude_config(config_path: str | None) -> tuple[set[str], set[str]]:
    """Загружает конфигурацию исключений FU_004 (YAML или JSON)."""
    excluded_dirs = set(DEFAULT_EXCLUDED_DIRS)
    excluded_files: set[str] = set()
    if not config_path:
        return excluded_dirs, excluded_files

    safe_cfg = os.path.abspath(config_path)
    if not os.path.isfile(safe_cfg):
        raise FileNotFoundError(f"Файл конфигурации не найден: {config_path}")

    with open(safe_cfg, "r", encoding="utf-8") as fh:
        raw_text = fh.read()

    if safe_cfg.endswith((".yaml", ".yml")):
        data = yaml.safe_load(raw_text) or {}
    else:
        data = json.loads(raw_text or "{}")

    excluded_dirs.update(data.get("exclude_dirs", []))
    excluded_files.update(data.get("exclude_files", []))
    return excluded_dirs, excluded_files


def validate_filename(filename: str) -> tuple[bool, str | None]:
    """Проверяет IN_001 и IN_002."""
    if not filename.endswith(".py"):
        return False, "IN_001: расширение файла должно быть .py"
    if len(filename) > MAX_FILENAME_LEN:
        return False, "IN_002: длина имени файла превышает 255 символов"
    if not FILENAME_RE.fullmatch(filename):
        return False, "IN_002: имя файла содержит недопустимые символы или пробелы"
    return True, None


def collect_python_files(
    root_path: str,
    excluded_dirs: set[str] | None = None,
    excluded_files: set[str] | None = None,
) -> tuple[list[ValidatedFile], list[dict[str, str]]]:
    """
    Реализует FU_001, FU_004 и входную валидацию IN_001–IN_004.
    """
    abs_root = os.path.abspath(root_path)
    if not os.path.exists(abs_root):
        raise FileNotFoundError(f"Указанный путь не существует: {root_path}")
    if not os.access(abs_root, os.R_OK):
        raise PermissionError(f"Нет прав на чтение пути: {root_path}")

    excl_dirs = excluded_dirs if excluded_dirs is not None else set(DEFAULT_EXCLUDED_DIRS)
    excl_files = excluded_files if excluded_files is not None else set()

    valid_files: list[ValidatedFile] = []
    skipped: list[dict[str, str]] = []

    if os.path.isfile(abs_root):
        candidates = [(os.path.dirname(abs_root), os.path.basename(abs_root))]
        base_for_rel = os.path.dirname(abs_root)
    else:
        candidates = []
        base_for_rel = abs_root
        for current_root, dirs, files in os.walk(abs_root):
            dirs[:] = sorted(d for d in dirs if d not in excl_dirs)
            for fname in sorted(files):
                candidates.append((current_root, fname))

    for current_root, fname in candidates:
        if fname in excl_files:
            continue
        if not fname.endswith(".py"):
            continue

        abs_file = os.path.abspath(os.path.join(current_root, fname))
        if os.path.commonpath([base_for_rel, abs_file]) != base_for_rel:
            skipped.append({"file_path": abs_file, "reason": "Выход за пределы корня сканирования"})
            continue

        rel_path = Path(os.path.relpath(abs_file, base_for_rel)).as_posix()

        ok_name, name_err = validate_filename(fname)
        if not ok_name:
            skipped.append({"file_path": rel_path, "reason": name_err or "IN_002"})
            continue

        try:
            size = os.path.getsize(abs_file)
            if size <= 0 or size > MAX_FILE_SIZE_BYTES:
                skipped.append(
                    {
                        "file_path": rel_path,
                        "reason": f"IN_003: размер файла ({size} Б) вне диапазона (0, 10 МБ]",
                    }
                )
                continue
            with open(abs_file, "rb") as fh:
                raw_bytes = fh.read()
        except OSError as exc:
            skipped.append({"file_path": rel_path, "reason": f"Ошибка чтения файла: {exc}"})
            continue

        try:
            text = raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError:
            skipped.append({"file_path": rel_path, "reason": "IN_004: файл не в кодировке UTF-8"})
            continue

        valid_files.append(
            ValidatedFile(
                abs_path=abs_file,
                rel_path=rel_path,
                content=text,
                lines=text.splitlines(),
            )
        )

    return valid_files, skipped