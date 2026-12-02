from __future__ import annotations

import re

TRIAGE_STATUSES: tuple[str, ...] = (
    "New",
    "Confirmed",
    "False Positive",
    "Accepted Risk",
    "Resolved",
)
JUSTIFICATION_REQUIRED_STATUSES: frozenset[str] = frozenset(
    {"False Positive", "Accepted Risk"}
)

# UIF_005: разрешённый алфавит (кириллица, латиница, цифры, пробелы, \n, \t и знаки препинания)
ALLOWED_COMMENT_RE = re.compile(
    r"^[A-Za-zА-Яа-яЁё0-9.,;:!?…–\-()«» \n\t]+$"
)
ALNUM_RE = re.compile(r"[A-Za-zА-Яа-яЁё0-9]")
XSS_FORBIDDEN_CHARS: frozenset[str] = frozenset({"<", ">", "&", '"', "'"})


def validate_triage_update(status: str, comment: str | None) -> tuple[bool, str | None, str | None]:
    """
    Реализует формальную валидацию статусов и комментария (UIF_004, UIF_005).
    Возвращает (ok, normalized_comment, error_message).
    """
    if status not in TRIAGE_STATUSES:
        return False, None, f"Недопустимый статус триажа: {status}"

    cleaned = comment.strip() if comment is not None else ""

    if status in JUSTIFICATION_REQUIRED_STATUSES:
        if not cleaned:
            return (
                False,
                None,
                "Для статусов False Positive и Accepted Risk обязательно текстовое обоснование",
            )
    elif not cleaned:
        return True, None, None

    # 1. Длина текста (10 <= len <= 1000)
    if len(cleaned) < 10 or len(cleaned) > 1000:
        return False, None, "Длина обоснования после обрезки пробелов должна быть от 10 до 1000 символов"

    # 2. Запрет управляющих непечатных ASCII-символов (0x00–0x1F, кроме \n и \t)
    for ch in cleaned:
        code = ord(ch)
        if code <= 0x1F and ch not in ("\n", "\t"):
            return False, None, "Запрещено использование непечатных управляющих символов"

    # 3. Запрет XSS-символов (<, >, &, ", ')
    if any(ch in XSS_FORBIDDEN_CHARS for ch in cleaned):
        return False, None, "Обнаружены запрещённые HTML/JS-символы (<, >, &, \", ')"

    # 4. Допустимый алфавит UTF-8
    if not ALLOWED_COMMENT_RE.fullmatch(cleaned):
        return False, None, "Комментарий содержит недопустимые символы вне разрешённого алфавита"

    # 5. Запрет фиктивного ввода (только спецсимволы/пунктуация или повторение одного символа)
    if not ALNUM_RE.search(cleaned):
        return False, None, "Обоснование не может состоять только из знаков препинания или спецсимволов"

    non_ws = re.sub(r"\s+", "", cleaned)
    if len(set(non_ws)) < 2:
        return False, None, "Обоснование не может состоять из повторяющегося одного символа"

    return True, cleaned, None