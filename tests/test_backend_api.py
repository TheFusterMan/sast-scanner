from __future__ import annotations

import os
from pathlib import Path

from fastapi.testclient import TestClient

from backend.database import Base, engine
from backend.main import app
from backend.validators import validate_triage_update
from scanner.cli import run_scan
from scanner.reporter import build_sarif_report


def _client() -> TestClient:
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    return TestClient(app)


def test_uif005_comment_validation():
    assert validate_triage_update("Confirmed", None)[0] is True
    assert validate_triage_update("False Positive", "")[0] is False
    assert validate_triage_update("False Positive", "коротко")[0] is False
    assert validate_triage_update("False Positive", "..........")[0] is False
    assert validate_triage_update("False Positive", "aaaaaaaaaa")[0] is False
    assert validate_triage_update("False Positive", "<script>alert(1)</script>")[0] is False
    assert validate_triage_update("False Positive", "Данные валидируются\x07 до вызова")[0] is False
    ok, norm, err = validate_triage_update(
        "Accepted Risk", "  Риск принят (внутренний скрипт), допуск проверен!  "
    )
    assert ok is True and err is None and norm is not None


def test_full_ingest_dedup_and_triage_flow(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("SAST_API_TOKEN", "test-bearer-token-12345")
    client = _client()
    headers = {"Authorization": "Bearer test-bearer-token-12345"}

    # Проверка ошибки авторизации (UIF_006)
    unauth = client.get("/api/v1/projects")
    assert unauth.status_code == 401
    assert unauth.json()["detail"] == "Ошибка авторизации"

    # Проверка невалидного формата отчёта (UIF_006)
    bad_rep = client.post("/api/v1/reports", json={"foo": "bar"}, headers=headers)
    assert bad_rep.status_code == 400
    assert bad_rep.json()["detail"] == "Неверный формат отчёта"

    # Создание отчёта сканером (уязвимость на строке 2, 3-строчный сниппет AST_004)
    target = tmp_path / "demo.py"
    target.write_text(
        "def fetch_user(cursor, uid):\n"
        '    cursor.execute(f"SELECT * FROM t WHERE id={uid}")\n'
        "    return cursor.fetchall()\n",
        encoding="utf-8",
    )
    res, rules = run_scan(str(tmp_path), project_name="demo-proj")
    sarif = build_sarif_report(res, rules)

    ing1 = client.post("/api/v1/reports", json=sarif, headers=headers)
    assert ing1.status_code == 200
    assert ing1.json()["new_findings"] == 1

    findings = client.get("/api/v1/findings", headers=headers).json()
    assert len(findings) == 1
    fid = findings[0]["id"]

    # Смена статуса на False Positive с валидным обоснованием
    patch_res = client.patch(
        f"/api/v1/findings/{fid}/status",
        json={"status": "False Positive", "comment": "Ложное срабатывание: тестовый макет запроса."},
        headers=headers,
    )
    assert patch_res.status_code == 200
    assert patch_res.json()["status"] == "False Positive"

    # Повторное сканирование со сдвигом номера строки (2 -> 4): статус должен сохраниться (RUL_003)!
    target.write_text(
        "# Новый комментарий 1\n"
        "# Новый комментарий 2\n"
        "def fetch_user(cursor, uid):\n"
        '    cursor.execute(f"SELECT * FROM t WHERE id={uid}")\n'
        "    return cursor.fetchall()\n",
        encoding="utf-8",
    )
    res2, _ = run_scan(str(tmp_path), project_name="demo-proj")
    sarif2 = build_sarif_report(res2, rules)
    ing2 = client.post("/api/v1/reports", json=sarif2, headers=headers)
    assert ing2.status_code == 200
    assert ing2.json()["deduplicated_findings"] == 1

    detail = client.get(f"/api/v1/findings/{fid}", headers=headers).json()
    assert detail["status"] == "False Positive"
    assert detail["line_number"] == 4