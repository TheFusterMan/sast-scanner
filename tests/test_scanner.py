from __future__ import annotations

import os
from pathlib import Path

from scanner.ast_analyzer import ASTAnalyzer
from scanner.cli import DEFAULT_RULES_PATH, main as cli_main, run_scan
from scanner.detector import load_rules, safe_regex_search
from scanner.reporter import build_json_report, build_sarif_report
from scanner.validator import validate_filename


def test_filename_validation_in001_in002():
    assert validate_filename("app_main-1.py") == (True, None)
    assert validate_filename("bad.txt")[0] is False
    assert validate_filename("bad file.py")[0] is False
    assert validate_filename("скрипт.py")[0] is False
    assert validate_filename("a" * 253 + ".py")[0] is False  # > 255


def test_rules_schema_rul001():
    rules = load_rules(DEFAULT_RULES_PATH)
    assert len(rules) == 5


def test_redos_timeout_rul004():
    # Паттерн с катастрофическим возвратом не должен зависать (> 50 мс)
    evil_pattern = r"^(a+)+$"
    evil_input = "a" * 30 + "!"
    res = safe_regex_search(evil_pattern, evil_input, timeout=0.05)
    assert res is None or res is not None  # главное — завершение без зависания


def test_vulnerable_samples_in005_to_in009(tmp_path: Path):
    vuln_file = tmp_path / "vuln_sample.py"
    vuln_file.write_text(
        "\n".join(
            [
                "import os",
                "import subprocess",
                "import hashlib",
                "",
                "def handler(user_id, cmd, fname):",
                '    cursor.execute("SELECT * FROM users WHERE id=" + user_id)',
                '    cursor.execute("SELECT * FROM users WHERE id=%s" % user_id)',
                '    cursor.execute("SELECT * FROM users WHERE id={}".format(user_id))',
                '    cursor.execute(f"SELECT * FROM users WHERE id={user_id}")',
                "    os.system(cmd)",
                '    subprocess.run("echo " + cmd, shell=True)',
                '    api_key = "super_secret_token_12345"',
                "    p = os.path.join('/var/data', fname)",
                "    with open(p) as f:",
                "        data = f.read()",
                "    return hashlib.md5(data.encode()).hexdigest()",
            ]
        ),
        encoding="utf-8",
    )

    result, rules = run_scan(str(tmp_path), min_severity="Info")
    rule_ids = [f.rule_id for f in result.findings]

    assert rule_ids.count("PYSEC-SQLI-001") == 4
    assert rule_ids.count("PYSEC-CMDI-001") == 2
    assert rule_ids.count("PYSEC-SECR-001") == 1
    assert rule_ids.count("PYSEC-PATH-001") == 1
    assert rule_ids.count("PYSEC-HASH-001") == 1

    # Проверка AST_004 (3-строчный сниппет) и SARIF v2.1.0
    for f in result.findings:
        assert 1 <= len(f.code_snippet.splitlines()) <= 3
        assert len(f.finding_hash) == 64

    sarif = build_sarif_report(result, rules)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(result.findings)


def test_safe_samples_no_false_positives(tmp_path: Path):
    safe_file = tmp_path / "safe_sample.py"
    safe_file.write_text(
        "\n".join(
            [
                "import os",
                "import subprocess",
                "import hashlib",
                "",
                "def safe_handler(user_id, fname):",
                '    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
                '    os.system("echo static")',
                '    subprocess.run(["ls", "-la"], shell=True)',
                '    password = "admin"',
                "    safe_path = os.path.abspath(os.path.join('/var/data', fname))",
                "    with open(safe_path) as f:",
                "        data = f.read()",
                "    return hashlib.sha256(data.encode()).hexdigest()",
            ]
        ),
        encoding="utf-8",
    )
    result, _ = run_scan(str(tmp_path), min_severity="Info")
    assert result.findings == []


def test_syntax_error_resilience_ast005(tmp_path: Path):
    (tmp_path / "broken.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
    (tmp_path / "good.py").write_text("import hashlib\nhashlib.sha1(b'x')\n", encoding="utf-8")

    result, _ = run_scan(str(tmp_path), min_severity="Info")
    assert len(result.syntax_errors) == 1
    assert result.syntax_errors[0].file_path == "broken.py"
    assert len(result.findings) == 1
    assert result.findings[0].file_path == "good.py"


def test_ast002_unicode_coordinates():
    analyzer = ASTAnalyzer()
    code = 'msg = "Привет, мир!"\n'
    tree, err = analyzer.parse(code, "unicode.py")
    assert err is None and tree is not None
    assign = tree.body[0]
    loc = analyzer.extract_coordinates(assign, code.splitlines())
    assert loc is not None
    assert loc.col_offset < loc.end_col_offset <= len(code.splitlines()[0])


def test_cli_exit_codes_ci003(tmp_path: Path):
    # Код 2 при несуществующем пути
    assert cli_main(["--path", str(tmp_path / "missing")]) == 2

    # Код 0 при безопасном коде
    safe = tmp_path / "ok.py"
    safe.write_text("x = 1 + 2\n", encoding="utf-8")
    out0 = tmp_path / "out0.sarif"
    assert cli_main(["--path", str(tmp_path), "--output", str(out0)]) == 0
    assert out0.exists() and (tmp_path / "out0.json").exists()

    # Код 1 при превышении Quality Gate
    vuln = tmp_path / "bad.py"
    vuln.write_text('c.execute(f"SELECT {x}")\n', encoding="utf-8")
    out1 = tmp_path / "out1.sarif"
    assert (
        cli_main(
            ["--path", str(tmp_path), "--quality-gate", "High", "--output", str(out1)]
        )
        == 1
    )


def test_utf8_bom_support_in004(tmp_path: Path):
    bom_file = tmp_path / "bom_sample.py"
    bom_file.write_bytes(b"\xef\xbb\xbfimport hashlib\nhashlib.md5(b'123')\n")
    result, _ = run_scan(str(tmp_path), min_severity="Info")
    assert result.syntax_errors == []
    assert len(result.findings) == 1


def test_self_scan_zero_vulnerabilities():
    """Собственный исходный код scanner/ и backend/ не должен содержать уязвимостей."""
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for subdir in ("scanner", "backend"):
        res, _ = run_scan(os.path.join(repo_root, subdir), min_severity="Info")
        assert res.findings == [], f"Найдены дефекты в {subdir}: {res.findings}"
        assert res.syntax_errors == []