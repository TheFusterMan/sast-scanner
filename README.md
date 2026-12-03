# SAST-сканер

### Как развернуть и проверить систему

1. **Установка и запуск тестов (локально, SQLite):**
    ```bash
    python -m venv .venv
    # Linux/macOS: source .venv/bin/activate | Windows: .venv\Scripts\activate
    pip install -r requirements.txt
    pytest -v
    ```
2. **Запуск сервера триажа и PostgreSQL в Docker (`SY_002`, `SY_003`):**
    ```bash
    docker compose up --build -d
    ```
    Веб-интерфейс откроется по адресу `http://localhost:8000`, Swagger API — `http://localhost:8000/docs`.  
    В правом верхнем углу введите токен из `SAST_API_TOKEN` (по умолчанию в compose: `change-this-dev-bearer-token-min-16-chars`).
3. **Запуск CLI-сканера с отправкой на сервер:**
   `bash
 python -m scanner.cli 
     --path .\demo_repo 
     --severity Low --quality-gate High 
     --output .\sast-report.sarif 
     --server-url http://localhost:8000 
     --token change-this-dev-bearer-token-min-16-chars
     Write-Host "Exit code сканера: $LASTEXITCODE"
 `
