(() => {
    const ALLOWED_COMMENT_RE = /^[A-Za-zА-Яа-яЁё0-9.,;:!?…–\-()«» \n\t]+$/;
    const ALNUM_RE = /[A-Za-zА-Яа-яЁё0-9]/;
    const XSS_RE = /[<>&"']/;
    const NEED_JUSTIFICATION = new Set(["False Positive", "Accepted Risk"]);

    let activeFindingId = null;

    const els = {
        tokenInput: document.getElementById("apiTokenInput"),
        saveTokenBtn: document.getElementById("saveTokenBtn"),
        uploadInput: document.getElementById("reportUploadInput"),
        projectFilter: document.getElementById("projectFilter"),
        statusFilter: document.getElementById("statusFilter"),
        fileSearch: document.getElementById("fileSearchInput"),
        refreshBtn: document.getElementById("refreshBtn"),
        tbody: document.getElementById("findingsTableBody"),
        kpiScans: document.getElementById("kpiTotalScans"),
        kpiFindings: document.getElementById("kpiTotalFindings"),
        kpiOpen: document.getElementById("kpiOpenFindings"),
        sevChart: document.getElementById("severityChart"),
        dynChart: document.getElementById("dynamicsChart"),
        detailModal: document.getElementById("detailModal"),
        modalBackdrop: document.getElementById("modalBackdrop"),
        closeModalBtn: document.getElementById("closeModalBtn"),
        triageForm: document.getElementById("triageForm"),
        justGroup: document.getElementById("justificationGroup"),
        justInput: document.getElementById("justificationInput"),
        justError: document.getElementById("justificationError"),
        errorModal: document.getElementById("errorModal"),
        errorMsg: document.getElementById("errorModalMessage"),
        closeErrorBtn: document.getElementById("closeErrorBtn"),
        ackErrorBtn: document.getElementById("ackErrorBtn"),
        errorBackdrop: document.getElementById("errorBackdrop"),
    };

    els.tokenInput.value = localStorage.getItem("sast_api_token") || "";

    function escapeHtml(text) {
        return String(text ?? "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#39;");
    }

    function showSystemError(message) {
        els.errorMsg.textContent = message;
        els.errorModal.classList.remove("hidden");
    }

    function hideSystemError() {
        els.errorModal.classList.add("hidden");
    }

    async function apiFetch(url, options = {}) {
        const token = localStorage.getItem("sast_api_token") || "";
        const headers = { ...(options.headers || {}) };
        if (token) {
            headers["Authorization"] = `Bearer ${token}`;
        }

        let response;
        try {
            response = await fetch(url, { ...options, headers });
        } catch {
            showSystemError("Ошибка подключения к серверу API");
            throw new Error("API connection failed");
        }

        if (response.status === 401 || response.status === 403) {
            showSystemError("Ошибка авторизации");
            throw new Error("Auth failed");
        }

        if (response.status === 400) {
            const errData = await response.json().catch(() => ({}));
            showSystemError(errData.detail || "Неверный формат отчёта");
            throw new Error("Bad format");
        }

        if (!response.ok) {
            const errData = await response.json().catch(() => ({}));
            throw new Error(
                errData.detail || `Ошибка сервера (${response.status})`,
            );
        }
        return response.json();
    }

    function highlightPythonLine(lineText) {
        const escaped = escapeHtml(lineText);
        return escaped
            .replace(/(#.*)$/, '<span class="py-cmt">$1</span>')
            .replace(
                /\b(def|class|import|from|return|if|else|elif|for|while|with|as|try|except|True|False|None)\b/g,
                '<span class="py-kw">$1</span>',
            );
    }

    function renderSeverityChart(dist) {
        const order = ["Critical", "High", "Medium", "Low", "Info"];
        const colors = {
            Critical: "#ef4444",
            High: "#f97316",
            Medium: "#eab308",
            Low: "#22c55e",
            Info: "#38bdf8",
        };
        const maxVal = Math.max(1, ...order.map((k) => dist[k] || 0));
        const bars = order
            .map((sev, idx) => {
                const count = dist[sev] || 0;
                const barW = Math.round((count / maxVal) * 260);
                const y = idx * 34 + 10;
                return `
          <text x="0" y="${y + 16}" fill="#cbd5e1" font-size="12">${sev}</text>
          <rect x="75" y="${y}" width="${barW}" height="22" rx="4" fill="${colors[sev]}" />
          <text x="${82 + barW}" y="${y + 16}" fill="#f1f5f9" font-size="12" font-weight="700">${count}</text>
        `;
            })
            .join("");
        els.sevChart.innerHTML = `<svg width="100%" height="185" viewBox="0 0 390 185">${bars}</svg>`;
    }

    function renderDynamicsChart(points) {
        if (!points.length) {
            els.dynChart.innerHTML =
                '<div class="empty-cell">Недостаточно данных для графика динамики</div>';
            return;
        }
        const maxVal = Math.max(
            1,
            ...points.map((p) => Math.max(p.open_count, p.resolved_count)),
        );
        const width = 390;
        const height = 185;
        const padX = 30;
        const padY = 24;
        const stepX =
            points.length > 1 ? (width - padX * 2) / (points.length - 1) : 0;

        const mapPoint = (val, idx) => {
            const x = padX + idx * stepX;
            const y = height - padY - (val / maxVal) * (height - padY * 2);
            return `${x},${y}`;
        };

        const openPts = points
            .map((p, i) => mapPoint(p.open_count, i))
            .join(" ");
        const resPts = points
            .map((p, i) => mapPoint(p.resolved_count, i))
            .join(" ");
        const labels = points
            .map((p, i) => {
                const x = padX + i * stepX;
                return `<text x="${x}" y="${height - 5}" text-anchor="middle" fill="#94a3b8" font-size="10">${escapeHtml(p.date.slice(5))}</text>`;
            })
            .join("");

        els.dynChart.innerHTML = `
      <svg width="100%" height="${height}" viewBox="0 0 ${width} ${height}">
        <polyline fill="none" stroke="#ef4444" stroke-width="2.5" points="${openPts}" />
        <polyline fill="none" stroke="#22c55e" stroke-width="2.5" points="${resPts}" />
        ${labels}
        <circle cx="240" cy="12" r="4" fill="#ef4444" /><text x="250" y="16" fill="#cbd5e1" font-size="11">Открыто</text>
        <circle cx="315" cy="12" r="4" fill="#22c55e" /><text x="325" y="16" fill="#cbd5e1" font-size="11">Устранено</text>
      </svg>
    `;
    }

    function validateClientJustification(status, rawText) {
        if (!NEED_JUSTIFICATION.has(status)) return null;
        const trimmed = rawText.trim();
        if (trimmed.length < 10 || trimmed.length > 1000) {
            return "Длина обоснования после удаления краевых пробелов должна быть от 10 до 1000 символов.";
        }
        for (let i = 0; i < trimmed.length; i++) {
            const code = trimmed.charCodeAt(i);
            const ch = trimmed[i];
            if (code <= 0x1f && ch !== "\n" && ch !== "\t") {
                return "Запрещены непечатные управляющие ASCII-символы.";
            }
        }
        if (XSS_RE.test(trimmed)) {
            return "Запрещено внедрение HTML/JS-символов (<, >, &, \", ').";
        }
        if (!ALLOWED_COMMENT_RE.test(trimmed)) {
            return "Текст содержит недопустимые символы вне разрешённого алфавита.";
        }
        if (!ALNUM_RE.test(trimmed)) {
            return "Обоснование не может состоять только из знаков препинания.";
        }
        const uniqueNonWs = new Set(trimmed.replace(/\s+/g, "").split(""));
        if (uniqueNonWs.size < 2) {
            return "Обоснование не может состоять из повторяющегося одного символа.";
        }
        return null;
    }

    async function loadProjects() {
        const projects = await apiFetch("/api/v1/projects");
        const current = els.projectFilter.value;
        els.projectFilter.innerHTML = '<option value="">Все проекты</option>';
        projects.forEach((p) => {
            const opt = document.createElement("option");
            opt.value = String(p.id);
            opt.textContent = p.name;
            els.projectFilter.appendChild(opt);
        });
        els.projectFilter.value = current;
    }

    async function loadDashboardAndFindings() {
        const pid = els.projectFilter.value;
        const status = els.statusFilter.value;
        const search = els.fileSearch.value.trim();

        const dashParams = new URLSearchParams();
        if (pid) dashParams.set("project_id", pid);

        const findParams = new URLSearchParams();
        if (pid) findParams.set("project_id", pid);
        if (status) findParams.set("status", status);
        if (search) findParams.set("search", search);

        const [dashboard, findings] = await Promise.all([
            apiFetch(`/api/v1/dashboard?${dashParams.toString()}`),
            apiFetch(`/api/v1/findings?${findParams.toString()}`),
        ]);

        els.kpiScans.textContent = dashboard.total_scans;
        els.kpiFindings.textContent = dashboard.total_findings;
        const openCnt =
            (dashboard.status_distribution["New"] || 0) +
            (dashboard.status_distribution["Confirmed"] || 0);
        els.kpiOpen.textContent = openCnt;

        renderSeverityChart(dashboard.severity_distribution);
        renderDynamicsChart(dashboard.remediation_dynamics);
        renderFindingsTable(findings);
    }

    function renderFindingsTable(findings) {
        if (!findings.length) {
            els.tbody.innerHTML =
                '<tr><td colspan="6" class="empty-cell">Уязвимости не найдены</td></tr>';
            return;
        }
        els.tbody.innerHTML = findings
            .map(
                (f) => `
      <tr data-id="${f.id}">
        <td><strong>${escapeHtml(f.cwe_id)}</strong></td>
        <td>${escapeHtml(f.file_path)}</td>
        <td>${f.line_number}</td>
        <td><span class="badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span></td>
        <td><span class="status-pill">${escapeHtml(f.status)}</span></td>
        <td>${escapeHtml(f.rule_id)}</td>
      </tr>
    `,
            )
            .join("");
    }

    async function openFindingDetail(findingId) {
        const f = await apiFetch(`/api/v1/findings/${findingId}`);
        activeFindingId = f.id;

        document.getElementById("detailSeverity").className =
            `badge sev-${f.severity}`;
        document.getElementById("detailSeverity").textContent = f.severity;
        document.getElementById("detailCwe").textContent = f.cwe_id;
        document.getElementById("detailTitle").textContent = f.title;
        document.getElementById("detailFile").textContent = f.file_path;
        document.getElementById("detailLine").textContent = f.line_number;
        document.getElementById("detailRule").textContent = f.rule_id;
        document.getElementById("detailDescription").textContent =
            f.description;
        document.getElementById("detailRemediation").textContent =
            f.remediation;

        // Рендер 3-строчного сниппета с нумерацией и подсветкой (UIF_003)
        const snippetLines = (f.code_snippet || "").split("\n");
        const codeHtml = snippetLines
            .map((line, idx) => {
                const lineNum = f.snippet_start_line + idx;
                const isTarget = lineNum === f.line_number;
                return `
          <div class="code-line ${isTarget ? "highlight" : ""}">
            <span class="line-num">${lineNum}</span>
            <span>${highlightPythonLine(line)}</span>
          </div>
        `;
            })
            .join("");
        document.getElementById("codeSnippetContainer").innerHTML = codeHtml;

        const radios = els.triageForm.querySelectorAll(
            'input[name="triageStatus"]',
        );
        radios.forEach((r) => {
            r.checked = r.value === f.status;
        });
        els.justInput.value = f.justification || "";
        toggleJustificationField(f.status);
        els.justError.classList.add("hidden");

        const histEl = document.getElementById("triageHistoryList");
        histEl.innerHTML = f.history.length
            ? f.history
                  .map(
                      (h) => `
          <li>
            <strong>${escapeHtml(h.old_status)} → ${escapeHtml(h.new_status)}</strong>
            (${new Date(h.changed_at).toLocaleString("ru-RU")})
            ${h.comment ? `— ${escapeHtml(h.comment)}` : ""}
          </li>`,
                  )
                  .join("")
            : "<li>Изменений статуса ещё не было</li>";

        els.detailModal.classList.remove("hidden");
    }

    function toggleJustificationField(status) {
        if (NEED_JUSTIFICATION.has(status)) {
            els.justGroup.classList.remove("hidden");
        } else {
            els.justGroup.classList.add("hidden");
            els.justError.classList.add("hidden");
        }
    }

    els.tbody.addEventListener("click", (ev) => {
        const row = ev.target.closest("tr[data-id]");
        if (row) {
            openFindingDetail(Number(row.dataset.id));
        }
    });

    els.triageForm.addEventListener("change", (ev) => {
        if (ev.target.name === "triageStatus") {
            toggleJustificationField(ev.target.value);
        }
    });

    els.triageForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        if (!activeFindingId) return;
        const selected = els.triageForm.querySelector(
            'input[name="triageStatus"]:checked',
        )?.value;
        const comment = els.justInput.value;

        const validationErr = validateClientJustification(selected, comment);
        if (validationErr) {
            els.justError.textContent = validationErr;
            els.justError.classList.remove("hidden");
            return;
        }

        try {
            await apiFetch(`/api/v1/findings/${activeFindingId}/status`, {
                method: "PATCH",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    status: selected,
                    comment: comment.trim() || null,
                    changed_by: "developer",
                }),
            });
            els.detailModal.classList.add("hidden");
            await loadDashboardAndFindings();
        } catch (err) {
            els.justError.textContent = err.message;
            els.justError.classList.remove("hidden");
        }
    });

    els.uploadInput.addEventListener("change", async (ev) => {
        const file = ev.target.files?.[0];
        if (!file) return;
        try {
            const text = await file.text();
            let jsonPayload;
            try {
                jsonPayload = JSON.parse(text);
            } catch {
                showSystemError("Неверный формат отчёта");
                return;
            }
            await apiFetch("/api/v1/reports", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(jsonPayload),
            });
            await refreshAll();
        } finally {
            ev.target.value = "";
        }
    });

    els.saveTokenBtn.addEventListener("click", () => {
        localStorage.setItem("sast_api_token", els.tokenInput.value.trim());
        refreshAll();
    });

    els.projectFilter.addEventListener("change", loadDashboardAndFindings);
    els.statusFilter.addEventListener("change", loadDashboardAndFindings);
    els.fileSearch.addEventListener("input", () => {
        clearTimeout(els.fileSearch._timer);
        els.fileSearch._timer = setTimeout(loadDashboardAndFindings, 220);
    });
    els.refreshBtn.addEventListener("click", refreshAll);

    [els.closeModalBtn, els.modalBackdrop].forEach((el) =>
        el.addEventListener("click", () =>
            els.detailModal.classList.add("hidden"),
        ),
    );
    [els.closeErrorBtn, els.ackErrorBtn, els.errorBackdrop].forEach((el) =>
        el.addEventListener("click", hideSystemError),
    );

    async function refreshAll() {
        try {
            await loadProjects();
            await loadDashboardAndFindings();
        } catch {
            // Системная ошибка уже показана в apiFetch
        }
    }

    refreshAll();
})();
