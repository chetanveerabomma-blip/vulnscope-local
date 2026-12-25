(() => {
  "use strict";

  const HISTORY_KEY = "vulnscope_local_history_v1";
  const SEVERITY_LEVELS = ["Critical", "High", "Medium", "Low", "Info"];
  const SEVERITY_ORDER = { Critical: 5, High: 4, Medium: 3, Low: 2, Info: 1 };
  const SEVERITY_PENALTY = {
    Critical: 28,
    High: 15,
    Medium: 8,
    Low: 3,
    Info: 0,
  };

  let activeMode = "demo";
  let activeSeverityFilter = "";
  let currentReport = null;
  let currentExports = null;
  let isStaticMode = false;
  let cachedBaseline = null;

  const $ = (id) => document.getElementById(id);

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function safeHttpUrl(url) {
    try {
      const parsed = new URL(url);
      return parsed.protocol === "https:" || parsed.protocol === "http:" ? parsed.href : "";
    } catch {
      return "";
    }
  }

  function setStatus(msg, kind = "") {
    const el = $("status-message");
    el.textContent = msg;
    el.className = "status-message" + (kind ? ` ${kind}` : "");
  }

  // Version helpers for client-side static mode (GitHub Pages)
  function parseVersion(str) {
    const m = String(str || "").match(/(\d+)(?:\.(\d+))?(?:\.(\d+))?/);
    if (!m) return null;
    return [Number(m[1]), Number(m[2] || 0), Number(m[3] || 0)];
  }

  function compareVersions(a, b) {
    for (let i = 0; i < 3; i += 1) {
      if (a[i] !== b[i]) return a[i] - b[i];
    }
    return 0;
  }

  function summarizeFindings(findings) {
    const counts = { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 };
    findings.forEach((f) => {
      counts[f.severity] = (counts[f.severity] || 0) + 1;
    });
    let overall_posture = "Clean / Informational";
    if (counts.Critical > 0) overall_posture = "Critical Risk";
    else if (counts.High > 0) overall_posture = "High Risk";
    else if (counts.Medium > 0) overall_posture = "Moderate Risk";
    else if (counts.Low > 0) overall_posture = "Low Risk";
    return { total_findings: findings.length, severity_counts: counts, overall_posture };
  }

  function buildMarkdownExport(report) {
    const c = report.summary.severity_counts;
    const lines = [
      "# Vulnerability Assessment Report",
      "",
      `- **Generated (UTC):** ${report.generated_at_utc}`,
      `- **Target:** \`${report.target}\``,
      `- **Overall Posture:** **${report.summary.overall_posture}**`,
      `- **Total Findings:** ${report.summary.total_findings}`,
      "",
      "## Severity Summary",
      "",
      "| Critical | High | Medium | Low | Info |",
      "| :---: | :---: | :---: | :---: | :---: |",
      `| ${c.Critical} | ${c.High} | ${c.Medium} | ${c.Low} | ${c.Info} |`,
      "",
      "## Detailed Findings",
      "",
    ];
    if (report.findings.length === 0) {
      lines.push("No issues were detected by the checks performed.");
    } else {
      report.findings.forEach((f) => {
        lines.push(
          `### [${f.severity}] ${f.finding_id} — ${f.title}`,
          `- **Category:** ${f.category}`,
          `- **Target:** \`${f.target}\``,
          `- **Evidence:** ${f.evidence}`,
          `- **Impact:** ${f.impact}`,
          `- **Remediation:** ${f.remediation}`
        );
        if (f.reference) lines.push(`- **Reference:** ${f.reference}`);
        lines.push("");
      });
    }
    return lines.join("\n") + "\n";
  }

  function buildHtmlExport(report) {
    const c = report.summary.severity_counts;
    const colors = {
      Critical: "#b91c1c",
      High: "#dc2626",
      Medium: "#d97706",
      Low: "#2563eb",
      Info: "#4b5563",
    };
    const rows =
      report.findings.length === 0
        ? '<tr><td colspan="5">No findings detected.</td></tr>'
        : report.findings
            .map((f) => {
              const ref = safeHttpUrl(f.reference);
              const refHtml = ref
                ? `<br><a href="${escapeHtml(ref)}" target="_blank" rel="noopener noreferrer">Reference</a>`
                : "";
              return `<tr>
                <td><code>${escapeHtml(f.finding_id)}</code></td>
                <td><span style="background:${colors[f.severity] || "#4b5563"};color:#fff;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600">${escapeHtml(f.severity)}</span></td>
                <td><strong>${escapeHtml(f.title)}</strong><br><small>${escapeHtml(f.category)} &bull; ${escapeHtml(f.target)}</small></td>
                <td>${escapeHtml(f.evidence)}</td>
                <td>${escapeHtml(f.remediation)}${refHtml}</td>
              </tr>`;
            })
            .join("\n");

    return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Vulnerability Assessment Report</title>
<style>body{font-family:system-ui,sans-serif;margin:2rem;color:#1f2937;background:#f9fafb}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e5e7eb}
th,td{text-align:left;padding:.75rem;border-bottom:1px solid #e5e7eb;vertical-align:top;font-size:.9rem}
th{background:#f3f4f6}.cards{display:flex;gap:.75rem;margin:1rem 0;flex-wrap:wrap}
.card{background:#fff;border:1px solid #e5e7eb;border-radius:8px;padding:.75rem 1.25rem;min-width:90px}</style></head>
<body><h1>Vulnerability Assessment Report</h1>
<p>Generated: ${escapeHtml(report.generated_at_utc)} &bull; Target: <code>${escapeHtml(report.target)}</code> &bull; Posture: <strong>${escapeHtml(report.summary.overall_posture)}</strong></p>
<div class="cards">
  <div class="card">Critical: <strong>${c.Critical}</strong></div>
  <div class="card">High: <strong>${c.High}</strong></div>
  <div class="card">Medium: <strong>${c.Medium}</strong></div>
  <div class="card">Low: <strong>${c.Low}</strong></div>
  <div class="card">Info: <strong>${c.Info}</strong></div>
</div>
<table><thead><tr><th>ID</th><th>Severity</th><th>Finding</th><th>Evidence</th><th>Remediation</th></tr></thead>
<tbody>${rows}</tbody></table></body></html>`;
  }

  function checkSoftwareVersionStatic(name, version, target, sourceLabel, findings, counter) {
    if (!cachedBaseline) return;
    const norm = name.toLowerCase();
    const entry = Object.values(cachedBaseline).find((item) =>
      (item.aliases || []).some((a) => a.toLowerCase() === norm)
    );
    if (!entry) return;
    const detected = parseVersion(version);
    const minSafe = parseVersion(entry.min_safe_version);
    if (!detected || !minSafe) return;
    if (compareVersions(detected, minSafe) < 0) {
      counter.n += 1;
      const id = `VER-${String(counter.n).padStart(3, "0")}`;
      findings.push({
        finding_id: id,
        category: "Outdated Software",
        title: `Outdated ${entry.display_name} version (${version})`,
        severity: entry.severity,
        target,
        evidence: `${sourceLabel}: ${name}/${version} (baseline >= ${entry.min_safe_version})`,
        impact: "Older software releases may lack security fixes for publicly documented vulnerabilities.",
        remediation: entry.remediation,
        reference: entry.reference || "",
      });
    }
  }

  function runStaticScan(payload) {
    const mode = payload.mode || "demo";
    const findings = [];
    const counter = { n: 0 };
    let targetLabel = "";

    if (mode === "demo") {
      targetLabel = "demo-localhost";
      const demoPorts = [
        [21, "FTP", "High", "Unencrypted file transfer service (FTP) is listening.", "Credentials and transferred files may be sent in plaintext.", "Replace FTP with SFTP/FTPS or disable the service if unused."],
        [80, "HTTP", "Low", "Unencrypted HTTP service is listening.", "Traffic without HTTPS lacks confidentiality and integrity.", "Redirect HTTP traffic to HTTPS (TLS 1.2+)."],
        [3306, "MySQL", "Medium", "MySQL database port is listening.", "Databases should not be reachable outside trusted app hosts.", "Bind MySQL to 127.0.0.1 or a private network and enforce strong auth."],
        [8080, "HTTP-Proxy/Alt", "Info", "Alternate web/proxy port (8080) is listening.", "Check that authentication and TLS are properly enforced.", "Place behind HTTPS reverse proxy and disable unused admin panels."],
      ];
      demoPorts.forEach(([port, svc, sev, issue, impact, rem]) => {
        counter.n += 1;
        findings.push({
          finding_id: `PORT-${String(counter.n).padStart(3, "0")}`,
          category: "Open Port / Service",
          title: `Open port ${port} (${svc}): ${issue}`,
          severity: sev,
          target: `127.0.0.1:${port}`,
          evidence: `127.0.0.1:${port} (${svc}) is simulated as open.`,
          impact,
          remediation: rem,
          reference: "",
        });
      });

      const demoHeaders = [
        ["content-security-policy", "Medium", "Lack of a CSP increases impact if a cross-site scripting (XSS) flaw exists.", "Define a restrictive Content-Security-Policy tailored to your trusted sources."],
        ["x-content-type-options", "Low", "Browsers may MIME-sniff responses and execute unexpected content types.", "Add header: X-Content-Type-Options: nosniff"],
        ["x-frame-options", "Low", "Missing clickjacking protection allows pages to be framed by untrusted sites.", "Add header: X-Frame-Options: DENY (or CSP frame-ancestors 'none')."],
      ];
      demoHeaders.forEach(([hdr, sev, impact, rem]) => {
        counter.n += 1;
        findings.push({
          finding_id: `HDR-${String(counter.n).padStart(3, "0")}`,
          category: "HTTP Security Headers",
          title: `Missing '${hdr}' header`,
          severity: sev,
          target: "http://127.0.0.1:8080",
          evidence: `Simulated response lacked '${hdr}'.`,
          impact,
          remediation: rem,
          reference: "https://owasp.org/www-project-secure-headers/",
        });
      });

      [
        ["Apache", "2.4.49"],
        ["PHP", "7.4.33"],
        ["jQuery", "3.3.1"],
        ["Redis", "6.2.1"],
      ].forEach(([name, version]) => {
        checkSoftwareVersionStatic(name, version, "http://127.0.0.1:8080 (demo)", "Demo banner", findings, counter);
      });
    } else if (mode === "inventory") {
      const items = Array.isArray(payload.items) ? payload.items : [];
      if (items.length === 0) {
        throw new Error("Add at least one software item with both a name and version.");
      }
      targetLabel = `inventory (${items.length} items)`;
      items.forEach((item) => {
        checkSoftwareVersionStatic(
          item.name,
          item.version,
          "software-inventory",
          "Submitted inventory",
          findings,
          counter
        );
      });
    } else {
      throw new Error(
        "Live port & web header auditing requires the local Python backend. Clone the repo and run `python web_app.py` to scan localhost safely. Demo & Software Inventory modes work right here in the browser!"
      );
    }

    findings.sort((a, b) => (SEVERITY_ORDER[b.severity] || 0) - (SEVERITY_ORDER[a.severity] || 0));
    const report = {
      tool: "Defensive Local Vulnerability & Configuration Auditor (Static Mode)",
      mode,
      generated_at_utc: new Date().toISOString().replace(/\.\d+Z$/, "+00:00"),
      target: targetLabel,
      metadata: { runtime: "browser-static" },
      summary: summarizeFindings(findings),
      findings,
    };
    return {
      report,
      exports: {
        markdown: buildMarkdownExport(report),
        html: buildHtmlExport(report),
      },
    };
  }

  // Mode tabs
  function setupTabs() {
    document.querySelectorAll(".tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeMode = btn.dataset.mode;
        document.querySelectorAll(".tab").forEach((t) => {
          const isActive = t === btn;
          t.classList.toggle("active", isActive);
          t.setAttribute("aria-selected", String(isActive));
        });
        document.querySelectorAll(".mode-pane").forEach((pane) => {
          pane.classList.toggle("active", pane.dataset.pane === activeMode);
        });
        if (isStaticMode && (activeMode === "ports" || activeMode === "web")) {
          setStatus(
            "Static GitHub Pages mode: live localhost scanning requires running `python web_app.py` on your machine. Demo & Software Inventory run directly in the browser."
          );
        } else {
          setStatus("");
        }
      });
    });
  }

  // Inventory row editor
  function addInventoryRow(name = "", version = "") {
    const container = $("inventory-rows");
    const row = document.createElement("div");
    row.className = "inv-row";

    const nameInput = document.createElement("input");
    nameInput.type = "text";
    nameInput.placeholder = "Software (e.g., Apache, PHP, OpenSSL)";
    nameInput.value = name;
    nameInput.className = "inv-name";

    const verInput = document.createElement("input");
    verInput.type = "text";
    verInput.placeholder = "Version (e.g., 2.4.49)";
    verInput.value = version;
    verInput.className = "inv-version";

    const removeBtn = document.createElement("button");
    removeBtn.type = "button";
    removeBtn.className = "btn btn-ghost btn-sm";
    removeBtn.textContent = "Remove";
    removeBtn.addEventListener("click", () => {
      if (container.children.length > 1) {
        row.remove();
      } else {
        nameInput.value = "";
        verInput.value = "";
      }
    });

    row.append(nameInput, verInput, removeBtn);
    container.appendChild(row);
  }

  function loadSampleInventory() {
    const container = $("inventory-rows");
    container.innerHTML = "";
    [
      ["Apache", "2.4.49"],
      ["OpenSSL", "1.1.1k"],
      ["PHP", "7.4.33"],
      ["jQuery", "3.3.1"],
      ["nginx", "1.26.2"],
    ].forEach(([n, v]) => addInventoryRow(n, v));
  }

  function collectInventoryItems() {
    const items = [];
    document.querySelectorAll(".inv-row").forEach((row) => {
      const name = row.querySelector(".inv-name").value.trim();
      const version = row.querySelector(".inv-version").value.trim();
      if (name && version) items.push({ name, version });
    });
    return items;
  }

  function renderBaselineTable(items) {
    $("baseline-count").textContent = String(items.length);
    const tbody = $("baseline-tbody");
    tbody.innerHTML = items
      .map((item) => {
        const ref = safeHttpUrl(item.reference);
        const linkHtml = ref
          ? `<a href="${escapeHtml(ref)}" target="_blank" rel="noopener noreferrer">Official Advisories</a>`
          : "—";
        return `
          <tr>
            <td><strong>${escapeHtml(item.display_name)}</strong></td>
            <td><code>${escapeHtml(item.min_safe_version)}</code></td>
            <td><span class="sev-badge badge-${escapeHtml(item.severity)}">${escapeHtml(item.severity)}</span></td>
            <td>${linkHtml}</td>
          </tr>`;
      })
      .join("");
  }

  async function loadBaseline() {
    try {
      const resp = await fetch("./api/baseline");
      if (!resp.ok) throw new Error("API unavailable");
      const data = await resp.json();
      isStaticMode = false;
      renderBaselineTable(data.software || []);
      return;
    } catch {
      // Fallback to static GitHub Pages mode
    }

    try {
      const resp = await fetch("./baseline.json");
      if (!resp.ok) throw new Error("Static baseline unavailable");
      const data = await resp.json();
      isStaticMode = true;
      cachedBaseline = data.software || {};
      const badge = document.querySelector(".meta-pill");
      if (badge) badge.textContent = "Static Browser Mode";
      const items = Object.keys(cachedBaseline)
        .sort()
        .map((key) => ({ key, ...cachedBaseline[key] }));
      renderBaselineTable(items);
    } catch {
      $("baseline-tbody").innerHTML = '<tr><td colspan="4" class="muted">Could not load baseline data.</td></tr>';
    }
  }

  // Score calculation (0 - 100 educational index)
  function calculateScore(counts) {
    let penalty = 0;
    for (const sev of SEVERITY_LEVELS) {
      penalty += (counts[sev] || 0) * SEVERITY_PENALTY[sev];
    }
    return Math.max(0, 100 - penalty);
  }

  function renderReport(report, exportsBundle) {
    currentReport = report;
    currentExports = exportsBundle;

    const counts = report.summary.severity_counts;
    const score = calculateScore(counts);
    const circumference = 2 * Math.PI * 50;
    const offset = circumference * (1 - score / 100);

    const gaugeFill = $("gauge-fill");
    gaugeFill.style.strokeDashoffset = String(offset);
    gaugeFill.style.stroke =
      score >= 80 ? "#10b981" : score >= 55 ? "#eab308" : score >= 30 ? "#f97316" : "#ef4444";

    $("posture-score").textContent = String(score);
    $("posture-title").textContent = report.summary.overall_posture;
    $("posture-meta").textContent = `${report.target} • ${report.summary.total_findings} findings • ${report.generated_at_utc.replace("T", " ").replace("+00:00", " UTC")}`;

    for (const sev of SEVERITY_LEVELS) {
      $(`count-${sev}`).textContent = String(counts[sev] || 0);
    }

    $("export-json").disabled = false;
    $("export-md").disabled = false;
    $("export-html").disabled = false;

    // Distribution bar (CSSOM width + class avoids inline style CSP violations)
    const total = report.summary.total_findings;
    const distBar = $("dist-bar");
    distBar.textContent = "";
    if (total === 0) {
      const seg = document.createElement("div");
      seg.className = "dist-seg dist-Clean";
      seg.style.width = "100%";
      distBar.appendChild(seg);
    } else {
      SEVERITY_LEVELS.forEach((sev) => {
        const count = counts[sev] || 0;
        if (count <= 0) return;
        const seg = document.createElement("div");
        seg.className = `dist-seg dist-${sev}`;
        seg.title = `${sev}: ${count}`;
        seg.style.width = `${(count / total) * 100}%`;
        distBar.appendChild(seg);
      });
    }

    // Populate category dropdown
    const categories = [...new Set(report.findings.map((f) => f.category))].sort();
    const catSelect = $("category-filter");
    const prevCat = catSelect.value;
    catSelect.innerHTML =
      '<option value="">All Categories</option>' +
      categories.map((c) => `<option value="${escapeHtml(c)}">${escapeHtml(c)}</option>`).join("");
    if (categories.includes(prevCat)) {
      catSelect.value = prevCat;
    }

    renderFindingsList();
  }

  function renderFindingsList() {
    const list = $("findings-list");
    if (!currentReport) {
      list.innerHTML = '<div class="empty-state">No findings to display yet.</div>';
      $("findings-count-badge").textContent = "0";
      return;
    }

    const q = $("search-input").value.trim().toLowerCase();
    const cat = $("category-filter").value;

    const filtered = currentReport.findings.filter((f) => {
      if (activeSeverityFilter && f.severity !== activeSeverityFilter) return false;
      if (cat && f.category !== cat) return false;
      if (q) {
        const hay = `${f.finding_id} ${f.title} ${f.category} ${f.target} ${f.evidence} ${f.impact} ${f.remediation}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    $("findings-count-badge").textContent = String(filtered.length);

    if (filtered.length === 0) {
      list.innerHTML =
        currentReport.findings.length === 0
          ? '<div class="empty-state">Great! No issues were flagged by the checks performed.</div>'
          : '<div class="empty-state">No findings match your active filters.</div>';
      return;
    }

    list.innerHTML = filtered
      .map((f) => {
        const ref = safeHttpUrl(f.reference);
        const refLink = ref
          ? `<a href="${escapeHtml(ref)}" target="_blank" rel="noopener noreferrer">Official Reference &rarr;</a>`
          : "";
        return `
          <article class="finding-item">
            <button type="button" class="finding-summary" aria-expanded="false">
              <span class="sev-badge badge-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
              <div>
                <div class="finding-title">${escapeHtml(f.title)}</div>
                <div class="finding-sub"><code>${escapeHtml(f.finding_id)}</code> &bull; ${escapeHtml(f.category)} &bull; ${escapeHtml(f.target)}</div>
              </div>
              <span class="chevron" aria-hidden="true">&#9662;</span>
            </button>
            <div class="finding-details">
              <div class="detail-block">
                <h4>Evidence</h4>
                <p>${escapeHtml(f.evidence)}</p>
              </div>
              <div class="detail-block">
                <h4>Why It Matters</h4>
                <p>${escapeHtml(f.impact)}</p>
              </div>
              <div class="detail-block">
                <h4>Remediation</h4>
                <p>${escapeHtml(f.remediation)}</p>
                ${refLink}
              </div>
            </div>
          </article>`;
      })
      .join("");

    list.querySelectorAll(".finding-summary").forEach((btn) => {
      btn.addEventListener("click", () => {
        const item = btn.closest(".finding-item");
        const isOpen = item.classList.toggle("open");
        btn.setAttribute("aria-expanded", String(isOpen));
      });
    });
  }

  // History stored locally in browser
  function loadHistory() {
    try {
      const raw = localStorage.getItem(HISTORY_KEY);
      const parsed = JSON.parse(raw || "[]");
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }

  function saveHistoryEntry(report) {
    const history = loadHistory();
    history.unshift({
      target: report.target,
      posture: report.summary.overall_posture,
      total: report.summary.total_findings,
      score: calculateScore(report.summary.severity_counts),
      timestamp: report.generated_at_utc,
    });
    try {
      localStorage.setItem(HISTORY_KEY, JSON.stringify(history.slice(0, 6)));
    } catch {
      // Ignore storage quota issues
    }
    renderHistory();
  }

  function renderHistory() {
    const container = $("history-list");
    const history = loadHistory();
    if (history.length === 0) {
      container.innerHTML = '<p class="muted">Saved locally in your browser so you can compare before and after fixes.</p>';
      return;
    }
    container.innerHTML = history
      .map(
        (h) => `
          <div class="history-item">
            <div>
              <div><strong>${escapeHtml(h.target)}</strong></div>
              <div class="history-meta">${escapeHtml(h.posture)} &bull; ${escapeHtml(h.total)} findings &bull; ${escapeHtml(h.timestamp.replace("T", " ").replace("+00:00", " UTC"))}</div>
            </div>
            <code>${escapeHtml(h.score)}/100</code>
          </div>`
      )
      .join("");
  }

  function downloadFile(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  async function executeScan(e) {
    if (e) e.preventDefault();

    const payload = { mode: activeMode };
    if (activeMode === "ports") {
      payload.host = $("ports-host").value.trim() || "127.0.0.1";
      payload.ports = $("ports-list").value.trim();
    } else if (activeMode === "web") {
      payload.url = $("web-url").value.trim();
      payload.insecure_local_tls = $("web-insecure-tls").checked;
    } else if (activeMode === "inventory") {
      payload.items = collectInventoryItems();
    }

    const btn = $("run-scan-btn");
    btn.classList.add("loading");
    btn.disabled = true;
    setStatus("Running read-only audit...");

    try {
      let data;
      if (isStaticMode) {
        data = runStaticScan(payload);
      } else {
        const resp = await fetch("./api/scan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        data = await resp.json();
        if (!resp.ok) {
          throw new Error(data.error || "Audit failed.");
        }
      }

      activeSeverityFilter = "";
      document.querySelectorAll(".sev-card").forEach((c) => c.classList.remove("active"));
      renderReport(data.report, data.exports);
      saveHistoryEntry(data.report);
      setStatus(
        isStaticMode
          ? `Completed — ${data.report.summary.total_findings} findings (client-side static mode).`
          : `Completed — ${data.report.summary.total_findings} findings (reports also saved to reports/).`,
        "ok"
      );
    } catch (err) {
      setStatus(err.message, "error");
    } finally {
      btn.classList.remove("loading");
      btn.disabled = false;
    }
  }

  async function init() {
    setupTabs();
    loadSampleInventory();
    renderHistory();

    $("add-inv-row").addEventListener("click", () => addInventoryRow());
    $("load-sample-inv").addEventListener("click", loadSampleInventory);
    $("scan-form").addEventListener("submit", executeScan);

    $("search-input").addEventListener("input", renderFindingsList);
    $("category-filter").addEventListener("change", renderFindingsList);

    $("clear-filters").addEventListener("click", () => {
      activeSeverityFilter = "";
      $("search-input").value = "";
      $("category-filter").value = "";
      document.querySelectorAll(".sev-card").forEach((c) => c.classList.remove("active"));
      renderFindingsList();
    });

    document.querySelectorAll(".sev-card").forEach((card) => {
      card.addEventListener("click", () => {
        const sev = card.dataset.sev;
        activeSeverityFilter = activeSeverityFilter === sev ? "" : sev;
        document.querySelectorAll(".sev-card").forEach((c) => {
          c.classList.toggle("active", c.dataset.sev === activeSeverityFilter);
        });
        renderFindingsList();
      });
    });

    $("export-json").addEventListener("click", () => {
      if (currentReport) {
        downloadFile("vuln-report.json", JSON.stringify(currentReport, null, 2), "application/json");
      }
    });
    $("export-md").addEventListener("click", () => {
      if (currentExports) {
        downloadFile("vuln-report.md", currentExports.markdown, "text/markdown");
      }
    });
    $("export-html").addEventListener("click", () => {
      if (currentExports) {
        downloadFile("vuln-report.html", currentExports.html, "text/html");
      }
    });

    $("clear-history").addEventListener("click", () => {
      localStorage.removeItem(HISTORY_KEY);
      renderHistory();
    });

    await loadBaseline();
    executeScan();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
