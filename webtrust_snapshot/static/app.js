const form = document.querySelector("#scan-form");
const scanButton = document.querySelector("#scan-button");
const results = document.querySelector("#results");
const historyBody = document.querySelector("#scan-history");
const refreshHistory = document.querySelector("#refresh-history");

const severityOrder = ["Critical", "High", "Medium", "Low", "Info"];

function formatDate(value) {
  return new Date(value).toLocaleString();
}

function badge(severity) {
  return `<span class="severity-badge ${severity.toLowerCase()}">${severity}</span>`;
}

function renderScan(scan) {
  results.classList.remove("hidden");
  document.querySelector("#grade").textContent = scan.grade ?? "-";
  document.querySelector("#score").textContent = scan.score ?? "0";
  document.querySelector("#result-target").textContent = scan.target;
  document.querySelector("#result-meta").textContent = `${scan.scan_type} scan completed ${formatDate(scan.timestamp)}`;
  document.querySelector("#markdown-link").href = `/reports/${scan.scan_id}/markdown`;
  document.querySelector("#pdf-link").href = `/reports/${scan.scan_id}/pdf`;

  const summary = scan.severity_summary ?? {};
  document.querySelector("#severity-summary").innerHTML = severityOrder
    .map((severity) => {
      return `<div class="severity-item"><strong>${summary[severity] ?? 0}</strong><span>${severity}</span></div>`;
    })
    .join("");

  const recommendations = document.querySelector("#recommendations");
  if (scan.top_recommendations?.length) {
    recommendations.innerHTML = scan.top_recommendations
      .map((item) => `<li><strong>${item.title}</strong>: ${item.remediation}</li>`)
      .join("");
  } else {
    recommendations.innerHTML = "<li>No high-priority fixes were identified.</li>";
  }

  const findings = document.querySelector("#findings");
  if (!scan.findings?.length) {
    findings.innerHTML = "<p>No findings were generated.</p>";
    return;
  }
  findings.innerHTML = scan.findings
    .map((finding, index) => {
      return `
        <details class="finding" ${index < 3 ? "open" : ""}>
          <summary>
            <span>${finding.title}</span>
            ${badge(finding.severity)}
          </summary>
          <div class="finding-body">
            <p><strong>Category:</strong> ${finding.category ?? "General"}</p>
            <p><strong>Evidence:</strong> ${finding.evidence}</p>
            <p><strong>Risk:</strong> ${finding.risk}</p>
            <p><strong>Remediation:</strong> ${finding.remediation}</p>
          </div>
        </details>`;
    })
    .join("");
}

async function loadHistory() {
  const response = await fetch("/scans");
  const scans = await response.json();
  historyBody.innerHTML = scans
    .map((scan) => {
      return `
        <tr data-scan-id="${scan.scan_id}">
          <td>${scan.target}</td>
          <td>${scan.grade ?? "-"}</td>
          <td>${scan.score ?? "-"}</td>
          <td>${formatDate(scan.timestamp)}</td>
        </tr>`;
    })
    .join("");
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  scanButton.disabled = true;
  scanButton.textContent = "Auditing";
  const payload = {
    target: document.querySelector("#target").value,
    scan_type: document.querySelector("#scan-type").value,
  };

  try {
    const response = await fetch("/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.detail ?? "Scan failed");
    }
    renderScan(data);
    await loadHistory();
  } catch (error) {
    alert(error.message);
  } finally {
    scanButton.disabled = false;
    scanButton.textContent = "Run audit";
  }
});

historyBody.addEventListener("click", async (event) => {
  const row = event.target.closest("tr[data-scan-id]");
  if (!row) return;
  const response = await fetch(`/scans/${row.dataset.scanId}`);
  if (response.ok) {
    renderScan(await response.json());
  }
});

refreshHistory.addEventListener("click", loadHistory);
loadHistory();

