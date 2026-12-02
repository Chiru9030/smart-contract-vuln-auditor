(() => {
  let jwt = sessionStorage.getItem("sol_jwt") || "";
  let sampleContracts = {};

  function showToast(msg, isError) {
    const t = document.getElementById("toast");
    t.textContent = msg;
    t.className = isError ? "toast error" : "toast";
    setTimeout(() => { t.className = "toast hidden"; }, 3500);
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function appendRow(parent, left, right, sevClass, sub) {
    const row = document.createElement("div");
    row.className = "row-item";
    const top = document.createElement("div");
    top.className = "row-top";
    const l = document.createElement("span");
    l.textContent = left;
    const r = document.createElement("span");
    r.textContent = right;
    if (sevClass) r.className = sevClass;
    top.appendChild(l);
    top.appendChild(r);
    row.appendChild(top);
    if (sub) {
      const s = document.createElement("div");
      s.className = "row-sub";
      s.textContent = sub;
      row.appendChild(s);
    }
    parent.appendChild(row);
  }

  function updateAuthUI() {
    const st = document.getElementById("authStatus");
    if (jwt) {
      st.textContent = "AUDITOR VERIFIED";
      st.className = "pill pill-ready";
    } else {
      st.textContent = "AUDITOR LOCKED";
      st.className = "pill pill-locked";
    }
  }

  async function apiReq(url, opts = {}) {
    const headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
    if (jwt) headers.Authorization = "Bearer " + jwt;
    const res = await fetch(url, Object.assign({}, opts, { headers }));
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || "Request failed " + res.status);
    return data;
  }

  function renderReport(rep) {
    const badge = document.getElementById("verdictBadge");
    badge.textContent = `${rep.verdict} (${rep.securityScore}/100)`;
    badge.className = rep.verdict === "SECURE" ? "pill pill-ready" : "pill pill-locked";

    const list = document.getElementById("findingsList");
    clearEl(list);
    if (!rep.findings || rep.findings.length === 0) {
      appendRow(list, "0 Smart Contract Vulnerabilities Detected", "SECURE", "sev-SECURE", "Solidity >=0.8.20 checks & Checks-Effects-Interactions verified.");
    } else {
      rep.findings.forEach((f) => {
        appendRow(
          list,
          `${f.swcId} (Line ${f.line}): ${f.title}`,
          f.severity,
          "sev-" + f.severity,
          `${f.snippet} | Fix: ${f.remediation}`
        );
      });
    }
    if (rep.sarif) {
      document.getElementById("sarifPre").textContent = JSON.stringify(rep.sarif, null, 2);
    }
  }

  async function loadSamples() {
    try {
      const res = await apiReq("/api/contracts/samples");
      sampleContracts = res.samples || {};
      if (sampleContracts["SampleVault.sol"]) {
        document.getElementById("contractName").value = "SampleVault.sol";
        document.getElementById("sourceInput").value = sampleContracts["SampleVault.sol"];
      }
    } catch (err) {
      document.getElementById("findingsList").textContent = "Unable to preload sample contracts: " + err.message;
    }
  }

  async function loadHistory() {
    if (!jwt) return;
    try {
      const data = await apiReq("/api/audits");
      const audits = data.audits || [];
      document.getElementById("kpiAudits").textContent = String(audits.length);
      let crits = 0;
      audits.forEach((a) => { crits += a.critical_count || 0; });
      document.getElementById("kpiCriticals").textContent = String(crits);
      document.getElementById("kpiScore").textContent = audits.length ? String(audits[0].security_score) : "—";

      const box = document.getElementById("historyList");
      clearEl(box);
      if (audits.length === 0) {
        appendRow(box, "No audits stored yet", "READY", "sev-SECURE", "");
      } else {
        audits.forEach((a) => {
          appendRow(
            box,
            `${a.contract_name} (${a.findings_count} findings)`,
            `${a.verdict} • ${a.security_score}/100`,
            a.verdict === "SECURE" ? "sev-SECURE" : "sev-CRITICAL",
            `${a.id} • ${a.created_at}`
          );
        });
      }
    } catch (err) {
      showToast(err.message, true);
    }
  }

  document.querySelectorAll(".tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
      tab.classList.add("active");
      document.getElementById(tab.dataset.tab).classList.add("active");
    });
  });

  document.getElementById("loadVulnBtn").addEventListener("click", () => {
    if (sampleContracts["SampleVault.sol"]) {
      document.getElementById("contractName").value = "SampleVault.sol";
      document.getElementById("sourceInput").value = sampleContracts["SampleVault.sol"];
    }
  });

  document.getElementById("loadSafeBtn").addEventListener("click", () => {
    if (sampleContracts["HardenedVault.sol"]) {
      document.getElementById("contractName").value = "HardenedVault.sol";
      document.getElementById("sourceInput").value = sampleContracts["HardenedVault.sol"];
    }
  });

  document.getElementById("authBtn").addEventListener("click", async () => {
    const key = document.getElementById("apiKeyInput").value.trim();
    if (!key) return showToast("Enter Auditor API Key", true);
    try {
      const res = await apiReq("/api/auth/session", {
        method: "POST",
        body: JSON.stringify({ apiKey: key }),
      });
      jwt = res.token;
      sessionStorage.setItem("sol_jwt", jwt);
      document.getElementById("apiKeyInput").value = "";
      updateAuthUI();
      showToast("Authenticated as " + res.actor, false);
      await loadHistory();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("auditForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const rep = await apiReq("/api/audits", {
        method: "POST",
        body: JSON.stringify({
          contractName: document.getElementById("contractName").value.trim(),
          source: document.getElementById("sourceInput").value,
        }),
      });
      renderReport(rep);
      showToast(`Audit complete: ${rep.verdict} (${rep.findings.length} SWC findings)`, rep.verdict === "CRITICAL_RISK");
      await loadHistory();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("refreshBtn").addEventListener("click", loadHistory);
  updateAuthUI();
  loadSamples();
  if (jwt) loadHistory();
})();
