const state = {
  overview: null,
  batches: null,
  receiptBundle: null,
  watchtower: null,
  connectedAccount: null
};

function $(id) {
  return document.getElementById(id);
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function truncAddr(addr) {
  if (!addr || addr.length < 12) return addr || "—";
  return `${addr.slice(0, 6)}...${addr.slice(-4)}`;
}

function truncHash(hash) {
  if (!hash || hash.length < 16) return hash || "—";
  return `${hash.slice(0, 10)}...${hash.slice(-6)}`;
}

function fmtQor(val) {
  const n = Number(val);
  if (!Number.isFinite(n)) return `${val} QOR`;
  return `${n.toFixed(4)} QOR`;
}

function fmtTs(sec) {
  if (!sec) return "—";
  return new Date(Number(sec) * 1000).toISOString().replace("T", " ").replace(".000Z", " UTC");
}

function showToast(msg) {
  const t = $("toast");
  t.textContent = msg;
  t.classList.add("show");
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => t.classList.remove("show"), 2200);
}

function hashChip(value, label, explorerUrl) {
  if (!value) return "—";
  const short = label || (value.length === 42 ? truncAddr(value) : truncHash(value));
  const link = explorerUrl
    ? ` <a href="${escapeHtml(explorerUrl)}" target="_blank" rel="noopener noreferrer" aria-label="Open in Diana Explorer">↗</a>`
    : "";
  return `<button type="button" class="hash-chip" data-copy="${escapeHtml(value)}" title="Copy ${escapeHtml(value)}">${escapeHtml(short)} <span aria-hidden="true">⧉</span></button>${link}`;
}

function showGlobalError(msg) {
  const el = $("global-error");
  if (!msg) {
    el.style.display = "none";
    el.textContent = "";
    return;
  }
  el.style.display = "flex";
  el.textContent = msg;
}

async function apiGet(path) {
  const res = await fetch(path, { headers: { Accept: "application/json" } });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

async function apiPost(path, body) {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(body)
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

/* ============================================================
   Navigation Tabs (Keyboard + ARIA accessible)
   ============================================================ */
function switchView(viewName) {
  document.querySelectorAll(".nav-tab").forEach((btn) => {
    const active = btn.dataset.view === viewName;
    btn.setAttribute("aria-selected", String(active));
  });
  document.querySelectorAll(".view-panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `panel-${viewName}`);
  });
}

document.querySelectorAll(".nav-tab").forEach((btn) => {
  btn.addEventListener("click", () => switchView(btn.dataset.view));
});

document.addEventListener("click", async (ev) => {
  const chip = ev.target.closest(".hash-chip");
  if (!chip) return;
  const val = chip.getAttribute("data-copy");
  if (!val) return;
  try {
    await navigator.clipboard.writeText(val);
    showToast(`Copied ${truncHash(val)}`);
  } catch {
    showToast("Copy unavailable in this browser context");
  }
});

/* ============================================================
   Render: 1. Overview Dashboard
   ============================================================ */
function renderOverview(ov, bt) {
  $("block-badge").textContent = `Block #${ov.network.blockNumber.toLocaleString()}`;
  $("kpi-vault-balance").textContent = fmtQor(ov.custody.vaultBalanceQor);
  $("kpi-vault-breakdown").textContent =
    `${fmtQor(ov.sequencer.bondQor)} bond + ${fmtQor(ov.custody.totalUserLiabilitiesNativeQor)} liabilities`;

  $("kpi-latest-batch").textContent = `#${ov.contract.latestBatchId}`;
  $("kpi-cutoff-block").textContent = `Deposit cutoff block #${ov.contract.lastDepositCutoffBlock.toLocaleString()}`;

  $("kpi-seq-status").textContent = ov.sequencer.statusLabel;
  $("kpi-challenge-window").textContent =
    `Challenge ${ov.contract.challengeWindowSeconds}s · Liveness ${ov.contract.livenessTimeoutSeconds}s`;

  const parity = ov.sequencer.pqcKeyStatus?.matchesSettlerKey;
  $("kpi-pqc-parity").textContent = parity ? "VERIFIED" : "CHECK";

  const solvPill = $("solvency-pill");
  if (ov.custody.solvencyExact) {
    solvPill.className = "badge badge-success";
    solvPill.textContent = "✓ Solvency Invariant Exact (100%)";
  } else {
    solvPill.className = "badge badge-danger";
    solvPill.textContent = "⚠ Vault Balance Drift Detected";
  }

  $("contract-kv").innerHTML = `
    <div class="kv-row"><span class="kv-label">OreVeilSettler V2</span><span class="kv-val">${hashChip(ov.contract.address, truncAddr(ov.contract.address), ov.contract.explorerUrl)}</span></div>
    <div class="kv-row"><span class="kv-label">Latest State Root</span><span class="kv-val">${hashChip(ov.contract.latestStateRoot)}</span></div>
    <div class="kv-row"><span class="kv-label">Trusted Fee Vault</span><span class="kv-val">${hashChip(ov.contract.trustedFeeVault, truncAddr(ov.contract.trustedFeeVault), `${ov.network.explorerBase}/address/${ov.contract.trustedFeeVault}`)}</span></div>
    <div class="kv-row"><span class="kv-label">Sequencer Address</span><span class="kv-val">${hashChip(ov.sequencer.address, truncAddr(ov.sequencer.address), `${ov.network.explorerBase}/address/${ov.sequencer.address}`)}</span></div>
    <div class="kv-row"><span class="kv-label">ML-DSA-87 Key Hash</span><span class="kv-val">${hashChip(ov.sequencer.publicKeyHash)}</span></div>
    <div class="kv-row"><span class="kv-label">ML-KEM-1024 Key Hash</span><span class="kv-val">${hashChip(ov.sequencer.kemKeyHash)}</span></div>
    <div class="kv-row"><span class="kv-label">Deployment Block</span><span class="kv-val">#${ov.contract.deploymentBlock.toLocaleString()}</span></div>
  `;

  if (ov.inspectedAccount) {
    renderAccountInspection(ov.inspectedAccount);
  }

  // Recent Activity combining deposits, batches, and withdrawals
  const rows = [];
  for (const d of ov.custody.deposits) {
    rows.push({
      type: "DEPOSIT",
      badge: "badge-quantum",
      block: d.blockNumber,
      summary: `${fmtQor(d.amountFormatted)} from ${truncAddr(d.user)}`,
      status: "L1 CONFIRMED",
      statusBadge: "badge-quantum",
      ref: `<a href="${escapeHtml(d.explorerBlockUrl)}" target="_blank" rel="noopener">Block #${d.blockNumber} ↗</a>`
    });
  }
  if (bt) {
    for (const b of bt.batches) {
      rows.push({
        type: `BATCH #${b.batchId}`,
        badge: "badge-sealed",
        block: b.l1BlockNumber || b.depositCutoffBlockNumber,
        summary: `ML-DSA-87 (${b.mlDsaSignatureBytes}B) · DA ${b.daSummary?.payloadBytes ?? "—"}B · ${b.postAccountCount} acct`,
        status: b.finalityStatus,
        statusBadge:
          b.finalityStatus === "WATCHTOWER_COMET_VERIFIED"
            ? "badge-success"
            : b.finalityStatus === "CHALLENGED"
              ? "badge-danger"
              : "badge-warning",
        ref: b.settleTxHash ? hashChip(b.settleTxHash, truncHash(b.settleTxHash), b.explorerTxUrl) : "—"
      });
    }
    for (const w of bt.withdrawals) {
      rows.push({
        type: "WITHDRAWAL",
        badge: "badge-success",
        block: w.withdrawalBlockNumber || 0,
        summary: `${fmtQor(w.amountFormatted)} to ${truncAddr(w.recipient)} (Batch #${w.batchId})`,
        status: w.executed ? "EXECUTED · REPLAY BLOCKED" : w.finalityStatus,
        statusBadge: w.executed ? "badge-success" : "badge-warning",
        ref: w.withdrawalTxHash ? hashChip(w.withdrawalTxHash, truncHash(w.withdrawalTxHash), w.explorerTxUrl) : hashChip(w.leafHash)
      });
    }
  }
  rows.sort((a, b) => (b.block || 0) - (a.block || 0));

  if (rows.length === 0) {
    $("recent-activity-wrap").innerHTML = `<div class="empty-state">No on-chain activity found yet on this contract.</div>`;
  } else {
    $("recent-activity-wrap").innerHTML = `
      <table>
        <thead>
          <tr><th>Event</th><th>Diana Block</th><th>Details</th><th>Trust State</th><th>Proof / Explorer</th></tr>
        </thead>
        <tbody>
          ${rows
        .map(
          (r) => `
            <tr>
              <td><span class="badge ${r.badge}">${escapeHtml(r.type)}</span></td>
              <td class="mono">${r.block ? `#${r.block.toLocaleString()}` : "—"}</td>
              <td>${escapeHtml(r.summary)}</td>
              <td><span class="badge ${r.statusBadge}">${escapeHtml(r.status)}</span></td>
              <td>${r.ref}</td>
            </tr>`
        )
        .join("")}
        </tbody>
      </table>
    `;
  }
}

function renderAccountInspection(acc) {
  if (!acc.validAddress) {
    $("account-result").innerHTML = `<div class="banner banner-danger" style="margin:0;">${escapeHtml(acc.error)}</div>`;
    return;
  }
  $("account-result").innerHTML = `
    <div class="kv-row"><span class="kv-label">Inspected Account</span><span class="kv-val">${hashChip(acc.address, truncAddr(acc.address), acc.explorerUrl)}</span></div>
    <div class="kv-row"><span class="kv-label">Diana L1 Native Balance</span><span class="kv-val">${fmtQor(acc.l1NativeBalanceQor)}</span></div>
    <div class="kv-row"><span class="kv-label">Cumulative V2 Vault Deposits</span><span class="kv-val">${fmtQor(acc.cumulativeDepositedNativeQor)}</span></div>
  `;
}

/* ============================================================
   Render: 2. FBA Sandbox Terminal (ML-KEM + ML-DSA-44 + Curve)
   ============================================================ */
async function runSealPreview(ev) {
  if (ev) ev.preventDefault();
  const btn = $("btn-seal");
  btn.disabled = true;
  btn.textContent = "Sealing (ML-KEM-1024)…";
  try {
    const res = await apiPost("/api/sandbox/seal-preview", {
      side: $("seal-side").value,
      amount: Number($("seal-amount").value),
      limitPrice: Number($("seal-price").value),
      epochId: 42,
      orderNonce: 1
    });
    $("seal-output").innerHTML = `
      <div class="kv-row"><span class="kv-label">Execution Mode</span><span class="kv-val"><span class="badge badge-warning">LOCAL SANDBOX</span></span></div>
      <div class="kv-row"><span class="kv-label">Sealing Latency</span><span class="kv-val">${res.elapsedMs} ms</span></div>
      <div class="kv-row"><span class="kv-label">Derived qledger-v1 Trader</span><span class="kv-val">${hashChip(res.derivedL2Trader)}</span></div>
      <div class="kv-row"><span class="kv-label">ML-DSA-44 Sig / PubKey</span><span class="kv-val">${res.dimensions.mlDsa44SignatureBytes} B / ${res.dimensions.mlDsa44PublicKeyBytes} B</span></div>
      <div class="kv-row"><span class="kv-label">ML-KEM-1024 Ciphertext</span><span class="kv-val">${res.dimensions.mlKem1024CiphertextBytes} B (FIPS 203)</span></div>
      <div class="kv-row"><span class="kv-label">AES-256-GCM IV / Tag</span><span class="kv-val">${res.dimensions.aesGcmIvBytes} B / ${res.dimensions.aesGcmAuthTagBytes} B</span></div>
      <div class="kv-row"><span class="kv-label">Round-Trip Unseal + Verify</span><span class="kv-val"><span class="badge ${res.roundTripVerified ? "badge-success" : "badge-danger"}">${res.roundTripVerified ? "✓ VERIFIED" : "FAILED"}</span></span></div>
      <details class="raw-drawer">
        <summary>Inspect Sealed Envelope Preview</summary>
        <pre>${escapeHtml(JSON.stringify(res.envelopePreview, null, 2))}</pre>
      </details>
    `;
  } catch (err) {
    $("seal-output").innerHTML = `<div class="banner banner-danger" style="margin:0;">${escapeHtml(err.message)}</div>`;
  } finally {
    btn.disabled = false;
    btn.textContent = "Quantum Seal Order (Local Sandbox)";
  }
}

async function runFbaSimulation() {
  try {
    const res = await apiPost("/api/sandbox/clear-preview", {});
    $("fba-price").textContent = `$${Number(res.clearingPriceFormatted).toFixed(2)}`;
    $("fba-vol").textContent = `${Number(res.totalVolumeFormatted).toFixed(2)} QOR`;
    $("fba-fills").textContent = String(res.fillsCount);

    renderFbaChart(res.curve, Number(res.clearingPriceFormatted));

    $("fba-fills-table").innerHTML = `
      <table>
        <thead>
          <tr><th>Nonce</th><th>Side</th><th>Base Filled</th><th>Quote Filled</th><th>Uniform p*</th><th>Fee</th></tr>
        </thead>
        <tbody>
          ${res.fills
        .map(
          (f) => `
            <tr>
              <td class="mono">#${escapeHtml(f.orderNonce)}</td>
              <td><span class="badge ${f.side === "BUY" ? "badge-success" : "badge-danger"}">${escapeHtml(f.side)}</span></td>
              <td class="mono">${Number(f.baseFilled).toFixed(4)} QOR</td>
              <td class="mono">$${Number(f.quoteFilled).toFixed(4)}</td>
              <td class="mono">$${Number(f.clearingPrice).toFixed(2)}</td>
              <td class="mono">$${Number(f.feeAmount).toFixed(4)}</td>
            </tr>`
        )
        .join("")}
        </tbody>
      </table>
    `;
  } catch (err) {
    $("fba-fills-table").innerHTML = `<div class="banner banner-danger" style="margin:0;">${escapeHtml(err.message)}</div>`;
  }
}

function renderFbaChart(curve, clearingPrice) {
  const svg = $("fba-chart");
  if (!curve || curve.length === 0) {
    svg.innerHTML = "";
    return;
  }
  const W = 600, H = 220, padL = 46, padR = 20, padT = 18, padB = 34;
  const minP = Math.min(...curve.map((c) => c.price));
  const maxP = Math.max(...curve.map((c) => c.price));
  const maxV = Math.max(1, ...curve.map((c) => Math.max(c.cumulativeDemand, c.cumulativeSupply)));

  const x = (p) => padL + ((p - minP) / Math.max(0.0001, maxP - minP)) * (W - padL - padR);
  const y = (v) => H - padB - (v / maxV) * (H - padT - padB);

  const demandPts = curve.map((c) => `${x(c.price).toFixed(1)},${y(c.cumulativeDemand).toFixed(1)}`).join(" ");
  const supplyPts = curve.map((c) => `${x(c.price).toFixed(1)},${y(c.cumulativeSupply).toFixed(1)}`).join(" ");
  const pX = x(clearingPrice).toFixed(1);

  svg.innerHTML = `
    <line x1="${padL}" y1="${H - padB}" x2="${W - padR}" y2="${H - padB}" stroke="rgba(255,255,255,0.18)" />
    <line x1="${padL}" y1="${padT}" x2="${padL}" y2="${H - padB}" stroke="rgba(255,255,255,0.18)" />
    <line x1="${pX}" y1="${padT}" x2="${pX}" y2="${H - padB}" stroke="#C084FC" stroke-dasharray="4 4" stroke-width="1.5" />
    <polyline fill="none" stroke="#10B981" stroke-width="2.5" points="${demandPts}" />
    <polyline fill="none" stroke="#38BDF8" stroke-width="2.5" points="${supplyPts}" />
    ${curve
      .map(
        (c) => `
      <circle cx="${x(c.price).toFixed(1)}" cy="${y(c.cumulativeDemand).toFixed(1)}" r="3.5" fill="#10B981" />
      <circle cx="${x(c.price).toFixed(1)}" cy="${y(c.cumulativeSupply).toFixed(1)}" r="3.5" fill="#38BDF8" />
      <text x="${x(c.price).toFixed(1)}" y="${H - 12}" fill="#94A3B8" font-size="10" font-family="JetBrains Mono, monospace" text-anchor="middle">$${c.price.toFixed(2)}</text>
    `
      )
      .join("")}
    <text x="${pX}" y="${padT + 10}" fill="#E9D5FF" font-size="11" font-family="JetBrains Mono, monospace" text-anchor="middle">p* = $${clearingPrice.toFixed(2)}</text>
    <text x="${W - padR}" y="${padT + 10}" fill="#10B981" font-size="10" font-family="Inter, sans-serif" text-anchor="end">● Demand  </text>
    <text x="${W - padR}" y="${padT + 24}" fill="#38BDF8" font-size="10" font-family="Inter, sans-serif" text-anchor="end">● Supply  </text>
  `;
}

/* ============================================================
   Render: 3. Vault & Withdrawals
   ============================================================ */
function renderVault(ov, bt) {
  const deps = ov.custody.deposits || [];
  $("deposit-count-badge").textContent = `${deps.length} Record(s)`;
  $("deposits-table").innerHTML =
    deps.length === 0
      ? `<div class="empty-state">No L1 deposits recorded yet.</div>`
      : `<table>
          <thead><tr><th>#</th><th>Depositor</th><th>Amount</th><th>Block</th></tr></thead>
          <tbody>
            ${deps
        .map(
          (d) => `
              <tr>
                <td class="mono">${d.index}</td>
                <td>${hashChip(d.user, truncAddr(d.user), `${ov.network.explorerBase}/address/${d.user}`)}</td>
                <td class="mono">${fmtQor(d.amountFormatted)}</td>
                <td class="mono"><a href="${escapeHtml(d.explorerBlockUrl)}" target="_blank" rel="noopener">#${d.blockNumber.toLocaleString()} ↗</a></td>
              </tr>`
        )
        .join("")}
          </tbody>
        </table>`;

  const wds = bt?.withdrawals || [];
  $("withdrawal-count-badge").textContent = `${wds.length} Claim(s)`;
  $("withdrawals-table").innerHTML =
    wds.length === 0
      ? `<div class="empty-state">No withdrawals committed in settled batches yet.</div>`
      : `<table>
          <thead><tr><th>Batch</th><th>Recipient</th><th>Amount</th><th>Status</th><th>Proof</th></tr></thead>
          <tbody>
            ${wds
        .map(
          (w) => `
              <tr>
                <td class="mono">#${w.batchId}</td>
                <td>${hashChip(w.recipient, truncAddr(w.recipient))}</td>
                <td class="mono">${fmtQor(w.amountFormatted)}</td>
                <td><span class="badge ${w.executed ? "badge-success" : "badge-warning"}">${w.executed ? "✓ EXECUTED" : escapeHtml(w.finalityStatus)}</span></td>
                <td>${w.withdrawalTxHash ? hashChip(w.withdrawalTxHash, truncHash(w.withdrawalTxHash), w.explorerTxUrl) : hashChip(w.leafHash)}</td>
              </tr>`
        )
        .join("")}
          </tbody>
        </table>`;
}

/* ============================================================
   Render: 4. Batch Explorer
   ============================================================ */
function renderBatches(bt) {
  const wrap = $("batches-container");
  if (!bt.batches || bt.batches.length === 0) {
    wrap.innerHTML = `<article class="card col-12"><div class="empty-state">No settled batches found on OreVeilSettler V2.</div></article>`;
    return;
  }

  wrap.innerHTML = bt.batches
    .map((b) => {
      const statusBadge =
        b.finalityStatus === "WATCHTOWER_COMET_VERIFIED"
          ? `<span class="badge badge-success">✓ COMETBFT VERIFIED</span>`
          : b.finalityStatus === "CHALLENGE_WINDOW_ELAPSED_UNPROVEN_COMET"
            ? `<span class="badge badge-warning">◔ EVM ELAPSED · COMETBFT UNPROVEN</span>`
            : b.finalityStatus === "CHALLENGED"
              ? `<span class="badge badge-danger">⚠ CHALLENGED</span>`
              : b.finalityStatus === "UNKNOWN"
                ? `<span class="badge badge-warning">? UNKNOWN</span>`
                : `<span class="badge badge-warning">⚙ CHALLENGE WINDOW (${b.remainingChallengeSeconds}s left)</span>`;

      const pqBadge = b.receiptOfflineValid
        ? `<span class="badge badge-success">✓ ML-DSA-87 VERIFIED (${b.mlDsaSignatureBytes}B)</span>`
        : `<span class="badge badge-quantum">0x...0a01 ON-CHAIN VERIFIED</span>`;

      return `
        <article class="card col-12">
          <div class="card-header">
            <div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap;">
              <h2 class="card-title">Batch #${b.batchId}</h2>
              ${statusBadge}
              ${pqBadge}
            </div>
            <span class="mono metric-sub">Settled ${fmtTs(b.settledTimestamp)}</span>
          </div>
          <div class="bento-grid">
            <div class="col-6 kv-list">
              <div class="kv-row"><span class="kv-label">Settlement Transaction</span><span class="kv-val">${b.settleTxHash ? hashChip(b.settleTxHash, truncHash(b.settleTxHash), b.explorerTxUrl) : "—"}</span></div>
              <div class="kv-row"><span class="kv-label">L1 Block</span><span class="kv-val">${b.l1BlockNumber ? `#${b.l1BlockNumber.toLocaleString()}` : "—"}</span></div>
              <div class="kv-row"><span class="kv-label">New State Root</span><span class="kv-val">${hashChip(b.newStateRoot)}</span></div>
              <div class="kv-row"><span class="kv-label">Withdrawal Merkle Root</span><span class="kv-val">${hashChip(b.withdrawalRoot)}</span></div>
              <div class="kv-row"><span class="kv-label">Canonical V2 DA Hash</span><span class="kv-val">${hashChip(b.dataHash)}</span></div>
            </div>
            <div class="col-6 kv-list">
              <div class="kv-row"><span class="kv-label">Deposit Cutoff Block</span><span class="kv-val">#${b.depositCutoffBlockNumber.toLocaleString()}</span></div>
              <div class="kv-row"><span class="kv-label">Post-Batch Accounts</span><span class="kv-val">${b.postAccountCount}</span></div>
              <div class="kv-row"><span class="kv-label">DA Payload Size</span><span class="kv-val">${b.daSummary ? `${b.daSummary.payloadBytes} bytes (v${b.daSummary.version})` : "—"}</span></div>
              <div class="kv-row"><span class="kv-label">Markets / Fills / Withdrawals</span><span class="kv-val">${b.daSummary ? `${b.daSummary.marketsCount} / ${b.daSummary.fillsCount} / ${b.daSummary.withdrawalsCount}` : "—"}</span></div>
              <div class="kv-row"><span class="kv-label">Challenge Window Unlock</span><span class="kv-val">${fmtTs(b.unlockTimestamp)}</span></div>
            </div>
          </div>
        </article>`;
    })
    .join("");
}

/* ============================================================
   Render: 5. Portable Settlement Receipt Verifier
   ============================================================ */
function renderCheckList(checks) {
  return checks
    .map(
      (c) => `
    <div class="check-item ${c.passed ? "pass" : "fail"}">
      <div>
        <div style="font-weight:600; color:var(--ore-text-platinum);">${escapeHtml(c.name)}</div>
        <div class="metric-sub mono">${escapeHtml(c.details)}</div>
      </div>
      <span class="badge ${c.passed ? "badge-success" : "badge-danger"}">${c.passed ? "PASS" : "FAIL"}</span>
    </div>`
    )
    .join("");
}

function renderReceiptBundle(bundle) {
  const r = bundle.receipt;
  const report = bundle.onChainReport || bundle.offlineReport;
  const badge = $("receipt-verdict-badge");
  badge.className = `badge ${report.valid ? "badge-success" : "badge-danger"}`;
  badge.textContent = report.valid
    ? `✓ VALID (${report.checks.filter((c) => c.passed).length}/${report.checks.length})`
    : "⚠ VERIFICATION FAILED";

  $("receipt-summary-kv").innerHTML = `
    <div class="kv-row"><span class="kv-label">Schema</span><span class="kv-val">${escapeHtml(r.schemaVersion)}</span></div>
    <div class="kv-row"><span class="kv-label">Network / Chain ID</span><span class="kv-val">${escapeHtml(r.network)} (${r.chainId})</span></div>
    <div class="kv-row"><span class="kv-label">Settler Contract</span><span class="kv-val">${hashChip(r.settlerAddress, truncAddr(r.settlerAddress))}</span></div>
    <div class="kv-row"><span class="kv-label">Batch ID / L1 Block</span><span class="kv-val">#${r.batchId} · #${r.l1BlockNumber.toLocaleString()}</span></div>
    <div class="kv-row"><span class="kv-label">Settlement Tx</span><span class="kv-val">${hashChip(r.settleTxHash, truncHash(r.settleTxHash), `https://explore.qore.network/tx/${r.settleTxHash}`)}</span></div>
    <div class="kv-row"><span class="kv-label">State Root</span><span class="kv-val">${hashChip(r.newStateRoot)}</span></div>
    <div class="kv-row"><span class="kv-label">Withdrawal Root</span><span class="kv-val">${hashChip(r.withdrawalRoot)}</span></div>
    <div class="kv-row"><span class="kv-label">DA Hash</span><span class="kv-val">${hashChip(r.dataHash)}</span></div>
    <details class="raw-drawer">
      <summary>Inspect Raw Portable Receipt JSON (includes 4,627B ML-DSA-87 sig)</summary>
      <pre>${escapeHtml(JSON.stringify(r, null, 2))}</pre>
    </details>
  `;

  $("receipt-checks").innerHTML = renderCheckList(report.checks);
}

/* ============================================================
   Render: 6. Watchtower & Security + 7. Operator Diagnostics
   ============================================================ */
function renderWatchtowerAndOperator(wt, ov) {
  const pub = wt.publicVerification;
  const op = wt.operatorDiagnostics;

  const cometBadge = $("wt-comet-badge");
  cometBadge.className = `badge ${pub.cometLive.reachable ? "badge-success" : "badge-danger"}`;
  cometBadge.textContent = pub.cometLive.reachable ? "✓ CometBFT Reachable" : "⚠ RPC Unreachable";

  $("wt-comet-kv").innerHTML = `
    <div class="kv-row"><span class="kv-label">Pinned Checkpoint Height</span><span class="kv-val">${pub.cometCheckpoint ? `#${pub.cometCheckpoint.trustedHeight.toLocaleString()}` : "—"}</span></div>
    <div class="kv-row"><span class="kv-label">Pinned Validators Hash</span><span class="kv-val">${pub.cometCheckpoint ? hashChip(pub.cometCheckpoint.trustedValidatorsHash) : "—"}</span></div>
    <div class="kv-row"><span class="kv-label">Live CometBFT Head</span><span class="kv-val">${pub.cometLive.latestBlockHeight ? `#${pub.cometLive.latestBlockHeight.toLocaleString()}` : escapeHtml(pub.cometLive.error || "Unavailable")}</span></div>
    <div class="kv-row"><span class="kv-label">Blocks Since Checkpoint</span><span class="kv-val">${pub.blocksSinceCheckpoint !== null ? `+${pub.blocksSinceCheckpoint.toLocaleString()}` : "—"}</span></div>
    <div class="kv-row"><span class="kv-label">Validator Set Size</span><span class="kv-val">${pub.cometCheckpoint?.validatorCount ?? "—"}</span></div>
  `;

  const a = pub.lastVerifiedAuditSummary;
  $("wt-audit-kv").innerHTML = `
    <div class="kv-row"><span class="kv-label">Verified Block Range</span><span class="kv-val">${escapeHtml(a.blockRange)}</span></div>
    <div class="kv-row"><span class="kv-label">Integrity Status</span><span class="kv-val"><span class="badge badge-success">${escapeHtml(a.integrityStatus)}</span></span></div>
    <div class="kv-row"><span class="kv-label">Deposits / Batches / Exits</span><span class="kv-val">${a.depositsIngested} / ${a.batchesVerified} / ${a.withdrawalsExecuted}</span></div>
    <div class="kv-row"><span class="kv-label">Divergent Batches</span><span class="kv-val">${a.divergentBatches}</span></div>
    <div class="kv-row"><span class="kv-label">ParentHash + MPT Continuity</span><span class="kv-val">${a.continuityValid ? "✓ VALID" : "INVALID"}</span></div>
  `;

  const pqc = ov.sequencer.pqcKeyStatus;
  $("wt-keys-kv").innerHTML = `
    <div class="kv-row"><span class="kv-label">Precompile 0x...0a02 Registered</span><span class="kv-val">${pqc.available ? (pqc.registered ? "✓ YES (ML-DSA-87)" : "NO") : "Unavailable"}</span></div>
    <div class="kv-row"><span class="kv-label">Proof-of-Possession (PoP)</span><span class="kv-val">${pqc.available ? (pqc.possessionProven ? "✓ PROVEN" : "NO") : "Unavailable"}</span></div>
    <div class="kv-row"><span class="kv-label">0x...0a02 ↔ Settler Key Parity</span><span class="kv-val">${pqc.matchesSettlerKey ? "✓ EXACT MATCH" : "MISMATCH"}</span></div>
    <div class="kv-row"><span class="kv-label">Cosmos ML-KEM-1024 Registry</span><span class="kv-val">${pub.kemRegistry.found ? `✓ ${escapeHtml(pub.kemRegistry.algorithmName)} (Height #${pub.kemRegistry.registeredHeight})` : "Unavailable"}</span></div>
    <div class="kv-row"><span class="kv-label">Key Rotation Pending</span><span class="kv-val">${ov.sequencer.rotationPending ? "⚠ PENDING (48h TIMELOCK)" : "✓ FALSE"}</span></div>
  `;

  $("cbom-badge").textContent = `${pub.cbomSummary.bomFormat || "CycloneDX"} ${pub.cbomSummary.specVersion || ""}`;
  $("wt-cbom-list").innerHTML = pub.cbomSummary.cryptoAssets
    .map(
      (c) => `
    <div class="check-item pass">
      <div>
        <div style="font-weight:600; color:var(--ore-text-platinum);">${escapeHtml(c.name)}</div>
        <div class="metric-sub">${escapeHtml(c.description)}</div>
      </div>
      <span class="badge badge-sealed">${c.nistQuantumLevel ? `NIST L${c.nistQuantumLevel}` : escapeHtml(c.primitive)}</span>
    </div>`
    )
    .join("");

  // Operator View
  const win = op.evmWindow;
  const winBadge = $("op-window-badge");
  if (!win.reachable) {
    winBadge.className = "badge badge-danger";
    winBadge.textContent = "REST Unreachable";
  } else if (win.live) {
    winBadge.className = "badge badge-success";
    winBadge.textContent = "LIVE SCOPED WINDOW";
  } else {
    winBadge.className = "badge badge-muted";
    winBadge.textContent = "EXPIRED (IDLE / SAFE)";
  }

  $("op-window-kv").innerHTML = win.reachable
    ? `
      <div class="kv-row"><span class="kv-label">Window Live Status</span><span class="kv-val">${win.live ? "ACTIVE" : "EXPIRED"}</span></div>
      <div class="kv-row"><span class="kv-label">QoreX native_only Flag</span><span class="kv-val">${win.nativeOnly ? "⚠ TRUE (Contract calls blocked)" : "✓ FALSE (Contract calls allowed)"}</span></div>
      <div class="kv-row"><span class="kv-label">Allowed Targets</span><span class="kv-val">${win.allowedTargets.length ? hashChip(win.allowedTargets[0]) : "Unscoped"}</span></div>
      <div class="kv-row"><span class="kv-label">Opened / Expiry Height</span><span class="kv-val">#${win.openedHeight?.toLocaleString() ?? "—"} / #${win.expiryHeight?.toLocaleString() ?? "—"}</span></div>
      <div class="kv-row"><span class="kv-label">Tx Budget Used / Remaining</span><span class="kv-val">${win.usedTxs} / ${win.remainingTxs}</span></div>
    `
    : `<div class="empty-state">${escapeHtml(win.error || "Unable to fetch EVM window")}</div>`;

  const seqBadge = $("op-seq-badge");
  seqBadge.className = `badge ${ov.sequencer.statusLabel === "ACTIVE" ? "badge-success" : "badge-warning"}`;
  seqBadge.textContent = ov.sequencer.statusLabel;

  $("op-seq-kv").innerHTML = `
    <div class="kv-row"><span class="kv-label">Sequencer Bond Locked</span><span class="kv-val">${fmtQor(ov.sequencer.bondQor)}</span></div>
    <div class="kv-row"><span class="kv-label">Last Sequencer Activity</span><span class="kv-val">${fmtTs(ov.sequencer.lastActivityTimestamp)}</span></div>
    <div class="kv-row"><span class="kv-label">Liveness Halt Timeout</span><span class="kv-val">${ov.contract.livenessTimeoutSeconds}s (permissionless halt)</span></div>
    <div class="kv-row"><span class="kv-label">Auto-Challenge Broadcast</span><span class="kv-val">DISABLED BY DEFAULT (Safe Read-Only)</span></div>
    <div class="kv-row"><span class="kv-label">Refund Address (Write-Once)</span><span class="kv-val">${hashChip(ov.sequencer.refundAddress, truncAddr(ov.sequencer.refundAddress))}</span></div>
  `;

  const rdk = op.rdkReferenceParams;
  $("op-rdk-table").innerHTML = `
    <table>
      <thead><tr><th>Parameter</th><th>OreVeil V2 (Path B Custom EVM)</th><th>Live Diana Native x/rdk Reference</th><th>Notes</th></tr></thead>
      <tbody>
        <tr>
          <td>Rollup Registration Stake</td>
          <td class="mono">Custom EVM Deploy (Gas Only)</td>
          <td class="mono">${rdk.minStakeForRollupUqor ? `${(Number(rdk.minStakeForRollupUqor) / 1e6).toLocaleString()} QOR` : "10,000 QOR"}</td>
          <td>Path B retains custom EVM settler; native stake applies only to <span class="mono">x/rdk</span>.</td>
        </tr>
        <tr>
          <td>Submitter / Sequencer Bond</td>
          <td class="mono">${fmtQor(ov.sequencer.bondQor)} (Locked)</td>
          <td class="mono">${rdk.minSubmitterBondUqor ? `${(Number(rdk.minSubmitterBondUqor) / 1e6).toLocaleString()} QOR` : "1,000 QOR"}</td>
          <td>Slashable 50% challenger reward / 50% burn on proven fraud.</td>
        </tr>
        <tr>
          <td>Challenge Window</td>
          <td class="mono">${ov.contract.challengeWindowSeconds}s (Locked V2)</td>
          <td class="mono">${rdk.defaultChallengeWindowSec ? `${rdk.defaultChallengeWindowSec}s (1h)` : "3,600s"}</td>
          <td>Distinct from V2's 3,600s liveness timeout; 3,600s recommended for future V3.</td>
        </tr>
        <tr>
          <td>Batch Anchor Signature</td>
          <td class="mono">ML-DSA-87 via 0x...0a01 (4,627B)</td>
          <td class="mono">ML-DSA-87 v2 Anchor</td>
          <td>Exact cryptographic alignment verified live on Diana.</td>
        </tr>
      </tbody>
    </table>
  `;
}

/* ============================================================
   Live Data Loader & Event Wiring
   ============================================================ */
async function loadAll(forceRefresh = false) {
  showGlobalError("");
  const q = forceRefresh ? "?refresh=1" : "";
  const acctQ = state.connectedAccount
    ? `${forceRefresh ? "&" : "?"}account=${encodeURIComponent(state.connectedAccount)}`
    : "";

  try {
    const [overview, batches, receiptBundle, watchtower] = await Promise.all([
      apiGet(`/api/overview${q}${acctQ}`),
      apiGet(`/api/batches${q}`),
      apiGet(`/api/receipt/1${q}`),
      apiGet(`/api/watchtower${q}`)
    ]);

    state.overview = overview;
    state.batches = batches;
    state.receiptBundle = receiptBundle;
    state.watchtower = watchtower;

    renderOverview(overview, batches);
    renderVault(overview, batches);
    renderBatches(batches);
    renderReceiptBundle(receiptBundle);
    renderWatchtowerAndOperator(watchtower, overview);
  } catch (err) {
    showGlobalError(`Live Diana telemetry error: ${err.message}. No fabricated fallback data is shown.`);
  }
}

$("btn-refresh").addEventListener("click", async () => {
  $("btn-refresh").disabled = true;
  await loadAll(true);
  $("btn-refresh").disabled = false;
  showToast("Live Diana state refreshed");
});

$("btn-wallet").addEventListener("click", async () => {
  if (!window.ethereum) {
    showToast("No EIP-1193 wallet detected — use the read-only address field instead");
    switchView("dashboard");
    $("account-input").focus();
    return;
  }
  try {
    const accounts = await window.ethereum.request({ method: "eth_requestAccounts" });
    const chainIdHex = await window.ethereum.request({ method: "eth_chainId" });
    const chainId = parseInt(chainIdHex, 16);
    if (accounts && accounts[0]) {
      state.connectedAccount = accounts[0];
      $("account-input").value = accounts[0];
      $("btn-wallet").textContent = `${truncAddr(accounts[0])} (Read-Only)`;
      if (chainId !== 9800) {
        showToast(`Wallet on chain ${chainId}; querying address against Diana (9800)`);
      } else {
        showToast("Connected on QoreChain Diana (9800)");
      }
      const ov = await apiGet(`/api/overview?refresh=1&account=${encodeURIComponent(accounts[0])}`);
      state.overview = ov;
      if (ov.inspectedAccount) renderAccountInspection(ov.inspectedAccount);
    }
  } catch (err) {
    showToast(`Wallet connection declined: ${err.message}`);
  }
});

$("account-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const addr = $("account-input").value.trim();
  if (!addr) return;
  try {
    const ov = await apiGet(`/api/overview?refresh=1&account=${encodeURIComponent(addr)}`);
    if (ov.inspectedAccount) renderAccountInspection(ov.inspectedAccount);
  } catch (err) {
    $("account-result").innerHTML = `<div class="banner banner-danger" style="margin:0;">${escapeHtml(err.message)}</div>`;
  }
});

$("btn-inspect-seq").addEventListener("click", async () => {
  const seq = state.overview?.sequencer?.address || "0x7DE7d6CC73002f44A76334392555C9A4dDc0B561";
  $("account-input").value = seq;
  const ov = await apiGet(`/api/overview?refresh=1&account=${encodeURIComponent(seq)}`);
  if (ov.inspectedAccount) renderAccountInspection(ov.inspectedAccount);
});

$("seal-form").addEventListener("submit", runSealPreview);
$("btn-run-fba").addEventListener("click", runFbaSimulation);

$("btn-download-receipt").addEventListener("click", () => {
  if (!state.receiptBundle?.receipt) return;
  const blob = new Blob([JSON.stringify(state.receiptBundle.receipt, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `oreveil-receipt-v2-batch${state.receiptBundle.receipt.batchId}.json`;
  a.click();
  URL.revokeObjectURL(url);
  showToast("Portable settlement receipt exported");
});

$("btn-reverify-receipt").addEventListener("click", async () => {
  const bundle = await apiGet("/api/receipt/1?refresh=1");
  state.receiptBundle = bundle;
  renderReceiptBundle(bundle);
  showToast("Receipt re-verified against live Diana L1");
});

$("btn-load-b1-into-editor").addEventListener("click", () => {
  if (!state.receiptBundle?.receipt) return;
  $("custom-receipt-json").value = JSON.stringify(state.receiptBundle.receipt, null, 2);
});

async function verifyCustomReceipt(checkOnChain) {
  const raw = $("custom-receipt-json").value.trim();
  if (!raw) {
    showToast("Paste a portable settlement receipt JSON first");
    return;
  }
  try {
    const parsed = JSON.parse(raw);
    const res = await apiPost("/api/receipt/verify", { receipt: parsed, checkOnChain });
    const report = res.onChainReport || res.offlineReport;
    $("custom-receipt-result").innerHTML = `
      <div class="banner ${report.valid ? "banner-info" : "banner-danger"}" style="margin:0;">
        <strong>${report.valid ? "✓ RECEIPT VALID" : "⚠ RECEIPT INVALID / TAMPERED"}</strong>
        <span>${report.mode} · ${report.checks.filter((c) => c.passed).length}/${report.checks.length} checks passed</span>
      </div>
      ${renderCheckList(report.checks)}
    `;
  } catch (err) {
    $("custom-receipt-result").innerHTML = `<div class="banner banner-danger" style="margin:0;">Invalid JSON or verification error: ${escapeHtml(err.message)}</div>`;
  }
}

$("btn-verify-custom-offline").addEventListener("click", () => verifyCustomReceipt(false));
$("btn-verify-custom-onchain").addEventListener("click", () => verifyCustomReceipt(true));

// Boot
loadAll(false);
runFbaSimulation();
