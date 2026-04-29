// settings.js — Options/Settings page logic

document.addEventListener('DOMContentLoaded', async () => {
  // ─── Load Settings ───────────────────────────────────────────────────────────
  const { settings } = await msg({ type: 'GET_SETTINGS' });
  const { searchHistory } = await msg({ type: 'GET_SEARCH_HISTORY' });

  document.getElementById('api-key').value = settings.apiKey || '';
  document.getElementById('toggle-enabled').checked = settings.enabled !== false;
  document.getElementById('toggle-notifications').checked = settings.notifications !== false;
  document.getElementById('toggle-autoblock').checked = settings.autoBlock === true;

  renderReports(searchHistory);

  // ─── Save Settings ───────────────────────────────────────────────────────────
  document.getElementById('save-btn').addEventListener('click', async () => {
    const newSettings = {
      apiKey: document.getElementById('api-key').value.trim(),
      enabled: document.getElementById('toggle-enabled').checked,
      notifications: document.getElementById('toggle-notifications').checked,
      autoBlock: document.getElementById('toggle-autoblock').checked
    };
    await msg({ type: 'SAVE_SETTINGS', settings: newSettings });
    showToast();
  });

  // ─── Clear Reports ────────────────────────────────────────────────────────────
  document.getElementById('clear-btn').addEventListener('click', async () => {
    if (!confirm('Clear all scan reports?')) return;
    await msg({ type: 'CLEAR_REPORTS' });
    await msg({ type: 'CLEAR_SEARCH_HISTORY' });
    renderReports([]);
  });

  // ─── Export JSON ──────────────────────────────────────────────────────────────
  document.getElementById('export-btn').addEventListener('click', async () => {
    const { searchHistory: latest } = await msg({ type: 'GET_SEARCH_HISTORY' });
    const blob = new Blob([buildVisualReport(latest)], { type: 'text/html' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `kavacha-activity-report-${Date.now()}.html`;
    a.click();
    URL.revokeObjectURL(url);
  });
});

// ─── Render Reports Table ─────────────────────────────────────────────────────
function renderReports(reports) {
  const tbody = document.getElementById('reports-body');

  if (!reports || reports.length === 0) {
    tbody.innerHTML = '<tr><td colspan="5" class="empty-msg">No reports yet</td></tr>';
    return;
  }

  tbody.innerHTML = reports.slice(0, 50).map(r => {
    const badgeClass = r.status === 'SAFE' ? 'badge-safe' : r.status === 'SUSPICIOUS' ? 'badge-suspicious' : 'badge-dangerous';
    const target = escapeHtml(r.label || r.domain || r.title || r.url || '—');
    const time = escapeHtml(r.searchedAt ? new Date(r.searchedAt).toLocaleString() : (r.savedAt ? new Date(r.savedAt).toLocaleString() : '—'));
    const short = target.length > 28 ? target.substring(0, 28) + '...' : target;
    const score = Number.isFinite(r.score) ? r.score : 0;
    const source = escapeHtml(r.source || 'scan');
    const status = escapeHtml(r.status || 'UNKNOWN');

    return `
      <tr>
        <td><span class="badge ${badgeClass}">${status}</span></td>
        <td title="${escapeHtml(r.url || target)}">${short}</td>
        <td>${score}/100</td>
        <td>${source}</td>
        <td>${time}</td>
      </tr>
    `;
  }).join('');
}

// ─── Toast ────────────────────────────────────────────────────────────────────
function showToast() {
  const toast = document.getElementById('save-toast');
  toast.classList.add('show');
  setTimeout(() => toast.classList.remove('show'), 2500);
}

// ─── Messaging ────────────────────────────────────────────────────────────────
function msg(message) {
  return new Promise(resolve => {
    chrome.runtime.sendMessage(message, response => resolve(response || {}));
  });
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function buildVisualReport(entries) {
  const list = Array.isArray(entries) ? entries : [];
  const activity = list.filter(item => item && item.source === 'activity');
  const safeCount = activity.filter(item => item.status === 'SAFE').length;
  const suspiciousCount = activity.filter(item => item.status === 'SUSPICIOUS').length;
  const dangerousCount = activity.filter(item => item.status === 'DANGEROUS').length;
  const totalCount = activity.length;
  const manualCount = list.filter(item => item && item.source === 'manual').length;
  const averageScore = totalCount ? Math.round(activity.reduce((sum, item) => sum + (Number(item.score) || 0), 0) / totalCount) : 0;
  const generatedAt = new Date().toLocaleString();
  const pieChart = buildPieChart([
    { label: 'Safe', value: safeCount, color: '#22c55e' },
    { label: 'Suspicious', value: suspiciousCount, color: '#f59e0b' },
    { label: 'Dangerous', value: dangerousCount, color: '#ef4444' }
  ]);
  const barChart = buildBarChart([
    { label: 'Safe', value: safeCount, color: '#22c55e' },
    { label: 'Suspicious', value: suspiciousCount, color: '#f59e0b' },
    { label: 'Dangerous', value: dangerousCount, color: '#ef4444' },
    { label: 'Manual', value: manualCount, color: '#38bdf8' }
  ]);
  const tableRows = list.slice(0, 100).map((item) => {
    const target = escapeHtml(item.label || item.domain || item.title || item.url || '—');
    const status = escapeHtml(item.status || 'UNKNOWN');
    const source = escapeHtml(item.source || 'scan');
    const score = Number.isFinite(item.score) ? item.score : 0;
    const time = escapeHtml(item.searchedAt ? new Date(item.searchedAt).toLocaleString() : '—');
    const url = escapeHtml(item.url || '—');
    const badgeClass = status === 'SAFE' ? 'safe' : status === 'SUSPICIOUS' ? 'suspicious' : 'dangerous';
    return `
      <tr>
        <td><span class="badge ${badgeClass}">${status}</span></td>
        <td>${target}</td>
        <td>${score}/100</td>
        <td>${source}</td>
        <td>${time}</td>
        <td class="url-cell">${url}</td>
      </tr>
    `;
  }).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Kavacha Activity Report</title>
  <style>
    body { margin: 0; padding: 32px; background: #07111d; color: #e5eefb; font-family: "Segoe UI", Arial, sans-serif; }
    .page { max-width: 1100px; margin: 0 auto; }
    .header { display: flex; justify-content: space-between; align-items: end; gap: 24px; margin-bottom: 24px; }
    .title { font-size: 34px; font-weight: 800; color: #fff; margin: 0; }
    .sub { color: #8fb4d8; margin-top: 6px; font-size: 14px; }
    .stamp { text-align: right; color: #93a8c2; font-size: 13px; }
    .cards { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 12px; margin-bottom: 24px; }
    .card { background: #0c1828; border: 1px solid #1b314a; border-radius: 14px; padding: 16px; }
    .card-label { font-size: 12px; text-transform: uppercase; letter-spacing: 0.08em; color: #7f97b3; }
    .card-value { font-size: 28px; font-weight: 800; color: #fff; margin-top: 8px; }
    .layout { display: grid; grid-template-columns: 1.05fr 0.95fr; gap: 18px; margin-bottom: 24px; }
    .panel { background: #0c1828; border: 1px solid #1b314a; border-radius: 16px; padding: 18px; }
    .panel h2 { margin: 0 0 14px; font-size: 16px; color: #fff; }
    .legend { display: flex; flex-wrap: wrap; gap: 12px; margin-top: 10px; }
    .legend-item { display: flex; align-items: center; gap: 8px; font-size: 13px; color: #c2d3e7; }
    .legend-swatch { width: 10px; height: 10px; border-radius: 50%; }
    .notes { color: #b0c4db; font-size: 14px; line-height: 1.6; }
    table { width: 100%; border-collapse: collapse; overflow: hidden; background: #0c1828; border: 1px solid #1b314a; border-radius: 16px; }
    th, td { padding: 12px 10px; text-align: left; border-bottom: 1px solid #183049; font-size: 13px; }
    th { color: #87a2bf; font-size: 12px; text-transform: uppercase; letter-spacing: 0.08em; background: #0f1d2f; }
    tr:last-child td { border-bottom: none; }
    .badge { display: inline-block; border-radius: 999px; padding: 4px 8px; font-size: 11px; font-weight: 700; }
    .badge.safe { background: rgba(34,197,94,0.18); color: #4ade80; }
    .badge.suspicious { background: rgba(245,158,11,0.18); color: #fbbf24; }
    .badge.dangerous { background: rgba(239,68,68,0.18); color: #f87171; }
    .url-cell { color: #89a4c2; word-break: break-all; }
    .empty { padding: 32px; text-align: center; color: #89a4c2; background: #0c1828; border: 1px solid #1b314a; border-radius: 16px; }
  </style>
</head>
<body>
  <div class="page">
    <div class="header">
      <div>
        <h1 class="title">Kavacha Activity Report</h1>
        <div class="sub">Threat monitoring summary with visuals and recent scan activity</div>
      </div>
      <div class="stamp">
        <div>Generated</div>
        <div>${escapeHtml(generatedAt)}</div>
      </div>
    </div>

    <div class="cards">
      <div class="card"><div class="card-label">Visited</div><div class="card-value">${totalCount}</div></div>
      <div class="card"><div class="card-label">Safe</div><div class="card-value">${safeCount}</div></div>
      <div class="card"><div class="card-label">Suspicious</div><div class="card-value">${suspiciousCount}</div></div>
      <div class="card"><div class="card-label">Dangerous</div><div class="card-value">${dangerousCount}</div></div>
      <div class="card"><div class="card-label">Avg Risk</div><div class="card-value">${averageScore}</div></div>
    </div>

    <div class="layout">
      <div class="panel">
        <h2>Status Distribution</h2>
        ${pieChart}
        <div class="legend">
          <div class="legend-item"><span class="legend-swatch" style="background:#22c55e"></span>Safe: ${safeCount}</div>
          <div class="legend-item"><span class="legend-swatch" style="background:#f59e0b"></span>Suspicious: ${suspiciousCount}</div>
          <div class="legend-item"><span class="legend-swatch" style="background:#ef4444"></span>Dangerous: ${dangerousCount}</div>
        </div>
      </div>
      <div class="panel">
        <h2>Event Volume</h2>
        ${barChart}
        <div class="notes">
          <div>Total activity visits tracked: ${totalCount}</div>
          <div>Manual scans recorded: ${manualCount}</div>
          <div>Higher dangerous counts indicate more harmful destinations encountered during browsing.</div>
        </div>
      </div>
    </div>

    <div class="panel" style="margin-bottom:14px;">
      <h2>Assessment</h2>
      <div class="notes">
        <div>This report summarizes recent monitored activity captured by Kavacha. Scores are heuristic risk estimates on a 0-100 scale.</div>
        <div>Entries marked dangerous should be reviewed first. Suspicious items merit caution, especially when they involve downloads or sideloaded APK sources.</div>
      </div>
    </div>

    <h2 style="margin: 0 0 12px; font-size: 18px; color: #fff;">Detailed Activity</h2>
    ${tableRows ? `<table>
      <thead>
        <tr>
          <th>Status</th>
          <th>Target</th>
          <th>Score</th>
          <th>Source</th>
          <th>Time</th>
          <th>URL</th>
        </tr>
      </thead>
      <tbody>${tableRows}</tbody>
    </table>` : '<div class="empty">No activity available for this export.</div>'}
  </div>
</body>
</html>`;
}

function buildPieChart(items) {
  const total = items.reduce((sum, item) => sum + item.value, 0);
  if (!total) {
    return '<div class="empty">No chart data available.</div>';
  }

  let cumulative = 0;
  const cx = 110;
  const cy = 110;
  const radius = 84;
  const slices = items.map((item) => {
    const startAngle = (cumulative / total) * Math.PI * 2 - Math.PI / 2;
    cumulative += item.value;
    const endAngle = (cumulative / total) * Math.PI * 2 - Math.PI / 2;
    const x1 = cx + radius * Math.cos(startAngle);
    const y1 = cy + radius * Math.sin(startAngle);
    const x2 = cx + radius * Math.cos(endAngle);
    const y2 = cy + radius * Math.sin(endAngle);
    const largeArc = item.value / total > 0.5 ? 1 : 0;
    return `<path d="M ${cx} ${cy} L ${x1.toFixed(2)} ${y1.toFixed(2)} A ${radius} ${radius} 0 ${largeArc} 1 ${x2.toFixed(2)} ${y2.toFixed(2)} Z" fill="${item.color}"></path>`;
  }).join('');

  return `<svg viewBox="0 0 220 220" width="100%" height="260" aria-label="Status distribution pie chart">
    ${slices}
    <circle cx="${cx}" cy="${cy}" r="40" fill="#0c1828"></circle>
    <text x="${cx}" y="${cy - 2}" fill="#ffffff" font-size="22" font-weight="800" text-anchor="middle">${total}</text>
    <text x="${cx}" y="${cy + 18}" fill="#87a2bf" font-size="11" text-anchor="middle">entries</text>
  </svg>`;
}

function buildBarChart(items) {
  const max = Math.max(...items.map(item => item.value), 1);
  const bars = items.map((item, index) => {
    const height = Math.round((item.value / max) * 140);
    const x = 30 + index * 75;
    const y = 170 - height;
    return `
      <rect x="${x}" y="${y}" width="34" height="${height}" rx="8" fill="${item.color}"></rect>
      <text x="${x + 17}" y="${y - 8}" fill="#d6e5f7" font-size="12" text-anchor="middle">${item.value}</text>
      <text x="${x + 17}" y="194" fill="#87a2bf" font-size="11" text-anchor="middle">${escapeHtml(item.label)}</text>
    `;
  }).join('');

  return `<svg viewBox="0 0 340 210" width="100%" height="240" aria-label="Event volume bar chart">
    <line x1="20" y1="170" x2="320" y2="170" stroke="#28445f" stroke-width="1"></line>
    ${bars}
  </svg>`;
}
