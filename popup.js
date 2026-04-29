// popup.js — Extension popup logic

document.addEventListener('DOMContentLoaded', async () => {
  // ─── Load State ──────────────────────────────────────────────────────────────
  const settings = await msg({ type: 'GET_SETTINGS' }).then(r => r.settings);
  const { searchHistory } = await msg({ type: 'GET_SEARCH_HISTORY' });

  // Toggle
  const toggle = document.getElementById('protection-toggle');
  const statusDot = document.getElementById('status-dot');
  toggle.checked = settings.enabled;
  updateStatusDot(settings.enabled);

  toggle.addEventListener('change', async () => {
    settings.enabled = toggle.checked;
    await msg({ type: 'SAVE_SETTINGS', settings });
    updateStatusDot(toggle.checked);
  });

  function updateStatusDot(enabled) {
    statusDot.className = 'status-dot' + (enabled ? '' : ' off');
  }

  // ─── Stats ────────────────────────────────────────────────────────────────────
  updateActivityStats(searchHistory);

  // ─── Reports List ─────────────────────────────────────────────────────────────
  renderReports(searchHistory);

  function renderReports(list) {
    const container = document.getElementById('reports-list');
    if (!list || list.length === 0) {
      container.innerHTML = '<div class="empty-reports">No activity details yet</div>';
      return;
    }
    container.innerHTML = list.slice(0, 10).map(r => {
      const dotClass = r.status === 'SAFE' ? 'dot-safe' : r.status === 'SUSPICIOUS' ? 'dot-suspicious' : 'dot-dangerous';
      const title = escapeHtml(r.label || r.domain || r.title || r.url?.substring(0, 36) || '—');
      const score = Number.isFinite(r.score) ? r.score : 0;
      const source = r.source === 'activity' ? 'visit' : 'scan';
      const time = r.searchedAt ? new Date(r.searchedAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '';
      const status = escapeHtml((r.status || 'UNKNOWN').toLowerCase());
      const domain = escapeHtml(r.domain || '—');
      const url = escapeHtml(r.url || '');
      return `
        <div class="report-item">
          <div class="report-dot ${dotClass}"></div>
          <div class="report-detail" title="${url}">
            <div class="report-title">${title}</div>
            <div class="report-score">${score}/100</div>
            <div class="report-meta">${status} • ${source} • ${time}</div>
            <div class="report-link">${domain}</div>
          </div>
        </div>
      `;
    }).join('');
  }

  // ─── Search History (shows last 5, stores up to 30) ──────────────────────────
  renderSearchHistory(searchHistory);

  function updateActivityStats(history) {
    const activityEntries = (history || []).filter(h => h.source === 'activity');
    const totalVisited = activityEntries.length;
    const safeVisited = activityEntries.filter(h => h.status === 'SAFE').length;
    const dangerousVisited = activityEntries.filter(h => h.status === 'DANGEROUS').length;
    const suspiciousVisited = activityEntries.filter(h => h.status === 'SUSPICIOUS').length;

    document.getElementById('stat-total').textContent = totalVisited;
    document.getElementById('stat-safe').textContent = safeVisited;
    document.getElementById('stat-danger').textContent = dangerousVisited;
    document.getElementById('stat-warn').textContent = suspiciousVisited;
  }

  function renderSearchHistory(history) {
    const container = document.getElementById('search-history-list');
    if (!container) return;
    if (!history || history.length === 0) {
      container.innerHTML = '<div class="empty-reports">No activity yet</div>';
      return;
    }
    // Display only the 5 most recent
    container.innerHTML = history.slice(0, 5).map(h => {
      const dotClass = h.status === 'SAFE' ? 'dot-safe' : h.status === 'SUSPICIOUS' ? 'dot-suspicious' : 'dot-dangerous';
      const shortUrl = h.domain || h.title || h.url?.substring(0, 38) || '—';
      const time = h.searchedAt ? new Date(h.searchedAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '';
      const label = h.source === 'activity' ? 'visit' : 'scan';
      return `
        <div class="report-item history-item" title="${escapeHtml(h.url || '')}">
          <div class="report-dot ${dotClass}"></div>
          <div class="report-url">${escapeHtml(h.label || h.domain || h.title || h.url?.substring(0, 38) || '—')}</div>
          <div class="report-score" style="font-size:10px;opacity:0.6">${label} ${time}</div>
        </div>
      `;
    }).join('');
  }

  // ─── Manual Scan ──────────────────────────────────────────────────────────────
  const scanInput = document.getElementById('scan-input');
  const scanBtn = document.getElementById('scan-btn');
  const scanningRow = document.getElementById('scanning-row');
  const scanningText = document.getElementById('scanning-text');
  const resultCard = document.getElementById('result-card');

  const scanningTexts = ['Scanning link...', 'Analyzing threat...', 'Checking reputation...', 'Querying database...'];
  let scanTextInterval = null;

  scanBtn.addEventListener('click', async () => {
    const url = scanInput.value.trim();
    if (!url) return;

    // Validate URL
    try { new URL(url); } catch { scanInput.style.borderColor = '#ef4444'; setTimeout(() => scanInput.style.borderColor = '', 1000); return; }

    scanBtn.disabled = true;
    resultCard.style.display = 'none';
    scanningRow.style.display = 'flex';

    let i = 0;
    scanTextInterval = setInterval(() => {
      i = (i + 1) % scanningTexts.length;
      scanningText.textContent = scanningTexts[i];
    }, 600);

    const result = await msg({ type: 'SCAN_URL', url });

    clearInterval(scanTextInterval);
    scanningRow.style.display = 'none';
    scanBtn.disabled = false;

    if (result && result.status) {
      displayResult(result);

      // Save to search history (newest at top, max 30, drop oldest)
      await msg({ type: 'ADD_SEARCH_HISTORY', entry: { url, ...result, source: 'manual' } });

      const { searchHistory: newHistory } = await msg({ type: 'GET_SEARCH_HISTORY' });
      renderReports(newHistory);
      updateActivityStats(newHistory);
      renderSearchHistory(newHistory);
    }
  });

  // Enter key
  scanInput.addEventListener('keydown', e => {
    if (e.key === 'Enter') scanBtn.click();
  });

  function displayResult(result) {
    resultCard.style.display = 'block';
    const statusClass = result.status.toLowerCase();
    resultCard.className = `result-card ${statusClass}`;

    const icons = { SAFE: '✅', SUSPICIOUS: '⚠️', DANGEROUS: '🚨' };
    document.getElementById('rc-icon').textContent = icons[result.status] || '🛡️';

    const statusEl = document.getElementById('rc-status');
    statusEl.textContent = result.status;
    const colors = { SAFE: '#22c55e', SUSPICIOUS: '#f59e0b', DANGEROUS: '#ef4444' };
    statusEl.style.color = colors[result.status];

    document.getElementById('rc-domain').textContent = result.domain || '—';

    const scoreEl = document.getElementById('rc-score');
    scoreEl.textContent = result.score;
    scoreEl.style.color = colors[result.status];

    const reasonsEl = document.getElementById('rc-reasons');
    reasonsEl.innerHTML = '';
    if (result.reasons && result.reasons.length > 0) {
      result.reasons.slice(0, 3).forEach(r => {
        const div = document.createElement('div');
        div.className = `rc-reason ${r.severity || 'medium'}`;
        const icon = document.createElement('span');
        icon.textContent = r.icon || '';
        const text = document.createElement('span');
        text.textContent = r.text || '';
        div.appendChild(icon);
        div.appendChild(text);
        reasonsEl.appendChild(div);
      });
    }
  }

  // ─── Footer buttons ───────────────────────────────────────────────────────────
  document.getElementById('open-settings').addEventListener('click', () => {
    chrome.runtime.openOptionsPage();
  });

  document.getElementById('clear-reports').addEventListener('click', async () => {
    await msg({ type: 'CLEAR_REPORTS' });
    await msg({ type: 'CLEAR_SEARCH_HISTORY' });
    renderReports([]);
    renderSearchHistory([]);
    updateActivityStats([]);
  });
});

// ─── Helpers ──────────────────────────────────────────────────────────────────
function msg(message) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(message, (response) => {
      resolve(response || {});
    });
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
