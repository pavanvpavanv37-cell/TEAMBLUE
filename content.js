// content.js — Kavacha Shield (v2)
// Auto-scans current page on every search navigation
// Shows: toast (safe/suspicious) or full warning page (dangerous)

(function () {
  'use strict';

  // ─── Detect Search Pages ────────────────────────────────────────────────────
  const SEARCH_PATTERNS = [
    /google\.[a-z.]+\/search/,
    /bing\.com\/search/,
    /duckduckgo\.com\/\?q=/,
    /yahoo\.com\/search/,
    /search\.yahoo\.com/,
    /yandex\.[a-z.]+\/search/,
    /ecosia\.org\/search/,
    /brave\.com\/search/,
    /startpage\.com/,
    /ask\.com\/web/
  ];

  function isSearchPage() {
    return SEARCH_PATTERNS.some(p => p.test(window.location.href));
  }

  // ─── Toast Notification ──────────────────────────────────────────────────────
  function injectToastStyles() {
    if (document.getElementById('kavacha-toast-styles')) return;
    const style = document.createElement('style');
    style.id = 'kavacha-toast-styles';
    style.textContent = `
      #kavacha-toast {
        position: fixed;
        top: 20px;
        right: 20px;
        z-index: 2147483647;
        min-width: 280px;
        max-width: 340px;
        border-radius: 16px;
        padding: 14px 18px;
        display: flex;
        align-items: center;
        gap: 12px;
        font-family: 'Syne', sans-serif;
        font-size: 14px;
        font-weight: 700;
        color: #fff;
        box-shadow: 0 8px 32px rgba(0,0,0,0.4), 0 0 0 1px rgba(255,255,255,0.08);
        animation: kavacha-slide-in 0.4s cubic-bezier(0.16,1,0.3,1) forwards;
        cursor: default;
        user-select: none;
        backdrop-filter: blur(12px);
        -webkit-backdrop-filter: blur(12px);
        letter-spacing: 0.01em;
      }
      #kavacha-toast.toast-safe {
        background: rgba(10, 30, 18, 0.95);
        border: 1.5px solid rgba(34,197,94,0.5);
        box-shadow: 0 8px 32px rgba(0,0,0,0.4), 0 0 20px rgba(34,197,94,0.15);
      }
      #kavacha-toast.toast-suspicious {
        background: rgba(30, 20, 5, 0.95);
        border: 1.5px solid rgba(245,158,11,0.5);
        box-shadow: 0 8px 32px rgba(0,0,0,0.4), 0 0 20px rgba(245,158,11,0.2);
      }
      #kavacha-toast.toast-dangerous {
        background: rgba(38, 8, 8, 0.96);
        border: 1.5px solid rgba(239,68,68,0.6);
        box-shadow: 0 8px 32px rgba(0,0,0,0.45), 0 0 24px rgba(239,68,68,0.28);
      }
      #kavacha-toast-icon {
        font-size: 24px;
        flex-shrink: 0;
        filter: drop-shadow(0 0 6px currentColor);
      }
      #kavacha-toast-body {
        flex: 1;
      }
      #kavacha-toast-title {
        font-size: 13px;
        font-weight: 800;
        letter-spacing: 0.05em;
        margin-bottom: 2px;
      }
      .toast-safe #kavacha-toast-title { color: #4ade80; }
      .toast-suspicious #kavacha-toast-title { color: #fbbf24; }
      .toast-dangerous #kavacha-toast-title { color: #f87171; }
      #kavacha-toast-sub {
        font-family: 'JetBrains Mono', monospace;
        font-size: 10px;
        font-weight: 500;
        color: rgba(255,255,255,0.45);
        letter-spacing: 0.04em;
      }
      #kavacha-toast-bar {
        position: absolute;
        bottom: 0;
        left: 0;
        height: 3px;
        border-radius: 0 0 16px 16px;
        animation: kavacha-bar-shrink linear forwards;
      }
      .toast-safe #kavacha-toast-bar { background: linear-gradient(90deg,#22c55e,#4ade80); }
      .toast-suspicious #kavacha-toast-bar { background: linear-gradient(90deg,#f59e0b,#fbbf24); }
      .toast-dangerous #kavacha-toast-bar { background: linear-gradient(90deg,#ef4444,#f87171); }

      @keyframes kavacha-slide-in {
        from { transform: translateX(120%) scale(0.9); opacity: 0; }
        to   { transform: translateX(0)    scale(1);   opacity: 1; }
      }
      @keyframes kavacha-slide-out {
        from { transform: translateX(0);    opacity: 1; }
        to   { transform: translateX(120%); opacity: 0; }
      }
      @keyframes kavacha-bar-shrink {
        from { width: 100%; }
        to   { width: 0%; }
      }

      /* ─── Full danger overlay ─── */
      #kavacha-danger-overlay {
        position: fixed;
        inset: 0;
        z-index: 2147483646;
        background: #060911;
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        font-family: 'Syne', sans-serif;
        color: #fff;
        animation: kavacha-fade-in 0.3s ease;
        overflow-y: auto;
        padding: 40px 20px;
        box-sizing: border-box;
      }
      @keyframes kavacha-fade-in {
        from { opacity: 0; }
        to   { opacity: 1; }
      }
      #kavacha-danger-inner {
        max-width: 560px;
        width: 100%;
        text-align: center;
      }
      #kavacha-danger-pulse {
        font-size: 72px;
        margin-bottom: 16px;
        animation: kavacha-pulse 1.4s ease infinite;
        filter: drop-shadow(0 0 24px rgba(239,68,68,0.8));
      }
      @keyframes kavacha-pulse {
        0%,100% { transform: scale(1);    filter: drop-shadow(0 0 24px rgba(239,68,68,0.8)); }
        50%      { transform: scale(1.08); filter: drop-shadow(0 0 48px rgba(239,68,68,1));   }
      }
      #kavacha-danger-brand {
        font-size: 11px;
        font-weight: 700;
        letter-spacing: 0.35em;
        color: rgba(239,68,68,0.7);
        text-transform: uppercase;
        margin-bottom: 8px;
      }
      #kavacha-danger-heading {
        font-size: 36px;
        font-weight: 800;
        color: #ef4444;
        text-shadow: 0 0 40px rgba(239,68,68,0.6);
        margin-bottom: 8px;
        line-height: 1.1;
        animation: kavacha-pulse-text 1.4s ease infinite;
      }
      @keyframes kavacha-pulse-text {
        0%,100% { text-shadow: 0 0 30px rgba(239,68,68,0.5); }
        50%      { text-shadow: 0 0 60px rgba(239,68,68,1); }
      }
      #kavacha-danger-url {
        font-family: 'JetBrains Mono', monospace;
        font-size: 12px;
        color: rgba(255,255,255,0.35);
        background: rgba(255,255,255,0.05);
        border: 1px solid rgba(255,255,255,0.1);
        border-radius: 8px;
        padding: 8px 16px;
        margin: 12px auto 0;
        display: inline-block;
        max-width: 100%;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
        word-break: break-all;
      }
      #kavacha-danger-score-wrap {
        display: flex;
        justify-content: center;
        margin: 24px 0 20px;
      }
      #kavacha-danger-reasons {
        text-align: left;
        background: rgba(239,68,68,0.05);
        border: 1px solid rgba(239,68,68,0.2);
        border-radius: 14px;
        padding: 16px 20px;
        margin-bottom: 28px;
      }
      .kavacha-reasons-title {
        font-size: 10px;
        font-weight: 700;
        letter-spacing: 0.2em;
        color: rgba(239,68,68,0.6);
        text-transform: uppercase;
        margin-bottom: 12px;
      }
      .kavacha-reason-row {
        display: flex;
        align-items: flex-start;
        gap: 10px;
        padding: 8px 0;
        border-bottom: 1px solid rgba(255,255,255,0.05);
        font-size: 13px;
        color: rgba(255,255,255,0.8);
        line-height: 1.4;
      }
      .kavacha-reason-row:last-child { border-bottom: none; }
      .kavacha-r-icon { flex-shrink: 0; font-size: 16px; }
      #kavacha-danger-actions {
        display: flex;
        gap: 12px;
        justify-content: center;
        flex-wrap: wrap;
      }
      .kavacha-btn-back {
        padding: 14px 32px;
        border-radius: 12px;
        border: none;
        background: #ef4444;
        color: #fff;
        font-family: 'Syne', sans-serif;
        font-size: 15px;
        font-weight: 800;
        cursor: pointer;
        letter-spacing: 0.02em;
        transition: all 0.2s;
        box-shadow: 0 0 24px rgba(239,68,68,0.4);
      }
      .kavacha-btn-back:hover {
        background: #dc2626;
        transform: translateY(-2px);
        box-shadow: 0 0 36px rgba(239,68,68,0.6);
      }
      .kavacha-btn-proceed {
        padding: 14px 28px;
        border-radius: 12px;
        border: 1.5px solid rgba(255,255,255,0.15);
        background: rgba(255,255,255,0.05);
        color: rgba(255,255,255,0.45);
        font-family: 'Syne', sans-serif;
        font-size: 13px;
        font-weight: 600;
        cursor: pointer;
        transition: all 0.2s;
        letter-spacing: 0.01em;
      }
      .kavacha-btn-proceed:hover {
        background: rgba(255,255,255,0.1);
        color: rgba(255,255,255,0.7);
        border-color: rgba(255,255,255,0.3);
      }
      .kavacha-danger-disclaimer {
        margin-top: 20px;
        font-size: 11px;
        color: rgba(255,255,255,0.2);
        font-family: 'JetBrains Mono', monospace;
        letter-spacing: 0.03em;
      }
    `;
    document.head.appendChild(style);
  }

  // ─── Show Safe / Suspicious Toast ───────────────────────────────────────────
  function showToast(status, url, score) {
    removeToast();
    injectToastStyles();

    const isSafe = status === 'SAFE';
    const isDangerous = status === 'DANGEROUS';
    const duration = isSafe ? 4000 : isDangerous ? 6000 : 7000;

    const toast = document.createElement('div');
    toast.id = 'kavacha-toast';
    toast.className = isSafe ? 'toast-safe' : isDangerous ? 'toast-dangerous' : 'toast-suspicious';

    const icon = isSafe ? '🛡️' : isDangerous ? '⛔' : '⚠️';
    const title = isSafe
      ? 'Kavacha says it\'s safe'
      : isDangerous
        ? 'Reported successfully'
        : 'Kavacha says be cautious';
    const domain = escapeHtml((() => { try { return new URL(url).hostname; } catch { return url; } })());
    const safeTitle = escapeHtml(title);
    const safeScore = Number.isFinite(score) ? score : 0;

    toast.innerHTML = `
      <span id="kavacha-toast-icon">${icon}</span>
      <div id="kavacha-toast-body">
        <div id="kavacha-toast-title">${safeTitle}</div>
        <div id="kavacha-toast-sub">${isDangerous ? `Threat saved to Kavacha log · Risk ${safeScore}/100` : `Risk ${safeScore}/100 · ${domain}`}</div>
      </div>
      <div id="kavacha-toast-bar" style="animation-duration: ${duration}ms"></div>
    `;

    document.body.appendChild(toast);

    const timer = setTimeout(() => removeToast(), duration);
    toast.addEventListener('click', () => { clearTimeout(timer); removeToast(); });
  }

  function removeToast() {
    const existing = document.getElementById('kavacha-toast');
    if (existing) {
      existing.style.animation = 'kavacha-slide-out 0.3s ease forwards';
      setTimeout(() => existing.remove(), 300);
    }
  }

  async function navigateToSafety() {
    const fallbackUrl = 'https://www.google.com/';
    const referrer = document.referrer;
    const currentUrl = window.location.href;
    let previousUrl = '';

    try {
      const response = await chrome.runtime.sendMessage({ type: 'GET_SAFE_BACK_URL' });
      previousUrl = response?.url || '';
    } catch (error) {
      previousUrl = '';
    }

    if (previousUrl && previousUrl !== currentUrl) {
      window.location.replace(previousUrl);
      return;
    }

    if (window.history.length > 1) {
      window.history.back();

      setTimeout(() => {
        if (window.location.href === currentUrl) {
          if (referrer && referrer !== currentUrl) {
            window.location.replace(referrer);
          } else {
            window.location.replace(fallbackUrl);
          }
        }
      }, 250);
      return;
    }

    if (referrer && referrer !== window.location.href) {
      window.location.replace(referrer);
      return;
    }

    window.location.replace(fallbackUrl);
  }

  // ─── Show Dangerous Full-Page Warning ───────────────────────────────────────
  function showDangerPage(result, onProceed) {
    injectToastStyles();

    // Remove any existing overlays
    const existing = document.getElementById('kavacha-danger-overlay');
    if (existing) existing.remove();

    const overlay = document.createElement('div');
    overlay.id = 'kavacha-danger-overlay';

    const domain = (() => { try { return new URL(result.url).hostname; } catch { return result.url; } })();

    const reasonsHtml = result.reasons && result.reasons.length
      ? result.reasons.map(r =>
          `<div class="kavacha-reason-row">
            <span class="kavacha-r-icon">${escapeHtml(r.icon || '⚡')}</span>
            <span>${escapeHtml(r.text || '')}</span>
          </div>`
        ).join('')
      : '<div class="kavacha-reason-row"><span class="kavacha-r-icon">⚠️</span><span>Multiple threat indicators detected</span></div>';

    const scoreCircumference = 339;
    const offset = scoreCircumference - (result.score / 100) * scoreCircumference;

    overlay.innerHTML = `
      <div id="kavacha-danger-inner">
        <div id="kavacha-danger-brand">⚔️ KAVACHA SHIELD</div>
        <div id="kavacha-danger-pulse">🚨</div>
        <div id="kavacha-danger-heading">DANGEROUS SITE</div>
        <div style="font-size:15px; color:rgba(255,255,255,0.5); margin-top:6px; font-weight:600;">
          This page poses a serious threat to your device and data.
        </div>
        <div id="kavacha-danger-url">${escapeHtml(result.url || domain)}</div>

        <div id="kavacha-danger-score-wrap">
          <svg viewBox="0 0 120 120" width="110" height="110">
            <circle cx="60" cy="60" r="54" fill="none" stroke="rgba(255,255,255,0.07)" stroke-width="8"/>
            <circle cx="60" cy="60" r="54" fill="none" stroke="#ef4444" stroke-width="8"
              stroke-linecap="round"
              transform="rotate(-90 60 60)"
              stroke-dasharray="${scoreCircumference}"
              stroke-dashoffset="${offset}"
              style="transition:stroke-dashoffset 1s ease; filter:drop-shadow(0 0 8px #ef4444)"/>
            <text x="60" y="56" text-anchor="middle" fill="white" font-size="22" font-weight="800"
              font-family="JetBrains Mono, monospace">${Number.isFinite(result.score) ? result.score : 0}</text>
            <text x="60" y="72" text-anchor="middle" fill="rgba(255,255,255,0.35)" font-size="11"
              font-family="Syne, sans-serif">/100 risk</text>
          </svg>
        </div>

        <div id="kavacha-danger-reasons">
          <div class="kavacha-reasons-title">⚡ Why Kavacha flagged this</div>
          ${reasonsHtml}
        </div>

        <div id="kavacha-danger-actions">
          <button class="kavacha-btn-back" id="kavacha-go-back">← Take Me Back to Safety</button>
          <button class="kavacha-btn-proceed" id="kavacha-proceed-anyway">Proceed anyway (not recommended)</button>
        </div>
        <div class="kavacha-danger-disclaimer">
          ⚠️ Proceeding may expose your device to malware, phishing or data theft
        </div>
      </div>
    `;

    document.body.appendChild(overlay);

    document.getElementById('kavacha-go-back').addEventListener('click', async () => {
      overlay.remove();
      await navigateToSafety();
    });

    document.getElementById('kavacha-proceed-anyway').addEventListener('click', () => {
      overlay.remove();
      if (typeof onProceed === 'function') onProceed();
    });
  }

  // ─── Auto-scan Current Page ──────────────────────────────────────────────────
  let lastScannedUrl = null;

  async function autoScanPage() {
    const url = window.location.href;
    const searchPage = isSearchPage();
    if (url === lastScannedUrl) return;
    lastScannedUrl = url;

    try {
      const result = await chrome.runtime.sendMessage({ type: 'SCAN_URL', url });
      if (!result || result.status === 'DISABLED') return;

      if (result.status === 'SAFE' && searchPage) {
        showToast('SAFE', url, result.score);
      } else if (result.status === 'SUSPICIOUS' && searchPage) {
        showToast('SUSPICIOUS', url, result.score);
      } else if (result.status === 'DANGEROUS') {
        showToast('DANGEROUS', url, result.score);
        showDangerPage(result, () => {
          // User chose to proceed — do nothing (page is already loaded)
        });
      }
    } catch (e) {
      // Extension context invalidated or messaging error — silently ignore
    }
  }

  // Run on page load. Safe/suspicious toasts are limited to search pages,
  // but dangerous-site warnings should always appear.
  if (document.readyState === 'complete' || document.readyState === 'interactive') {
    autoScanPage();
  } else {
    document.addEventListener('DOMContentLoaded', autoScanPage);
  }

  // ─── Download Link Monitoring ────────────────────────────────────────────────
  const SCAN_EXTENSIONS = ['.apk', '.exe', '.bat', '.cmd', '.msi', '.zip', '.rar', '.7z', '.dmg', '.iso', '.jar', '.deb', '.rpm', '.scr', '.vbs'];

  function isSuspiciousUrl(url) {
    const lower = url.toLowerCase();
    return SCAN_EXTENSIONS.some(ext => lower.includes(ext));
  }

  document.addEventListener('click', async (e) => {
    const anchor = e.target.closest('a');
    if (!anchor || !anchor.href) return;
    if (!isSuspiciousUrl(anchor.href)) return;

    e.preventDefault();
    e.stopPropagation();

    injectToastStyles();

    try {
      const result = await chrome.runtime.sendMessage({ type: 'SCAN_URL', url: anchor.href });
      if (!result || result.status === 'DISABLED') {
        window.location.href = anchor.href;
        return;
      }

      if (result.status === 'SAFE') {
        showToast('SAFE', anchor.href, result.score);
        setTimeout(() => { window.location.href = anchor.href; }, 3500);
      } else if (result.status === 'SUSPICIOUS') {
        showToast('SUSPICIOUS', anchor.href, result.score);
        // Still allow the link after warning
        setTimeout(() => { window.location.href = anchor.href; }, 7000);
      } else if (result.status === 'DANGEROUS') {
        showToast('DANGEROUS', anchor.href, result.score);
        showDangerPage(result, () => {
          window.location.href = anchor.href;
        });
      }
    } catch (e) {
      window.location.href = anchor.href;
    }
  }, true);

  // ─── Message Listener (from background for downloads) ───────────────────────
  chrome.runtime.onMessage.addListener((message) => {
    if (message.type === 'SHOW_WARNING') {
      const r = message.result;
      if (r.status === 'SAFE') {
        showToast('SAFE', r.url, r.score);
      } else if (r.status === 'SUSPICIOUS') {
        showToast('SUSPICIOUS', r.url, r.score);
      } else if (r.status === 'DANGEROUS') {
        showToast('DANGEROUS', r.url, r.score);
        showDangerPage(r, () => {
          if (message.downloadId !== undefined) {
            chrome.runtime.sendMessage({ type: 'RESUME_DOWNLOAD', downloadId: message.downloadId });
          }
        });
      }
    }
  });

  function escapeHtml(value) {
    return String(value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

})();
