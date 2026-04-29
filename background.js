// background.js — MV3 Service Worker
// Handles: download monitoring, context menus, badge updates, messaging

importScripts('scanner.js');

const trackedNavigationUrls = new Map();
const scanThrottle = new Map();
const MAX_URL_LENGTH = 2048;
const scannedDownloadIds = new Set();
const previousUrlByTab = new Map();
const KNOWN_RISKY_APK_PATTERNS = [
  /divaapplication/i,
  /\bdiva\b/i,
  /damn[\s._-]*insecure/i,
  /vulnerable[\s._-]*apk/i,
  /security[\s._-]*training/i,
  /pentest[\s._-]*lab/i
];
const SEARCH_PAGE_PATTERNS = [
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

// ─── Context Menu Setup ───────────────────────────────────────────────────────
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: 'scanLink',
    title: '🛡️ Scan Link for Threats',
    contexts: ['link']
  });

  chrome.contextMenus.create({
    id: 'scanPage',
    title: '🔍 Scan This Page',
    contexts: ['page']
  });

  // Set default settings
  chrome.storage.local.get(['settings'], (data) => {
    if (!data.settings) {
      chrome.storage.local.set({
        settings: {
          enabled: true,
          apiKey: '',
          notifications: true,
          autoBlock: false
        },
        reports: []
      });
    }
  });

  setBadge('shield', '#22c55e');
});

// ─── Badge Helper ─────────────────────────────────────────────────────────────
function setBadge(text, color) {
  chrome.action.setBadgeBackgroundColor({ color });
  chrome.action.setBadgeText({ text: text === 'shield' ? '' : text });
}

function updateBadgeForStatus(status) {
  if (status === 'SAFE') setBadge('✓', '#22c55e');
  else if (status === 'SUSPICIOUS') setBadge('!', '#f59e0b');
  else if (status === 'DANGEROUS') setBadge('✕', '#ef4444');
}

async function safeSendToTab(tabId, message) {
  if (typeof tabId !== 'number') return;
  try {
    await chrome.tabs.sendMessage(tabId, message);
  } catch (error) {
    // Ignore cases where the content script is not available in the tab yet.
  }
}

// ─── Download Interception ────────────────────────────────────────────────────
chrome.downloads.onCreated.addListener(async (downloadItem) => {
  await scanDownloadItem(downloadItem);
});

chrome.downloads.onChanged.addListener(async (delta) => {
  if (!delta || typeof delta.id !== 'number') return;
  if (delta.state?.current === 'interrupted' || delta.state?.current === 'complete') {
    scannedDownloadIds.delete(delta.id);
  }
  const [downloadItem] = await chrome.downloads.search({ id: delta.id });
  if (!downloadItem) return;
  await scanDownloadItem(downloadItem);
});

async function scanDownloadItem(downloadItem) {
  const settings = await getSettings();
  if (!settings.enabled) return;

  if (!downloadItem || typeof downloadItem.id !== 'number') return;
  if (scannedDownloadIds.has(downloadItem.id)) return;

  const metadata = [
    downloadItem.filename,
    downloadItem.finalUrl,
    downloadItem.url,
    downloadItem.mime
  ].filter(Boolean).join(' ').toLowerCase();

  const dangerousExts = ['.apk', '.exe', '.bat', '.cmd', '.msi', '.scr', '.vbs', '.jar'];
  const suspiciousExts = ['.zip', '.rar', '.7z', '.dmg', '.iso', '.apk'];
  const hasExt = [...dangerousExts, ...suspiciousExts].some(ext => metadata.includes(ext));

  if (!hasExt) return;
  scannedDownloadIds.add(downloadItem.id);

  // Pause download immediately
  try {
    await chrome.downloads.pause(downloadItem.id);
  } catch (error) {
    // Ignore pause failures and still score the download metadata.
  }

  // Scan the URL
  const scanTarget = downloadItem.finalUrl || downloadItem.url || 'https://download.local/';
  const result = await scanner.scanUrl(scanTarget, settings.apiKey);
  const fileName = downloadItem.filename || '';
  const riskyTrainingApk = isKnownRiskyApkDownload(metadata, fileName);

  if (riskyTrainingApk) {
    result.score = Math.max(result.score, 85);
    result.status = 'DANGEROUS';
    result.fileType = '.apk';
    result.reasons = [
      ...(result.reasons || []),
      {
        icon: '☠️',
        text: 'Known vulnerable training APK detected from download metadata',
        severity: 'high'
      }
    ];
  }
  updateBadgeForStatus(result.status);
  const shouldPersistDownloadReport = hasExt;

  if (shouldPersistDownloadReport) {
    await saveReport(result, 'download');
  }

  // Send to active tab for warning display
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tabs[0]) {
    await safeSendToTab(tabs[0].id, {
      type: 'SHOW_WARNING',
      result,
      downloadId: downloadItem.id,
      mode: 'download'
    });
  }

  // Notification if enabled
  if (settings.notifications) {
    chrome.notifications.create({
      type: 'basic',
      iconUrl: 'icons/icon48.png',
      title: `⚠️ ${result.status} Download Detected`,
      message: `Risk Score: ${result.score}/100 — ${result.domain}`
    });
  }

  if (result.status === 'DANGEROUS' && settings.autoBlock) {
    try {
      await chrome.downloads.cancel(downloadItem.id);
    } catch (error) {
      // Ignore cancel failures.
    }
    return;
  }

  if (result.status === 'SAFE') {
    try {
      await chrome.downloads.resume(downloadItem.id);
    } catch (error) {
      // Ignore resume failures.
    }
    return;
  }
}

function isKnownRiskyApkDownload(metadata, fileName) {
  const normalizedName = String(fileName || '').toLowerCase();
  const isApk = normalizedName.endsWith('.apk') || String(metadata || '').includes('.apk');
  if (!isApk) return false;
  return KNOWN_RISKY_APK_PATTERNS.some((pattern) => pattern.test(metadata) || pattern.test(normalizedName));
}

// ─── Context Menu Handler ─────────────────────────────────────────────────────
chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  const settings = await getSettings();

  if (info.menuItemId === 'scanLink' && info.linkUrl) {
    const url = info.linkUrl;
    const result = await scanner.scanUrl(url, settings.apiKey);
    updateBadgeForStatus(result.status);
    await saveReport(result, 'manual');

    await safeSendToTab(tab.id, {
      type: 'SHOW_WARNING',
      result,
      mode: 'manual'
    });
  }

  if (info.menuItemId === 'scanPage' && tab.url) {
    const result = await scanner.scanUrl(tab.url, settings.apiKey);
    updateBadgeForStatus(result.status);

    await safeSendToTab(tab.id, {
      type: 'SHOW_WARNING',
      result,
      mode: 'page'
    });
  }
});

chrome.webNavigation.onCommitted.addListener(async (details) => {
  if (details.frameId !== 0) return;
  rememberPreviousUrl(details.tabId, details.url);
  await trackVisitedUrl(details.tabId, details.url);
});

chrome.webNavigation.onHistoryStateUpdated.addListener(async (details) => {
  if (details.frameId !== 0) return;
  rememberPreviousUrl(details.tabId, details.url);
  await trackVisitedUrl(details.tabId, details.url);
});

chrome.tabs.onRemoved.addListener((tabId) => {
  previousUrlByTab.delete(tabId);
  trackedNavigationUrls.delete(tabId);
});

// ─── Message Handler ──────────────────────────────────────────────────────────
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.id && sender.id !== chrome.runtime.id) {
    sendResponse({ error: 'UNAUTHORIZED_SENDER' });
    return false;
  }

  if (!message || typeof message.type !== 'string') {
    sendResponse({ error: 'INVALID_MESSAGE' });
    return false;
  }

  if (message.type === 'SCAN_URL') {
    handleScanUrl(message.url, sendResponse);
    return true; // keep channel open
  }

  if (message.type === 'BLOCK_DOWNLOAD') {
    chrome.downloads.cancel(message.downloadId);
    sendResponse({ success: true });
  }

  if (message.type === 'RESUME_DOWNLOAD') {
    chrome.downloads.resume(message.downloadId);
    sendResponse({ success: true });
  }

  if (message.type === 'SAVE_REPORT') {
    saveReport(message.result, message.source).then(() => sendResponse({ success: true }));
    return true;
  }

  if (message.type === 'GET_REPORTS') {
    chrome.storage.local.get(['reports'], (data) => {
      sendResponse({ reports: data.reports || [] });
    });
    return true;
  }

  if (message.type === 'GET_SETTINGS') {
    getSettings().then(settings => sendResponse({ settings }));
    return true;
  }

  if (message.type === 'GET_SAFE_BACK_URL') {
    const tabId = sender?.tab?.id;
    sendResponse({
      url: typeof tabId === 'number' ? (previousUrlByTab.get(tabId) || '') : ''
    });
    return false;
  }

  if (message.type === 'SAVE_SETTINGS') {
    chrome.storage.local.set({ settings: message.settings }, () => {
      sendResponse({ success: true });
    });
    return true;
  }

  if (message.type === 'CLEAR_REPORTS') {
    chrome.storage.local.set({ reports: [] }, () => {
      sendResponse({ success: true });
    });
    return true;
  }

  if (message.type === 'ADD_SEARCH_HISTORY') {
    addSearchHistory(message.entry).then(() => sendResponse({ success: true }));
    return true;
  }

  if (message.type === 'GET_SEARCH_HISTORY') {
    chrome.storage.local.get(['searchHistory'], (data) => {
      sendResponse({ searchHistory: data.searchHistory || [] });
    });
    return true;
  }

  if (message.type === 'CLEAR_SEARCH_HISTORY') {
    chrome.storage.local.set({ searchHistory: [] }, () => {
      sendResponse({ success: true });
    });
    return true;
  }

  if (message.type === 'UPDATE_BADGE') {
    updateBadgeForStatus(message.status);
    sendResponse({ success: true });
  }
});

// ─── Helpers ──────────────────────────────────────────────────────────────────
async function handleScanUrl(url, sendResponse) {
  if (!isAllowedScanUrl(url)) {
    sendResponse({ error: 'INVALID_URL' });
    return;
  }

  const settings = await getSettings();
  if (!settings.enabled) {
    sendResponse({ status: 'DISABLED' });
    return;
  }

  if (!allowScanRequest(url)) {
    sendResponse({ error: 'RATE_LIMITED' });
    return;
  }

  const result = await scanner.scanUrl(url, settings.apiKey);
  updateBadgeForStatus(result.status);
  sendResponse(result);
}

async function getSettings() {
  return new Promise((resolve) => {
    chrome.storage.local.get(['settings'], (data) => {
      resolve(data.settings || { enabled: true, apiKey: '', notifications: true });
    });
  });
}

async function saveReport(result, source) {
  return new Promise((resolve) => {
    chrome.storage.local.get(['reports'], (data) => {
      const reports = data.reports || [];
      reports.unshift({
        ...result,
        source,
        savedAt: new Date().toISOString()
      });
      // Keep last 100 reports
      if (reports.length > 100) reports.pop();
      chrome.storage.local.set({ reports }, resolve);
    });
  });
}

function shouldTrackUrl(url) {
  return typeof url === 'string' && /^https?:\/\//i.test(url);
}

function isAllowedScanUrl(url) {
  if (typeof url !== 'string') return false;
  if (url.length === 0 || url.length > MAX_URL_LENGTH) return false;

  try {
    const parsed = new URL(url);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

function allowScanRequest(url) {
  const now = Date.now();
  const lastSeen = scanThrottle.get(url) || 0;
  if (now - lastSeen < 1200) {
    return false;
  }
  scanThrottle.set(url, now);
  return true;
}

function rememberPreviousUrl(tabId, nextUrl) {
  if (typeof tabId !== 'number' || !isAllowedScanUrl(nextUrl)) return;
  const currentUrl = trackedNavigationUrls.get(tabId);
  if (currentUrl && currentUrl !== nextUrl) {
    previousUrlByTab.set(tabId, currentUrl);
  }
}

function getSearchQuery(url) {
  try {
    const parsed = new URL(url);
    return parsed.searchParams.get('q')
      || parsed.searchParams.get('text')
      || parsed.searchParams.get('query')
      || null;
  } catch {
    return null;
  }
}

function queryLooksLikeUrl(query) {
  if (!query) return false;
  return /^(https?:\/\/|www\.)/i.test(query)
    || /^[a-zA-Z0-9-]+\.[a-zA-Z]{2,}(\/.*)?$/.test(query.trim());
}

async function trackVisitedUrl(tabId, url) {
  if (!shouldTrackUrl(url) || !isAllowedScanUrl(url)) return;

  const lastTrackedUrl = trackedNavigationUrls.get(tabId);
  if (lastTrackedUrl === url) return;
  trackedNavigationUrls.set(tabId, url);

  const settings = await getSettings();
  if (!settings.enabled) return;

  try {
    const tab = await chrome.tabs.get(tabId).catch(() => null);
    const result = await scanner.scanUrl(url, settings.apiKey);
    updateBadgeForStatus(result.status);
    const isSearchPage = SEARCH_PAGE_PATTERNS.some((pattern) => pattern.test(url));
    const query = isSearchPage ? getSearchQuery(url) : null;

    if (isSearchPage && queryLooksLikeUrl(query)) {
      return;
    }

    let label = tab?.title || '';
    if (isSearchPage && query) {
      label = query;
    } else if (!label) {
      try {
        label = new URL(url).hostname;
      } catch {
        label = '';
      }
    }

    await addSearchHistory({
      url,
      title: tab?.title || '',
      label,
      ...result,
      source: 'activity'
    });

    if (result.status === 'DANGEROUS') {
      await saveReport(result, 'activity');
    }

  } catch (error) {
    // Ignore scan failures so browsing is never blocked by activity tracking.
  }
}

// ─── Search History (max 30, newest first) ───────────────────────────────────
async function addSearchHistory(entry) {
  return new Promise((resolve) => {
    chrome.storage.local.get(['searchHistory'], (data) => {
      const history = data.searchHistory || [];
      const isActivityEntry = entry.source === 'activity';
      const nextHistory = isActivityEntry
        ? history.slice()
        : history.filter(h => h.url !== entry.url);
      nextHistory.unshift({
        url: entry.url,
        status: entry.status,
        score: entry.score,
        domain: entry.domain,
        title: entry.title || '',
        label: entry.label || '',
        source: entry.source || 'manual',
        searchedAt: new Date().toISOString()
      });
      // Keep max 30 records — drop oldest from bottom
      if (nextHistory.length > 200) nextHistory.pop();
      chrome.storage.local.set({ searchHistory: nextHistory }, resolve);
    });
  });
}
