// scanner.js — Core threat intelligence and risk scoring engine

const DANGEROUS_EXTENSIONS = ['.apk', '.exe', '.bat', '.cmd', '.msi', '.scr', '.vbs', '.ps1', '.jar'];
const SUSPICIOUS_EXTENSIONS = ['.zip', '.rar', '.7z', '.dmg', '.iso', '.deb', '.rpm'];
const SUSPICIOUS_KEYWORDS = [
  'free-download', 'crack', 'keygen', 'patch', 'hack', 'cheat', 'mod-apk',
  'unlimited', 'premium-free', 'nulled', 'warez', 'pirate', 'bypass', 'serial'
];
const TRUSTED_DOMAINS = [
  'google.com', 'play.google.com', 'apple.com', 'microsoft.com', 'github.com',
  'mozilla.org', 'ubuntu.com', 'android.com', 'apkmirror.com', 'apkpure.com'
];

// ─── Known malware test / threat domains ──────────────────────────────────────
// These domains exist specifically to serve malicious or exploit content.
const KNOWN_THREAT_DOMAINS = [
  'malware.wicar.org',
  'wicar.org',
  'eicar.org',
  'eicar.com',
  'amtso.org',               // AMTSO test files
  'secure.eicar.com',
  'malware-traffic-analysis.net',
  'vxvault.net',
  'vxheaven.org',
  'theZoo.live',
  'contagiodump.blogspot.com',
  'malwr.com',
  'hybrid-analysis.com',    // threat sandbox — not malicious itself, but flag for awareness
];

// ─── Malicious path/page patterns ─────────────────────────────────────────────
const THREAT_PATH_PATTERNS = [
  /test[\-_]?malware/i,
  /eicar(\.com)?/i,
  /ms\d{2}[-_]\d{3}/i,      // CVE-style exploit pages like ms14_064, ms09_002
  /cve[\-_]\d{4}/i,
  /exploit/i,
  /payload/i,
  /shellcode/i,
  /metasploit/i,
  /ransomware/i,
  /trojan/i,
  /cryptominer/i,
  /crypto[\-_]?miner/i,
  /js[\-_]crypto/i,
  /drive[\-_]by/i,
  /malware/i,
  /phishing/i,
];

class Scanner {
  constructor() {
    this.cache = new Map();
    this.CACHE_TTL = 5 * 60 * 1000; // 5 minutes
  }

  async scanUrl(url, apiKey = null) {
    // Return cached result if fresh
    const cached = this.cache.get(url);
    if (cached && Date.now() - cached.timestamp < this.CACHE_TTL) {
      return cached.result;
    }

    const result = await this._analyze(url, apiKey);
    this.cache.set(url, { result, timestamp: Date.now() });
    return result;
  }

  async _analyze(url, apiKey) {
    const parsed = this._parseUrl(url);
    if (!parsed.isValid) {
      return {
        url,
        score: 100,
        status: 'DANGEROUS',
        reasons: [{ icon: '!', text: 'Invalid or unsupported URL', severity: 'high' }],
        domain: '',
        fileType: 'Unknown',
        isHttps: false,
        timestamp: new Date().toISOString(),
        demoMode: !apiKey
      };
    }

    const reasons = [];
    let score = 0;

    // --- Known threat/malware domain blocklist ---
    const threatDomainCheck = this._checkKnownThreatDomain(parsed.domain);
    if (threatDomainCheck.score > 0) {
      score += threatDomainCheck.score;
      reasons.push(threatDomainCheck.reason);
    }

    // --- Malicious path/page pattern check ---
    const pathCheck = this._checkThreatPaths(url, parsed.pathname);
    if (pathCheck.score > 0) {
      score += pathCheck.score;
      reasons.push(pathCheck.reason);
    }

    // --- File type risk ---
    const ext = parsed.extension.toLowerCase();
    if (DANGEROUS_EXTENSIONS.includes(ext)) {
      score += 40;
      reasons.push({ icon: '⚠️', text: `High-risk file type detected: ${ext.toUpperCase()}`, severity: 'high' });
    } else if (SUSPICIOUS_EXTENSIONS.includes(ext)) {
      score += 15;
      reasons.push({ icon: '📦', text: `Archive file type: ${ext.toUpperCase()} — may contain malware`, severity: 'medium' });
    }

    // --- HTTPS check ---
    if (!parsed.isHttps) {
      score += 20;
      reasons.push({ icon: '🔓', text: 'Insecure connection — no HTTPS encryption', severity: 'high' });
    }

    // --- Domain reputation ---
    const domainCheck = this._checkDomain(parsed.domain);
    score += domainCheck.score;
    if (domainCheck.reason) reasons.push(domainCheck.reason);

    // --- Suspicious keywords ---
    const keywordCheck = this._checkKeywords(url);
    score += keywordCheck.score;
    keywordCheck.reasons.forEach(r => reasons.push(r));

    // --- APK specific: sideloaded APKs are elevated, but trusted HTTPS sources can still be safe ---
    if (ext === '.apk' && !TRUSTED_DOMAINS.some(d => parsed.domain === d || parsed.domain.endsWith('.' + d))) {
      score += 20;
      reasons.push({ icon: '🏪', text: 'Sideloaded APK outside trusted official sources', severity: 'high' });
    }

    // --- API scan (VirusTotal or demo) ---
    let apiResult = null;
    if (apiKey) {
      apiResult = await this._scanVirusTotal(url, apiKey);
    } else {
      apiResult = this._demoScan(url, parsed);
    }

    if (apiResult) {
      score += apiResult.score;
      if (apiResult.reason) reasons.push(apiResult.reason);
    }

    // Clamp score
    score = Math.min(100, Math.max(0, score));

    const status = score <= 30 ? 'SAFE' : score <= 60 ? 'SUSPICIOUS' : 'DANGEROUS';

    return {
      url,
      score,
      status,
      reasons,
      domain: parsed.domain,
      fileType: parsed.extension || 'Unknown',
      isHttps: parsed.isHttps,
      timestamp: new Date().toISOString(),
      demoMode: !apiKey
    };
  }

  _checkKnownThreatDomain(domain) {
    const match = KNOWN_THREAT_DOMAINS.find(d => domain === d || domain.endsWith('.' + d));
    if (match) {
      return {
        score: 70,
        reason: {
          icon: '☠️',
          text: `Known malware/exploit domain: ${domain}`,
          severity: 'high'
        }
      };
    }
    return { score: 0, reason: null };
  }

  _checkThreatPaths(url, pathname) {
    const fullUrl = url.toLowerCase();
    const path = (pathname || '').toLowerCase();
    const matched = THREAT_PATH_PATTERNS.find(p => p.test(fullUrl) || p.test(path));
    if (matched) {
      return {
        score: 40,
        reason: {
          icon: '🦠',
          text: `Malicious content pattern detected in URL path`,
          severity: 'high'
        }
      };
    }
    return { score: 0, reason: null };
  }

  _parseUrl(url) {
    try {
      const u = new URL(url);
      const pathname = u.pathname;
      const lastSegment = pathname.split('/').pop() || '';
      const dotIndex = lastSegment.lastIndexOf('.');
      const extension = dotIndex >= 0 ? lastSegment.substring(dotIndex) : '';
      return {
        isValid: true,
        domain: u.hostname,
        extension,
        isHttps: u.protocol === 'https:',
        pathname,
        hostname: u.hostname
      };
    } catch {
      return { isValid: false, domain: '', extension: '', isHttps: false, pathname: '', hostname: '' };
    }
  }

  _checkDomain(domain) {
    if (TRUSTED_DOMAINS.some(d => domain === d || domain.endsWith('.' + d))) {
      return { score: -10, reason: null };
    }

    // Check for suspicious TLDs
    const suspiciousTLDs = ['.xyz', '.tk', '.ml', '.ga', '.cf', '.gq', '.top', '.click', '.download'];
    if (suspiciousTLDs.some(t => domain.endsWith(t))) {
      return {
        score: 20,
        reason: { icon: '🌐', text: `Suspicious domain TLD: ${domain}`, severity: 'high' }
      };
    }

    // IP address instead of domain
    if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(domain)) {
      return {
        score: 20,
        reason: { icon: '🔢', text: 'Direct IP address used instead of domain name', severity: 'high' }
      };
    }

    // Very long domain or many subdomains
    if (domain.length > 50 || domain.split('.').length > 4) {
      return {
        score: 10,
        reason: { icon: '🔗', text: 'Unusually complex or long domain name', severity: 'medium' }
      };
    }

    return { score: 0, reason: null };
  }

  _checkKeywords(url) {
    const urlLower = url.toLowerCase();
    const found = SUSPICIOUS_KEYWORDS.filter(kw => urlLower.includes(kw));
    if (found.length === 0) return { score: 0, reasons: [] };

    const score = Math.min(20, found.length * 7);
    return {
      score,
      reasons: [{
        icon: '🔍',
        text: `Suspicious keywords found in URL: ${found.slice(0, 3).join(', ')}`,
        severity: 'high'
      }]
    };
  }

  async _scanVirusTotal(url, apiKey) {
    try {
      const encodedUrl = btoa(url).replace(/=/g, '');
      let response = await fetch(`https://www.virustotal.com/api/v3/urls/${encodedUrl}`, {
        headers: { 'x-apikey': apiKey }
      });

      if (response.status === 404) {
        const submitResponse = await fetch('https://www.virustotal.com/api/v3/urls', {
          method: 'POST',
          headers: {
            'x-apikey': apiKey,
            'content-type': 'application/x-www-form-urlencoded'
          },
          body: new URLSearchParams({ url }).toString()
        });

        if (!submitResponse.ok) {
          return null;
        }

        response = await fetch(`https://www.virustotal.com/api/v3/urls/${encodedUrl}`, {
          headers: { 'x-apikey': apiKey }
        });
      }

      if (!response.ok) {
        return null;
      }

      const data = await response.json();
      const stats = data?.data?.attributes?.last_analysis_stats;

      if (!stats) return null;

      const malicious = stats.malicious || 0;
      const suspicious = stats.suspicious || 0;
      const total = Object.values(stats).reduce((a, b) => a + b, 0);

      if (malicious > 0 || suspicious > 0) {
        const flaggedCount = malicious + suspicious;
        return {
          score: Math.min(20, flaggedCount * 4),
          reason: {
            icon: '🛡️',
            text: `Flagged by ${flaggedCount}/${total} security engines on VirusTotal`,
            severity: malicious > 0 ? 'high' : 'medium'
          }
        };
      }

      return { score: 0, reason: null };
    } catch (err) {
      return null;
    }
  }

  _demoScan(url, parsed) {
    // Deterministic pseudo-random score based on URL characteristics for demo
    const urlHash = url.split('').reduce((a, c) => a + c.charCodeAt(0), 0);
    const ext = parsed.extension.toLowerCase();

    if (ext === '.apk' && !parsed.isHttps) {
      return {
        score: 20,
        reason: { icon: '🤖', text: 'DEMO: Simulated threat database flagged this URL', severity: 'high' }
      };
    }

    if (ext === '.apk' && !TRUSTED_DOMAINS.some(d => parsed.domain === d || parsed.domain.endsWith('.' + d))) {
      return {
        score: 10,
        reason: { icon: '🤖', text: 'DEMO: APK reputation policy flagged this sideload source', severity: 'high' }
      };
    }

    if (urlHash % 3 === 0 && ext === '.apk') {
      return {
        score: 20,
        reason: { icon: '🤖', text: 'DEMO: Simulated threat intelligence match found', severity: 'high' }
      };
    }

    return { score: 0, reason: null };
  }
}

// Export for use in background.js (MV3 service worker)
const scanner = new Scanner();
