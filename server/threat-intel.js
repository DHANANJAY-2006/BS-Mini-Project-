const dns = require('dns').promises;
const tls = require('tls');
const { URL } = require('url');

// ─── Reference Intelligence Sets ──────────────────────────────────────────────
const SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'rb.gy', 'is.gd', 'cutt.ly',
  'shorturl.at', 'tiny.cc', 'ow.ly', 'goo.gl', 'buff.ly', 'rebrand.ly',
  'short.io', 'clck.ru', 's.id', 'v.gd', 'lnkd.in', 'trib.al',
]);

// Multi-tenant platforms where user-hosted pages can be abused without indicting the root platform
const MULTI_TENANT_PLATFORMS = new Set([
  'github.com', 'github.io', 'githubusercontent.com', 'gitlab.com',
  'amazonaws.com', 's3.amazonaws.com', 'cloudfront.net', 'azurewebsites.net',
  'vercel.app', 'netlify.app', 'pages.dev', 'herokuapp.com', 'firebaseapp.com',
  'web.app', 'blogspot.com', 'wordpress.com', 'wixsite.com', 'weebly.com',
  'sites.google.com', 'drive.google.com', 'docs.google.com', 'storage.googleapis.com',
  'workers.dev', 'glitch.me', 'replit.app', 'sharepoint.com', 'notion.site',
  'godaddysites.com', 'webflow.io', 'carrd.co', 'duckdns.org',
]);

const SUSPICIOUS_TLDS = new Set([
  'tk', 'ml', 'ga', 'cf', 'gq', 'zip', 'mov', 'top', 'xyz', 'click',
  'work', 'date', 'loan', 'men', 'stream', 'download', 'racing', 'icu', 'cfd', 'sbs', 'surf',
]);

const DANGEROUS_EXTENSIONS = ['.apk', '.exe', '.msi', '.bat', '.cmd', '.scr', '.ps1', '.vbs', '.dmg', '.jar'];

const PHISHING_KEYWORDS = [
  'kyc', 'urgent', 'verify', 'verify-account', 'free-gift', 'claim-reward',
  'suspended', 'password', 'login', 'signin', 'webscr', 'secure-update',
  'account-locked', 'refund', 'lottery', 'otp', 'winner', 'wallet-connect',
  'airdrop', 'phish', 'malware', 'steal', 'scam', 'hack', 'seed-phrase', 'billing-update',
];

const PROTECTED_BRANDS = [
  { brand: 'PayPal', domains: ['paypal.com', 'paypal.me'], keywords: ['paypal', 'paypa1', 'paypai'] },
  { brand: 'Google', domains: ['google.com', 'google.co.in', 'accounts.google.com', 'pay.google.com'], keywords: ['google', 'g00gle', 'googie'] },
  { brand: 'Microsoft', domains: ['microsoft.com', 'live.com', 'outlook.com', 'office.com'], keywords: ['microsoft', 'micr0soft', 'office365', 'outlook'] },
  { brand: 'Apple', domains: ['apple.com', 'icloud.com'], keywords: ['apple', 'icloud', 'app1e'] },
  { brand: 'Amazon', domains: ['amazon.com', 'amazon.in', 'amzn.to', 'aws.amazon.com', 'amazonaws.com'], keywords: ['amazon', 'amaz0n'] },
  { brand: 'Meta / WhatsApp', domains: ['facebook.com', 'instagram.com', 'whatsapp.com', 'meta.com'], keywords: ['facebook', 'instagram', 'whatsapp'] },
  { brand: 'GitHub', domains: ['github.com', 'github.io'], keywords: ['github', 'githuh'] },
  { brand: 'SBI', domains: ['sbi.co.in', 'onlinesbi.sbi', 'onlinesbi.com'], keywords: ['onlinesbi', 'sbionline', 'yono'] },
  { brand: 'HDFC Bank', domains: ['hdfcbank.com'], keywords: ['hdfcbank', 'hdfc'] },
  { brand: 'ICICI Bank', domains: ['icicibank.com'], keywords: ['icicibank', 'icici'] },
  { brand: 'Axis Bank', domains: ['axisbank.com'], keywords: ['axisbank'] },
  { brand: 'Paytm', domains: ['paytm.com', 'paytm.in'], keywords: ['paytm'] },
  { brand: 'PhonePe', domains: ['phonepe.com'], keywords: ['phonepe'] },
  { brand: 'Razorpay', domains: ['razorpay.com', 'rzp.io'], keywords: ['razorpay'] },
  { brand: 'NPCI / BHIM', domains: ['npci.org.in', 'bhimupi.org.in'], keywords: ['bhimupi', 'npci'] },
  { brand: 'Binance', domains: ['binance.com', 'binance.us'], keywords: ['binance'] },
  { brand: 'Coinbase', domains: ['coinbase.com'], keywords: ['coinbase'] },
  { brand: 'MetaMask', domains: ['metamask.io'], keywords: ['metamask'] },
  { brand: 'Netflix', domains: ['netflix.com'], keywords: ['netflix', 'netf1ix'] },
  { brand: 'Stripe', domains: ['stripe.com'], keywords: ['stripe'] },
];

const KNOWN_UPI_HANDLES = new Set([
  'okicici', 'okaxis', 'oksbi', 'okhdfcbank', 'ybl', 'ibl', 'axl',
  'paytm', 'ptyes', 'ptaxis', 'ptsbi', 'pthdfc', 'apl', 'yapl', 'rapl',
  'upi', 'icici', 'sbi', 'hdfcbank', 'axisbank', 'kotak', 'indus', 'federal',
  'barodampay', 'mahb', 'cnrb', 'pnb', 'unionbank', 'idbi', 'aubank', 'yesbank',
  'fam', 'jupiteraxis', 'slice', 'cred', 'naviaxis', 'freecharge', 'airtel', 'jio',
]);

// ─── Cached Live Threat Intelligence Feeds ────────────────────────────────────
const feedCache = {
  openPhishUrls: new Set(),
  openPhishHosts: new Set(),
  openPhishSampleList: [],
  openPhishUpdatedAt: 0,

  phishArmyDomains: new Set(),
  phishArmyUpdatedAt: 0,

  certPlDomains: new Set(),
  certPlUpdatedAt: 0,

  rdapTldMap: new Map(),
  rdapBootstrapUpdatedAt: 0,

  refreshPromise: null,
};

const FEED_TTL_MS = 30 * 60 * 1000;

async function fetchWithTimeout(url, options = {}, timeoutMs = 4500) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    return await fetch(url, {
      ...options,
      signal: ctrl.signal,
      headers: {
        'User-Agent': 'QRShield-ThreatIntel/2.1',
        ...(options.headers || {}),
      },
    });
  } finally {
    clearTimeout(timer);
  }
}

async function refreshThreatFeeds(force = false) {
  const now = Date.now();
  const stale =
    force ||
    now - feedCache.openPhishUpdatedAt > FEED_TTL_MS ||
    now - feedCache.phishArmyUpdatedAt > FEED_TTL_MS ||
    now - feedCache.certPlUpdatedAt > FEED_TTL_MS ||
    now - feedCache.rdapBootstrapUpdatedAt > 24 * 60 * 60 * 1000;

  if (!stale) return;
  if (feedCache.refreshPromise) return feedCache.refreshPromise;

  feedCache.refreshPromise = (async () => {
    const tasks = [];

    if (force || now - feedCache.openPhishUpdatedAt > FEED_TTL_MS) {
      tasks.push(
        fetchWithTimeout('https://openphish.com/feed.txt', {}, 6000)
          .then(async (r) => {
            if (!r.ok) return;
            const text = await r.text();
            const urls = new Set();
            const hosts = new Set();
            const samples = [];
            for (const line of text.split(/\r?\n/)) {
              const u = line.trim();
              if (!u || u.startsWith('#')) continue;
              urls.add(u.toLowerCase());
              if (samples.length < 25) samples.push(u);
              try { hosts.add(new URL(u).hostname.toLowerCase()); } catch {}
            }
            if (urls.size > 0) {
              feedCache.openPhishUrls = urls;
              feedCache.openPhishHosts = hosts;
              feedCache.openPhishSampleList = samples;
              feedCache.openPhishUpdatedAt = Date.now();
            }
          })
          .catch(() => {})
      );
    }

    if (force || now - feedCache.phishArmyUpdatedAt > FEED_TTL_MS) {
      tasks.push(
        fetchWithTimeout('https://phishing.army/download/phishing_army_blocklist.txt', {}, 8000)
          .then(async (r) => {
            if (!r.ok) return;
            const text = await r.text();
            const domains = new Set();
            for (const line of text.split(/\r?\n/)) {
              const d = line.trim().toLowerCase();
              if (!d || d.startsWith('#')) continue;
              domains.add(d);
            }
            if (domains.size > 0) {
              feedCache.phishArmyDomains = domains;
              feedCache.phishArmyUpdatedAt = Date.now();
            }
          })
          .catch(() => {})
      );
    }

    if (force || now - feedCache.certPlUpdatedAt > FEED_TTL_MS) {
      tasks.push(
        fetchWithTimeout('https://hole.cert.pl/domains/v2/domains.txt', {}, 8000)
          .then(async (r) => {
            if (!r.ok) return;
            const text = await r.text();
            const domains = new Set();
            for (const line of text.split(/\r?\n/)) {
              const d = line.trim().toLowerCase();
              if (!d || d.startsWith('#')) continue;
              domains.add(d);
            }
            if (domains.size > 0) {
              feedCache.certPlDomains = domains;
              feedCache.certPlUpdatedAt = Date.now();
            }
          })
          .catch(() => {})
      );
    }

    if (force || now - feedCache.rdapBootstrapUpdatedAt > 24 * 60 * 60 * 1000) {
      tasks.push(
        fetchWithTimeout('https://data.iana.org/rdap/dns.json', {}, 6000)
          .then(async (r) => {
            if (!r.ok) return;
            const json = await r.json();
            const map = new Map();
            for (const service of json.services || []) {
              const [tlds, urls] = service;
              const endpoint = urls?.[0];
              if (!endpoint) continue;
              for (const tld of tlds || []) {
                map.set(tld.toLowerCase(), endpoint.endsWith('/') ? endpoint : `${endpoint}/`);
              }
            }
            if (map.size > 0) {
              feedCache.rdapTldMap = map;
              feedCache.rdapBootstrapUpdatedAt = Date.now();
            }
          })
          .catch(() => {})
      );
    }

    await Promise.allSettled(tasks);
  })().finally(() => {
    feedCache.refreshPromise = null;
  });

  return feedCache.refreshPromise;
}

refreshThreatFeeds().catch(() => {});

// ─── Domain & Similarity Helpers ──────────────────────────────────────────────
function getApexDomain(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/\.$/, '');
  if (!host || /^(\d{1,3}\.){3}\d{1,3}$/.test(host)) return host;
  const parts = host.split('.');
  if (parts.length <= 2) return host;
  const secondLevelCc = new Set(['co', 'org', 'gov', 'ac', 'net', 'edu', 'com']);
  if (parts[parts.length - 1].length === 2 && secondLevelCc.has(parts[parts.length - 2]) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

function normalizeHomoglyphs(str) {
  return String(str || '')
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/7/g, 't')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
}

function levenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

function detectBrandImpersonation(hostname) {
  const host = String(hostname || '').toLowerCase();
  const apex = getApexDomain(host);
  const normHost = normalizeHomoglyphs(host);
  const findings = [];

  for (const entry of PROTECTED_BRANDS) {
    const isOfficial = entry.domains.some((d) => host === d || host.endsWith(`.${d}`));
    if (isOfficial) {
      return { matchedOfficialBrand: entry.brand, impersonatedBrand: null, findings: [] };
    }
    for (const kw of entry.keywords) {
      if (host.includes(kw) || normHost.includes(kw)) {
        findings.push(`Domain "${host}" mimics protected brand "${entry.brand}" (non-official domain).`);
        return { matchedOfficialBrand: null, impersonatedBrand: entry.brand, findings };
      }
    }
    const hostLabel = apex.split('.')[0];
    const normLabel = normalizeHomoglyphs(hostLabel);
    for (const d of entry.domains) {
      const officialLabel = d.split('.')[0];
      if (officialLabel.length >= 5 && hostLabel.length >= 5) {
        const dist = Math.min(levenshtein(hostLabel, officialLabel), levenshtein(normLabel, officialLabel));
        if (dist > 0 && dist <= 1) {
          findings.push(`Domain "${apex}" is 1 edit away from official ${entry.brand} domain "${d}" (typosquatting).`);
          return { matchedOfficialBrand: null, impersonatedBrand: entry.brand, findings };
        }
      }
    }
  }

  return { matchedOfficialBrand: null, impersonatedBrand: null, findings };
}

// ─── HTML Content Safety Scanner (Static Read, No Script Execution) ───────────
function analyzeHtmlSnippet(html, finalHost, officialBrand) {
  if (!html) return { scanned: false, findings: [], penalty: 0, title: null };
  const findings = [];
  let penalty = 0;

  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? titleMatch[1].replace(/\s+/g, ' ').trim().slice(0, 100) : null;
  const lower = html.toLowerCase();

  const hasPasswordInput = /<input[^>]+type\s*=\s*["']?password["']?/i.test(html);
  const hasSensitiveInput = /<input[^>]+name\s*=\s*["']?(otp|cvv|cardnumber|cc_num|seed|mnemonic|passphrase|pin)["']?/i.test(html);
  const hasExternalForm = (() => {
    const formMatch = html.match(/<form[^>]+action\s*=\s*["'](https?:\/\/[^"']+)["']/i);
    if (!formMatch) return null;
    try {
      const actionHost = new URL(formMatch[1]).hostname.toLowerCase();
      return getApexDomain(actionHost) !== getApexDomain(finalHost) ? actionHost : null;
    } catch {
      return null;
    }
  })();

  if (hasExternalForm) {
    penalty += 45;
    findings.push(`HTML form posts data externally to different domain (${hasExternalForm}).`);
  }
  if (hasSensitiveInput) {
    penalty += 35;
    findings.push('Webpage requests sensitive OTP, CVV, card, or wallet seed-phrase input.');
  }
  if (hasPasswordInput && !officialBrand) {
    // Password forms are normal on legitimate sites, so only minor flag unless paired with brand mismatch
    if (title) {
      for (const entry of PROTECTED_BRANDS) {
        if (entry.keywords.some((kw) => title.toLowerCase().includes(kw))) {
          penalty += 55;
          findings.push(`Page title "${title}" impersonates ${entry.brand} login on non-official domain (${finalHost}).`);
          break;
        }
      }
    }
  }
  if (lower.includes('eval(atob(') || lower.includes('document.write(unescape(')) {
    penalty += 30;
    findings.push('Page contains obfuscated JavaScript (eval/atob/unescape).');
  }

  return { scanned: true, findings, penalty, title, hasPasswordInput };
}

// ─── Individual Forensic Probes ───────────────────────────────────────────────
async function traceRedirectsAndHtml(startUrl) {
  const hops = [startUrl];
  let currentUrl = startUrl;
  let finalStatus = null;
  let securityHeaders = {};
  let contentType = '';
  let reachable = false;
  let htmlSnippet = '';

  for (let i = 0; i < 6; i++) {
    try {
      const res = await fetchWithTimeout(currentUrl, { method: 'GET', redirect: 'manual' }, 3800);
      finalStatus = res.status;
      reachable = true;
      contentType = res.headers.get('content-type') || '';
      securityHeaders = {
        hsts: Boolean(res.headers.get('strict-transport-security')),
        csp: Boolean(res.headers.get('content-security-policy')),
        xfo: Boolean(res.headers.get('x-frame-options')),
      };

      if (res.status >= 300 && res.status < 400) {
        if (res.body && typeof res.body.cancel === 'function') res.body.cancel().catch(() => {});
        const loc = res.headers.get('location');
        if (!loc) break;
        const resolved = new URL(loc, currentUrl).toString();
        if (resolved === currentUrl || hops.includes(resolved)) break;
        hops.push(resolved);
        currentUrl = resolved;
        continue;
      }

      if (contentType.toLowerCase().includes('text/html') && res.body) {
        const reader = res.body.getReader();
        const chunks = [];
        let total = 0;
        while (total < 65536) {
          const { done, value } = await reader.read();
          if (done) break;
          chunks.push(value);
          total += value.byteLength;
        }
        reader.cancel().catch(() => {});
        htmlSnippet = Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8');
      } else if (res.body && typeof res.body.cancel === 'function') {
        res.body.cancel().catch(() => {});
      }
      break;
    } catch (err) {
      return {
        hops,
        finalUrl: currentUrl,
        redirectCount: hops.length - 1,
        reachable,
        finalStatus,
        contentType,
        securityHeaders,
        htmlSnippet,
        error: err.name === 'AbortError' ? 'Connection timed out' : err.message,
      };
    }
  }

  return {
    hops,
    finalUrl: currentUrl,
    redirectCount: hops.length - 1,
    reachable,
    finalStatus,
    contentType,
    securityHeaders,
    htmlSnippet,
    error: null,
  };
}

async function checkCloudflareSecurityDns(hostname) {
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(hostname)) {
    return { checked: false, blocked: false };
  }
  try {
    const res = await fetchWithTimeout(
      `https://security.cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=A`,
      { headers: { Accept: 'application/dns-json' } },
      3500
    );
    if (!res.ok) return { checked: false, blocked: false };
    const data = await res.json();
    const blocked =
      Array.isArray(data.Answer) && data.Answer.some((a) => a.data === '0.0.0.0');
    return { checked: true, blocked };
  } catch {
    return { checked: false, blocked: false };
  }
}

async function checkDns(hostname) {
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(hostname)) {
    return { resolved: true, isRawIp: true, aRecords: [hostname], hasMx: false, hasSpf: false, hasDmarc: false };
  }
  const apex = getApexDomain(hostname);
  const [aRes, mxRes, txtRes, dmarcRes] = await Promise.allSettled([
    dns.resolve4(hostname),
    dns.resolveMx(apex),
    dns.resolveTxt(apex),
    dns.resolveTxt(`_dmarc.${apex}`),
  ]);

  const aRecords = aRes.status === 'fulfilled' ? aRes.value : [];
  const hasMx = mxRes.status === 'fulfilled' && mxRes.value.length > 0;
  const txtFlat = txtRes.status === 'fulfilled' ? txtRes.value.flat().join(' ').toLowerCase() : '';
  const dmarcFlat = dmarcRes.status === 'fulfilled' ? dmarcRes.value.flat().join(' ').toLowerCase() : '';

  return {
    resolved: aRecords.length > 0,
    isRawIp: false,
    aRecords: aRecords.slice(0, 4),
    hasMx,
    hasSpf: txtFlat.includes('v=spf1'),
    hasDmarc: dmarcFlat.includes('v=dmarc1'),
  };
}

async function checkTls(hostname, port = 443) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (val) => {
      if (!settled) {
        settled = true;
        resolve(val);
      }
    };

    const socket = tls.connect(
      {
        host: hostname,
        port: Number(port) || 443,
        servername: /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname) ? undefined : hostname,
        rejectUnauthorized: false,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          socket.end();
          if (!cert || !Object.keys(cert).length) {
            return done({ available: false, authorized: false, error: 'No peer certificate presented' });
          }
          const validToMs = Date.parse(cert.valid_to);
          const daysRemaining = Number.isFinite(validToMs) ? Math.floor((validToMs - Date.now()) / 86400000) : null;
          done({
            available: true,
            authorized: socket.authorized,
            authorizationError: socket.authorizationError || null,
            subjectCn: cert.subject?.CN || null,
            issuer: cert.issuer?.O || cert.issuer?.CN || 'Unknown CA',
            validFrom: cert.valid_from,
            validTo: cert.valid_to,
            daysRemaining,
            expired: daysRemaining !== null && daysRemaining < 0,
          });
        } catch (err) {
          done({ available: false, authorized: false, error: err.message });
        }
      }
    );

    socket.setTimeout(3500, () => {
      socket.destroy();
      done({ available: false, authorized: false, error: 'TLS handshake timeout' });
    });
    socket.on('error', (err) => {
      done({ available: false, authorized: false, error: err.message });
    });
  });
}

async function checkRdap(hostname) {
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(hostname)) {
    return { available: false, reason: 'Raw IP address has no RDAP registration' };
  }
  const apex = getApexDomain(hostname);
  const tld = apex.split('.').pop().toLowerCase();
  await refreshThreatFeeds();

  const base = feedCache.rdapTldMap.get(tld);
  if (!base) return { available: false, domain: apex, reason: `No RDAP server for .${tld}` };

  try {
    const res = await fetchWithTimeout(`${base}domain/${encodeURIComponent(apex)}`, { headers: { Accept: 'application/rdap+json, application/json' } }, 4000);
    if (!res.ok) return { available: false, domain: apex, reason: `Unregistered or RDAP HTTP ${res.status}` };
    const data = await res.json();

    let registeredAt = null;
    for (const ev of data.events || []) {
      if (ev.eventAction === 'registration') registeredAt = ev.eventDate;
    }

    let registrar = null;
    for (const ent of data.entities || []) {
      if (Array.isArray(ent.roles) && ent.roles.includes('registrar')) {
        const fn = ent.vcardArray?.[1]?.find((item) => item[0] === 'fn');
        registrar = fn?.[3] || ent.handle || null;
        break;
      }
    }

    const ageDays = registeredAt ? Math.floor((Date.now() - Date.parse(registeredAt)) / 86400000) : null;
    return { available: true, domain: apex, registeredAt, ageDays, registrar, dnssec: Boolean(data.secureDNS?.delegationSigned) };
  } catch (err) {
    return { available: false, domain: apex, reason: err.message };
  }
}

async function checkTranco(hostname) {
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(hostname)) return { ranked: false, rank: null };
  const apex = getApexDomain(hostname);
  try {
    const res = await fetchWithTimeout(`https://tranco-list.eu/api/ranks/domain/${encodeURIComponent(apex)}`, {}, 3500);
    if (!res.ok) return { ranked: false, rank: null };
    const data = await res.json();
    const top = Array.isArray(data.ranks) && data.ranks.length ? data.ranks[0] : null;
    return top ? { ranked: true, rank: top.rank, date: top.date, domain: apex } : { ranked: false, rank: null };
  } catch {
    return { ranked: false, rank: null };
  }
}

async function checkPhishStats(targetUrl, hostname) {
  try {
    const apex = getApexDomain(hostname);
    const isMultiTenant = MULTI_TENANT_PLATFORMS.has(apex);
    const searchTerm = isMultiTenant ? targetUrl.replace(/^https?:\/\//i, '').slice(0, 120) : hostname;
    const query = `https://phishstats.info:2096/api/phishing?_where=(url,like,~${encodeURIComponent(searchTerm)}~)&_sort=-id&_size=5`;
    const res = await fetchWithTimeout(query, {}, 3800);
    if (!res.ok) return { checked: false, matched: false, count: 0 };
    const rows = await res.json();
    if (!Array.isArray(rows) || rows.length === 0) return { checked: true, matched: false, count: 0 };

    const normTarget = targetUrl.toLowerCase().replace(/\/+$/, '');
    const matchedRow = rows.find((r) => {
      try {
        const ru = String(r.url || '').toLowerCase().replace(/\/+$/, '');
        const rh = new URL(r.url).hostname.toLowerCase();
        if (ru === normTarget) return true;
        if (isMultiTenant) {
          const isRootHost = rh === apex || rh === `www.${apex}`;
          return !isRootHost && rh === hostname.toLowerCase();
        }
        return rh === hostname.toLowerCase() || getApexDomain(rh) === apex;
      } catch {
        return false;
      }
    });

    return matchedRow
      ? { checked: true, matched: true, count: rows.length, score: matchedRow.score || 5 }
      : { checked: true, matched: false, count: 0 };
  } catch {
    return { checked: false, matched: false, count: 0 };
  }
}

async function checkUrlScan(hostname) {
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(hostname)) return { checked: false, malicious: false, totalScans: 0 };
  const apex = getApexDomain(hostname);
  try {
    const res = await fetchWithTimeout(`https://urlscan.io/api/v1/search/?q=domain:${encodeURIComponent(apex)}&size=5`, {}, 3800);
    if (!res.ok) return { checked: false, malicious: false, totalScans: 0 };
    const data = await res.json();
    const results = Array.isArray(data.results) ? data.results : [];
    const maliciousHits = results.filter((r) => r.verdicts?.overall?.malicious === true).length;
    return { checked: true, totalScans: data.total || results.length, maliciousHits, malicious: maliciousHits > 0 };
  } catch {
    return { checked: false, malicious: false, totalScans: 0 };
  }
}

async function checkVirusTotal(targetUrl, apiKey) {
  if (!apiKey) return { configured: false };
  try {
    const urlId = Buffer.from(targetUrl).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const res = await fetchWithTimeout(`https://www.virustotal.com/api/v3/urls/${urlId}`, { headers: { 'x-apikey': apiKey } }, 4500);
    if (res.status === 404) return { configured: true, found: false, malicious: 0, suspicious: 0, harmless: 0, total: 0 };
    if (!res.ok) return { configured: true, error: `VirusTotal HTTP ${res.status}` };
    const json = await res.json();
    const stats = json.data?.attributes?.last_analysis_stats || {};
    const total = (stats.malicious || 0) + (stats.suspicious || 0) + (stats.harmless || 0) + (stats.undetected || 0);
    return { configured: true, found: true, malicious: stats.malicious || 0, suspicious: stats.suspicious || 0, harmless: stats.harmless || 0, total };
  } catch (err) {
    return { configured: true, error: err.message };
  }
}

async function checkGoogleSafeBrowsing(targetUrl, apiKey) {
  if (!apiKey) return { configured: false };
  try {
    const res = await fetchWithTimeout(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client: { clientId: 'qrshield', clientVersion: '2.1.0' },
          threatInfo: {
            threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url: targetUrl }],
          },
        }),
      },
      4000
    );
    if (!res.ok) return { configured: true, error: `Safe Browsing HTTP ${res.status}` };
    const json = await res.json();
    const matches = Array.isArray(json.matches) ? json.matches : [];
    return { configured: true, flagged: matches.length > 0, threatTypes: matches.map((m) => m.threatType) };
  } catch (err) {
    return { configured: true, error: err.message };
  }
}

// ─── Main Deep Inspection Pipeline (Neutral 50/100 Baseline) ─────────────────
async function inspectPayloadDeep(rawPayload, options = {}) {
  const payload = String(rawPayload || '').trim();
  if (!payload) {
    return { type: 'empty', riskScore: 50, trustScore: 50, riskLevel: 'MEDIUM', warnings: ['Empty payload'], positives: [], engines: [], telemetry: {} };
  }

  if (payload.toLowerCase().startsWith('upi://')) {
    return inspectUpiPayload(payload);
  }

  if (!/^https?:\/\//i.test(payload)) {
    const warnings = [];
    let trust = 55;
    if (/(https?:\/\/|www\.|\.[a-z]{2,}\/)/i.test(payload)) {
      trust -= 20;
      warnings.push('Plain text contains an embedded web reference without a verified scheme.');
    }
    if (PHISHING_KEYWORDS.some((kw) => payload.toLowerCase().includes(kw))) {
      trust -= 25;
      warnings.push('Contains social-engineering / urgency keywords.');
    }
    trust = Math.max(0, Math.min(100, trust));
    const riskScore = 100 - trust;
    const riskLevel = riskScore >= 50 ? 'HIGH' : riskScore >= 25 ? 'MEDIUM' : 'LOW';
    return {
      type: 'text',
      riskScore,
      trustScore: trust,
      riskLevel,
      warnings,
      positives: trust >= 55 ? ['Non-executable plain text payload'] : [],
      engines: [{ engine: 'Payload Classifier', category: 'Structure', status: 'INFO', detail: 'Non-URI plain text payload' }],
      telemetry: {},
    };
  }

  await refreshThreatFeeds();

  let parsedInitial;
  try {
    parsedInitial = new URL(payload);
  } catch {
    return {
      type: 'url',
      riskScore: 80,
      trustScore: 20,
      riskLevel: 'HIGH',
      warnings: ['Malformed URL syntax — cannot be parsed safely.'],
      positives: [],
      engines: [{ engine: 'URL Parser', category: 'Structure', status: 'MALICIOUS', detail: 'Invalid URL syntax' }],
      telemetry: {},
    };
  }

  const initialHost = parsedInitial.hostname.toLowerCase();
  const isShortener = SHORTENERS.has(initialHost);

  // Trace redirects & inspect HTML snippet
  const redirects = await traceRedirectsAndHtml(payload);
  const effectiveUrl = redirects.finalUrl || payload;
  let parsedFinal = parsedInitial;
  try { parsedFinal = new URL(effectiveUrl); } catch {}

  const finalHost = parsedFinal.hostname.toLowerCase();
  const apexDomain = getApexDomain(finalHost);
  const tld = apexDomain.split('.').pop().toLowerCase();

  const vtKey = options.vtApiKey || process.env.VIRUSTOTAL_API_KEY || '';
  const gsbKey = options.gsbApiKey || process.env.GOOGLE_SAFE_BROWSING_KEY || '';

  const [cfSecDns, dnsInfo, tlsInfo, rdapInfo, trancoInfo, phishStats, urlScan, vtInfo, gsbInfo] = await Promise.all([
    checkCloudflareSecurityDns(finalHost),
    checkDns(finalHost),
    parsedFinal.protocol === 'https:'
      ? checkTls(finalHost, parsedFinal.port || 443)
      : Promise.resolve({ available: false, authorized: false, error: 'Unencrypted HTTP scheme' }),
    checkRdap(finalHost),
    checkTranco(finalHost),
    checkPhishStats(effectiveUrl, finalHost),
    checkUrlScan(finalHost),
    checkVirusTotal(effectiveUrl, vtKey),
    checkGoogleSafeBrowsing(effectiveUrl, gsbKey),
  ]);

  const isMultiTenantFinal = MULTI_TENANT_PLATFORMS.has(apexDomain);
  const isMultiTenantInitial = MULTI_TENANT_PLATFORMS.has(getApexDomain(initialHost));

  const openPhishHit =
    feedCache.openPhishUrls.has(payload.toLowerCase()) ||
    feedCache.openPhishUrls.has(effectiveUrl.toLowerCase()) ||
    (!isMultiTenantInitial && feedCache.openPhishHosts.has(initialHost)) ||
    (!isMultiTenantFinal && feedCache.openPhishHosts.has(finalHost)) ||
    (isMultiTenantFinal && finalHost !== apexDomain && feedCache.openPhishHosts.has(finalHost));

  const certPlHit =
    feedCache.certPlDomains.has(initialHost) ||
    feedCache.certPlDomains.has(finalHost) ||
    (!isMultiTenantFinal && feedCache.certPlDomains.has(apexDomain)) ||
    (!isMultiTenantInitial && feedCache.certPlDomains.has(getApexDomain(initialHost)));

  const phishArmyHit =
    feedCache.phishArmyDomains.has(initialHost) ||
    feedCache.phishArmyDomains.has(finalHost) ||
    (!isMultiTenantFinal && feedCache.phishArmyDomains.has(apexDomain)) ||
    (!isMultiTenantInitial && feedCache.phishArmyDomains.has(getApexDomain(initialHost)));

  if (isMultiTenantFinal && (finalHost === apexDomain || finalHost === `www.${apexDomain}`)) {
    urlScan.malicious = false;
    urlScan.maliciousHits = 0;
  }

  const brandCheck = detectBrandImpersonation(finalHost);
  const htmlCheck = analyzeHtmlSnippet(redirects.htmlSnippet, finalHost, brandCheck.matchedOfficialBrand);

  // ─── Neutral 50/100 Baseline Scoring ────────────────────────────────────────
  let trust = 50;
  const warnings = [];
  const positives = [];
  const engines = [];
  let threatFeedHits = 0;

  // 1. Cloudflare Security DNS (1.1.1.2)
  if (cfSecDns.blocked) {
    trust -= 75;
    threatFeedHits += 1;
    warnings.push(`Blocked by Cloudflare Security DNS (malware/phishing threat feed).`);
    engines.push({ engine: 'Cloudflare Security DNS', category: 'Threat Intel', status: 'MALICIOUS', detail: 'Blocked (0.0.0.0 sinkhole)' });
  } else {
    engines.push({ engine: 'Cloudflare Security DNS', category: 'Threat Intel', status: cfSecDns.checked ? 'CLEAN' : 'INFO', detail: cfSecDns.checked ? 'Not blocked by 1.1.1.2' : 'Check unavailable' });
  }

  // 2. OpenPhish Live Feed
  if (openPhishHit) {
    trust -= 80;
    threatFeedHits += 1;
    warnings.push('Active phishing match found in OpenPhish live threat feed.');
    engines.push({ engine: 'OpenPhish Live Feed', category: 'Threat Intel', status: 'MALICIOUS', detail: 'Active phishing URL/host match' });
  } else {
    engines.push({ engine: 'OpenPhish Live Feed', category: 'Threat Intel', status: 'CLEAN', detail: feedCache.openPhishUrls.size ? `Clean (${feedCache.openPhishUrls.size} active URLs)` : 'Clean' });
  }

  // 3. CERT Polska Phishing List
  if (certPlHit) {
    trust -= 80;
    threatFeedHits += 1;
    warnings.push(`Domain "${finalHost}" is listed on CERT Polska (CSIRT) verified phishing blocklist.`);
    engines.push({ engine: 'CERT Polska Blocklist', category: 'Threat Intel', status: 'MALICIOUS', detail: `CSIRT phishing match (${finalHost})` });
  } else {
    engines.push({ engine: 'CERT Polska Blocklist', category: 'Threat Intel', status: 'CLEAN', detail: feedCache.certPlDomains.size ? `Clean (${feedCache.certPlDomains.size.toLocaleString()} domains)` : 'Clean' });
  }

  // 4. Phishing Army Blocklist
  if (phishArmyHit) {
    trust -= 75;
    threatFeedHits += 1;
    warnings.push(`Host/domain "${finalHost}" is listed on the Phishing Army aggregated blocklist.`);
    engines.push({ engine: 'Phishing Army Blocklist', category: 'Threat Intel', status: 'MALICIOUS', detail: `Blocklisted (${finalHost})` });
  } else {
    engines.push({ engine: 'Phishing Army Blocklist', category: 'Threat Intel', status: 'CLEAN', detail: feedCache.phishArmyDomains.size ? `Clean (${feedCache.phishArmyDomains.size.toLocaleString()} domains)` : 'Clean' });
  }

  // 5. PhishStats API
  if (phishStats.matched) {
    trust -= 75;
    threatFeedHits += 1;
    warnings.push(`Reported in PhishStats phishing database (severity score ${phishStats.score}).`);
    engines.push({ engine: 'PhishStats Intelligence', category: 'Threat Intel', status: 'MALICIOUS', detail: `Matched phishing record (score ${phishStats.score})` });
  } else {
    engines.push({ engine: 'PhishStats Intelligence', category: 'Threat Intel', status: phishStats.checked ? 'CLEAN' : 'INFO', detail: phishStats.checked ? 'No phishing reports found' : 'Feed unreachable' });
  }

  // 6. URLScan.io Public Verdicts
  if (urlScan.malicious) {
    trust -= 70;
    threatFeedHits += 1;
    warnings.push(`URLScan.io flagged ${urlScan.maliciousHits} malicious scan verdict(s) on ${apexDomain}.`);
    engines.push({ engine: 'URLScan.io Verdicts', category: 'Threat Intel', status: 'MALICIOUS', detail: `${urlScan.maliciousHits} malicious verdict(s)` });
  } else {
    engines.push({ engine: 'URLScan.io Verdicts', category: 'Threat Intel', status: urlScan.checked ? 'CLEAN' : 'INFO', detail: urlScan.checked ? `${urlScan.totalScans.toLocaleString()} public scan(s), 0 malicious` : 'Search unavailable' });
  }

  // Optional VirusTotal & Safe Browsing
  if (vtInfo.configured) {
    if (vtInfo.error) {
      engines.push({ engine: 'VirusTotal v3', category: 'Multi-AV', status: 'INFO', detail: vtInfo.error });
    } else if (vtInfo.malicious > 0) {
      trust -= Math.min(90, 55 + vtInfo.malicious * 10);
      threatFeedHits += 1;
      warnings.push(`VirusTotal: ${vtInfo.malicious}/${vtInfo.total} security vendors flagged this URL.`);
      engines.push({ engine: 'VirusTotal v3', category: 'Multi-AV', status: 'MALICIOUS', detail: `${vtInfo.malicious}/${vtInfo.total} engines flagged` });
    } else if (vtInfo.suspicious > 0) {
      trust -= 25;
      warnings.push(`VirusTotal: ${vtInfo.suspicious}/${vtInfo.total} vendors marked this URL suspicious.`);
      engines.push({ engine: 'VirusTotal v3', category: 'Multi-AV', status: 'SUSPICIOUS', detail: `${vtInfo.suspicious}/${vtInfo.total} suspicious` });
    } else {
      trust += 10;
      positives.push(`VirusTotal: 0/${vtInfo.total} security vendors flagged this URL.`);
      engines.push({ engine: 'VirusTotal v3', category: 'Multi-AV', status: 'CLEAN', detail: `0/${vtInfo.total} detections` });
    }
  }

  if (gsbInfo.configured) {
    if (gsbInfo.flagged) {
      trust -= 85;
      threatFeedHits += 1;
      warnings.push(`Google Safe Browsing flagged threat: ${gsbInfo.threatTypes.join(', ')}.`);
      engines.push({ engine: 'Google Safe Browsing', category: 'Threat Intel', status: 'MALICIOUS', detail: gsbInfo.threatTypes.join(', ') });
    } else if (!gsbInfo.error) {
      trust += 6;
      positives.push('Clean in Google Safe Browsing.');
      engines.push({ engine: 'Google Safe Browsing', category: 'Threat Intel', status: 'CLEAN', detail: 'No threat matches' });
    }
  }

  if (threatFeedHits === 0) {
    trust += 6;
  }

  // 7. Tranco Global Rank
  if (trancoInfo.ranked) {
    const rankBoost = trancoInfo.rank <= 10000 ? 32 : trancoInfo.rank <= 100000 ? 24 : 15;
    trust += rankBoost;
    positives.push(`Established global domain ranked #${trancoInfo.rank.toLocaleString()} on Tranco Top 1M (${apexDomain}).`);
    engines.push({ engine: 'Tranco Top-1M Rank', category: 'Reputation', status: 'CLEAN', detail: `Global Rank #${trancoInfo.rank.toLocaleString()}` });
  } else {
    engines.push({ engine: 'Tranco Top-1M Rank', category: 'Reputation', status: 'INFO', detail: 'Unranked (not in global Top 1M)' });
  }

  // 8. RDAP Domain Age
  if (rdapInfo.available && rdapInfo.ageDays !== null) {
    const ageYears = (rdapInfo.ageDays / 365).toFixed(1);
    if (rdapInfo.ageDays < 30) {
      trust -= 35;
      warnings.push(`Newly registered domain (${rdapInfo.ageDays} days old) — common phishing signal.`);
      engines.push({ engine: 'RDAP Domain Age', category: 'Registration', status: 'SUSPICIOUS', detail: `${rdapInfo.ageDays} days old (< 30d)` });
    } else if (rdapInfo.ageDays < 180) {
      trust -= 12;
      warnings.push(`Young domain registration (${rdapInfo.ageDays} days old).`);
      engines.push({ engine: 'RDAP Domain Age', category: 'Registration', status: 'INFO', detail: `${rdapInfo.ageDays} days old` });
    } else {
      trust += rdapInfo.ageDays >= 1825 ? 16 : 9;
      positives.push(`Domain registered ${ageYears} years ago (${rdapInfo.registrar || 'verified registrar'}).`);
      engines.push({ engine: 'RDAP Domain Age', category: 'Registration', status: 'CLEAN', detail: `${ageYears} years old (${rdapInfo.ageDays}d)` });
    }
  } else {
    engines.push({ engine: 'RDAP Domain Age', category: 'Registration', status: 'INFO', detail: rdapInfo.reason || 'Unavailable' });
  }

  // 9. TLS / SSL Certificate
  if (parsedFinal.protocol === 'http:') {
    trust -= 24;
    warnings.push('Uses unencrypted HTTP instead of HTTPS.');
    engines.push({ engine: 'TLS / SSL Certificate', category: 'Transport', status: 'SUSPICIOUS', detail: 'No encryption (HTTP)' });
  } else if (tlsInfo.available) {
    if (tlsInfo.expired) {
      trust -= 40;
      warnings.push(`TLS certificate expired (${tlsInfo.validTo}).`);
      engines.push({ engine: 'TLS / SSL Certificate', category: 'Transport', status: 'MALICIOUS', detail: 'Expired SSL certificate' });
    } else if (!tlsInfo.authorized) {
      trust -= 35;
      warnings.push(`Untrusted or self-signed TLS certificate (${tlsInfo.authorizationError || 'CA untrusted'}).`);
      engines.push({ engine: 'TLS / SSL Certificate', category: 'Transport', status: 'SUSPICIOUS', detail: `Untrusted (${tlsInfo.authorizationError || 'invalid'})` });
    } else {
      trust += 8;
      positives.push(`Valid TLS certificate issued by ${tlsInfo.issuer} (${tlsInfo.daysRemaining}d remaining).`);
      engines.push({ engine: 'TLS / SSL Certificate', category: 'Transport', status: 'CLEAN', detail: `Valid · ${tlsInfo.issuer}` });
    }
  } else {
    trust -= 18;
    warnings.push(`TLS handshake failed: ${tlsInfo.error || 'unreachable'}.`);
    engines.push({ engine: 'TLS / SSL Certificate', category: 'Transport', status: 'SUSPICIOUS', detail: tlsInfo.error || 'Handshake failed' });
  }

  // 10. DNS & Email Auth
  if (dnsInfo.isRawIp) {
    trust -= 35;
    warnings.push('Links directly to a raw IP address instead of a domain name.');
    engines.push({ engine: 'DNS Resolution', category: 'Infrastructure', status: 'SUSPICIOUS', detail: `Raw IP (${finalHost})` });
  } else if (!dnsInfo.resolved) {
    trust -= 35;
    warnings.push(`Domain "${finalHost}" does not resolve in public DNS (NXDOMAIN or unreachable).`);
    engines.push({ engine: 'DNS Resolution', category: 'Infrastructure', status: 'SUSPICIOUS', detail: 'Unresolvable domain' });
  } else {
    const authTags = [dnsInfo.hasSpf ? 'SPF' : null, dnsInfo.hasDmarc ? 'DMARC' : null].filter(Boolean);
    trust += authTags.length === 2 ? 8 : 4;
    positives.push(`DNS resolves (${dnsInfo.aRecords[0]})${authTags.length ? ` with ${authTags.join(' + ')}` : ''}.`);
    engines.push({ engine: 'DNS Resolution', category: 'Infrastructure', status: 'CLEAN', detail: `${dnsInfo.aRecords[0]}${authTags.length ? ` · ${authTags.join('/')}` : ''}` });
  }

  // 11. Redirects, Downloads & Live HTML Inspection
  if (isShortener) {
    if (effectiveUrl !== payload) {
      positives.push(`Unshortened redirect resolved to: ${effectiveUrl}`);
      engines.push({ engine: 'Redirect Unshortener', category: 'Navigation', status: 'INFO', detail: `Resolved ${redirects.redirectCount} hop(s) → ${finalHost}` });
    } else {
      trust -= 30;
      warnings.push(`Uses URL shortener (${initialHost}) whose destination could not be resolved.`);
      engines.push({ engine: 'Redirect Unshortener', category: 'Navigation', status: 'SUSPICIOUS', detail: 'Unresolved shortened URL' });
    }
  } else if (redirects.redirectCount > 0) {
    engines.push({ engine: 'Redirect Unshortener', category: 'Navigation', status: 'INFO', detail: `${redirects.redirectCount} redirect(s) → ${finalHost}` });
  }

  const matchedExt = DANGEROUS_EXTENSIONS.find((ext) => parsedFinal.pathname.toLowerCase().endsWith(ext));
  if (matchedExt) {
    trust -= 50;
    warnings.push(`Direct executable/installer download detected (${matchedExt}).`);
    engines.push({ engine: 'Payload Download Guard', category: 'Content', status: 'MALICIOUS', detail: `Direct ${matchedExt} file download` });
  }

  if (htmlCheck.scanned) {
    if (htmlCheck.penalty > 0) {
      trust -= htmlCheck.penalty;
      warnings.push(...htmlCheck.findings);
      engines.push({ engine: 'Live Page HTML Audit', category: 'Content', status: 'MALICIOUS', detail: htmlCheck.findings[0] });
    } else {
      engines.push({ engine: 'Live Page HTML Audit', category: 'Content', status: 'CLEAN', detail: htmlCheck.title ? `Page inspected ("${htmlCheck.title.slice(0, 38)}")` : 'No phishing forms or obfuscation' });
    }
  }

  // 12. Brand Impersonation & URL Structure Heuristics
  if (brandCheck.impersonatedBrand) {
    trust -= 55;
    warnings.push(...brandCheck.findings);
    engines.push({ engine: 'Brand Impersonation', category: 'Heuristics', status: 'MALICIOUS', detail: `Spoofs ${brandCheck.impersonatedBrand}` });
  } else if (brandCheck.matchedOfficialBrand) {
    positives.push(`Confirmed official ${brandCheck.matchedOfficialBrand} domain.`);
    engines.push({ engine: 'Brand Impersonation', category: 'Heuristics', status: 'CLEAN', detail: `Official ${brandCheck.matchedOfficialBrand}` });
  } else {
    engines.push({ engine: 'Brand Impersonation', category: 'Heuristics', status: 'CLEAN', detail: 'No brand spoofing detected' });
  }

  if (finalHost.includes('xn--')) {
    trust -= 40;
    warnings.push('Contains Punycode (IDN homograph/lookalike domain attack).');
  }
  if (effectiveUrl.split('?')[0].includes('@')) {
    trust -= 25;
    warnings.push('Contains "@" symbol in URL authority/path (credential redirect trick).');
  }
  if (!dnsInfo.isRawIp && finalHost.split('.').length - 2 >= 3 && !trancoInfo.ranked) {
    trust -= 15;
    warnings.push('Excessive subdomains on an unranked domain.');
  }
  if (SUSPICIOUS_TLDS.has(tld) && !trancoInfo.ranked) {
    trust -= 15;
    warnings.push(`Uses high-abuse TLD (.${tld}) with no established reputation.`);
  }
  if (!trancoInfo.ranked) {
    const lowerUrl = effectiveUrl.toLowerCase();
    const matchedKws = PHISHING_KEYWORDS.filter((kw) => lowerUrl.includes(kw));
    if (matchedKws.length > 0) {
      trust -= Math.min(36, matchedKws.length * 18);
      warnings.push(`URL contains suspicious keyword(s): ${matchedKws.slice(0, 3).map((k) => `"${k}"`).join(', ')}.`);
    }
  }

  // Hard ceiling when any threat feed or brand spoof triggered
  if (threatFeedHits > 0 || htmlCheck.penalty >= 45) {
    trust = Math.min(trust, 15);
  } else if (brandCheck.impersonatedBrand) {
    trust = Math.min(trust, 25);
  }

  const trustScore = Math.max(0, Math.min(100, Math.round(trust)));
  const riskScore = 100 - trustScore;
  const riskLevel = riskScore >= 50 ? 'HIGH' : riskScore >= 25 ? 'MEDIUM' : 'LOW';

  return {
    type: 'url',
    effectiveUrl,
    apexDomain,
    riskScore,
    trustScore,
    riskLevel,
    warnings,
    positives,
    engines,
    telemetry: {
      dns: dnsInfo,
      tls: tlsInfo,
      rdap: rdapInfo,
      tranco: trancoInfo,
      redirects: { count: redirects.redirectCount, hops: redirects.hops, finalUrl: effectiveUrl, finalStatus: redirects.finalStatus },
      urlScan,
      phishStats,
      virusTotal: vtInfo,
      safeBrowsing: gsbInfo,
    },
  };
}

function inspectUpiPayload(payload) {
  const warnings = [];
  const positives = [];
  const engines = [];
  let trust = 60; // Neutral baseline for unregistered UPI URIs until PSP & payee validate

  try {
    const url = new URL(payload);
    const pa = (url.searchParams.get('pa') || '').trim();
    const pn = (url.searchParams.get('pn') || '').trim();
    const am = url.searchParams.get('am');
    const cu = (url.searchParams.get('cu') || 'INR').trim().toUpperCase();

    if (!pa || !pa.includes('@')) {
      trust -= 50;
      warnings.push('Missing or malformed UPI VPA address (pa parameter).');
      engines.push({ engine: 'UPI Syntax Validator', category: 'Payment', status: 'MALICIOUS', detail: 'Invalid VPA format' });
    } else {
      const [handleUser, psp] = pa.toLowerCase().split('@');
      if (!handleUser || handleUser.length < 2) {
        trust -= 25;
        warnings.push('Suspiciously short UPI handle prefix.');
      }
      if (KNOWN_UPI_HANDLES.has(psp)) {
        trust += 20;
        positives.push(`Verified Indian PSP handle suffix (@${psp}).`);
        engines.push({ engine: 'UPI PSP Registry', category: 'Payment', status: 'CLEAN', detail: `Recognized bank PSP (@${psp})` });
      } else {
        trust -= 30;
        warnings.push(`Unrecognized UPI PSP handle "@${psp}" — verify merchant identity carefully.`);
        engines.push({ engine: 'UPI PSP Registry', category: 'Payment', status: 'SUSPICIOUS', detail: `Unverified PSP (@${psp})` });
      }
    }

    if (!pn) {
      trust -= 15;
      warnings.push('Merchant payee name (pn) is missing.');
      engines.push({ engine: 'Payee Identity', category: 'Payment', status: 'SUSPICIOUS', detail: 'Missing payee name' });
    } else {
      trust += 5;
      positives.push(`Payee name declared: "${pn}".`);
      engines.push({ engine: 'Payee Identity', category: 'Payment', status: 'CLEAN', detail: pn });
    }

    if (am !== null && am !== '') {
      const num = Number(am);
      if (Number.isNaN(num) || num <= 0) {
        trust -= 25;
        warnings.push(`Invalid pre-filled payment amount ("${am}").`);
      } else if (num > 10000) {
        trust -= 15;
        warnings.push(`High pre-filled payment amount detected (${cu} ${num.toLocaleString()}).`);
      } else {
        positives.push(`Pre-filled amount: ${cu} ${num.toLocaleString()}.`);
      }
    }
  } catch {
    trust -= 45;
    warnings.push('Malformed UPI URI structure.');
    engines.push({ engine: 'UPI Syntax Validator', category: 'Payment', status: 'MALICIOUS', detail: 'Parse failure' });
  }

  const trustScore = Math.max(0, Math.min(100, trust));
  const riskScore = 100 - trustScore;
  const riskLevel = riskScore >= 50 ? 'HIGH' : riskScore >= 25 ? 'MEDIUM' : 'LOW';

  return { type: 'payment', riskScore, trustScore, riskLevel, warnings, positives, engines, telemetry: {} };
}

function getLiveOpenPhishSamples(limit = 5) {
  return feedCache.openPhishSampleList.slice(0, limit);
}

function getFeedStats() {
  return {
    openPhishCount: feedCache.openPhishUrls.size,
    phishArmyCount: feedCache.phishArmyDomains.size,
    certPlCount: feedCache.certPlDomains.size,
    rdapTldsCount: feedCache.rdapTldMap.size,
    lastFeedSync: feedCache.openPhishUpdatedAt ? new Date(feedCache.openPhishUpdatedAt).toISOString() : null,
  };
}

module.exports = {
  inspectPayloadDeep,
  refreshThreatFeeds,
  getLiveOpenPhishSamples,
  getFeedStats,
};
