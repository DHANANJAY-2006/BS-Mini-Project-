const SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'rb.gy',
  'is.gd',
  'cutt.ly',
  'shorturl.at',
  'tiny.cc',
  'ow.ly',
]);

const SUSPICIOUS_KEYWORDS = [
  'kyc',
  'urgent',
  'verify-account',
  'free-gift',
  'claim-reward',
  'suspended',
  'password-reset',
  'login-now',
  'refund',
  'lottery',
  'otp',
  'winner',
];

/**
 * Analyze a QR payload (URL, UPI payment URI, or plain text) for quishing risk signals.
 */
function analyzePayload(rawPayload) {
  const payload = String(rawPayload || '').trim();
  const warnings = [];
  let riskScore = 0;
  let type = 'text';

  if (!payload) {
    return { type: 'empty', riskScore: 0, riskLevel: 'UNKNOWN', warnings: ['Empty payload'] };
  }

  // UPI payment link inspection
  if (payload.toLowerCase().startsWith('upi://')) {
    type = 'payment';
    try {
      const url = new URL(payload);
      const pa = url.searchParams.get('pa');
      const pn = url.searchParams.get('pn');
      const am = url.searchParams.get('am');
      if (!pa || !pa.includes('@')) {
        riskScore += 35;
        warnings.push('Missing or malformed UPI payment address (pa).');
      }
      if (!pn) {
        riskScore += 15;
        warnings.push('Merchant payee name (pn) is missing.');
      }
      if (am && Number(am) > 10000) {
        riskScore += 15;
        warnings.push(`High pre-filled payment amount detected (${am}).`);
      }
    } catch {
      riskScore += 30;
      warnings.push('Malformed UPI URI structure.');
    }
  } else if (/^https?:\/\//i.test(payload)) {
    type = 'url';
    try {
      const parsed = new URL(payload);
      const host = parsed.hostname.toLowerCase();

      if (parsed.protocol === 'http:') {
        riskScore += 25;
        warnings.push('Uses unencrypted HTTP instead of HTTPS.');
      }

      if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host)) {
        riskScore += 35;
        warnings.push('Links directly to a raw IP address instead of a verified domain.');
      }

      if (SHORTENERS.has(host)) {
        riskScore += 30;
        warnings.push(`Uses URL shortener (${host}), hiding the final destination.`);
      }

      if (host.includes('xn--')) {
        riskScore += 40;
        warnings.push('Contains Punycode (possible homograph/lookalike domain attack).');
      }

      if (parsed.pathname.includes('@') || payload.includes('@')) {
        const beforeQuery = payload.split('?')[0];
        if (beforeQuery.includes('@')) {
          riskScore += 25;
          warnings.push('Contains "@" symbol in URL path/authority (classic redirect trick).');
        }
      }

      const subdomainCount = host.split('.').length - 2;
      if (subdomainCount >= 3) {
        riskScore += 15;
        warnings.push('Excessive subdomains detected — often used to spoof trusted brands.');
      }

      const lower = payload.toLowerCase();
      for (const kw of SUSPICIOUS_KEYWORDS) {
        if (lower.includes(kw)) {
          riskScore += 15;
          warnings.push(`Contains phishing-associated keyword: "${kw}".`);
          break;
        }
      }
    } catch {
      riskScore += 30;
      warnings.push('Malformed URL syntax.');
    }
  } else {
    type = 'text';
    if (/(https?:\/\/|www\.)/i.test(payload)) {
      riskScore += 10;
      warnings.push('Plain text contains an embedded web link.');
    }
  }

  riskScore = Math.min(riskScore, 100);
  let riskLevel = 'LOW';
  if (riskScore >= 50) riskLevel = 'HIGH';
  else if (riskScore >= 25) riskLevel = 'MEDIUM';

  return { type, riskScore, riskLevel, warnings };
}

module.exports = { analyzePayload };
