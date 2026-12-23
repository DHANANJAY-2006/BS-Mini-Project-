/*
 * QRShield Client-Side Blockchain & CORS Live Intel Fallback Engine
 * Runs automatically when opened without the Node.js Express server.
 * Uses neutral 50/100 baseline + live CORS checks (Cloudflare Security DNS, Cloudflare DoH, Tranco Top-1M).
 */
(function (global) {
  const STORAGE_KEY = "qrshield_local_chain_v3";
  const DIFFICULTY = 2;
  const EMBEDDED_CONTRACT = "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n\n/**\n * @title QRRegistry\n * @notice Decentralized registry for businesses to publish official payment/URL QR\n *         payload hashes on-chain so scanner apps can verify authenticity and prevent\n *         QR-code phishing (quishing).\n */\ncontract QRRegistry {\n    enum QRStatus {\n        Unregistered,\n        Verified,\n        Revoked,\n        Flagged\n    }\n\n    struct Business {\n        string name;\n        string domain;\n        address wallet;\n        bool isRegistered;\n        uint256 registeredAt;\n    }\n\n    struct QREntry {\n        bytes32 payloadHash;\n        string label;\n        string category; // \"payment\" | \"url\" | \"document\"\n        address business;\n        uint256 registeredAt;\n        uint256 revokedAt;\n        uint256 reportCount;\n        QRStatus status;\n    }\n\n    mapping(address => Business) public businesses;\n    mapping(bytes32 => QREntry) public qrRecords;\n    bytes32[] public allHashes;\n\n    event BusinessRegistered(address indexed wallet, string name, string domain, uint256 timestamp);\n    event QRRegistered(bytes32 indexed payloadHash, address indexed business, string label, string category, uint256 timestamp);\n    event QRRevoked(bytes32 indexed payloadHash, address indexed business, uint256 timestamp);\n    event QRReported(bytes32 indexed payloadHash, address indexed reporter, uint256 totalReports, uint256 timestamp);\n\n    modifier onlyRegisteredBusiness() {\n        require(businesses[msg.sender].isRegistered, \"Caller is not a registered business\");\n        _;\n    }\n\n    /**\n     * @notice Register caller address as a verified business entity.\n     */\n    function registerBusiness(string calldata name, string calldata domain) external {\n        require(bytes(name).length > 0, \"Business name required\");\n        require(bytes(domain).length > 0, \"Domain required\");\n        require(!businesses[msg.sender].isRegistered, \"Business already registered\");\n\n        businesses[msg.sender] = Business({\n            name: name,\n            domain: domain,\n            wallet: msg.sender,\n            isRegistered: true,\n            registeredAt: block.timestamp\n        });\n\n        emit BusinessRegistered(msg.sender, name, domain, block.timestamp);\n    }\n\n    /**\n     * @notice Register the SHA-256 / Keccak-256 hash of an official QR code payload.\n     */\n    function registerQR(\n        bytes32 payloadHash,\n        string calldata label,\n        string calldata category\n    ) external onlyRegisteredBusiness {\n        require(payloadHash != bytes32(0), \"Invalid payload hash\");\n        require(qrRecords[payloadHash].status == QRStatus.Unregistered, \"QR hash already exists\");\n\n        qrRecords[payloadHash] = QREntry({\n            payloadHash: payloadHash,\n            label: label,\n            category: category,\n            business: msg.sender,\n            registeredAt: block.timestamp,\n            revokedAt: 0,\n            reportCount: 0,\n            status: QRStatus.Verified\n        });\n\n        allHashes.push(payloadHash);\n        emit QRRegistered(payloadHash, msg.sender, label, category, block.timestamp);\n    }\n\n    /**\n     * @notice Revoke a previously registered QR hash (e.g., compromised poster or rotated URL).\n     */\n    function revokeQR(bytes32 payloadHash) external onlyRegisteredBusiness {\n        QREntry storage entry = qrRecords[payloadHash];\n        require(entry.status == QRStatus.Verified, \"QR is not currently verified\");\n        require(entry.business == msg.sender, \"Only the owning business can revoke\");\n\n        entry.status = QRStatus.Revoked;\n        entry.revokedAt = block.timestamp;\n\n        emit QRRevoked(payloadHash, msg.sender, block.timestamp);\n    }\n\n    /**\n     * @notice Community reporting for suspicious/malicious QR codes.\n     */\n    function reportQR(bytes32 payloadHash) external {\n        QREntry storage entry = qrRecords[payloadHash];\n        entry.reportCount += 1;\n        if (entry.status == QRStatus.Unregistered && entry.reportCount >= 3) {\n            entry.payloadHash = payloadHash;\n            entry.status = QRStatus.Flagged;\n        }\n        emit QRReported(payloadHash, msg.sender, entry.reportCount, block.timestamp);\n    }\n\n    /**\n     * @notice Verify any QR payload hash before opening its link or initiating payment.\n     */\n    function verifyQR(bytes32 payloadHash)\n        external\n        view\n        returns (\n            QRStatus status,\n            string memory businessName,\n            string memory domain,\n            string memory label,\n            string memory category,\n            uint256 registeredAt,\n            uint256 reportCount\n        )\n    {\n        QREntry memory entry = qrRecords[payloadHash];\n        Business memory biz = businesses[entry.business];\n        return (\n            entry.status,\n            biz.name,\n            biz.domain,\n            entry.label,\n            entry.category,\n            entry.registeredAt,\n            entry.reportCount\n        );\n    }\n\n    function totalRegisteredQRs() external view returns (uint256) {\n        return allHashes.length;\n    }\n}\n";

  function sha256Hex(ascii) {
    const str = unescape(encodeURIComponent(String(ascii)));
    const rightRotate = (value, amount) => (value >>> amount) | (value << (32 - amount));
    const mathPow = Math.pow;
    const maxWord = mathPow(2, 32);
    const lengthProperty = "length";
    let i, j, result = "";
    const words = [];
    const asciiBitLength = str[lengthProperty] * 8;
    let hash = (sha256Hex.h = sha256Hex.h || []);
    const k = (sha256Hex.k = sha256Hex.k || []);
    let primeCounter = k[lengthProperty];
    const isComposite = {};
    for (let candidate = 2; primeCounter < 64; candidate++) {
      if (!isComposite[candidate]) {
        for (i = 0; i < 313; i += candidate) isComposite[i] = candidate;
        hash[primeCounter] = (mathPow(candidate, 0.5) * maxWord) | 0;
        k[primeCounter++] = (mathPow(candidate, 1 / 3) * maxWord) | 0;
      }
    }
    let s = str + "\x80";
    while ((s[lengthProperty] % 64) - 56) s += "\x00";
    for (i = 0; i < s[lengthProperty]; i++) {
      j = s.charCodeAt(i);
      if (j >> 8) return "";
      words[i >> 2] |= j << (((3 - i) % 4) * 8);
    }
    words[words[lengthProperty]] = (asciiBitLength / maxWord) | 0;
    words[words[lengthProperty]] = asciiBitLength;
    const h = hash.slice(0, 8);
    for (j = 0; j < words[lengthProperty]; ) {
      const w = words.slice(j, (j += 16));
      const oldHash = h.slice(0);
      for (i = 0; i < 64; i++) {
        const w15 = w[i - 15], w2 = w[i - 2];
        const a = h[0], e = h[4];
        const temp1 = h[7] + (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25)) + ((e & h[5]) ^ (~e & h[6])) + k[i] +
          (w[i] = i < 16 ? w[i] : (w[i - 16] + (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3)) + w[i - 7] + (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10))) | 0);
        const temp2 = (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22)) + ((a & h[1]) ^ (a & h[2]) ^ (h[1] & h[2]));
        h.unshift((temp1 + temp2) | 0);
        h[4] = (h[4] + temp1) | 0;
        h.pop();
      }
      for (i = 0; i < 8; i++) h[i] = (h[i] + oldHash[i]) | 0;
    }
    for (i = 0; i < 8; i++) {
      for (j = 3; j + 1; j--) {
        const b = (h[i] >> (j * 8)) & 255;
        result += (b < 16 ? "0" : "") + b.toString(16);
      }
    }
    return result;
  }

  function calcBlockHash(b) {
    return sha256Hex(b.index + "|" + b.timestamp + "|" + JSON.stringify(b.transactions) + "|" + b.previousHash + "|" + b.nonce);
  }

  function mineBlock(block) {
    const target = "0".repeat(DIFFICULTY);
    block.hash = calcBlockHash(block);
    while (!block.hash.startsWith(target)) {
      block.nonce += 1;
      block.hash = calcBlockHash(block);
    }
    return block;
  }

  function makeQrDataUrl(payload, size = 300) {
    if (typeof global.qrcode !== "function") return "";
    const qr = global.qrcode(0, "M");
    qr.addData(String(payload));
    qr.make();
    const count = qr.getModuleCount();
    const quiet = 2;
    const total = count + quiet * 2;
    const cell = Math.max(4, Math.floor(size / total));
    const dim = total * cell;
    const canvas = document.createElement("canvas");
    canvas.width = dim;
    canvas.height = dim;
    const ctx = canvas.getContext("2d");
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, dim, dim);
    ctx.fillStyle = "#0f172a";
    for (let r = 0; r < count; r++) {
      for (let c = 0; c < count; c++) {
        if (qr.isDark(r, c)) ctx.fillRect((c + quiet) * cell, (r + quiet) * cell, cell, cell);
      }
    }
    return canvas.toDataURL("image/png");
  }

  function getApexDomain(hostname) {
    const host = String(hostname || "").toLowerCase().replace(/\.$/, "");
    if (!host || /^(\d{1,3}\.){3}\d{1,3}$/.test(host)) return host;
    const parts = host.split(".");
    if (parts.length <= 2) return host;
    const cc = new Set(["co", "org", "gov", "ac", "net", "edu", "com"]);
    if (parts[parts.length - 1].length === 2 && cc.has(parts[parts.length - 2]) && parts.length >= 3) {
      return parts.slice(-3).join(".");
    }
    return parts.slice(-2).join(".");
  }

  const SHORTENERS = new Set(["bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "cutt.ly", "shorturl.at", "tiny.cc", "ow.ly"]);
  const SUSPICIOUS_TLDS = new Set(["tk", "ml", "ga", "cf", "gq", "zip", "mov", "top", "xyz", "click", "work", "date", "loan", "icu", "cfd", "sbs", "surf"]);
  const KEYWORDS = ["kyc", "urgent", "verify", "verify-account", "free-gift", "claim-reward", "suspended", "password", "login", "signin", "webscr", "refund", "lottery", "otp", "winner", "phish", "malware", "steal", "scam", "hack", "seed-phrase"];
  const KNOWN_UPI = new Set(["okicici", "okaxis", "oksbi", "okhdfcbank", "ybl", "ibl", "axl", "paytm", "ptyes", "ptaxis", "upi", "icici", "sbi", "hdfcbank", "axisbank"]);
  const BRANDS = [
    { brand: "PayPal", domains: ["paypal.com", "paypal.me"], keywords: ["paypal", "paypa1", "paypai"] },
    { brand: "Google", domains: ["google.com", "google.co.in", "accounts.google.com"], keywords: ["google", "g00gle"] },
    { brand: "Microsoft", domains: ["microsoft.com", "live.com", "outlook.com"], keywords: ["microsoft", "micr0soft"] },
    { brand: "Apple", domains: ["apple.com", "icloud.com"], keywords: ["apple", "icloud"] },
    { brand: "Amazon", domains: ["amazon.com", "amazon.in", "amazonaws.com"], keywords: ["amazon", "amaz0n"] },
    { brand: "GitHub", domains: ["github.com", "github.io"], keywords: ["github"] },
    { brand: "SBI", domains: ["sbi.co.in", "onlinesbi.sbi"], keywords: ["onlinesbi", "sbionline"] },
    { brand: "HDFC Bank", domains: ["hdfcbank.com"], keywords: ["hdfcbank", "hdfc"] },
    { brand: "Paytm", domains: ["paytm.com"], keywords: ["paytm"] },
    { brand: "PhonePe", domains: ["phonepe.com"], keywords: ["phonepe"] },
  ];

  const corsCache = new Map();

  async function browserFetchJson(url, headers = { Accept: "application/json" }) {
    if (corsCache.has(url)) return corsCache.get(url);
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), 3800);
    try {
      const r = await fetch(url, { headers, signal: ctrl.signal });
      if (!r.ok) return null;
      const data = await r.json();
      corsCache.set(url, data);
      return data;
    } catch {
      return null;
    } finally {
      clearTimeout(t);
    }
  }

  async function analyzePayloadLive(rawPayload) {
    const payload = String(rawPayload || "").trim();
    const warnings = [];
    const positives = [];
    const engines = [];
    if (!payload) return { type: "empty", riskScore: 50, trustScore: 50, riskLevel: "MEDIUM", warnings: ["Empty payload"], positives, engines, telemetry: {} };

    if (payload.toLowerCase().startsWith("upi://")) {
      let trust = 60;
      try {
        const u = new URL(payload);
        const pa = (u.searchParams.get("pa") || "").trim();
        const pn = (u.searchParams.get("pn") || "").trim();
        const am = u.searchParams.get("am");
        if (!pa || !pa.includes("@")) {
          trust -= 50; warnings.push("Missing or malformed UPI payment address (pa).");
          engines.push({ engine: "UPI Syntax Validator", category: "Payment", status: "MALICIOUS", detail: "Invalid VPA format" });
        } else {
          const psp = pa.toLowerCase().split("@")[1];
          if (KNOWN_UPI.has(psp)) {
            trust += 20; positives.push("Verified Indian PSP handle suffix (@" + psp + ").");
            engines.push({ engine: "UPI PSP Registry", category: "Payment", status: "CLEAN", detail: "Recognized PSP (@" + psp + ")" });
          } else {
            trust -= 30; warnings.push("Unrecognized UPI PSP handle @" + psp + ".");
            engines.push({ engine: "UPI PSP Registry", category: "Payment", status: "SUSPICIOUS", detail: "Unverified PSP (@" + psp + ")" });
          }
        }
        if (!pn) { trust -= 15; warnings.push("Merchant payee name (pn) is missing."); }
        else { trust += 5; positives.push("Payee name declared: " + pn); }
        if (am && Number(am) > 10000) { trust -= 15; warnings.push("High pre-filled payment amount (" + am + ")."); }
      } catch {
        trust -= 45; warnings.push("Malformed UPI URI structure.");
      }
      const trustScore = Math.max(0, Math.min(100, trust));
      const riskScore = 100 - trustScore;
      return { type: "payment", riskScore, trustScore, riskLevel: riskScore >= 50 ? "HIGH" : riskScore >= 25 ? "MEDIUM" : "LOW", warnings, positives, engines, telemetry: {} };
    }

    if (!/^https?:\/\//i.test(payload)) {
      let trust = 55;
      if (/(https?:\/\/|www\.)/i.test(payload)) { trust -= 20; warnings.push("Contains unverified web link."); }
      const trustScore = Math.max(0, Math.min(100, trust));
      return { type: "text", riskScore: 100 - trustScore, trustScore, riskLevel: "MEDIUM", warnings, positives, engines: [{ engine: "Payload Classifier", category: "Structure", status: "INFO", detail: "Plain text" }], telemetry: {} };
    }

    let parsed;
    try { parsed = new URL(payload); } catch {
      return { type: "url", riskScore: 80, trustScore: 20, riskLevel: "HIGH", warnings: ["Malformed URL syntax."], positives, engines: [{ engine: "URL Parser", category: "Structure", status: "MALICIOUS", detail: "Invalid syntax" }], telemetry: {} };
    }

    const host = parsed.hostname.toLowerCase();
    const apex = getApexDomain(host);
    const tld = apex.split(".").pop();
    const isRawIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(host);

    // Live CORS-enabled internet checks right from the browser!
    const [googleDns, cfSec, trancoData] = isRawIp
      ? [null, null, null]
      : await Promise.all([
          browserFetchJson("https://dns.google/resolve?name=" + encodeURIComponent(host) + "&type=A"),
          browserFetchJson("https://security.cloudflare-dns.com/dns-query?name=" + encodeURIComponent(host) + "&type=A", { Accept: "application/dns-json" }),
          browserFetchJson("https://tranco-list.eu/api/ranks/domain/" + encodeURIComponent(apex)),
        ]);

    let trust = 50; // Neutral 50/100 baseline (never default unknown to 100!)
    let threatHit = false;

    const cfBlocked = Boolean(cfSec && Array.isArray(cfSec.Answer) && cfSec.Answer.some((a) => a.data === "0.0.0.0"));
    if (cfBlocked) {
      trust -= 75; threatHit = true;
      warnings.push("Blocked by Cloudflare Security DNS (1.1.1.2 malware/phishing sinkhole).");
      engines.push({ engine: "Cloudflare Security DNS", category: "Threat Intel", status: "MALICIOUS", detail: "Blocked (0.0.0.0)" });
    } else if (cfSec) {
      trust += 4;
      engines.push({ engine: "Cloudflare Security DNS", category: "Threat Intel", status: "CLEAN", detail: "Not blocked by 1.1.1.2" });
    }

    const topRank = trancoData && Array.isArray(trancoData.ranks) && trancoData.ranks.length ? trancoData.ranks[0].rank : null;
    if (topRank) {
      trust += topRank <= 10000 ? 38 : topRank <= 100000 ? 28 : 18;
      positives.push("Established global domain ranked #" + topRank.toLocaleString() + " on Tranco Top 1M.");
      engines.push({ engine: "Tranco Top-1M Rank", category: "Reputation", status: "CLEAN", detail: "Global Rank #" + topRank.toLocaleString() });
    } else {
      engines.push({ engine: "Tranco Top-1M Rank", category: "Reputation", status: "INFO", detail: "Unranked (not in Top 1M)" });
    }

    let dnsResolved = isRawIp;
    let firstIp = isRawIp ? host : null;
    if (!isRawIp && googleDns) {
      const ans = Array.isArray(googleDns.Answer) ? googleDns.Answer.find((a) => a.type === 1) : null;
      if (googleDns.Status === 0 && ans) {
        dnsResolved = true;
        firstIp = ans.data;
        trust += 6;
        positives.push("DNS resolves cleanly (" + firstIp + ").");
        engines.push({ engine: "Google DoH DNS", category: "Infrastructure", status: "CLEAN", detail: firstIp });
      } else {
        trust -= 35;
        warnings.push('Domain "' + host + '" does not resolve in public DNS (NXDOMAIN).');
        engines.push({ engine: "Google DoH DNS", category: "Infrastructure", status: "SUSPICIOUS", detail: "Unresolvable domain" });
      }
    }

    if (parsed.protocol === "http:") {
      trust -= 24; warnings.push("Uses unencrypted HTTP instead of HTTPS.");
      engines.push({ engine: "Transport Security", category: "Transport", status: "SUSPICIOUS", detail: "Unencrypted HTTP" });
    } else {
      trust += 6; positives.push("Uses encrypted HTTPS transport.");
      engines.push({ engine: "Transport Security", category: "Transport", status: "CLEAN", detail: "HTTPS scheme" });
    }

    if (isRawIp) { trust -= 35; warnings.push("Links directly to a raw IP address."); }
    if (SHORTENERS.has(host)) { trust -= 30; warnings.push("Uses URL shortener (" + host + ")."); }
    if (host.includes("xn--")) { trust -= 40; warnings.push("Contains Punycode (homograph domain)."); }
    if (SUSPICIOUS_TLDS.has(tld) && !topRank) { trust -= 15; warnings.push("Uses high-abuse TLD (." + tld + ")."); }

    for (const b of BRANDS) {
      const official = b.domains.some((d) => host === d || host.endsWith("." + d));
      if (official) {
        positives.push("Confirmed official " + b.brand + " domain.");
        engines.push({ engine: "Brand Impersonation", category: "Heuristics", status: "CLEAN", detail: "Official " + b.brand });
        break;
      }
      if (b.keywords.some((kw) => host.includes(kw))) {
        trust -= 55; threatHit = true;
        warnings.push('Domain "' + host + '" mimics protected brand "' + b.brand + '".');
        engines.push({ engine: "Brand Impersonation", category: "Heuristics", status: "MALICIOUS", detail: "Spoofs " + b.brand });
        break;
      }
    }

    if (!topRank) {
      const lower = payload.toLowerCase();
      const hits = KEYWORDS.filter((kw) => lower.includes(kw));
      if (hits.length) {
        trust -= Math.min(36, hits.length * 18);
        warnings.push("Suspicious keyword(s): " + hits.slice(0, 3).join(", "));
      }
    }

    if (threatHit) trust = Math.min(trust, 15);
    const trustScore = Math.max(0, Math.min(100, Math.round(trust)));
    const riskScore = 100 - trustScore;
    return {
      type: "url",
      riskScore,
      trustScore,
      riskLevel: riskScore >= 50 ? "HIGH" : riskScore >= 25 ? "MEDIUM" : "LOW",
      warnings,
      positives,
      engines,
      telemetry: {
        dns: dnsResolved ? { resolved: true, aRecords: [firstIp], hasSpf: false, hasDmarc: false } : { resolved: false },
        tranco: topRank ? { ranked: true, rank: topRank } : { ranked: false },
      },
    };
  }

  function createSeedChain() {
    const chain = [];
    chain.push(mineBlock({ index: 0, timestamp: new Date().toISOString(), transactions: [{ type: "GENESIS", note: "QRShield Blockchain Verification Registry Genesis Block", version: "2.1.0" }], previousHash: "0".repeat(64), nonce: 0, hash: "" }));
    const seeds = [
      { type: "REGISTER_QR", payloadHash: sha256Hex("https://ethereum.org/en/"), payloadPreview: "https://ethereum.org/en/", businessName: "Ethereum Foundation", businessDomain: "ethereum.org", label: "Official Ethereum Portal", category: "url", wallet: "0x71C7656EC7ab88b098defB751B7401B5f6d8976F" },
      { type: "REGISTER_QR", payloadHash: sha256Hex("upi://pay?pa=campusstore@okicici&pn=CampusStore&cu=INR"), payloadPreview: "upi://pay?pa=campusstore@okicici&pn=CampusStore&cu=INR", businessName: "Campus Store Pvt Ltd", businessDomain: "campusstore.in", label: "Main Counter UPI Payment", category: "payment", wallet: "0x3f5CE5FBFe3E9af3971dD833D26bA9b5C936f0bE" },
      { type: "REGISTER_QR", payloadHash: sha256Hex("https://github.com/DHANANJAY-2006/BS-Mini-Project-"), payloadPreview: "https://github.com/DHANANJAY-2006/BS-Mini-Project-", businessName: "QRShield Open Source", businessDomain: "github.com", label: "Official Repository Verification", category: "url", wallet: "0x28C6c06298d514Db089934071355E5743bf21d60" },
    ];
    for (const tx of seeds) {
      const txWithMeta = { txId: sha256Hex(Date.now() + "|" + Math.random() + "|" + JSON.stringify(tx)).slice(0, 24), timestamp: new Date().toISOString(), ...tx };
      chain.push(mineBlock({ index: chain.length, timestamp: new Date().toISOString(), transactions: [txWithMeta], previousHash: chain[chain.length - 1].hash, nonce: 0, hash: "" }));
    }
    return chain;
  }

  function loadChain() {
    try { const raw = JSON.parse(localStorage.getItem(STORAGE_KEY) || "null"); if (Array.isArray(raw) && raw.length > 0) return raw; } catch {}
    const seeded = createSeedChain();
    saveChain(seeded);
    return seeded;
  }

  function saveChain(chain) { try { localStorage.setItem(STORAGE_KEY, JSON.stringify(chain)); } catch {} }

  function appendTx(tx) {
    const chain = loadChain();
    const txWithMeta = { txId: sha256Hex(Date.now() + "|" + Math.random() + "|" + JSON.stringify(tx)).slice(0, 24), timestamp: new Date().toISOString(), ...tx };
    const block = mineBlock({ index: chain.length, timestamp: new Date().toISOString(), transactions: [txWithMeta], previousHash: chain[chain.length - 1].hash, nonce: 0, hash: "" });
    chain.push(block);
    saveChain(chain);
    return { block, transaction: txWithMeta };
  }

  function getRegistryState() {
    const chain = loadChain();
    const records = new Map();
    for (const block of chain) {
      for (const tx of block.transactions) {
        if (tx.type === "REGISTER_QR") {
          records.set(tx.payloadHash, { payloadHash: tx.payloadHash, payloadPreview: tx.payloadPreview || "", businessName: tx.businessName, businessDomain: tx.businessDomain, label: tx.label, category: tx.category || "url", wallet: tx.wallet || "", status: "VERIFIED", registeredAt: tx.timestamp, blockIndex: block.index, blockHash: block.hash, txId: tx.txId, reportCount: 0, reports: [], revokedAt: null });
        } else if (tx.type === "REVOKE_QR") {
          const ex = records.get(tx.payloadHash);
          if (ex) { ex.status = "REVOKED"; ex.revokedAt = tx.timestamp; ex.revokeReason = tx.reason || "Revoked"; ex.revokeBlockIndex = block.index; }
        } else if (tx.type === "REPORT_QR") {
          const ex = records.get(tx.payloadHash);
          if (ex) { ex.reportCount += 1; ex.reports.push({ reason: tx.reason, timestamp: tx.timestamp, reporter: tx.reporter }); if (ex.status === "UNVERIFIED") ex.status = "FLAGGED"; }
          else records.set(tx.payloadHash, { payloadHash: tx.payloadHash, payloadPreview: tx.payloadPreview || "", businessName: null, businessDomain: null, label: "Reported Suspicious QR", category: "unknown", wallet: null, status: "FLAGGED", registeredAt: tx.timestamp, blockIndex: block.index, blockHash: block.hash, txId: tx.txId, reportCount: 1, reports: [{ reason: tx.reason, timestamp: tx.timestamp, reporter: tx.reporter }], revokedAt: null });
        }
      }
    }
    return Array.from(records.values()).sort((a, b) => new Date(b.registeredAt) - new Date(a.registeredAt));
  }

  function verifyIntegrity() {
    const chain = loadChain();
    const issues = [];
    const target = "0".repeat(DIFFICULTY);
    for (let i = 0; i < chain.length; i++) {
      const cur = chain[i];
      if (cur.hash !== calcBlockHash(cur)) issues.push("Block #" + i + " hash mismatch");
      if (!cur.hash.startsWith(target)) issues.push("Block #" + i + " fails PoW difficulty");
      if (i > 0 && cur.previousHash !== chain[i - 1].hash) issues.push("Block #" + i + " previousHash link broken");
    }
    return { valid: issues.length === 0, totalBlocks: chain.length, difficulty: DIFFICULTY, issues };
  }

  async function handle(rawUrl, options = {}) {
    const u = new URL(rawUrl, "http://local.qrshield");
    const pathname = u.pathname.replace(/^\.?/, "");
    const method = (options.method || "GET").toUpperCase();
    const body = options.body ? (typeof options.body === "string" ? JSON.parse(options.body) : options.body) : {};

    if (pathname === "/api/stats" && method === "GET") {
      const chain = loadChain();
      const records = getRegistryState();
      const integrity = verifyIntegrity();
      const businesses = new Set(records.filter((r) => r.businessName).map((r) => r.businessName.toLowerCase()));
      return { totalBlocks: chain.length, chainValid: integrity.valid, difficulty: integrity.difficulty, algorithm: "SHA-256 + Proof-of-Work", verifiedCount: records.filter((r) => r.status === "VERIFIED").length, revokedCount: records.filter((r) => r.status === "REVOKED").length, flaggedCount: records.filter((r) => r.status === "FLAGGED").length, businessCount: businesses.size, totalReports: records.reduce((a, r) => a + (r.reportCount || 0), 0), totalRecords: records.length, latestBlockHash: chain[chain.length - 1].hash, genesisTimestamp: chain[0]?.timestamp || null, threatIntel: { openPhishCount: 0, phishArmyCount: 0, certPlCount: 0 } };
    }

    if (pathname === "/api/verify" && method === "POST") {
      const trimmed = String(body.payload || "").trim();
      if (!trimmed) throw new Error("QR payload is required.");
      const payloadHash = sha256Hex(trimmed);
      const record = getRegistryState().find((r) => r.payloadHash === payloadHash) || null;
      const analysis = await analyzePayloadLive(trimmed);
      const bcEngine = record
        ? { engine: "QRShield Blockchain Ledger", category: "On-Chain Registry", status: record.status === "VERIFIED" ? "CLEAN" : "MALICIOUS", detail: record.status === "VERIFIED" ? "Verified by " + record.businessName : record.status }
        : { engine: "QRShield Blockchain Ledger", category: "On-Chain Registry", status: "INFO", detail: "Not registered in merchant ledger" };
      analysis.engines = [bcEngine, ...analysis.engines];
      const malicious = analysis.engines.filter((e) => e.status === "MALICIOUS").length;
      const suspicious = analysis.engines.filter((e) => e.status === "SUSPICIOUS").length;
      let verdict = "UNVERIFIED";
      let verdictMessage = "Not registered in QRShield ledger. Start the Node server (npm start) for full OpenPhish, CERT.pl, RDAP, TLS & HTML scanning.";
      if (record) {
        if (record.status === "VERIFIED" && malicious === 0) { verdict = "VERIFIED"; verdictMessage = "Authenticated on-chain by " + record.businessName + " (" + record.businessDomain + ")."; }
        else if (record.status === "REVOKED") { verdict = "REVOKED"; verdictMessage = "WARNING: Revoked by " + record.businessName + "."; }
        else { verdict = "FLAGGED"; verdictMessage = "DANGER: Malicious signals detected."; }
      } else if (analysis.riskLevel === "HIGH" || malicious > 0) {
        verdict = "FLAGGED"; verdictMessage = "DANGER: Threat checks flagged suspicious or malicious signals.";
      } else if (analysis.trustScore >= 80) {
        verdictMessage = "Not in merchant ledger, but verified high-trust via Tranco Top-1M & Cloudflare Security DNS.";
      }
      let effTrust = analysis.trustScore;
      if (record?.status === "VERIFIED" && malicious === 0) effTrust = Math.min(100, effTrust + 22);
      else if (verdict === "FLAGGED" || verdict === "REVOKED") effTrust = Math.min(effTrust, 15);
      const effRisk = 100 - effTrust;
      return { payload: trimmed, payloadHash, verdict, verdictMessage, record, analysis: { ...analysis, riskScore: effRisk, trustScore: effTrust, detectionSummary: { malicious, suspicious, clean: analysis.engines.filter((e) => e.status === "CLEAN").length, total: analysis.engines.length } }, isSafeToOpen: (verdict === "VERIFIED" || (verdict === "UNVERIFIED" && effTrust >= 80)) && effRisk < 25 };
    }

    if (pathname === "/api/register" && method === "POST") {
      const { payload, businessName, businessDomain, label, category, wallet } = body;
      if (!payload || !businessName || !businessDomain || !label) throw new Error("payload, businessName, businessDomain, and label are required.");
      const trimmed = String(payload).trim();
      const payloadHash = sha256Hex(trimmed);
      const existing = getRegistryState().find((r) => r.payloadHash === payloadHash);
      if (existing && existing.status === "VERIFIED") throw new Error("This QR payload is already registered and verified on the blockchain.");
      const { block, transaction } = appendTx({ type: "REGISTER_QR", payloadHash, payloadPreview: trimmed.length > 120 ? trimmed.slice(0, 120) + "..." : trimmed, businessName: String(businessName).trim(), businessDomain: String(businessDomain).trim().toLowerCase(), label: String(label).trim(), category: ["url", "payment", "document"].includes(category) ? category : "url", wallet: wallet && String(wallet).trim() ? String(wallet).trim() : "0x" + sha256Hex(businessName + businessDomain).slice(0, 40) });
      return { message: "QR code hash registered and mined onto the blockchain.", payloadHash, blockIndex: block.index, blockHash: block.hash, transaction, qrDataUrl: makeQrDataUrl(trimmed, 300) };
    }

    if (pathname === "/api/revoke" && method === "POST") {
      const normalized = String(body.payloadHash || "").trim().toLowerCase();
      const existing = getRegistryState().find((r) => r.payloadHash === normalized);
      if (!existing) throw new Error("QR hash not found in registry.");
      if (existing.status === "REVOKED") throw new Error("QR code is already revoked.");
      const { block, transaction } = appendTx({ type: "REVOKE_QR", payloadHash: normalized, reason: body.reason || "Revoked by business owner" });
      return { message: "QR code revoked on the blockchain.", blockIndex: block.index, blockHash: block.hash, transaction };
    }

    if (pathname === "/api/report" && method === "POST") {
      const resolvedHash = body.payloadHash ? String(body.payloadHash).trim().toLowerCase() : body.payload ? sha256Hex(String(body.payload).trim()) : null;
      if (!resolvedHash) throw new Error("payload or payloadHash is required.");
      const { block, transaction } = appendTx({ type: "REPORT_QR", payloadHash: resolvedHash, payloadPreview: body.payload ? String(body.payload).trim().slice(0, 120) : "", reason: body.reason || "Reported as suspicious/phishing QR", reporter: body.reporter || "Anonymous User" });
      return { message: "Suspicious QR code reported and recorded on the blockchain.", payloadHash: resolvedHash, blockIndex: block.index, blockHash: block.hash, transaction };
    }

    if (pathname === "/api/registry" && method === "GET") {
      let records = getRegistryState();
      const status = u.searchParams.get("status");
      const q = (u.searchParams.get("q") || "").trim().toLowerCase();
      if (status && status !== "ALL") records = records.filter((r) => r.status === status.toUpperCase());
      if (q) records = records.filter((r) => (r.label && r.label.toLowerCase().includes(q)) || (r.businessName && r.businessName.toLowerCase().includes(q)) || (r.businessDomain && r.businessDomain.toLowerCase().includes(q)) || (r.payloadHash && r.payloadHash.includes(q)) || (r.payloadPreview && r.payloadPreview.toLowerCase().includes(q)));
      return { records };
    }

    if (pathname === "/api/qr-image" && method === "GET") {
      const payload = (u.searchParams.get("payload") || "").trim();
      if (!payload) throw new Error("payload query parameter is required.");
      return { payload, payloadHash: sha256Hex(payload), qrDataUrl: makeQrDataUrl(payload, 300) };
    }

    if (pathname === "/api/chain" && method === "GET") { const chain = loadChain(); return { chain: chain.slice().reverse(), totalBlocks: chain.length }; }
    if (pathname === "/api/chain/verify" && method === "GET") return verifyIntegrity();
    if (pathname === "/api/intel/status" && method === "GET") return { openPhishCount: 0, phishArmyCount: 0, certPlCount: 0, rdapTldsCount: 0, lastFeedSync: null };
    if (pathname === "/api/intel/live-phish" && method === "GET") return { source: "Local Mode", count: 0, samples: [], note: "Run npm start to stream live active URLs from OpenPhish." };
    if (pathname === "/api/contract" && method === "GET") return { filename: "contracts/QRRegistry.sol", solidityVersion: "^0.8.20", license: "MIT", lineCount: EMBEDDED_CONTRACT.split("\n").length, source: EMBEDDED_CONTRACT };

    throw new Error("Unsupported endpoint: " + pathname);
  }

  global.QRShieldLocalChain = { sha256: sha256Hex, handle, makeQrDataUrl };
})(window);
