const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const QRCode = require('qrcode');
const { QRBlockchain, sha256 } = require('./blockchain');
const { analyzePayload } = require('./analyzer');

const app = express();
const PORT = process.env.PORT || 3000;
const blockchain = new QRBlockchain();
const CONTRACT_PATH = path.join(__dirname, '..', 'contracts', 'QRRegistry.sol');

app.use(cors());
app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, '..', 'public')));

// ─── API: Health & Summary Stats ───────────────────────────────────────────────
app.get('/api/stats', (req, res) => {
  const records = blockchain.getRegistryState();
  const integrity = blockchain.verifyChainIntegrity();
  const uniqueBusinesses = new Set(
    records.filter((r) => r.businessName).map((r) => r.businessName.toLowerCase())
  );
  const totalReports = records.reduce((acc, r) => acc + (r.reportCount || 0), 0);

  res.json({
    totalBlocks: blockchain.chain.length,
    chainValid: integrity.valid,
    difficulty: integrity.difficulty,
    algorithm: 'SHA-256 + Proof-of-Work',
    verifiedCount: records.filter((r) => r.status === 'VERIFIED').length,
    revokedCount: records.filter((r) => r.status === 'REVOKED').length,
    flaggedCount: records.filter((r) => r.status === 'FLAGGED').length,
    businessCount: uniqueBusinesses.size,
    totalReports,
    totalRecords: records.length,
    latestBlockHash: blockchain.getLatestBlock().hash,
    genesisTimestamp: blockchain.chain[0]?.timestamp || null,
  });
});

// ─── API: Generate QR PNG Data URL for Any Payload ─────────────────────────────
app.get('/api/qr-image', async (req, res) => {
  const payload = String(req.query.payload || '').trim();
  if (!payload) {
    return res.status(400).json({ error: 'payload query parameter is required.' });
  }
  try {
    const qrDataUrl = await QRCode.toDataURL(payload, {
      width: 300,
      margin: 2,
      errorCorrectionLevel: 'M',
      color: { dark: '#0f172a', light: '#ffffff' },
    });
    res.json({ payload, payloadHash: sha256(payload), qrDataUrl });
  } catch (err) {
    res.status(500).json({ error: `Failed to generate QR code: ${err.message}` });
  }
});

// ─── API: Serve Real Solidity Smart Contract Source ────────────────────────────
app.get('/api/contract', (req, res) => {
  try {
    const source = fs.readFileSync(CONTRACT_PATH, 'utf8');
    res.json({
      filename: 'contracts/QRRegistry.sol',
      solidityVersion: '^0.8.20',
      license: 'MIT',
      lineCount: source.split('\n').length,
      source,
    });
  } catch (err) {
    res.status(500).json({ error: `Unable to read smart contract: ${err.message}` });
  }
});

// ─── API: Verify QR Payload Against Blockchain + Heuristics ───────────────────
app.post('/api/verify', (req, res) => {
  const { payload } = req.body || {};
  if (!payload || !String(payload).trim()) {
    return res.status(400).json({ error: 'QR payload is required.' });
  }

  const trimmed = String(payload).trim();
  const payloadHash = sha256(trimmed);
  const record = blockchain.verifyHash(payloadHash);
  const analysis = analyzePayload(trimmed);

  let verdict = 'UNVERIFIED';
  let verdictMessage =
    'This QR code is not registered on the blockchain. Proceed with caution before opening or paying.';

  if (record) {
    if (record.status === 'VERIFIED') {
      verdict = 'VERIFIED';
      verdictMessage = `Authenticated on-chain by ${record.businessName} (${record.businessDomain}).`;
    } else if (record.status === 'REVOKED') {
      verdict = 'REVOKED';
      verdictMessage = `WARNING: This QR code was revoked by ${record.businessName}. Do not use it.`;
    } else if (record.status === 'FLAGGED') {
      verdict = 'FLAGGED';
      const reportWord = record.reportCount === 1 ? 'report' : 'reports';
      verdictMessage = `DANGER: This QR code has been flagged as malicious on-chain (${record.reportCount} ${reportWord}).`;
    }
  } else if (analysis.riskLevel === 'HIGH') {
    verdictMessage =
      'DANGER: Unregistered QR code with high phishing risk indicators. Do not open or make payments.';
  }

  res.json({
    payload: trimmed,
    payloadHash,
    verdict,
    verdictMessage,
    record,
    analysis,
    isSafeToOpen: verdict === 'VERIFIED' && analysis.riskLevel !== 'HIGH',
  });
});

// ─── API: Register an Official Business QR Code On-Chain ──────────────────────
app.post('/api/register', async (req, res) => {
  const { payload, businessName, businessDomain, label, category, wallet } = req.body || {};

  if (!payload || !businessName || !businessDomain || !label) {
    return res.status(400).json({
      error: 'payload, businessName, businessDomain, and label are required.',
    });
  }

  const trimmed = String(payload).trim();
  const payloadHash = sha256(trimmed);
  const existing = blockchain.verifyHash(payloadHash);

  if (existing && existing.status === 'VERIFIED') {
    return res.status(409).json({
      error: 'This QR payload is already registered and verified on the blockchain.',
      payloadHash,
      record: existing,
    });
  }

  const { block, transaction } = blockchain.addTransaction({
    type: 'REGISTER_QR',
    payloadHash,
    payloadPreview: trimmed.length > 120 ? `${trimmed.slice(0, 120)}...` : trimmed,
    businessName: String(businessName).trim(),
    businessDomain: String(businessDomain).trim().toLowerCase(),
    label: String(label).trim(),
    category: ['url', 'payment', 'document'].includes(category) ? category : 'url',
    wallet:
      wallet && String(wallet).trim()
        ? String(wallet).trim()
        : `0x${sha256(businessName + businessDomain).slice(0, 40)}`,
  });

  try {
    const qrDataUrl = await QRCode.toDataURL(trimmed, {
      width: 280,
      margin: 2,
      color: { dark: '#0f172a', light: '#ffffff' },
    });

    res.status(201).json({
      message: 'QR code hash registered and mined onto the blockchain.',
      payloadHash,
      blockIndex: block.index,
      blockHash: block.hash,
      transaction,
      qrDataUrl,
    });
  } catch (err) {
    res.status(500).json({ error: `Registered on-chain, but QR generation failed: ${err.message}` });
  }
});

// ─── API: Revoke a Registered QR Code ─────────────────────────────────────────
app.post('/api/revoke', (req, res) => {
  const { payloadHash, reason } = req.body || {};
  if (!payloadHash) {
    return res.status(400).json({ error: 'payloadHash is required.' });
  }

  const normalized = String(payloadHash).trim().toLowerCase();
  const existing = blockchain.verifyHash(normalized);
  if (!existing) {
    return res.status(404).json({ error: 'QR hash not found in registry.' });
  }
  if (existing.status === 'REVOKED') {
    return res.status(409).json({ error: 'QR code is already revoked.' });
  }

  const { block, transaction } = blockchain.addTransaction({
    type: 'REVOKE_QR',
    payloadHash: normalized,
    reason: reason && String(reason).trim() ? String(reason).trim() : 'Revoked by business owner',
  });

  res.json({
    message: 'QR code revoked on the blockchain.',
    blockIndex: block.index,
    blockHash: block.hash,
    transaction,
  });
});

// ─── API: Report Suspicious / Malicious QR Code ───────────────────────────────
app.post('/api/report', (req, res) => {
  const { payload, payloadHash, reason, reporter } = req.body || {};
  const resolvedHash = payloadHash
    ? String(payloadHash).trim().toLowerCase()
    : payload
      ? sha256(String(payload).trim())
      : null;

  if (!resolvedHash) {
    return res.status(400).json({ error: 'payload or payloadHash is required.' });
  }

  const { block, transaction } = blockchain.addTransaction({
    type: 'REPORT_QR',
    payloadHash: resolvedHash,
    payloadPreview: payload ? String(payload).trim().slice(0, 120) : '',
    reason: reason && String(reason).trim() ? String(reason).trim() : 'Reported as suspicious/phishing QR',
    reporter: reporter && String(reporter).trim() ? String(reporter).trim() : 'Anonymous User',
  });

  res.status(201).json({
    message: 'Suspicious QR code reported and recorded on the blockchain.',
    payloadHash: resolvedHash,
    blockIndex: block.index,
    blockHash: block.hash,
    transaction,
  });
});

// ─── API: Registry List ───────────────────────────────────────────────────────
app.get('/api/registry', (req, res) => {
  const { status, q } = req.query;
  let records = blockchain.getRegistryState();

  if (status && status !== 'ALL') {
    records = records.filter((r) => r.status === status.toUpperCase());
  }
  if (q && String(q).trim()) {
    const query = String(q).trim().toLowerCase();
    records = records.filter(
      (r) =>
        (r.label && r.label.toLowerCase().includes(query)) ||
        (r.businessName && r.businessName.toLowerCase().includes(query)) ||
        (r.businessDomain && r.businessDomain.toLowerCase().includes(query)) ||
        (r.payloadHash && r.payloadHash.includes(query)) ||
        (r.payloadPreview && r.payloadPreview.toLowerCase().includes(query))
    );
  }

  res.json({ records });
});

// ─── API: Blockchain Explorer & Integrity Check ───────────────────────────────
app.get('/api/chain', (req, res) => {
  res.json({
    chain: blockchain.chain.slice().reverse(),
    totalBlocks: blockchain.chain.length,
  });
});

app.get('/api/chain/verify', (req, res) => {
  res.json(blockchain.verifyChainIntegrity());
});

// Explicit JSON 404 for unknown API routes (never return HTML for /api/*)
app.all('/api/*', (req, res) => {
  res.status(404).json({ error: `API route not found: ${req.method} ${req.path}` });
});

// Fallback to SPA index
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'public', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`QRShield server running at http://localhost:${PORT}`);
});
