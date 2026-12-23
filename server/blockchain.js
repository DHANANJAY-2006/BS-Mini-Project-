const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const DATA_FILE = path.join(__dirname, 'chain_data.json');
const DIFFICULTY = 2; // Lightweight PoW (leading "00") so mining is instant for live demos

function sha256(data) {
  return crypto.createHash('sha256').update(String(data)).digest('hex');
}

class Block {
  constructor(index, timestamp, transactions, previousHash = '', nonce = 0, hash = '') {
    this.index = index;
    this.timestamp = timestamp;
    this.transactions = transactions;
    this.previousHash = previousHash;
    this.nonce = nonce;
    this.hash = hash || this.calculateHash();
  }

  calculateHash() {
    return sha256(
      `${this.index}|${this.timestamp}|${JSON.stringify(this.transactions)}|${this.previousHash}|${this.nonce}`
    );
  }

  mine(difficulty = DIFFICULTY) {
    const target = '0'.repeat(difficulty);
    while (!this.hash.startsWith(target)) {
      this.nonce += 1;
      this.hash = this.calculateHash();
    }
  }
}

class QRBlockchain {
  constructor() {
    this.chain = [];
    this.loadOrInit();
  }

  loadOrInit() {
    if (fs.existsSync(DATA_FILE)) {
      try {
        const raw = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
        if (Array.isArray(raw.chain) && raw.chain.length > 0) {
          this.chain = raw.chain.map(
            (b) => new Block(b.index, b.timestamp, b.transactions, b.previousHash, b.nonce, b.hash)
          );
          return;
        }
      } catch (err) {
        console.warn('Could not read chain_data.json, re-initializing ledger:', err.message);
      }
    }
    this.initializeSeedChain();
  }

  save() {
    fs.writeFileSync(DATA_FILE, JSON.stringify({ chain: this.chain }, null, 2), 'utf8');
  }

  createGenesisBlock() {
    const genesis = new Block(
      0,
      new Date().toISOString(),
      [
        {
          type: 'GENESIS',
          note: 'QRShield Blockchain Verification Registry Genesis Block',
          version: '1.0.0',
        },
      ],
      '0'.repeat(64)
    );
    genesis.mine(DIFFICULTY);
    return genesis;
  }

  initializeSeedChain() {
    this.chain = [this.createGenesisBlock()];

    const seedEntries = [
      {
        type: 'REGISTER_QR',
        payloadHash: sha256('https://portal.university.edu/fee-payment'),
        payloadPreview: 'https://portal.university.edu/fee-payment',
        businessName: 'University Finance Office',
        businessDomain: 'university.edu',
        label: 'Official Tuition Fee Portal',
        category: 'url',
        wallet: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F',
      },
      {
        type: 'REGISTER_QR',
        payloadHash: sha256('upi://pay?pa=campusstore@okicici&pn=CampusStore&cu=INR'),
        payloadPreview: 'upi://pay?pa=campusstore@okicici&pn=CampusStore&cu=INR',
        businessName: 'Campus Store Pvt Ltd',
        businessDomain: 'campusstore.in',
        label: 'Main Counter UPI Payment',
        category: 'payment',
        wallet: '0x3f5CE5FBFe3E9af3971dD833D26bA9b5C936f0bE',
      },
      {
        type: 'REGISTER_QR',
        payloadHash: sha256('https://verify.banksecure.example/login'),
        payloadPreview: 'https://verify.banksecure.example/login',
        businessName: 'BankSecure Demo',
        businessDomain: 'banksecure.example',
        label: 'Official Branch Check-In',
        category: 'url',
        wallet: '0x28C6c06298d514Db089934071355E5743bf21d60',
      },
      {
        type: 'REPORT_QR',
        payloadHash: sha256('http://198.51.100.42/free-kyc-update?ref=urgent'),
        payloadPreview: 'http://198.51.100.42/free-kyc-update?ref=urgent',
        reason: 'Suspected KYC phishing site served over raw IP and HTTP',
        reporter: 'Security Scanner Node',
      },
    ];

    for (const tx of seedEntries) {
      this.addTransaction(tx, false);
    }
    this.save();
  }

  getLatestBlock() {
    return this.chain[this.chain.length - 1];
  }

  addTransaction(transaction, persist = true) {
    const txWithMeta = {
      txId: sha256(`${Date.now()}|${Math.random()}|${JSON.stringify(transaction)}`).slice(0, 24),
      timestamp: new Date().toISOString(),
      ...transaction,
    };
    const newBlock = new Block(
      this.chain.length,
      new Date().toISOString(),
      [txWithMeta],
      this.getLatestBlock().hash
    );
    newBlock.mine(DIFFICULTY);
    this.chain.push(newBlock);
    if (persist) this.save();
    return { block: newBlock, transaction: txWithMeta };
  }

  /**
   * Reconstruct current registry state by replaying all on-chain transactions.
   */
  getRegistryState() {
    const records = new Map();

    for (const block of this.chain) {
      for (const tx of block.transactions) {
        if (tx.type === 'REGISTER_QR') {
          records.set(tx.payloadHash, {
            payloadHash: tx.payloadHash,
            payloadPreview: tx.payloadPreview || '',
            businessName: tx.businessName,
            businessDomain: tx.businessDomain,
            label: tx.label,
            category: tx.category || 'url',
            wallet: tx.wallet || '0x0000000000000000000000000000000000000000',
            status: 'VERIFIED',
            registeredAt: tx.timestamp,
            blockIndex: block.index,
            blockHash: block.hash,
            txId: tx.txId,
            reportCount: 0,
            reports: [],
            revokedAt: null,
          });
        } else if (tx.type === 'REVOKE_QR') {
          const existing = records.get(tx.payloadHash);
          if (existing) {
            existing.status = 'REVOKED';
            existing.revokedAt = tx.timestamp;
            existing.revokeReason = tx.reason || 'Revoked by business owner';
            existing.revokeBlockIndex = block.index;
          }
        } else if (tx.type === 'REPORT_QR') {
          const existing = records.get(tx.payloadHash);
          if (existing) {
            existing.reportCount += 1;
            existing.reports.push({ reason: tx.reason, timestamp: tx.timestamp, reporter: tx.reporter });
            if (existing.status === 'UNVERIFIED' && existing.reportCount >= 1) {
              existing.status = 'FLAGGED';
            }
          } else {
            records.set(tx.payloadHash, {
              payloadHash: tx.payloadHash,
              payloadPreview: tx.payloadPreview || '',
              businessName: null,
              businessDomain: null,
              label: 'Reported Suspicious QR',
              category: 'unknown',
              wallet: null,
              status: 'FLAGGED',
              registeredAt: tx.timestamp,
              blockIndex: block.index,
              blockHash: block.hash,
              txId: tx.txId,
              reportCount: 1,
              reports: [{ reason: tx.reason, timestamp: tx.timestamp, reporter: tx.reporter }],
              revokedAt: null,
            });
          }
        }
      }
    }

    return Array.from(records.values()).sort(
      (a, b) => new Date(b.registeredAt) - new Date(a.registeredAt)
    );
  }

  verifyHash(payloadHash) {
    const normalized = String(payloadHash).trim().toLowerCase();
    const record = this.getRegistryState().find((r) => r.payloadHash === normalized);
    return record || null;
  }

  verifyChainIntegrity() {
    const issues = [];
    const target = '0'.repeat(DIFFICULTY);

    for (let i = 0; i < this.chain.length; i++) {
      const current = this.chain[i];
      const recalculated = current.calculateHash();

      if (current.hash !== recalculated) {
        issues.push(`Block #${i} hash mismatch (expected ${recalculated}, got ${current.hash})`);
      }
      if (!current.hash.startsWith(target)) {
        issues.push(`Block #${i} does not satisfy proof-of-work difficulty (${DIFFICULTY})`);
      }
      if (i > 0) {
        const previous = this.chain[i - 1];
        if (current.previousHash !== previous.hash) {
          issues.push(`Block #${i} previousHash link is broken`);
        }
      }
    }

    return {
      valid: issues.length === 0,
      totalBlocks: this.chain.length,
      difficulty: DIFFICULTY,
      issues,
    };
  }
}

module.exports = { QRBlockchain, sha256 };
