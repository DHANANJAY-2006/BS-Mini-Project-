# QRShield — Malicious QR Code Verification Registry Using Blockchain

A full-stack blockchain security application that stops **QR-code phishing (quishing)** by letting businesses publish official payment/URL QR SHA-256 hashes on-chain and allowing users to verify any QR code **before opening the link or making a payment**.

---

## Key Features

- **Multi-Engine Real-Time Threat Intelligence (10+ Live Checks, Zero Keys Required):**
  - **OpenPhish Live Feed** & **Phishing Army Blocklist** (148,000+ active phishing URLs & domains synced automatically).
  - **PhishStats API** & **URLScan.io Public Search API** for historical malicious scan verdicts.
  - **Authoritative IANA RDAP Lookup** (1,200+ TLDs) for exact domain age & registrar verification.
  - **Tranco Global Top-1M Domain Rank** for established site reputation calibration (`0–100` Trust & Risk Scores).
  - **Live TLS/SSL Certificate Audit** (CA trust, issuer, expiry days) & **DNS / SPF / DMARC** inspection.
  - **Redirect Unshortener & Download Guard** (traces multi-hop `301`/`302` redirects and blocks `.apk`/`.exe` payloads).
  - **Brand Impersonation & Typosquatting Engine** (Levenshtein + homoglyph detection against PayPal, Google, Microsoft, Apple, SBI, HDFC, ICICI, Paytm, PhonePe, Binance, GitHub, etc.) + **UPI PSP Validator**.
  - **Optional External APIs:** Plug in your own VirusTotal v3 (70+ AV engines) or Google Safe Browsing key in the browser session UI.
- **Business QR Registration & Generator:**
  - Businesses register official URL, payment (UPI/wallet), or document QR payloads onto the blockchain.
  - Automatically mines a new block and generates a **downloadable PNG QR code**.
- **On-Chain Registry & Revocation:**
  - Search and filter all verified, revoked, and flagged QR records.
  - Businesses can revoke compromised or rotated QR codes with an immutable on-chain record.
- **Community Malicious QR Reporting:**
  - Users can report suspicious QR codes directly from the verification view to warn others.
- **Blockchain Explorer & Integrity Verification:**
  - Inspect mined blocks (hash, previous hash, nonce, timestamp, transaction data) and run a one-click chain integrity check.
- **Ethereum / EVM Smart Contract Included:**
  - Production-ready Solidity contract at [`contracts/QRRegistry.sol`](contracts/QRRegistry.sol) for deployment on Ethereum Sepolia, Polygon Amoy, or Hardhat local networks.

---

## Tech Stack

- **Backend:** Node.js, Express, `qrcode`, Node `crypto` (SHA-256 PoW blockchain ledger)
- **Frontend:** HTML5, CSS3, Vanilla JavaScript, `jsQR` (camera & image decoding)
- **Smart Contract:** Solidity `^0.8.20` (`contracts/QRRegistry.sol`)

---

## Project Structure

```text
BS-Mini-Project-/
├── contracts/
│   └── QRRegistry.sol      # Solidity smart contract for EVM deployment
├── public/
│   ├── index.html          # Main dashboard UI
│   ├── styles.css          # Clean, responsive professional styling
│   └── app.js              # Scanner, registration, registry & explorer logic
├── server/
│   ├── analyzer.js         # Lightweight heuristic analyzer module
│   ├── blockchain.js       # SHA-256 hash-chained PoW ledger with persistence
│   ├── index.js            # Express REST API & static server
│   └── threat-intel.js     # Multi-engine live threat-intelligence & forensic pipeline
├── package.json
└── README.md
```

---

## Getting Started

```bash
git clone https://github.com/DHANANJAY-2006/BS-Mini-Project-.git
cd BS-Mini-Project-
npm install
npm start
```

Open **http://localhost:3000** in your browser.

> **Dual-Mode (Zero-404) Architecture:** When run via `npm start`, QRShield uses the live Node.js Express REST API persisted to `server/chain_data.json`. When opened as a static site (e.g., GitHub Pages, VS Code Live Server, or `public/index.html` directly), it automatically switches to its built-in client-side SHA-256 PoW blockchain engine (`public/local-chain.js`) with `localStorage` persistence and local offline QR encoding/decoding (`public/vendor/`).

---

## API Endpoints

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/stats` | Registry counts, trusted entity count, consensus metadata & chain validity |
| `POST` | `/api/verify` | Verify a QR payload hash on-chain + phishing heuristics |
| `POST` | `/api/register` | Register an official QR hash, mine a block & return PNG QR |
| `POST` | `/api/revoke` | Revoke a registered QR hash on-chain |
| `POST` | `/api/report` | Report a suspicious/malicious QR code on-chain |
| `GET` | `/api/registry` | List/search/filter all on-chain QR records |
| `GET` | `/api/qr-image` | Generate a high-contrast PNG QR image data URL for any payload |
| `GET` | `/api/chain` | Fetch all mined blocks in the ledger |
| `GET` | `/api/chain/verify` | Verify SHA-256 links and PoW integrity across all blocks |
| `GET` | `/api/intel/status` | Live counts for OpenPhish, Phishing Army & IANA RDAP feeds |
| `GET` | `/api/intel/live-phish` | Fetch active live phishing URLs from OpenPhish for testing |
| `GET` | `/api/contract` | Serve the production Solidity smart contract source (`contracts/QRRegistry.sol`) |

---

## License

MIT
