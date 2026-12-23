const appState = {
  cameraStream: null,
  scanTimer: null,
  statusFilter: 'ALL',
  contractSource: '',
  pendingModalConfirm: null,
  mode: 'detecting', // 'api' | 'local'
  modeChecked: null,
};

// ─── Helpers ──────────────────────────────────────────────────────────────────
function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function shortHash(hash, head = 10, tail = 6) {
  if (!hash) return '—';
  if (hash.length <= head + tail + 3) return hash;
  return `${hash.slice(0, head)}…${hash.slice(-tail)}`;
}

function formatDate(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function formatCategory(cat) {
  const map = { url: 'URL', payment: 'Payment', document: 'Document', unknown: 'Unknown' };
  return map[String(cat || '').toLowerCase()] || String(cat || 'Unknown');
}

function showToast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.remove('hidden');
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => el.classList.add('hidden'), 3200);
}

document.getElementById('toast').addEventListener('click', () => {
  document.getElementById('toast').classList.add('hidden');
});

// Mobile navigation drawer toggle
const mobileMenuBtn = document.getElementById('mobileMenuBtn');
const mobileNavDrawer = document.getElementById('mobileNavDrawer');
if (mobileMenuBtn && mobileNavDrawer) {
  mobileMenuBtn.addEventListener('click', () => {
    const isHidden = mobileNavDrawer.classList.toggle('hidden');
    mobileMenuBtn.setAttribute('aria-expanded', isHidden ? 'false' : 'true');
  });
  mobileNavDrawer.querySelectorAll('a').forEach((link) => {
    link.addEventListener('click', () => {
      mobileNavDrawer.classList.add('hidden');
      mobileMenuBtn.setAttribute('aria-expanded', 'false');
    });
  });
}

async function copyText(text, label = 'Copied to clipboard') {
  try {
    await navigator.clipboard.writeText(text);
    showToast(label);
  } catch {
    showToast('Copy failed — select and copy manually.');
  }
}

async function computeSha256Browser(text) {
  if (window.crypto && window.crypto.subtle) {
    try {
      const data = new TextEncoder().encode(text);
      const hashBuffer = await window.crypto.subtle.digest('SHA-256', data);
      return Array.from(new Uint8Array(hashBuffer))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
    } catch {}
  }
  if (window.QRShieldLocalChain) {
    return window.QRShieldLocalChain.sha256(text);
  }
  return '';
}

async function detectBackendMode() {
  if (appState.mode !== 'detecting') return appState.mode;
  if (appState.modeChecked) return appState.modeChecked;

  appState.modeChecked = (async () => {
    // file:// always uses local in-browser blockchain engine
    if (window.location.protocol === 'file:') {
      appState.mode = 'local';
      return 'local';
    }
    try {
      const res = await fetch('./api/stats', { method: 'GET', cache: 'no-store' });
      const contentType = res.headers.get('content-type') || '';
      if (res.ok && contentType.includes('application/json')) {
        appState.mode = 'api';
        return 'api';
      }
    } catch {}
    appState.mode = 'local';
    return 'local';
  })();

  return appState.modeChecked;
}

async function api(url, options = {}) {
  const mode = await detectBackendMode();

  if (mode === 'local') {
    if (!window.QRShieldLocalChain) {
      throw new Error('Local blockchain engine failed to initialize.');
    }
    return window.QRShieldLocalChain.handle(url, options);
  }

  const normalizedUrl = url.startsWith('/api/') ? `.${url}` : url;
  const res = await fetch(normalizedUrl, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
  });

  // If the server responds with 404 HTML (e.g., static host or older backend), fall back cleanly
  const contentType = res.headers.get('content-type') || '';
  if (res.status === 404 && !contentType.includes('application/json') && window.QRShieldLocalChain) {
    appState.mode = 'local';
    return window.QRShieldLocalChain.handle(url, options);
  }

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

// ─── Modal Utilities ──────────────────────────────────────────────────────────
function openModal(id) {
  document.getElementById(id).classList.remove('hidden');
}

function closeModal(id) {
  document.getElementById(id).classList.add('hidden');
  if (id === 'actionModal') appState.pendingModalConfirm = null;
}

document.querySelectorAll('[data-close-modal]').forEach((btn) => {
  btn.addEventListener('click', () => closeModal(btn.dataset.closeModal));
});

document.querySelectorAll('.modal-backdrop').forEach((backdrop) => {
  backdrop.addEventListener('click', (e) => {
    if (e.target === backdrop) closeModal(backdrop.id);
  });
});

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    closeModal('qrModal');
    closeModal('actionModal');
  }
});

function openActionModal({
  title,
  description,
  showInput = false,
  inputLabel = 'Reason',
  inputPlaceholder = 'Enter reason...',
  defaultValue = '',
  confirmText = 'Confirm',
  confirmVariant = 'primary',
  onConfirm,
}) {
  document.getElementById('actionModalTitle').textContent = title;
  document.getElementById('actionModalDesc').textContent = description;

  const inputWrap = document.getElementById('actionInputWrap');
  const inputEl = document.getElementById('actionModalInput');
  if (showInput) {
    document.getElementById('actionInputLabel').textContent = inputLabel;
    inputEl.placeholder = inputPlaceholder;
    inputEl.value = defaultValue;
    inputWrap.classList.remove('hidden');
  } else {
    inputWrap.classList.add('hidden');
  }

  const confirmBtn = document.getElementById('actionConfirmBtn');
  confirmBtn.textContent = confirmText;
  confirmBtn.className = `btn btn-${confirmVariant}`;

  appState.pendingModalConfirm = async () => {
    const val = showInput ? inputEl.value.trim() : null;
    closeModal('actionModal');
    await onConfirm(val);
  };

  openModal('actionModal');
  if (showInput) setTimeout(() => inputEl.focus(), 60);
}

document.getElementById('actionConfirmBtn').addEventListener('click', async () => {
  if (typeof appState.pendingModalConfirm === 'function') {
    await appState.pendingModalConfirm();
  }
});

// ─── Scroll Spy for Single-Page Navigation ────────────────────────────────────
const navLinks = Array.from(document.querySelectorAll('.nav-link'));
const trackedSections = navLinks
  .map((link) => document.querySelector(link.getAttribute('href')))
  .filter(Boolean);

if ('IntersectionObserver' in window && trackedSections.length) {
  const observer = new IntersectionObserver(
    (entries) => {
      const visible = entries
        .filter((e) => e.isIntersecting)
        .sort((a, b) => b.intersectionRatio - a.intersectionRatio);
      if (visible.length) {
        const activeId = `#${visible[0].target.id}`;
        navLinks.forEach((link) => {
          link.classList.toggle('active', link.getAttribute('href') === activeId);
        });
      }
    },
    { rootMargin: '-25% 0px -60% 0px', threshold: [0.05, 0.25, 0.5] }
  );
  trackedSections.forEach((sec) => observer.observe(sec));
}

// ─── Load Stats & Consensus Metadata ──────────────────────────────────────────
async function loadStats() {
  try {
    const stats = await api('/api/stats');
    document.getElementById('statVerified').textContent = stats.verifiedCount;
    document.getElementById('statFlagged').textContent = stats.flaggedCount;
    document.getElementById('statRevoked').textContent = stats.revokedCount;
    document.getElementById('statBlocks').textContent = stats.totalBlocks;
    document.getElementById('statBusinesses').textContent = stats.businessCount;
    document.getElementById('statMeta').textContent = `PoW Difficulty ${stats.difficulty} • Valid`;

    document.getElementById('consensusDiff').textContent = stats.difficulty;
    document.getElementById('latestHashShort').textContent = shortHash(stats.latestBlockHash, 14, 10);
    document.getElementById('genesisDate').textContent = formatDate(stats.genesisTimestamp);

    const modeLabel = appState.mode === 'local' ? 'Local Ledger' : 'Ledger Valid';
    const pill = document.getElementById('chainStatusPill');
    pill.className = `status-pill ${stats.chainValid ? 'valid' : 'invalid'}`;
    pill.innerHTML = `<span class="status-dot"></span><span>${
      stats.chainValid ? `${modeLabel} · ${stats.totalBlocks} Blocks` : 'Integrity Warning'
    }</span>`;
    pill.title =
      appState.mode === 'local'
        ? 'Running with built-in client-side SHA-256 PoW blockchain persisted in browser storage (zero backend required).'
        : 'Connected to live Node.js Express blockchain API.';
  } catch (err) {
    console.error('Failed to load stats:', err);
  }
}

async function refreshAll() {
  await Promise.all([loadStats(), loadRegistry(), loadChain()]);
}

// ─── Risk Gauge SVG Helper ────────────────────────────────────────────────────
function renderRiskGauge(score, level, verdict = '') {
  const radius = 29;
  const circ = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, Number(score) || 0));
  const offset = circ - (clamped / 100) * circ;
  const isBlockedStatus = verdict === 'REVOKED' || verdict === 'FLAGGED';
  const color =
    level === 'HIGH'
      ? '#dc2626'
      : level === 'MEDIUM'
        ? '#d97706'
        : isBlockedStatus
          ? '#64748b'
          : '#059669';

  return `
    <div class="risk-gauge-wrap">
      <div class="risk-gauge" aria-label="Heuristic URL phishing risk score ${clamped} out of 100">
        <svg width="72" height="72" viewBox="0 0 72 72">
          <circle cx="36" cy="36" r="${radius}" fill="none" stroke="rgba(15,23,42,0.12)" stroke-width="6" />
          <circle
            cx="36" cy="36" r="${radius}" fill="none"
            stroke="${color}" stroke-width="6" stroke-linecap="round"
            stroke-dasharray="${circ.toFixed(2)}"
            stroke-dashoffset="${offset.toFixed(2)}"
          />
        </svg>
        <div class="risk-gauge-text">
          <strong style="color:${color}">${clamped}</strong>
          <span>${escapeHtml(level)}</span>
        </div>
      </div>
      <span class="risk-gauge-caption">URL Risk</span>
    </div>
  `;
}

// ─── Section 01: Verify QR Payload ────────────────────────────────────────────
async function verifyPayload(payload) {
  const resultEl = document.getElementById('verifyResult');
  const tsEl = document.getElementById('verdictTimestamp');

  try {
    const data = await api('/api/verify', {
      method: 'POST',
      body: JSON.stringify({ payload }),
    });

    tsEl.textContent = `Checked ${new Date().toLocaleTimeString()}`;
    const isLink = /^https?:\/\//i.test(data.payload) || /^upi:\/\//i.test(data.payload);

    const warningsHtml =
      data.analysis.warnings && data.analysis.warnings.length
        ? `<ul class="warnings-list">${data.analysis.warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join('')}</ul>`
        : `<p class="warnings-ok">&#10003; No heuristic phishing indicators detected in this ${escapeHtml(data.analysis.type)} payload.</p>`;

    const issuerSection = data.record
      ? `
        <div class="meta-item">
          <div class="meta-key"><span>Registered Issuer</span></div>
          <div class="meta-val">
            <strong>${escapeHtml(data.record.businessName || 'Community Report')}</strong>
            ${data.record.businessDomain ? `<div class="muted" style="font-size:0.78rem;">${escapeHtml(data.record.businessDomain)}</div>` : ''}
          </div>
        </div>
        <div class="meta-item">
          <div class="meta-key"><span>Block Confirmation</span></div>
          <div class="meta-val">
            <strong>Block #${data.record.blockIndex}</strong>
            <div class="muted" style="font-size:0.78rem;">${escapeHtml(data.record.label)}</div>
          </div>
        </div>
        ${
          data.record.wallet
            ? `<div class="meta-item meta-item-full">
                <div class="meta-key">
                  <span>Issuer Wallet Address</span>
                  <button type="button" class="copy-inline" data-copy="${escapeHtml(data.record.wallet)}">Copy</button>
                </div>
                <div class="meta-val mono" style="font-size:0.76rem;">${escapeHtml(data.record.wallet)}</div>
              </div>`
            : ''
        }
      `
      : `
        <div class="meta-item">
          <div class="meta-key"><span>Ledger Status</span></div>
          <div class="meta-val"><strong>Not Found On-Chain</strong></div>
        </div>
        <div class="meta-item">
          <div class="meta-key"><span>Detected Type</span></div>
          <div class="meta-val" style="text-transform:capitalize;"><strong>${escapeHtml(data.analysis.type)}</strong></div>
        </div>
      `;

    const actionNavBtn = isLink
      ? data.isSafeToOpen
        ? `<a class="btn btn-primary" href="${escapeHtml(data.payload)}" target="_blank" rel="noopener noreferrer">Open Verified Link &#8599;</a>`
        : `<button class="btn btn-danger" type="button" id="forceOpenBtn">Proceed Anyway (Unsafe)</button>`
      : '';

    const verdictLabelMap = {
      VERIFIED: 'Authenticated & Trusted',
      UNVERIFIED: 'Unregistered — Caution Advised',
      REVOKED: 'Revoked Credential — Blocked',
      FLAGGED: 'Malicious Threat — Do Not Open',
    };

    resultEl.className = '';
    resultEl.innerHTML = `
      <div class="verdict-banner verdict-${data.verdict}">
        <div>
          <span class="verdict-title-tag">On-Chain Status: ${data.verdict}</span>
          <h4 class="verdict-heading">${verdictLabelMap[data.verdict] || data.verdict}</h4>
          <p class="verdict-msg">${escapeHtml(data.verdictMessage)}</p>
        </div>
        ${renderRiskGauge(data.analysis.riskScore, data.analysis.riskLevel, data.verdict)}
      </div>

      <div class="meta-grid">
        <div class="meta-item meta-item-full">
          <div class="meta-key">
            <span>Scanned Payload</span>
            <button type="button" class="copy-inline" data-copy="${escapeHtml(data.payload)}">Copy</button>
          </div>
          <div class="meta-val mono" style="font-size:0.78rem;">${escapeHtml(data.payload)}</div>
        </div>

        <div class="meta-item meta-item-full">
          <div class="meta-key">
            <span>SHA-256 Digest</span>
            <button type="button" class="copy-inline" data-copy="${escapeHtml(data.payloadHash)}">Copy Hash</button>
          </div>
          <div class="meta-val mono" style="font-size:0.75rem;">${escapeHtml(data.payloadHash)}</div>
        </div>

        ${issuerSection}
      </div>

      <div class="warnings-box">
        <h5>Heuristic Phishing Analysis (${data.analysis.riskScore}/100 Risk)</h5>
        ${warningsHtml}
      </div>

      <div class="verdict-actions">
        ${actionNavBtn}
        <button class="btn btn-secondary" type="button" id="reportQrBtn">Report as Malicious</button>
      </div>
    `;

    resultEl.querySelectorAll('[data-copy]').forEach((btn) => {
      btn.addEventListener('click', () => copyText(btn.dataset.copy));
    });

    const forceBtn = document.getElementById('forceOpenBtn');
    if (forceBtn) {
      forceBtn.addEventListener('click', () => {
        openActionModal({
          title: 'Unsafe Navigation Warning',
          description: `This QR code has status "${data.verdict}" with risk level "${data.analysis.riskLevel}". Opening unverified or flagged URLs can expose credentials or trigger fraudulent payments. Proceed only if you explicitly trust the source.`,
          showInput: false,
          confirmText: 'Open Anyway',
          confirmVariant: 'danger',
          onConfirm: () => window.open(data.payload, '_blank', 'noopener,noreferrer'),
        });
      });
    }

    document.getElementById('reportQrBtn').addEventListener('click', () => {
      openActionModal({
        title: 'Report Malicious QR Code',
        description: 'Submitting a report permanently records this QR hash as a suspected phishing threat in a newly mined block on the ledger.',
        showInput: true,
        inputLabel: 'Threat Reason / Observation',
        defaultValue: 'Suspected phishing / quishing attempt',
        confirmText: 'Submit Report & Mine Block',
        confirmVariant: 'danger',
        onConfirm: async (reason) => {
          try {
            const res = await api('/api/report', {
              method: 'POST',
              body: JSON.stringify({
                payload: data.payload,
                reason: reason || 'Suspected phishing / quishing attempt',
              }),
            });
            showToast(`Threat reported & mined in Block #${res.blockIndex}`);
            await refreshAll();
            await verifyPayload(data.payload);
          } catch (err) {
            showToast(err.message);
          }
        },
      });
    });
  } catch (err) {
    showToast(err.message);
  }
}

document.getElementById('verifyForm').addEventListener('submit', (e) => {
  e.preventDefault();
  const val = document.getElementById('payloadInput').value.trim();
  if (val) verifyPayload(val);
});

document.querySelectorAll('.chip').forEach((chip) => {
  chip.addEventListener('click', () => {
    const sample = chip.dataset.sample;
    document.getElementById('payloadInput').value = sample;
    verifyPayload(sample);
  });
});

// ─── Image File Decoding (Click + Drag & Drop) ────────────────────────────────
function decodeQrImageFile(file) {
  if (!file || !file.type.startsWith('image/')) {
    showToast('Please select a valid PNG, JPG, or WEBP image file.');
    return;
  }

  const reader = new FileReader();
  reader.onload = () => {
    const img = new Image();
    img.onload = () => {
      const canvas = document.createElement('canvas');
      canvas.width = img.width;
      canvas.height = img.height;
      const ctx = canvas.getContext('2d');
      ctx.drawImage(img, 0, 0);
      const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);

      if (typeof window.jsQR !== 'function') {
        showToast('QR decoder library unavailable. Paste payload manually to verify.');
        return;
      }

      const code = window.jsQR(imageData.data, imageData.width, imageData.height);
      if (code && code.data) {
        document.getElementById('payloadInput').value = code.data;
        showToast('QR image decoded — checking blockchain registry...');
        verifyPayload(code.data);
      } else {
        showToast('No readable QR code found in that image.');
      }
    };
    img.src = reader.result;
  };
  reader.readAsDataURL(file);
}

document.getElementById('qrFileInput').addEventListener('change', (e) => {
  const file = e.target.files?.[0];
  if (file) decodeQrImageFile(file);
  e.target.value = '';
});

const dropZone = document.getElementById('dropZone');
['dragenter', 'dragover'].forEach((evt) => {
  dropZone.addEventListener(evt, (e) => {
    e.preventDefault();
    dropZone.classList.add('dragover');
  });
});
['dragleave', 'drop'].forEach((evt) => {
  dropZone.addEventListener(evt, (e) => {
    e.preventDefault();
    dropZone.classList.remove('dragover');
  });
});
dropZone.addEventListener('drop', (e) => {
  const file = e.dataTransfer?.files?.[0];
  if (file) decodeQrImageFile(file);
});

// ─── Live Camera Scanner ──────────────────────────────────────────────────────
async function startCamera() {
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    showToast('Camera API is not supported in this browser.');
    return;
  }
  try {
    const stream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: 'environment' },
    });
    appState.cameraStream = stream;
    const video = document.getElementById('cameraVideo');
    video.srcObject = stream;
    await video.play();

    document.getElementById('cameraContainer').classList.remove('hidden');
    document.getElementById('startCameraBtn').classList.add('hidden');
    document.getElementById('stopCameraBtn').classList.remove('hidden');

    const canvas = document.getElementById('cameraCanvas');
    const ctx = canvas.getContext('2d', { willReadFrequently: true });

    appState.scanTimer = setInterval(() => {
      if (video.readyState !== video.HAVE_ENOUGH_DATA) return;
      canvas.width = video.videoWidth;
      canvas.height = video.videoHeight;
      ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
      if (typeof window.jsQR !== 'function') return;
      const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const code = window.jsQR(imgData.data, imgData.width, imgData.height);
      if (code && code.data) {
        stopCamera();
        document.getElementById('payloadInput').value = code.data;
        showToast('QR code captured from camera.');
        verifyPayload(code.data);
      }
    }, 300);
  } catch (err) {
    showToast(`Camera access denied: ${err.message}`);
  }
}

function stopCamera() {
  if (appState.scanTimer) {
    clearInterval(appState.scanTimer);
    appState.scanTimer = null;
  }
  if (appState.cameraStream) {
    appState.cameraStream.getTracks().forEach((t) => t.stop());
    appState.cameraStream = null;
  }
  document.getElementById('cameraContainer').classList.add('hidden');
  document.getElementById('startCameraBtn').classList.remove('hidden');
  document.getElementById('stopCameraBtn').classList.add('hidden');
}

document.getElementById('startCameraBtn').addEventListener('click', startCamera);
document.getElementById('stopCameraBtn').addEventListener('click', stopCamera);

// ─── Section 02: Live SHA-256 Preview & Registration ──────────────────────────
const regPayloadInput = document.getElementById('regPayload');
const regLiveHashEl = document.getElementById('regLiveHash');

regPayloadInput.addEventListener('input', async () => {
  const val = regPayloadInput.value.trim();
  const box = regLiveHashEl.parentElement;
  if (!val) {
    regLiveHashEl.textContent = 'Enter a QR payload above to preview its SHA-256 fingerprint...';
    box.classList.remove('has-hash');
    return;
  }
  const digest = await computeSha256Browser(val);
  if (digest) {
    regLiveHashEl.textContent = digest;
    box.classList.add('has-hash');
  }
});

document.getElementById('registerForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const payload = document.getElementById('regPayload').value.trim();
  const businessName = document.getElementById('regBusinessName').value.trim();
  const businessDomain = document.getElementById('regDomain').value.trim();
  const label = document.getElementById('regLabel').value.trim();
  const category = document.getElementById('regCategory').value;
  const wallet = document.getElementById('regWallet').value.trim();

  try {
    const data = await api('/api/register', {
      method: 'POST',
      body: JSON.stringify({ payload, businessName, businessDomain, label, category, wallet }),
    });

    const out = document.getElementById('registerOutput');
    out.className = 'cert-box';
    out.innerHTML = `
      <div class="cert-qr-frame">
        <img src="${data.qrDataUrl}" alt="Issued Official QR Code" />
      </div>
      <div class="cert-actions">
        <a class="btn btn-primary btn-sm" href="${data.qrDataUrl}" download="qrshield-block-${data.blockIndex}.png">Download PNG</a>
        <button type="button" class="btn btn-secondary btn-sm" id="testIssuedBtn">Test in Verifier</button>
      </div>
      <div class="cert-meta">
        <div><strong>Issuer:</strong> ${escapeHtml(businessName)} (${escapeHtml(businessDomain)})</div>
        <div><strong>Block Confirmed:</strong> #${data.blockIndex}</div>
        <div><strong>Tx ID:</strong> <code style="font-size:0.74rem;">${escapeHtml(data.transaction.txId)}</code></div>
        <div><strong>SHA-256 Hash:</strong> <code style="font-size:0.72rem;word-break:break-all;">${escapeHtml(data.payloadHash)}</code></div>
      </div>
    `;

    document.getElementById('testIssuedBtn').addEventListener('click', () => {
      document.getElementById('payloadInput').value = payload;
      verifyPayload(payload);
      document.getElementById('verify').scrollIntoView({ behavior: 'smooth' });
    });

    showToast(`Official QR registered & mined in Block #${data.blockIndex}`);
    e.target.reset();
    regLiveHashEl.textContent = 'Enter a QR payload above to preview its SHA-256 fingerprint...';
    regLiveHashEl.parentElement.classList.remove('has-hash');
    await refreshAll();
  } catch (err) {
    showToast(err.message);
  }
});

// ─── Section 03: Registry Table ───────────────────────────────────────────────
async function showQrModalForRecord(payload, label, status) {
  if (!payload) {
    showToast('Full payload preview unavailable for this entry.');
    return;
  }
  try {
    const data = await api(`/api/qr-image?payload=${encodeURIComponent(payload)}`);
    document.getElementById('qrModalTitle').textContent = label || 'QR Code Preview';
    document.getElementById('qrModalBody').innerHTML = `
      <div class="cert-qr-frame">
        <img src="${data.qrDataUrl}" alt="QR Code" />
      </div>
      <div style="margin-bottom:12px;">
        <span class="badge badge-${status}">${status}</span>
      </div>
      <div class="meta-item" style="text-align:left;margin-bottom:12px;">
        <div class="meta-key"><span>Payload</span></div>
        <div class="meta-val mono" style="font-size:0.75rem;">${escapeHtml(data.payload)}</div>
      </div>
      <a class="btn btn-primary btn-sm" href="${data.qrDataUrl}" download="qrshield-${status.toLowerCase()}.png">Download QR PNG</a>
    `;
    openModal('qrModal');
  } catch (err) {
    showToast(err.message);
  }
}

async function loadRegistry() {
  const q = document.getElementById('registrySearch').value.trim();
  const tbody = document.getElementById('registryBody');

  try {
    const params = new URLSearchParams();
    if (appState.statusFilter && appState.statusFilter !== 'ALL') {
      params.set('status', appState.statusFilter);
    }
    if (q) params.set('q', q);

    const { records } = await api(`/api/registry?${params.toString()}`);
    const countLabel = document.getElementById('registryCountLabel');
    if (countLabel) {
      countLabel.textContent = `Showing ${records.length} ${records.length === 1 ? 'record' : 'records'}${
        appState.statusFilter !== 'ALL' ? ` · Filtered: ${appState.statusFilter}` : ''
      }`;
    }
    if (!records.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="muted center" style="padding:28px;">No matching QR records found.</td></tr>';
      return;
    }

    tbody.innerHTML = records
      .map((r) => {
        const hasFullPayload = r.payloadPreview && !r.payloadPreview.endsWith('...');
        return `
        <tr>
          <td><span class="badge badge-${r.status}">${r.status}</span></td>
          <td class="issuer-cell">
            <strong>${escapeHtml(r.businessName || 'Community Report')}</strong>
            <span>${escapeHtml(r.label)}${r.businessDomain ? ` · ${escapeHtml(r.businessDomain)}` : ''}</span>
          </td>
          <td><span class="cat-badge">${escapeHtml(formatCategory(r.category))}</span></td>
          <td class="digest-cell">
            <code style="font-size:0.75rem;" title="${escapeHtml(r.payloadHash)}">${escapeHtml(shortHash(r.payloadHash, 8, 5))}</code>
            <button type="button" class="copy-inline" style="margin-left:5px;" data-copy-hash="${escapeHtml(r.payloadHash)}">Copy</button>
          </td>
          <td><strong>#${r.blockIndex}</strong></td>
          <td>${r.reportCount > 0 ? `<span style="color:var(--red);font-weight:700;">${r.reportCount}</span>` : '<span class="muted">0</span>'}</td>
          <td>
            <div class="row-actions">
              ${
                hasFullPayload
                  ? `<button class="btn btn-secondary btn-sm" type="button" data-verify-payload="${escapeHtml(r.payloadPreview)}">Verify</button>
                     <button class="btn btn-secondary btn-sm" type="button" data-view-qr="${escapeHtml(r.payloadPreview)}" data-label="${escapeHtml(r.label)}" data-status="${r.status}">QR</button>`
                  : ''
              }
              ${
                r.status === 'VERIFIED'
                  ? `<button class="btn btn-danger btn-sm" type="button" data-revoke-hash="${escapeHtml(r.payloadHash)}" data-revoke-label="${escapeHtml(r.label)}">Revoke</button>`
                  : ''
              }
            </div>
          </td>
        </tr>
      `;
      })
      .join('');

    tbody.querySelectorAll('[data-copy-hash]').forEach((btn) => {
      btn.addEventListener('click', () => copyText(btn.dataset.copyHash, 'SHA-256 hash copied'));
    });

    tbody.querySelectorAll('[data-verify-payload]').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.getElementById('payloadInput').value = btn.dataset.verifyPayload;
        verifyPayload(btn.dataset.verifyPayload);
        document.getElementById('verify').scrollIntoView({ behavior: 'smooth' });
      });
    });

    tbody.querySelectorAll('[data-view-qr]').forEach((btn) => {
      btn.addEventListener('click', () => {
        showQrModalForRecord(btn.dataset.viewQr, btn.dataset.label, btn.dataset.status);
      });
    });

    tbody.querySelectorAll('[data-revoke-hash]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const hash = btn.dataset.revokeHash;
        const label = btn.dataset.revokeLabel;
        openActionModal({
          title: 'Revoke Verified QR Credential',
          description: `Revoking "${label}" permanently records a REVOKE_QR transaction on the blockchain. All scanners will immediately warn users not to trust it.`,
          showInput: true,
          inputLabel: 'Revocation Reason',
          defaultValue: 'Compromised poster or rotated destination URL',
          confirmText: 'Revoke On-Chain',
          confirmVariant: 'danger',
          onConfirm: async (reason) => {
            try {
              const res = await api('/api/revoke', {
                method: 'POST',
                body: JSON.stringify({
                  payloadHash: hash,
                  reason: reason || 'Revoked by issuer',
                }),
              });
              showToast(`QR revoked & mined in Block #${res.blockIndex}`);
              await refreshAll();
            } catch (err) {
              showToast(err.message);
            }
          },
        });
      });
    });
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted center" style="padding:28px;">${escapeHtml(err.message)}</td></tr>`;
  }
}

document.getElementById('registrySearch').addEventListener('input', loadRegistry);
document.getElementById('refreshRegistryBtn').addEventListener('click', async () => {
  await refreshAll();
  showToast('Registry & ledger synchronized');
});

document.querySelectorAll('#statusFilterPills .filter-pill').forEach((pill) => {
  pill.addEventListener('click', () => {
    appState.statusFilter = pill.dataset.status;
    document.querySelectorAll('#statusFilterPills .filter-pill').forEach((p) => {
      p.classList.toggle('active', p === pill);
    });
    loadRegistry();
  });
});

// ─── Section 04: Blockchain Ledger Explorer ───────────────────────────────────
function highlightPowHash(hash, difficulty = 2) {
  if (!hash) return '—';
  const safe = escapeHtml(hash);
  if (safe.startsWith('0'.repeat(difficulty))) {
    return `<span class="pow-prefix">${safe.slice(0, difficulty)}</span>${safe.slice(difficulty)}`;
  }
  return safe;
}

function summarizeTransaction(tx) {
  if (tx.type === 'GENESIS') {
    return `Genesis block initialized — ${escapeHtml(tx.note || 'QRShield Ledger v1.0')}`;
  }
  if (tx.type === 'REGISTER_QR') {
    return `<strong>${escapeHtml(tx.businessName)}</strong> (${escapeHtml(tx.businessDomain)}) registered <em>${escapeHtml(tx.label)}</em> [${escapeHtml(tx.category)}] — digest <code>${escapeHtml(shortHash(tx.payloadHash, 10, 6))}</code>`;
  }
  if (tx.type === 'REVOKE_QR') {
    return `Revoked QR digest <code>${escapeHtml(shortHash(tx.payloadHash, 10, 6))}</code> — Reason: ${escapeHtml(tx.reason || 'Revoked')}`;
  }
  if (tx.type === 'REPORT_QR') {
    return `Threat reported for digest <code>${escapeHtml(shortHash(tx.payloadHash, 10, 6))}</code> by <strong>${escapeHtml(tx.reporter || 'User')}</strong> — ${escapeHtml(tx.reason || 'Suspicious')}`;
  }
  return escapeHtml(JSON.stringify(tx));
}

async function loadChain() {
  const container = document.getElementById('blocksList');
  try {
    const { chain } = await api('/api/chain');
    const diff = Number(document.getElementById('consensusDiff').textContent) || 2;

    container.innerHTML = chain
      .map((block, idx) => {
        const tx = block.transactions[0] || {};
        const connector =
          idx < chain.length - 1
            ? `<div class="chain-connector" aria-hidden="true"><span>linked via previousHash</span></div>`
            : '';
        return `
        <article class="block-node">
          <div class="block-header">
            <div class="block-title-group">
              <span class="block-index-pill">Block #${block.index}</span>
              <span class="tx-pill tx-${escapeHtml(tx.type || 'TX')}">${escapeHtml(tx.type || 'TX')}</span>
            </div>
            <div class="block-meta-right">
              ${escapeHtml(formatDate(block.timestamp))} &bull; Nonce: <strong>${block.nonce}</strong>
            </div>
          </div>

          <div class="hash-grid">
            <div class="hash-field">
              <span>Block Hash (PoW Validated)</span>
              <code>${highlightPowHash(block.hash, diff)}</code>
            </div>
            <div class="hash-field">
              <span>Previous Block Hash</span>
              <code>${escapeHtml(block.previousHash)}</code>
            </div>
          </div>

          <div class="block-tx-summary">${summarizeTransaction(tx)}</div>
        </article>
        ${connector}
      `;
      })
      .join('');
  } catch (err) {
    container.innerHTML = `<p class="muted">${escapeHtml(err.message)}</p>`;
  }
}

document.getElementById('verifyChainBtn').addEventListener('click', async () => {
  const banner = document.getElementById('chainIntegrityBanner');
  try {
    const res = await api('/api/chain/verify');
    banner.className = `audit-banner ${res.valid ? 'valid' : 'invalid'}`;
    if (res.valid) {
      banner.innerHTML = `
        <strong>&#10003; Cryptographic Integrity Audit Passed (${res.totalBlocks} Blocks Verified)</strong>
        <div class="audit-checks">
          <span>&#10003; SHA-256 hash recalculation</span>
          <span>&#10003; Parent-child previousHash chain</span>
          <span>&#10003; Proof-of-Work target (leading "${'0'.repeat(res.difficulty)}")</span>
          <span>&#10003; Zero tampering detected</span>
        </div>
      `;
    } else {
      banner.innerHTML = `
        <strong>&#9888; Integrity Audit Failed</strong>
        <p style="margin:6px 0 0;">${escapeHtml(res.issues.join(' | '))}</p>
      `;
    }
    banner.classList.remove('hidden');
    showToast(res.valid ? 'All blocks verified intact!' : 'Chain integrity issue detected!');
  } catch (err) {
    showToast(err.message);
  }
});

// Safe single-pass Solidity syntax highlighter
function highlightSolidity(source) {
  const tokenRegex =
    /(\/\*[\s\S]*?\*\/|\/\/.*$|"(?:\\.|[^"\\])*"|\b(?:pragma|solidity|contract|enum|struct|mapping|event|modifier|function|external|public|view|returns|memory|calldata|storage|indexed|require|emit|if|return)\b|\b(?:bytes32|string|address|bool|uint256|QRStatus|Business|QREntry)\b|\b\d+\b)/gm;

  let out = '';
  let lastIndex = 0;
  let match;
  while ((match = tokenRegex.exec(source)) !== null) {
    out += escapeHtml(source.slice(lastIndex, match.index));
    const tok = match[0];
    if (tok.startsWith('//') || tok.startsWith('/*')) {
      out += `<span class="tok-cmt">${escapeHtml(tok)}</span>`;
    } else if (tok.startsWith('"')) {
      out += `<span class="tok-str">${escapeHtml(tok)}</span>`;
    } else if (/^\d+$/.test(tok)) {
      out += `<span class="tok-num">${escapeHtml(tok)}</span>`;
    } else if (/^(bytes32|string|address|bool|uint256|QRStatus|Business|QREntry)$/.test(tok)) {
      out += `<span class="tok-type">${escapeHtml(tok)}</span>`;
    } else {
      out += `<span class="tok-kw">${escapeHtml(tok)}</span>`;
    }
    lastIndex = tokenRegex.lastIndex;
  }
  out += escapeHtml(source.slice(lastIndex));
  return out;
}

document.getElementById('exportChainBtn').addEventListener('click', async () => {
  try {
    const data = await api('/api/chain');
    const ordered = data.chain.slice().reverse();
    const blob = new Blob([JSON.stringify({ exportedAt: new Date().toISOString(), chain: ordered }, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `qrshield-ledger-${ordered.length}-blocks.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showToast(`Exported ${ordered.length} blocks to JSON`);
  } catch (err) {
    showToast(err.message);
  }
});

// ─── Section 06: Smart Contract Loader ────────────────────────────────────────
async function loadContract() {
  try {
    const data = await api('/api/contract');
    appState.contractSource = data.source;
    document.getElementById('contractFilename').textContent = data.filename;
    document.getElementById('contractMeta').textContent = `Solidity ${data.solidityVersion} • ${data.lineCount} lines • ${data.license}`;
    document.getElementById('contractCode').innerHTML = highlightSolidity(data.source);
  } catch (err) {
    document.getElementById('contractCode').textContent = `// Failed to load contract: ${err.message}`;
  }
}

document.getElementById('copyContractBtn').addEventListener('click', () => {
  if (appState.contractSource) {
    copyText(appState.contractSource, 'Solidity contract copied');
  }
});

// ─── Initial Boot (all sections live immediately) ─────────────────────────────
Promise.all([loadStats(), loadRegistry(), loadChain(), loadContract()]);
