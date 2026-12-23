const state = {
  cameraStream: null,
  scanTimer: null,
  currentTab: 'scan',
};

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function shortHash(hash, n = 10) {
  if (!hash) return '—';
  return `${hash.slice(0, n)}…${hash.slice(-6)}`;
}

function showToast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.remove('hidden');
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => el.classList.add('hidden'), 3200);
}

async function api(url, options = {}) {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

// ─── Navigation Tabs ──────────────────────────────────────────────────────────
document.querySelectorAll('.tab-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    const tab = btn.dataset.tab;
    state.currentTab = tab;
    document.querySelectorAll('.tab-btn').forEach((b) => {
      b.classList.toggle('active', b === btn);
      b.setAttribute('aria-selected', b === btn ? 'true' : 'false');
    });
    document.querySelectorAll('.tab-panel').forEach((panel) => {
      panel.classList.toggle('active', panel.id === `tab-${tab}`);
    });
    if (tab !== 'scan') stopCamera();
    if (tab === 'registry') loadRegistry();
    if (tab === 'explorer') loadChain();
  });
});

// ─── Stats & Header Status ────────────────────────────────────────────────────
async function loadStats() {
  try {
    const stats = await api('/api/stats');
    document.getElementById('statVerified').textContent = stats.verifiedCount;
    document.getElementById('statRevoked').textContent = stats.revokedCount;
    document.getElementById('statFlagged').textContent = stats.flaggedCount;
    document.getElementById('statBlocks').textContent = stats.totalBlocks;

    const pill = document.getElementById('chainStatusPill');
    pill.textContent = stats.chainValid
      ? `Blockchain Valid (${stats.totalBlocks} blocks)`
      : 'Chain Integrity Warning';
    pill.className = `status-pill ${stats.chainValid ? 'valid' : 'invalid'}`;
  } catch (err) {
    console.error(err);
  }
}

// ─── Tab 1: Verify Payload ────────────────────────────────────────────────────
async function verifyPayload(payload) {
  const resultEl = document.getElementById('verifyResult');
  try {
    const data = await api('/api/verify', {
      method: 'POST',
      body: JSON.stringify({ payload }),
    });

    const isLink = /^https?:\/\//i.test(data.payload) || /^upi:\/\//i.test(data.payload);
    const warningsHtml =
      data.analysis.warnings && data.analysis.warnings.length
        ? `<ul class="warning-list">${data.analysis.warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join('')}</ul>`
        : '<p class="muted" style="margin:6px 0 0;">No heuristic phishing indicators detected.</p>';

    const bizDetails = data.record
      ? `
        <div class="detail-item">
          <span>Registered Business</span>
          <strong>${escapeHtml(data.record.businessName || 'Community Report')}</strong>
          ${data.record.businessDomain ? `<div class="muted" style="margin:0;">${escapeHtml(data.record.businessDomain)}</div>` : ''}
        </div>
        <div class="detail-item">
          <span>On-Chain Block &amp; Label</span>
          <strong>Block #${data.record.blockIndex}</strong>
          <div class="muted" style="margin:0;">${escapeHtml(data.record.label)}</div>
        </div>
      `
      : '';

    const openBtn = isLink
      ? data.isSafeToOpen
        ? `<a class="btn btn-primary" href="${escapeHtml(data.payload)}" target="_blank" rel="noopener noreferrer">Open Verified Link</a>`
        : `<button class="btn btn-danger" type="button" id="forceOpenBtn">Proceed Anyway (Unsafe)</button>`
      : '';

    resultEl.innerHTML = `
      <div class="verdict-box verdict-${data.verdict}">
        <p class="verdict-title">Status: ${data.verdict}</p>
        <div>${escapeHtml(data.verdictMessage)}</div>
      </div>

      <div class="detail-grid">
        <div class="detail-item">
          <span>Payload</span>
          <div class="mono">${escapeHtml(data.payload)}</div>
        </div>
        <div class="detail-item">
          <span>SHA-256 Hash</span>
          <div class="mono">${escapeHtml(data.payloadHash)}</div>
        </div>
        ${bizDetails}
        <div class="detail-item">
          <span>Heuristic Risk Score</span>
          <strong>${data.analysis.riskScore}/100 (${data.analysis.riskLevel})</strong>
          ${warningsHtml}
        </div>
      </div>

      <div class="result-actions">
        ${openBtn}
        <button class="btn btn-secondary" type="button" id="reportQrBtn">Report as Malicious</button>
      </div>
    `;
    resultEl.classList.remove('hidden');

    const forceBtn = document.getElementById('forceOpenBtn');
    if (forceBtn) {
      forceBtn.addEventListener('click', () => {
        if (confirm('This QR code is NOT verified as safe. Are you sure you want to open it?')) {
          window.open(data.payload, '_blank', 'noopener,noreferrer');
        }
      });
    }

    document.getElementById('reportQrBtn').addEventListener('click', async () => {
      const reason = prompt('Reason for reporting this QR code as malicious:', 'Suspected phishing / quishing');
      if (reason === null) return;
      try {
        const res = await api('/api/report', {
          method: 'POST',
          body: JSON.stringify({ payload: data.payload, reason }),
        });
        showToast(`Reported & mined in Block #${res.blockIndex}`);
        await loadStats();
        await verifyPayload(data.payload);
      } catch (err) {
        showToast(err.message);
      }
    });
  } catch (err) {
    showToast(err.message);
  }
}

document.getElementById('verifyForm').addEventListener('submit', (e) => {
  e.preventDefault();
  const payload = document.getElementById('payloadInput').value.trim();
  if (payload) verifyPayload(payload);
});

document.querySelectorAll('.chip').forEach((chip) => {
  chip.addEventListener('click', () => {
    const sample = chip.dataset.sample;
    document.getElementById('payloadInput').value = sample;
    verifyPayload(sample);
  });
});

// ─── QR Image Upload Scanning ─────────────────────────────────────────────────
document.getElementById('qrFileInput').addEventListener('change', (e) => {
  const file = e.target.files?.[0];
  if (!file) return;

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
        showToast('QR decoder library not loaded. Check internet or paste payload manually.');
        return;
      }

      const code = window.jsQR(imageData.data, imageData.width, imageData.height);
      if (code && code.data) {
        document.getElementById('payloadInput').value = code.data;
        showToast('QR code decoded from image.');
        verifyPayload(code.data);
      } else {
        showToast('No QR code detected in that image.');
      }
    };
    img.src = reader.result;
  };
  reader.readAsDataURL(file);
  e.target.value = '';
});

// ─── Live Camera QR Scanning ──────────────────────────────────────────────────
async function startCamera() {
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    showToast('Camera API not available in this browser.');
    return;
  }
  try {
    const stream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: 'environment' },
    });
    state.cameraStream = stream;
    const video = document.getElementById('cameraVideo');
    video.srcObject = stream;
    await video.play();

    document.getElementById('cameraContainer').classList.remove('hidden');
    document.getElementById('startCameraBtn').classList.add('hidden');
    document.getElementById('stopCameraBtn').classList.remove('hidden');

    const canvas = document.getElementById('cameraCanvas');
    const ctx = canvas.getContext('2d', { willReadFrequently: true });

    state.scanTimer = setInterval(() => {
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
        showToast('QR code scanned successfully.');
        verifyPayload(code.data);
      }
    }, 350);
  } catch (err) {
    showToast(`Camera access denied: ${err.message}`);
  }
}

function stopCamera() {
  if (state.scanTimer) {
    clearInterval(state.scanTimer);
    state.scanTimer = null;
  }
  if (state.cameraStream) {
    state.cameraStream.getTracks().forEach((t) => t.stop());
    state.cameraStream = null;
  }
  document.getElementById('cameraContainer').classList.add('hidden');
  document.getElementById('startCameraBtn').classList.remove('hidden');
  document.getElementById('stopCameraBtn').classList.add('hidden');
}

document.getElementById('startCameraBtn').addEventListener('click', startCamera);
document.getElementById('stopCameraBtn').addEventListener('click', stopCamera);

// ─── Tab 2: Register Official QR ──────────────────────────────────────────────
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

    document.getElementById('registerOutput').innerHTML = `
      <div class="qr-preview">
        <img src="${data.qrDataUrl}" alt="Registered QR Code" />
        <div>
          <a class="btn btn-primary btn-sm" href="${data.qrDataUrl}" download="qrshield-${data.blockIndex}.png">
            Download QR PNG
          </a>
        </div>
        <div class="detail-item" style="margin-top:12px;text-align:left;">
          <span>Mined in Block #${data.blockIndex}</span>
          <div class="mono">${escapeHtml(data.payloadHash)}</div>
        </div>
      </div>
    `;
    showToast(`Registered & mined in Block #${data.blockIndex}`);
    e.target.reset();
    loadStats();
  } catch (err) {
    showToast(err.message);
  }
});

// ─── Tab 3: Registry ──────────────────────────────────────────────────────────
async function loadRegistry() {
  const q = document.getElementById('registrySearch').value.trim();
  const status = document.getElementById('registryFilter').value;
  const tbody = document.getElementById('registryBody');

  try {
    const params = new URLSearchParams();
    if (status && status !== 'ALL') params.set('status', status);
    if (q) params.set('q', q);

    const { records } = await api(`/api/registry?${params.toString()}`);
    if (!records.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="muted center">No matching QR records found.</td></tr>';
      return;
    }

    tbody.innerHTML = records
      .map(
        (r) => `
      <tr>
        <td><span class="badge badge-${r.status}">${r.status}</span></td>
        <td>
          <strong>${escapeHtml(r.businessName || 'Community Report')}</strong>
          <div class="muted" style="margin:0;">${escapeHtml(r.label)}</div>
        </td>
        <td>${escapeHtml(r.category)}</td>
        <td class="mono" title="${escapeHtml(r.payloadHash)}">${escapeHtml(shortHash(r.payloadHash, 12))}</td>
        <td>#${r.blockIndex}</td>
        <td>
          ${
            r.status === 'VERIFIED'
              ? `<button class="btn btn-danger btn-sm" data-revoke="${escapeHtml(r.payloadHash)}">Revoke</button>`
              : `<span class="muted">—</span>`
          }
        </td>
      </tr>
    `
      )
      .join('');

    tbody.querySelectorAll('[data-revoke]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const hash = btn.dataset.revoke;
        const reason = prompt('Reason for revoking this QR code:', 'Compromised or rotated URL');
        if (reason === null) return;
        try {
          const res = await api('/api/revoke', {
            method: 'POST',
            body: JSON.stringify({ payloadHash: hash, reason }),
          });
          showToast(`Revoked in Block #${res.blockIndex}`);
          loadStats();
          loadRegistry();
        } catch (err) {
          showToast(err.message);
        }
      });
    });
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="6" class="muted center">${escapeHtml(err.message)}</td></tr>`;
  }
}

document.getElementById('registrySearch').addEventListener('input', loadRegistry);
document.getElementById('registryFilter').addEventListener('change', loadRegistry);

// ─── Tab 4: Blockchain Explorer ───────────────────────────────────────────────
async function loadChain() {
  const container = document.getElementById('blocksList');
  try {
    const { chain } = await api('/api/chain');
    container.innerHTML = chain
      .map((b) => {
        const tx = b.transactions[0] || {};
        return `
        <div class="block-card">
          <div class="block-head">
            <strong>Block #${b.index} &mdash; ${escapeHtml(tx.type || 'TX')}</strong>
            <span class="muted" style="margin:0;">${new Date(b.timestamp).toLocaleString()} &bull; Nonce: ${b.nonce}</span>
          </div>
          <div class="mono"><strong>Hash:</strong> ${escapeHtml(b.hash)}</div>
          <div class="mono muted" style="margin:2px 0 6px;"><strong>Prev:</strong> ${escapeHtml(b.previousHash)}</div>
          <div class="mono" style="font-size:0.78rem;">${escapeHtml(JSON.stringify(tx))}</div>
        </div>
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
    banner.className = `banner ${res.valid ? 'valid' : 'invalid'}`;
    banner.textContent = res.valid
      ? `Integrity Check Passed: All ${res.totalBlocks} blocks and SHA-256 hash links are valid (PoW difficulty: ${res.difficulty}).`
      : `Integrity Check Failed: ${res.issues.join('; ')}`;
    banner.classList.remove('hidden');
  } catch (err) {
    showToast(err.message);
  }
});

// Initial load
loadStats();
