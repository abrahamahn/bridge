// Bridge B1–B5 WebCrypto ECDSA P-256 Mobile Approval PWA
// - Generates non-extractable P-256 private key stored in IndexedDB (never leaves device)
// - Signs canonical card hashes: "{approvalId}|{nonce}|{decision}|{cardHash}|{tsUnix}"
// - Enforces 7 Card Rules: 1-second Approve arming delay, Deny default, ev.isTrusted only

const $ = (id) => document.getElementById(id);
const DB_NAME = 'bridge-mobile-b1';
const STORE_NAME = 'keys';

function esc(s) {
  return String(s ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function bytesToB64(bytes) {
  let bin = '';
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
  return btoa(bin);
}

function setMsg(txt) {
  $('m-toast').textContent = txt || '';
}

function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(STORE_NAME)) {
        req.result.createObjectStore(STORE_NAME);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idbGet(key) {
  const db = await openDb();
  return await new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readonly');
    const req = tx.objectStore(STORE_NAME).get(key);
    req.onsuccess = () => resolve(req.result ?? null);
    req.onerror = () => reject(req.error);
  });
}

async function idbPut(key, value) {
  const db = await openDb();
  return await new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    tx.objectStore(STORE_NAME).put(value, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

async function idbClear() {
  const db = await openDb();
  return await new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    tx.objectStore(STORE_NAME).clear();
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

async function getOrCreateP256KeyPair() {
  let pair = await idbGet('p256');
  if (!pair) {
    // B1: privateKey is non-extractable (extractable: false) and stored as CryptoKey handle in IndexedDB
    pair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign', 'verify'],
    );
    await idbPut('p256', pair);
  }
  const rawPub = await crypto.subtle.exportKey('raw', pair.publicKey);
  return { pair, pubB64: bytesToB64(new Uint8Array(rawPub)) };
}

// MB-2: Canonical card hash matching Rust MobileApprovalCard::canonical_hash byte-for-byte
const CARD_KEYS = [
  'amount',
  'approvalId',
  'expiresAtUnix',
  'kind',
  'nonce',
  'originHost',
  'recipient',
  'stepLogHash',
  'summary',
];

async function sha256HexUtf8(str) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(str ?? '')));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function canonicalCardHash(card) {
  const canon =
    '{' + CARD_KEYS.map((k) => JSON.stringify(k) + ':' + JSON.stringify(card[k] ?? null)).join(',') + '}';
  return await sha256HexUtf8(canon);
}

// MB-4: 6-digit short authentication string (SAS) matching Rust pairing_sas() byte-for-byte
async function pairingSas(publicKeyB64) {
  const raw = Uint8Array.from(atob(String(publicKeyB64 || '').trim()), (c) => c.charCodeAt(0));
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', raw));
  const n = ((d[0] << 24) >>> 0) + (d[1] << 16) + (d[2] << 8) + d[3];
  return String(n % 1000000).padStart(6, '0');
}

function formatSas(sas) {
  const s = String(sas || '').padStart(6, '0');
  return `${s.slice(0, 3)} ${s.slice(3)}`;
}

async function signUtf8(privateKey, message) {
  const data = new TextEncoder().encode(message);
  const sigBuf = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    data,
  );
  // WebCrypto ECDSA P-256 returns IEEE P1363 64-byte fixed (r||s), matching ring ECDSA_P256_SHA256_FIXED!
  return bytesToB64(new Uint8Array(sigBuf));
}

async function loadState() {
  const dev = await idbGet('device');
  if (dev && dev.deviceId) {
    $('m-pair-panel').classList.add('hidden');
    $('m-cards-panel').classList.remove('hidden');
    $('m-status').textContent = dev.deviceName || 'Paired';
    const sasLabel = dev.sas ? ` · SAS ${formatSas(dev.sas)}` : '';
    $('m-device-meta').textContent = `Device ${dev.deviceId}${sasLabel} · ECDSA P-256 · scopes: approve, takeover, view`;
    await refreshCards(dev);
  } else {
    $('m-pair-panel').classList.remove('hidden');
    $('m-cards-panel').classList.add('hidden');
    $('m-status').textContent = 'Not paired';
    // Pre-fill code if opened via hash fragment (#code=...) — never query string!
    const hash = new URLSearchParams(location.hash.replace(/^#/, ''));
    if (hash.get('code')) {
      $('m-pair-code').value = hash.get('code');
      history.replaceState(null, '', location.pathname);
    }
  }
}

async function pairDevice(ev) {
  if (!ev.isTrusted) return;
  const code = $('m-pair-code').value.trim().toUpperCase();
  const deviceName = $('m-dev-name').value.trim() || 'Mobile PWA';
  if (!code) {
    setMsg('Paste the 128-bit pairing code from Desktop.');
    return;
  }
  setMsg('Generating P-256 key & pairing...');
  try {
    const { pubB64 } = await getOrCreateP256KeyPair();
    const res = await fetch('/api/mobile/pair/b1/redeem', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        expectedCodeId: code,
        submittedCode: code,
        deviceName,
        algo: 'ecdsa_p256',
        publicKeyB64: pubB64,
      }),
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    const sas = await pairingSas(pubB64);
    await idbPut('device', { ...data.device, sas });
    setMsg(`Paired! Check that Desktop shows SAS ${formatSas(sas)} before clicking Confirm.`);
    await loadState();
  } catch (err) {
    setMsg(`Pairing failed: ${err.message}`);
  }
}

async function refreshCards(dev) {
  const listEl = $('m-cards-list');
  try {
    const { pair } = await getOrCreateP256KeyPair();
    const ts = Math.floor(Date.now() / 1000);
    // MB-6: Bind View signature to exact method & path (single-use)
    const sig = await signUtf8(pair.privateKey, `view|${dev.deviceId}|${ts}|GET|/api/mobile/pending-cards`);
    const res = await fetch('/api/mobile/pending-cards', {
      headers: {
        'X-Bridge-Mobile-Device': dev.deviceId,
        'X-Bridge-Mobile-Ts': String(ts),
        'X-Bridge-Mobile-Sig': sig,
      },
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      listEl.innerHTML = `<div class="m-meta">${esc(data.error || 'Waiting for desktop confirmation...')}</div>`;
      return;
    }
    const cards = data.cards || [];
    if (!cards.length) {
      listEl.innerHTML = '<div class="m-meta">No pending approvals right now.</div>';
      return;
    }
    // MB-2: Verify every card's detail hash & canonical cardHash locally BEFORE rendering/signing!
    const verifiedItems = new Map();
    const rendered = [];
    for (const item of cards) {
      const card = item.card;
      const localCardHash = await canonicalCardHash(card);
      const localDetailHash = await sha256HexUtf8(item.detail ?? '');
      if (localCardHash !== item.cardHash || localDetailHash !== card.stepLogHash) {
        rendered.push(
          `<div class="m-card" style="background:#0c0c0e"><div class="m-meta">Rejected tampered approval card (${esc(card?.approvalId || 'unknown')}). Refresh and inspect on Desktop.</div></div>`,
        );
        continue;
      }
      verifiedItems.set(card.approvalId, { card, localCardHash, detail: item.detail });
      rendered.push(`
        <div class="m-card" style="background:#0c0c0e">
          <div style="display:flex;justify-content:space-between;align-items:center">
            <strong>${esc(card.summary)}</strong>
            <span class="m-pill">${esc(card.kind)}</span>
          </div>
          <div class="m-meta">Origin: <strong>${esc(card.originHost)}</strong></div>
          ${card.amount ? `<div class="m-meta">Amount: <strong>${esc(card.amount)}</strong></div>` : ''}
          ${card.recipient ? `<div class="m-meta">Recipient: <strong>${esc(card.recipient)}</strong></div>` : ''}
          <div class="m-meta">${esc(item.detail)}</div>
          <div class="m-actions">
            <button class="m-btn m-btn-danger" data-sign-apr="${esc(card.approvalId)}" data-dec="rejected">Deny</button>
            <button class="m-btn m-btn-primary" data-sign-apr="${esc(card.approvalId)}" data-dec="approved" data-arm="1" disabled>Approve (1s)</button>
          </div>
        </div>`);
    }
    listEl.innerHTML = rendered.join('');

    // 7 Card Rules: 1-second arming delay on Approve + ev.isTrusted check
    listEl.querySelectorAll('[data-arm="1"]').forEach((btn) => {
      setTimeout(() => {
        if (!btn.isConnected) return;
        btn.disabled = false;
        btn.textContent = 'Sign & Approve';
      }, 1000);
    });

    listEl.querySelectorAll('[data-sign-apr]').forEach((btn) => {
      btn.addEventListener('click', async (ev) => {
        if (!ev.isTrusted || btn.disabled) return;
        const approvalId = btn.dataset.signApr;
        const decision = btn.dataset.dec;
        const entry = verifiedItems.get(approvalId);
        if (!entry) {
          setMsg('Card not found or modified. Refresh and check again.');
          return;
        }
        // MB-2: Recompute canonical hash right before signing to guarantee what you saw == what you sign!
        const recomputed = await canonicalCardHash(entry.card);
        if (recomputed !== entry.localCardHash) {
          setMsg('This approval changed after it was shown. Not signed. Refresh and check again.');
          return;
        }
        const tsNow = Math.floor(Date.now() / 1000);
        const msg = `${approvalId}|${entry.card.nonce}|${decision}|${recomputed}|${tsNow}`;
        try {
          const signatureB64 = await signUtf8(pair.privateKey, msg);
          const submitRes = await fetch('/api/mobile/signed-approval', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              deviceId: dev.deviceId,
              approvalId,
              nonce: entry.card.nonce,
              decision,
              cardHash: recomputed,
              tsUnix: tsNow,
              signatureB64,
            }),
          });
          const out = await submitRes.json();
          if (!submitRes.ok || !out.ok) {
            throw new Error(out.error || `HTTP ${submitRes.status}`);
          }
          setMsg(decision === 'approved' ? 'Signed approval accepted!' : 'Rejected.');
          await refreshCards(dev);
        } catch (err) {
          setMsg(`Error: ${err.message}`);
        }
      });
    });
  } catch (err) {
    listEl.innerHTML = `<div class="m-meta">Offline: ${esc(err.message)}</div>`;
  }
}

$('m-pair-btn').addEventListener('click', pairDevice);
$('m-refresh-btn').addEventListener('click', async () => {
  const dev = await idbGet('device');
  if (dev) await refreshCards(dev);
});
$('m-unpair-btn').addEventListener('click', async (ev) => {
  if (!ev.isTrusted) return;
  await idbClear();
  setMsg('Local key cleared.');
  await loadState();
});

loadState();
