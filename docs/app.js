const APP_NAME = 'Blackbox Vault Web Edition';
const DB_NAME = 'BlackboxVaultDB';
const DB_VERSION = 1;
const STORE_NAME = 'files';
const SETTINGS_KEY = 'blackboxVault.settings.v1';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

let db = null;
let masterKey = null;
let unlocked = false;
let toastTimer = null;

const $ = (id) => document.getElementById(id);

function randomBytes(length) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

function makeId() {
  if (crypto.randomUUID) return crypto.randomUUID();
  return `${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

function aad(prefix, id) {
  return encoder.encode(`blackbox-vault:${prefix}:${id}`);
}

function pack(nonce, ciphertext) {
  const ct = new Uint8Array(ciphertext);
  const out = new Uint8Array(nonce.byteLength + ct.byteLength);
  out.set(nonce, 0);
  out.set(ct, nonce.byteLength);
  return out.buffer;
}

function unpack(packed) {
  const view = new Uint8Array(packed);
  return {
    nonce: view.slice(0, 12).buffer,
    data: view.slice(12).buffer
  };
}

function toBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

function fromBase64(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

function loadSettings() {
  try {
    return JSON.parse(localStorage.getItem(SETTINGS_KEY) || 'null');
  } catch {
    return null;
  }
}

function saveSettings(settings) {
  localStorage.setItem(SETTINGS_KEY, JSON.stringify(settings));
}

async function deriveMasterKey(password, salt) {
  const baseKey = await crypto.subtle.importKey(
    'raw',
    encoder.encode(password),
    'PBKDF2',
    false,
    ['deriveKey']
  );

  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt,
      iterations: 250000,
      hash: 'SHA-256'
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function importRawAesKey(rawKey) {
  return crypto.subtle.importKey('raw', rawKey, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

async function encryptBytes(key, plaintext, additionalData) {
  const nonce = randomBytes(12);
  const algorithm = { name: 'AES-GCM', iv: nonce };
  if (additionalData) algorithm.additionalData = additionalData;

  const ciphertext = await crypto.subtle.encrypt(algorithm, key, plaintext);
  return { nonce, ciphertext };
}

async function decryptBytes(key, nonce, ciphertext, additionalData) {
  const algorithm = { name: 'AES-GCM', iv: nonce };
  if (additionalData) algorithm.additionalData = additionalData;

  return await crypto.subtle.decrypt(algorithm, key, ciphertext);
}

async function sha256(buffer) {
  const hash = await crypto.subtle.digest('SHA-256', buffer);
  return Array.from(new Uint8Array(hash))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function openVaultDB() {
  return new Promise((resolve, reject) => {
    if (!('indexedDB' in window)) {
      reject(new Error('IndexedDB is not available in this browser.'));
      return;
    }

    const request = indexedDB.open(DB_NAME, DB_VERSION);

    request.onupgradeneeded = () => {
      const database = request.result;
      if (!database.objectStoreNames.contains(STORE_NAME)) {
        database.createObjectStore(STORE_NAME, { keyPath: 'id' });
      }
    };

    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

function idbGetAll() {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readonly');
    const store = tx.objectStore(STORE_NAME);
    const request = store.getAll();
    request.onsuccess = () => resolve(request.result || []);
    request.onerror = () => reject(request.error);
  });
}

function idbPut(record) {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readonly');
    const store = tx.objectStore(STORE_NAME);
    const request = store.put(record);
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
  });
}

function idbDelete(id) {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readonly');
    const store = tx.objectStore(STORE_NAME);
    const request = store.delete(id);
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
  });
}

function showToast(message, type = '') {
  const toast = $('toast');
  toast.textContent = message;
  toast.className = `toast ${type}`.trim();
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    toast.className = 'toast hidden';
  }, 4200);
}

function setBusy(button, busy) {
  if (!button) return;
  button.disabled = busy;
  button.textContent = busy ? 'Working...' : button.dataset.originalText || button.textContent;
  if (!button.dataset.originalText) button.dataset.originalText = button.textContent;
}

async function setupVault(password) {
  if (loadSettings()) {
    throw new Error('A vault already exists in this browser.');
  }

  const salt = randomBytes(16);
  const key = await deriveMasterKey(password, salt);
  const verifier = await encryptBytes(
    key,
    encoder.encode('BLACKBOX-VAULT-VERIFY'),
    encoder.encode('blackbox-vault:verifier')
  );

  saveSettings({
    version: 1,
    app: APP_NAME,
    salt: toBase64(salt),
    verifier: toBase64(pack(verifier.nonce, verifier.ciphertext)),
    createdAt: Date.now()
  });

  masterKey = key;
  unlocked = true;
  showToast('Vault created and unlocked.', 'ok');
  await refreshState();
}

async function loginVault(password) {
  const settings = loadSettings();
  if (!settings) {
    throw new Error('No vault exists in this browser yet.');
  }

  const key = await deriveMasterKey(password, fromBase64(settings.salt));
  const verifier = unpack(fromBase64(settings.verifier));

  await decryptBytes(
    key,
    verifier.nonce,
    verifier.data,
    encoder.encode('blackbox-vault:verifier')
  );

  masterKey = key;
  unlocked = true;
  showToast('Vault unlocked.', 'ok');
  await refreshState();
}

function logoutVault() {
  masterKey = null;
  unlocked = false;
  $('loginPassword').value = '';
  $('setupPassword').value = '';
  $('setupPassword2').value = '';
  showToast('Logged out. Files remain encrypted.', 'warn');
  refreshState();
}

async function encryptFileRecord(file, tags, note) {
  const id = makeId();
  const raw = await file.arrayBuffer();
  const hash = await sha256(raw);
  const fileKey = randomBytes(32);
  const fileCryptoKey = await importRawAesKey(fileKey);

  const wrappedKey = await encryptBytes(masterKey, fileKey, aad('file-key', id));
  const encryptedFile = await encryptBytes(fileCryptoKey, new Uint8Array(raw), aad('file', id));

  const metadata = {
    name: file.name,
    mime: file.type || 'application/octet-stream',
    tags: (tags || '').trim(),
    note: (note || '').trim()
  };

  const encryptedMeta = await encryptBytes(
    masterKey,
    encoder.encode(JSON.stringify(metadata)),
    aad('meta', id)
  );

  return {
    id,
    wrappedKey: pack(wrappedKey.nonce, wrappedKey.ciphertext),
    fileNonce: encryptedFile.nonce,
    fileCiphertext: encryptedFile.ciphertext,
    metaPacked: pack(encryptedMeta.nonce, encryptedMeta.ciphertext),
    sha256: hash,
    size: file.size,
    createdAt: Date.now()
  };
}

async function decryptMetadata(record) {
  const meta = unpack(record.metaPacked);
  const plain = await decryptBytes(masterKey, meta.nonce, meta.data, aad('meta', record.id));
  return JSON.parse(decoder.decode(plain));
}

async function getUnlockedFiles() {
  const records = await idbGetAll();
  const files = [];

  for (const record of records) {
    try {
      const metadata = await decryptMetadata(record);
      files.push({ ...record, ...metadata });
    } catch (error) {
      console.warn('Metadata decrypt failed:', error);
      files.push({
        ...record,
        name: '[metadata decrypt failed]',
        mime: 'unknown',
        tags: '',
        note: ''
      });
    }
  }

  files.sort((a, b) => b.createdAt - a.createdAt);
  return files;
}

async function loadAndRenderFiles() {
  if (!unlocked) return;
  const files = await getUnlockedFiles();
  const query = ($('searchInput').value || '').trim().toLowerCase();
  const filtered = files.filter((file) => {
    const hay = `${file.name} ${file.tags} ${file.note}`.toLowerCase();
    return !query || hay.includes(query);
  });
  renderFiles(filtered);
}

function renderFiles(files) {
  const list = $('fileList');
  const empty = $('emptyState');

  if (!files.length) {
    list.innerHTML = '';
    empty.classList.remove('hidden');
    return;
  }

  empty.classList.add('hidden');
  list.innerHTML = files.map((file) => {
    const tags = (file.tags || '')
      .split(',')
      .map((tag) => tag.trim())
      .filter(Boolean)
      .slice(0, 5)
      .map((tag) => `<span class="tag">${escapeHtml(tag)}</span>`)
      .join('');

    return `
      <article class="file-card">
        <div class="file-main">
          <div class="file-title">
            <strong>${escapeHtml(file.name)}</strong>
            <span>${escapeHtml(file.mime)} · ${formatBytes(file.size)} · ${formatDate(file.createdAt)}</span>
            <div>${tags}</div>
          </div>
          <div class="file-actions">
            <button data-action="download" data-id="${file.id}">Download</button>
            <button class="danger" data-action="delete" data-id="${file.id}">Delete</button>
          </div>
        </div>
        ${file.note ? `<div class="file-meta">${escapeHtml(file.note)}</div>` : ''}
        <div class="file-meta"><code>${escapeHtml(file.sha256)}</code></div>
      </article>
    `;
  }).join('');
}

async function uploadFile(file, tags = '', note = '') {
  if (!file) return;
  if (!unlocked) throw new Error('Unlock the vault before uploading.');

  const record = await encryptFileRecord(file, tags, note);
  await idbPut(record);
  showToast(`Encrypted and saved: ${file.name}`, 'ok');
  $('fileInput').value = '';
  $('tagsInput').value = '';
  $('noteInput').value = '';
  await loadAndRenderFiles();
}

async function downloadFile(id) {
  const tx = db.transaction(STORE_NAME, 'readonly');
  const store = tx.objectStore(STORE_NAME);
  const record = await new Promise((resolve, reject) => {
    const request = store.get(id);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });

  if (!record) throw new Error('File not found.');

  const wrapped = unpack(record.wrappedKey);
  const fileKeyBytes = await decryptBytes(masterKey, wrapped.nonce, wrapped.data, aad('file-key', id));
  const fileCryptoKey = await importRawAesKey(fileKeyBytes);
  const plain = await decryptBytes(fileCryptoKey, record.fileNonce, record.fileCiphertext, aad('file', id));
  const metadata = await decryptMetadata(record);
  const blob = new Blob([plain], { type: metadata.mime || 'application/octet-stream' });
  const url = URL.createObjectURL(blob);

  const link = document.createElement('a');
  link.href = url;
  link.download = metadata.name || 'blackbox-file';
  link.click();

  setTimeout(() => URL.revokeObjectURL(url), 1000);
  showToast('File decrypted for download.', 'ok');
}

async function deleteFile(id) {
  if (!confirm('Delete this encrypted file from the vault?')) return;
  await idbDelete(id);
  showToast('File deleted.', 'ok');
  await loadAndRenderFiles();
}

async function exportManifest() {
  const files = await getUnlockedFiles();
  const manifest = {
    app: APP_NAME,
    exportedAt: new Date().toISOString(),
    files: files.map((file) => ({
      id: file.id,
      name: file.name,
      mime: file.mime,
      tags: file.tags,
      note: file.note,
      sha256: file.sha256,
      size: file.size,
      createdAt: new Date(file.createdAt).toISOString()
    }))
  };

  downloadText(`blackbox-manifest-${dateStamp()}.json`, JSON.stringify(manifest, null, 2));
  showToast('Manifest exported.', 'ok');
}

async function exportBackup() {
  const records = await idbGetAll();
  const backup = {
    version: 1,
    app: APP_NAME,
    exportedAt: new Date().toISOString(),
    settings: loadSettings(),
    files: records.map((record) => ({
      ...record,
      wrappedKey: toBase64(record.wrappedKey),
      metaPacked: toBase64(record.metaPacked),
      fileNonce: toBase64(record.fileNonce),
      fileCiphertext: toBase64(record.fileCiphertext)
    }))
  };

  downloadText(`blackbox-backup-${dateStamp()}.json`, JSON.stringify(backup, null, 2));
  showToast('Encrypted backup exported.', 'ok');
}

async function importBackupFile(file) {
  if (!file) return;
  const text = await file.text();
  const backup = JSON.parse(text);

  if (!backup.settings || !Array.isArray(backup.files)) {
    throw new Error('Invalid Blackbox Vault backup file.');
  }

  const currentSettings = loadSettings();

  if (!currentSettings) {
    saveSettings(backup.settings);
    for (const record of backup.files) {
      await idbPut(recordFromBackup(record));
    }
    showToast('Backup imported. Login with the backup password.', 'ok');
    await refreshState();
    return;
  }

  if (!masterKey) {
    throw new Error('Unlock the current vault before importing a backup.');
  }

  const verifier = unpack(fromBase64(backup.settings.verifier));
  await decryptBytes(
    masterKey,
    verifier.nonce,
    verifier.data,
    encoder.encode('blackbox-vault:verifier')
  );

  let count = 0;
  for (const record of backup.files) {
    await idbPut(recordFromBackup(record));
    count++;
  }

  showToast(`Imported ${count} encrypted file record(s).`, 'ok');
  await loadAndRenderFiles();
}

function recordFromBackup(record) {
  return {
    ...record,
    wrappedKey: fromBase64(record.wrappedKey),
    metaPacked: fromBase64(record.metaPacked),
    fileNonce: fromBase64(record.fileNonce),
    fileCiphertext: fromBase64(record.fileCiphertext)
  };
}

function downloadText(filename, text) {
  const blob = new Blob([text], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function dateStamp() {
  return new Date().toISOString().slice(0, 10);
}

function formatBytes(bytes) {
  if (!bytes) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let value = bytes;
  let index = 0;
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024;
    index++;
  }
  return `${value.toFixed(index ? 1 : 0)} ${units[index]}`;
}

function formatDate(timestamp) {
  return new Date(timestamp).toLocaleString();
}

function escapeHtml(value) {
  return String(value || '').replace(/[&<>"']/g, (char) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;'
  }[char]));
}

async function refreshState() {
  const settings = loadSettings();
  $('setupScreen').classList.toggle('hidden', settings !== null);
  $('loginScreen').classList.toggle('hidden', settings === null || unlocked);
  $('dashboard').classList.toggle('hidden', !unlocked);

  if (unlocked) {
    await loadAndRenderFiles();
  }
}

function initEvents() {
  $('setupForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const password = $('setupPassword').value;
    const confirm = $('setupPassword2').value;

    if (password !== confirm) {
      showToast('Passwords do not match.', 'err');
      return;
    }

    try {
      const button = event.submitter;
      setBusy(button, true);
      await setupVault(password);
    } catch (error) {
      showToast(error.message, 'err');
    } finally {
      setBusy(event.submitter, false);
    }
  });

  $('loginForm').addEventListener('submit', async (event) => {
    event.preventDefault();

    try {
      const button = event.submitter;
      setBusy(button, true);
      await loginVault($('loginPassword').value);
    } catch (error) {
      showToast(error.message, 'err');
    } finally {
      setBusy(event.submitter, false);
    }
  });

  $('logoutBtn').addEventListener('click', logoutVault);

  $('uploadForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const file = $('fileInput').files[0];

    try {
      const button = event.submitter;
      setBusy(button, true);
      await uploadFile(file, $('tagsInput').value, $('noteInput').value);
    } catch (error) {
      showToast(error.message, 'err');
    } finally {
      setBusy(event.submitter, false);
    }
  });

  const dropzone = $('dropzone');

  ['dragenter', 'dragover'].forEach((name) => {
    dropzone.addEventListener(name, (event) => {
      event.preventDefault();
      dropzone.classList.add('drag');
    });
  });

  ['dragleave', 'drop'].forEach((name) => {
    dropzone.addEventListener(name, (event) => {
      event.preventDefault();
      dropzone.classList.remove('drag');
    });
  });

  dropzone.addEventListener('drop', async (event) => {
    const file = event.dataTransfer.files[0];
    try {
      await uploadFile(file, $('tagsInput').value, $('noteInput').value);
    } catch (error) {
      showToast(error.message, 'err');
    }
  });

  $('searchInput').addEventListener('input', loadAndRenderFiles);
  $('refreshBtn').addEventListener('click', loadAndRenderFiles);

  $('fileList').addEventListener('click', async (event) => {
    const button = event.target.closest('button[data-action]');
    if (!button) return;

    const id = button.dataset.id;
    try {
      if (button.dataset.action === 'download') {
        await downloadFile(id);
      }
      if (button.dataset.action === 'delete') {
        await deleteFile(id);
      }
    } catch (error) {
      showToast(error.message, 'err');
    }
  });

  $('exportManifestBtn').addEventListener('click', async () => {
    try {
      await exportManifest();
    } catch (error) {
      showToast(error.message, 'err');
    }
  });

  $('exportBackupBtn').addEventListener('click', async () => {
    try {
      await exportBackup();
    } catch (error) {
      showToast(error.message, 'err');
    }
  });

  $('importBackupBtn').addEventListener('click', () => {
    $('backupInput').click();
  });

  $('backupInput').addEventListener('change', async (event) => {
    const file = event.target.files[0];
    try {
      await importBackupFile(file);
    } catch (error) {
      showToast(error.message, 'err');
    } finally {
      event.target.value = '';
    }
  });
}

function initThree() {
  if (!window.THREE) return;

  const canvas = $('space');
  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(60, window.innerWidth / window.innerHeight, 0.1, 100);
  camera.position.z = 18;

  const renderer = new THREE.WebGLRenderer({ canvas, alpha: true, antialias: true });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));

  const group = new THREE.Group();
  scene.add(group);

  const geometry = new THREE.IcosahedronGeometry(1.25, 1);
  const colors = [0x22c55e, 0x38bdf8, 0xa78bfa];

  for (let i = 0; i < 10; i++) {
    const material = new THREE.MeshStandardMaterial({
      color: colors[i % colors.length],
      wireframe: true,
      transparent: true,
      opacity: 0.22 + Math.random() * 0.18
    });

    const mesh = new THREE.Mesh(geometry, material);
    mesh.position.set(
      (Math.random() - 0.5) * 20,
      (Math.random() - 0.5) * 12,
      (Math.random() - 0.5) * 10
    );
    mesh.scale.setScalar(0.45 + Math.random() * 1.15);
    mesh.rotation.set(Math.random() * Math.PI, Math.random() * Math.PI, 0);
    group.add(mesh);
  }

  const particleCount = 320;
  const positions = new Float32Array(particleCount * 3);
  for (let i = 0; i < particleCount; i++) {
    positions[i * 3] = (Math.random() - 0.5) * 42;
    positions[i * 3 + 1] = (Math.random() - 0.5) * 26;
    positions[i * 3 + 2] = (Math.random() - 0.5) * 28;
  }

  const particleGeometry = new THREE.BufferGeometry();
  particleGeometry.setAttribute('position', new THREE.BufferAttribute(positions, 3));

  const particles = new THREE.Points(
    particleGeometry,
    new THREE.PointsMaterial({
      color: 0x93c5fd,
      size: 0.045,
      transparent: true,
      opacity: 0.72
    })
  );
  scene.add(particles);

  const light = new THREE.DirectionalLight(0xffffff, 1.25);
  scene.add(light);

  function resize() {
    renderer.setSize(window.innerWidth, window.innerHeight);
    camera.aspect = window.innerWidth / window.innerHeight;
    camera.updateProjectionMatrix();
  }

  window.addEventListener('resize', resize);
  resize();

  function animate(time) {
    group.rotation.y = time * 0.00012;
    group.rotation.x = time * 0.00006;
    particles.rotation.y = -time * 0.00005;
    renderer.render(scene, camera);
    requestAnimationFrame(animate);
  }

  requestAnimationFrame(animate);
}

document.addEventListener('DOMContentLoaded', async () => {
  if (!window.crypto || !crypto.subtle) {
    showToast('This browser does not support WebCrypto. Use a modern HTTPS browser.', 'err');
    return;
  }

  try {
    db = await openVaultDB();
    initEvents();
    initThree();
    await refreshState();
  } catch (error) {
    console.error(error);
    showToast(error.message || 'Failed to initialize vault.', 'err');
  }
});
