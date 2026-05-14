// ============================================================
//                    TAB NAVIGATION
// ============================================================
function showTab(tabId) {
  // Hide all tabs
  document.querySelectorAll('.tab-content').forEach(tab => {
    tab.classList.remove('active');
  });
  // Remove active from all buttons
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.classList.remove('active');
  });
  // Show selected tab
  document.getElementById(tabId).classList.add('active');
  // Mark button as active
  event.target.classList.add('active');
}

// ============================================================
//                 UTILITY FUNCTIONS
// ============================================================

function showStatus(id, message, type) {
  const el = document.getElementById(id);
  el.textContent = message;
  el.className = 'status ' + type;
  setTimeout(() => {
    el.className = 'status';
    el.textContent = '';
  }, 4000);
}

function copyOutput(elementId) {
  const text = document.getElementById(elementId).value;
  if (!text) return;
  navigator.clipboard.writeText(text).then(() => {
    alert('✅ Copied to clipboard!');
  });
}

function clearSection(prefix) {
  const ids = {
    sym: ['sym-input', 'sym-output', 'sym-key'],
    rsa: ['rsa-input', 'rsa-output', 'rsa-public', 'rsa-private'],
    enc: ['enc-input', 'enc-output'],
    hash: ['hash-input', 'hash-output', 'hash-salt']
  };
  if (ids[prefix]) {
    ids[prefix].forEach(id => {
      const el = document.getElementById(id);
      if (el) el.value = '';
    });
  }
  const statusEl = document.getElementById(prefix + '-status');
  if (statusEl) {
    statusEl.className = 'status';
    statusEl.textContent = '';
  }
}

// ============================================================
//             SYMMETRIC ENCRYPTION / DECRYPTION
// ============================================================

// Generate a random symmetric key
function generateSymKey() {
  const algo = document.getElementById('sym-algo').value;
  let key;
  if (algo === 'AES') {
    // AES uses 16, 24, or 32 byte keys → 32 hex chars = 16 bytes
    key = CryptoJS.lib.WordArray.random(16).toString(CryptoJS.enc.Hex);
  } else if (algo === 'DES') {
    // DES uses 8 byte key
    key = CryptoJS.lib.WordArray.random(8).toString(CryptoJS.enc.Hex);
  } else {
    // 3DES uses 24 byte key
    key = CryptoJS.lib.WordArray.random(24).toString(CryptoJS.enc.Hex);
  }
  document.getElementById('sym-key').value = key;
  showStatus('sym-status', '✅ Key generated successfully!', 'success');
}

function symmetricEncrypt() {
  const algo = document.getElementById('sym-algo').value;
  const key = document.getElementById('sym-key').value.trim();
  const input = document.getElementById('sym-input').value.trim();

  if (!key) {
    showStatus('sym-status', '❌ Please enter a secret key.', 'error');
    return;
  }
  if (!input) {
    showStatus('sym-status', '❌ Please enter text to encrypt.', 'error');
    return;
  }

  try {
    let encrypted;
    const keyParsed = CryptoJS.enc.Utf8.parse(key);

    if (algo === 'AES') {
      encrypted = CryptoJS.AES.encrypt(input, key).toString();
    } else if (algo === 'DES') {
      encrypted = CryptoJS.DES.encrypt(input, key).toString();
    } else if (algo === '3DES') {
      encrypted = CryptoJS.TripleDES.encrypt(input, key).toString();
    }

    document.getElementById('sym-output').value = encrypted;
    showStatus('sym-status', `✅ Text encrypted successfully using ${algo}!`, 'success');
  } catch (err) {
    showStatus('sym-status', '❌ Encryption failed: ' + err.message, 'error');
  }
}

function symmetricDecrypt() {
  const algo = document.getElementById('sym-algo').value;
  const key = document.getElementById('sym-key').value.trim();
  const input = document.getElementById('sym-input').value.trim();

  if (!key) {
    showStatus('sym-status', '❌ Please enter the secret key.', 'error');
    return;
  }
  if (!input) {
    showStatus('sym-status', '❌ Please enter the encrypted text.', 'error');
    return;
  }

  try {
    let decrypted;

    if (algo === 'AES') {
      decrypted = CryptoJS.AES.decrypt(input, key).toString(CryptoJS.enc.Utf8);
    } else if (algo === 'DES') {
      decrypted = CryptoJS.DES.decrypt(input, key).toString(CryptoJS.enc.Utf8);
    } else if (algo === '3DES') {
      decrypted = CryptoJS.TripleDES.decrypt(input, key).toString(CryptoJS.enc.Utf8);
    }

    if (!decrypted) {
      showStatus('sym-status', '❌ Decryption failed. Wrong key or invalid ciphertext.', 'error');
      return;
    }

    document.getElementById('sym-output').value = decrypted;
    showStatus('sym-status', `✅ Text decrypted successfully using ${algo}!`, 'success');
  } catch (err) {
    showStatus('sym-status', '❌ Decryption failed: ' + err.message, 'error');
  }
}

// ============================================================
//             ASYMMETRIC ENCRYPTION (RSA)
// ============================================================

let rsaEncryptInstance = new JSEncrypt();
let rsaDecryptInstance = new JSEncrypt();

function generateRSAKeys() {
  const keySize = parseInt(document.getElementById('rsa-keysize').value);
  const loadingEl = document.getElementById('rsa-key-loading');

  loadingEl.classList.remove('hidden');
  document.getElementById('rsa-public').value = '';
  document.getElementById('rsa-private').value = '';

  // Use setTimeout to allow the UI to update before heavy computation
  setTimeout(() => {
    try {
      const rsa = new JSEncrypt({ default_key_size: keySize });
      rsa.getKey();

      const publicKey = rsa.getPublicKey();
      const privateKey = rsa.getPrivateKey();

      document.getElementById('rsa-public').value = publicKey;
      document.getElementById('rsa-private').value = privateKey;

      // Store keys for encrypt/decrypt use
      rsaEncryptInstance.setPublicKey(publicKey);
      rsaDecryptInstance.setPrivateKey(privateKey);

      loadingEl.classList.add('hidden');
      showStatus('rsa-status', `✅ RSA ${keySize}-bit key pair generated successfully!`, 'success');
    } catch (err) {
      loadingEl.classList.add('hidden');
      showStatus('rsa-status', '❌ Key generation failed: ' + err.message, 'error');
    }
  }, 100);
}

function rsaEncrypt() {
  const publicKeyText = document.getElementById('rsa-public').value.trim();
  const input = document.getElementById('rsa-input').value.trim();

  if (!publicKeyText) {
    showStatus('rsa-status', '❌ Please generate or enter a public key.', 'error');
    return;
  }
  if (!input) {
    showStatus('rsa-status', '❌ Please enter text to encrypt.', 'error');
    return;
  }

  try {
    rsaEncryptInstance.setPublicKey(publicKeyText);
    const encrypted = rsaEncryptInstance.encrypt(input);

    if (!encrypted) {
      showStatus('rsa-status', '❌ RSA encryption failed. Text may be too long for the key size.', 'error');
      return;
    }

    document.getElementById('rsa-output').value = encrypted;
    showStatus('rsa-status', '✅ Text encrypted with RSA public key!', 'success');
  } catch (err) {
    showStatus('rsa-status', '❌ Encryption failed: ' + err.message, 'error');
  }
}

function rsaDecrypt() {
  const privateKeyText = document.getElementById('rsa-private').value.trim();
  const input = document.getElementById('rsa-input').value.trim();

  if (!privateKeyText) {
    showStatus('rsa-status', '❌ Please generate or enter a private key.', 'error');
    return;
  }
  if (!input) {
    showStatus('rsa-status', '❌ Please enter encrypted text to decrypt.', 'error');
    return;
  }

  try {
    rsaDecryptInstance.setPrivateKey(privateKeyText);
    const decrypted = rsaDecryptInstance.decrypt(input);

    if (!decrypted) {
      showStatus('rsa-status', '❌ RSA decryption failed. Wrong key or invalid ciphertext.', 'error');
      return;
    }

    document.getElementById('rsa-output').value = decrypted;
    showStatus('rsa-status', '✅ Text decrypted with RSA private key!', 'success');
  } catch (err) {
    showStatus('rsa-status', '❌ Decryption failed: ' + err.message, 'error');
  }
}

// ============================================================
//                ENCODING / DECODING
// ============================================================

function encodeText() {
  const algo = document.getElementById('enc-algo').value;
  const input = document.getElementById('enc-input').value;

  if (!input) {
    showStatus('enc-status', '❌ Please enter text to encode.', 'error');
    return;
  }

  try {
    let result;

    if (algo === 'base64') {
      // Using CryptoJS for Base64
      const wordArray = CryptoJS.enc.Utf8.parse(input);
      result = CryptoJS.enc.Base64.stringify(wordArray);
    } else if (algo === 'hex') {
      const wordArray = CryptoJS.enc.Utf8.parse(input);
      result = CryptoJS.enc.Hex.stringify(wordArray);
    } else if (algo === 'url') {
      result = encodeURIComponent(input);
    }

    document.getElementById('enc-output').value = result;
    showStatus('enc-status', `✅ Text encoded using ${algo.toUpperCase()}!`, 'success');
  } catch (err) {
    showStatus('enc-status', '❌ Encoding failed: ' + err.message, 'error');
  }
}

function decodeText() {
  const algo = document.getElementById('enc-algo').value;
  const input = document.getElementById('enc-input').value.trim();

  if (!input) {
    showStatus('enc-status', '❌ Please enter text to decode.', 'error');
    return;
  }

  try {
    let result;

    if (algo === 'base64') {
      const wordArray = CryptoJS.enc.Base64.parse(input);
      result = wordArray.toString(CryptoJS.enc.Utf8);
    } else if (algo === 'hex') {
      const wordArray = CryptoJS.enc.Hex.parse(input);
      result = wordArray.toString(CryptoJS.enc.Utf8);
    } else if (algo === 'url') {
      result = decodeURIComponent(input);
    }

    if (!result) {
      showStatus('enc-status', '❌ Decoding failed. Invalid input format.', 'error');
      return;
    }

    document.getElementById('enc-output').value = result;
    showStatus('enc-status', `✅ Text decoded using ${algo.toUpperCase()}!`, 'success');
  } catch (err) {
    showStatus('enc-status', '❌ Decoding failed: ' + err.message, 'error');
  }
}

// ============================================================
//                       HASHING
// ============================================================

function toggleSaltField() {
  const algo = document.getElementById('hash-algo').value;
  const saltGroup = document.getElementById('salt-group');
  saltGroup.style.display = (algo === 'SALTED') ? 'block' : 'none';
}

function generateSalt() {
  const salt = CryptoJS.lib.WordArray.random(16).toString(CryptoJS.enc.Hex);
  document.getElementById('hash-salt').value = salt;
  showStatus('hash-status', '✅ Salt generated!', 'success');
}

function hashText() {
  const algo = document.getElementById('hash-algo').value;
  const input = document.getElementById('hash-input').value.trim();

  if (!input) {
    showStatus('hash-status', '❌ Please enter text to hash.', 'error');
    return;
  }

  try {
    let result;
    let info = '';

    if (algo === 'SHA256') {
      result = CryptoJS.SHA256(input).toString(CryptoJS.enc.Hex);
      info = 'SHA-256';
    } else if (algo === 'SHA512') {
      result = CryptoJS.SHA512(input).toString(CryptoJS.enc.Hex);
      info = 'SHA-512';
    } else if (algo === 'SALTED') {
      const salt = document.getElementById('hash-salt').value.trim();
      if (!salt) {
        showStatus('hash-status', '❌ Please enter or generate a salt value.', 'error');
        return;
      }
      // Salted hash: SHA256(salt + input)
      const saltedInput = salt + input;
      result = CryptoJS.SHA256(saltedInput).toString(CryptoJS.enc.Hex);
      info = 'Salted SHA-256';
      // Show the full result with salt info
      document.getElementById('hash-output').value =
        `Algorithm: Salted SHA-256\nSalt: ${salt}\nHash: ${result}`;
      showStatus('hash-status', `✅ Text hashed using ${info}!`, 'success');
      return;
    }

    document.getElementById('hash-output').value = result;
    showStatus('hash-status', `✅ Text hashed using ${info}!`, 'success');
  } catch (err) {
    showStatus('hash-status', '❌ Hashing failed: ' + err.message, 'error');
  }
}