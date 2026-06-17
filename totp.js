// totp.js — TOTP generation (RFC 6238) + otpauth:// URI parsing.
// Loaded as a classic script; attaches helpers to the global scope.

// Decode a Base32 (RFC 4648) secret into bytes. Tolerant of lowercase,
// whitespace, and padding.
function base32Decode(input) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = String(input).toUpperCase().replace(/=+$/, '').replace(/\s+/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = alphabet.indexOf(ch);
    if (idx === -1) continue; // skip anything that isn't valid base32
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

// Map otpauth algorithm names to Web Crypto names.
function cryptoHashName(algorithm) {
  switch ((algorithm || 'SHA1').toUpperCase()) {
    case 'SHA256': return 'SHA-256';
    case 'SHA512': return 'SHA-512';
    default: return 'SHA-1';
  }
}

// Generate the current TOTP code for an account object.
// account: { secret, digits, period, algorithm }
async function generateTOTP(account, timestamp = Date.now()) {
  const digits = account.digits || 6;
  const period = account.period || 30;
  const keyBytes = base32Decode(account.secret);
  if (keyBytes.length === 0) return ''.padStart(digits, '0');

  const counter = Math.floor(timestamp / 1000 / period);

  // 8-byte big-endian counter
  const counterBytes = new Uint8Array(8);
  let tmp = counter;
  for (let i = 7; i >= 0; i--) {
    counterBytes[i] = tmp & 0xff;
    tmp = Math.floor(tmp / 256);
  }

  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: { name: cryptoHashName(account.algorithm) } },
    false,
    ['sign']
  );
  const sigBuf = await crypto.subtle.sign('HMAC', cryptoKey, counterBytes);
  const sig = new Uint8Array(sigBuf);

  // Dynamic truncation (RFC 4226 §5.3)
  const offset = sig[sig.length - 1] & 0x0f;
  const binary =
    ((sig[offset] & 0x7f) << 24) |
    ((sig[offset + 1] & 0xff) << 16) |
    ((sig[offset + 2] & 0xff) << 8) |
    (sig[offset + 3] & 0xff);

  return (binary % Math.pow(10, digits)).toString().padStart(digits, '0');
}

// Seconds remaining until the current code rotates.
function secondsRemaining(period = 30, timestamp = Date.now()) {
  const p = period || 30;
  return p - (Math.floor(timestamp / 1000) % p);
}

// Parse an otpauth:// URI into an account object.
// e.g. otpauth://totp/GitHub:alice?secret=ABC...&issuer=GitHub&period=30
function parseOtpauth(uri) {
  const url = new URL(uri.trim());
  if (url.protocol !== 'otpauth:') {
    throw new Error('Not an otpauth URI');
  }
  const type = url.hostname.toLowerCase(); // "totp" or "hotp"
  if (type !== 'totp') {
    throw new Error('Only TOTP codes are supported (got "' + type + '")');
  }

  const params = url.searchParams;
  const secret = (params.get('secret') || '').replace(/\s+/g, '');
  if (!secret) throw new Error('QR code has no secret');

  let label = decodeURIComponent(url.pathname.replace(/^\//, ''));
  let issuer = params.get('issuer') || '';
  let account = label;

  // Labels are often "Issuer:account"
  if (label.includes(':')) {
    const parts = label.split(':');
    const labelIssuer = parts.shift().trim();
    account = parts.join(':').trim();
    if (!issuer) issuer = labelIssuer;
  }

  return {
    id: 'acct_' + Date.now() + '_' + Math.random().toString(36).slice(2, 8),
    issuer: issuer.trim(),
    account: account.trim(),
    secret,
    algorithm: (params.get('algorithm') || 'SHA1').toUpperCase(),
    digits: parseInt(params.get('digits') || '6', 10) || 6,
    period: parseInt(params.get('period') || '30', 10) || 30,
    addedAt: Date.now(),
  };
}

// Encode raw bytes into a Base32 (RFC 4648) string, no padding.
// Google Authenticator exports store secrets as raw bytes; the rest of this
// app works in base32, so we convert on import.
function base32Encode(bytes) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  let out = '';
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += alphabet[(value << (5 - bits)) & 31];
  }
  return out;
}

// --- minimal protobuf reader for the Google Authenticator export format ---
// Reads just enough of the wire format to decode an otpauth-migration payload.
function pbReadVarint(buf, pos) {
  let result = 0;
  let shift = 0;
  while (pos < buf.length) {
    const byte = buf[pos++];
    result += (byte & 0x7f) * Math.pow(2, shift);
    if ((byte & 0x80) === 0) break;
    shift += 7;
  }
  return [result, pos];
}

// Parse an otpauth-migration:// URI (Google Authenticator "Export accounts").
// Returns an array of account objects, one per exported credential.
function parseGoogleMigration(uri) {
  const url = new URL(uri.trim());
  if (url.protocol !== 'otpauth-migration:') {
    throw new Error('Not a Google Authenticator export');
  }
  const dataParam = url.searchParams.get('data');
  if (!dataParam) throw new Error('Export QR code has no data');

  // base64 (standard, may contain +/ and =) -> bytes
  const binary = atob(dataParam.replace(/ /g, '+'));
  const buf = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) buf[i] = binary.charCodeAt(i);

  const accounts = [];
  let pos = 0;
  while (pos < buf.length) {
    let key;
    [key, pos] = pbReadVarint(buf, pos);
    const field = key >>> 3;
    const wire = key & 0x07;

    if (field === 1 && wire === 2) {
      // repeated OtpParameters
      let len;
      [len, pos] = pbReadVarint(buf, pos);
      const end = pos + len;
      const otp = parseMigrationOtp(buf, pos, end);
      pos = end;
      if (otp) accounts.push(otp);
    } else {
      // skip version / batch fields we don't use
      if (wire === 0) {
        [, pos] = pbReadVarint(buf, pos);
      } else if (wire === 2) {
        let len;
        [len, pos] = pbReadVarint(buf, pos);
        pos += len;
      } else if (wire === 5) {
        pos += 4;
      } else if (wire === 1) {
        pos += 8;
      } else {
        break; // unknown wire type — bail out
      }
    }
  }

  if (accounts.length === 0) throw new Error('No accounts found in that export');
  return accounts;
}

// Decode a single OtpParameters message into an account object.
function parseMigrationOtp(buf, pos, end) {
  const dec = new TextDecoder();
  let secretBytes = null;
  let name = '';
  let issuer = '';
  let algorithm = 'SHA1';
  let digits = 6;
  let type = 'totp';

  while (pos < end) {
    let key;
    [key, pos] = pbReadVarint(buf, pos);
    const field = key >>> 3;
    const wire = key & 0x07;

    if (wire === 2) {
      let len;
      [len, pos] = pbReadVarint(buf, pos);
      const slice = buf.subarray(pos, pos + len);
      if (field === 1) secretBytes = slice;        // secret (raw bytes)
      else if (field === 2) name = dec.decode(slice);   // name
      else if (field === 3) issuer = dec.decode(slice); // issuer
      pos += len;
    } else if (wire === 0) {
      let val;
      [val, pos] = pbReadVarint(buf, pos);
      if (field === 4) algorithm = { 1: 'SHA1', 2: 'SHA256', 3: 'SHA512', 4: 'MD5' }[val] || 'SHA1';
      else if (field === 5) digits = val === 2 ? 8 : 6;
      else if (field === 6) type = val === 1 ? 'hotp' : 'totp';
      // field 7 = counter (HOTP only) — ignored
    } else if (wire === 5) {
      pos += 4;
    } else if (wire === 1) {
      pos += 8;
    } else {
      break;
    }
  }

  if (!secretBytes || secretBytes.length === 0) return null;
  if (type !== 'totp') return null; // only TOTP is supported

  let label = name;
  let account = name;
  if (label.includes(':')) {
    const parts = label.split(':');
    const labelIssuer = parts.shift().trim();
    account = parts.join(':').trim();
    if (!issuer) issuer = labelIssuer;
  }

  return {
    id: 'acct_' + Date.now() + '_' + Math.random().toString(36).slice(2, 8),
    issuer: issuer.trim(),
    account: account.trim(),
    secret: base32Encode(secretBytes),
    algorithm,
    digits,
    period: 30, // Google exports don't carry a period; TOTP default is 30
    addedAt: Date.now(),
  };
}

// Build an account from a manually-entered raw base32 secret.
function accountFromSecret(secret, issuer, account) {
  const clean = String(secret).toUpperCase().replace(/\s+/g, '');
  if (base32Decode(clean).length === 0) {
    throw new Error('That does not look like a valid base32 secret');
  }
  return {
    id: 'acct_' + Date.now() + '_' + Math.random().toString(36).slice(2, 8),
    issuer: (issuer || '').trim(),
    account: (account || '').trim(),
    secret: clean,
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    addedAt: Date.now(),
  };
}

// --- shared storage helpers ---
async function getAccounts() {
  const data = await chrome.storage.local.get('accounts');
  return Array.isArray(data.accounts) ? data.accounts : [];
}

async function saveAccounts(accounts) {
  await chrome.storage.local.set({ accounts });
}

async function addAccount(account) {
  const accounts = await getAccounts();
  // De-dupe on issuer+account+secret
  const exists = accounts.some(
    (a) => a.secret === account.secret && a.account === account.account && a.issuer === account.issuer
  );
  if (!exists) {
    accounts.push(account);
    await saveAccounts(accounts);
  }
  return !exists;
}
