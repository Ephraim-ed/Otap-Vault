// popup.js — renders accounts, keeps codes live, handles add/delete.

const RING_R = 10;
const RING_C = 2 * Math.PI * RING_R; // circumference

const listEl = document.getElementById('list');
const emptyEl = document.getElementById('empty');
const panelEl = document.getElementById('panel');
const errorEl = document.getElementById('error');

let accounts = [];
const cells = new Map(); // id -> { code, ring, ringWrap, lastCounter }

function openScanner() {
  chrome.tabs.create({ url: chrome.runtime.getURL('scanner.html') });
  window.close();
}

document.getElementById('scanBtn').addEventListener('click', openScanner);
document.getElementById('emptyScanBtn').addEventListener('click', openScanner);

// ---- manual add panel ----
document.getElementById('manualBtn').addEventListener('click', () => {
  panelEl.classList.toggle('open');
  if (panelEl.classList.contains('open')) document.getElementById('issuer').focus();
});
document.getElementById('cancelBtn').addEventListener('click', closePanel);

function closePanel() {
  panelEl.classList.remove('open');
  errorEl.textContent = '';
  ['issuer', 'name', 'secret'].forEach((id) => (document.getElementById(id).value = ''));
}

document.getElementById('saveBtn').addEventListener('click', async () => {
  const issuer = document.getElementById('issuer').value;
  const name = document.getElementById('name').value;
  const raw = document.getElementById('secret').value.trim();
  errorEl.textContent = '';
  if (!raw) {
    errorEl.textContent = 'Enter a setup key, an otpauth:// URI, or a Google Authenticator export.';
    return;
  }
  try {
    if (raw.toLowerCase().startsWith('otpauth-migration://')) {
      const imported = parseGoogleMigration(raw);
      let added = 0;
      for (const acct of imported) {
        if (await addAccount(acct)) added++;
      }
      if (added === 0) {
        errorEl.textContent = 'Those codes are already in your vault.';
        return;
      }
      closePanel();
      await load();
      return;
    }
    const account = raw.toLowerCase().startsWith('otpauth://')
      ? parseOtpauth(raw)
      : accountFromSecret(raw, issuer, name);
    const added = await addAccount(account);
    if (!added) {
      errorEl.textContent = 'That code is already in your vault.';
      return;
    }
    closePanel();
    await load();
  } catch (e) {
    errorEl.textContent = e.message || 'Could not read that key.';
  }
});

// ---- rendering ----
function svgRing() {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 26 26');
  svg.setAttribute('class', 'ring');
  svg.innerHTML =
    `<circle class="track" cx="13" cy="13" r="${RING_R}" fill="none" stroke-width="3"/>` +
    `<circle class="sweep" cx="13" cy="13" r="${RING_R}" fill="none" stroke-width="3" ` +
    `stroke-dasharray="${RING_C}" stroke-dashoffset="0"/>`;
  return svg;
}

function render() {
  cells.clear();
  listEl.innerHTML = '';
  emptyEl.hidden = accounts.length > 0;

  for (const acct of accounts) {
    const row = document.createElement('div');
    row.className = 'account';

    const meta = document.createElement('div');
    meta.className = 'acct-meta';
    const issuer = document.createElement('div');
    issuer.className = 'acct-issuer';
    issuer.textContent = acct.issuer || acct.account || 'Unnamed';
    const name = document.createElement('div');
    name.className = 'acct-name';
    name.textContent = acct.issuer ? acct.account : '';
    meta.appendChild(issuer);
    if (name.textContent) meta.appendChild(name);

    const codeRow = document.createElement('div');
    codeRow.className = 'code-row';

    const code = document.createElement('div');
    code.className = 'code';
    code.textContent = '••••••';
    code.title = 'Click to copy';
    code.addEventListener('click', () => copyCode(acct.id, code));

    const ring = svgRing();

    const del = document.createElement('button');
    del.className = 'delete';
    del.textContent = '✕';
    del.title = 'Remove';
    del.addEventListener('click', () => removeAccount(acct.id));

    codeRow.appendChild(code);
    codeRow.appendChild(ring);
    codeRow.appendChild(del);

    row.appendChild(meta);
    row.appendChild(codeRow);
    listEl.appendChild(row);

    cells.set(acct.id, {
      code,
      ring,
      sweep: ring.querySelector('.sweep'),
      lastCounter: null,
      rawCode: '',
    });
  }
  tick();
}

async function copyCode(id, el) {
  const cell = cells.get(id);
  if (!cell || !cell.rawCode) return;
  try {
    await navigator.clipboard.writeText(cell.rawCode);
    el.classList.add('copied');
    setTimeout(() => el.classList.remove('copied'), 900);
  } catch (e) {
    /* clipboard blocked — ignore */
  }
}

async function removeAccount(id) {
  const acct = accounts.find((a) => a.id === id);
  const label = acct ? (acct.issuer || acct.account || 'this code') : 'this code';
  if (!confirm(`Remove ${label}? You'll lose access unless you have a backup of the key.`)) return;
  accounts = accounts.filter((a) => a.id !== id);
  await saveAccounts(accounts);
  render();
}

function formatCode(code) {
  // split into two halves for readability: 123 456
  const mid = Math.ceil(code.length / 2);
  return code.slice(0, mid) + ' ' + code.slice(mid);
}

async function tick() {
  const now = Date.now();
  for (const acct of accounts) {
    const cell = cells.get(acct.id);
    if (!cell) continue;
    const period = acct.period || 30;
    const counter = Math.floor(now / 1000 / period);
    const remaining = secondsRemaining(period, now);

    // regenerate the code only when the time window rolls over
    if (cell.lastCounter !== counter) {
      cell.lastCounter = counter;
      cell.rawCode = await generateTOTP(acct, now);
      cell.code.textContent = formatCode(cell.rawCode);
    }

    // ring sweep + urgency colors
    const frac = remaining / period;
    cell.sweep.style.strokeDashoffset = String(RING_C * (1 - frac));
    const expiring = remaining <= 10;
    const critical = remaining <= 5;
    cell.ring.classList.toggle('expiring', expiring && !critical);
    cell.ring.classList.toggle('critical', critical);
    cell.code.classList.toggle('expiring', expiring && !critical);
    cell.code.classList.toggle('critical', critical);
  }
}

// self-correcting tick aligned to whole seconds
function scheduleTick() {
  const delay = 1000 - (Date.now() % 1000);
  setTimeout(() => {
    tick();
    scheduleTick();
  }, delay);
}

async function load() {
  accounts = await getAccounts();
  render();
}

// keep popup in sync if the scanner adds an account while it's open
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && changes.accounts) {
    accounts = Array.isArray(changes.accounts.newValue) ? changes.accounts.newValue : [];
    render();
  }
});

load();
scheduleTick();
