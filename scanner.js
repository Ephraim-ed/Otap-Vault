// scanner.js — live camera QR scanning + image-upload fallback.

const video = document.getElementById('video');
const canvas = document.getElementById('canvas');
const ctx = canvas.getContext('2d', { willReadFrequently: true });
const statusEl = document.getElementById('status');
const toast = document.getElementById('toast');
const toastTitle = document.getElementById('toastTitle');
const toastSub = document.getElementById('toastSub');
const switchBtn = document.getElementById('cameraSelect');

let stream = null;
let scanning = false;
let cooldownUntil = 0; // pause after a successful scan
let devices = [];
let deviceIndex = 0;

function setStatus(text, kind) {
  statusEl.textContent = text;
  statusEl.className = 'status' + (kind ? ' ' + kind : '');
}

async function startCamera(deviceId) {
  stopCamera();
  const constraints = deviceId
    ? { video: { deviceId: { exact: deviceId } } }
    : { video: { facingMode: 'environment' } };
  try {
    stream = await navigator.mediaDevices.getUserMedia(constraints);
    video.srcObject = stream;
    await video.play();
    setStatus('Scanning…');
    scanning = true;
    requestAnimationFrame(loop);
    await listCameras();
  } catch (err) {
    handleCameraError(err);
  }
}

function stopCamera() {
  scanning = false;
  if (stream) {
    stream.getTracks().forEach((t) => t.stop());
    stream = null;
  }
}

function handleCameraError(err) {
  scanning = false;
  if (err && (err.name === 'NotAllowedError' || err.name === 'SecurityError')) {
    setStatus('Camera access was blocked. Allow it in the address bar, or upload a screenshot below.', 'error');
  } else if (err && err.name === 'NotFoundError') {
    setStatus('No camera found. You can upload a screenshot of the QR code instead.', 'error');
  } else {
    setStatus('Could not start the camera: ' + (err && err.message ? err.message : 'unknown error'), 'error');
  }
}

async function listCameras() {
  try {
    const all = await navigator.mediaDevices.enumerateDevices();
    devices = all.filter((d) => d.kind === 'videoinput');
    switchBtn.hidden = devices.length < 2;
  } catch (e) {
    /* ignore */
  }
}

switchBtn.addEventListener('click', () => {
  if (devices.length < 2) return;
  deviceIndex = (deviceIndex + 1) % devices.length;
  startCamera(devices[deviceIndex].deviceId);
});

function loop() {
  if (!scanning) return;
  if (Date.now() >= cooldownUntil && video.readyState === video.HAVE_ENOUGH_DATA) {
    canvas.width = video.videoWidth;
    canvas.height = video.videoHeight;
    ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
    decodeCanvas();
  }
  requestAnimationFrame(loop);
}

function decodeCanvas() {
  let imageData;
  try {
    imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
  } catch (e) {
    return;
  }
  const result = jsQR(imageData.data, imageData.width, imageData.height, {
    inversionAttempts: 'attemptBoth',
  });
  if (result && result.data) {
    handleScan(result.data);
  }
}

async function handleScan(data) {
  // brief pause so we don't fire repeatedly on the same code
  cooldownUntil = Date.now() + 2500;

  if (data.startsWith('otpauth-migration://')) {
    try {
      const imported = parseGoogleMigration(data);
      let added = 0;
      let dupes = 0;
      let last = null;
      for (const acct of imported) {
        if (await addAccount(acct)) added++;
        else dupes++;
        last = acct;
      }
      if (last) showToast(last, added === 0);
      const total = imported.length;
      setStatus(
        `Imported ${added} of ${total} account${total === 1 ? '' : 's'} from Google Authenticator` +
          (dupes ? ` (${dupes} already saved)` : '') + '. Scan another, or hit Done.',
        'ok'
      );
    } catch (err) {
      setStatus(err.message || 'Could not read that export.', 'error');
    }
    return;
  }
  if (!data.toLowerCase().startsWith('otpauth://')) {
    setStatus("That QR code isn't a two-factor code. Try another.", 'error');
    return;
  }

  try {
    const account = parseOtpauth(data);
    const added = await addAccount(account);
    if (added) {
      showToast(account, false);
      setStatus('Added. Scan another, or hit Done.', 'ok');
    } else {
      showToast(account, true);
      setStatus('Already in your vault. Scan another, or hit Done.', 'ok');
    }
  } catch (err) {
    setStatus(err.message || 'Could not read that code.', 'error');
  }
}

function showToast(account, dup) {
  toastTitle.textContent = (dup ? 'Already saved: ' : 'Added ') + (account.issuer || account.account || 'code');
  toastSub.textContent = account.issuer ? account.account : '';
  toast.classList.add('show');
}

// ---- image upload fallback ----
document.getElementById('file').addEventListener('change', (e) => {
  const file = e.target.files && e.target.files[0];
  if (!file) return;
  const img = new Image();
  img.onload = () => {
    canvas.width = img.naturalWidth;
    canvas.height = img.naturalHeight;
    ctx.drawImage(img, 0, 0);
    const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const result = jsQR(imageData.data, imageData.width, imageData.height, {
      inversionAttempts: 'attemptBoth',
    });
    URL.revokeObjectURL(img.src);
    if (result && result.data) {
      handleScan(result.data);
    } else {
      setStatus('No QR code found in that image.', 'error');
    }
  };
  img.onerror = () => setStatus('Could not open that image.', 'error');
  img.src = URL.createObjectURL(file);
});

document.getElementById('doneBtn').addEventListener('click', () => {
  stopCamera();
  window.close();
});

window.addEventListener('beforeunload', stopCamera);

startCamera();
