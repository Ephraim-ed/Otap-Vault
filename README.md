# Vault OTP / Otap Vault

This workspace contains a browser extension project for a local TOTP authenticator. It includes an unpacked Chrome/Edge extension that stores two-factor authentication codes locally and supports scanning QR codes with the camera.

## Project structure

- `manifest.json` - root extension manifest for `Vault OTP`
- `otp-authenticator/manifest.json` - extension manifest for `Otap Vault`
- `otp-authenticator/popup.html` - extension popup UI
- `otp-authenticator/popup.js` - popup behavior and storage logic
- `otp-authenticator/totp.js` - TOTP generation helper functions
- `otp-authenticator/scanner.html` - QR scanner UI
- `otp-authenticator/scanner.js` - camera scanning logic
- `otp-authenticator/lib/jsQR.js` - QR code decoding library
- `otp-authenticator/icons/` - extension icon assets

## Features

- Store TOTP secrets locally using browser storage
- Generate time-based one-time password codes
- Scan QR codes from the camera to add new accounts
- Popup UI for quick access to saved codes

## Load extension locally

1. Open your browser and go to the extensions page.
2. Enable `Developer mode`.
3. Click `Load unpacked`.
4. Select this workspace folder or `otp-authenticator/` if you want the subfolder extension.

## Notes

- The extension uses the browser `storage` permission to keep codes locally.
- There is no remote backend; all data is stored in-browser.
