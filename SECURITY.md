# Security Policy

## Architecture & Security Guarantees

Postman is designed as a zero-knowledge, burn-on-read ephemeral drop mailbox:

- **Client-Side End-to-End Encryption:** All encryption and decryption happen exclusively in the browser via the Web Crypto API (`ECDH P-256` + `HKDF-SHA-256` + `AES-256-GCM` with Additional Authenticated Data). Private keys are generated with `extractable: false` and never leave browser memory.
- **Stateless Anti-Burn Authorization:** The receiver generates a 128-bit random `readToken` in memory and derives `sessionId = SHA-256(readToken)[0..32]`. Only `sessionId` and the receiver's ephemeral public key are placed in the QR code. Anyone who photographs the QR code cannot fetch or delete the pending drop.
- **Atomic Burn-on-Read:** `GET api.php` executes `SELECT ... FOR UPDATE` and `DELETE` inside a single InnoDB transaction so a drop can only be retrieved once.
- **Anti-Overwrite:** `POST api.php` uses `INSERT` (returning `409 Conflict` on duplicate `session_id`) to prevent overwriting an unread drop.
- **Zero Outbound Server Calls & Zero Cookies:** The backend makes no outbound network requests, sets no cookies, and stores no plaintext or user accounts.
- **Strict Browser Isolation:** Served with `Content-Security-Policy` (no `'unsafe-inline'`, `require-trusted-types-for 'script'`), `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Permissions-Policy`.

## Auditor Verification Checklist

1. Inspect `app.js` to confirm all cryptographic operations use `window.crypto.subtle`, `extractable: false` for private keys, HKDF-SHA-256 key derivation, and AES-256-GCM with AAD.
2. Confirm `app.js` uses `document.createElementNS` (and never `innerHTML`) to render the QR SVG.
3. Inspect `api.php` to confirm prepared statements, `Sec-Fetch-Site` enforcement, HMAC-salted rate limiting, and atomic `FOR UPDATE` + `DELETE` transactions.
4. Confirm `.htaccess` blocks direct HTTP access to `db.php`, `cron.php`, `schema.sql`, `.env`, and `*.md`.

## Reporting a Vulnerability

If you discover a security vulnerability, please **do not** open a public issue with exploit details. Instead, report it privately to the maintainers at **security@wanglong.my** (or via GitHub Private Vulnerability Reporting if enabled) with:

- A description of the vulnerability and its potential impact.
- Steps to reproduce or a proof-of-concept.
- Any suggested remediation.

We will acknowledge receipt within 72 hours and coordinate a fix before public disclosure.
