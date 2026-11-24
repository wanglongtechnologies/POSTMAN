# Postman

**Zero-Knowledge Burn-on-Read Mailbox** — End-to-End Encrypted • No Tracking • No Logs • Zero Cookies.

Postman lets a receiver screen (such as a shared kiosk, print station, or workstation) display a temporary QR code so a sender's phone can encrypt and drop a text snippet or document link directly to that screen, without accounts, cookies, or server-side plaintext access.

## How It Works

1. **Receiver Generates Ephemeral Keys & Shielded QR:**
   - The receiver browser generates a 128-bit `readToken` in memory and derives `sessionId = SHA-256(readToken)[0..32]`.
   - It generates a non-extractable ephemeral **ECDH P-256** keypair and renders a shielded QR code containing **only** `#<sessionId>:<receiverPublicKeyHex>`.
   - The QR code is blurred behind a privacy shield by default and auto-expires after **30 seconds** when revealed, regenerating fresh keys on expiry.
2. **Sender Encrypts Locally:**
   - Scanning the QR opens Postman in sender mode and immediately strips the URL fragment via `history.replaceState`.
   - The sender browser generates its own non-extractable ephemeral **ECDH P-256** keypair, computes a shared secret, derives an **AES-256-GCM** key using **HKDF-SHA-256**, and encrypts the payload with **Additional Authenticated Data (AAD)** binding `sessionId` and the sender's public key.
   - The sender uploads `[65-byte senderPubKey][12-byte IV][ciphertext + 16-byte GCM auth tag]` via `POST api.php` with `X-Session-ID`.
3. **Receiver Burns & Decrypts:**
   - Clicking **Check for Mail** sends `GET api.php` with `X-Session-ID` and `X-Read-Token`.
   - The server verifies `SHA-256(hex2bin(readToken))[0..32] === sessionId` in constant time, atomically reads and deletes the row inside an InnoDB transaction (`SELECT ... FOR UPDATE` + `DELETE`), and returns the ciphertext.
   - The receiver browser derives the same AES-256-GCM key via HKDF-SHA-256 and decrypts locally.

## Cryptographic Specification

| Component | Algorithm / Format |
| :--- | :--- |
| Key Agreement | Ephemeral **ECDH** over NIST **P-256** (`extractable: false` private keys) |
| Key Derivation | **HKDF-SHA-256** (`salt = 12-byte IV`, `info = "postman-e2ee-v1:" + sessionId`) |
| Authenticated Encryption | **AES-256-GCM** (`96-bit random IV`, `128-bit auth tag`) |
| AAD Binding | `UTF8(sessionId) \|\| senderPubKeyRaw (65 bytes)` |
| Read Authorization | `128-bit` random `readToken`; `sessionId = SHA-256(readToken)[0..32]` |
| Wire Envelope | `[65B Sender PubKey][12B IV][Ciphertext + 16B Tag]` (min 93 bytes, max 256 KB) |

## Threat Model & Limitations

- **Server / Database Compromise:** The server only ever sees `sessionId` and authenticated ciphertext. It cannot decrypt drops, and `cron.php` purges unclaimed drops after 5 minutes.
- **QR Code Photography / Shoulder Surfing:** The QR code is shielded by default, auto-rotates after 30 seconds, and never contains `readToken` or any private key. An attacker who photographs the QR code can neither decrypt nor burn the drop.
- **Transport & Hosting:** Postman relies on **HTTPS** (required by the Web Crypto API) to prevent active MITM replacement of `index.html` or `app.js`. Always deploy behind TLS.
- **IP Rate Limiting:** Client IPs are HMAC-SHA-256 hashed (`RATE_LIMIT_SECRET`) before temporary storage in `rate_limits` and purged automatically.

## License

[MIT License](LICENSE) — Third-party notices in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
