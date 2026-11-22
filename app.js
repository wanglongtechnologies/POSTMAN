(() => {
    'use strict';

    const SVG_NS = 'http://www.w3.org/2000/svg';
    const QR_QUIET_ZONE = 4;
    const QR_REVEAL_SECONDS = 30;
    const MAX_PLAINTEXT_BYTES = 250000;
    const MIN_ENVELOPE_BYTES = 93; // 65B sender pubkey + 12B IV + 16B GCM tag
    const HKDF_INFO_PREFIX = 'postman-e2ee-v1:';

    const textEncoder = new TextEncoder();
    const textDecoder = new TextDecoder();

    /**
     * Convert a byte array or ArrayBuffer to lowercase hex.
     * @param {ArrayBuffer | Uint8Array} input
     * @returns {string}
     */
    function bytesToHex(input) {
        const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
        return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
    }

    /**
     * Convert a hex string to Uint8Array.
     * @param {string} hex
     * @returns {Uint8Array}
     */
    function hexToBytes(hex) {
        const bytes = new Uint8Array(hex.length / 2);
        for (let i = 0; i < bytes.length; i++) {
            bytes[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        }
        return bytes;
    }

    /**
     * Build a crisp, Trusted-Types-safe SVG element for a QR code without innerHTML.
     * @param {string} text
     * @returns {SVGSVGElement}
     */
    function createQrSvgElement(text) {
        const qr = window.qrcode(0, 'M');
        qr.addData(text);
        qr.make();

        const moduleCount = qr.getModuleCount();
        const totalSize = moduleCount + QR_QUIET_ZONE * 2;

        const svg = document.createElementNS(SVG_NS, 'svg');
        svg.setAttribute('viewBox', `0 0 ${totalSize} ${totalSize}`);
        svg.setAttribute('width', '216');
        svg.setAttribute('height', '216');
        svg.setAttribute('shape-rendering', 'crispEdges');
        svg.setAttribute('aria-hidden', 'true');

        const bg = document.createElementNS(SVG_NS, 'rect');
        bg.setAttribute('width', String(totalSize));
        bg.setAttribute('height', String(totalSize));
        bg.setAttribute('fill', '#FFFFFF');
        svg.appendChild(bg);

        const pathParts = [];
        for (let row = 0; row < moduleCount; row++) {
            for (let col = 0; col < moduleCount; col++) {
                if (qr.isDark(row, col)) {
                    const x = col + QR_QUIET_ZONE;
                    const y = row + QR_QUIET_ZONE;
                    pathParts.push(`M${x} ${y}h1v1h-1z`);
                }
            }
        }

        const path = document.createElementNS(SVG_NS, 'path');
        path.setAttribute('d', pathParts.join(''));
        path.setAttribute('fill', '#18181B');
        svg.appendChild(path);

        return svg;
    }

    /**
     * Derive an AES-256-GCM key from ECDH P-256 shared secret via HKDF-SHA-256.
     * @param {CryptoKey} privateKey
     * @param {CryptoKey} publicKey
     * @param {Uint8Array} iv
     * @param {string} sessionId
     * @param {'encrypt' | 'decrypt'} usage
     * @returns {Promise<CryptoKey>}
     */
    async function deriveAesKey(privateKey, publicKey, iv, sessionId, usage) {
        const sharedBits = await window.crypto.subtle.deriveBits(
            { name: 'ECDH', public: publicKey },
            privateKey,
            256
        );

        const hkdfBaseKey = await window.crypto.subtle.importKey(
            'raw',
            sharedBits,
            'HKDF',
            false,
            ['deriveKey']
        );

        return window.crypto.subtle.deriveKey(
            {
                name: 'HKDF',
                hash: 'SHA-256',
                salt: iv,
                info: textEncoder.encode(`${HKDF_INFO_PREFIX}${sessionId}`),
            },
            hkdfBaseKey,
            { name: 'AES-GCM', length: 256 },
            false,
            [usage]
        );
    }

    /**
     * Build AES-GCM Additional Authenticated Data binding sessionId and sender public key.
     * @param {string} sessionId
     * @param {Uint8Array} senderPubKeyBytes
     * @returns {Uint8Array}
     */
    function buildAdditionalData(sessionId, senderPubKeyBytes) {
        const sessionBytes = textEncoder.encode(sessionId);
        const aad = new Uint8Array(sessionBytes.length + senderPubKeyBytes.length);
        aad.set(sessionBytes, 0);
        aad.set(senderPubKeyBytes, sessionBytes.length);
        return aad;
    }

    const App = {
        mode: 'receiver',
        sessionId: null,
        readToken: null,
        receiverKeyPair: null,
        senderTargetPubKey: null,
        timerInterval: null,
        copyResetTimer: null,

        async init() {
            this.initModal();
            this.bindStaticEvents();

            if (!window.isSecureContext || !window.crypto || !window.crypto.subtle) {
                this.showStatus(
                    'Postman requires a secure HTTPS context (Web Crypto API is unavailable).',
                    'error'
                );
                return;
            }

            const hash = window.location.hash.substring(1);
            // Sender format: #<32-hex-session-id>:<130-hex-ecdh-pubkey>
            const hashMatch = hash.match(/^([a-f0-9]{32}):([a-f0-9]{130})$/i);

            if (hashMatch) {
                this.mode = 'sender';
                this.sessionId = hashMatch[1].toLowerCase();
                const receiverPubKeyHex = hashMatch[2].toLowerCase();

                // Immediately scrub hash from address bar and browser history
                history.replaceState(null, '', window.location.pathname);

                await this.initSender(receiverPubKeyHex);
            } else {
                this.mode = 'receiver';
                await this.initReceiver();
            }
        },

        bindStaticEvents() {
            const revealBtn = document.getElementById('revealQrBtn');
            const checkBtn = document.getElementById('checkMsgBtn');
            const copyBtn = document.getElementById('copyTextBtn');
            const newDropBtn = document.getElementById('newDropBtn');
            const sendBtn = document.getElementById('sendBtn');

            if (revealBtn) {
                revealBtn.addEventListener('click', () => this.startRevealTimer());
            }

            if (checkBtn) {
                checkBtn.addEventListener('click', () => this.fetchAndDecrypt());
            }

            if (copyBtn) {
                copyBtn.addEventListener('click', () => this.copyDecryptedText());
            }

            if (newDropBtn) {
                newDropBtn.addEventListener('click', () => this.resetReceiver());
            }

            if (sendBtn) {
                sendBtn.addEventListener('click', () => this.encryptAndSend());
            }
        },

        initModal() {
            const modal = document.getElementById('howItWorksModal');
            const openBtn = document.getElementById('howItWorksBtn');

            if (openBtn && modal) {
                openBtn.addEventListener('click', () => modal.showModal());
            }

            // Fallback light-dismiss for browsers without <dialog closedby="any"> (e.g. Safari)
            if (modal && !('closedBy' in HTMLDialogElement.prototype)) {
                modal.addEventListener('click', (event) => {
                    if (event.target !== modal) {
                        return;
                    }
                    const rect = modal.getBoundingClientRect();
                    const insideContent =
                        rect.top <= event.clientY &&
                        event.clientY <= rect.top + rect.height &&
                        rect.left <= event.clientX &&
                        event.clientX <= rect.left + rect.width;

                    if (!insideContent) {
                        modal.close();
                    }
                });
            }
        },

        showStatus(message, type = 'info') {
            const el = document.getElementById('statusAlert');
            if (!el) {
                return;
            }
            el.textContent = message;
            el.classList.remove('hidden', 'status-alert--error');
            if (type === 'error') {
                el.classList.add('status-alert--error');
            }
        },

        clearStatus() {
            const el = document.getElementById('statusAlert');
            if (!el) {
                return;
            }
            el.textContent = '';
            el.classList.add('hidden');
            el.classList.remove('status-alert--error');
        },

        announce(msg) {
            const el = document.getElementById('liveAnnouncer');
            if (el) {
                el.textContent = '';
                setTimeout(() => {
                    el.textContent = msg;
                }, 50);
            }
        },

        async initReceiver() {
            this.clearStatus();
            document.title = 'Postman';
            document.getElementById('receiverView').classList.remove('hidden');
            document.getElementById('senderView').classList.add('hidden');
            document.getElementById('decryptedSection').classList.add('hidden');
            document.getElementById('qrInstruction').classList.remove('hidden');
            document.getElementById('qrStage').classList.remove('hidden');
            document.getElementById('receiverActions').classList.remove('hidden');

            await this.initReceiverKeys();
        },

        async resetReceiver() {
            document.getElementById('decryptedContent').textContent = '';
            this.receiverKeyPair = null;
            this.readToken = null;
            this.sessionId = null;
            await this.initReceiver();
        },

        async initReceiverKeys() {
            this.clearRevealTimer();

            // 1. Generate 16-byte read authorization token (never placed in QR code)
            const readTokenBytes = new Uint8Array(16);
            window.crypto.getRandomValues(readTokenBytes);
            this.readToken = bytesToHex(readTokenBytes);

            // 2. Derive 32-hex sessionId = SHA-256(readTokenBytes)[0..32]
            const digestBuf = await window.crypto.subtle.digest('SHA-256', readTokenBytes);
            this.sessionId = bytesToHex(digestBuf).substring(0, 32);

            // 3. Generate non-extractable ephemeral ECDH P-256 keypair
            this.receiverKeyPair = await window.crypto.subtle.generateKey(
                { name: 'ECDH', namedCurve: 'P-256' },
                false,
                ['deriveBits']
            );

            // 4. Export uncompressed public key (65 bytes = 130 hex characters)
            const rawPubKey = await window.crypto.subtle.exportKey('raw', this.receiverKeyPair.publicKey);
            const pubKeyHex = bytesToHex(rawPubKey);

            // 5. Render QR code SVG via DOM APIs (contains ONLY sessionId and Public Key)
            const pairingUrl = `${window.location.origin}${window.location.pathname}#${this.sessionId}:${pubKeyHex}`;
            const qrContainer = document.getElementById('qrContainer');
            qrContainer.replaceChildren(createQrSvgElement(pairingUrl));

            // Reset overlay to blurred state
            document.getElementById('qrOverlay').classList.remove('hidden');
            qrContainer.classList.add('blurred');
            document.getElementById('qrTimerBox').classList.add('hidden');
        },

        startRevealTimer() {
            this.clearRevealTimer();
            this.clearStatus();

            const overlay = document.getElementById('qrOverlay');
            const container = document.getElementById('qrContainer');
            const timerBox = document.getElementById('qrTimerBox');
            const timerSeconds = document.getElementById('qrTimerSeconds');
            const timerProgress = document.getElementById('qrTimerProgress');

            overlay.classList.add('hidden');
            container.classList.remove('blurred');
            timerBox.classList.remove('hidden');

            let remaining = QR_REVEAL_SECONDS;
            timerSeconds.textContent = `${remaining}s`;
            timerProgress.max = QR_REVEAL_SECONDS;
            timerProgress.value = remaining;

            this.timerInterval = setInterval(() => {
                remaining--;
                timerSeconds.textContent = `${remaining}s`;
                timerProgress.value = Math.max(remaining, 0);

                if (remaining <= 0) {
                    this.hideQRAndRegenerate();
                }
            }, 1000);
        },

        async hideQRAndRegenerate() {
            this.clearRevealTimer();
            const overlay = document.getElementById('qrOverlay');
            const container = document.getElementById('qrContainer');
            const timerBox = document.getElementById('qrTimerBox');

            overlay.classList.remove('hidden');
            container.classList.add('blurred');
            timerBox.classList.add('hidden');

            // Generate fresh keys so previously photographed QR codes expire
            await this.initReceiverKeys();
        },

        clearRevealTimer() {
            if (this.timerInterval) {
                clearInterval(this.timerInterval);
                this.timerInterval = null;
            }
        },

        async copyDecryptedText() {
            const copyBtn = document.getElementById('copyTextBtn');
            const text = document.getElementById('decryptedContent').textContent || '';

            try {
                await navigator.clipboard.writeText(text);
                if (this.copyResetTimer) {
                    clearTimeout(this.copyResetTimer);
                }
                copyBtn.textContent = 'Copied';
                this.announce('Copied to clipboard');
                this.copyResetTimer = setTimeout(() => {
                    copyBtn.textContent = 'Copy to Clipboard';
                    this.copyResetTimer = null;
                }, 2000);
            } catch {
                this.showStatus('Unable to access clipboard. Please copy the text manually.', 'error');
            }
        },

        async fetchAndDecrypt() {
            const checkBtn = document.getElementById('checkMsgBtn');
            checkBtn.disabled = true;
            checkBtn.textContent = 'Checking for mail...';
            this.clearStatus();

            try {
                const response = await fetch('api.php', {
                    method: 'GET',
                    headers: {
                        'X-Session-ID': this.sessionId,
                        'X-Read-Token': this.readToken,
                    },
                });

                if (response.status === 404) {
                    this.showStatus('No mail waiting yet.', 'info');
                    this.announce('No mail waiting yet.');
                    return;
                }

                if (response.status === 429) {
                    this.showStatus('Rate limit exceeded. Please wait a moment before checking again.', 'error');
                    return;
                }

                if (!response.ok) {
                    const errorData = await response.json().catch(() => null);
                    throw new Error(errorData?.error || `Server returned HTTP ${response.status}`);
                }

                const buffer = await response.arrayBuffer();
                if (buffer.byteLength < MIN_ENVELOPE_BYTES) {
                    throw new Error('Payload corrupt or incomplete.');
                }

                const senderPubKeyBytes = new Uint8Array(buffer.slice(0, 65));
                const iv = new Uint8Array(buffer.slice(65, 77));
                const ciphertext = buffer.slice(77);

                const senderPubKey = await window.crypto.subtle.importKey(
                    'raw',
                    senderPubKeyBytes,
                    { name: 'ECDH', namedCurve: 'P-256' },
                    false,
                    []
                );

                const sharedKey = await deriveAesKey(
                    this.receiverKeyPair.privateKey,
                    senderPubKey,
                    iv,
                    this.sessionId,
                    'decrypt'
                );

                const aad = buildAdditionalData(this.sessionId, senderPubKeyBytes);
                const decryptedBuffer = await window.crypto.subtle.decrypt(
                    { name: 'AES-GCM', iv, additionalData: aad },
                    sharedKey,
                    ciphertext
                );

                const plaintext = textDecoder.decode(decryptedBuffer);

                this.clearRevealTimer();
                document.title = 'Mail Received - Postman';

                document.getElementById('qrInstruction').classList.add('hidden');
                document.getElementById('qrStage').classList.add('hidden');
                document.getElementById('receiverActions').classList.add('hidden');
                document.getElementById('decryptedSection').classList.remove('hidden');

                document.getElementById('decryptedContent').textContent = plaintext;
                this.announce('Mail received and decrypted.');
            } catch (err) {
                this.showStatus(`Error: ${err.message}`, 'error');
            } finally {
                checkBtn.disabled = false;
                checkBtn.textContent = 'Check for Mail';
            }
        },

        async initSender(receiverPubKeyHex) {
            this.clearStatus();
            document.getElementById('senderView').classList.remove('hidden');
            document.getElementById('receiverView').classList.add('hidden');

            const sendBtn = document.getElementById('sendBtn');
            const textarea = document.getElementById('senderInput');

            try {
                const receiverPubKeyBytes = hexToBytes(receiverPubKeyHex);
                this.senderTargetPubKey = await window.crypto.subtle.importKey(
                    'raw',
                    receiverPubKeyBytes,
                    { name: 'ECDH', namedCurve: 'P-256' },
                    false,
                    []
                );
                textarea.focus();
            } catch {
                sendBtn.disabled = true;
                textarea.disabled = true;
                this.showStatus('Invalid or corrupted pairing QR code. Please scan again.', 'error');
            }
        },

        async encryptAndSend() {
            const textarea = document.getElementById('senderInput');
            const sendBtn = document.getElementById('sendBtn');
            this.clearStatus();

            if (!this.senderTargetPubKey) {
                this.showStatus('Recipient public key is missing. Please re-scan the QR code.', 'error');
                return;
            }

            const text = textarea.value.trim();
            if (!text) {
                textarea.focus();
                return;
            }

            const encodedText = textEncoder.encode(text);
            if (encodedText.length > MAX_PLAINTEXT_BYTES) {
                this.showStatus('Text exceeds the 250 KB limit.', 'error');
                return;
            }

            sendBtn.disabled = true;
            textarea.disabled = true;
            sendBtn.textContent = 'Sending...';

            try {
                const senderKeyPair = await window.crypto.subtle.generateKey(
                    { name: 'ECDH', namedCurve: 'P-256' },
                    false,
                    ['deriveBits']
                );

                const senderPubKeyRaw = await window.crypto.subtle.exportKey('raw', senderKeyPair.publicKey);
                const senderPubKeyBytes = new Uint8Array(senderPubKeyRaw);

                const iv = new Uint8Array(12);
                window.crypto.getRandomValues(iv);

                const sharedKey = await deriveAesKey(
                    senderKeyPair.privateKey,
                    this.senderTargetPubKey,
                    iv,
                    this.sessionId,
                    'encrypt'
                );

                const aad = buildAdditionalData(this.sessionId, senderPubKeyBytes);
                const ciphertextBuffer = await window.crypto.subtle.encrypt(
                    { name: 'AES-GCM', iv, additionalData: aad },
                    sharedKey,
                    encodedText
                );

                // Wire envelope: [65B Sender PubKey][12B IV][Ciphertext + 16B GCM Tag]
                const combinedBuffer = new Uint8Array(65 + 12 + ciphertextBuffer.byteLength);
                combinedBuffer.set(senderPubKeyBytes, 0);
                combinedBuffer.set(iv, 65);
                combinedBuffer.set(new Uint8Array(ciphertextBuffer), 77);

                const response = await fetch('api.php', {
                    method: 'POST',
                    headers: {
                        'X-Session-ID': this.sessionId,
                        'Content-Type': 'application/octet-stream',
                    },
                    body: combinedBuffer,
                });

                if (response.status === 409) {
                    throw new Error(
                        "A mail is already waiting in this mailbox. Ask the recipient to click 'Check for Mail'."
                    );
                }

                if (response.status === 429) {
                    throw new Error('Rate limit exceeded. Please wait a moment before sending again.');
                }

                if (!response.ok) {
                    const errorData = await response.json().catch(() => null);
                    throw new Error(errorData?.error || `Server returned HTTP ${response.status}`);
                }

                // Scrub plaintext from DOM input after successful encrypted upload
                textarea.value = '';
                document.getElementById('senderActions').classList.add('hidden');
                document.getElementById('senderSuccess').classList.remove('hidden');
                this.announce('Mail sent successfully.');
            } catch (err) {
                this.showStatus(`Failed to send: ${err.message}`, 'error');
                sendBtn.disabled = false;
                textarea.disabled = false;
                sendBtn.textContent = 'Send Mail';
            }
        },
    };

    window.addEventListener('DOMContentLoaded', () => App.init());
})();
