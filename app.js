(() => {
    'use strict';

    const SVG_NS = 'http://www.w3.org/2000/svg';
    const QR_QUIET_ZONE = 4;

    function bytesToHex(input) {
        const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
        return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
    }

    function hexToBytes(hex) {
        const bytes = new Uint8Array(hex.length / 2);
        for (let i = 0; i < bytes.length; i++) {
            bytes[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        }
        return bytes;
    }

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

    const App = {
        mode: 'receiver',
        sessionId: null,
        receiverKeyPair: null,
        senderTargetPubKey: null,

        async init() {
            this.bindStaticEvents();

            if (!window.isSecureContext || !window.crypto || !window.crypto.subtle) {
                alert('Postman requires a secure HTTPS context (Web Crypto API is unavailable).');
                return;
            }

            const hash = window.location.hash.substring(1);
            const hashMatch = hash.match(/^([a-f0-9]{32}):([a-f0-9]{130})$/i);

            if (hashMatch) {
                this.mode = 'sender';
                this.sessionId = hashMatch[1].toLowerCase();

                // Immediately scrub hash from address bar and browser history
                history.replaceState(null, '', window.location.pathname);

                await this.initSender(hashMatch[2].toLowerCase());
            } else {
                this.mode = 'receiver';
                await this.initReceiver();
            }
        },

        bindStaticEvents() {
            // Event bindings added as features are wired up
        },

        async initReceiver() {
            document.getElementById('receiverView').classList.remove('hidden');
            document.getElementById('senderView').classList.add('hidden');
            await this.initReceiverKeys();
        },

        async initReceiverKeys() {
            const sessionBytes = new Uint8Array(16);
            window.crypto.getRandomValues(sessionBytes);
            this.sessionId = bytesToHex(sessionBytes);

            this.receiverKeyPair = await window.crypto.subtle.generateKey(
                { name: 'ECDH', namedCurve: 'P-256' },
                false,
                ['deriveBits']
            );

            const rawPubKey = await window.crypto.subtle.exportKey('raw', this.receiverKeyPair.publicKey);
            const pubKeyHex = bytesToHex(rawPubKey);

            const pairingUrl = `${window.location.origin}${window.location.pathname}#${this.sessionId}:${pubKeyHex}`;
            const qrContainer = document.getElementById('qrContainer');
            qrContainer.replaceChildren(createQrSvgElement(pairingUrl));
        },

        async initSender(receiverPubKeyHex) {
            document.getElementById('senderView').classList.remove('hidden');
            document.getElementById('receiverView').classList.add('hidden');

            const receiverPubKeyBytes = hexToBytes(receiverPubKeyHex);
            this.senderTargetPubKey = await window.crypto.subtle.importKey(
                'raw',
                receiverPubKeyBytes,
                { name: 'ECDH', namedCurve: 'P-256' },
                false,
                []
            );
            document.getElementById('senderInput').focus();
        },
    };

    window.addEventListener('DOMContentLoaded', () => App.init());
})();
