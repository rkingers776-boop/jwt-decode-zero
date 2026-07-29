/* ═══════════════════════════════════════════════════════════════════════
   jwt-decode-zero — Zero-dependency client-side JWT decoder
   Extracted from https://www.jslet.com/jwt-decoder
   License: MIT

   Decodes JWT header + payload without any network calls, server-side
   processing, or key verification. Base64URL decode is performed entirely
   in the browser/Node using built-in APIs.

   ⚠️  This library intentionally does NOT verify signatures.
       Verification requires the secret key / public key, which should
       never leave your server. Use a proper JWT verification library
       on your backend for signature validation.

   ═══════════════════════════════════════════════════════════════════════ */

;(function (root, factory) {
    if (typeof define === 'function' && define.amd) {
        define([], factory);
    } else if (typeof module === 'object' && module.exports) {
        module.exports = factory();
    } else {
        root.JwtDecodeZero = factory();
    }
}(typeof self !== 'undefined' ? self : this, function () {

    var VERSION = '1.0.0';
    var SOURCE  = 'https://www.jslet.com/jwt-decoder';

    // ── Standard JWT claim labels ──────────────────────────────

    var CLAIM_LABELS = {
        iss: 'Issuer',
        sub: 'Subject',
        aud: 'Audience',
        exp: 'Expires At',
        iat: 'Issued At',
        nbf: 'Not Before',
        jti: 'JWT ID',
        name: 'Name',
        email: 'Email'
    };

    // ── Base64URL Decode ────────────────────────────────────────

    /**
     * Decode a Base64URL-encoded string to a UTF-8 string.
     * Works in both browser (TextDecoder) and Node (Buffer).
     * Handles the URL-safe character replacements (- → +, _ → /)
     * and missing padding.
     */
    function base64URLDecode(str) {
        // Convert URL-safe to standard base64
        str = str.replace(/-/g, '+').replace(/_/g, '/');
        // Restore padding (4-character alignment)
        while (str.length % 4) str += '=';

        // Browser / Deno
        if (typeof TextDecoder !== 'undefined') {
            var binary = atob(str);
            var bytes = new Uint8Array(binary.length);
            for (var i = 0; i < binary.length; i++) {
                bytes[i] = binary.charCodeAt(i);
            }
            return new TextDecoder().decode(bytes);
        }

        // Node.js
        if (typeof Buffer !== 'undefined') {
            return Buffer.from(str, 'base64').toString('utf8');
        }

        // Fallback for ancient browsers without TextDecoder
        var bin = atob(str);
        try {
            return decodeURIComponent(escape(bin));
        } catch (e) {
            return bin;
        }
    }

    /**
     * Decode a JWT token into its three parts: header, payload, signature.
     *
     * @param {string} token — the full JWT string (header.payload.signature)
     * @returns {Object|null}
     *   {
     *     header:    Object,     // parsed JSON header {alg, typ}
     *     payload:   Object,     // parsed JSON payload (claims)
     *     signature: string,     // raw signature string (not decoded)
     *     valid:     boolean,    // false if expired (exp claim check)
     *     error:     string|null // null if successful
     *   }
     */
    function decode(token) {
        if (!token || typeof token !== 'string') {
            return { header: null, payload: null, signature: null, valid: false, error: 'Empty or invalid input' };
        }

        var parts = token.split('.');
        if (parts.length !== 3) {
            return { header: null, payload: null, signature: null, valid: false, error: 'Malformed JWT: expected 3 dot-separated parts, got ' + parts.length };
        }

        try {
            var header = JSON.parse(base64URLDecode(parts[0]));
        } catch (e) {
            return { header: null, payload: null, signature: parts[2], valid: false, error: 'Failed to parse header: ' + e.message };
        }

        try {
            var payload = JSON.parse(base64URLDecode(parts[1]));
        } catch (e) {
            return { header: header, payload: null, signature: parts[2], valid: false, error: 'Failed to parse payload: ' + e.message };
        }

        // Expiry check
        var valid = true;
        var expired = false;
        if (payload.exp && typeof payload.exp === 'number') {
            var expMs = payload.exp * 1000;
            expired = Date.now() > expMs;
            valid = !expired;
        }

        var result = {
            header:    header,
            payload:   payload,
            signature: parts[2],
            valid:     valid
        };

        if (expired) {
            result.expired = true;
            result.error = 'Token has expired (exp=' + payload.exp + ')';
        }

        return result;
    }

    /**
     * Convert a Unix timestamp claim (exp, iat, nbf) to a human-readable string.
     * @param {number} ts — Unix timestamp in seconds
     * @returns {string} "YYYY-MM-DD HH:MM:SS UTC (ts)"
     */
    function formatTimestamp(ts) {
        var d = new Date(ts * 1000);
        return d.toISOString().replace('T', ' ').substring(0, 19) + ' UTC (' + ts + ')';
    }

    /**
     * Format remaining time until token expiry.
     * @param {number} ts — exp claim value (Unix seconds)
     * @param {number} nowMs — current time in ms (default: Date.now())
     * @returns {string} "X days" / "X hours" / "X min" / "expired"
     */
    function remainingTime(ts, nowMs) {
        nowMs = nowMs || Date.now();
        var remaining = Math.floor((ts * 1000 - nowMs) / 1000);
        if (remaining <= 0) return 'expired';
        if (remaining > 86400) return Math.floor(remaining / 86400) + ' days';
        if (remaining > 3600)  return Math.floor(remaining / 3600) + ' hours';
        return Math.floor(remaining / 60) + ' min';
    }

    /**
     * Get a human-readable label for a standard claim key.
     * @param {string} key — claim key (e.g. 'iss', 'sub', 'exp')
     * @returns {string} human label or the key itself if unknown
     */
    function claimLabel(key) {
        return CLAIM_LABELS[key] || key;
    }

    /**
     * Pretty-print JSON with 2-space indentation.
     */
    function formatJSON(obj) {
        return JSON.stringify(obj, null, 2);
    }

    // ── Public API ──────────────────────────────────────────────

    return {
        VERSION:          VERSION,
        SOURCE:           SOURCE,
        LICENSE:          'MIT',

        CLAIM_LABELS:     CLAIM_LABELS,
        base64URLDecode:  base64URLDecode,
        decode:           decode,
        formatTimestamp:  formatTimestamp,
        remainingTime:    remainingTime,
        claimLabel:       claimLabel,
        formatJSON:       formatJSON
    };

}));
