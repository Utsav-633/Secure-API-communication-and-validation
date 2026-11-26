/**
 * HMAC-SHA256 Payload & Header Integrity Verification (Anti-MITM Tampering)
 * Module Owner: Utsav Kumar (SAP ID: 590014566)
 *
 * When a client sends 'X-Request-Signature', this middleware cryptographically
 * verifies: HMAC_SHA256(secret, METHOD + "|" + PATH + "|" + TIMESTAMP + "|" + NONCE + "|" + BODY)
 * using constant-time comparison (crypto.timingSafeEqual).
 */
const crypto = require('crypto');
const config = require('../config/securityConfig');
const { logSecurityEvent } = require('./auditLogger');

function computeRequestSignature(method, originalUrl, timestamp, nonce, bodyObj) {
  const bodyStr = bodyObj && Object.keys(bodyObj).length > 0 ? JSON.stringify(bodyObj) : '';
  const canonicalString = `${method.toUpperCase()}|${originalUrl}|${timestamp}|${nonce}|${bodyStr}`;
  return crypto
    .createHmac('sha256', config.hmac.secret)
    .update(canonicalString)
    .digest('hex');
}

function hmacIntegrityMiddleware(req, res, next) {
  const providedSig = req.headers['x-request-signature'];

  // Optional for standard clients unless header is present; strictly enforced when supplied
  if (!providedSig) {
    return next();
  }

  const nonce = req.headers['x-request-nonce'] || '';
  const timestamp = req.headers['x-request-timestamp'] || '';
  const expectedSig = computeRequestSignature(req.method, req.originalUrl, timestamp, nonce, req.body);

  const providedBuf = Buffer.from(String(providedSig), 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');

  if (providedBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(providedBuf, expectedBuf)) {
    logSecurityEvent('error', 'HMAC_SIGNATURE_MISMATCH', req, {
      reason: 'Request payload or headers were modified in transit (MITM Tampering Detected)'
    });
    return res.status(401).json({
      error: 'Integrity Check Failed (HMAC Mismatch)',
      message: 'Cryptographic X-Request-Signature does not match request payload/headers. Possible MITM tampering.'
    });
  }

  res.setHeader('X-Integrity-Verified', 'HMAC-SHA256-OK');
  next();
}

module.exports = {
  hmacIntegrityMiddleware,
  computeRequestSignature
};
