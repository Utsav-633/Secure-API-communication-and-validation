/**
 * Cryptographic Nonce & Timestamp Sliding-Window Replay Defense
 * Module Owner: Kishan Kumar (SAP ID: 590018992)
 */
const config = require('../config/securityConfig');
const cacheStore = require('../utils/cacheStore');
const { logSecurityEvent } = require('./auditLogger');

async function replayDefenseMiddleware(req, res, next) {
  const nonce = req.headers['x-request-nonce'];
  const timestampHeader = req.headers['x-request-timestamp'];

  if (!nonce || !timestampHeader) {
    logSecurityEvent('warn', 'REPLAY_HEADERS_MISSING', req, {
      hasNonce: Boolean(nonce),
      hasTimestamp: Boolean(timestampHeader)
    });
    return res.status(400).json({
      error: 'Bad Request — Missing Replay Defense Headers',
      message: 'Both X-Request-Nonce and X-Request-Timestamp headers are required.'
    });
  }

  if (typeof nonce !== 'string' || nonce.trim().length < 12) {
    return res.status(400).json({
      error: 'Invalid Nonce Entropy',
      message: 'X-Request-Nonce must be a high-entropy unique string (minimum 12 characters / UUIDv4).'
    });
  }

  let reqTimeMs = Number(timestampHeader);
  if (Number.isNaN(reqTimeMs)) {
    reqTimeMs = Date.parse(timestampHeader);
  } else if (reqTimeMs < 1e12) {
    reqTimeMs *= 1000;
  }

  if (Number.isNaN(reqTimeMs)) {
    return res.status(400).json({
      error: 'Malformed Timestamp',
      message: 'X-Request-Timestamp must be a valid Unix epoch timestamp or ISO-8601 date.'
    });
  }

  const driftSeconds = Math.abs(Date.now() - reqTimeMs) / 1000;
  const maxWindow = config.replay.windowSeconds;

  if (driftSeconds > maxWindow) {
    logSecurityEvent('warn', 'REPLAY_TIMESTAMP_EXPIRED', req, {
      driftSeconds: Number(driftSeconds.toFixed(2)),
      allowedWindowSeconds: maxWindow
    });
    return res.status(401).json({
      error: 'Request Timestamp Out of Bounds',
      message: `Timestamp drifted by ${driftSeconds.toFixed(1)}s (allowed window: ±${maxWindow}s). Possible replay attack.`
    });
  }

  const nonceKey = `nonce:${nonce}`;
  const isFreshNonce = await cacheStore.setIfNotExists(nonceKey, reqTimeMs, maxWindow * 2);

  if (!isFreshNonce) {
    logSecurityEvent('error', 'REPLAY_ATTACK_DETECTED', req, {
      replayedNonce: nonce,
      timestampHeader
    });
    return res.status(409).json({
      error: 'Replay Attack Detected',
      message: 'This X-Request-Nonce has already been consumed within the active validity window.'
    });
  }

  next();
}

module.exports = replayDefenseMiddleware;
