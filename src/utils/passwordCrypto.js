/**
 * Cryptographic Password Hashing (scrypt + Per-User Salt + Timing-Safe Verification)
 * Eliminates plaintext credential storage and prevents timing side-channel attacks.
 */
const crypto = require('crypto');

function hashPassword(plainPassword) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derivedKey = crypto.scryptSync(plainPassword, salt, 64).toString('hex');
  return `${salt}:${derivedKey}`;
}

function verifyPassword(plainPassword, storedHash) {
  const [salt, keyHex] = storedHash.split(':');
  if (!salt || !keyHex) return false;
  const derivedKey = crypto.scryptSync(plainPassword, salt, 64);
  const storedKeyBuf = Buffer.from(keyHex, 'hex');
  if (derivedKey.length !== storedKeyBuf.length) return false;
  return crypto.timingSafeEqual(derivedKey, storedKeyBuf);
}

module.exports = { hashPassword, verifyPassword };
