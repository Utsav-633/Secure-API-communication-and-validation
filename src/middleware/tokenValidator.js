/**
 * Asymmetric RS256 JWT Engine, RFC 7517 JWKS Exporter & Refresh Token Rotation
 * Module Owner: Kaustuv (SAP ID: 590019141)
 */
const fs = require('fs');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const config = require('../config/securityConfig');
const cacheStore = require('../utils/cacheStore');
const { logSecurityEvent } = require('./auditLogger');

let privateKey = null;
let publicKey = null;
let cachedJwks = null;

function loadKeys() {
  if (!privateKey || !publicKey) {
    if (!fs.existsSync(config.jwt.privateKeyPath) || !fs.existsSync(config.jwt.publicKeyPath)) {
      throw new Error('RSA keys missing! Run "npm run setup-keys" first.');
    }
    privateKey = fs.readFileSync(config.jwt.privateKeyPath, 'utf8');
    publicKey = fs.readFileSync(config.jwt.publicKeyPath, 'utf8');
  }
}

/**
 * Exports the RSA Public Key as a standards-compliant RFC 7517 JWK Set (/.well-known/jwks.json)
 */
function getJwksDocument() {
  loadKeys();
  if (!cachedJwks) {
    const keyObject = crypto.createPublicKey(publicKey);
    const jwk = keyObject.export({ format: 'jwk' });
    cachedJwks = {
      keys: [
        {
          ...jwk,
          kid: config.jwt.keyId,
          alg: config.jwt.algorithm,
          use: 'sig'
        }
      ]
    };
  }
  return cachedJwks;
}

/**
 * Issues a short-lived RS256 Access Token + a rotating Refresh Token bound to a Token Family.
 */
async function issueTokenPair(userPayload, existingFamilyId = null) {
  loadKeys();
  const accessJti = uuidv4();
  const refreshJti = uuidv4();
  const familyId = existingFamilyId || uuidv4();

  const accessToken = jwt.sign(
    {
      sub: userPayload.id,
      username: userPayload.username,
      role: userPayload.role,
      scopes: userPayload.scopes || [],
      tokenType: 'access',
      jti: accessJti
    },
    privateKey,
    {
      algorithm: config.jwt.algorithm,
      keyid: config.jwt.keyId,
      issuer: config.jwt.issuer,
      audience: config.jwt.audience,
      expiresIn: config.jwt.accessExpiresIn,
      notBefore: '0s'
    }
  );

  const refreshToken = jwt.sign(
    {
      sub: userPayload.id,
      username: userPayload.username,
      role: userPayload.role,
      scopes: userPayload.scopes || [],
      tokenType: 'refresh',
      familyId,
      jti: refreshJti
    },
    privateKey,
    {
      algorithm: config.jwt.algorithm,
      keyid: config.jwt.keyId,
      issuer: config.jwt.issuer,
      audience: config.jwt.audience,
      expiresIn: config.jwt.refreshExpiresIn
    }
  );

  // Track active refresh JTI for this token family (enables Refresh Token Reuse Detection)
  await cacheStore.setValue(`refresh_family:${familyId}`, { activeJti: refreshJti, compromised: false }, 3600);

  return {
    accessToken,
    refreshToken,
    jti: accessJti,
    refreshJti,
    familyId,
    expiresIn: config.jwt.accessExpiresIn
  };
}

/**
 * Validates and rotates a Refresh Token.
 * If an attacker replays an already-rotated Refresh Token, the entire session family is revoked!
 */
async function rotateRefreshToken(refreshToken, req) {
  loadKeys();
  const decoded = jwt.verify(refreshToken, publicKey, {
    algorithms: ['RS256'],
    issuer: config.jwt.issuer,
    audience: config.jwt.audience
  });

  if (decoded.tokenType !== 'refresh' || !decoded.familyId || !decoded.jti) {
    throw new Error('Invalid refresh token structure.');
  }

  const familyState = await cacheStore.getValue(`refresh_family:${decoded.familyId}`);
  if (!familyState || familyState.compromised) {
    logSecurityEvent('error', 'REFRESH_TOKEN_REUSE_DETECTED', req, {
      familyId: decoded.familyId,
      reason: 'Attempted use of compromised or expired refresh token family'
    });
    const err = new Error('Refresh token family has been revoked due to detected reuse.');
    err.statusCode = 401;
    throw err;
  }

  // Reuse Detection: if incoming JTI does NOT match the latest active JTI in this family
  if (familyState.activeJti !== decoded.jti) {
    await cacheStore.setValue(`refresh_family:${decoded.familyId}`, { activeJti: null, compromised: true }, 3600);
    logSecurityEvent('error', 'REFRESH_TOKEN_REUSE_DETECTED', req, {
      familyId: decoded.familyId,
      reusedJti: decoded.jti,
      action: 'ENTIRE_SESSION_FAMILY_REVOKED'
    });
    const err = new Error('SECURITY ALERT: Stolen/reused refresh token detected! Entire session family revoked.');
    err.statusCode = 401;
    throw err;
  }

  // Issue fresh rotated pair under the same family
  const newPair = await issueTokenPair(
    { id: decoded.sub, username: decoded.username, role: decoded.role, scopes: decoded.scopes },
    decoded.familyId
  );

  logSecurityEvent('info', 'REFRESH_TOKEN_ROTATED', req, {
    userId: decoded.sub,
    familyId: decoded.familyId,
    newAccessJti: newPair.jti
  });

  return newPair;
}

/**
 * Middleware: Verifies Bearer Access Token signature, claims, and JTI blacklist.
 */
async function authenticateTokenMiddleware(req, res, next) {
  loadKeys();
  const authHeader = req.headers['authorization'];

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    logSecurityEvent('warn', 'AUTH_TOKEN_MISSING', req, {});
    return res.status(401).json({
      error: 'Unauthorized',
      message: 'Missing or malformed Authorization: Bearer <token> header.'
    });
  }

  const token = authHeader.slice(7).trim();

  try {
    const decoded = jwt.verify(token, publicKey, {
      algorithms: ['RS256'],
      issuer: config.jwt.issuer,
      audience: config.jwt.audience,
      clockTolerance: 5
    });

    if (decoded.tokenType !== 'access' || !decoded.jti) {
      logSecurityEvent('warn', 'TOKEN_VALIDATION_FAILED', req, { reason: 'Not a valid access token or missing JTI' });
      return res.status(401).json({
        error: 'Invalid Token Type',
        message: 'Expected a valid RS256 access token with a JTI claim.'
      });
    }

    const revoked = await cacheStore.isTokenRevoked(decoded.jti);
    if (revoked) {
      logSecurityEvent('error', 'REVOKED_TOKEN_USAGE_ATTEMPT', req, { jti: decoded.jti, sub: decoded.sub });
      return res.status(401).json({
        error: 'Token Revoked',
        message: 'This authentication token has been explicitly revoked.'
      });
    }

    req.user = decoded;
    next();
  } catch (err) {
    logSecurityEvent('warn', 'TOKEN_VALIDATION_FAILED', req, {
      reason: err.name,
      message: err.message
    });
    return res.status(401).json({
      error: 'Token Validation Failed',
      details: err.message
    });
  }
}

module.exports = {
  getJwksDocument,
  issueTokenPair,
  rotateRefreshToken,
  authenticateTokenMiddleware
};
