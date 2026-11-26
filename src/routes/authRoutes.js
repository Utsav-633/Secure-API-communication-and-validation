/**
 * Authentication, Token Rotation & Immediate JTI Revocation Endpoints
 * Uses scrypt salted password hashing + timing-safe comparison.
 */
const express = require('express');
const router = express.Router();
const { issueTokenPair, rotateRefreshToken, authenticateTokenMiddleware } = require('../middleware/tokenValidator');
const replayDefenseMiddleware = require('../middleware/replayDefense');
const { hmacIntegrityMiddleware } = require('../middleware/hmacIntegrity');
const cacheStore = require('../utils/cacheStore');
const { hashPassword, verifyPassword } = require('../utils/passwordCrypto');
const { logSecurityEvent } = require('../middleware/auditLogger');

// Identities with scrypt salted password hashes (no plaintext passwords stored in memory)
const DEMO_USERS = {
  admin_harshit: {
    id: 'USR-590017909',
    username: 'admin_harshit',
    passwordHash: hashPassword('AdminPassword@2026!'),
    role: 'admin',
    scopes: ['records:read', 'records:write', 'system:audit', 'users:manage']
  },
  analyst_kaustuv: {
    id: 'USR-590019141',
    username: 'analyst_kaustuv',
    passwordHash: hashPassword('AnalystPassword@2026!'),
    role: 'analyst',
    scopes: ['records:read', 'records:write']
  },
  viewer_utsav: {
    id: 'USR-590014566',
    username: 'viewer_utsav',
    passwordHash: hashPassword('ViewerPassword@2026!'),
    role: 'viewer',
    scopes: ['records:read']
  }
};

// POST /api/v1/auth/token — Login & Mint RS256 Access + Refresh Token Pair
router.post('/token', replayDefenseMiddleware, hmacIntegrityMiddleware, async (req, res) => {
  const { username, password } = req.body || {};
  const user = DEMO_USERS[username];

  if (!user || !password || !verifyPassword(password, user.passwordHash)) {
    logSecurityEvent('warn', 'AUTH_LOGIN_FAILED', req, { attemptedUsername: username });
    return res.status(401).json({
      error: 'Invalid Credentials',
      message: 'Username or password is incorrect.'
    });
  }

  const pair = await issueTokenPair(user);
  logSecurityEvent('info', 'AUTH_TOKEN_ISSUED', req, {
    userId: user.id,
    role: user.role,
    jti: pair.jti,
    familyId: pair.familyId
  });

  return res.status(200).json({
    status: 'success',
    tokenType: 'Bearer',
    algorithm: 'RS256',
    ...pair
  });
});

// POST /api/v1/auth/refresh — Rotate Refresh Token (with Reuse Detection)
router.post('/refresh', replayDefenseMiddleware, async (req, res) => {
  const { refreshToken } = req.body || {};
  if (!refreshToken) {
    return res.status(400).json({ error: 'Missing refreshToken in request body.' });
  }
  try {
    const newPair = await rotateRefreshToken(refreshToken, req);
    return res.status(200).json({
      status: 'rotated',
      tokenType: 'Bearer',
      algorithm: 'RS256',
      ...newPair
    });
  } catch (err) {
    return res.status(err.statusCode || 401).json({
      error: 'Refresh Token Rejected',
      message: err.message
    });
  }
});

// POST /api/v1/auth/revoke — Immediate JTI Blacklisting
router.post('/revoke', replayDefenseMiddleware, authenticateTokenMiddleware, async (req, res) => {
  const { jti, exp } = req.user;
  const remainingSeconds = Math.max(1, exp - Math.floor(Date.now() / 1000));

  await cacheStore.revokeToken(jti, remainingSeconds);
  logSecurityEvent('info', 'AUTH_TOKEN_REVOKED', req, { jti, remainingSeconds });

  return res.status(200).json({
    status: 'revoked',
    message: `Access token (jti: ${jti}) revoked for remaining ${remainingSeconds}s lifespan.`
  });
});

module.exports = router;
