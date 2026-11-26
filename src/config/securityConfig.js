/**
 * Central Security Policy & Cryptographic Configuration
 * Project: SentinelGate v2 — Secure API Communication and Token Validation
 */
require('dotenv').config();
const path = require('path');

module.exports = {
  appName: 'SentinelGate v2',
  server: {
    port: parseInt(process.env.PORT || '8443', 10),
    host: process.env.HOST || 'localhost',
    enforceHttps: process.env.ENFORCE_HTTPS !== 'false',
    enableMtls: process.env.ENABLE_MTLS === 'true',
  },
  tls: {
    minVersion: 'TLSv1.2',
    maxVersion: 'TLSv1.3',
    // Strict Forward-Secrecy AEAD Cipher Suites
    ciphers: [
      'TLS_AES_256_GCM_SHA384',
      'TLS_CHACHA20_POLY1305_SHA256',
      'TLS_AES_128_GCM_SHA256',
      'ECDHE-RSA-AES256-GCM-SHA384',
      'ECDHE-RSA-AES128-GCM-SHA256'
    ].join(':'),
    certPath: path.join(__dirname, '../../certs/server.crt'),
    keyPath: path.join(__dirname, '../../certs/server.key'),
  },
  hmac: {
    secret: process.env.HMAC_SHARED_SECRET || 'SentinelGate_HMAC_Integrity_Key_2026_ChangeInProd!',
  },
  jwt: {
    algorithm: 'RS256',
    keyId: process.env.JWT_KEY_ID || 'sg-rsa-2026-01',
    issuer: process.env.JWT_ISSUER || 'https://auth.sentinelgate.local',
    audience: process.env.JWT_AUDIENCE || 'https://api.sentinelgate.local',
    accessExpiresIn: process.env.JWT_ACCESS_EXPIRES_IN || '10m',
    refreshExpiresIn: process.env.JWT_REFRESH_EXPIRES_IN || '1h',
    privateKeyPath: path.join(__dirname, '../../keys/jwtRS256.key'),
    publicKeyPath: path.join(__dirname, '../../keys/jwtRS256.key.pub'),
  },
  replay: {
    windowSeconds: parseInt(process.env.REPLAY_WINDOW_SECONDS || '30', 10),
    useRedis: process.env.USE_REDIS === 'true',
    redisUrl: process.env.REDIS_URL || 'redis://127.0.0.1:6379',
  },
  rateLimit: {
    windowMs: parseInt(process.env.RATE_LIMIT_WINDOW_MS || '60000', 10),
    maxRequests: parseInt(process.env.RATE_LIMIT_MAX_REQUESTS || '120', 10),
  },
  team: [
    { name: 'Harshit Gupta', sapId: '590017909', role: 'Team Lead — RBAC, Audit Logging & SOC Telemetry' },
    { name: 'Kaustuv', sapId: '590019141', role: 'Asymmetric RS256 JWT, JWKS & Refresh Token Rotation' },
    { name: 'Utsav Kumar', sapId: '590014566', role: 'TLS 1.3 Enforcement, Cipher Hardening & HMAC Integrity' },
    { name: 'Kishan Kumar', sapId: '590018992', role: 'Replay Defense (Nonce/Timestamp), Redis Cache & Rate Limiting' }
  ]
};
