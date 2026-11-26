/**
 * SentinelGate v2 — Enterprise Secure API Gateway & Live SOC Server
 *
 * Team Members:
 * - Harshit Gupta (SAP ID: 590017909) [Team Lead — RBAC, Audit Logging & SOC Telemetry]
 * - Kaustuv       (SAP ID: 590019141) [RS256 JWT, RFC 7517 JWKS & Refresh Token Rotation]
 * - Utsav Kumar   (SAP ID: 590014566) [TLS 1.3 Enforcement, Cipher Hardening & HMAC Integrity]
 * - Kishan Kumar  (SAP ID: 590018992) [Nonce/Timestamp Replay Defense, Cache & Rate Limiting]
 */
const fs = require('fs');
const path = require('path');
const https = require('https');
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');

const config = require('./config/securityConfig');
const { requestAuditMiddleware, logger } = require('./middleware/auditLogger');
const tlsEnforcementMiddleware = require('./middleware/tlsEnforcement');
const { getJwksDocument } = require('./middleware/tokenValidator');
const authRoutes = require('./routes/authRoutes');
const resourceRoutes = require('./routes/resourceRoutes');
const socRoutes = require('./routes/socRoutes');

const app = express();

// 1. Hardened HTTP Security Headers (CSP configured to allow the local SOC Dashboard)
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'"],
        scriptSrcAttr: ["'unsafe-inline'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        connectSrc: ["'self'"]
      }
    }
  })
);
app.use(cors({ origin: `https://${config.server.host}:${config.server.port}`, methods: ['GET', 'POST', 'DELETE'] }));
app.use(express.json({ limit: '16kb' }));

// 2. Centralized Correlation ID & Sanitized Audit Logging (Harshit Gupta)
app.use(requestAuditMiddleware);

// 3. Transport Layer Security (TLS 1.2/1.3) Inspection & HSTS (Utsav Kumar)
app.use(tlsEnforcementMiddleware);

// 4. Sliding-Window Rate Limiting (Kishan Kumar)
const apiLimiter = rateLimit({
  windowMs: config.rateLimit.windowMs,
  max: config.rateLimit.maxRequests,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    error: 'Too Many Requests',
    message: 'Rate limit exceeded. Please wait before sending additional requests.'
  }
});
app.use('/api/v1/auth', apiLimiter);
app.use('/api/v1/resources', apiLimiter);

// 5. Serve the Live Interactive SOC Dashboard at https://localhost:8443/
app.use(express.static(path.join(__dirname, '../public')));

// 6. Standard Health & RFC 7517 JWKS Discovery Endpoints
app.get('/health', (req, res) => {
  const cipher = req.socket.getCipher ? req.socket.getCipher() : null;
  res.status(200).json({
    status: 'secure_gateway_online',
    product: config.appName,
    tlsProtocol: req.socket.getProtocol ? req.socket.getProtocol() : 'N/A',
    cipherSuite: cipher ? cipher.name : 'N/A',
    timestamp: new Date().toISOString()
  });
});

app.get('/.well-known/jwks.json', (req, res) => {
  res.status(200).json(getJwksDocument());
});

// 7. Mount Core Security API Pipelines & SOC Telemetry
app.use('/api/v1/auth', authRoutes);
app.use('/api/v1/resources', resourceRoutes);
app.use('/api/v1/soc', socRoutes);

// 8. Global Error Handler (Zero stack-trace leakage)
app.use((err, req, res, next) => {
  logger.error('UNHANDLED_SERVER_ERROR', { correlationId: req.correlationId, error: err.message });
  res.status(500).json({
    error: 'Internal Server Error',
    correlationId: req.correlationId
  });
});

function startSecureServer() {
  if (!fs.existsSync(config.tls.certPath) || !fs.existsSync(config.tls.keyPath)) {
    console.error('ERROR: TLS Certificates not found in /certs. Run "npm run setup-keys" first.');
    process.exit(1);
  }

  const httpsOptions = {
    key: fs.readFileSync(config.tls.keyPath),
    cert: fs.readFileSync(config.tls.certPath),
    minVersion: config.tls.minVersion,
    maxVersion: config.tls.maxVersion,
    ciphers: config.tls.ciphers,
    honorCipherOrder: true,
    requestCert: config.server.enableMtls,
    rejectUnauthorized: config.server.enableMtls
  };

  const server = https.createServer(httpsOptions, app);

  server.on('error', (err) => {
    if (err.code === 'EADDRINUSE') {
      console.error(`\n[ERROR] Port ${config.server.port} is already in use by another running server.`);
      console.error(`Fix: Stop the old terminal (Ctrl+C) or run: lsof -ti:${config.server.port} | xargs kill -9\n`);
      process.exit(1);
    }
    throw err;
  });

  server.listen(config.server.port, config.server.host, () => {
    logger.info(`SentinelGate v2 SOC & Secure API Gateway live at https://${config.server.host}:${config.server.port}`);
  });

  return server;
}

if (require.main === module) {
  startSecureServer();
}

module.exports = { app, startSecureServer };
