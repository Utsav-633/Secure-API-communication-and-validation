/**
 * Centralized PII-Sanitized Audit & Security Logging Engine
 * Module Owner: Harshit Gupta — Team Lead (SAP ID: 590017909)
 */
const winston = require('winston');
const { v4: uuidv4 } = require('uuid');
const path = require('path');
const socTelemetry = require('../utils/socTelemetry');

const SENSITIVE_KEYS = ['password', 'token', 'authorization', 'secret', 'creditcard', 'cvv', 'pin', 'refreshtoken'];

function maskSensitiveData(obj) {
  if (!obj || typeof obj !== 'object') return obj;
  const cloned = Array.isArray(obj) ? [...obj] : { ...obj };
  for (const key of Object.keys(cloned)) {
    if (SENSITIVE_KEYS.some((s) => key.toLowerCase().includes(s))) {
      const val = String(cloned[key]);
      cloned[key] = val.length > 14 ? `${val.slice(0, 8)}...[REDACTED]...${val.slice(-4)}` : '***REDACTED***';
    } else if (typeof cloned[key] === 'object') {
      cloned[key] = maskSensitiveData(cloned[key]);
    }
  }
  return cloned;
}

const logger = winston.createLogger({
  level: process.env.LOG_LEVEL || 'info',
  format: winston.format.combine(
    winston.format.timestamp({ format: 'YYYY-MM-DDTHH:mm:ss.SSSZ' }),
    winston.format.json()
  ),
  transports: [
    new winston.transports.File({
      filename: path.join(__dirname, '../../logs/security-audit.log')
    }),
    new winston.transports.Console({
      format: winston.format.combine(
        winston.format.colorize(),
        winston.format.printf(({ timestamp, level, message, eventType, endpoint, userId }) => {
          return `[${timestamp}] ${level}: ${eventType || message} | ${endpoint || 'SYSTEM'} | user=${userId || 'anon'}`;
        })
      )
    })
  ]
});

function logSecurityEvent(level, eventType, req, details = {}) {
  const cipherObj = req.socket?.getCipher ? req.socket.getCipher() : null;
  const payload = {
    timestamp: new Date().toISOString(),
    level,
    eventType,
    correlationId: req.correlationId || 'N/A',
    clientIp: req.ip || req.socket?.remoteAddress || '127.0.0.1',
    method: req.method,
    endpoint: req.originalUrl,
    tlsProtocol: req.socket?.getProtocol ? req.socket.getProtocol() : 'HTTP/Plain',
    tlsCipher: cipherObj ? cipherObj.name : null,
    userId: req.user?.sub || 'unauthenticated',
    role: req.user?.role || 'none',
    details: maskSensitiveData(details)
  };

  logger.log(level, `SECURITY_EVENT: ${eventType}`, payload);

  // Skip noisy dashboard polling endpoints from SOC telemetry feed
  if (!req.originalUrl.startsWith('/api/v1/soc/') && req.originalUrl !== '/favicon.ico') {
    socTelemetry.recordEvent(payload);
  }
}

function requestAuditMiddleware(req, res, next) {
  req.correlationId = req.headers['x-request-id'] || uuidv4();
  res.setHeader('X-Request-ID', req.correlationId);

  const startTime = Date.now();
  res.on('finish', () => {
    // Only record API traffic in audit telemetry (skip static UI assets)
    if (!req.originalUrl.startsWith('/api/') && req.originalUrl !== '/health') return;
    const durationMs = Date.now() - startTime;
    const level = res.statusCode >= 400 ? 'warn' : 'info';
    logSecurityEvent(level, 'API_REQUEST_COMPLETED', req, {
      statusCode: res.statusCode,
      durationMs,
      headers: maskSensitiveData({
        authorization: req.headers['authorization'],
        'x-request-nonce': req.headers['x-request-nonce'],
        'x-request-timestamp': req.headers['x-request-timestamp']
      })
    });
  });

  next();
}

module.exports = {
  logger,
  logSecurityEvent,
  requestAuditMiddleware,
  maskSensitiveData
};
