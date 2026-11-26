/**
 * Transport Layer Security (TLS 1.3), Cipher Inspection & HSTS Middleware
 * Module Owner: Utsav Kumar (SAP ID: 590014566)
 */
const config = require('../config/securityConfig');
const { logSecurityEvent } = require('./auditLogger');

function tlsEnforcementMiddleware(req, res, next) {
  if (config.server.enforceHttps && !req.secure && req.headers['x-forwarded-proto'] !== 'https') {
    logSecurityEvent('error', 'INSECURE_TRANSPORT_REJECTED', req, {
      reason: 'Plaintext HTTP connection attempted on TLS-enforced gateway'
    });
    return res.status(426).json({
      error: 'Upgrade Required',
      message: 'This API requires an encrypted TLS 1.2/1.3 connection (HTTPS).'
    });
  }

  if (req.socket && typeof req.socket.getProtocol === 'function') {
    const protocol = req.socket.getProtocol();
    const cipher = req.socket.getCipher();

    if (protocol && !['TLSv1.2', 'TLSv1.3'].includes(protocol)) {
      logSecurityEvent('error', 'WEAK_TLS_VERSION_REJECTED', req, { protocol });
      return res.status(403).json({
        error: 'Forbidden Transport Protocol',
        message: `TLS version ${protocol} is deprecated. Use TLSv1.2 or TLSv1.3.`
      });
    }

    res.setHeader('X-Transport-Security-Context', `${protocol}; Cipher=${cipher ? cipher.name : 'Unknown'}`);
  }

  if (config.server.enableMtls && req.socket && typeof req.socket.getPeerCertificate === 'function') {
    const clientCert = req.socket.getPeerCertificate();
    if (!req.client.authorized || !clientCert || Object.keys(clientCert).length === 0) {
      logSecurityEvent('warn', 'MTLS_CLIENT_CERT_MISSING', req, {});
      return res.status(401).json({
        error: 'mTLS Client Certificate Required',
        message: 'Valid client X.509 certificate was not presented.'
      });
    }
  }

  res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
  res.setHeader('Pragma', 'no-cache');

  next();
}

module.exports = tlsEnforcementMiddleware;
