/**
 * Live Security Operations Center (SOC) Telemetry & SSE Stream Endpoints
 * Module Owner: Harshit Gupta — Team Lead (SAP ID: 590017909)
 */
const express = require('express');
const router = express.Router();
const socTelemetry = require('../utils/socTelemetry');
const cacheStore = require('../utils/cacheStore');
const config = require('../config/securityConfig');
const { computeRequestSignature } = require('../middleware/hmacIntegrity');

// GET /api/v1/soc/overview — Current KPIs, Team Metadata & Recent Logs
router.get('/overview', (req, res) => {
  const snapshot = socTelemetry.getSnapshot();
  res.status(200).json({
    appName: config.appName,
    team: config.team,
    cache: cacheStore.getStats(),
    tlsPolicy: {
      minVersion: config.tls.minVersion,
      maxVersion: config.tls.maxVersion,
      mtlsEnabled: config.server.enableMtls
    },
    ...snapshot
  });
});

// GET /api/v1/soc/stream — Real-Time Server-Sent Events (SSE) Feed
router.get('/stream', (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders();

  const onEvent = (data) => {
    res.write(`data: ${JSON.stringify(data)}\n\n`);
  };

  socTelemetry.on('security_event', onEvent);

  req.on('close', () => {
    socTelemetry.off('security_event', onEvent);
  });
});

// POST /api/v1/soc/sign-demo — Helper for the Browser Playground to compute valid HMAC signatures
router.post('/sign-demo', (req, res) => {
  const { method, path, timestamp, nonce, body } = req.body || {};
  const signature = computeRequestSignature(method || 'GET', path || '/', timestamp || '', nonce || '', body);
  res.status(200).json({ signature });
});

module.exports = router;
