/**
 * Real-Time Security Operations Center (SOC) Telemetry & Event Bus
 * Module Owner: Harshit Gupta — Team Lead (SAP ID: 590017909)
 *
 * Maintains live security KPIs, recent sanitized audit events, and broadcasts
 * real-time Server-Sent Events (SSE) to connected SOC dashboards.
 */
const EventEmitter = require('events');

class SocTelemetry extends EventEmitter {
  constructor() {
    super();
    this.startedAt = new Date().toISOString();
    this.recentEvents = [];
    this.maxEvents = 80;
    this.metrics = {
      totalRequests: 0,
      authorizedRequests: 0,
      blockedAttacks: 0,
      replayAttacksBlocked: 0,
      staleTimestampsBlocked: 0,
      invalidTokensBlocked: 0,
      revokedTokensBlocked: 0,
      rbacViolationsBlocked: 0,
      hmacTamperingBlocked: 0,
      refreshReuseDetected: 0,
      activeTlsProtocol: 'TLSv1.3',
      activeCipher: 'TLS_AES_256_GCM_SHA384'
    };
  }

  recordEvent(eventObj) {
    const type = eventObj.eventType;

    if (eventObj.tlsProtocol && eventObj.tlsProtocol !== 'HTTP/Plain') {
      this.metrics.activeTlsProtocol = eventObj.tlsProtocol;
    }
    if (eventObj.tlsCipher) {
      this.metrics.activeCipher = eventObj.tlsCipher;
    }

    if (type === 'API_REQUEST_COMPLETED') {
      this.metrics.totalRequests += 1;
      if (eventObj.details?.statusCode < 400) {
        this.metrics.authorizedRequests += 1;
      }
    } else if (type === 'REPLAY_ATTACK_DETECTED') {
      this.metrics.blockedAttacks += 1;
      this.metrics.replayAttacksBlocked += 1;
    } else if (type === 'REPLAY_TIMESTAMP_EXPIRED') {
      this.metrics.blockedAttacks += 1;
      this.metrics.staleTimestampsBlocked += 1;
    } else if (type === 'TOKEN_VALIDATION_FAILED' || type === 'AUTH_TOKEN_MISSING') {
      this.metrics.blockedAttacks += 1;
      this.metrics.invalidTokensBlocked += 1;
    } else if (type === 'REVOKED_TOKEN_USAGE_ATTEMPT') {
      this.metrics.blockedAttacks += 1;
      this.metrics.revokedTokensBlocked += 1;
    } else if (type === 'RBAC_ROLE_VIOLATION' || type === 'RBAC_SCOPE_VIOLATION') {
      this.metrics.blockedAttacks += 1;
      this.metrics.rbacViolationsBlocked += 1;
    } else if (type === 'HMAC_SIGNATURE_MISMATCH') {
      this.metrics.blockedAttacks += 1;
      this.metrics.hmacTamperingBlocked += 1;
    } else if (type === 'REFRESH_TOKEN_REUSE_DETECTED') {
      this.metrics.blockedAttacks += 1;
      this.metrics.refreshReuseDetected += 1;
    }

    this.recentEvents.unshift(eventObj);
    if (this.recentEvents.length > this.maxEvents) {
      this.recentEvents.pop();
    }

    this.emit('security_event', {
      event: eventObj,
      metrics: this.metrics
    });
  }

  getSnapshot() {
    return {
      startedAt: this.startedAt,
      metrics: this.metrics,
      recentEvents: this.recentEvents
    };
  }
}

module.exports = new SocTelemetry();
