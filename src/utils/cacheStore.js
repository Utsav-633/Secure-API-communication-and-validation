/**
 * Distributed Nonce, Token Blacklist & Refresh-Token Family Store
 * Supports Redis (SETNX with TTL) + Automatic In-Memory TTL Fallback
 * Module Owner: Kishan Kumar (SAP ID: 590018992) & Kaustuv (SAP ID: 590019141)
 */
const config = require('../config/securityConfig');

class SecurityCacheStore {
  constructor() {
    this.memoryStore = new Map();
    this.redisClient = null;
    this.mode = 'in-memory-ttl';

    if (config.replay.useRedis) {
      const Redis = require('ioredis');
      this.redisClient = new Redis(config.replay.redisUrl, {
        maxRetriesPerRequest: 1,
        retryStrategy: () => null
      });
      this.redisClient.on('ready', () => {
        this.mode = 'redis-distributed';
      });
      this.redisClient.on('error', () => {
        this.redisClient = null;
        this.mode = 'in-memory-ttl';
      });
    }

    setInterval(() => {
      const now = Date.now();
      for (const [key, entry] of this.memoryStore.entries()) {
        if (entry.expiresAt <= now) {
          this.memoryStore.delete(key);
        }
      }
    }, 10000).unref();
  }

  getStats() {
    return {
      backend: this.mode,
      activeEntries: this.memoryStore.size
    };
  }

  async setIfNotExists(key, value, ttlSeconds) {
    if (this.redisClient) {
      const result = await this.redisClient.set(key, String(value), 'EX', ttlSeconds, 'NX');
      return result === 'OK';
    }
    const now = Date.now();
    const existing = this.memoryStore.get(key);
    if (existing && existing.expiresAt > now) {
      return false;
    }
    this.memoryStore.set(key, { value, expiresAt: now + ttlSeconds * 1000 });
    return true;
  }

  async setValue(key, value, ttlSeconds) {
    if (this.redisClient) {
      await this.redisClient.set(key, JSON.stringify(value), 'EX', Math.max(1, ttlSeconds));
      return;
    }
    this.memoryStore.set(key, {
      value,
      expiresAt: Date.now() + Math.max(1, ttlSeconds) * 1000
    });
  }

  async getValue(key) {
    if (this.redisClient) {
      const raw = await this.redisClient.get(key);
      return raw ? JSON.parse(raw) : null;
    }
    const entry = this.memoryStore.get(key);
    if (!entry || entry.expiresAt <= Date.now()) {
      this.memoryStore.delete(key);
      return null;
    }
    return entry.value;
  }

  async deleteKey(key) {
    if (this.redisClient) {
      await this.redisClient.del(key);
      return;
    }
    this.memoryStore.delete(key);
  }

  async revokeToken(jti, ttlSeconds) {
    await this.setValue(`blacklist:jti:${jti}`, 'revoked', ttlSeconds);
  }

  async isTokenRevoked(jti) {
    const val = await this.getValue(`blacklist:jti:${jti}`);
    return val === 'revoked';
  }
}

module.exports = new SecurityCacheStore();
