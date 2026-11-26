/**
 * Protected Enterprise API Resources Demonstrating Full 5-Layer Defense
 */
const express = require('express');
const router = express.Router();
const replayDefenseMiddleware = require('../middleware/replayDefense');
const { hmacIntegrityMiddleware } = require('../middleware/hmacIntegrity');
const { authenticateTokenMiddleware } = require('../middleware/tokenValidator');
const { requireRoleAndScopes } = require('../middleware/rbacGuard');

// Every resource endpoint passes through: Replay Defense -> HMAC Integrity -> RS256 JWT Validation
router.use(replayDefenseMiddleware);
router.use(hmacIntegrityMiddleware);
router.use(authenticateTokenMiddleware);

router.get(
  '/financial-records',
  requireRoleAndScopes(['viewer', 'analyst', 'admin'], ['records:read']),
  (req, res) => {
    res.status(200).json({
      status: 'success',
      accessedBy: {
        userId: req.user.sub,
        username: req.user.username,
        role: req.user.role
      },
      data: [
        { txId: 'TX-9001', account: 'CORP-TREASURY-01', amountINR: 485000, status: 'SETTLED' },
        { txId: 'TX-9002', account: 'VENDOR-ESCROW-09', amountINR: 129500, status: 'VERIFIED' },
        { txId: 'TX-9003', account: 'CLOUD-INFRA-OPS', amountINR: 64200, status: 'CLEARED' }
      ]
    });
  }
);

router.post(
  '/financial-records',
  requireRoleAndScopes(['analyst', 'admin'], ['records:write']),
  (req, res) => {
    const { account, amountINR } = req.body || {};
    res.status(201).json({
      status: 'created',
      message: 'Secure financial transaction recorded with verified integrity.',
      createdBy: req.user.username,
      transaction: {
        txId: `TX-${Math.floor(1000 + Math.random() * 9000)}`,
        account: account || 'GENERAL-LEDGER',
        amountINR: amountINR || 0,
        timestamp: new Date().toISOString()
      }
    });
  }
);

router.delete(
  '/system-audit-purge',
  requireRoleAndScopes(['admin'], ['system:audit']),
  (req, res) => {
    res.status(200).json({
      status: 'success',
      message: 'Privileged administrative operation executed by authorized Admin.',
      executedBy: req.user.username,
      correlationId: req.correlationId
    });
  }
);

module.exports = router;
