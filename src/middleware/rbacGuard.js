/**
 * Granular Role-Based & Scope-Based Access Control (RBAC) Guard
 * Module Owner: Harshit Gupta — Team Lead (SAP ID: 590017909)
 */
const { logSecurityEvent } = require('./auditLogger');

function requireRoleAndScopes(allowedRoles = [], requiredScopes = []) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({
        error: 'Unauthorized',
        message: 'Authentication context missing before RBAC evaluation.'
      });
    }

    const userRole = req.user.role;
    const userScopes = Array.isArray(req.user.scopes) ? req.user.scopes : [];

    if (allowedRoles.length > 0 && !allowedRoles.includes(userRole)) {
      logSecurityEvent('warn', 'RBAC_ROLE_VIOLATION', req, {
        userRole,
        requiredRoles: allowedRoles
      });
      return res.status(403).json({
        error: 'Forbidden — Insufficient Role Privileges',
        message: `Role '${userRole}' is not authorized. Required: [${allowedRoles.join(', ')}].`
      });
    }

    const missingScopes = requiredScopes.filter((scope) => !userScopes.includes(scope));
    if (missingScopes.length > 0) {
      logSecurityEvent('warn', 'RBAC_SCOPE_VIOLATION', req, {
        userScopes,
        missingScopes
      });
      return res.status(403).json({
        error: 'Forbidden — Missing Required Scopes',
        message: `Token lacks required permission scopes: [${missingScopes.join(', ')}].`
      });
    }

    logSecurityEvent('info', 'RBAC_AUTHORIZATION_GRANTED', req, {
      role: userRole,
      checkedScopes: requiredScopes
    });

    next();
  };
}

module.exports = { requireRoleAndScopes };
