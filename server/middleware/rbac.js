/**
 * RBAC (Role-Based Access Control) Middleware
 * Restricts routes to users with specific roles.
 *
 * EXTRA VULNERABILITY MITIGATION: Broken Access Control
 * Ensures only admin users can access admin-only endpoints.
 */
const { logEvent, EVENT_TYPES } = require('../utils/logging');

/**
 * Middleware factory – requires user to have one of the specified roles.
 * Must be used AFTER authenticateToken middleware.
 * @param {...string} roles - Allowed roles (e.g., 'admin', 'user')
 */
function requireRole(...roles) {
  return async (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ error: 'Authentication required.' });
    }

    if (!roles.includes(req.user.role)) {
      await logEvent({
        eventType: EVENT_TYPES.UNAUTHORIZED_ACCESS,
        req,
        userId: req.user.userId,
        details: { requiredRoles: roles, userRole: req.user.role },
      });
      return res.status(403).json({ error: 'Insufficient permissions.' });
    }

    next();
  };
}

module.exports = { requireRole };
