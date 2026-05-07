/**
 * CSRF Protection Middleware
 * Validates the X-CSRF-Token header on all state-changing operations (POST, PUT, DELETE).
 *
 * Flow:
 *  - Client calls GET /api/auth/csrf-token to obtain a token (stored in session memory).
 *  - Client sends token in X-CSRF-Token header on every mutating request.
 *  - This middleware validates it, rejecting mismatched tokens.
 */
const { generateCsrfToken } = require('../utils/crypto');
const { logEvent, EVENT_TYPES } = require('../utils/logging');

// In-memory CSRF token store: { token -> { userId, createdAt } }
// In production you would use a session store or signed cookies.
const csrfTokens = new Map();

// Clean up tokens older than 1 hour every 15 minutes
setInterval(() => {
  const oneHourAgo = Date.now() - 60 * 60 * 1000;
  for (const [token, data] of csrfTokens.entries()) {
    if (data.createdAt < oneHourAgo) {
      csrfTokens.delete(token);
    }
  }
}, 15 * 60 * 1000);

/**
 * Generates a new CSRF token and stores it in memory.
 * Called by GET /api/auth/csrf-token.
 * @returns {string} raw CSRF token
 */
function createCsrfToken(userId) {
  const token = generateCsrfToken();
  csrfTokens.set(token, { userId, createdAt: Date.now() });
  return token;
}

/**
 * Middleware: validates X-CSRF-Token on mutating requests.
 */
async function csrfProtection(req, res, next) {
  const safeMethods = ['GET', 'HEAD', 'OPTIONS'];
  if (safeMethods.includes(req.method)) {
    return next();
  }

  const token = req.headers['x-csrf-token'] || req.body?._csrf;

  if (!token || !csrfTokens.has(token)) {
    await logEvent({
      eventType: EVENT_TYPES.CSRF_FAILURE,
      req,
      userId: req.user?.userId || null,
      details: { token: token ? 'provided_but_invalid' : 'missing' },
    });
    return res.status(403).json({ error: 'CSRF validation failed. Request rejected.' });
  }

  // Token is valid – consume it and issue a fresh one (per-request rotation)
  csrfTokens.delete(token);
  const newToken = createCsrfToken(req.user?.userId);
  res.setHeader('X-New-CSRF-Token', newToken);

  next();
}

module.exports = { csrfProtection, createCsrfToken };
