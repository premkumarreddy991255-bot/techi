/**
 * JWT Auth Middleware
 * Verifies the Bearer access token on protected routes.
 * SESSION HIJACKING: Rejects expired or tampered tokens.
 */
const { verifyAccessToken } = require('../utils/jwt');
const { logEvent, EVENT_TYPES } = require('../utils/logging');

async function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;

  if (!token) {
    return res.status(401).json({ error: 'Access token required.' });
  }

  try {
    const decoded = verifyAccessToken(token);
    req.user = decoded; // { userId, email, username }
    next();
  } catch (err) {
    await logEvent({ eventType: EVENT_TYPES.UNAUTHORIZED_ACCESS, req, details: { reason: err.message } });
    return res.status(403).json({ error: 'Invalid or expired access token.' });
  }
}

module.exports = { authenticateToken };
