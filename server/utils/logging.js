/**
 * Security Logging Module
 * Logs security-relevant events to the database for audit and monitoring.
 */
const db = require('../config/database');

const EVENT_TYPES = {
  REGISTER_SUCCESS: 'REGISTER_SUCCESS',
  REGISTER_FAILURE: 'REGISTER_FAILURE',
  LOGIN_SUCCESS: 'LOGIN_SUCCESS',
  LOGIN_FAILURE: 'LOGIN_FAILURE',
  TOTP_SUCCESS: 'TOTP_SUCCESS',
  TOTP_FAILURE: 'TOTP_FAILURE',
  LOGOUT: 'LOGOUT',
  TOKEN_REFRESH: 'TOKEN_REFRESH',
  CSRF_FAILURE: 'CSRF_FAILURE',
  RATE_LIMIT_HIT: 'RATE_LIMIT_HIT',
  IDOR_ATTEMPT: 'IDOR_ATTEMPT',
  SQL_INJECTION_ATTEMPT: 'SQL_INJECTION_ATTEMPT',
  XSS_ATTEMPT: 'XSS_ATTEMPT',
  UNAUTHORIZED_ACCESS: 'UNAUTHORIZED_ACCESS',
};

/**
 * Logs a security event to the database.
 * @param {object} options
 * @param {string} options.eventType - One of the EVENT_TYPES values.
 * @param {object} options.req - The Express request object (for IP/UA).
 * @param {number|null} options.userId - The user ID if known.
 * @param {object} options.details - Additional details to log as JSON.
 */
async function logEvent({ eventType, req, userId = null, details = {} }) {
  try {
    const ipAddress = req.ip || req.headers['x-forwarded-for'] || null;
    const userAgent = req.headers['user-agent'] || null;

    await db.query(
      `INSERT INTO security_logs (user_id, event_type, ip_address, user_agent, details)
       VALUES ($1, $2, $3, $4, $5)`,
      [userId, eventType, ipAddress, userAgent, JSON.stringify(details)]
    );
  } catch (err) {
    // Logging must never crash the application
    console.error('[LOGGING ERROR]', err.message);
  }
}

module.exports = { logEvent, EVENT_TYPES };
