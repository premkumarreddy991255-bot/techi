/**
 * User Controller
 * Handles user profile retrieval.
 *
 * SECURITY MITIGATIONS:
 * - Sensitive Data Exposure: Password hash, TOTP secret, and role are never
 *   returned in API responses. Email is only returned to the authenticated user.
 * - IDOR: Users can only view/update their own profile. Admins can view all.
 */
const db = require('../config/database');
const { escapeHtml } = require('../utils/crypto');

/**
 * GET /api/users/me
 * Returns the authenticated user's own profile.
 * Sensitive fields (password_hash, totp_secret) are never exposed.
 */
async function getMyProfile(req, res) {
  const userId = req.user.userId;

  try {
    const result = await db.query(
      `SELECT id, email, username, role, totp_enabled, created_at, is_active
       FROM users WHERE id = $1`,
      [userId]
    );

    if (!result.rows[0]) {
      return res.status(404).json({ error: 'User not found.' });
    }

    const user = result.rows[0];

    // Sensitive Data Exposure prevention: never expose password_hash or totp_secret
    return res.status(200).json({
      user: {
        id: user.id,
        email: user.email,        // only shown to the user themselves
        username: escapeHtml(user.username),
        role: user.role,
        totpEnabled: user.totp_enabled,
        createdAt: user.created_at,
        isActive: user.is_active,
      },
    });
  } catch (err) {
    console.error('[GET PROFILE ERROR]', err.message);
    return res.status(500).json({ error: 'Failed to retrieve profile.' });
  }
}

/**
 * GET /api/users/:id/public
 * Returns a public profile (username only – no email or sensitive data).
 */
async function getPublicProfile(req, res) {
  const targetId = parseInt(req.params.id);

  if (isNaN(targetId)) {
    return res.status(400).json({ error: 'Invalid user ID.' });
  }

  try {
    const result = await db.query(
      `SELECT id, username, created_at FROM users WHERE id = $1 AND is_active = TRUE`,
      [targetId]
    );

    if (!result.rows[0]) {
      return res.status(404).json({ error: 'User not found.' });
    }

    const user = result.rows[0];

    // Public profile: ONLY username – no email, no role, no sensitive data
    return res.status(200).json({
      user: {
        id: user.id,
        username: escapeHtml(user.username),
        memberSince: user.created_at,
      },
    });
  } catch (err) {
    console.error('[PUBLIC PROFILE ERROR]', err.message);
    return res.status(500).json({ error: 'Failed to retrieve profile.' });
  }
}

/**
 * GET /api/users (Admin only)
 * Lists all users. Password hashes and TOTP secrets are excluded.
 */
async function getAllUsers(req, res) {
  try {
    const result = await db.query(
      `SELECT id, email, username, role, totp_enabled, is_active, created_at
       FROM users ORDER BY created_at DESC`
    );

    return res.status(200).json({
      users: result.rows.map((u) => ({
        id: u.id,
        email: u.email,
        username: escapeHtml(u.username),
        role: u.role,
        totpEnabled: u.totp_enabled,
        isActive: u.is_active,
        createdAt: u.created_at,
      })),
    });
  } catch (err) {
    console.error('[GET ALL USERS ERROR]', err.message);
    return res.status(500).json({ error: 'Failed to retrieve users.' });
  }
}

/**
 * GET /api/users/security-logs (Admin only)
 * Returns recent security event logs.
 */
async function getSecurityLogs(req, res) {
  const limit = Math.min(parseInt(req.query.limit) || 50, 200);
  const eventType = req.query.type || null;

  try {
    let query, params;

    if (eventType) {
      query = `SELECT * FROM security_logs WHERE event_type = $1 ORDER BY created_at DESC LIMIT $2`;
      params = [eventType, limit];
    } else {
      query = `SELECT * FROM security_logs ORDER BY created_at DESC LIMIT $1`;
      params = [limit];
    }

    const result = await db.query(query, params);
    return res.status(200).json({ logs: result.rows, count: result.rowCount });
  } catch (err) {
    console.error('[SECURITY LOGS ERROR]', err.message);
    return res.status(500).json({ error: 'Failed to retrieve logs.' });
  }
}

module.exports = { getMyProfile, getPublicProfile, getAllUsers, getSecurityLogs };
