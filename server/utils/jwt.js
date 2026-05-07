/**
 * JWT Utilities
 * Handles generation and verification of short-lived access tokens.
 */
const jwt = require('jsonwebtoken');

const ACCESS_TOKEN_EXPIRY = '15m';

/**
 * Generates a short-lived JWT access token.
 * @param {object} payload - { userId, email, username }
 * @returns {string} - Signed JWT access token.
 */
function generateAccessToken(payload) {
  return jwt.sign(
    {
      userId: payload.userId,
      email: payload.email,
      username: payload.username,
      role: payload.role || 'user',
    },
    process.env.ACCESS_TOKEN_SECRET,
    { expiresIn: ACCESS_TOKEN_EXPIRY }
  );
}

/**
 * Verifies a JWT access token.
 * @param {string} token - The JWT to verify.
 * @returns {object} - Decoded payload.
 * @throws {Error} - If the token is invalid or expired.
 */
function verifyAccessToken(token) {
  return jwt.verify(token, process.env.ACCESS_TOKEN_SECRET);
}

module.exports = { generateAccessToken, verifyAccessToken };
