/**
 * Custom Crypto Module
 * Implements password hashing using bcrypt with a global pepper for extra security.
 * The pepper is stored in the environment, making offline dictionary attacks harder.
 */
const bcrypt = require('bcrypt');
const crypto = require('crypto');

const SALT_ROUNDS = 12;
const PEPPER = process.env.PEPPER;

// Dummy hash used for constant-time comparison when a user is not found
// This prevents timing-based account enumeration attacks.
const DUMMY_HASH = '$2b$12$KIXBvZ5LdoaOGkXXqkbBtOUy2bS7VbHr1ylBNPk5nHsqF/6bqBwKy';

/**
 * Hashes a plaintext password using bcrypt + pepper.
 * @param {string} password - The plaintext password.
 * @returns {Promise<string>} - The resulting hash.
 */
async function hashPassword(password) {
  if (!PEPPER) {
    throw new Error('PEPPER environment variable is not set.');
  }
  // Combine password with pepper before hashing
  const pepperedPassword = password + PEPPER;
  return bcrypt.hash(pepperedPassword, SALT_ROUNDS);
}

/**
 * Verifies a plaintext password against a bcrypt hash.
 * @param {string} password - The plaintext password to verify.
 * @param {string} hash - The stored bcrypt hash.
 * @returns {Promise<boolean>} - True if the password matches, false otherwise.
 */
async function verifyPassword(password, hash) {
  if (!PEPPER) {
    throw new Error('PEPPER environment variable is not set.');
  }
  const pepperedPassword = password + PEPPER;
  return bcrypt.compare(pepperedPassword, hash);
}

/**
 * Performs a constant-time comparison against a dummy hash.
 * Used when a user is not found during login to prevent timing-based enumeration.
 * @param {string} password - The plaintext password submitted.
 */
async function dummyHashCheck(password) {
  const pepperedPassword = (password || 'dummy') + (PEPPER || 'dummy-pepper');
  await bcrypt.compare(pepperedPassword, DUMMY_HASH);
}

/**
 * Generates a cryptographically secure random token.
 * @param {number} bytes - Number of random bytes (default: 32).
 * @returns {string} - Hex-encoded random token.
 */
function generateSecureToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('hex');
}

/**
 * SHA-256 hash of a string (used for hashing refresh tokens before storage).
 * @param {string} token - The token to hash.
 * @returns {string} - Hex-encoded SHA-256 hash.
 */
function sha256(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

/**
 * Generates a CSRF token.
 * @returns {string} - A hex-encoded CSRF token.
 */
function generateCsrfToken() {
  return crypto.randomBytes(32).toString('hex');
}

/**
 * Escapes HTML entities to prevent XSS attacks.
 * @param {string} text - Raw user input.
 * @returns {string} - HTML-escaped string.
 */
function escapeHtml(text) {
  const map = {
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#039;',
  };
  return String(text).replace(/[&<>"']/g, (m) => map[m]);
}

module.exports = {
  hashPassword,
  verifyPassword,
  dummyHashCheck,
  generateSecureToken,
  sha256,
  generateCsrfToken,
  escapeHtml,
};
