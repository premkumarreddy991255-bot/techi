/**
 * Validation Utilities
 * Centralised input validation to prevent injection attacks and enforce data integrity.
 */

const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const usernameRegex = /^[a-zA-Z0-9_]{3,30}$/;

/**
 * Validates an email address format.
 * @param {string} email
 * @returns {boolean}
 */
function isValidEmail(email) {
  return typeof email === 'string' && emailRegex.test(email.trim());
}

/**
 * Validates a username (alphanumeric + underscore, 3-30 chars).
 * @param {string} username
 * @returns {boolean}
 */
function isValidUsername(username) {
  return typeof username === 'string' && usernameRegex.test(username.trim());
}

/**
 * Validates password strength (min 8 chars, at least one upper, lower, digit, special char).
 * @param {string} password
 * @returns {{ valid: boolean, message: string }}
 */
function isValidPassword(password) {
  if (typeof password !== 'string' || password.length < 8) {
    return { valid: false, message: 'Password must be at least 8 characters.' };
  }
  if (!/[A-Z]/.test(password)) {
    return { valid: false, message: 'Password must contain at least one uppercase letter.' };
  }
  if (!/[a-z]/.test(password)) {
    return { valid: false, message: 'Password must contain at least one lowercase letter.' };
  }
  if (!/[0-9]/.test(password)) {
    return { valid: false, message: 'Password must contain at least one digit.' };
  }
  if (!/[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]/.test(password)) {
    return { valid: false, message: 'Password must contain at least one special character.' };
  }
  return { valid: true, message: 'OK' };
}

/**
 * Validates a TOTP token (must be 6 digits).
 * @param {string} token
 * @returns {boolean}
 */
function isValidTotpToken(token) {
  return typeof token === 'string' && /^\d{6}$/.test(token.trim());
}

/**
 * Validates a post title (1-255 non-empty chars).
 * @param {string} title
 * @returns {boolean}
 */
function isValidPostTitle(title) {
  return typeof title === 'string' && title.trim().length > 0 && title.trim().length <= 255;
}

/**
 * Validates post/comment content (1-10000 non-empty chars).
 * @param {string} content
 * @returns {boolean}
 */
function isValidContent(content) {
  return typeof content === 'string' && content.trim().length > 0 && content.trim().length <= 10000;
}

/**
 * Validates a search query (no SQL special chars, max 100 chars).
 * @param {string} query
 * @returns {boolean}
 */
function isValidSearchQuery(query) {
  if (typeof query !== 'string' || query.length > 100) return false;
  // Reject strings that look like SQL injection attempts
  const sqlInjectionPattern = /('|"|;|--|\b(DROP|INSERT|SELECT|DELETE|UPDATE|EXEC|UNION|CREATE|ALTER)\b)/i;
  return !sqlInjectionPattern.test(query);
}

module.exports = {
  isValidEmail,
  isValidUsername,
  isValidPassword,
  isValidTotpToken,
  isValidPostTitle,
  isValidContent,
  isValidSearchQuery,
};
