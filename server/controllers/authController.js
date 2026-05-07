/**
 * Auth Controller
 * Handles registration, login (with 2FA), token refresh, and logout.
 *
 * SECURITY MITIGATIONS:
 * - Account Enumeration: Generic error messages + constant-time dummy hash check.
 * - Session Hijacking: Short-lived JWT access tokens + HttpOnly refresh token cookies.
 * - SQL Injection: All DB queries use parameterized statements ($1, $2...).
 * - XSS: Input is validated; output escaping done at frontend via textContent.
 */
const speakeasy = require('speakeasy');
const QRCode = require('qrcode');
const db = require('../config/database');
const { hashPassword, verifyPassword, dummyHashCheck, generateSecureToken, sha256 } = require('../utils/crypto');
const { generateAccessToken } = require('../utils/jwt');
const { isValidEmail, isValidUsername, isValidPassword, isValidTotpToken } = require('../utils/validation');
const { logEvent, EVENT_TYPES } = require('../utils/logging');

// Generic error message to prevent account enumeration
const GENERIC_AUTH_ERROR = 'Invalid email or password.';

// Refresh token expiry: 7 days in milliseconds
const REFRESH_TOKEN_EXPIRY_MS = 7 * 24 * 60 * 60 * 1000;

// ─────────────────────────────────────────────
// REGISTRATION
// ─────────────────────────────────────────────

/**
 * POST /api/auth/register
 * Registers a new user, stores a bcrypt+pepper password hash,
 * and returns a TOTP QR code for 2FA setup.
 */
async function register(req, res) {
  const { email, username, password } = req.body;

  // --- Input Validation ---
  if (!isValidEmail(email)) {
    return res.status(400).json({ error: 'Invalid email format.' });
  }
  if (!isValidUsername(username)) {
    return res.status(400).json({ error: 'Username must be 3-30 alphanumeric characters or underscores.' });
  }
  const passwordCheck = isValidPassword(password);
  if (!passwordCheck.valid) {
    return res.status(400).json({ error: passwordCheck.message });
  }

  try {
    // Check if email or username already exists.
    // Note: We return a generic message so attackers cannot enumerate valid accounts.
    const existingUser = await db.query(
      'SELECT id FROM users WHERE email = $1 OR username = $2',
      [email.toLowerCase().trim(), username.trim()]
    );

    if (existingUser.rows.length > 0) {
      // Return a deliberately vague message – do not say "email already exists"
      await logEvent({ eventType: EVENT_TYPES.REGISTER_FAILURE, req, details: { reason: 'duplicate' } });
      return res.status(409).json({ error: 'Account creation failed. Please try different credentials.' });
    }

    // Hash password with bcrypt + pepper
    const passwordHash = await hashPassword(password);

    // Generate TOTP secret for 2FA
    const totpSecret = speakeasy.generateSecret({
      name: `SecureTechBlog (${email})`,
      length: 32,
    });

    // Insert new user using parameterized query (SQL Injection prevention)
    const result = await db.query(
      `INSERT INTO users (email, username, password_hash, totp_secret, totp_enabled, role)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING id, email, username, role`,
      [email.toLowerCase().trim(), username.trim(), passwordHash, totpSecret.base32, false, 'user']
    );

    const newUser = result.rows[0];

    // Generate QR code for Google Authenticator / Authy
    const qrCodeDataUrl = await QRCode.toDataURL(totpSecret.otpauth_url);

    await logEvent({ eventType: EVENT_TYPES.REGISTER_SUCCESS, req, userId: newUser.id });

    return res.status(201).json({
      message: 'Registration successful. Please scan the QR code with your authenticator app.',
      user: { id: newUser.id, email: newUser.email, username: newUser.username },
      qrCode: qrCodeDataUrl,
      totpSecret: totpSecret.base32, // shown once for manual entry
    });
  } catch (err) {
    console.error('[REGISTER ERROR]', err.message);
    await logEvent({ eventType: EVENT_TYPES.REGISTER_FAILURE, req, details: { error: err.message } });
    return res.status(500).json({ error: 'Server error during registration.' });
  }
}

// ─────────────────────────────────────────────
// STEP 1 OF LOGIN: Verify credentials
// ─────────────────────────────────────────────

/**
 * POST /api/auth/login
 * Verifies email + password, then issues a temporary session indicator
 * asking the client to provide a TOTP token (2FA step 2).
 *
 * ACCOUNT ENUMERATION PREVENTION:
 * - Always runs bcrypt (dummy hash if user not found) to keep response times constant.
 * - Returns the same generic error for wrong email AND wrong password.
 */
async function login(req, res) {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ error: GENERIC_AUTH_ERROR });
  }

  try {
    // Fetch user by email (parameterized – SQL Injection prevention)
    const result = await db.query(
      'SELECT id, email, username, password_hash, totp_secret, totp_enabled, role FROM users WHERE email = $1',
      [email.toLowerCase().trim()]
    );

    const user = result.rows[0];

    if (!user) {
      // User not found – still run bcrypt to prevent timing attacks (Account Enumeration)
      await dummyHashCheck(password);
      await logEvent({ eventType: EVENT_TYPES.LOGIN_FAILURE, req, details: { reason: 'user_not_found', email } });
      return res.status(401).json({ error: GENERIC_AUTH_ERROR });
    }

    // Constant-time password verification
    const passwordMatch = await verifyPassword(password, user.password_hash);

    if (!passwordMatch) {
      await logEvent({ eventType: EVENT_TYPES.LOGIN_FAILURE, req, userId: user.id, details: { reason: 'wrong_password' } });
      return res.status(401).json({ error: GENERIC_AUTH_ERROR });
    }

    // Credentials are valid. Proceed to 2FA prompt.
    // We issue a short-lived pre-auth token so the client can call /verify-totp.
    const preAuthToken = generateAccessToken({ userId: user.id, email: user.email, username: user.username, role: user.role });

    return res.status(200).json({
      message: '2FA required. Please enter your authenticator code.',
      preAuthToken,             // short-lived, used only to call /verify-totp
      totpEnabled: user.totp_enabled,
      userId: user.id,
    });
  } catch (err) {
    console.error('[LOGIN ERROR]', err.message);
    return res.status(500).json({ error: 'Server error during login.' });
  }
}

// ─────────────────────────────────────────────
// STEP 2 OF LOGIN: Verify TOTP
// ─────────────────────────────────────────────

/**
 * POST /api/auth/verify-totp
 * Verifies the TOTP token and issues access + refresh tokens on success.
 *
 * SESSION HIJACKING PREVENTION:
 * - Access token: JWT, 15-min expiry, in memory.
 * - Refresh token: cryptographically random, single-use, stored as SHA-256 hash, in HttpOnly cookie.
 */
async function verifyTotp(req, res) {
  const { userId, totpToken } = req.body;

  if (!userId || !isValidTotpToken(totpToken)) {
    return res.status(400).json({ error: 'Invalid TOTP token format.' });
  }

  try {
    const result = await db.query(
      'SELECT id, email, username, totp_secret, totp_enabled, role FROM users WHERE id = $1',
      [userId]
    );
    const user = result.rows[0];

    if (!user) {
      return res.status(401).json({ error: 'Invalid session.' });
    }

    // Verify TOTP with ±1 window for clock skew tolerance
    const isValid = speakeasy.totp.verify({
      secret: user.totp_secret,
      encoding: 'base32',
      token: totpToken.trim(),
      window: 1,
    });

    if (!isValid) {
      await logEvent({ eventType: EVENT_TYPES.TOTP_FAILURE, req, userId: user.id });
      return res.status(401).json({ error: 'Invalid or expired 2FA code.' });
    }

    // Mark 2FA as enabled (first-time confirmation)
    if (!user.totp_enabled) {
      await db.query('UPDATE users SET totp_enabled = TRUE WHERE id = $1', [user.id]);
    }

    // Generate access token (short-lived JWT)
    const accessToken = generateAccessToken({
      userId: user.id,
      email: user.email,
      username: user.username,
      role: user.role,
    });

    // Generate refresh token (single-use, stored as hash)
    const rawRefreshToken = generateSecureToken(32);
    const hashedRefreshToken = sha256(rawRefreshToken);
    const expiresAt = new Date(Date.now() + REFRESH_TOKEN_EXPIRY_MS);

    // Invalidate any old refresh tokens for this user (token rotation)
    await db.query('UPDATE refresh_tokens SET used = TRUE WHERE user_id = $1 AND used = FALSE', [user.id]);

    // Store hashed refresh token in DB
    await db.query(
      `INSERT INTO refresh_tokens (user_id, token_hash, expires_at)
       VALUES ($1, $2, $3)`,
      [user.id, hashedRefreshToken, expiresAt]
    );

    // Set refresh token in HttpOnly, Secure, SameSite=Strict cookie (Session Hijacking prevention)
    res.cookie('refreshToken', rawRefreshToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production', // only over HTTPS in production
      sameSite: 'Strict',
      maxAge: REFRESH_TOKEN_EXPIRY_MS,
    });

    await logEvent({ eventType: EVENT_TYPES.LOGIN_SUCCESS, req, userId: user.id });
    await logEvent({ eventType: EVENT_TYPES.TOTP_SUCCESS, req, userId: user.id });

    return res.status(200).json({
      message: 'Login successful.',
      accessToken,
      user: { id: user.id, email: user.email, username: user.username, role: user.role },
    });
  } catch (err) {
    console.error('[VERIFY TOTP ERROR]', err.message);
    return res.status(500).json({ error: 'Server error during 2FA verification.' });
  }
}

// ─────────────────────────────────────────────
// TOKEN REFRESH
// ─────────────────────────────────────────────

/**
 * POST /api/auth/refresh
 * Issues a new access token using a valid, unused refresh token.
 * Implements refresh token rotation (old token is invalidated after use).
 */
async function refreshToken(req, res) {
  const rawRefreshToken = req.cookies.refreshToken;

  if (!rawRefreshToken) {
    return res.status(401).json({ error: 'No refresh token provided.' });
  }

  const hashedToken = sha256(rawRefreshToken);

  try {
    const result = await db.query(
      `SELECT rt.id, rt.user_id, rt.used, rt.expires_at,
              u.email, u.username
       FROM refresh_tokens rt
       JOIN users u ON u.id = rt.user_id
       WHERE rt.token_hash = $1`,
      [hashedToken]
    );

    const tokenRecord = result.rows[0];

    if (!tokenRecord) {
      return res.status(401).json({ error: 'Invalid refresh token.' });
    }

    // Detect token reuse (possible session hijacking)
    if (tokenRecord.used) {
      // Revoke ALL tokens for this user as a security measure
      await db.query('UPDATE refresh_tokens SET used = TRUE WHERE user_id = $1', [tokenRecord.user_id]);
      await logEvent({ eventType: EVENT_TYPES.TOKEN_REFRESH, req, userId: tokenRecord.user_id, details: { reason: 'reuse_detected' } });
      res.clearCookie('refreshToken');
      return res.status(401).json({ error: 'Refresh token reuse detected. Please log in again.' });
    }

    // Check expiry
    if (new Date() > new Date(tokenRecord.expires_at)) {
      return res.status(401).json({ error: 'Refresh token expired. Please log in again.' });
    }

    // Mark old token as used (rotation)
    await db.query('UPDATE refresh_tokens SET used = TRUE WHERE id = $1', [tokenRecord.id]);

    // Issue new access token
    const accessToken = generateAccessToken({
      userId: tokenRecord.user_id,
      email: tokenRecord.email,
      username: tokenRecord.username,
    });

    // Issue new refresh token
    const newRawRefreshToken = generateSecureToken(32);
    const newHashedToken = sha256(newRawRefreshToken);
    const newExpiry = new Date(Date.now() + REFRESH_TOKEN_EXPIRY_MS);

    await db.query(
      'INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, $3)',
      [tokenRecord.user_id, newHashedToken, newExpiry]
    );

    res.cookie('refreshToken', newRawRefreshToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'Strict',
      maxAge: REFRESH_TOKEN_EXPIRY_MS,
    });

    await logEvent({ eventType: EVENT_TYPES.TOKEN_REFRESH, req, userId: tokenRecord.user_id });

    return res.status(200).json({ accessToken });
  } catch (err) {
    console.error('[REFRESH TOKEN ERROR]', err.message);
    return res.status(500).json({ error: 'Server error during token refresh.' });
  }
}

// ─────────────────────────────────────────────
// LOGOUT
// ─────────────────────────────────────────────

/**
 * POST /api/auth/logout
 * Revokes the refresh token and clears the cookie.
 */
async function logout(req, res) {
  const rawRefreshToken = req.cookies.refreshToken;

  if (rawRefreshToken) {
    const hashedToken = sha256(rawRefreshToken);
    await db.query('UPDATE refresh_tokens SET used = TRUE WHERE token_hash = $1', [hashedToken]);
  }

  res.clearCookie('refreshToken', { httpOnly: true, sameSite: 'Strict' });

  if (req.user) {
    await logEvent({ eventType: EVENT_TYPES.LOGOUT, req, userId: req.user.userId });
  }

  return res.status(200).json({ message: 'Logged out successfully.' });
}

module.exports = { register, login, verifyTotp, refreshToken, logout };
