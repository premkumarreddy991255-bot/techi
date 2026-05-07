/**
 * Auth Routes
 * Maps authentication endpoints to controller functions.
 * Rate limiting applied to prevent brute-force and enumeration attacks.
 */
const express = require('express');
const rateLimit = require('express-rate-limit');
const router = express.Router();

const { register, login, verifyTotp, refreshToken, logout } = require('../controllers/authController');
const { validateRegistration, validateLogin } = require('../middleware/validation');
const { authenticateToken } = require('../middleware/auth');
const { createCsrfToken } = require('../middleware/csrf');

// Rate limiter: max 5 requests per 15 minutes per IP on auth endpoints (Account Enumeration prevention)
const authRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many attempts. Please try again in 15 minutes.' },
  handler: (req, res, next, options) => {
    const { logEvent, EVENT_TYPES } = require('../utils/logging');
    logEvent({ eventType: EVENT_TYPES.RATE_LIMIT_HIT, req, details: { endpoint: req.path } });
    res.status(429).json(options.message);
  },
});

// Slightly more lenient limiter for TOTP (allow more attempts within the window)
const totpRateLimiter = rateLimit({
  windowMs: 5 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many 2FA attempts. Please try again in 5 minutes.' },
});

// GET /api/auth/csrf-token
// Issues a CSRF token to authenticated clients
router.get('/csrf-token', authenticateToken, (req, res) => {
  const token = createCsrfToken(req.user.userId);
  return res.status(200).json({ csrfToken: token });
});

// POST /api/auth/register
router.post('/register', authRateLimiter, validateRegistration, register);

// POST /api/auth/login (Step 1: email + password)
router.post('/login', authRateLimiter, validateLogin, login);

// POST /api/auth/verify-totp (Step 2: TOTP validation)
router.post('/verify-totp', totpRateLimiter, verifyTotp);

// POST /api/auth/refresh
router.post('/refresh', refreshToken);

// POST /api/auth/logout
router.post('/logout', logout);

module.exports = router;
