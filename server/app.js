/**
 * Express Application
 * Sets up middleware, security headers, and routes.
 *
 * SECURITY HEADERS:
 * - Content-Security-Policy (XSS prevention)
 * - X-Content-Type-Options: nosniff
 * - X-Frame-Options: DENY (Clickjacking prevention)
 * - Referrer-Policy
 * - Strict-Transport-Security (HTTPS enforcement)
 */
require('dotenv').config();

const express = require('express');
const cookieParser = require('cookie-parser');
const path = require('path');

const authRoutes = require('./routes/auth');
const postRoutes = require('./routes/posts');
const userRoutes = require('./routes/users');
const { errorHandler } = require('./middleware/errorHandler');

const app = express();

// Trust first proxy (needed for rate limiting with X-Forwarded-For in test environments)
app.set('trust proxy', 1);

// ─────────────────────────────────────────────
// Security Headers Middleware
// ─────────────────────────────────────────────
app.use((req, res, next) => {
  // Content Security Policy – XSS Prevention
  res.setHeader(
    'Content-Security-Policy',
    [
      "default-src 'self'",
      "script-src 'self'",
      "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
      "font-src 'self' https://fonts.gstatic.com",
      "img-src 'self' data:",
      "connect-src 'self'",
      "frame-ancestors 'none'",
      "base-uri 'self'",
      "form-action 'self'",
    ].join('; ')
  );

  // Prevent MIME-type sniffing
  res.setHeader('X-Content-Type-Options', 'nosniff');

  // Clickjacking prevention
  res.setHeader('X-Frame-Options', 'DENY');

  // Referrer Policy
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');

  // HSTS (Strict-Transport-Security) – enforce HTTPS
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');

  // Remove fingerprinting header
  res.removeHeader('X-Powered-By');

  next();
});

// ─────────────────────────────────────────────
// Body Parsers & Cookie Parser
// ─────────────────────────────────────────────
app.use(express.json({ limit: '10kb' })); // limit payload size
app.use(express.urlencoded({ extended: false, limit: '10kb' }));
app.use(cookieParser());

// ─────────────────────────────────────────────
// API Routes
// ─────────────────────────────────────────────
app.use('/api/auth', authRoutes);
app.use('/api/posts', postRoutes);
app.use('/api/users', userRoutes);

// Health check (no sensitive info)
app.get('/api/health', (req, res) => {
  res.status(200).json({ status: 'ok', timestamp: new Date().toISOString() });
});

// ─────────────────────────────────────────────
// Static Files (Frontend)
// ─────────────────────────────────────────────
app.use(express.static(path.join(__dirname, '..', 'public')));

// Catch-all: serve SPA index
app.get('/{*splat}', (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'public', 'html', 'index.html'));
});

// ─────────────────────────────────────────────
// Centralized Error Handler (no leaking stack traces)
// ─────────────────────────────────────────────
app.use(errorHandler);

module.exports = app;
