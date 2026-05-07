/**
 * Validation Middleware
 * Express middleware wrappers around the validation utility functions.
 */
const { isValidEmail, isValidUsername, isValidPassword } = require('../utils/validation');

function validateRegistration(req, res, next) {
  const { email, username, password } = req.body;

  if (!email || !username || !password) {
    return res.status(400).json({ error: 'Email, username, and password are required.' });
  }

  if (typeof email !== 'string' || email.length > 255) {
    return res.status(400).json({ error: 'Invalid email.' });
  }

  if (typeof username !== 'string' || username.length > 100) {
    return res.status(400).json({ error: 'Invalid username.' });
  }

  if (typeof password !== 'string' || password.length > 128) {
    return res.status(400).json({ error: 'Invalid password.' });
  }

  next();
}

function validateLogin(req, res, next) {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password are required.' });
  }

  if (typeof email !== 'string' || email.length > 255) {
    return res.status(400).json({ error: 'Invalid email.' });
  }

  if (typeof password !== 'string' || password.length > 128) {
    return res.status(400).json({ error: 'Invalid password.' });
  }

  next();
}

module.exports = { validateRegistration, validateLogin };
