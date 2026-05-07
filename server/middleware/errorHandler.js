/**
 * Error Handler Middleware
 * Centralized error handler ensuring no stack traces leak to clients.
 */
function errorHandler(err, req, res, next) {
  console.error('[SERVER ERROR]', err.stack);

  // Never expose stack traces or internal error details to clients
  res.status(500).json({ error: 'An unexpected server error occurred.' });
}

module.exports = { errorHandler };
