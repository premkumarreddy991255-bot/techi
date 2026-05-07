/**
 * User Routes
 * Profile and admin endpoints.
 *
 * RBAC enforcement:
 *  - /me  → any authenticated user
 *  - /    → admin only
 *  - /security-logs → admin only
 */
const express = require('express');
const router = express.Router();

const { getMyProfile, getPublicProfile, getAllUsers, getSecurityLogs } = require('../controllers/userController');
const { authenticateToken } = require('../middleware/auth');
const { requireRole } = require('../middleware/rbac');

// Authenticated user – own profile
router.get('/me', authenticateToken, getMyProfile);

// Public profile (username only – no sensitive data)
router.get('/:id/public', getPublicProfile);

// Admin only routes
router.get('/', authenticateToken, requireRole('admin'), getAllUsers);
router.get('/security-logs', authenticateToken, requireRole('admin'), getSecurityLogs);

module.exports = router;
