/**
 * Post Routes
 * Maps blog post endpoints to controller functions.
 * Requires JWT authentication on all mutating routes.
 * CSRF protection applied on all state-changing operations.
 */
const express = require('express');
const router = express.Router();

const {
  getAllPosts,
  searchPosts,
  getPostById,
  getMyPosts,
  createPost,
  updatePost,
  deletePost,
  addComment,
} = require('../controllers/postController');

const { authenticateToken } = require('../middleware/auth');
const { csrfProtection } = require('../middleware/csrf');

// Public routes (no auth required)
router.get('/', getAllPosts);
router.get('/search', searchPosts);

// Authenticated route: must come before '/:id' to avoid conflict
router.get('/my-posts', authenticateToken, getMyPosts);

// Single post (public)
router.get('/:id', getPostById);

// Protected + CSRF-protected routes
router.post('/', authenticateToken, csrfProtection, createPost);
router.put('/:id', authenticateToken, csrfProtection, updatePost);
router.delete('/:id', authenticateToken, csrfProtection, deletePost);
router.post('/:id/comments', authenticateToken, csrfProtection, addComment);

module.exports = router;
