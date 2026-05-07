/**
 * Post Controller
 * Handles CRUD operations for blog posts.
 *
 * SECURITY MITIGATIONS:
 * - SQL Injection: All queries use parameterized statements.
 * - IDOR: Ownership is verified before edit/delete operations.
 * - XSS: Content is stored as-is in DB; HTML escaping is enforced at the frontend.
 */
const db = require('../config/database');
const { escapeHtml } = require('../utils/crypto');
const { isValidPostTitle, isValidContent, isValidSearchQuery } = require('../utils/validation');
const { logEvent, EVENT_TYPES } = require('../utils/logging');

/**
 * GET /api/posts
 * Returns all posts (paginated), newest first.
 */
async function getAllPosts(req, res) {
  const page = parseInt(req.query.page) || 1;
  const limit = Math.min(parseInt(req.query.limit) || 10, 50); // max 50 per page
  const offset = (page - 1) * limit;

  try {
    const result = await db.query(
      `SELECT p.id, p.title, p.content, p.created_at, p.updated_at,
              u.username, u.id as user_id
       FROM posts p
       JOIN users u ON u.id = p.user_id
       ORDER BY p.created_at DESC
       LIMIT $1 OFFSET $2`,
      [limit, offset]
    );

    const countResult = await db.query('SELECT COUNT(*) FROM posts');
    const total = parseInt(countResult.rows[0].count);

    return res.status(200).json({
      posts: result.rows.map(sanitizePost),
      pagination: { page, limit, total, pages: Math.ceil(total / limit) },
    });
  } catch (err) {
    console.error('[GET POSTS ERROR]', err.message);
    return res.status(500).json({ error: 'Failed to retrieve posts.' });
  }
}

/**
 * GET /api/posts/search?q=query
 * Searches posts by title or content (safe, parameterized ILIKE).
 */
async function searchPosts(req, res) {
  const { q } = req.query;

  if (!q || !isValidSearchQuery(q)) {
    return res.status(400).json({ error: 'Invalid or missing search query.' });
  }

  try {
    // Use parameterized query with ILIKE for safe case-insensitive search
    const searchTerm = `%${q.trim()}%`;
    const result = await db.query(
      `SELECT p.id, p.title, p.content, p.created_at,
              u.username, u.id as user_id
       FROM posts p
       JOIN users u ON u.id = p.user_id
       WHERE p.title ILIKE $1 OR p.content ILIKE $1
       ORDER BY p.created_at DESC
       LIMIT 50`,
      [searchTerm]
    );

    return res.status(200).json({ posts: result.rows.map(sanitizePost) });
  } catch (err) {
    console.error('[SEARCH POSTS ERROR]', err.message);
    return res.status(500).json({ error: 'Search failed.' });
  }
}

/**
 * GET /api/posts/:id
 * Returns a single post by ID.
 */
async function getPostById(req, res) {
  const postId = parseInt(req.params.id);

  if (isNaN(postId)) {
    return res.status(400).json({ error: 'Invalid post ID.' });
  }

  try {
    const result = await db.query(
      `SELECT p.id, p.title, p.content, p.created_at, p.updated_at,
              u.username, u.id as user_id
       FROM posts p
       JOIN users u ON u.id = p.user_id
       WHERE p.id = $1`,
      [postId]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Post not found.' });
    }

    // Fetch comments for this post
    const commentsResult = await db.query(
      `SELECT c.id, c.content, c.created_at, u.username, u.id as user_id
       FROM comments c
       JOIN users u ON u.id = c.user_id
       WHERE c.post_id = $1
       ORDER BY c.created_at ASC`,
      [postId]
    );

    const post = sanitizePost(result.rows[0]);
    post.comments = commentsResult.rows.map(sanitizeComment);

    return res.status(200).json({ post });
  } catch (err) {
    console.error('[GET POST ERROR]', err.message);
    return res.status(500).json({ error: 'Failed to retrieve post.' });
  }
}

/**
 * GET /api/posts/my-posts
 * Returns all posts belonging to the authenticated user (IDOR: only your posts).
 */
async function getMyPosts(req, res) {
  const userId = req.user.userId;

  try {
    const result = await db.query(
      `SELECT p.id, p.title, p.content, p.created_at, p.updated_at
       FROM posts p
       WHERE p.user_id = $1
       ORDER BY p.created_at DESC`,
      [userId]
    );

    return res.status(200).json({ posts: result.rows.map(sanitizePost) });
  } catch (err) {
    console.error('[MY POSTS ERROR]', err.message);
    return res.status(500).json({ error: 'Failed to retrieve your posts.' });
  }
}

/**
 * POST /api/posts
 * Creates a new post for the authenticated user.
 */
async function createPost(req, res) {
  const { title, content } = req.body;
  const userId = req.user.userId;

  if (!isValidPostTitle(title)) {
    return res.status(400).json({ error: 'Title must be between 1 and 255 characters.' });
  }
  if (!isValidContent(content)) {
    return res.status(400).json({ error: 'Content must be between 1 and 10000 characters.' });
  }

  try {
    const result = await db.query(
      'INSERT INTO posts (user_id, title, content) VALUES ($1, $2, $3) RETURNING *',
      [userId, title.trim(), content.trim()]
    );

    return res.status(201).json({ message: 'Post created.', post: sanitizePost(result.rows[0]) });
  } catch (err) {
    console.error('[CREATE POST ERROR]', err.message);
    return res.status(500).json({ error: 'Failed to create post.' });
  }
}

/**
 * PUT /api/posts/:id
 * Updates a post. Verifies the requester owns the post (IDOR prevention).
 */
async function updatePost(req, res) {
  const postId = parseInt(req.params.id);
  const userId = req.user.userId;
  const { title, content } = req.body;

  if (isNaN(postId)) {
    return res.status(400).json({ error: 'Invalid post ID.' });
  }
  if (!isValidPostTitle(title)) {
    return res.status(400).json({ error: 'Invalid title.' });
  }
  if (!isValidContent(content)) {
    return res.status(400).json({ error: 'Invalid content.' });
  }

  try {
    // Verify ownership before update (IDOR prevention)
    const ownerCheck = await db.query(
      'SELECT user_id FROM posts WHERE id = $1',
      [postId]
    );

    if (ownerCheck.rows.length === 0) {
      return res.status(404).json({ error: 'Post not found.' });
    }

    if (ownerCheck.rows[0].user_id !== userId) {
      await logEvent({ eventType: EVENT_TYPES.IDOR_ATTEMPT, req, userId, details: { postId, action: 'update' } });
      return res.status(403).json({ error: 'You do not have permission to edit this post.' });
    }

    const result = await db.query(
      `UPDATE posts SET title = $1, content = $2, updated_at = NOW()
       WHERE id = $3 AND user_id = $4
       RETURNING *`,
      [title.trim(), content.trim(), postId, userId]
    );

    return res.status(200).json({ message: 'Post updated.', post: sanitizePost(result.rows[0]) });
  } catch (err) {
    console.error('[UPDATE POST ERROR]', err.message);
    return res.status(500).json({ error: 'Failed to update post.' });
  }
}

/**
 * DELETE /api/posts/:id
 * Deletes a post. Verifies ownership (IDOR prevention).
 */
async function deletePost(req, res) {
  const postId = parseInt(req.params.id);
  const userId = req.user.userId;

  if (isNaN(postId)) {
    return res.status(400).json({ error: 'Invalid post ID.' });
  }

  try {
    // Verify ownership before delete (IDOR prevention)
    const ownerCheck = await db.query(
      'SELECT user_id FROM posts WHERE id = $1',
      [postId]
    );

    if (ownerCheck.rows.length === 0) {
      return res.status(404).json({ error: 'Post not found.' });
    }

    if (ownerCheck.rows[0].user_id !== userId) {
      await logEvent({ eventType: EVENT_TYPES.IDOR_ATTEMPT, req, userId, details: { postId, action: 'delete' } });
      return res.status(403).json({ error: 'You do not have permission to delete this post.' });
    }

    await db.query('DELETE FROM posts WHERE id = $1 AND user_id = $2', [postId, userId]);

    return res.status(200).json({ message: 'Post deleted successfully.' });
  } catch (err) {
    console.error('[DELETE POST ERROR]', err.message);
    return res.status(500).json({ error: 'Failed to delete post.' });
  }
}

/**
 * POST /api/posts/:id/comments
 * Adds a comment to a post.
 */
async function addComment(req, res) {
  const postId = parseInt(req.params.id);
  const userId = req.user.userId;
  const { content } = req.body;

  if (isNaN(postId)) {
    return res.status(400).json({ error: 'Invalid post ID.' });
  }
  if (!isValidContent(content)) {
    return res.status(400).json({ error: 'Comment must be between 1 and 10000 characters.' });
  }

  try {
    // Confirm post exists
    const postCheck = await db.query('SELECT id FROM posts WHERE id = $1', [postId]);
    if (postCheck.rows.length === 0) {
      return res.status(404).json({ error: 'Post not found.' });
    }

    const result = await db.query(
      `INSERT INTO comments (post_id, user_id, content) VALUES ($1, $2, $3)
       RETURNING id, content, created_at`,
      [postId, userId, content.trim()]
    );

    return res.status(201).json({ message: 'Comment added.', comment: sanitizeComment(result.rows[0]) });
  } catch (err) {
    console.error('[ADD COMMENT ERROR]', err.message);
    return res.status(500).json({ error: 'Failed to add comment.' });
  }
}

// ─────────────────────────────────────────────
// Helpers: sanitize output (XSS prevention)
// ─────────────────────────────────────────────

function sanitizePost(post) {
  return {
    id: post.id,
    title: escapeHtml(post.title || ''),
    content: escapeHtml(post.content || ''),
    username: escapeHtml(post.username || ''),
    user_id: post.user_id,
    created_at: post.created_at,
    updated_at: post.updated_at,
  };
}

function sanitizeComment(comment) {
  return {
    id: comment.id,
    content: escapeHtml(comment.content || ''),
    username: escapeHtml(comment.username || ''),
    user_id: comment.user_id,
    created_at: comment.created_at,
  };
}

module.exports = {
  getAllPosts,
  searchPosts,
  getPostById,
  getMyPosts,
  createPost,
  updatePost,
  deletePost,
  addComment,
};
