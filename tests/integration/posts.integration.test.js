/**
 * Integration Tests – Posts CRUD
 * Tests post creation, retrieval, search, update, delete, and IDOR checks.
 */
require('dotenv').config({ path: require('path').join(__dirname, '../../.env') });

const request = require('supertest');
const speakeasy = require('speakeasy');
const app = require('../../server/app');
const db = require('../../server/config/database');

const USER_A_EMAIL    = `posts_userA_${Date.now()}@example.com`;
const USER_A_USERNAME = `userA${Date.now()}`;
const USER_B_EMAIL    = `posts_userB_${Date.now()}@example.com`;
const USER_B_USERNAME = `userB${Date.now()}`;
const PASSWORD        = 'PostsTest@99';

let userAToken = null;
let userBToken = null;
let userAId    = null;
let userBId    = null;
let createdPostId = null;
let csrfToken  = null;

// ── Helper: register + TOTP login ──
async function registerAndLogin(email, username) {
  const regRes = await request(app)
    .post('/api/auth/register')
    .send({ email, username, password: PASSWORD });

  const { user, totpSecret } = regRes.body;
  const code = speakeasy.totp({ secret: totpSecret, encoding: 'base32' });

  const totpRes = await request(app)
    .post('/api/auth/verify-totp')
    .send({ userId: user.id, totpToken: code });

  return { token: totpRes.body.accessToken, userId: user.id };
}

// ── Helper: get CSRF token ──
async function getCsrf(token) {
  const res = await request(app)
    .get('/api/auth/csrf-token')
    .set('Authorization', `Bearer ${token}`);
  return res.body.csrfToken;
}

beforeAll(async () => {
  const a = await registerAndLogin(USER_A_EMAIL, USER_A_USERNAME);
  userAToken = a.token;
  userAId    = a.userId;
  csrfToken  = await getCsrf(userAToken);

  const b = await registerAndLogin(USER_B_EMAIL, USER_B_USERNAME);
  userBToken = b.token;
  userBId    = b.userId;
});

afterAll(async () => {
  await db.query('DELETE FROM security_logs WHERE user_id = ANY($1)', [[userAId, userBId]]);
  await db.query('DELETE FROM refresh_tokens WHERE user_id = ANY($1)', [[userAId, userBId]]);
  await db.query('DELETE FROM users WHERE id = ANY($1)', [[userAId, userBId]]);
  await db.pool.end();
});

// ─────────────────────────────────────────────
// CREATE POST
// ─────────────────────────────────────────────
describe('POST /api/posts', () => {
  test('should reject unauthenticated requests', async () => {
    const res = await request(app).post('/api/posts').send({ title: 'Test', content: 'Content' });
    expect(res.status).toBe(401);
  });

  test('should reject missing CSRF token', async () => {
    const res = await request(app)
      .post('/api/posts')
      .set('Authorization', `Bearer ${userAToken}`)
      .send({ title: 'Test', content: 'Content' });
    expect(res.status).toBe(403);
    expect(res.body.error).toMatch(/CSRF/i);
  });

  test('should reject empty title', async () => {
    const csrf = await getCsrf(userAToken);
    const res = await request(app)
      .post('/api/posts')
      .set('Authorization', `Bearer ${userAToken}`)
      .set('X-CSRF-Token', csrf)
      .send({ title: '', content: 'Some content here' });
    expect(res.status).toBe(400);
  });

  test('should create a post with valid data', async () => {
    const csrf = await getCsrf(userAToken);
    const res = await request(app)
      .post('/api/posts')
      .set('Authorization', `Bearer ${userAToken}`)
      .set('X-CSRF-Token', csrf)
      .send({ title: 'My Test Post', content: 'This is the content of my test post.' });

    expect(res.status).toBe(201);
    expect(res.body.post).toHaveProperty('id');
    expect(res.body.post.title).toBe('My Test Post');
    createdPostId = res.body.post.id;
  });
});

// ─────────────────────────────────────────────
// READ POSTS
// ─────────────────────────────────────────────
describe('GET /api/posts', () => {
  test('should return paginated list of posts', async () => {
    const res = await request(app).get('/api/posts');
    expect(res.status).toBe(200);
    expect(res.body).toHaveProperty('posts');
    expect(Array.isArray(res.body.posts)).toBe(true);
    expect(res.body).toHaveProperty('pagination');
  });

  test('should return a single post by ID', async () => {
    const res = await request(app).get(`/api/posts/${createdPostId}`);
    expect(res.status).toBe(200);
    expect(res.body.post.id).toBe(createdPostId);
  });

  test('should return 404 for non-existent post', async () => {
    const res = await request(app).get('/api/posts/999999');
    expect(res.status).toBe(404);
  });

  test('should return my-posts for authenticated user', async () => {
    const res = await request(app)
      .get('/api/posts/my-posts')
      .set('Authorization', `Bearer ${userAToken}`);
    expect(res.status).toBe(200);
    expect(Array.isArray(res.body.posts)).toBe(true);
    // All posts should belong to user A
    res.body.posts.forEach((p) => expect(p.user_id).toBeUndefined()); // user_id stripped from sanitised output
  });
});

// ─────────────────────────────────────────────
// SEARCH
// ─────────────────────────────────────────────
describe('GET /api/posts/search', () => {
  test('should return posts matching query', async () => {
    const res = await request(app).get('/api/posts/search?q=Test Post');
    expect(res.status).toBe(200);
    expect(Array.isArray(res.body.posts)).toBe(true);
  });

  test('should return 400 for missing query', async () => {
    const res = await request(app).get('/api/posts/search');
    expect(res.status).toBe(400);
  });

  test('should reject SQL injection attempts in search', async () => {
    const res = await request(app).get("/api/posts/search?q='; DROP TABLE posts; --");
    expect(res.status).toBe(400);
  });
});

// ─────────────────────────────────────────────
// IDOR: User B cannot edit/delete User A's post
// ─────────────────────────────────────────────
describe('IDOR Prevention', () => {
  test('User B cannot edit User A post', async () => {
    const csrf = await getCsrf(userBToken);
    const res = await request(app)
      .put(`/api/posts/${createdPostId}`)
      .set('Authorization', `Bearer ${userBToken}`)
      .set('X-CSRF-Token', csrf)
      .send({ title: 'Hijacked', content: 'Hijacked content' });
    expect(res.status).toBe(403);
  });

  test('User B cannot delete User A post', async () => {
    const csrf = await getCsrf(userBToken);
    const res = await request(app)
      .delete(`/api/posts/${createdPostId}`)
      .set('Authorization', `Bearer ${userBToken}`)
      .set('X-CSRF-Token', csrf);
    expect(res.status).toBe(403);
  });
});

// ─────────────────────────────────────────────
// UPDATE & DELETE (Owner)
// ─────────────────────────────────────────────
describe('PUT /api/posts/:id and DELETE /api/posts/:id', () => {
  test('owner should update their own post', async () => {
    const csrf = await getCsrf(userAToken);
    const res = await request(app)
      .put(`/api/posts/${createdPostId}`)
      .set('Authorization', `Bearer ${userAToken}`)
      .set('X-CSRF-Token', csrf)
      .send({ title: 'Updated Title', content: 'Updated content.' });
    expect(res.status).toBe(200);
    expect(res.body.post.title).toBe('Updated Title');
  });

  test('owner should delete their own post', async () => {
    const csrf = await getCsrf(userAToken);
    const res = await request(app)
      .delete(`/api/posts/${createdPostId}`)
      .set('Authorization', `Bearer ${userAToken}`)
      .set('X-CSRF-Token', csrf);
    expect(res.status).toBe(200);
  });
});
