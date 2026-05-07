/**
 * Integration Tests – XSS Prevention
 * Verifies HTML entities are escaped in post and comment responses.
 */
require('dotenv').config({ path: require('path').join(__dirname, '../../.env') });

const request = require('supertest');
const speakeasy = require('speakeasy');
const app = require('../../server/app');
const db = require('../../server/config/database');

const XSS_EMAIL    = `xss_test_${Date.now()}@example.com`;
const XSS_USERNAME = `xssuser${Date.now()}`;
const PASSWORD     = 'XssTest@99';

let token = null;
let userId = null;
let postId = null;

async function getCsrf(tok) {
  const res = await request(app)
    .get('/api/auth/csrf-token')
    .set('Authorization', `Bearer ${tok}`);
  return res.body.csrfToken;
}

beforeAll(async () => {
  const regRes = await request(app)
    .post('/api/auth/register')
    .send({ email: XSS_EMAIL, username: XSS_USERNAME, password: PASSWORD });

  userId = regRes.body.user.id;
  const code = speakeasy.totp({ secret: regRes.body.totpSecret, encoding: 'base32' });

  const totpRes = await request(app)
    .post('/api/auth/verify-totp')
    .send({ userId, totpToken: code });

  token = totpRes.body.accessToken;
});

afterAll(async () => {
  if (userId) {
    await db.query('DELETE FROM security_logs WHERE user_id = $1', [userId]);
    await db.query('DELETE FROM refresh_tokens WHERE user_id = $1', [userId]);
    await db.query('DELETE FROM users WHERE id = $1', [userId]);
  }
  await db.pool.end();
});

// ─────────────────────────────────────────────
// XSS in Post Title & Content
// ─────────────────────────────────────────────
describe('XSS Prevention in Posts', () => {
  const xssPayload = '<script>alert("XSS")</script>';
  const imgPayload = '<img src=x onerror=alert(1)>';

  test('should escape <script> tags in post title', async () => {
    const csrf = await getCsrf(token);
    const res = await request(app)
      .post('/api/posts')
      .set('Authorization', `Bearer ${token}`)
      .set('X-CSRF-Token', csrf)
      .send({ title: xssPayload, content: 'Safe content' });

    expect(res.status).toBe(201);
    postId = res.body.post.id;

    // Title must not contain raw HTML
    expect(res.body.post.title).not.toContain('<script>');
    expect(res.body.post.title).toContain('&lt;script&gt;');
  });

  test('should escape <script> tags in post content', async () => {
    const csrf = await getCsrf(token);
    const res = await request(app)
      .post('/api/posts')
      .set('Authorization', `Bearer ${token}`)
      .set('X-CSRF-Token', csrf)
      .send({ title: 'Safe title', content: xssPayload });

    expect(res.status).toBe(201);
    expect(res.body.post.content).not.toContain('<script>');
    expect(res.body.post.content).toContain('&lt;script&gt;');

    // Clean up this post
    const csrf2 = await getCsrf(token);
    await request(app)
      .delete(`/api/posts/${res.body.post.id}`)
      .set('Authorization', `Bearer ${token}`)
      .set('X-CSRF-Token', csrf2);
  });

  test('should escape img onerror payload', async () => {
    const csrf = await getCsrf(token);
    const res = await request(app)
      .post('/api/posts')
      .set('Authorization', `Bearer ${token}`)
      .set('X-CSRF-Token', csrf)
      .send({ title: 'Img test', content: imgPayload });

    expect(res.status).toBe(201);
    expect(res.body.post.content).not.toContain('<img');
    expect(res.body.post.content).toContain('&lt;img');

    const csrf2 = await getCsrf(token);
    await request(app)
      .delete(`/api/posts/${res.body.post.id}`)
      .set('Authorization', `Bearer ${token}`)
      .set('X-CSRF-Token', csrf2);
  });

  test('retrieved post should also have escaped content', async () => {
    if (!postId) return;
    const res = await request(app).get(`/api/posts/${postId}`);
    expect(res.status).toBe(200);
    expect(res.body.post.title).not.toContain('<script>');
  });
});

// ─────────────────────────────────────────────
// CSP Headers
// ─────────────────────────────────────────────
describe('Content Security Policy Headers', () => {
  test('should set Content-Security-Policy header on all responses', async () => {
    const res = await request(app).get('/api/health');
    expect(res.headers['content-security-policy']).toBeDefined();
  });

  test('CSP should restrict script-src to self', async () => {
    const res = await request(app).get('/api/health');
    const csp = res.headers['content-security-policy'];
    expect(csp).toContain("script-src 'self'");
  });

  test('should set X-Content-Type-Options: nosniff', async () => {
    const res = await request(app).get('/api/health');
    expect(res.headers['x-content-type-options']).toBe('nosniff');
  });

  test('should set X-Frame-Options: DENY', async () => {
    const res = await request(app).get('/api/health');
    expect(res.headers['x-frame-options']).toBe('DENY');
  });

  test('should NOT expose X-Powered-By header', async () => {
    const res = await request(app).get('/api/health');
    expect(res.headers['x-powered-by']).toBeUndefined();
  });
});
