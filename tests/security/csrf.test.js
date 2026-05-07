/**
 * Security Tests – CSRF Protection
 * Verifies all state-changing endpoints reject requests without valid CSRF tokens.
 */
require('dotenv').config({ path: require('path').join(__dirname, '../../.env') });

const request = require('supertest');
const speakeasy = require('speakeasy');
const app = require('../../server/app');
const db = require('../../server/config/database');

const CSRF_EMAIL    = `csrf_test_${Date.now()}@example.com`;
const CSRF_USERNAME = `csrfuser${Date.now()}`;
const PASSWORD      = 'CsrfTest@99';

let token  = null;
let userId = null;

beforeAll(async () => {
  const regRes = await request(app)
    .post('/api/auth/register')
    .send({ email: CSRF_EMAIL, username: CSRF_USERNAME, password: PASSWORD });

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

describe('CSRF Protection – POST /api/posts', () => {
  test('should reject with no CSRF token', async () => {
    const res = await request(app)
      .post('/api/posts')
      .set('Authorization', `Bearer ${token}`)
      .send({ title: 'CSRF Test', content: 'Content' });
    expect(res.status).toBe(403);
    expect(res.body.error).toMatch(/CSRF/i);
  });

  test('should reject with an invalid CSRF token', async () => {
    const res = await request(app)
      .post('/api/posts')
      .set('Authorization', `Bearer ${token}`)
      .set('X-CSRF-Token', 'completely-invalid-token-1234')
      .send({ title: 'CSRF Test', content: 'Content' });
    expect(res.status).toBe(403);
  });

  test('should reject with an expired/used CSRF token (double-submit)', async () => {
    // Get a CSRF token
    const csrfRes = await request(app)
      .get('/api/auth/csrf-token')
      .set('Authorization', `Bearer ${token}`);
    const csrf = csrfRes.body.csrfToken;

    // Use the token once
    await request(app)
      .post('/api/posts')
      .set('Authorization', `Bearer ${token}`)
      .set('X-CSRF-Token', csrf)
      .send({ title: 'First use', content: 'Content' });

    // Try to reuse the same token (should fail – per-request rotation)
    const res = await request(app)
      .post('/api/posts')
      .set('Authorization', `Bearer ${token}`)
      .set('X-CSRF-Token', csrf)
      .send({ title: 'Replayed token', content: 'Content' });

    expect(res.status).toBe(403);
  });

  test('should succeed with a valid CSRF token', async () => {
    const csrfRes = await request(app)
      .get('/api/auth/csrf-token')
      .set('Authorization', `Bearer ${token}`);
    const csrf = csrfRes.body.csrfToken;

    const res = await request(app)
      .post('/api/posts')
      .set('Authorization', `Bearer ${token}`)
      .set('X-CSRF-Token', csrf)
      .send({ title: 'Valid CSRF Post', content: 'This should succeed.' });

    expect(res.status).toBe(201);

    // Clean up
    const newCsrf = res.headers['x-new-csrf-token'];
    if (res.body.post?.id && newCsrf) {
      await request(app)
        .delete(`/api/posts/${res.body.post.id}`)
        .set('Authorization', `Bearer ${token}`)
        .set('X-CSRF-Token', newCsrf);
    }
  });
});

describe('CSRF Protection – PUT /api/posts/:id', () => {
  test('should reject PUT without CSRF token', async () => {
    const res = await request(app)
      .put('/api/posts/1')
      .set('Authorization', `Bearer ${token}`)
      .send({ title: 'Update', content: 'Content' });
    expect(res.status).toBe(403);
  });
});

describe('CSRF Protection – DELETE /api/posts/:id', () => {
  test('should reject DELETE without CSRF token', async () => {
    const res = await request(app)
      .delete('/api/posts/1')
      .set('Authorization', `Bearer ${token}`);
    expect(res.status).toBe(403);
  });
});
