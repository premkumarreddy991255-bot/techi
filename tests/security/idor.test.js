/**
 * Security Tests – IDOR (Insecure Direct Object Reference) Prevention
 * Verifies users cannot access or modify resources they do not own.
 */
require('dotenv').config({ path: require('path').join(__dirname, '../../.env') });

const request = require('supertest');
const speakeasy = require('speakeasy');
const app = require('../../server/app');
const db = require('../../server/config/database');

const IDOR_EMAIL_A    = `idor_a_${Date.now()}@example.com`;
const IDOR_USERNAME_A = `idorA${Date.now()}`;
const IDOR_EMAIL_B    = `idor_b_${Date.now()}@example.com`;
const IDOR_USERNAME_B = `idorB${Date.now()}`;
const PASSWORD        = 'IdorTest@99';

let tokenA = null;
let tokenB = null;
let userAId = null;
let userBId = null;
let postIdByA = null;

async function registerAndLogin(email, username) {
  const regRes = await request(app)
    .post('/api/auth/register')
    .send({ email, username, password: PASSWORD });
  const uid = regRes.body.user.id;
  const code = speakeasy.totp({ secret: regRes.body.totpSecret, encoding: 'base32' });
  const totpRes = await request(app)
    .post('/api/auth/verify-totp')
    .send({ userId: uid, totpToken: code });
  return { token: totpRes.body.accessToken, userId: uid };
}

async function getCsrf(tok) {
  const res = await request(app)
    .get('/api/auth/csrf-token')
    .set('Authorization', `Bearer ${tok}`);
  return res.body.csrfToken;
}

beforeAll(async () => {
  const a = await registerAndLogin(IDOR_EMAIL_A, IDOR_USERNAME_A);
  tokenA = a.token; userAId = a.userId;

  const b = await registerAndLogin(IDOR_EMAIL_B, IDOR_USERNAME_B);
  tokenB = b.token; userBId = b.userId;

  // User A creates a post
  const csrf = await getCsrf(tokenA);
  const postRes = await request(app)
    .post('/api/posts')
    .set('Authorization', `Bearer ${tokenA}`)
    .set('X-CSRF-Token', csrf)
    .send({ title: 'User A Post', content: 'Content by User A.' });
  postIdByA = postRes.body.post?.id;
});

afterAll(async () => {
  await db.query('DELETE FROM security_logs WHERE user_id = ANY($1)', [[userAId, userBId]]);
  await db.query('DELETE FROM refresh_tokens WHERE user_id = ANY($1)', [[userAId, userBId]]);
  await db.query('DELETE FROM users WHERE id = ANY($1)', [[userAId, userBId]]);
  await db.pool.end();
});

describe('IDOR Prevention – Post Ownership', () => {
  test('User B cannot update User A post', async () => {
    const csrf = await getCsrf(tokenB);
    const res = await request(app)
      .put(`/api/posts/${postIdByA}`)
      .set('Authorization', `Bearer ${tokenB}`)
      .set('X-CSRF-Token', csrf)
      .send({ title: 'Hijacked by B', content: 'Content hijacked.' });
    expect(res.status).toBe(403);
  });

  test('User B cannot delete User A post', async () => {
    const csrf = await getCsrf(tokenB);
    const res = await request(app)
      .delete(`/api/posts/${postIdByA}`)
      .set('Authorization', `Bearer ${tokenB}`)
      .set('X-CSRF-Token', csrf);
    expect(res.status).toBe(403);
  });

  test('Unauthenticated user cannot update any post', async () => {
    const res = await request(app)
      .put(`/api/posts/${postIdByA}`)
      .send({ title: 'No auth update', content: 'Content' });
    expect(res.status).toBe(401);
  });

  test('Unauthenticated user cannot delete any post', async () => {
    const res = await request(app)
      .delete(`/api/posts/${postIdByA}`);
    expect(res.status).toBe(401);
  });

  test('User A can update their own post', async () => {
    const csrf = await getCsrf(tokenA);
    const res = await request(app)
      .put(`/api/posts/${postIdByA}`)
      .set('Authorization', `Bearer ${tokenA}`)
      .set('X-CSRF-Token', csrf)
      .send({ title: 'Legitimately Updated', content: 'Valid update by owner.' });
    expect(res.status).toBe(200);
    expect(res.body.post.title).toBe('Legitimately Updated');
  });
});

describe('IDOR Prevention – User Profiles', () => {
  test('Public profile should not expose email', async () => {
    const res = await request(app).get(`/api/users/${userAId}/public`);
    expect(res.status).toBe(200);
    expect(res.body.user).not.toHaveProperty('email');
    expect(res.body.user).not.toHaveProperty('password_hash');
    expect(res.body.user).not.toHaveProperty('totp_secret');
    expect(res.body.user).toHaveProperty('username');
  });

  test('User B cannot access User A private profile via /me (gets own profile only)', async () => {
    const res = await request(app)
      .get('/api/users/me')
      .set('Authorization', `Bearer ${tokenB}`);
    expect(res.status).toBe(200);
    // Should return User B's profile, not User A's
    expect(res.body.user.id).toBe(userBId);
    expect(res.body.user.id).not.toBe(userAId);
  });
});
