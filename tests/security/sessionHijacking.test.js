/**
 * Security Tests – Session Hijacking Prevention
 * Verifies JWT expiry, token tampering rejection, and refresh token rotation.
 */
require('dotenv').config({ path: require('path').join(__dirname, '../../.env') });

const request = require('supertest');
const speakeasy = require('speakeasy');
const jwt = require('jsonwebtoken');
const app = require('../../server/app');
const db = require('../../server/config/database');

const SH_EMAIL    = `sh_test_${Date.now()}@example.com`;
const SH_USERNAME = `shuser${Date.now()}`;
const PASSWORD    = 'SessionTest@99';

let token  = null;
let userId = null;

beforeAll(async () => {
  const regRes = await request(app)
    .post('/api/auth/register')
    .send({ email: SH_EMAIL, username: SH_USERNAME, password: PASSWORD });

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

describe('Session Hijacking Prevention', () => {
  test('should reject a tampered JWT (signature mismatch)', async () => {
    // Tamper with the payload section of the JWT
    const [header, , sig] = token.split('.');
    const fakePayload = Buffer.from(JSON.stringify({ userId: 999, role: 'admin' })).toString('base64url');
    const tamperedToken = `${header}.${fakePayload}.${sig}`;

    const res = await request(app)
      .get('/api/users/me')
      .set('Authorization', `Bearer ${tamperedToken}`);
    expect(res.status).toBe(403);
  });

  test('should reject a token signed with a different secret', async () => {
    const fakeToken = jwt.sign(
      { userId, email: SH_EMAIL, username: SH_USERNAME, role: 'user' },
      'wrong-secret-key',
      { expiresIn: '15m' }
    );
    const res = await request(app)
      .get('/api/users/me')
      .set('Authorization', `Bearer ${fakeToken}`);
    expect(res.status).toBe(403);
  });

  test('should reject an expired token', async () => {
    const expiredToken = jwt.sign(
      { userId, email: SH_EMAIL, username: SH_USERNAME, role: 'user' },
      process.env.ACCESS_TOKEN_SECRET,
      { expiresIn: '-1s' } // already expired
    );
    const res = await request(app)
      .get('/api/users/me')
      .set('Authorization', `Bearer ${expiredToken}`);
    expect(res.status).toBe(403);
  });

  test('should reject requests with no Authorization header', async () => {
    const res = await request(app).get('/api/users/me');
    expect(res.status).toBe(401);
  });

  test('should reject malformed Authorization header (no Bearer prefix)', async () => {
    const res = await request(app)
      .get('/api/users/me')
      .set('Authorization', token); // missing "Bearer " prefix
    expect(res.status).toBe(401);
  });

  test('refresh endpoint should reject requests without a refresh cookie', async () => {
    const res = await request(app)
      .post('/api/auth/refresh');
    expect(res.status).toBe(401);
  });

  test('access token should contain required fields', () => {
    const decoded = jwt.decode(token);
    expect(decoded).toHaveProperty('userId');
    expect(decoded).toHaveProperty('email');
    expect(decoded).toHaveProperty('username');
    expect(decoded).toHaveProperty('role');
    expect(decoded).toHaveProperty('exp');
    expect(decoded).toHaveProperty('iat');
  });

  test('access token expiry should be ~15 minutes', () => {
    const decoded = jwt.decode(token);
    const lifetimeSeconds = decoded.exp - decoded.iat;
    // 15 minutes = 900 seconds, allow ±10s tolerance
    expect(lifetimeSeconds).toBeGreaterThanOrEqual(890);
    expect(lifetimeSeconds).toBeLessThanOrEqual(910);
  });
});
