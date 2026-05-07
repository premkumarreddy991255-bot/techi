/**
 * Integration Tests – Authentication Flow
 * Tests the full register → login → TOTP → refresh → logout cycle.
 *
 * NOTE: These tests run against a real PostgreSQL database (test isolation via unique emails).
 */
require('dotenv').config({ path: require('path').join(__dirname, '../../.env') });

const request = require('supertest');
const app = require('../../server/app');
const db = require('../../server/config/database');

// Unique email per test run to avoid conflicts
const TEST_EMAIL = `int_test_${Date.now()}@example.com`;
const TEST_USERNAME = `intuser${Date.now()}`;
const TEST_PASSWORD = 'IntegTest@99';

let registeredUserId = null;
let accessToken = null;
let totpSecret = null;

afterAll(async () => {
  // Clean up test user – delete logs first to avoid FK constraint
  if (registeredUserId) {
    await db.query('DELETE FROM security_logs WHERE user_id = $1', [registeredUserId]);
    await db.query('DELETE FROM refresh_tokens WHERE user_id = $1', [registeredUserId]);
    await db.query('DELETE FROM users WHERE id = $1', [registeredUserId]);
  }
  await db.pool.end();
});

// ── Helper: Generate a valid TOTP code from secret ──
function generateTotpCode(secret) {
  const speakeasy = require('speakeasy');
  return speakeasy.totp({ secret, encoding: 'base32' });
}

// ─────────────────────────────────────────────
// REGISTRATION
// ─────────────────────────────────────────────
describe('POST /api/auth/register', () => {
  test('should reject missing fields', async () => {
    const res = await request(app)
      .post('/api/auth/register')
      .send({ email: TEST_EMAIL });
    expect(res.status).toBe(400);
    expect(res.body).toHaveProperty('error');
  });

  test('should reject invalid email format', async () => {
    const res = await request(app)
      .post('/api/auth/register')
      .send({ email: 'not-an-email', username: TEST_USERNAME, password: TEST_PASSWORD });
    expect(res.status).toBe(400);
  });

  test('should reject weak password', async () => {
    const res = await request(app)
      .post('/api/auth/register')
      .send({ email: TEST_EMAIL, username: TEST_USERNAME, password: 'weak' });
    expect(res.status).toBe(400);
  });

  test('should successfully register a new user', async () => {
    const res = await request(app)
      .post('/api/auth/register')
      .send({ email: TEST_EMAIL, username: TEST_USERNAME, password: TEST_PASSWORD });

    expect(res.status).toBe(201);
    expect(res.body).toHaveProperty('user');
    expect(res.body).toHaveProperty('qrCode');
    expect(res.body).toHaveProperty('totpSecret');
    expect(res.body.user.email).toBe(TEST_EMAIL);
    expect(res.body.user).not.toHaveProperty('password_hash');
    expect(res.body.user).not.toHaveProperty('totp_secret');

    registeredUserId = res.body.user.id;
    totpSecret = res.body.totpSecret;
  });

  test('should reject duplicate registration with a generic message', async () => {
    const res = await request(app)
      .post('/api/auth/register')
      .send({ email: TEST_EMAIL, username: TEST_USERNAME, password: TEST_PASSWORD });

    expect(res.status).toBe(409);
    // Must NOT say "email already exists" (account enumeration prevention)
    expect(res.body.error).not.toMatch(/email already/i);
    expect(res.body.error).not.toMatch(/username already/i);
  });
});

// ─────────────────────────────────────────────
// LOGIN – STEP 1
// ─────────────────────────────────────────────
describe('POST /api/auth/login', () => {
  test('should return generic error for wrong password', async () => {
    const res = await request(app)
      .post('/api/auth/login')
      .set('X-Forwarded-For', `10.1.${Date.now() % 255}.1`)
      .send({ email: TEST_EMAIL, password: 'WrongPass@1' });

    expect(res.status).toBe(401);
    expect(res.body.error).toBe('Invalid email or password.');
  });

  test('should return same generic error for non-existent email', async () => {
    const res = await request(app)
      .post('/api/auth/login')
      .set('X-Forwarded-For', `10.2.${Date.now() % 255}.1`)
      .send({ email: 'nobody@nowhere.com', password: 'AnyPass@1' });

    expect(res.status).toBe(401);
    // Same message as wrong password – prevents account enumeration
    expect(res.body.error).toBe('Invalid email or password.');
  });

  test('should succeed with correct credentials and request TOTP', async () => {
    const res = await request(app)
      .post('/api/auth/login')
      .set('X-Forwarded-For', `10.3.${Date.now() % 255}.1`)
      .send({ email: TEST_EMAIL, password: TEST_PASSWORD });

    expect(res.status).toBe(200);
    expect(res.body).toHaveProperty('preAuthToken');
    expect(res.body).toHaveProperty('userId');
    expect(res.body.message).toMatch(/2FA/i);
  });
});

// ─────────────────────────────────────────────
// LOGIN – STEP 2 (TOTP)
// ─────────────────────────────────────────────
describe('POST /api/auth/verify-totp', () => {
  test('should reject invalid TOTP format', async () => {
    const res = await request(app)
      .post('/api/auth/verify-totp')
      .send({ userId: registeredUserId, totpToken: 'abc' });
    expect(res.status).toBe(400);
  });

  test('should reject wrong TOTP code', async () => {
    const res = await request(app)
      .post('/api/auth/verify-totp')
      .send({ userId: registeredUserId, totpToken: '000000' });
    expect(res.status).toBe(401);
  });

  test('should succeed with correct TOTP and return access token', async () => {
    const code = generateTotpCode(totpSecret);
    const res = await request(app)
      .post('/api/auth/verify-totp')
      .send({ userId: registeredUserId, totpToken: code });

    expect(res.status).toBe(200);
    expect(res.body).toHaveProperty('accessToken');
    expect(res.body.user).toHaveProperty('username');
    expect(res.body.user).not.toHaveProperty('password_hash');
    expect(res.body.user).not.toHaveProperty('totp_secret');

    accessToken = res.body.accessToken;
  });
});

// ─────────────────────────────────────────────
// PROTECTED ROUTE ACCESS
// ─────────────────────────────────────────────
describe('Protected Routes', () => {
  test('should reject requests with no token', async () => {
    const res = await request(app).get('/api/users/me');
    expect(res.status).toBe(401);
  });

  test('should reject requests with a malformed token', async () => {
    const res = await request(app)
      .get('/api/users/me')
      .set('Authorization', 'Bearer invalid.token.here');
    expect(res.status).toBe(403);
  });

  test('should allow access with a valid token', async () => {
    const res = await request(app)
      .get('/api/users/me')
      .set('Authorization', `Bearer ${accessToken}`);
    expect(res.status).toBe(200);
    expect(res.body.user).toHaveProperty('username');
    // Sensitive fields must not be present
    expect(res.body.user).not.toHaveProperty('password_hash');
    expect(res.body.user).not.toHaveProperty('totp_secret');
  });
});

// ─────────────────────────────────────────────
// LOGOUT
// ─────────────────────────────────────────────
describe('POST /api/auth/logout', () => {
  test('should successfully log out', async () => {
    const res = await request(app)
      .post('/api/auth/logout')
      .set('Authorization', `Bearer ${accessToken}`);
    expect(res.status).toBe(200);
    expect(res.body.message).toMatch(/logged out/i);
  });
});
