/**
 * Security Tests – SQL Injection (dedicated)
 * Verifies parameterized queries prevent SQL injection across all vulnerable inputs.
 */
require('dotenv').config({ path: require('path').join(__dirname, '../../.env') });

const request = require('supertest');
const app = require('../../server/app');
const db = require('../../server/config/database');

afterAll(async () => { await db.pool.end(); });

const sqlPayloads = [
  "'; DROP TABLE users; --",
  "' OR '1'='1",
  "' UNION SELECT password_hash FROM users --",
  "1; SELECT * FROM users --",
  "' OR 1=1 --",
  '" OR ""="',
  "admin'--",
];

describe('SQL Injection Prevention – Search Endpoint', () => {
  sqlPayloads.forEach((payload) => {
    test(`should reject payload: ${payload.slice(0, 30)}`, async () => {
      const res = await request(app)
        .get(`/api/posts/search?q=${encodeURIComponent(payload)}`);
      expect(res.status).toBe(400);
    });
  });

  test('users table must still exist after all injection attempts', async () => {
    const result = await db.query('SELECT COUNT(*) FROM users');
    expect(parseInt(result.rows[0].count)).toBeGreaterThanOrEqual(0);
  });

  test('posts table must still exist after all injection attempts', async () => {
    const result = await db.query('SELECT COUNT(*) FROM posts');
    expect(parseInt(result.rows[0].count)).toBeGreaterThanOrEqual(0);
  });
});

describe('SQL Injection Prevention – Login Endpoint', () => {
  sqlPayloads.forEach((payload) => {
    test(`should not crash or expose data for payload in email field`, async () => {
      const res = await request(app)
        .post('/api/auth/login')
        .send({ email: payload, password: 'any' });
      // Must be 400 (validation) or 401 (bad creds) – never 200 or 500
      expect([400, 401, 429]).toContain(res.status);
    });
  });
});

describe('SQL Injection Prevention – Register Endpoint', () => {
  test('should safely handle SQL in username field', async () => {
    const res = await request(app)
      .post('/api/auth/register')
      .send({ email: 'safe@example.com', username: "' OR 1=1 --", password: 'Test@1234' });
    // Username validation should reject this (invalid chars)
    expect([400, 409, 429]).toContain(res.status);
  });
});
