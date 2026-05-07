/**
 * Security Tests – SQL Injection, XSS, CSRF
 */
require('dotenv').config({ path: require('path').join(__dirname, '../../.env') });

const request = require('supertest');
const app = require('../../server/app');
const db = require('../../server/config/database');

afterAll(async () => { await db.pool.end(); });

describe('SQL Injection Prevention', () => {
  test('should reject malicious search input', async () => {
    const res = await request(app)
      .get("/api/posts/search?q='; DROP TABLE users; --");
    expect(res.status).toBe(400);
  });

  test('should reject UNION-based injection in search', async () => {
    const res = await request(app)
      .get("/api/posts/search?q=' UNION SELECT * FROM users--");
    expect(res.status).toBe(400);
  });

  test('users table should still exist after injection attempts', async () => {
    const result = await db.query('SELECT COUNT(*) FROM users');
    expect(parseInt(result.rows[0].count)).toBeGreaterThanOrEqual(0);
  });
});

describe('XSS Prevention', () => {
  test('escapeHtml should neutralize script tags', () => {
    const { escapeHtml } = require('../../server/utils/crypto');
    const payload = '<script>alert("xss")</script>';
    const escaped = escapeHtml(payload);
    expect(escaped).not.toContain('<script>');
    expect(escaped).toContain('&lt;script&gt;');
  });

  test('escapeHtml should neutralize img onerror payloads', () => {
    const { escapeHtml } = require('../../server/utils/crypto');
    const payload = '<img src=x onerror=alert(1)>';
    const escaped = escapeHtml(payload);
    expect(escaped).not.toContain('<img');
  });
});

describe('CSRF Protection', () => {
  test('should reject POST /api/posts without CSRF token', async () => {
    // Attempt to create a post without a valid auth token or CSRF token
    const res = await request(app)
      .post('/api/posts')
      .send({ title: 'Test', content: 'Content' });
    // Should be 401 (no auth) or 403 (CSRF fail) – both are acceptable rejections
    expect([401, 403]).toContain(res.status);
  });

  test('should reject DELETE /api/posts/:id without CSRF token', async () => {
    const res = await request(app)
      .delete('/api/posts/1');
    expect([401, 403]).toContain(res.status);
  });
});

describe('Rate Limiting (Account Enumeration)', () => {
  test('should respond with 429 after 5 failed login attempts', async () => {
    let lastStatus;
    for (let i = 0; i < 6; i++) {
      const res = await request(app)
        .post('/api/auth/login')
        .set('X-Forwarded-For', '10.0.0.99')
        .send({ email: 'test@example.com', password: 'WrongPass1!' });
      lastStatus = res.status;
    }
    expect(lastStatus).toBe(429);
  }, 30000);
});
