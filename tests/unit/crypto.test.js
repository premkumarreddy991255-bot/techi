/**
 * Unit Tests – Custom Crypto Module
 * Tests password hashing, verification, and token generation.
 */
require('dotenv').config({ path: require('path').join(__dirname, '../../.env') });

const {
  hashPassword,
  verifyPassword,
  dummyHashCheck,
  generateSecureToken,
  sha256,
  escapeHtml,
} = require('../../server/utils/crypto');

describe('Custom Crypto Module', () => {
  // ── Password Hashing ──
  describe('hashPassword', () => {
    test('should return a hash that is not equal to the plaintext password', async () => {
      const hash = await hashPassword('TestPassword123!');
      expect(hash).toBeDefined();
      expect(hash).not.toBe('TestPassword123!');
    });

    test('should produce different hashes for the same password (salting)', async () => {
      const hash1 = await hashPassword('TestPassword123!');
      const hash2 = await hashPassword('TestPassword123!');
      expect(hash1).not.toBe(hash2);
    });

    test('hash should start with bcrypt identifier $2b$', async () => {
      const hash = await hashPassword('TestPassword123!');
      expect(hash.startsWith('$2b$')).toBe(true);
    });
  });

  // ── Password Verification ──
  describe('verifyPassword', () => {
    test('should return true for a correct password', async () => {
      const password = 'CorrectPassword1!';
      const hash = await hashPassword(password);
      const result = await verifyPassword(password, hash);
      expect(result).toBe(true);
    });

    test('should return false for an incorrect password', async () => {
      const hash = await hashPassword('CorrectPassword1!');
      const result = await verifyPassword('WrongPassword1!', hash);
      expect(result).toBe(false);
    });

    test('should return false for an empty string', async () => {
      const hash = await hashPassword('CorrectPassword1!');
      const result = await verifyPassword('', hash);
      expect(result).toBe(false);
    });
  });

  // ── Dummy Hash Check (timing attack prevention) ──
  describe('dummyHashCheck', () => {
    test('should complete without throwing for any input', async () => {
      await expect(dummyHashCheck('anything')).resolves.not.toThrow();
    });

    test('should take a measurable amount of time (bcrypt running)', async () => {
      const start = Date.now();
      await dummyHashCheck('timing-test');
      const elapsed = Date.now() - start;
      // bcrypt at cost 12 should take at least 100ms
      expect(elapsed).toBeGreaterThan(100);
    });
  });

  // ── Secure Token Generation ──
  describe('generateSecureToken', () => {
    test('should generate a 64-char hex string by default', () => {
      const token = generateSecureToken();
      expect(token).toHaveLength(64); // 32 bytes = 64 hex chars
    });

    test('should generate unique tokens each call', () => {
      const t1 = generateSecureToken();
      const t2 = generateSecureToken();
      expect(t1).not.toBe(t2);
    });
  });

  // ── SHA-256 ──
  describe('sha256', () => {
    test('should return a 64-char hex string', () => {
      const hash = sha256('some-refresh-token');
      expect(hash).toHaveLength(64);
    });

    test('same input should always produce same hash', () => {
      const h1 = sha256('deterministic');
      const h2 = sha256('deterministic');
      expect(h1).toBe(h2);
    });

    test('different inputs should produce different hashes', () => {
      expect(sha256('token-a')).not.toBe(sha256('token-b'));
    });
  });

  // ── HTML Escaping (XSS Prevention) ──
  describe('escapeHtml', () => {
    test('should escape < and >', () => {
      expect(escapeHtml('<script>')).toBe('&lt;script&gt;');
    });

    test('should escape &', () => {
      expect(escapeHtml('a & b')).toBe('a &amp; b');
    });

    test('should escape double quotes', () => {
      expect(escapeHtml('"hello"')).toBe('&quot;hello&quot;');
    });

    test('should escape single quotes', () => {
      expect(escapeHtml("it's")).toBe('it&#039;s');
    });

    test('should not alter safe text', () => {
      expect(escapeHtml('Hello World 123')).toBe('Hello World 123');
    });

    test('full XSS payload should be escaped', () => {
      const payload = '<script>alert("XSS")</script>';
      const escaped = escapeHtml(payload);
      expect(escaped).not.toContain('<script>');
      expect(escaped).toContain('&lt;script&gt;');
    });
  });
});
