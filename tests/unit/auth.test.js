/**
 * Unit Tests – JWT Utilities
 */
require('dotenv').config({ path: require('path').join(__dirname, '../../.env') });

const { generateAccessToken, verifyAccessToken } = require('../../server/utils/jwt');

describe('JWT Utilities', () => {
  const payload = { userId: 1, email: 'test@example.com', username: 'testuser', role: 'user' };

  describe('generateAccessToken', () => {
    test('should return a non-empty string', () => {
      const token = generateAccessToken(payload);
      expect(typeof token).toBe('string');
      expect(token.length).toBeGreaterThan(0);
    });

    test('should contain three parts separated by dots (JWT format)', () => {
      const token = generateAccessToken(payload);
      expect(token.split('.')).toHaveLength(3);
    });

    test('should embed the userId in the payload', () => {
      const token = generateAccessToken(payload);
      const decoded = verifyAccessToken(token);
      expect(decoded.userId).toBe(payload.userId);
    });

    test('should embed the role in the payload', () => {
      const token = generateAccessToken(payload);
      const decoded = verifyAccessToken(token);
      expect(decoded.role).toBe('user');
    });
  });

  describe('verifyAccessToken', () => {
    test('should successfully verify a valid token', () => {
      const token = generateAccessToken(payload);
      expect(() => verifyAccessToken(token)).not.toThrow();
    });

    test('should return correct userId from decoded token', () => {
      const token = generateAccessToken(payload);
      const decoded = verifyAccessToken(token);
      expect(decoded.userId).toBe(1);
      expect(decoded.email).toBe('test@example.com');
    });

    test('should throw for a tampered token', () => {
      const token = generateAccessToken(payload);
      const tampered = token.slice(0, -5) + 'XXXXX';
      expect(() => verifyAccessToken(tampered)).toThrow();
    });

    test('should throw for a completely invalid token', () => {
      expect(() => verifyAccessToken('not.a.token')).toThrow();
    });

    test('should throw for an empty string', () => {
      expect(() => verifyAccessToken('')).toThrow();
    });
  });
});
