/**
 * Unit Tests – Input Validation Module
 */
const {
  isValidEmail,
  isValidUsername,
  isValidPassword,
  isValidTotpToken,
  isValidPostTitle,
  isValidContent,
  isValidSearchQuery,
} = require('../../server/utils/validation');

describe('Validation Module', () => {
  describe('isValidEmail', () => {
    test('accepts valid email', () => expect(isValidEmail('user@example.com')).toBe(true));
    test('rejects missing @', () => expect(isValidEmail('userexample.com')).toBe(false));
    test('rejects empty string', () => expect(isValidEmail('')).toBe(false));
    test('rejects null', () => expect(isValidEmail(null)).toBe(false));
  });

  describe('isValidUsername', () => {
    test('accepts valid username', () => expect(isValidUsername('user_123')).toBe(true));
    test('rejects too short', () => expect(isValidUsername('ab')).toBe(false));
    test('rejects special chars', () => expect(isValidUsername('user!')).toBe(false));
    test('rejects spaces', () => expect(isValidUsername('my user')).toBe(false));
  });

  describe('isValidPassword', () => {
    test('accepts strong password', () => expect(isValidPassword('StrongP@ss1').valid).toBe(true));
    test('rejects too short', () => expect(isValidPassword('Aa1!').valid).toBe(false));
    test('rejects no uppercase', () => expect(isValidPassword('weakpass1!').valid).toBe(false));
    test('rejects no digit', () => expect(isValidPassword('NoDigit!!').valid).toBe(false));
    test('rejects no special char', () => expect(isValidPassword('NoSpecial1').valid).toBe(false));
  });

  describe('isValidTotpToken', () => {
    test('accepts 6-digit token', () => expect(isValidTotpToken('123456')).toBe(true));
    test('rejects letters', () => expect(isValidTotpToken('12345a')).toBe(false));
    test('rejects 5 digits', () => expect(isValidTotpToken('12345')).toBe(false));
    test('rejects 7 digits', () => expect(isValidTotpToken('1234567')).toBe(false));
  });

  describe('isValidSearchQuery', () => {
    test('accepts normal query', () => expect(isValidSearchQuery('node.js tips')).toBe(true));
    test('rejects SQL DROP statement', () => expect(isValidSearchQuery("'; DROP TABLE users; --")).toBe(false));
    test('rejects SELECT injection', () => expect(isValidSearchQuery("' UNION SELECT * FROM users--")).toBe(false));
    test('rejects too long query', () => expect(isValidSearchQuery('a'.repeat(101))).toBe(false));
  });
});
