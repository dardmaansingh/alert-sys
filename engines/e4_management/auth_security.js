// E4: Authentication & Security Module (Sprint 1 §4.20)
// Salted password hashing (PBKDF2) and Role-Based Access Control (RBAC)

const crypto = require('crypto');

class AuthSecurity {
  static hashPassword(password, salt = null) {
    if (!password || typeof password !== 'string') {
      throw new Error('INVALID_PASSWORD: Password must be a non-empty string');
    }
    const generatedSalt = salt || crypto.randomBytes(16).toString('hex');
    const hash = crypto.pbkdf2Sync(password, generatedSalt, 1000, 64, 'sha512').toString('hex');
    return `${generatedSalt}:${hash}`;
  }

  static verifyPassword(password, storedHash) {
    if (!storedHash || !storedHash.includes(':')) return false;
    const [salt, originalHash] = storedHash.split(':');
    const computedHash = crypto.pbkdf2Sync(password, salt, 1000, 64, 'sha512').toString('hex');
    return crypto.timingSafeEqual(Buffer.from(originalHash), Buffer.from(computedHash));
  }

  static checkPermission(userRole, requiredRole) {
    const roles = {
      ADMIN: ['ADMIN', 'SECURITY'], // Admin can perform both admin and security functions
      SECURITY: ['SECURITY']         // Security analyst can perform monitoring & investigating
    };

    if (!roles[userRole]) {
      throw new Error(`UNAUTHORIZED_ROLE: Unknown role ${userRole}`);
    }

    return roles[userRole].includes(requiredRole);
  }
}

module.exports = { AuthSecurity };
