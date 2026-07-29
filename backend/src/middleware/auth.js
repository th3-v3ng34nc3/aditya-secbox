/**
 * Authentication Middleware
 *
 * ⚠️ VULNERABILITY: Broken Authentication (CWE-287)
 * - Weak JWT secret (also hardcoded in credentials.js)
 * - No token expiry validation
 * - Admin check easily bypassable
 */

const jwt = require('jsonwebtoken');
const credentials = require('../config/credentials');

// Weak JWT secret - also used for token verification
const JWT_SECRET = credentials.jwt.secret;

/**
 * Authenticate request using JWT Bearer token.
 * Vulnerability: Uses weak secret, no expiry check, no audience validation
 */
function authenticate(req, res, next) {
  const authHeader = req.headers.authorization;

  if (!authHeader) {
    return res.status(401).json({ error: 'Authentication required' });
  }

  const token = authHeader.startsWith('Bearer ')
    ? authHeader.slice(7)
    : authHeader;

  try {
    // Vulnerability: No options passed - doesn't validate expiry, audience, issuer
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    // Vulnerability: Reveals verification error details
    res.status(401).json({
      error: 'Invalid token',
      details: err.message,  // Exposes internals
      token: token           // Returns the token in error response
    });
  }
}

/**
 * Admin authorization check.
 * Vulnerability: Easy to forge with known weak secret
 */
function requireAdmin(req, res, next) {
  if (!req.user) {
    return res.status(401).json({ error: 'Authentication required' });
  }

  // Vulnerability: Only checks a simple flag that can be manipulated in token
  if (!req.user.is_admin && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Admin access required' });
  }

  next();
}

module.exports = { authenticate, requireAdmin, JWT_SECRET };
