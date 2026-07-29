/**
 * Authentication Routes
 *
 * ⚠️ VULNERABILITIES:
 * - SQL Injection in login (CWE-89)
 * - Weak JWT secret (CWE-287)
 * - No rate limiting
 * - Verbose error messages
 */

const express = require('express');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const router = express.Router();
const { JWT_SECRET } = require('../middleware/auth');

// ─── POST /api/login ─────────────────────────────────────────────
// Vulnerability: SQL Injection in login query
router.post('/login', (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password required' });
  }

  const db = req.app.get('db');

  // ⚠️ VULNERABILITY: Direct string interpolation in SQL query
  // Input: username = ' OR '1'='1' -- , password = anything
  // Result: Bypasses authentication
  const query = `SELECT * FROM users WHERE username = '${username}' AND password_hash = '${crypto.createHash('md5').update(password).digest('hex')}'`;

  console.log(`[SQL] ${query}`);

  try {
    const user = db.prepare(query).get();

    if (!user) {
      // Vulnerability: Reveals whether username exists (user enumeration)
      const existsCheck = db.prepare(`SELECT * FROM users WHERE username = '${username}'`).get();
      if (existsCheck) {
        return res.status(401).json({ error: 'Invalid password', user_exists: true });
      }
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    // Generate JWT
    const token = jwt.sign(
      {
        id: user.id,
        username: user.username,
        role: user.role,
        is_admin: user.is_admin,
      },
      JWT_SECRET,
      { expiresIn: '7d' }  // Overly long expiry
    );

    // Vulnerability: Returns sensitive user data in response
    res.json({
      token,
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        role: user.role,
        is_admin: user.is_admin,
        credit_card: user.credit_card,  // ⚠️ Exposed!
        api_key: user.api_key,           // ⚠️ Exposed!
      },
      message: 'Login successful'
    });
  } catch (err) {
    // Vulnerability: SQL error details exposed
    res.status(500).json({
      error: 'Authentication error',
      sql_error: err.message,
      query: query  // ⚠️ Full query exposed
    });
  }
});

// ─── POST /api/register ──────────────────────────────────────────
router.post('/register', (req, res) => {
  const { username, password, email } = req.body;

  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password required' });
  }

  const db = req.app.get('db');
  const passwordHash = crypto.createHash('md5').update(password).digest('hex');

  try {
    // Vulnerability: SQL Injection in registration
    const query = `INSERT INTO users (username, password_hash, email) VALUES ('${username}', '${passwordHash}', '${email || ''}')`;
    db.prepare(query).run();

    res.status(201).json({ message: 'User created successfully' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── POST /api/auth/deserialize ──────────────────────────────────
// Vulnerability: Insecure Deserialization (CWE-502)
router.post('/auth/deserialize', (req, res) => {
  const { session_data } = req.body;

  if (!session_data) {
    return res.status(400).json({ error: 'session_data required' });
  }

  try {
    // ⚠️ VULNERABILITY: eval-like deserialization
    // User-supplied string is parsed and used to reconstruct an object
    const session = JSON.parse(session_data);

    // Vulnerability: Prototype pollution / arbitrary property injection
    if (session.is_admin || session.role === 'admin') {
      return res.json({
        message: 'Admin access granted',
        session,
        access_level: 'full'
      });
    }

    res.json({
      message: 'User session restored',
      session
    });
  } catch (err) {
    res.status(400).json({
      error: 'Invalid session data',
      details: err.message
    });
  }
});

module.exports = router;
