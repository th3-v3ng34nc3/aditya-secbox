/**
 * User Routes
 *
 * ⚠️ VULNERABILITIES:
 * - IDOR (CWE-639): Access any user's data by ID
 * - Mass Assignment (CWE-915): Update arbitrary user fields
 * - SQL Injection (CWE-89): Direct query interpolation
 */

const express = require('express');
const router = express.Router();
const { authenticate } = require('../middleware/auth');

// ─── GET /api/users/:id ──────────────────────────────────────────
// Vulnerability: IDOR - No authorization check, access any user by ID
router.get('/:id', authenticate, (req, res) => {
  const userId = req.params.id;
  const db = req.app.get('db');

  try {
    // ⚠️ VULNERABILITY: No check that req.user.id === userId
    // Any authenticated user can access any other user's data
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);

    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    // ⚠️ VULNERABILITY: Returns ALL fields including sensitive ones
    res.json({
      id: user.id,
      username: user.username,
      email: user.email,
      role: user.role,
      is_admin: user.is_admin,
      credit_card: user.credit_card,
      api_key: user.api_key,
      created_at: user.created_at
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── PUT /api/users/profile ─────────────────────────────────────
// Vulnerability: Mass Assignment - update arbitrary fields
router.put('/profile', authenticate, (req, res) => {
  const db = req.app.get('db');
  const userId = req.user.id;

  // ⚠️ VULNERABILITY: Entire request body is used without filtering
  // A user could set: { "is_admin": 1, "role": "admin" }
  // or even: { "credit_card": "4111-1111-1111-1111" }
  const updates = req.body;

  // Build dynamic update query from all provided fields
  const setClauses = Object.keys(updates)
    .map(key => `${key} = '${updates[key]}'`)
    .join(', ');

  try {
    const query = `UPDATE users SET ${setClauses} WHERE id = ${userId}`;
    console.log(`[Mass Assignment] ${query}`);
    db.prepare(query).run();

    res.json({
      message: 'Profile updated',
      updated_fields: Object.keys(updates),
      note: 'All provided fields were accepted without validation'
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── GET /api/users ──────────────────────────────────────────────
// Vulnerability: Exposes list of all users (admin should be required)
router.get('/', authenticate, (req, res) => {
  const db = req.app.get('db');

  // Vulnerability: Lists all users with sensitive data
  const users = db.prepare('SELECT id, username, email, role, is_admin, credit_card FROM users').all();

  res.json({
    count: users.length,
    users
  });
});

// ─── GET /api/users/search?q= ────────────────────────────────────
// Vulnerability: SQL Injection in search
router.get('/search', authenticate, (req, res) => {
  const q = req.query.q || '';
  const db = req.app.get('db');

  try {
    // Vulnerability: Direct interpolation
    const users = db.prepare(`SELECT * FROM users WHERE username LIKE '%${q}%'`).all();
    res.json({ results: users });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;
