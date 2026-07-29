/**
 * Comments Routes
 *
 * ⚠️ VULNERABILITIES:
 * - Stored XSS (CWE-79): Comment text stored and rendered without sanitization
 * - SQL Injection (CWE-89): Direct query interpolation in comment text
 */

const express = require('express');
const router = express.Router();
const { authenticate } = require('../middleware/auth');

// ─── GET /api/comments ───────────────────────────────────────────
// Returns all comments - no sanitization of stored content
router.get('/', (req, res) => {
  const db = req.app.get('db');

  try {
    const comments = db.prepare('SELECT * FROM comments ORDER BY created_at DESC').all();

    // ⚠️ VULNERABILITY: Comments are returned as-is without sanitization
    // When rendered by frontend, stored XSS payloads execute
    res.json({
      count: comments.length,
      comments: comments.map(c => ({
        id: c.id,
        username: c.username,
        // Returned raw - XSS payloads preserved
        text: c.text,
        created_at: c.created_at
      }))
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── POST /api/comments ──────────────────────────────────────────
// Creates a new comment
// ⚠️ VULNERABILITY: No input sanitization, stored XSS
router.post('/', (req, res) => {
  const { username, text } = req.body;

  if (!username || !text) {
    return res.status(400).json({ error: 'Username and text required' });
  }

  const db = req.app.get('db');

  // ⚠️ VULNERABILITY: Text is stored directly without sanitization
  // <script>alert('XSS')</script> will be stored and executed
  try {
    const result = db.prepare(
      'INSERT INTO comments (username, text) VALUES (?, ?)'
    ).run(username, text);

    res.status(201).json({
      id: result.lastInsertRowid,
      username,
      text,  // Returns unsanitized text
      created_at: new Date().toISOString(),
      warning: 'Comment stored successfully'
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── DELETE /api/comments/:id ────────────────────────────────────
// Vulnerability: No authentication required to delete comments
router.delete('/:id', (req, res) => {
  const db = req.app.get('db');

  try {
    const result = db.prepare('DELETE FROM comments WHERE id = ?').run(req.params.id);
    res.json({ deleted: result.changes > 0 });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;
