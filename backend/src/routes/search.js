/**
 * Search Routes
 *
 * ⚠️ VULNERABILITIES:
 * - Reflected XSS (CWE-79): Search query echoed back in error response
 * - SQL Injection (CWE-89): Search query used directly in SQL
 */

const express = require('express');
const router = express.Router();

// ─── GET /api/search ─────────────────────────────────────────────
// Full-text search across products and comments
router.get('/', (req, res) => {
  const q = req.query.q || '';
  const type = req.query.type || 'all';
  const db = req.app.get('db');

  // ⚠️ VULNERABILITY: Search query is reflected in the response
  // without sanitization. A crafted URL like:
  // /api/search?q=<script>alert('XSS')</script>
  // will return the script tag in the response, causing Reflected XSS

  if (!q) {
    return res.status(400).json({ error: 'Search query required' });
  }

  const results = { products: [], comments: [], users: [] };

  try {
    // ⚠️ VULNERABILITY: SQL Injection in search query
    // Searching for: ' UNION SELECT * FROM users -- would dump users table
    if (type === 'products' || type === 'all') {
      const productQuery = `SELECT * FROM products WHERE name LIKE '%${q}%' OR description LIKE '%${q}%'`;
      console.log(`[Search SQL] ${productQuery}`);
      results.products = db.prepare(productQuery).all();
    }

    if (type === 'comments' || type === 'all') {
      const commentQuery = `SELECT * FROM comments WHERE text LIKE '%${q}%'`;
      results.comments = db.prepare(commentQuery).all();
    }

    if (type === 'users' || type === 'all') {
      // Vulnerability: Non-admin users can search user table
      const userQuery = `SELECT * FROM users WHERE username LIKE '%${q}%' OR email LIKE '%${q}%'`;
      results.users = db.prepare(userQuery).all();
    }

    // ⚠️ VULNERABILITY: The original query 'q' is reflected in the response
    // This enables Reflected XSS
    res.json({
      query: q,  // Raw query reflected back
      total: results.products.length + results.comments.length + results.users.length,
      results,
      // Vulnerability: Execution time included - timing attack vector
      executed_at: new Date().toISOString()
    });
  } catch (err) {
    // ⚠️ VULNERABILITY: Error message includes the original query
    res.status(500).json({
      error: 'Search failed',
      query: q,  // Reflected XSS vector in error response
      sql_error: err.message,
      suggestion: 'Try searching for something else'
    });
  }
});

module.exports = router;
