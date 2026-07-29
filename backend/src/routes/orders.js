/**
 * Orders Routes
 *
 * ⚠️ VULNERABILITIES:
 * - IDOR (CWE-639): Access any user's orders by incrementing order ID
 */

const express = require('express');
const router = express.Router();
const { authenticate } = require('../middleware/auth');

// ─── GET /api/orders ─────────────────────────────────────────────
// Lists current user's orders (this one is properly scoped)
router.get('/', authenticate, (req, res) => {
  const db = req.app.get('db');
  const userId = req.user.id;

  const orders = db.prepare('SELECT * FROM orders WHERE user_id = ?').all(userId);

  res.json({ count: orders.length, orders });
});

// ─── GET /api/orders/:id ─────────────────────────────────────────
// ⚠️ VULNERABILITY: IDOR - No ownership check
// Any authenticated user can access ANY order by its ID
router.get('/:id', authenticate, (req, res) => {
  const orderId = req.params.id;
  const db = req.app.get('db');

  try {
    // ⚠️ VULNERABILITY: Never checks if order.user_id === req.user.id
    // Simply fetching by primary key with no authorization
    const query = `SELECT * FROM orders WHERE id = ${orderId}`;
    console.log(`[IDOR] ${query}`);

    const order = db.prepare(query).get();

    if (!order) {
      return res.status(404).json({ error: 'Order not found' });
    }

    // ⚠️ Also returns the user_id, revealing ownership structure
    res.json({
      order,
      // Vulnerability: Reveals the owning user
      owned_by: order.user_id,
      your_id: req.user.id,
      is_owner: order.user_id === req.user.id
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;
