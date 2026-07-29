/**
 * Database seed - populates the database with demo data
 */

function seedDatabase(db) {
  // Check if already seeded
  const count = db.prepare('SELECT COUNT(*) as c FROM users').get();
  if (count && count.c > 0) return;

  // ─── Users ──────────────────────────────────────────────────────
  // Password for all users: "password123" (MD5 hash for vulnerable demo)
  const users = [
    { username: 'admin', password_hash: '482c811da5d5b4bc6d497ffa98491e38', email: 'admin@secbox.demo', role: 'admin', credit_card: '4111-1111-1111-1111', api_key: 'sk-live-3f8a2b1c9d7e4f5a6b3c2d1e0f9a8b7c', is_admin: 1 },
    { username: 'alice', password_hash: '482c811da5d5b4bc6d497ffa98491e38', email: 'alice@secbox.demo', role: 'user', credit_card: '5500-0000-0000-0004', api_key: 'sk-live-a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6', is_admin: 0 },
    { username: 'bob', password_hash: '482c811da5d5b4bc6d497ffa98491e38', email: 'bob@secbox.demo', role: 'user', credit_card: '3400-000000-00009', api_key: 'sk-live-9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c', is_admin: 0 },
    { username: 'charlie', password_hash: '482c811da5d5b4bc6d497ffa98491e38', email: 'charlie@secbox.demo', role: 'premium', credit_card: '6011-0000-0000-0004', api_key: 'sk-live-1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d', is_admin: 0 },
  ];

  for (const user of users) {
    db.run(
      'INSERT INTO users (username, password_hash, email, role, credit_card, api_key, is_admin) VALUES (?, ?, ?, ?, ?, ?, ?)',
      [user.username, user.password_hash, user.email, user.role, user.credit_card, user.api_key, user.is_admin]
    );
  }

  // ─── Orders ─────────────────────────────────────────────────────
  const orders = [
    { user_id: 1, product: 'Enterprise License v4', amount: 49999.99, status: 'completed' },
    { user_id: 1, product: 'Premium Support - 12mo', amount: 12000.00, status: 'active' },
    { user_id: 2, product: 'Team License (5 seats)', amount: 2500.00, status: 'completed' },
    { user_id: 2, product: 'Cloud Storage Add-on 1TB', amount: 999.99, status: 'pending' },
    { user_id: 3, product: 'Basic License', amount: 499.00, status: 'completed' },
    { user_id: 3, product: 'API Access Pack', amount: 1499.00, status: 'completed' },
    { user_id: 4, product: 'Premium License', amount: 9999.00, status: 'active' },
    { user_id: 4, product: 'Security Audit Add-on', amount: 3500.00, status: 'pending' },
  ];

  for (const order of orders) {
    db.run(
      'INSERT INTO orders (user_id, product, amount, status) VALUES (?, ?, ?, ?)',
      [order.user_id, order.product, order.amount, order.status]
    );
  }

  // ─── Products ───────────────────────────────────────────────────
  const products = [
    { name: 'SecBox Enterprise', description: 'Complete security posture management platform', price: 49999.99, category: 'software' },
    { name: 'Cloud Scanner Pro', description: 'Automated cloud infrastructure scanning', price: 14999.99, category: 'software' },
    { name: 'Container Security Suite', description: 'Container image vulnerability scanning', price: 9999.99, category: 'software' },
    { name: 'API Security Gateway', description: 'API request validation and threat detection', price: 7999.99, category: 'hardware' },
    { name: 'Security Training', description: 'On-site security awareness training', price: 5000.00, category: 'service' },
    { name: 'Penetration Testing', description: 'Full-scope penetration test (5 days)', price: 25000.00, category: 'service' },
  ];

  for (const product of products) {
    db.run(
      'INSERT INTO products (name, description, price, category) VALUES (?, ?, ?, ?)',
      [product.name, product.description, product.price, product.category]
    );
  }

  // ─── Comments (pre-populated XSS vector) ────────────────────────
  const comments = [
    { username: 'admin', text: 'Welcome to SecBox! This is our security demo platform.' },
    { username: 'alice', text: 'Great platform for testing security tools!' },
    { username: 'bob', text: '<script>alert("XSS_DEMO")</script>This was here when I arrived...' },
  ];

  for (const comment of comments) {
    db.run(
      'INSERT INTO comments (username, text) VALUES (?, ?)',
      [comment.username, comment.text]
    );
  }

  // ─── Secrets Config (leaked credentials) ────────────────────────
  const secrets = [
    { key: 'stripe_api_key', value: 'sk_live_51H3h8kJAbc1234DefGhIjKlMnOpQrStUvWxYz', description: 'Stripe payment API key' },
    { key: 'internal_api_url', value: 'http://10.0.0.1/internal/admin', description: 'Internal admin API URL' },
    { key: 'db_backup_password', value: 'P@ssw0rd_Backup_2024!', description: 'Database backup encryption password' },
  ];

  for (const s of secrets) {
    db.run(
      'INSERT INTO secrets_config (key, value, description) VALUES (?, ?, ?)',
      [s.key, s.value, s.description]
    );
  }

  // ─── Audit Log ──────────────────────────────────────────────────
  const auditEntries = [
    { user_id: 1, action: 'LOGIN', details: 'Admin login from 192.168.1.100', ip_address: '192.168.1.100' },
    { user_id: 1, action: 'CONFIG_UPDATE', details: 'Updated system configuration', ip_address: '192.168.1.100' },
    { user_id: 2, action: 'LOGIN', details: 'User login from 10.0.0.25', ip_address: '10.0.0.25' },
  ];

  for (const a of auditEntries) {
    db.run(
      'INSERT INTO audit_log (user_id, action, details, ip_address) VALUES (?, ?, ?, ?)',
      [a.user_id, a.action, a.details, a.ip_address]
    );
  }

  console.log('[Seed] Database seeded with demo data');
}

module.exports = { seedDatabase };
