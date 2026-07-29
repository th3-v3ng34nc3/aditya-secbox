/**
 * SecBox - intentionally vulnerable demo application
 * ====================================================
 * WARNING: This application contains intentional security vulnerabilities
 * for DEMONSTRATION PURPOSES ONLY. Do not deploy in production.
 *
 * Copyright © 2026 th3-v3ng34nc3 (Aditya Raj)
 */

const express = require('express');
const cors = require('cors');
const morgan = require('morgan');
const path = require('path');
const { initDb } = require('./db/database');
const { seedDatabase } = require('./seed');

// Import routes
const authRoutes = require('./routes/auth');
const userRoutes = require('./routes/users');
const orderRoutes = require('./routes/orders');
const commentRoutes = require('./routes/comments');
const searchRoutes = require('./routes/search');
const adminRoutes = require('./routes/admin');
const proxyRoutes = require('./routes/proxy');
const configRoutes = require('./routes/config');

const app = express();
const PORT = process.env.PORT || 3000;

// ─── Middleware ──────────────────────────────────────────────────
// CORS Misconfiguration: Allows all origins
app.use(cors({
  origin: '*',
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-Admin-Token']
}));

// Body parsers
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Verbose logging - exposes request details in production
app.use(morgan('dev'));

// ─── Async Server Start ─────────────────────────────────────────
async function startServer() {
  try {
    // ─── Database Init (async) ─────────────────────────────────────
    const db = await initDb();
    app.set('db', db);

    // Seed the database on first run
    try {
      seedDatabase(db);
      console.log('[SecBox] Database seeded successfully');
    } catch (err) {
      console.error('[SecBox] Seed error:', err.message);
    }

    // ─── Error Handling Middleware ─────────────────────────────────
    // Vulnerability: Stack traces exposed in error responses
    app.use((err, req, res, _next) => {
      console.error(`[Error] ${err.stack || err.message}`);
      res.status(500).json({
        error: 'Internal Server Error',
        // Vulnerability: Full stack trace exposed
        stack: err.stack,
        message: err.message,
        details: {
          method: req.method,
          path: req.path,
          query: req.query,
          body: req.body
        }
      });
    });

    // ─── Routes ────────────────────────────────────────────────────
    app.use('/api', authRoutes);
    app.use('/api/users', userRoutes);
    app.use('/api/orders', orderRoutes);
    app.use('/api/comments', commentRoutes);
    app.use('/api/search', searchRoutes);
    app.use('/api/admin', adminRoutes);
    app.use('/api/proxy', proxyRoutes);
    app.use('/api/config', configRoutes);

    // ─── Health Check ──────────────────────────────────────────────
    // Vulnerability: Reveals system information
    app.get('/api/health', (req, res) => {
      const os = require('os');
      const db = req.app.get('db');
      let dbStatus = 'unknown';
      try {
        const count = db ? db.prepare('SELECT COUNT(*) as c FROM users').get() : { c: null };
        dbStatus = count && count.c !== undefined && count.c !== null ? `connected (${count.c} users)` : 'empty';
      } catch (e) {
        dbStatus = 'error: ' + e.message;
      }
      res.json({
        status: 'ok',
        version: process.version,
        platform: process.platform,
        arch: process.arch,
        hostname: os.hostname(),
        uptime: os.uptime(),
        database: dbStatus,
        memory: {
          free: os.freemem(),
          total: os.totalmem()
        },
        // Vulnerability: Environment variables exposed (including secrets)
        env: {
          NODE_ENV: process.env.NODE_ENV,
          JWT_SECRET: process.env.JWT_SECRET || 'not-set',
          DB_PATH: process.env.DB_PATH || 'not-set',
          AWS_ACCESS_KEY_ID: process.env.AWS_ACCESS_KEY_ID || 'not-set'
        }
      });
    });

    // ─── Static Files (for GitHub Pages fallback) ──────────────────
    app.use(express.static(path.join(__dirname, '../../frontend')));

    // ─── Start Server ──────────────────────────────────────────────
    app.listen(PORT, '0.0.0.0', () => {
      console.log(`\n  🚀 SecBox API Server`);
      console.log(`  ─────────────────────`);
      console.log(`  Local:   http://0.0.0.0:${PORT}`);
      console.log(`  Health:  http://0.0.0.0:${PORT}/api/health`);
      console.log(`  API:     http://0.0.0.0:${PORT}/api`);
      console.log(`  ─────────────────────`);
      console.log(`  ⚠️  This server contains intentional vulnerabilities`);
      console.log(`  ⚠️  DO NOT deploy in production\n`);
    });
  } catch (err) {
    console.error('[SecBox] Failed to start:', err);
    process.exit(1);
  }
}

startServer();

module.exports = app;
