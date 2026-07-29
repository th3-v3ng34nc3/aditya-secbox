/**
 * Admin Routes
 *
 * ⚠️ VULNERABILITIES:
 * - Command Injection (CWE-78): exec() with unsanitized user input
 * - Directory Traversal (CWE-22): File read without path sanitization
 * - Insecure Deserialization (CWE-502): User input parsed as JavaScript
 * - Broken Access Control: Admin endpoints accessible with weak auth
 */

const express = require('express');
const { exec } = require('child_process');
const fs = require('fs');
const path = require('path');
const router = express.Router();
const { authenticate, requireAdmin, JWT_SECRET } = require('../middleware/auth');

// ─── POST /api/admin/ping ────────────────────────────────────────
// ⚠️ VULNERABILITY: Command Injection
// User-supplied hostname passed directly to exec()
router.post('/ping', authenticate, requireAdmin, (req, res) => {
  const { hostname } = req.body;

  if (!hostname) {
    return res.status(400).json({ error: 'Hostname required' });
  }

  // ⚠️ VULNERABILITY: Direct command execution with user input
  // Input: ; cat /etc/passwd ;  would execute arbitrary commands
  const command = `ping -c 4 ${hostname}`;

  console.log(`[CMD] ${command}`);

  exec(command, { timeout: 5000 }, (error, stdout, stderr) => {
    if (error) {
      return res.status(500).json({
        error: 'Ping failed',
        command,
        stderr: stderr || error.message
      });
    }

    // ⚠️ VULNERABILITY: Full command output returned
    res.json({
      command,
      hostname,
      output: stdout,
      raw: {
        stdout,
        stderr
      }
    });
  });
});

// ─── POST /api/admin/read-file ───────────────────────────────────
// ⚠️ VULNERABILITY: Directory Traversal
// User-supplied filename not sanitized for path traversal
router.post('/read-file', authenticate, requireAdmin, (req, res) => {
  const { filename } = req.body;

  if (!filename) {
    return res.status(400).json({ error: 'Filename required' });
  }

  try {
    // ⚠️ VULNERABILITY: No path sanitization
    // Input: ../../../etc/passwd  would read system files
    // Input: ../data/secbox.db   would read the database
    const filePath = filename;

    console.log(`[FILE] Reading: ${filePath}`);

    const content = fs.readFileSync(filePath, 'utf-8');

    res.json({
      filename,
      size: content.length,
      content
    });
  } catch (err) {
    res.status(500).json({
      error: 'File read failed',
      filename,
      details: err.message
    });
  }
});

// ─── GET /api/admin/logs ─────────────────────────────────────────
// Vulnerability: Exposes application logs with sensitive data
router.get('/logs', authenticate, requireAdmin, (req, res) => {
  const logPath = path.join(__dirname, '..', '..', 'logs', 'app.log');

  try {
    if (fs.existsSync(logPath)) {
      const logs = fs.readFileSync(logPath, 'utf-8');
      res.json({ logs, path: logPath });
    } else {
      res.json({
        logs: 'No log file found',
        // Vulnerability: Exposes filesystem structure
        check_path: logPath,
        cwd: process.cwd()
      });
    }
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── POST /api/admin/eval ────────────────────────────────────────
// ⚠️ VULNERABILITY: Remote Code Execution via eval()
// This endpoint evaluates arbitrary JavaScript code
router.post('/eval', authenticate, requireAdmin, (req, res) => {
  const { code } = req.body;

  if (!code) {
    return res.status(400).json({ error: 'Code required' });
  }

  try {
    // ⚠️ VULNERABILITY: Direct eval of user-supplied code
    // Any JavaScript can be executed in the server context
    const result = eval(code);
    res.json({ code, result });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── GET /api/admin/reset-demo ───────────────────────────────────
// Vulnerability: No authentication - anyone can reset the demo
router.get('/reset-demo', (req, res) => {
  const db = req.app.get('db');
  const { seedDatabase } = require('../seed');

  try {
    // Drop and recreate all data
    db.exec(`
      DELETE FROM users; DELETE FROM orders; DELETE FROM comments;
      DELETE FROM products; DELETE FROM audit_log; DELETE FROM secrets_config;
    `);

    seedDatabase(db);

    res.json({ message: 'Demo data reset successfully' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;
