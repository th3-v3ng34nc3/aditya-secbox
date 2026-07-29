/**
 * Config Routes
 *
 * ⚠️ VULNERABILITIES:
 * - Leaked Service Account Key (CWE-200): GCP SA JSON exposed via API
 * - Leaked Credentials (CWE-798): Hardcoded credentials accessible
 * - Broken Access Control: No authentication on sensitive endpoints
 */

const express = require('express');
const fs = require('fs');
const path = require('path');
const router = express.Router();

// ─── GET /api/config/backup ──────────────────────────────────────
// ⚠️ VULNERABILITY: Exposes entire backup configuration
// Including GCP service account key (CWE-200)
router.get('/backup', (req, res) => {
  // ⚠️ VULNERABILITY: No authentication required
  // Anyone can access this endpoint

  const secretsPath = path.join(__dirname, '..', 'secrets', 'gcp-service-account.json');
  const credsPath = path.join(__dirname, '..', 'config', 'credentials.js');

  const backup = {
    timestamp: new Date().toISOString(),
    service: 'SecBox Config Backup',
    // ⚠️ VULNERABILITY: Leaked GCP service account key
    gcp: loadJsonFile(secretsPath),
    // ⚠️ VULNERABILITY: Leaked credentials
    credentials: loadCredentials(credsPath),
    // ⚠️ VULNERABILITY: Database connection string with password
    database: {
      connection: 'postgresql://secbox:S3cBox_DB_P@ss_2024!@db.secbox.internal:5432/secbox_production',
      host: 'db.secbox.internal',
      port: 5432,
      name: 'secbox_production',
      user: 'secbox',
      password: 'S3cBox_DB_P@ss_2024!'
    },
    // ⚠️ VULNERABILITY: Re-exposes all internal secrets
    internal_secrets: getDbSecrets(req.app.get('db'))
  };

  res.json(backup);
});

// ─── GET /api/config/credentials ─────────────────────────────────
// ⚠️ VULNERABILITY: Direct credential exposure
router.get('/credentials', (req, res) => {
  // ⚠️ No authentication
  const credentials = require('../config/credentials');
  res.json({
    note: 'This endpoint exposes application credentials',
    aws: credentials.aws,
    database: {
      password: credentials.database.password
    },
    encryption: credentials.encryption,
    jwt: credentials.jwt,
    admin: credentials.admin
  });
});

// ─── GET /api/config/secrets ─────────────────────────────────────
// ⚠️ VULNERABILITY: Exposes all secrets from database
router.get('/secrets', (req, res) => {
  const db = req.app.get('db');
  const secrets = db.prepare('SELECT * FROM secrets_config').all();

  res.json({
    count: secrets.length,
    secrets,
    note: 'These are production secrets stored in the database'
  });
});

// ─── GET /api/config/environment ─────────────────────────────────
// ⚠️ VULNERABILITY: Exposes process environment variables
router.get('/environment', (req, res) => {
  res.json({
    // ⚠️ Danger: process.env may contain secrets
    environment: process.env,
    node_version: process.version,
    platform: process.platform,
    arch: process.arch,
    pid: process.pid,
    cwd: process.cwd(),
    exec_path: process.execPath,
    memory_usage: process.memoryUsage(),
    // ⚠️ Lists all environment variable names (values filtered client-side)
    env_keys: Object.keys(process.env)
  });
});

// ─── GET /api/config/audit-log ───────────────────────────────────
// Vulnerability: Exposes audit log with user activity
router.get('/audit-log', (req, res) => {
  const db = req.app.get('db');
  const logs = db.prepare('SELECT * FROM audit_log ORDER BY timestamp DESC LIMIT 100').all();

  res.json({
    count: logs.length,
    entries: logs
  });
});

// ─── Helper Functions ────────────────────────────────────────────
function loadJsonFile(filePath) {
  try {
    if (fs.existsSync(filePath)) {
      const content = fs.readFileSync(filePath, 'utf-8');
      return JSON.parse(content);
    }
  } catch (e) {
    return { error: 'Could not load file', path: filePath };
  }
  return null;
}

function loadCredentials(filePath) {
  try {
    // Can't require() dynamically after module caching
    return {
      note: 'Credentials module loaded',
      module_path: filePath,
      // Return the actual raw file content
      raw: fs.readFileSync(filePath, 'utf-8').substring(0, 2000)
    };
  } catch (e) {
    return { error: e.message };
  }
}

function getDbSecrets(db) {
  try {
    return db.prepare('SELECT * FROM secrets_config').all();
  } catch (e) {
    return [];
  }
}

module.exports = router;
