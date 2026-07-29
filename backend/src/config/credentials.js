/**
 * ⚠️ VULNERABILITY: Hardcoded Credentials (CWE-798)
 * These credentials should never be in source code.
 * They are left here intentionally for demo purposes.
 *
 * Detected by: AccuKnox ASPM (Secret Scanning)
 */

module.exports = {
  // ─── AWS Credentials ────────────────────────────────────────────
  // Leaked AWS Access Keys for a production IAM user
  aws: {
    accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
    secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
    region: 'us-east-1',
    s3Bucket: 'secbox-production-data',
  },

  // ─── Database ───────────────────────────────────────────────────
  database: {
    host: 'db.secbox.internal',
    port: 5432,
    name: 'secbox_production',
    // Leaked: Database password hardcoded in config
    password: 'S3cBox_DB_P@ss_2024!',
  },

  // ─── Third-party APIs ───────────────────────────────────────────
  thirdParty: {
    // These are real-looking but synthetic keys
    sendgrid: {
      apiKey: 'SG.abcdef1234567890abcdef1234567890.abcdef1234567890abcdef1234567890ABCD',
      fromEmail: 'noreply@secbox.demo',
    },
    github: {
      token: 'ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx',
      repo: 'th3-v3ng34nc3/secbox-backend',
    },
  },

  // ─── JWT ────────────────────────────────────────────────────────
  // Vulnerability: Weak JWT secret
  jwt: {
    secret: 'secbox-jwt-secret-key-2024',
    expiresIn: '7d',  // Overly long token expiry
  },

  // ─── Encryption ─────────────────────────────────────────────────
  // Vulnerability: Hardcoded encryption key (CWE-321)
  encryption: {
    key: '0123456789abcdef0123456789abcdef',
    algorithm: 'aes-256-cbc',
  },

  // ─── Admin Panel ────────────────────────────────────────────────
  admin: {
    // Hardcoded backup admin credentials
    backupUser: 'admin-backup',
    backupPass: 'Backup!Admin@2024',
    panelUrl: 'https://admin.secbox.internal/dashboard',
  },
};
