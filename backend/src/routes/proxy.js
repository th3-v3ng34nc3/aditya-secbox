/**
 * Proxy Routes
 *
 * ⚠️ VULNERABILITY: Server-Side Request Forgery (CWE-918)
 * - URL fetch proxy without allowlist validation
 * - Can be used to access internal services
 * - Can be used to probe cloud metadata endpoints
 */

const express = require('express');
const http = require('http');
const https = require('https');
const url = require('url');
const router = express.Router();
const { authenticate } = require('../middleware/auth');

// ─── POST /api/proxy/fetch ───────────────────────────────────────
// ⚠️ VULNERABILITY: SSRF - Fetches any URL without validation
router.post('/fetch', authenticate, (req, res) => {
  const { target_url, method, headers, body } = req.body;

  if (!target_url) {
    return res.status(400).json({ error: 'target_url required' });
  }

  // ⚠️ VULNERABILITY: No URL allowlist or blocklist
  // Attackers can fetch:
  // - http://localhost:3000/api/config/backup
  // - http://169.254.169.254/latest/meta-data/ (AWS metadata endpoint)
  // - http://metadata.google.internal/ (GCP metadata)
  // - file:///etc/passwd (if Node supports it)
  // - http://kubernetes.default.svc/ (K8s services)

  console.log(`[SSRF] Fetching: ${target_url}`);

  try {
    const parsedUrl = new URL(target_url);
    const httpModule = parsedUrl.protocol === 'https:' ? https : http;

    const options = {
      hostname: parsedUrl.hostname,
      port: parsedUrl.port || (parsedUrl.protocol === 'https:' ? 443 : 80),
      path: parsedUrl.pathname + parsedUrl.search,
      method: method || 'GET',
      headers: {
        'User-Agent': 'SecBox-Proxy/1.0',
        ...(headers || {})
      },
      // ⚠️ VULNERABILITY: Follows redirects automatically
      timeout: 5000
    };

    const proxyReq = httpModule.request(options, (proxyRes) => {
      let data = '';

      proxyRes.on('data', (chunk) => {
        data += chunk;
      });

      proxyRes.on('end', () => {
        // ⚠️ VULNERABILITY: Returns response headers (may contain internal info)
        res.json({
          url: target_url,
          status: proxyRes.statusCode,
          statusText: proxyRes.statusMessage,
          headers: proxyRes.headers,
          body: data.substring(0, 10000), // Limit response size
          body_length: data.length
        });
      });
    });

    proxyReq.on('error', (err) => {
      res.status(500).json({
        error: 'Proxy request failed',
        url: target_url,
        details: err.message
      });
    });

    if (body) {
      proxyReq.write(body);
    }

    proxyReq.end();
  } catch (err) {
    res.status(400).json({
      error: 'Invalid URL',
      details: err.message,
      url: target_url
    });
  }
});

// ─── GET /api/proxy/status ───────────────────────────────────────
// Vulnerability: Internal network probe tool
router.get('/status', authenticate, (req, res) => {
  // This simply returns proxy configuration
  // In a real attack, SSRF would be used against this
  res.json({
    service: 'SecBox Proxy Service',
    version: '1.0.0',
    // Vulnerability: Reveals proxy configuration
    internal_network: '10.0.0.0/8',
    metadata_endpoints: [
      'http://169.254.169.254/latest/meta-data/',
      'http://metadata.google.internal/',
      'http://kubernetes.default.svc/'
    ]
  });
});

module.exports = router;
