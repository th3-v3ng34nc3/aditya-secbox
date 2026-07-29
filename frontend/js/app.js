/**
 * SecBox - Main Application JavaScript
 * Copyright © 2026 th3-v3ng34nc3 (Aditya Raj)
 */

// ─── Vulnerability Catalog ─────────────────────────────────────
const VULNERABILITIES = [
  {
    id: 'leaked-secret',
    name: 'Leaked Secret',
    cwe: 'CWE-798',
    severity: 'critical',
    description: 'Hardcoded AWS Access Key ID and Secret Access Key in source code credentials.js. These credentials can be extracted from the codebase and used to access cloud resources.',
    detection: ['ASPM'],
    difficulty: 'Easy',
    tags: ['Secrets', 'Cloud', 'Credential Leak']
  },
  {
    id: 'sql-injection',
    name: 'SQL Injection',
    cwe: 'CWE-89',
    severity: 'critical',
    description: 'Direct string interpolation in SQL queries at the login endpoint. Input like `\' OR \'1\'=\'1\' --` bypasses authentication entirely and returns all users.',
    detection: ['ASPM'],
    difficulty: 'Medium',
    tags: ['Injection', 'Database', 'Auth Bypass']
  },
  {
    id: 'stored-xss',
    name: 'Stored XSS',
    cwe: 'CWE-79',
    severity: 'critical',
    description: 'Comment text is stored and returned without sanitization. Malicious scripts persist in the database and execute for every viewer of the comments section.',
    detection: ['ASPM'],
    difficulty: 'Easy',
    tags: ['XSS', 'Client-side', 'Persistent']
  },
  {
    id: 'reflected-xss',
    name: 'Reflected XSS',
    cwe: 'CWE-79',
    severity: 'high',
    description: 'Search query parameter is echoed back in error responses without encoding. A crafted URL like `/api/search?q=<script>alert(1)</script>` reflects the payload.',
    detection: ['ASPM'],
    difficulty: 'Easy',
    tags: ['XSS', 'Client-side', 'Reflected']
  },
  {
    id: 'leaked-sa-key',
    name: 'Leaked Service Account Key',
    cwe: 'CWE-200',
    severity: 'critical',
    description: 'GCP service account JSON key file is exposed via `/api/config/backup` endpoint with no authentication. Contains private_key, client_email, and full cloud-platform scopes.',
    detection: ['ASPM', 'KSPM'],
    difficulty: 'Easy',
    tags: ['GCP', 'Cloud', 'Credential Leak', 'IAM']
  },
  {
    id: 'idor',
    name: 'Insecure Direct Object Reference',
    cwe: 'CWE-639',
    severity: 'high',
    description: 'Order and user endpoints accept IDs without ownership verification. Any authenticated user can enumerate `/api/orders/1`, `/api/orders/2`, etc. to access all orders.',
    detection: ['ASPM'],
    difficulty: 'Medium',
    tags: ['Access Control', 'Authorization', 'Enumeration']
  },
  {
    id: 'command-injection',
    name: 'Command Injection',
    cwe: 'CWE-78',
    severity: 'critical',
    description: 'The `/api/admin/ping` endpoint passes user-supplied hostname directly to `exec()`. Input like `; cat /etc/shadow ;` executes arbitrary system commands.',
    detection: ['ASPM', 'CWPP'],
    difficulty: 'Medium',
    tags: ['RCE', 'Injection', 'System']
  },
  {
    id: 'ssrf',
    name: 'Server-Side Request Forgery',
    cwe: 'CWE-918',
    severity: 'high',
    description: 'The `/api/proxy/fetch` endpoint fetches arbitrary URLs without allowlist validation. Can be used to access cloud metadata endpoints (169.254.169.254), internal services, and K8s APIs.',
    detection: ['CWPP'],
    difficulty: 'Hard',
    tags: ['SSRF', 'Cloud', 'Internal Network']
  },
  {
    id: 'broken-auth',
    name: 'Broken Authentication',
    cwe: 'CWE-287',
    severity: 'high',
    description: 'Weak JWT secret (`"secbox-jwt-secret-key-2024"`), no token expiry validation, and no rate limiting allows token forgery and brute force attacks.',
    detection: ['ASPM'],
    difficulty: 'Medium',
    tags: ['Authentication', 'JWT', 'Session']
  },
  {
    id: 'mass-assignment',
    name: 'Mass Assignment',
    cwe: 'CWE-915',
    severity: 'medium',
    description: 'User profile update accepts the entire request body without field filtering. A user can escalate to admin by sending `{"is_admin": 1, "role": "admin"}`.',
    detection: ['ASPM'],
    difficulty: 'Medium',
    tags: ['Access Control', 'Privilege Escalation']
  },
  {
    id: 'hardcoded-key',
    name: 'Hardcoded Encryption Key',
    cwe: 'CWE-321',
    severity: 'medium',
    description: 'A fixed AES-256-CBC encryption key (`0123456789abcdef0123456789abcdef`) is hardcoded in config. Any encrypted data can be decrypted with this key.',
    detection: ['ASPM'],
    difficulty: 'Easy',
    tags: ['Cryptography', 'Secrets']
  },
  {
    id: 'insecure-deserialization',
    name: 'Insecure Deserialization',
    cwe: 'CWE-502',
    severity: 'high',
    description: 'The `/api/auth/deserialize` endpoint parses user-supplied session data with JSON.parse() and uses it to grant admin access. Prototype pollution is possible.',
    detection: ['ASPM'],
    difficulty: 'Hard',
    tags: ['Deserialization', 'RCE', 'Prototype Pollution']
  },
  {
    id: 'dir-traversal',
    name: 'Directory Traversal',
    cwe: 'CWE-22',
    severity: 'medium',
    description: 'The `/api/admin/read-file` endpoint reads arbitrary files without path sanitization. Input like `../../../etc/passwd` reads system files outside the application root.',
    detection: ['ASPM'],
    difficulty: 'Medium',
    tags: ['File System', 'Information Disclosure']
  },
  {
    id: 'misconfiguration',
    name: 'Security Misconfiguration',
    cwe: 'CWE-200',
    severity: 'medium',
    description: 'CORS allows all origins (`*`). Stack traces are exposed in production error responses. The health endpoint reveals environment variables, hostname, and memory info.',
    detection: ['KSPM', 'CWPP'],
    difficulty: 'Easy',
    tags: ['CORS', 'Information Disclosure', 'Debug']
  },
  {
    id: 'k8s-misconfig',
    name: 'K8s Security Misconfiguration',
    cwe: 'N/A (KSPM)',
    severity: 'critical',
    description: 'Deployment runs as root with privileged mode, no resource limits, hostPID enabled, secrets as env vars, and uses the `latest` image tag without pinning.',
    detection: ['KSPM'],
    difficulty: 'Easy',
    tags: ['Kubernetes', 'Container', 'Privilege Escalation']
  },
  {
    id: 'docker-misconfig',
    name: 'Docker Misconfiguration',
    cwe: 'N/A (Container)',
    severity: 'medium',
    description: 'Container runs as root, uses `latest` tag, includes unnecessary packages (curl, wget, netcat), bakes secrets into image layers, and exposes debug ports.',
    detection: ['CWPP', 'ASPM'],
    difficulty: 'Easy',
    tags: ['Docker', 'Container', 'Supply Chain']
  }
];

// ─── Utility Functions ─────────────────────────────────────────
const API_BASE = (() => {
  // In production, the backend URL would come from build step or env
  // For now, default to localhost
  return localStorage.getItem('secbox-api-base') || 'http://localhost:3000';
})();

/**
 * Set the API base URL
 */
function setApiBase(url) {
  localStorage.setItem('secbox-api-base', url);
  return url;
}

/**
 * Send an API request
 */
async function apiRequest(endpoint, options = {}) {
  const url = `${API_BASE}${endpoint}`;
  const config = {
    headers: {
      'Content-Type': 'application/json',
      ...options.headers
    },
    ...options
  };

  try {
    const response = await fetch(url, config);
    const data = await response.json();
    return { ok: response.ok, status: response.status, data };
  } catch (err) {
    return { ok: false, status: 0, data: { error: err.message } };
  }
}

/**
 * Render vulnerability cards
 */
function renderVulnerabilityCards(containerId, vulns) {
  const container = document.getElementById(containerId);
  if (!container) return;

  container.innerHTML = vulns.map(vuln => {
    const tags = vuln.tags.map(tag => `<span class="vuln-tag">${tag}</span>`).join('');
    const detectionTags = vuln.detection.map(d => {
      const cls = d === 'ASPM' ? 'asp' : d === 'KSPM' ? 'kspm' : 'cwpp';
      return `<span class="vuln-tag ${cls}">${d}</span>`;
    }).join('');

    return `
      <div class="vuln-card fade-in severity-${vuln.severity}">
        <div class="vuln-card-header">
          <h3>${vuln.name}</h3>
          <span class="vuln-severity ${vuln.severity}">${vuln.severity}</span>
        </div>
        <span class="vuln-cwe">${vuln.cwe}</span>
        <div class="vuln-desc">${vuln.description}</div>
        <div class="vuln-tags">${detectionTags}${tags}</div>
      </div>
    `;
  }).join('');
}

/**
 * Show a toast notification
 */
function showToast(message, type = 'info') {
  const container = document.querySelector('.toast-container');
  if (!container) {
    const div = document.createElement('div');
    div.className = 'toast-container';
    document.body.appendChild(div);
  }

  const toast = document.createElement('div');
  toast.className = `toast ${type}`;
  toast.textContent = message;
  document.querySelector('.toast-container').appendChild(toast);

  setTimeout(() => toast.remove(), 4000);
}

// ─── Initialize ───────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  // Render vulnerability cards on landing page
  if (document.getElementById('vulnGrid')) {
    renderVulnerabilityCards('vulnGrid', VULNERABILITIES);
  }

  // Render vulnerability table on dashboard
  if (document.getElementById('vulnTableBody')) {
    renderVulnerabilityTable('vulnTableBody', VULNERABILITIES);
  }
});

/**
 * Render vulnerability table
 */
function renderVulnerabilityTable(containerId, vulns) {
  const tbody = document.getElementById(containerId);
  if (!tbody) return;

  tbody.innerHTML = vulns.map(v => {
    const detectionIcons = v.detection.map(d => `<span class="vuln-tag ${d === 'ASPM' ? 'asp' : d === 'KSPM' ? 'kspm' : 'cwpp'}" style="font-size:0.65rem;">${d}</span>`).join(' ');
    const diffIcon = v.difficulty === 'Easy' ? '&#128994;' : v.difficulty === 'Medium' ? '&#128993;' : '&#128308;';

    return `
      <tr>
        <td><span class="vuln-severity ${v.severity}" style="font-size:0.65rem;">${v.severity}</span></td>
        <td class="vuln-name">${v.name}</td>
        <td><span class="vuln-cwe">${v.cwe}</span></td>
        <td>${detectionIcons}</td>
        <td style="font-size:0.8rem;">${diffIcon} ${v.difficulty}</td>
      </tr>
    `;
  }).join('');
}
