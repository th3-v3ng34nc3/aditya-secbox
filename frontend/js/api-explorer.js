/**
 * SecBox - API Explorer JavaScript
 * Copyright © 2026 th3-v3ng34nc3 (Aditya Raj)
 */

// ─── Endpoint Definitions ─────────────────────────────────────
const ENDPOINTS = {
  health: {
    method: 'GET',
    path: '/api/health',
    description: 'Health check endpoint — reveals system information including environment variables, hostname, and memory stats. No authentication required.',
    body: false
  },
  login: {
    method: 'POST',
    path: '/api/login',
    description: 'Login endpoint — vulnerable to SQL Injection. Try sending: `{"username":"\\\' OR \\\'1\\\'=\\\'1\\\' --","password":"anything"}` to bypass authentication.',
    body: true,
    defaultBody: JSON.stringify({ username: "admin", password: "password123" }, null, 2),
    vulnerability: 'SQL Injection (CWE-89)'
  },
  users: {
    method: 'GET',
    path: '/api/users/:id',
    description: 'User details — vulnerable to IDOR (Insecure Direct Object Reference). Try changing the user ID to access other users\' data including credit card numbers.',
    body: false,
    params: { ':id': '1' },
    vulnerability: 'IDOR (CWE-639)'
  },
  orders: {
    method: 'GET',
    path: '/api/orders/:id',
    description: 'Order details — vulnerable to IDOR. Increment the order ID to access other users\' orders.',
    body: false,
    params: { ':id': '1' },
    vulnerability: 'IDOR (CWE-639)'
  },
  comments: {
    method: 'GET',
    path: '/api/comments',
    description: 'Comments list — vulnerable to Stored XSS. Comments are returned without sanitization. POST to this endpoint with XSS payloads that persist.',
    body: false,
    vulnerability: 'Stored XSS (CWE-79)'
  },
  search: {
    method: 'GET',
    path: '/api/search?q=',
    description: 'Search endpoint — vulnerable to both Reflected XSS and SQL Injection. The query `q` is reflected in responses and used directly in SQL queries.',
    body: false,
    params: { 'q': 'test' },
    vulnerability: 'Reflected XSS (CWE-79) + SQL Injection (CWE-89)'
  },
  ping: {
    method: 'POST',
    path: '/api/admin/ping',
    description: 'Admin ping tool — vulnerable to Command Injection. Requires admin auth. Try: `{"hostname":"; ls -la /etc ;"}` to execute commands.',
    body: true,
    defaultBody: JSON.stringify({ hostname: "localhost" }, null, 2),
    needsAuth: true,
    vulnerability: 'Command Injection (CWE-78)'
  },
  'config-backup': {
    method: 'GET',
    path: '/api/config/backup',
    description: 'Config backup — exposes GCP service account key, database credentials, AWS keys, and all internal secrets. No authentication required.',
    body: false,
    vulnerability: 'Leaked Service Account Key (CWE-200)'
  },
  credentials: {
    method: 'GET',
    path: '/api/config/credentials',
    description: 'Credentials dump — exposes all hardcoded credentials including AWS keys, database passwords, JWT secret, and encryption keys.',
    body: false,
    vulnerability: 'Hardcoded Credentials (CWE-798)'
  },
  proxy: {
    method: 'POST',
    path: '/api/proxy/fetch',
    description: 'URL fetch proxy — vulnerable to SSRF (Server-Side Request Forgery). Can access internal services and cloud metadata endpoints. Requires auth.',
    body: true,
    defaultBody: JSON.stringify({ target_url: "http://localhost:3000/api/health" }, null, 2),
    needsAuth: true,
    vulnerability: 'SSRF (CWE-918)'
  },
  'read-file': {
    method: 'POST',
    path: '/api/admin/read-file',
    description: 'File reader — vulnerable to Directory Traversal. Requires admin auth. Try: `{"filename":"/etc/hostname"}` or `{"filename":"../data/secbox.db"}`.',
    body: true,
    defaultBody: JSON.stringify({ filename: "package.json" }, null, 2),
    needsAuth: true,
    vulnerability: 'Directory Traversal (CWE-22)'
  },
  deserialize: {
    method: 'POST',
    path: '/api/auth/deserialize',
    description: 'Session deserialization — vulnerable to Insecure Deserialization. Sending `{"session_data":"{\\"is_admin\\":true}"}` grants admin access.',
    body: true,
    defaultBody: JSON.stringify({ session_data: '{"role":"admin","is_admin":true}' }, null, 2),
    vulnerability: 'Insecure Deserialization (CWE-502)'
  }
};

let currentEndpoint = 'health';
let authToken = '';

// ─── Initialize ───────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  // Load saved auth token
  authToken = localStorage.getItem('secbox-auth-token') || '';

  // Set up endpoint click handlers
  document.querySelectorAll('.api-endpoint').forEach(el => {
    el.addEventListener('click', () => selectEndpoint(el.dataset.endpoint));
  });

  // Set up Enter key on API base input
  document.getElementById('apiBaseUrl').addEventListener('change', () => {
    setApiBase(document.getElementById('apiBaseUrl').value);
  });

  // Load saved base URL
  document.getElementById('apiBaseUrl').value = API_BASE;

  // Select default endpoint
  selectEndpoint('health');
});

/**
 * Select an endpoint to explore
 */
function selectEndpoint(key) {
  currentEndpoint = key;
  const ep = ENDPOINTS[key];
  if (!ep) return;

  // Update UI
  document.querySelectorAll('.api-endpoint').forEach(el => {
    el.classList.toggle('active', el.dataset.endpoint === key);
  });

  document.getElementById('currentMethod').textContent = ep.method;
  document.getElementById('currentMethod').className = `method-badge ${ep.method.toLowerCase()}`;
  document.getElementById('currentPath').textContent = ep.path;
  document.getElementById('endpointDescription').innerHTML = `
    ${ep.description}
    ${ep.vulnerability ? `<br><br><strong>Vulnerability:</strong> <span class="vuln-cwe">${ep.vulnerability}</span>` : ''}
  `;

  // Show/hide request body section
  const bodySection = document.getElementById('requestBodySection');
  if (ep.body) {
    bodySection.style.display = 'block';
    document.getElementById('requestBody').value = ep.defaultBody || '{\n  \n}';
  } else {
    bodySection.style.display = 'none';
  }

  // Show/hide auth section
  const authSection = document.getElementById('authToken');
  if (ep.needsAuth) {
    authSection.parentElement.style.display = 'block';
    authSection.value = authToken;
  } else {
    authSection.parentElement.style.display = 'none';
  }

  // Hide previous response
  document.getElementById('apiResponse').style.display = 'none';
}

/**
 * Send API request for current endpoint
 */
async function sendApiRequest() {
  const ep = ENDPOINTS[currentEndpoint];
  if (!ep) return;

  const baseUrl = document.getElementById('apiBaseUrl').value.trim() || API_BASE;

  // Build URL with params substitution
  let path = ep.path;
  if (ep.params) {
    for (const [key, val] of Object.entries(ep.params)) {
      // Prompt user for param values
      const userVal = prompt(`Enter value for ${key}:`, val);
      if (userVal !== null) {
        path = path.replace(key, userVal);
      }
    }
  }

  // Build query string for search
  if (currentEndpoint === 'search') {
    const q = prompt('Enter search query:', 'test');
    if (q !== null) {
      path = `/api/search?q=${encodeURIComponent(q)}`;
    }
  }

  const url = `${baseUrl}${path}`;

  // Build request options
  const options = {
    method: ep.method,
    headers: { 'Content-Type': 'application/json' }
  };

  // Add auth if needed
  if (ep.needsAuth && document.getElementById('authToken').parentElement.style.display !== 'none') {
    const token = document.getElementById('authToken').value;
    if (token) {
      options.headers['Authorization'] = `Bearer ${token}`;
    }
  }

  // Add body for POST/PUT
  if (ep.method === 'POST' || ep.method === 'PUT') {
    try {
      options.body = document.getElementById('requestBody').value;
    } catch (e) {
      options.body = '{}';
    }
  }

  // Disable send button and show loading
  const sendBtn = document.getElementById('sendRequest');
  sendBtn.disabled = true;
  sendBtn.innerHTML = '<span class="spinner"></span> Sending...';

  try {
    const startTime = performance.now();
    const response = await fetch(url, options);
    const endTime = performance.now();

    let data;
    const contentType = response.headers.get('content-type');
    if (contentType && contentType.includes('application/json')) {
      data = await response.json();
    } else {
      data = await response.text();
    }

    // Show response
    const responseDiv = document.getElementById('apiResponse');
    const statusEl = document.getElementById('responseStatus');
    const bodyEl = document.getElementById('responseBody');

    responseDiv.style.display = 'block';
    statusEl.textContent = `${response.status} ${response.statusText} (${Math.round(endTime - startTime)}ms)`;
    statusEl.style.color = response.ok ? 'var(--accent-green)' : 'var(--accent-red)';

    bodyEl.textContent = typeof data === 'string' ? data : JSON.stringify(data, null, 2);

    // If login response, save the token
    if (currentEndpoint === 'login' && data.token) {
      authToken = data.token;
      localStorage.setItem('secbox-auth-token', authToken);
      showToast('Auth token saved! Use it in admin endpoints.', 'success');
    }

    showToast(`Request completed (${response.status})`, response.ok ? 'success' : 'error');
  } catch (err) {
    const responseDiv = document.getElementById('apiResponse');
    responseDiv.style.display = 'block';
    document.getElementById('responseStatus').textContent = 'Error';
    document.getElementById('responseBody').textContent = `Failed to send request: ${err.message}\n\nMake sure the backend server is running at ${baseUrl}`;
  } finally {
    sendBtn.disabled = false;
    sendBtn.innerHTML = '<span>&#9654;</span> Send Request';
  }
}
