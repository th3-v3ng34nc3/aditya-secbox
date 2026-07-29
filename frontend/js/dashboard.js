/**
 * SecBox - Dashboard JavaScript
 * Copyright © 2026 th3-v3ng34nc3 (Aditya Raj)
 */

document.addEventListener('DOMContentLoaded', async () => {
  // Check backend health
  await checkBackendHealth();

  // Update stats every 30 seconds
  setInterval(checkBackendHealth, 30000);
});

/**
 * Check backend server health
 */
async function checkBackendHealth() {
  const statusEl = document.getElementById('backendStatus');
  const versionEl = document.getElementById('backendVersion');
  const hostEl = document.getElementById('backendHost');
  const detailsEl = document.getElementById('backendHealthDetails');

  try {
    const response = await fetch(`${API_BASE}/api/health`, {
      method: 'GET',
      headers: { 'Accept': 'application/json' },
      signal: AbortSignal.timeout(5000)
    });

    if (response.ok) {
      const data = await response.json();
      statusEl.textContent = 'Connected';
      statusEl.className = 'vuln-severity low';
      versionEl.textContent = `Node ${data.version} | ${data.platform}`;
      hostEl.textContent = `Host: ${data.hostname}`;
      detailsEl.textContent = `Uptime: ${Math.floor(data.uptime)}s | Memory free: ${formatBytes(data.memory?.free)} | Total: ${formatBytes(data.memory?.total)}`;

      // Display env info if available
      if (data.env) {
        const envInfo = document.createElement('div');
        envInfo.style.cssText = 'margin-top: 8px; font-size: 0.8rem; color: var(--accent-orange);';
        envInfo.textContent = `⚠️ JWT_SECRET: ${data.env.JWT_SECRET} | AWS_KEY: ${data.env.AWS_ACCESS_KEY_ID}`;
        const old = detailsEl.parentElement.querySelector('.env-warning');
        if (old) old.remove();
        envInfo.className = 'env-warning';
        detailsEl.parentElement.appendChild(envInfo);
      }

      showToast('Backend connected successfully', 'success');
    } else {
      statusEl.textContent = 'Error';
      statusEl.className = 'vuln-severity critical';
      versionEl.textContent = 'Cannot connect';
      hostEl.textContent = '';
      detailsEl.textContent = 'Backend server returned an error status';
    }
  } catch (err) {
    statusEl.textContent = 'Disconnected';
    statusEl.className = 'vuln-severity critical';
    versionEl.textContent = 'N/A';
    hostEl.textContent = '';
    detailsEl.textContent = `Cannot reach backend at ${API_BASE}. Start the server with: docker compose up --build`;
  }
}

/**
 * Format bytes to human-readable
 */
function formatBytes(bytes) {
  if (!bytes) return 'N/A';
  const sizes = ['B', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(1024));
  return `${(bytes / Math.pow(1024, i)).toFixed(1)} ${sizes[i]}`;
}
