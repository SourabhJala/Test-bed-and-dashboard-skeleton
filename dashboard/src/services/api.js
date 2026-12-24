/**
 * REST client for CryptoBOM-Guard Member 4 FastAPI backend.
 * Uses relative `/api/*` paths so Vite dev proxy (and reverse proxies in prod) work seamlessly.
 */

const API_BASE = import.meta.env.VITE_API_BASE || '/api';

async function request(path, options = {}) {
  const controller = new AbortController();
  const timeoutMs = options.timeoutMs || 65000;
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(`${API_BASE}${path}`, {
      ...options,
      signal: controller.signal,
      headers: {
        ...(options.body instanceof FormData ? {} : { 'Content-Type': 'application/json' }),
        ...(options.headers || {}),
      },
    });
    const contentType = response.headers.get('content-type') || '';
    const data = contentType.includes('application/json') ? await response.json() : await response.text();
    if (!response.ok) {
      const err = new Error(
        (data && typeof data === 'object' && (data.detail || data.error || data.scan?.error)) ||
          `HTTP ${response.status}`
      );
      err.status = response.status;
      err.data = data;
      throw err;
    }
    return data;
  } finally {
    clearTimeout(timer);
  }
}

export const api = {
  baseUrl: API_BASE,
  health: () => request('/health', { timeoutMs: 4000 }),
  scanners: () => request('/scanners', { timeoutMs: 5000 }),
  scans: () => request('/scans'),
  findings: () => request('/findings'),
  clearFindings: () => request('/findings', { method: 'DELETE' }),
  validation: () => request('/validation'),
  testbed: () => request('/testbed'),
  executeTestbed: (targetId, action = 'run', timeoutSeconds = 20) =>
    request(`/testbed/${encodeURIComponent(targetId)}/execute`, {
      method: 'POST',
      body: JSON.stringify({ action, timeout_seconds: timeoutSeconds }),
    }),
  runAstScan: (targetPath) =>
    request('/scans/ast', {
      method: 'POST',
      body: JSON.stringify({ target_path: targetPath }),
    }),
  runBinaryScan: (targetPath) =>
    request('/scans/binary', {
      method: 'POST',
      body: JSON.stringify({ target_path: targetPath }),
    }),
  runTlsScan: (payload) =>
    request('/scans/tls', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  importJson: (payload, sourceName, replaceExisting = false) =>
    request('/import', {
      method: 'POST',
      body: JSON.stringify({
        payload,
        source_name: sourceName,
        replace_existing: replaceExisting,
      }),
    }),
  report: (format = 'json') => request(`/reports?format=${encodeURIComponent(format)}`),
  downloadUrl: (format) => `${API_BASE}/reports?format=${encodeURIComponent(format)}`,
};
