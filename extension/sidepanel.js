/**
 * ZeroPhish Sentinel Side Panel Controller
 * Orchestrates Tier 1 (Client), Tier 2 (ML & OSINT), and Tier 3 (Gemini AI)
 * analysis pipeline with Clerk authentication and visual security checks.
 */

import { analyzeTier1 } from './tier1.js';
import {
  buildAuthHeaders,
  buildWebFallbackContext,
  formatTier3Detail,
  isScannableTabUrl,
  normalizeBaseUrl,
  redactSecrets,
  resolveVerdictState,
} from './lib.js';

const DEFAULT_GATEWAY_BASE = 'http://127.0.0.1:8001';
const DEFAULT_WEB_URL = 'http://localhost:3000';

let GATEWAY_BASE = DEFAULT_GATEWAY_BASE;
let WEB_URL = DEFAULT_WEB_URL;
let currentAuthToken = null;
let currentAuthUser = null;
let lastScannedTabId = null;
let activePollInterval = null;
let activeRunId = 0;
let scanInProgress = false;

const POLL_INTERVAL_MS = 450;
const MAX_POLLS = 40; // ~18 seconds max for AI analysis
const REQUEST_TIMEOUT_MS = 10000;
const GAUGE_MAX_OFFSET = 220;

function getEndpoints() {
  return {
    health: `${GATEWAY_BASE}/gateway/health`,
    scan: `${GATEWAY_BASE}/gateway/scan`,
    status: (id) => `${GATEWAY_BASE}/gateway/status/${encodeURIComponent(id)}`,
    result: (id) => `${GATEWAY_BASE}/gateway/result/${encodeURIComponent(id)}`,
    vision: `${GATEWAY_BASE}/vision/analyze`,
    report: `${GATEWAY_BASE}/tier1/report`,
    me: `${GATEWAY_BASE}/auth/me`,
  };
}

// DOM References
const scanButton = document.getElementById('scan-btn');
const visualCheckBtn = document.getElementById('visual-check-btn');
const threatScoreEl = document.getElementById('threat-score');
const gaugeProgress = document.getElementById('gauge-progress');
const scanIndicator = document.getElementById('scan-indicator');

// Auth DOM References
const userProfileBadge = document.getElementById('user-profile-badge');
const userNameDisplay = document.getElementById('user-name-display');
const authLoginCta = document.getElementById('auth-login-cta');
const signinBtn = document.getElementById('signin-btn');
const signoutBtn = document.getElementById('signout-btn');

// Settings DOM References
const settingsToggleBtn = document.getElementById('settings-toggle-btn');
const settingsPanel = document.getElementById('settings-panel');
const gatewayUrlInput = document.getElementById('gateway-url-input');
const webUrlInput = document.getElementById('web-url-input');
const saveSettingsBtn = document.getElementById('save-settings-btn');
const settingsFeedback = document.getElementById('settings-feedback');

// Status Pill Elements
const statusPill = document.getElementById('status-pill');
const verdictText = document.getElementById('verdict-text');
const verdictRange = document.getElementById('verdict-range');
const verdictIcon = document.getElementById('verdict-icon');

// Summary Lines
const summaryLine1 = document.getElementById('summary-line-1');
const summaryLine2 = document.getElementById('summary-line-2');
const summaryLine3 = document.getElementById('summary-line-3');

// Pipeline Stage Elements
const t1Progress = document.getElementById('t1-progress');
const t1StatusText = document.getElementById('t1-status-text');
const t2Progress = document.getElementById('t2-progress');
const t2StatusText = document.getElementById('t2-status-text');
const t3Progress = document.getElementById('t3-progress');
const t3StatusText = document.getElementById('t3-status-text');

// Evidence Section
const reasonsContainer = document.getElementById('reasons-container');
const reasonsList = document.getElementById('reasons-list');

// Footer Telemetry
const footerGatewayStatus = document.getElementById('footer-gateway-status');
const footerEnvBadge = document.getElementById('footer-env-badge');
const footerLastSync = document.getElementById('footer-last-sync');

async function fetchWithTimeout(url, options = {}, timeoutMs = REQUEST_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error('Request timed out')), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

function updateFooterTelemetry({ statusText, envText, syncText }) {
  if (footerGatewayStatus && statusText) footerGatewayStatus.innerText = statusText;
  if (footerEnvBadge && envText) footerEnvBadge.innerText = envText;
  if (footerLastSync && syncText) footerLastSync.innerText = syncText;
}

function updateAuthUI(user, { keepTokenOnNetworkError = false } = {}) {
  if (user) {
    currentAuthUser = user;
    if (userProfileBadge) userProfileBadge.classList.remove('hidden');
    if (userNameDisplay) userNameDisplay.innerText = user.full_name || user.email || 'Protected';
    if (authLoginCta) authLoginCta.classList.add('hidden');
  } else {
    currentAuthUser = null;
    if (!keepTokenOnNetworkError) currentAuthToken = null;
    if (userProfileBadge) userProfileBadge.classList.add('hidden');
    if (authLoginCta) authLoginCta.classList.remove('hidden');
  }
}

async function fetchUserProfile(token) {
  if (!token) {
    updateAuthUI(null);
    return;
  }
  try {
    const res = await fetchWithTimeout(getEndpoints().me, {
      headers: buildAuthHeaders(token),
    }, 4000);
    if (res.ok) {
      const user = await res.json();
      updateAuthUI(user);
    } else {
      updateAuthUI(null);
    }
  } catch {
    updateAuthUI(null, { keepTokenOnNetworkError: true });
  }
}

async function initializeExtensionState() {
  if (typeof chrome !== 'undefined' && chrome.storage?.sync) {
    const cfg = await new Promise((resolve) =>
      chrome.storage.sync.get(['gatewayBase', 'backendBase', 'webUrl'], resolve)
    );
    const savedGateway = cfg?.gatewayBase || cfg?.backendBase;
    if (savedGateway) GATEWAY_BASE = normalizeBaseUrl(savedGateway, DEFAULT_GATEWAY_BASE);
    if (cfg?.webUrl) WEB_URL = normalizeBaseUrl(cfg.webUrl, DEFAULT_WEB_URL);
  }

  if (gatewayUrlInput) gatewayUrlInput.value = GATEWAY_BASE;
  if (webUrlInput) webUrlInput.value = WEB_URL;

  if (typeof chrome !== 'undefined' && chrome.storage?.local) {
    const localCfg = await new Promise((resolve) =>
      chrome.storage.local.get(['clerkSessionToken'], resolve)
    );
    if (localCfg?.clerkSessionToken) {
      currentAuthToken = localCfg.clerkSessionToken;
      await fetchUserProfile(currentAuthToken);
    }
  }

  await checkBackendHealth();
}

if (settingsToggleBtn && settingsPanel) {
  settingsToggleBtn.addEventListener('click', () => {
    settingsPanel.classList.toggle('hidden');
    if (settingsFeedback) settingsFeedback.innerText = '';
  });
}

if (saveSettingsBtn) {
  saveSettingsBtn.addEventListener('click', async () => {
    const nextGateway = normalizeBaseUrl(gatewayUrlInput?.value, DEFAULT_GATEWAY_BASE);
    const nextWeb = normalizeBaseUrl(webUrlInput?.value, DEFAULT_WEB_URL);

    // Request runtime HTTPS host permission when pointing at a non-localhost production gateway
    if (
      typeof chrome !== 'undefined' &&
      chrome.permissions?.request &&
      nextGateway.startsWith('https://')
    ) {
      try {
        await new Promise((resolve) =>
          chrome.permissions.request({ origins: [`${nextGateway}/*`] }, resolve)
        );
      } catch {
        // User may decline or browser already granted permission
      }
    }

    GATEWAY_BASE = nextGateway;
    WEB_URL = nextWeb;

    if (typeof chrome !== 'undefined' && chrome.storage?.sync) {
      await new Promise((resolve) =>
        chrome.storage.sync.set({ gatewayBase: GATEWAY_BASE, webUrl: WEB_URL }, resolve)
      );
    }

    if (gatewayUrlInput) gatewayUrlInput.value = GATEWAY_BASE;
    if (webUrlInput) webUrlInput.value = WEB_URL;
    if (settingsFeedback) settingsFeedback.innerText = 'Saved';
    await checkBackendHealth();
    if (currentAuthToken) await fetchUserProfile(currentAuthToken);
  });
}

if (signinBtn) {
  signinBtn.addEventListener('click', () => {
    if (typeof chrome !== 'undefined' && chrome.tabs) {
      chrome.tabs.create({ url: `${WEB_URL}/login` });
    }
  });
}

if (signoutBtn) {
  signoutBtn.addEventListener('click', () => {
    currentAuthToken = null;
    if (typeof chrome !== 'undefined' && chrome.storage?.local) {
      chrome.storage.local.remove('clerkSessionToken');
    }
    if (typeof chrome !== 'undefined' && chrome.runtime?.sendMessage) {
      try {
        chrome.runtime.sendMessage({ type: 'CLEAR_AUTH_STATE' });
      } catch {
        // ignore background worker wakeup errors
      }
    }
    updateAuthUI(null);
    setAnalysisSummary('Signed Out', 'Sign in via ZeroPhish Email Security Workspace to authenticate gateway scans.', '');
  });
}

function updateGauge(score, stateClass = 'idle') {
  if (gaugeProgress) {
    gaugeProgress.classList.remove('idle', 'scanning', 'safe', 'suspicious', 'critical', 'unknown');
    gaugeProgress.classList.add(stateClass);
  }
  if (score === null || score === undefined || !Number.isFinite(Number(score))) {
    if (gaugeProgress) gaugeProgress.style.strokeDashoffset = GAUGE_MAX_OFFSET;
    if (threatScoreEl) threatScoreEl.innerText = '—';
    return;
  }
  const value = Math.max(0, Math.min(100, Number(score)));
  const offset = GAUGE_MAX_OFFSET - (value / 100) * GAUGE_MAX_OFFSET;
  if (gaugeProgress) gaugeProgress.style.strokeDashoffset = offset;
  if (threatScoreEl) threatScoreEl.innerText = Math.round(value);
}

function setVerdict(verdict, score, { preliminary = false } = {}) {
  if (!statusPill) return;
  const resolved = resolveVerdictState(verdict, score);
  statusPill.classList.remove('safe', 'suspicious', 'critical', 'offline', 'pending', 'unknown');
  statusPill.classList.add(resolved.cssClass);
  const suffix = preliminary ? ' (Preliminary)' : '';
  if (verdictText) verdictText.innerText = resolved.label + suffix;
  if (verdictRange) verdictRange.innerText = resolved.range;
  if (verdictIcon) verdictIcon.innerText = resolved.icon;
  return resolved;
}

function emitTabVerdict(tabId, verdict) {
  if (typeof chrome === 'undefined' || !chrome.runtime?.sendMessage) return;
  if (typeof tabId !== 'number') return;
  try {
    chrome.runtime.sendMessage({
      action: 'THREAT_VERDICT',
      tabId,
      verdict: String(verdict || 'UNKNOWN').toUpperCase(),
    });
  } catch {
    // ignore runtime messaging error if background worker is sleeping
  }
}

function setAnalysisSummary(l1, l2, l3) {
  if (summaryLine1) summaryLine1.innerText = l1 || '';
  if (summaryLine2) summaryLine2.innerText = l2 || '';
  if (summaryLine3) summaryLine3.innerText = l3 || '';
}

function updatePipeline(tier, status, progress) {
  if (tier === 1) {
    if (t1Progress) t1Progress.style.width = `${progress}%`;
    if (t1StatusText) t1StatusText.innerText = status;
  } else if (tier === 2) {
    if (t2Progress) t2Progress.style.width = `${progress}%`;
    if (t2StatusText) t2StatusText.innerText = status;
  } else if (tier === 3) {
    if (t3Progress) t3Progress.style.width = `${progress}%`;
    if (t3StatusText) t3StatusText.innerText = status;
  }
}

function setScanningState(active) {
  scanInProgress = active;
  if (scanIndicator) {
    if (active) scanIndicator.classList.remove('hidden');
    else scanIndicator.classList.add('hidden');
  }
  if (scanButton) {
    scanButton.disabled = active;
    scanButton.innerHTML = active
      ? `<span class="btn-spinner"></span> SCANNING...`
      : `<svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="btn-icon"><circle cx="12" cy="12" r="10"/><path d="m16 12-4-4-4 4"/></svg> INITIALIZE COMPLETE SCAN <svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="btn-icon-right"><path d="M3 7V5a2 2 0 0 1 2-2h2"/><path d="M17 3h2a2 2 0 0 1 2 2v2"/><path d="M21 17v2a2 2 0 0 1-2 2h-2"/><path d="M7 21H5a2 2 0 0 1-2-2v-2"/></svg>`;
  }
}

function renderEvidence(evidenceList) {
  if (!reasonsList || !reasonsContainer) return;
  reasonsList.innerHTML = '';
  if (!evidenceList || !evidenceList.length) {
    reasonsContainer.classList.add('hidden');
    return;
  }
  evidenceList.forEach((item) => {
    const li = document.createElement('li');
    li.innerText = typeof item === 'string' ? item : item.detail || JSON.stringify(item);
    reasonsList.appendChild(li);
  });
  reasonsContainer.classList.remove('hidden');
}

function resetUI() {
  updateGauge(null, 'idle');
  setVerdict('PENDING', null);
  setAnalysisSummary(
    'Ready for Scan.',
    'No analysis has been run for this page.',
    'Server Tier 1 & Tier 2 active on scan; AI explanation optional.'
  );
  updatePipeline(1, 'READY', 0);
  updatePipeline(2, 'READY', 0);
  updatePipeline(3, 'READY', 0);
  if (reasonsContainer) reasonsContainer.classList.add('hidden');
  setScanningState(false);
}

function toErrorMessage(err, fallback = 'Unknown error.') {
  if (typeof err === 'string' && err.trim()) return err.trim();
  const msg = err?.message;
  if (typeof msg === 'string' && msg.trim()) return msg.trim();
  return fallback;
}

async function checkBackendHealth() {
  try {
    const res = await fetchWithTimeout(
      getEndpoints().health,
      { method: 'GET', headers: buildAuthHeaders(currentAuthToken) },
      3000
    );
    if (!res.ok) {
      updateFooterTelemetry({
        statusText: `Gateway: HTTP ${res.status}`,
        envText: 'Env: Unknown',
        syncText: `Checked: ${new Date().toLocaleTimeString()}`,
      });
      return false;
    }
    const body = await res.json().catch(() => ({}));
    updateFooterTelemetry({
      statusText: `Gateway: ${String(body?.status || 'healthy').toUpperCase()}`,
      envText: `Env: ${String(body?.environment || 'unknown')}`,
      syncText: `Last Sync: ${new Date().toLocaleTimeString()}`,
    });
    return true;
  } catch {
    updateFooterTelemetry({
      statusText: 'Gateway: Offline',
      envText: `Host: ${new URL(GATEWAY_BASE).host}`,
      syncText: `Checked: ${new Date().toLocaleTimeString()}`,
    });
    return false;
  }
}

async function extractActiveTabContext() {
  if (typeof chrome === 'undefined' || !chrome.tabs) {
    throw new Error('Chrome extension APIs unavailable in current context.');
  }

  const tabs = await new Promise((resolve) =>
    chrome.tabs.query({ active: true, currentWindow: true }, resolve)
  );
  const [tab] = tabs || [];
  if (!tab?.id) {
    throw new Error('No active browser tab found.');
  }
  lastScannedTabId = tab.id;

  const urlCheck = isScannableTabUrl(tab.url);
  if (!urlCheck.allowed) {
    throw new Error(urlCheck.reason);
  }

  const isGmail = urlCheck.url.hostname === 'mail.google.com';
  if (isGmail) {
    try {
      const response = await new Promise((resolve, reject) => {
        chrome.tabs.sendMessage(tab.id, { action: 'EXTRACT_EMAIL' }, (res) => {
          if (chrome.runtime.lastError) {
            reject(new Error(chrome.runtime.lastError.message));
          } else {
            resolve(res);
          }
        });
      });
      if (response && response.body) {
        return response;
      }
    } catch {
      try {
        await new Promise((resolve, reject) => {
          chrome.scripting.executeScript(
            { target: { tabId: tab.id }, files: ['content.js'] },
            () => {
              if (chrome.runtime.lastError) reject(new Error(chrome.runtime.lastError.message));
              else resolve();
            }
          );
        });
        const retryRes = await new Promise((resolve, reject) => {
          chrome.tabs.sendMessage(tab.id, { action: 'EXTRACT_EMAIL' }, (res) => {
            if (chrome.runtime.lastError) reject(new Error(chrome.runtime.lastError.message));
            else resolve(res);
          });
        });
        if (retryRes && retryRes.body) {
          return retryRes;
        }
      } catch {
        // Fall through to safe web page fallback context
      }
    }
  }

  return buildWebFallbackContext(tab);
}

function clearPoll() {
  if (activePollInterval) {
    clearInterval(activePollInterval);
    activePollInterval = null;
  }
}

if (scanButton) {
  scanButton.addEventListener('click', async () => {
    if (scanInProgress) return;
    clearPoll();
    activeRunId += 1;
    const runId = activeRunId;

    resetUI();
    setScanningState(true);

    try {
      setAnalysisSummary('Verifying Gateway...', 'Checking ZeroPhish API connection...', '');
      updatePipeline(1, 'Connecting...', 10);

      const isHealthy = await checkBackendHealth();
      if (!isHealthy) {
        setScanningState(false);
        updateGauge(null, 'unknown');
        setVerdict('OFFLINE', null);
        updatePipeline(1, 'Offline', 0);
        updatePipeline(2, 'Offline', 0);
        updatePipeline(3, 'Offline', 0);
        setAnalysisSummary(
          'ZeroPhish Gateway Offline',
          `Could not reach API Gateway at ${GATEWAY_BASE}`,
          'Verify gateway status or update the Gateway URL in Settings.'
        );
        return;
      }

      setAnalysisSummary('Extracting Context...', 'Reading page/email context...', 'Running client advisory pre-check...');
      updatePipeline(1, 'Pre-check...', 40);

      const emailData = await extractActiveTabContext();
      if (runId !== activeRunId) return;

      const heur = analyzeTier1(emailData);
      const t1Score = Math.max(0, Math.min(100, Math.round(heur?.t1_score || 0)));

      updateGauge(t1Score, 'scanning');
      setVerdict(heur?.t1_category, t1Score, { preliminary: true });
      updatePipeline(1, 'Advisory', 70);
      setAnalysisSummary(
        'Client Pre-Check Complete (Advisory).',
        'Submitting to Gateway for authoritative Tier 1 & Tier 2...',
        heur?.User_Friendly_Summary || 'Heuristic signals collected.'
      );

      const sender = emailData.senderEmail || emailData.sender || 'unknown@unknown.com';
      const subject = emailData.subject || 'No Subject';
      const links = Array.isArray(emailData?.links)
        ? emailData.links.map((l) => (typeof l === 'string' ? l : l.href))
        : [];

      updatePipeline(2, 'Analyzing ML...', 30);

      const gatewayPayload = {
        tier1_score: t1Score,
        tier1_evidence: (heur?.t1_evidence || []).map((e) => e.detail || String(e)),
        sender,
        body: emailData.body || '',
        links,
        subject,
        timestamp: new Date().toISOString(),
      };

      const gResponse = await fetchWithTimeout(getEndpoints().scan, {
        method: 'POST',
        headers: buildAuthHeaders(currentAuthToken, { 'Content-Type': 'application/json' }),
        body: JSON.stringify(gatewayPayload),
      });

      if (gResponse.status === 401 || gResponse.status === 403) {
        throw new Error(`Authentication required (${gResponse.status}). Please sign in via ZeroPhish Email Security Workspace.`);
      }
      if (!gResponse.ok) {
        const errBody = await gResponse.json().catch(() => null);
        throw new Error(errBody?.detail || `Gateway returned HTTP ${gResponse.status}`);
      }

      const gData = await gResponse.json();
      if (runId !== activeRunId) return;

      const gScanId = gData.scan_id;
      const partialScore = Math.round(gData.partial_score ?? t1Score);

      updateGauge(partialScore, 'scanning');
      setVerdict(gData.verdict, partialScore, { preliminary: true });
      emitTabVerdict(lastScannedTabId, gData.verdict);
      updatePipeline(1, 'Verified', 100);
      updatePipeline(2, 'Complete', 100);

      updatePipeline(3, 'Running...', 25);
      setAnalysisSummary(
        'Tier 1 & Tier 2 Verified.',
        'Running optional Tier 3 AI explanation in background...',
        `Domain analysis: ${gData.tier2?.domain_analysis?.status || 'OK'}`
      );

      let pollCount = 0;
      activePollInterval = setInterval(async () => {
        pollCount++;
        if (runId !== activeRunId) {
          clearPoll();
          return;
        }

        try {
          const sRes = await fetchWithTimeout(
            getEndpoints().status(gScanId),
            { headers: buildAuthHeaders(currentAuthToken) },
            4000
          );

          if (sRes.status === 401 || sRes.status === 403) {
            clearPoll();
            setScanningState(false);
            updateGauge(null, 'unknown');
            setVerdict('ERROR', null);
            setAnalysisSummary('Session Expired', `Gateway returned HTTP ${sRes.status}.`, 'Please sign in again.');
            return;
          }

          if (!sRes.ok) {
            if (pollCount >= 5) {
              clearPoll();
              finishScanWithResult(gData);
            }
            return;
          }

          const status = await sRes.json();

          if (status.complete) {
            clearPoll();
            const rRes = await fetchWithTimeout(
              getEndpoints().result(gScanId),
              { headers: buildAuthHeaders(currentAuthToken) },
              4000
            );
            const result = rRes.ok ? await rRes.json() : gData;
            finishScanWithResult(result);
          } else if (pollCount >= MAX_POLLS) {
            clearPoll();
            finishScanWithResult({
              ...gData,
              tier3_status: 'timeout',
              tier3: { reasoning: 'AI semantic analysis timed out. Falling back to Tier 1 + Tier 2.' },
            });
          } else {
            const prog = Math.min(95, Math.round(25 + (pollCount / MAX_POLLS) * 70));
            updatePipeline(3, `Thinking... (${prog}%)`, prog);
          }
        } catch {
          if (pollCount >= MAX_POLLS) {
            clearPoll();
            finishScanWithResult(gData);
          }
        }
      }, POLL_INTERVAL_MS);
    } catch (err) {
      if (runId !== activeRunId) return;
      setScanningState(false);
      updateGauge(null, 'unknown');
      setVerdict('ERROR', null);
      setAnalysisSummary('Scan Failed', 'Could not complete security scan.', redactSecrets(toErrorMessage(err)));
      updatePipeline(1, 'Error', 0);
      updatePipeline(2, 'Error', 0);
      updatePipeline(3, 'Error', 0);
    }
  });
}

function finishScanWithResult(result) {
  const isComplete = result.complete === true;
  const rawVerdict = String(result?.verdict || 'UNKNOWN').toUpperCase();
  const hasFinal = typeof result.final_score === 'number';
  const hasPartial = typeof result.partial_score === 'number';
  const numericScore = hasFinal ? result.final_score : (hasPartial ? result.partial_score : null);
  const finalScore = numericScore !== null ? Math.round(numericScore) : null;

  const resolved = setVerdict(rawVerdict, finalScore);
  const gaugeClass = resolved?.cssClass === 'critical'
    ? 'critical'
    : resolved?.cssClass === 'suspicious'
      ? 'suspicious'
      : resolved?.cssClass === 'safe'
        ? 'safe'
        : 'unknown';
  updateGauge(finalScore, gaugeClass);
  emitTabVerdict(lastScannedTabId, resolved?.label || rawVerdict);

  updatePipeline(1, 'Verified', 100);
  updatePipeline(2, 'Complete', 100);

  if (result.tier3_status === 'complete' && result.tier3) {
    updatePipeline(3, 'Complete', 100);
  } else if (result.tier3_status === 'failed') {
    updatePipeline(3, 'Unavailable', 100);
  } else if (result.tier3_status === 'timeout') {
    updatePipeline(3, 'Timeout', 100);
  } else if (result.tier3_status === 'skipped' || result.tier3_status === 'unavailable') {
    updatePipeline(3, 'Skipped', 100);
  } else {
    updatePipeline(3, 'Incomplete', 100);
  }

  const visionStatus = String(result.vision?.status || '').toUpperCase();
  const requiresVisual =
    result.requires_visual_check === true ||
    result.vision?.requires_followup === true ||
    visionStatus === 'VISUAL_REQUIRED';

  setScanningState(false);

  const scoreLabel = hasFinal ? 'Risk Score' : 'Baseline Risk Score';
  let detailLine;
  if (requiresVisual) {
    detailLine = 'Visual verification required: screenshot analysis did not complete.';
  } else {
    detailLine = formatTier3Detail(result);
  }

  setAnalysisSummary(
    `Verdict: ${resolved?.label || rawVerdict}`,
    finalScore !== null ? `${scoreLabel}: ${finalScore}/100` : 'Score: Unresolved',
    detailLine
  );

  renderEvidence((result.combined_evidence || result.tier1?.evidence || []).map((item) =>
    typeof item === 'string' ? redactSecrets(item) : item
  ));
}

if (visualCheckBtn) {
  visualCheckBtn.addEventListener('click', async () => {
    if (scanInProgress) return;
    try {
      setAnalysisSummary('Visual Security Check', 'Capturing current viewport screenshot...', '');
      visualCheckBtn.innerHTML = 'ANALYZING...';
      visualCheckBtn.disabled = true;

      const tabs = await new Promise((resolve) =>
        chrome.tabs.query({ active: true, currentWindow: true }, resolve)
      );
      const [tab] = tabs || [];
      if (!tab?.id) throw new Error('No active browser tab found.');
      const urlCheck = isScannableTabUrl(tab.url);
      if (!urlCheck.allowed) throw new Error(urlCheck.reason);

      const screenshotUrl = await new Promise((resolve, reject) => {
        chrome.tabs.captureVisibleTab(tab.windowId, { format: 'jpeg', quality: 30 }, (dataUrl) => {
          if (chrome.runtime.lastError) {
            reject(new Error(chrome.runtime.lastError.message));
          } else {
            resolve(dataUrl);
          }
        });
      });

      const payload = {
        image_data_b64: screenshotUrl,
        url: tab.url || '',
        title: tab.title || '',
      };

      const res = await fetchWithTimeout(getEndpoints().vision, {
        method: 'POST',
        headers: buildAuthHeaders(currentAuthToken, { 'Content-Type': 'application/json' }),
        body: JSON.stringify(payload),
      }, 12000);

      if (res.status === 401 || res.status === 403) {
        throw new Error(`Authentication required (${res.status}). Sign in via ZeroPhish Email Security Workspace.`);
      }
      if (!res.ok) throw new Error(`Vision backend returned HTTP ${res.status}`);
      const data = await res.json();

      const visionStatus = String(data?.status || '').toUpperCase();
      const visualScore = typeof data?.visual_score === 'number' ? data.visual_score : null;
      const visionCompleted =
        (visionStatus === 'SUCCESS' || visionStatus === 'HEURISTIC_FALLBACK') && visualScore !== null;

      if (!visionCompleted) {
        updatePipeline(3, visionStatus === 'TIMEOUT' ? 'Timeout' : 'Unavailable', 100);
        updateGauge(null, 'unknown');
        setVerdict('UNKNOWN', null);
        const reason =
          (Array.isArray(data?.findings) && data.findings.join(' ')) ||
          data?.error_category ||
          'No visual verdict was produced.';
        setAnalysisSummary(
          'Visual Check Inconclusive.',
          `Vision analysis did not complete (status: ${visionStatus || 'UNKNOWN'}).`,
          redactSecrets(reason)
        );
      } else {
        const score = Math.round(visualScore);

        if (data.is_phishing) {
          updateGauge(score, 'critical');
          setVerdict('CRITICAL', score);
          emitTabVerdict(tab.id, 'CRITICAL');
          setAnalysisSummary(
            'SPOOFED PORTAL DETECTED!',
            `Brand spoofed: ${data.matched_brand || 'Unknown Target'}`,
            redactSecrets(data.reasoning || 'Visual portal layout matches high-risk phishing signatures.')
          );
          updatePipeline(3, 'Intercepted', 100);
        } else {
          updateGauge(score, 'safe');
          setVerdict('SAFE', score);
          emitTabVerdict(tab.id, 'SAFE');
          setAnalysisSummary(
            'Visual Checks Passed.',
            'Page visual layout matches authentic domain structure.',
            redactSecrets(data.reasoning || 'No deceptive logo or brand spoofing patterns detected.')
          );
          updatePipeline(3, 'Verified', 100);
        }
      }
    } catch (e) {
      setAnalysisSummary('Visual Check Failed', redactSecrets(toErrorMessage(e)), '');
    } finally {
      visualCheckBtn.innerHTML = 'QUICK VISUAL CHECK';
      visualCheckBtn.disabled = false;
    }
  });
}

resetUI();
void initializeExtensionState();
