chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true });

chrome.runtime.onInstalled.addListener(() => {
  console.log("ZeroPhish Tier 1 Guard Active");
});

const suspiciousTabs = new Set();
const THREAT_VERDICTS = new Set(["SUSPICIOUS", "CRITICAL"]);

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (!request || sender?.id !== chrome.runtime.id) {
    return;
  }

  if (request.action === "CAPTURE_SCREENSHOT") {
    const windowId = sender?.tab?.windowId ?? request.windowId;
    if (windowId === undefined || windowId === null) {
      sendResponse({ error: "Missing target window ID" });
      return;
    }
    chrome.tabs.captureVisibleTab(windowId, { format: "png" }, (dataUrl) => {
      if (chrome.runtime.lastError) {
        sendResponse({ error: chrome.runtime.lastError.message });
      } else {
        sendResponse({ image: dataUrl });
      }
    });
    return true;
  }

  // THREAT_VERDICT may be sent from either a tab content script or the sidepanel (which specifies tabId).
  if (request.action === "THREAT_VERDICT") {
    const targetTabId = sender?.tab?.id ?? request.tabId;
    if (typeof targetTabId !== "number") return;
    const verdict = String(request.verdict || "").toUpperCase();
    if (THREAT_VERDICTS.has(verdict)) {
      suspiciousTabs.add(targetTabId);
    } else {
      suspiciousTabs.delete(targetTabId);
    }
    return;
  }

  if (!sender?.tab) return;
  const tabId = sender.tab.id;

  if (request.action === "PASSWORD_FIELD_DETECTED") {
    console.log(`[Behavioral] Tab ${tabId} has credential fields.`);
    return;
  }

  if (request.action === "PASSWORD_TYPED") {
    if (suspiciousTabs.has(tabId)) {
      chrome.tabs.sendMessage(tabId, { action: "CREDENTIAL_LEAK_WARNING" }).catch(() => {});
    }
  }
});

// Clear tracked verdict when tab navigates or closes.
chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === "loading" || changeInfo.url) {
    suspiciousTabs.delete(tabId);
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  suspiciousTabs.delete(tabId);
});
