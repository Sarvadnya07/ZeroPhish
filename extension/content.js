// content.js — ZeroPhish Gmail & Page Behavioral Monitor
if (!window.__zerophishContentInitialized) {
  window.__zerophishContentInitialized = true;

  let passwordFieldFound = false;
  let lastUrl = location.href;
  const monitoredInputs = new WeakSet();

  function attachPasswordListeners() {
    const inputs = document.querySelectorAll('input[type="password"]');
    if (inputs.length === 0) {
      passwordFieldFound = false;
      return;
    }

    if (!passwordFieldFound) {
      passwordFieldFound = true;
      chrome.runtime.sendMessage({ action: "PASSWORD_FIELD_DETECTED" });
    }

    inputs.forEach((input) => {
      if (monitoredInputs.has(input)) return;
      monitoredInputs.add(input);
      let warnedThisField = false;
      input.addEventListener("input", () => {
        if (warnedThisField) return;
        warnedThisField = true;
        chrome.runtime.sendMessage({ action: "PASSWORD_TYPED" });
      });
    });
  }

  function handleNavigationChange() {
    if (location.href !== lastUrl) {
      lastUrl = location.href;
      passwordFieldFound = false;
      attachPasswordListeners();
    }
  }

  chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request?.action === "EXTRACT_EMAIL") {
      const bodyText = document.querySelector(".a3s.aiL")?.innerText || document.body?.innerText || "";
      const senderEl = document.querySelector(".gD");
      const senderEmail = senderEl?.getAttribute("email") || "Unknown";
      const senderName =
        senderEl?.getAttribute("name") ||
        senderEl?.innerText?.trim() ||
        "Unknown";
      const subject = document.querySelector(".hP")?.innerText || "No Subject";
      const links = Array.from(document.querySelectorAll("a"))
        .map((a) => ({
          href: a.href,
          text: (a.innerText || a.textContent || "").trim().substring(0, 120),
        }))
        .filter((l) => typeof l.href === "string" && /^https?:/i.test(l.href));

      sendResponse({
        body: bodyText.substring(0, 2500),
        sender: senderEmail,
        senderEmail,
        senderName,
        subject,
        links,
      });
    } else if (request?.action === "CREDENTIAL_LEAK_WARNING") {
      showInterstitialWarning(
        "ZeroPhish Warning: You are entering a password into a page flagged as suspicious or critical!"
      );
      sendResponse({ status: "warned" });
    }
    return false;
  });

  const domObserver = new MutationObserver(() => {
    handleNavigationChange();
    attachPasswordListeners();
  });

  if (document.body) {
    domObserver.observe(document.body, { childList: true, subtree: true });
    attachPasswordListeners();
  }
  window.addEventListener("popstate", handleNavigationChange);
  window.addEventListener("hashchange", handleNavigationChange);
}

function showInterstitialWarning(message) {
  let overlay = document.getElementById("zerophish-warning-overlay");
  if (!overlay) {
    overlay = document.createElement("div");
    overlay.id = "zerophish-warning-overlay";
    overlay.style.position = "fixed";
    overlay.style.top = "0";
    overlay.style.left = "0";
    overlay.style.width = "100vw";
    overlay.style.height = "100vh";
    overlay.style.backgroundColor = "rgba(239, 68, 68, 0.92)";
    overlay.style.color = "white";
    overlay.style.zIndex = "999999";
    overlay.style.display = "flex";
    overlay.style.flexDirection = "column";
    overlay.style.alignItems = "center";
    overlay.style.justifyContent = "center";
    overlay.style.fontFamily = "system-ui, -apple-system, sans-serif";
    overlay.style.backdropFilter = "blur(10px)";

    const text = document.createElement("h1");
    text.innerText = "Warning: " + message;
    text.style.maxWidth = "80%";
    text.style.textAlign = "center";
    text.style.marginBottom = "2rem";

    const btn = document.createElement("button");
    btn.innerText = "I understand, let me proceed";
    btn.style.padding = "12px 24px";
    btn.style.backgroundColor = "white";
    btn.style.color = "#ef4444";
    btn.style.border = "none";
    btn.style.borderRadius = "8px";
    btn.style.cursor = "pointer";
    btn.style.fontWeight = "bold";
    btn.onclick = () => overlay.remove();

    overlay.appendChild(text);
    overlay.appendChild(btn);
    document.body.appendChild(overlay);
  }
}
