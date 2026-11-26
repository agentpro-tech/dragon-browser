// Dragon Browser — content script
// ─────────────────────────────────────────────────────────────────────────────
// Runs at document_start on every page. Two trigger paths:
//   A) AS fallback path: URL contains `__cab_agent=1` — self-triggers here.
//      Strips the marker from visible URL, tells background to group the tab,
//      then injects banner.
//   B) WS bridge path (v1.1.0+): URL is clean. Background calls
//      chrome.tabs.sendMessage({type:"cabinet:inject-banner"}) after the tab
//      finishes loading → we inject the banner on receipt.
// Both paths share the same banner DOM + title-prefix logic.
//
// Idempotent: if the banner is already present, do nothing.

(function () {
  "use strict";

  const MARKER = "__cab_agent=1";
  const BANNER_ID = "cabinet-agent-banner";
  // The banner is off for good (not needed). Set to true to turn it back on.
  const BANNER_ENABLED = false;

  // ALWAYS register message listener — banner might arrive from WS bridge
  // even if the URL has no marker.
  try {
    chrome.runtime.onMessage.addListener(function (msg) {
      if (msg && msg.type === "cabinet:inject-banner") {
        ensureInjected();
      }
    });
  } catch {}

  function ensureInjected() {
    if (document.documentElement) inject();
    else document.addEventListener("DOMContentLoaded", inject, { once: true });
  }

  // Marker-path auto-trigger (AS fallback). Bail silently if no marker — but
  // the listener above is still live, so WS bridge can still push a banner.
  try {
    const currentUrl = String(location.href || "");
    if (currentUrl.indexOf(MARKER) === -1) return;
  } catch {
    return;
  }

  // Strip the marker from the URL cleanly using URL API — both query AND hash.
  try {
    const u = new URL(location.href);
    u.searchParams.delete("__cab_agent");
    // Strip marker from hash too. Hash body may be exactly "__cab_agent=1" or
    // joined by "&" with other fragment state.
    if (u.hash) {
      const hashBody = u.hash.startsWith("#") ? u.hash.slice(1) : u.hash;
      const parts = hashBody
        .split("&")
        .filter((p) => p !== "__cab_agent=1" && p !== "__cab_agent");
      u.hash = parts.length > 0 ? "#" + parts.join("&") : "";
    }
    // Remove trailing ? if searchParams is now empty.
    const newUrl =
      u.pathname +
      (u.searchParams.toString() ? "?" + u.searchParams.toString() : "") +
      (u.hash || "");
    history.replaceState(null, "", newUrl);
  } catch {}

  // Tell background — idempotent on their end too.
  try {
    chrome.runtime.sendMessage({ type: "cabinet:agent-tab-detected" }, function () {
      // No-op; fire and forget. chrome.runtime.lastError swallowed.
      void chrome.runtime.lastError;
    });
  } catch {}

  // Inject banner + title prefix. Run as soon as <html> exists.
  function inject() {
    if (!BANNER_ENABLED) return; // banner disabled — no DOM, no body padding, no title prefix
    try {
      if (document.getElementById(BANNER_ID)) return;
      if (!document.documentElement) return;

      const style = document.createElement("style");
      style.id = "cabinet-agent-style";
      style.textContent =
        "@keyframes cabPulseBg{0%{background-position:0% 0%}100%{background-position:200% 0%}}" +
        "@keyframes cabPulseDot{0%,100%{opacity:1;transform:scale(1);box-shadow:0 0 4px rgba(255,255,255,0.9)}50%{opacity:.35;transform:scale(1.4);box-shadow:0 0 14px rgba(255,255,255,0.95)}}" +
        "html.cabinet-agent-active body{padding-top:34px!important}";
      document.documentElement.appendChild(style);
      document.documentElement.classList.add("cabinet-agent-active");

      const el = document.createElement("div");
      el.id = BANNER_ID;
      el.style.cssText =
        "all:initial;position:fixed;top:0;left:0;right:0;z-index:2147483647;" +
        "background:linear-gradient(90deg,#dc2626 0%,#f59e0b 50%,#dc2626 100%);background-size:200% 100%;" +
        "animation:cabPulseBg 2.2s linear infinite;color:white;padding:7px 14px;height:20px;" +
        "font:600 12px/1 -apple-system,BlinkMacSystemFont,system-ui,sans-serif;" +
        "display:flex;align-items:center;gap:10px;box-shadow:0 2px 10px rgba(0,0,0,0.18);" +
        "letter-spacing:0.01em;";

      const dot = document.createElement("span");
      dot.style.cssText =
        "display:inline-block;width:8px;height:8px;border-radius:50%;background:#fff;" +
        "animation:cabPulseDot 1.4s ease-in-out infinite;flex:0 0 auto";
      const label = document.createElement("span");
      label.style.cssText = "color:#fff;font-weight:600";
      label.textContent = "🤖 Dragon Browser is controlling this tab";
      const tail = document.createElement("span");
      tail.style.cssText = "margin-left:auto;opacity:0.85;font-weight:500;font-size:11px;color:#fff";
      tail.textContent = "An agent opened this tab. You can close it at any time.";
      const close = document.createElement("button");
      close.style.cssText =
        "all:initial;background:rgba(0,0,0,0.28);border-radius:4px;color:#fff;" +
        "cursor:pointer;width:22px;height:22px;font:600 13px/1 -apple-system,system-ui,sans-serif;" +
        "display:inline-flex;align-items:center;justify-content:center;margin-left:8px";
      close.title = "Hide this banner";
      close.textContent = "✕";
      close.onclick = function () {
        el.remove();
        document.documentElement.classList.remove("cabinet-agent-active");
      };
      el.appendChild(dot);
      el.appendChild(label);
      el.appendChild(tail);
      el.appendChild(close);
      document.documentElement.appendChild(el);

      // Title prefix with MutationObserver so 🤖 sticks through SPA updates.
      applyTitlePrefix();
    } catch {}
  }

  function applyTitlePrefix() {
    try {
      const PREFIX = "🤖 ";
      let titleEl = document.querySelector("title");
      if (!titleEl) {
        // Wait briefly for <head> to exist (document_start can be before <head>).
        if (!document.head) {
          document.addEventListener("DOMContentLoaded", applyTitlePrefix, { once: true });
          return;
        }
        titleEl = document.createElement("title");
        document.head.appendChild(titleEl);
      }
      const cur = String(titleEl.textContent || "");
      if (!cur.startsWith(PREFIX)) titleEl.textContent = PREFIX + cur;
      if (!titleEl.__cabinetObserved) {
        titleEl.__cabinetObserved = true;
        const obs = new MutationObserver(function () {
          const c = String(titleEl.textContent || "");
          if (!c.startsWith(PREFIX)) titleEl.textContent = PREFIX + c;
        });
        obs.observe(titleEl, { childList: true, characterData: true, subtree: true });
      }
    } catch {}
  }

  ensureInjected();
})();
